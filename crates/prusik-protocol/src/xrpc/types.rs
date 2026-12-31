//! Shared and outbound Tangled 1.0 & ATProto XRPC wire DTOs.

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use prusik_macros::XrpcQuery;
use prusik_types::{AccountDid, KnotId, RefName, RepoDid, Tid};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::{KNOT_BLOCK_COLLECTION, KNOT_MEMBER_COLLECTION};

/// Empty JSON object (`{}`) used for XRPC procedures that accept or return an
/// empty JSON map rather than JSON `null`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmptyObject {}

/// ATProto JSON `$bytes` wrapper (`{"$bytes": "<unpadded standard base64>"}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BytesValue(pub Vec<u8>);

impl BytesValue {
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for BytesValue {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl Serialize for BytesValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire {
            #[serde(rename = "$bytes")]
            bytes: String,
        }
        Wire {
            bytes: STANDARD_NO_PAD.encode(&self.0),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for BytesValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(rename = "$bytes")]
            bytes: String,
        }
        let wire = Wire::deserialize(deserializer)?;
        let decoded = STANDARD_NO_PAD
            .decode(wire.bytes.trim_end_matches('='))
            .map_err(serde::de::Error::custom)?;
        Ok(Self(decoded))
    }
}

/// Commit metadata returned by ATProto repository write procedures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitMeta {
    pub cid: String,
    pub rev: String,
}

/// Optional legal links advertised by `org.tangled.knot.describeKnot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DescribeKnotLinks {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service: Option<String>,
}

/// Contact details advertised by `org.tangled.knot.describeKnot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescribeKnotContact {
    #[serde(default)]
    pub email: String,
}

/// Response payload for `org.tangled.knot.describeKnot`.
///
/// Uses lenient `#[serde(default)]` fields and `Vec<String>` capabilities so
/// remote knots omitting optional sections or advertising newer capability
/// tokens decode cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescribeKnotOut {
    pub did: KnotId,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub links: DescribeKnotLinks,
    #[serde(default)]
    pub contact: DescribeKnotContact,
}

/// Query parameters for `com.atproto.repo.getRecord`.
#[derive(Debug, Clone, PartialEq, Eq, XrpcQuery)]
pub struct GetRecordParams {
    pub repo: String,
    pub collection: String,
    pub rkey: String,
    pub cid: Option<String>,
}

/// Response payload for `com.atproto.repo.getRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRecordOut {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    pub value: Value,
}

/// Query parameters for `com.atproto.sync.getRepo`.
#[derive(Debug, Clone, PartialEq, Eq, XrpcQuery)]
pub struct SyncGetRepoParams {
    pub did: RepoDid,
    pub since: Option<Tid>,
}

/// Request payload for `com.atproto.sync.requestCrawl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestCrawlInput {
    pub hostname: String,
}

/// Request payload for `com.atproto.repo.createRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRecordInput {
    pub repo: String,
    pub collection: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rkey: Option<String>,
    pub record: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_commit: Option<String>,
}

/// Response payload for `com.atproto.repo.createRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRecordOut {
    pub uri: String,
    pub cid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validation_status: Option<String>,
    #[serde(
        rename = "x-tngl-change",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub change_id: Option<String>,
}

/// Request payload for `com.atproto.repo.deleteRecord`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteRecordInput {
    pub repo: String,
    pub collection: String,
    pub rkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_record: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_commit: Option<String>,
}

/// Response payload for `com.atproto.repo.deleteRecord`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRecordOut {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<CommitMeta>,
    #[serde(
        rename = "x-tngl-change",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub change_id: Option<String>,
}

/// Request payload for `org.tangled.temp.server.createInviteCode`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInviteCodeInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
}

/// Response payload for `org.tangled.temp.server.createInviteCode`.
///
/// Includes both `url` and `uri` for wire compatibility across Tangled knot
/// versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateInviteCodeOut {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Request payload for `org.tangled.temp.server.repairHandover`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairHandoverInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<RepoDid>,
}

/// Response payload for `org.tangled.temp.server.repairHandover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RepairHandoverOut {
    Repo { repo: String, records: usize },
    Sweep { sweeping: bool },
}

/// Query parameters for `org.tangled.temp.server.listReflog`.
#[derive(Debug, Clone, PartialEq, Eq, XrpcQuery)]
#[query(rename_all = "camelCase")]
pub struct ListReflogParams {
    pub repo: RepoDid,
    #[query(rename = "ref")]
    pub ref_name: Option<RefName>,
    pub limit: Option<u32>,
    pub before_id: Option<i64>,
}

/// Single server-side reflog audit entry returned by
/// `org.tangled.temp.server.listReflog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReflogEntryWire {
    pub id: i64,
    #[serde(rename = "ref")]
    pub ref_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub source: String,
    pub created_at: String,
}

/// Response payload for `org.tangled.temp.server.listReflog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListReflogOut {
    pub repo: RepoDid,
    pub entries: Vec<ReflogEntryWire>,
}

/// Request payload for `org.tangled.temp.server.restoreReflog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReflogInput {
    pub repo: RepoDid,
    #[serde(rename = "ref")]
    pub ref_name: RefName,
    pub target_oid: String,
}

/// Response payload for `org.tangled.temp.server.restoreReflog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreReflogOut {
    pub repo: RepoDid,
    #[serde(rename = "ref")]
    pub ref_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_oid: Option<String>,
    pub new_oid: String,
    pub changed: bool,
}

/// Request payload for `org.tangled.temp.server.setPullMirror`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetPullMirrorInput {
    pub repo: RepoDid,
    pub remote_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emit_push_event: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_now: Option<bool>,
}

impl std::fmt::Debug for SetPullMirrorInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetPullMirrorInput")
            .field("repo", &self.repo)
            .field("remote_url", &self.remote_url)
            .field("interval_secs", &self.interval_secs)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("emit_push_event", &self.emit_push_event)
            .field("sync_now", &self.sync_now)
            .finish()
    }
}

/// Public, credential-redacted pull mirror status returned by
/// `org.tangled.temp.server.*PullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullMirrorOut {
    pub repo: RepoDid,
    pub remote_url: String,
    pub auth_scheme: String,
    pub interval_secs: u64,
    pub emit_push_event: bool,
    pub next_sync_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub consecutive_failures: u32,
}

/// Summary metrics for a completed pull mirror sync pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullMirrorSyncStats {
    pub refs_updated: u64,
    pub objects_fetched: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
}

/// Response payload for `org.tangled.temp.server.setPullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetPullMirrorOut {
    pub mirror: PullMirrorOut,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<PullMirrorSyncStats>,
}

/// Query parameters for `org.tangled.temp.server.getPullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, XrpcQuery)]
#[query(rename_all = "camelCase")]
pub struct GetPullMirrorParams {
    pub repo: RepoDid,
}

/// Response payload for `org.tangled.temp.server.getPullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetPullMirrorOut {
    pub repo: RepoDid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<PullMirrorOut>,
}

/// Request payload for `org.tangled.temp.server.deletePullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletePullMirrorInput {
    pub repo: RepoDid,
}

/// Response payload for `org.tangled.temp.server.deletePullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletePullMirrorOut {
    pub repo: RepoDid,
    pub removed: bool,
}

/// Request payload for `org.tangled.temp.server.syncPullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPullMirrorInput {
    pub repo: RepoDid,
}

/// Response payload for `org.tangled.temp.server.syncPullMirror`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPullMirrorOut {
    pub repo: RepoDid,
    pub refs_updated: u64,
    pub objects_fetched: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    pub mirror: PullMirrorOut,
}

/// Request payload for `org.tangled.temp.server.ackHandover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AckHandoverInput {
    pub context: String,
    pub repo_did: RepoDid,
    pub records: usize,
    pub acked_at: i64,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded: Option<Vec<String>>,
}

/// Request payload for `org.tangled.space.confirmNotify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmNotifyInput {
    pub token: String,
    pub challenge: String,
}

/// Response payload for `org.tangled.space.confirmNotify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmNotifyOut {
    pub challenge: String,
}

/// Single operation entry inside `org.tangled.space.notifyWrite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyWriteOp {
    pub action: String,
    pub collection: String,
    pub rkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
}

/// Request payload for `org.tangled.space.notifyWrite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NotifyWriteInput {
    pub space: RepoDid,
    pub rev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_rev: Option<String>,
    pub ops: Vec<NotifyWriteOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks: Option<BytesValue>,
}

/// Request payload for `org.tangled.knot.notifyLeaseChanged`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyLeaseChangedInput {
    pub spaces: Vec<RepoDid>,
    pub version: u64,
}

/// Request payload for `org.tangled.space.notifySpaceDeleted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifySpaceDeletedInput {
    pub space: RepoDid,
    pub version: u64,
}

/// Push event payload inside `org.tangled.event.notifyEvent`
/// (`org.tangled.event.push`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PushEventPayload {
    #[serde(rename = "$type")]
    pub kind: String,
    pub repo: RepoDid,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub old_sha: String,
    pub new_sha: String,
    pub actor: AccountDid,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push_options: Vec<String>,
}

impl PushEventPayload {
    pub const TYPE: &'static str = "org.tangled.event.push";
}

/// Request payload for `org.tangled.event.notifyEvent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyEventInput {
    pub repo: RepoDid,
    pub event: PushEventPayload,
}

/// CI execution summary returned in `org.tangled.event.notifyEvent`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyEventCiOutput {
    #[serde(default)]
    pub pipelines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Response payload for `org.tangled.event.notifyEvent`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyEventOutput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<NotifyEventCiOutput>,
}

/// Knot membership governance record (`org.tangled.knot.member`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnotMemberRecord {
    #[serde(rename = "$type")]
    pub kind: String,
    pub subject: AccountDid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl KnotMemberRecord {
    pub fn new(subject: AccountDid) -> Self {
        Self {
            kind: KNOT_MEMBER_COLLECTION.to_owned(),
            subject,
            created_at: None,
        }
    }
}

/// Knot account blocklist governance record (`org.tangled.knot.block`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KnotBlockRecord {
    #[serde(rename = "$type")]
    pub kind: String,
    pub subject: AccountDid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl KnotBlockRecord {
    pub fn new(subject: AccountDid, reason: Option<String>) -> Self {
        Self {
            kind: KNOT_BLOCK_COLLECTION.to_owned(),
            subject,
            reason: reason.filter(|r| !r.is_empty()),
            created_at: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn empty_object_and_bytes_value_wire_encoding() {
        assert_eq!(serde_json::to_string(&EmptyObject {}).unwrap(), "{}");
        assert_eq!(
            serde_json::from_str::<EmptyObject>("{}").unwrap(),
            EmptyObject {}
        );

        let bv = BytesValue::new(b"hello world".to_vec());
        let val = serde_json::to_value(&bv).unwrap();
        assert_eq!(val, json!({ "$bytes": "aGVsbG8gd29ybGQ" }));
        assert_eq!(serde_json::from_value::<BytesValue>(val).unwrap(), bv);
        // Also tolerate padded base64 on decode
        assert_eq!(
            serde_json::from_value::<BytesValue>(json!({ "$bytes": "aGVsbG8gd29ybGQ=" })).unwrap(),
            bv
        );
    }

    #[test]
    fn describe_knot_decodes_minimal_remote_response_and_unknown_capabilities() {
        let minimal: DescribeKnotOut = serde_json::from_value(json!({
            "did": "did:web:foster.example.com",
            "capabilities": ["tangled1.0", "future-cap-v2"],
        }))
        .unwrap();
        assert_eq!(minimal.did.as_str(), "did:web:foster.example.com");
        assert_eq!(minimal.version, "");
        assert_eq!(minimal.capabilities, vec!["tangled1.0", "future-cap-v2"]);
        assert_eq!(minimal.links, DescribeKnotLinks::default());
        assert_eq!(minimal.contact, DescribeKnotContact::default());
    }

    #[test]
    fn wire_gotchas_for_change_id_invite_repair_and_notify_ops() {
        let create_out: CreateRecordOut = serde_json::from_value(json!({
            "uri": "at://did:plc:abc/org.tangled.track.ticket/1",
            "cid": "bafy123",
            "commit": { "cid": "bafy456", "rev": "3abc" },
            "validationStatus": "valid",
            "x-tngl-change": "chg-1",
        }))
        .unwrap();
        assert_eq!(create_out.change_id.as_deref(), Some("chg-1"));
        assert_eq!(
            serde_json::to_value(&create_out).unwrap()["x-tngl-change"],
            "chg-1"
        );

        let invite: CreateInviteCodeOut = serde_json::from_value(json!({
            "code": "abcd",
            "url": "https://knot.example.com/invite/abcd",
            "uri": "https://knot.example.com/invite/abcd",
            "expiresAt": "2026-12-31T00:00:00Z",
        }))
        .unwrap();
        assert_eq!(
            invite.url.as_deref(),
            Some("https://knot.example.com/invite/abcd")
        );
        assert_eq!(invite.uri, invite.url);

        let repair_repo: RepairHandoverOut =
            serde_json::from_value(json!({ "repo": "did:plc:abc", "records": 7 })).unwrap();
        assert_eq!(
            repair_repo,
            RepairHandoverOut::Repo {
                repo: "did:plc:abc".to_owned(),
                records: 7,
            }
        );
        let repair_sweep: RepairHandoverOut =
            serde_json::from_value(json!({ "sweeping": true })).unwrap();
        assert_eq!(repair_sweep, RepairHandoverOut::Sweep { sweeping: true });

        let op = NotifyWriteOp {
            action: "delete".to_owned(),
            collection: "org.tangled.track.ticket".to_owned(),
            rkey: "3abc".to_owned(),
            cid: None,
            prev: None,
        };
        let op_json = serde_json::to_value(&op).unwrap();
        assert!(op_json.get("cid").is_none());
        assert!(op_json.get("prev").is_none());
    }
}
