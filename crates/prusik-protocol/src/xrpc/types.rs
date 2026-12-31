//! Shared and outbound Tangled 1.0 & ATProto XRPC wire DTOs.

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use prusik_macros::XrpcQuery;
use prusik_types::{AccountDid, KnotId, RepoDid, Tid};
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

    #[test]
    fn notify_event_input_wire_encoding_with_and_without_push_options() {
        let repo = RepoDid::new("did:plc:repo11111111111111111111").unwrap();
        let actor = AccountDid::new("did:plc:alice").unwrap();
        let old_sha = "0000000000000000000000000000000000000000".to_owned();
        let new_sha = "1111111111111111111111111111111111111111".to_owned();

        let without_opts = NotifyEventInput {
            repo: repo.clone(),
            event: PushEventPayload {
                kind: PushEventPayload::TYPE.to_owned(),
                repo: repo.clone(),
                ref_name: "refs/heads/main".to_owned(),
                old_sha: old_sha.clone(),
                new_sha: new_sha.clone(),
                actor: actor.clone(),
                push_options: Vec::new(),
            },
        };
        let without_json = serde_json::to_value(&without_opts).unwrap();
        assert_eq!(
            without_json,
            json!({
                "repo": "did:plc:repo11111111111111111111",
                "event": {
                    "$type": "org.tangled.event.push",
                    "repo": "did:plc:repo11111111111111111111",
                    "ref": "refs/heads/main",
                    "oldSha": "0000000000000000000000000000000000000000",
                    "newSha": "1111111111111111111111111111111111111111",
                    "actor": "did:plc:alice",
                }
            })
        );
        assert!(without_json["event"].get("pushOptions").is_none());
        assert_eq!(
            serde_json::from_value::<NotifyEventInput>(without_json).unwrap(),
            without_opts
        );

        let with_opts = NotifyEventInput {
            repo: repo.clone(),
            event: PushEventPayload {
                kind: PushEventPayload::TYPE.to_owned(),
                repo,
                ref_name: "refs/tags/v1.0.0".to_owned(),
                old_sha,
                new_sha,
                actor,
                push_options: vec!["ci.skip=true".to_owned(), "env=staging".to_owned()],
            },
        };
        let with_json = serde_json::to_value(&with_opts).unwrap();
        assert_eq!(
            with_json,
            json!({
                "repo": "did:plc:repo11111111111111111111",
                "event": {
                    "$type": "org.tangled.event.push",
                    "repo": "did:plc:repo11111111111111111111",
                    "ref": "refs/tags/v1.0.0",
                    "oldSha": "0000000000000000000000000000000000000000",
                    "newSha": "1111111111111111111111111111111111111111",
                    "actor": "did:plc:alice",
                    "pushOptions": ["ci.skip=true", "env=staging"],
                }
            })
        );
        assert_eq!(
            serde_json::from_value::<NotifyEventInput>(with_json).unwrap(),
            with_opts
        );
    }

    #[test]
    fn notify_event_output_wire_encoding_variants() {
        let empty: NotifyEventOutput = serde_json::from_value(json!({})).unwrap();
        assert_eq!(empty, NotifyEventOutput { ci: None });
        assert_eq!(serde_json::to_value(&empty).unwrap(), json!({}));

        let pipelines_only_json = json!({
            "ci": {
                "pipelines": ["build", "test"],
            }
        });
        let pipelines_only: NotifyEventOutput =
            serde_json::from_value(pipelines_only_json.clone()).unwrap();
        assert_eq!(
            pipelines_only,
            NotifyEventOutput {
                ci: Some(NotifyEventCiOutput {
                    pipelines: vec!["build".to_owned(), "test".to_owned()],
                    message: None,
                }),
            }
        );
        assert_eq!(
            serde_json::to_value(&pipelines_only).unwrap(),
            pipelines_only_json
        );

        let message_only: NotifyEventOutput = serde_json::from_value(json!({
            "ci": {
                "message": "skipped via push option",
            }
        }))
        .unwrap();
        assert_eq!(
            message_only,
            NotifyEventOutput {
                ci: Some(NotifyEventCiOutput {
                    pipelines: Vec::new(),
                    message: Some("skipped via push option".to_owned()),
                }),
            }
        );
        assert_eq!(
            serde_json::to_value(&message_only).unwrap(),
            json!({
                "ci": {
                    "pipelines": [],
                    "message": "skipped via push option",
                }
            })
        );

        let full_json = json!({
            "ci": {
                "pipelines": ["deploy"],
                "message": "queued 1 pipeline",
            }
        });
        let full: NotifyEventOutput = serde_json::from_value(full_json.clone()).unwrap();
        assert_eq!(
            full,
            NotifyEventOutput {
                ci: Some(NotifyEventCiOutput {
                    pipelines: vec!["deploy".to_owned()],
                    message: Some("queued 1 pipeline".to_owned()),
                }),
            }
        );
        assert_eq!(serde_json::to_value(&full).unwrap(), full_json);
    }
}
