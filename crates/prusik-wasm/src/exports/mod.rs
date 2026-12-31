//! `wasm-bindgen` FFI helpers, TypeScript custom boundary types, and exported
//! Worker / Durable Object entrypoints.

pub mod durable_object;
pub mod worker;

use std::fmt::Display;

use prusik_ports::PortError;
use prusik_types::UnixSeconds;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::do_bridge::{JsSqlHost, js_f64_to_i64, js_f64_to_u64, safe_i64_to_f64, safe_u64_to_f64};

#[wasm_bindgen(typescript_custom_section)]
const TS_CUSTOM_TYPES: &str = r#"
export interface SqlHost {
    exec(sql: string, params: unknown[]): void;
    queryRaw(sql: string, params: unknown[]): Uint8Array;
    execBatch(sql: string): void;
    transactionSync(cb: () => void): void;
}

export interface HostBridge {
    r2Head(key: string): Promise<string | null>;
    r2Get(key: string): Promise<Uint8Array | null>;
    r2GetRange(key: string, start: number, end: number): Promise<Uint8Array>;
    r2Put(key: string, body: Uint8Array, optsJson: string): Promise<void>;
    r2DeleteBatch(keysJson: string): Promise<void>;
    r2List(prefix: string, cursor: string | null, limit: number): Promise<string>;
    r2Presign(reqJson: string): Promise<string | null>;
    repoRpc(repoDid: string, method: string, payloadJson: string): Promise<string>;
    registryRpc(method: string, payloadJson: string): Promise<string>;
    firehoseRpc(method: string, payloadJson: string): Promise<string>;
    computeRpc?(endpointPath: string, shardKey: string, payloadJson: string): Promise<string>;
    enqueueNotifyRetry?(jobJson: string): Promise<void>;
    httpFetch(
        reqJson: string,
        body: Uint8Array,
    ): Promise<{ status: number; headersJson: string; body: Uint8Array }>;
}

export interface R2StreamSpec {
    key: string;
    offset?: number;
    length?: number;
}

export interface GitPackStreamSpec {
    key: string;
    prefix: Uint8Array;
    maxChunkBytes: number;
    trailer: Uint8Array;
}

export interface ComputePostPlan {
    endpoint: string;
    repoDid: string;
    snapshotKey: string;
    headers: [string, string][];
}

export interface ComputeStreamPost extends ComputePostPlan {
    body: Uint8Array;
}

export interface WasmHttpResponse {
    status: number;
    headers: [string, string][];
    body: Uint8Array;
    r2Stream?: R2StreamSpec;
    computeStream?: ComputeStreamPost;
    gitPackStream?: GitPackStreamSpec;
}

export interface ParsedKnotSettings {
    configJson: string;
    computeOffloadThresholdBytes: number;
}

export type HttpRouteKind = "frontend" | "backend" | "subscribe_repos";

export interface HttpRouteClass {
    kind: HttpRouteKind;
    isLargeBody: boolean;
    isReceivePack: boolean;
}

export interface MaintenanceTickOutcomeDto {
    outbox_flushed: number;
    compaction_ran: boolean;
    retired_packs_deleted: number;
    lfs_unverified_deleted: number;
    lfs_unreferenced_deleted: number;
    mirror_synced: boolean;
    next_due_at: number | null;
}

export type PrepareStreamingResult =
    | { ok: true; plan: ComputePostPlan }
    | { ok: false; response: WasmHttpResponse };

export interface FailedImportInfo {
    repoDid: string;
    sourceUrl: string;
    message?: string;
}

export interface RepoRpcOutcome {
    envelopeJson: string;
    nextAlarmAtSecs?: number;
    clearAlarm: boolean;
    mutatedGit: boolean;
    failedImport?: FailedImportInfo;
    unexpectedError?: string;
}

export interface RegistryRpcOutcome {
    envelopeJson: string;
    unexpectedError?: string;
}

export type StagedRepoRpcPlan =
    | { kind: "direct" }
    | { kind: "snapshot"; snapshotKey: string; includeCommits: boolean }
    | { kind: "staged"; indexKey: string }
    | { kind: "error"; envelopeJson: string; unexpectedError?: string };

export interface SnapshotPage {
    ndjson: string;
    lastRowid: number;
    count: number;
}

export interface FirehoseRpcOutcome {
    envelopeJson: string;
    broadcastSeq?: number;
    broadcastFrame?: Uint8Array;
    unexpectedError?: string;
}

export type FirehoseReplayPlan =
    | { kind: "live"; latestSeq: number }
    | { kind: "future_cursor"; latestSeq: number; errorFrame: Uint8Array }
    | { kind: "replay"; afterSeq: number; infoFrame?: Uint8Array; truncated: boolean; maxFrames: number };

export interface FirehoseReplayFrame {
    seq: number;
    frameBytes: Uint8Array;
}
"#;

fn js_err(err: impl Display) -> JsValue {
    js_sys::Error::new(&err.to_string()).into()
}

/// Converts a [`PortError`] into a JS `Error` carrying its canonical JSON DTO
/// on `.portErrorJson` so Durable Object boundaries preserve structured error
/// codes (`not_found`, `corrupt`, `cas_conflict`, etc.) across WASM throws.
fn js_port_err(err: &PortError) -> JsValue {
    let js_error = js_sys::Error::new(&err.to_string());
    if let Ok(dto_json) = serde_json::to_string(err) {
        let _ = js_sys::Reflect::set(
            &js_error,
            &JsValue::from_str("portErrorJson"),
            &JsValue::from_str(&dto_json),
        );
    }

    js_error.into()
}

fn js_i64(value: f64, label: &str) -> Result<i64, JsValue> {
    js_f64_to_i64(value, label).map_err(js_err)
}

fn js_u64(value: f64, label: &str) -> Result<u64, JsValue> {
    js_f64_to_u64(value, label).map_err(js_err)
}

fn js_unix_secs(value: f64, label: &str) -> Result<UnixSeconds, JsValue> {
    js_i64(value, label).map(UnixSeconds::new)
}

fn f64_from_i64(value: i64, label: &str) -> Result<f64, JsValue> {
    safe_i64_to_f64(value, label).map_err(js_err)
}

fn f64_from_u64(value: u64, label: &str) -> Result<f64, JsValue> {
    safe_u64_to_f64(value, label).map_err(js_err)
}

fn js_sql_host(sql_host: JsValue) -> Result<JsSqlHost, JsValue> {
    JsSqlHost::new(sql_host).map_err(js_err)
}

/// Fluent fallible builder for JS plain objects returned across `wasm-bindgen`.
struct JsObj(js_sys::Object);

impl JsObj {
    fn new() -> Self {
        Self(js_sys::Object::new())
    }

    fn set(self, key: &str, value: impl Into<JsValue>) -> Result<Self, JsValue> {
        js_sys::Reflect::set(&self.0, &JsValue::from_str(key), &value.into())?;
        Ok(self)
    }

    fn set_opt(self, key: &str, value: Option<impl Into<JsValue>>) -> Result<Self, JsValue> {
        if let Some(v) = value {
            self.set(key, v)
        } else {
            Ok(self)
        }
    }

    fn into_js(self) -> JsValue {
        self.0.into()
    }
}
