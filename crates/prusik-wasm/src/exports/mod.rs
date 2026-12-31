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
    computeRpc?(method: string, payloadJson: string): Promise<string>;
    enqueueNotifyRetry?(jobJson: string): Promise<void>;
    httpFetch(
        reqJson: string,
        body: Uint8Array,
    ): Promise<{ status: number; headersJson: string; body: Uint8Array }>;
}

export interface WasmHttpResponse {
    status: number;
    headersJson: string;
    body: Uint8Array;
    r2StreamJson?: string;
    computeStreamJson?: string;
    gitPackStreamJson?: string;
}

export type RawPrepareStreamingResult =
    | { ok: true; planJson: string }
    | { ok: false; response: WasmHttpResponse };

export interface RepoRpcOutcome {
    envelopeJson: string;
    nextAlarmAtSecs?: number;
    clearAlarm: boolean;
    failedImportJson?: string;
}

export interface SnapshotPage {
    ndjson: string;
    lastRowid: number;
    count: number;
}

export interface FirehoseDeliverOutcome {
    seq: number;
    isNew: boolean;
    frameBytes: Uint8Array;
}

export interface FirehoseRpcOutcome {
    envelopeJson: string;
    broadcastSeq?: number;
    broadcastFrame?: Uint8Array;
}

export type FirehoseReplayPlan =
    | { kind: "live"; latestSeq: number }
    | { kind: "future_cursor"; latestSeq: number; errorFrame: Uint8Array }
    | { kind: "replay"; afterSeq: number; infoFrame?: Uint8Array; truncated: boolean };

export interface FirehoseReplayFrame {
    seq: number;
    frameBytes: Uint8Array;
}
"#;

pub fn js_err(err: impl Display) -> JsValue {
    js_sys::Error::new(&err.to_string()).into()
}

/// Converts a [`PortError`] into a JS `Error` carrying its canonical JSON DTO
/// on `.portErrorJson` so Durable Object boundaries preserve structured error
/// codes (`not_found`, `corrupt`, `cas_conflict`, etc.) across WASM throws.
pub fn js_port_err(err: &PortError) -> JsValue {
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

pub fn js_i64(value: f64, label: &str) -> Result<i64, JsValue> {
    js_f64_to_i64(value, label).map_err(js_err)
}

pub fn js_u64(value: f64, label: &str) -> Result<u64, JsValue> {
    js_f64_to_u64(value, label).map_err(js_err)
}

pub fn js_unix_secs(value: f64, label: &str) -> Result<UnixSeconds, JsValue> {
    js_i64(value, label).map(UnixSeconds::new)
}

pub fn f64_from_i64(value: i64, label: &str) -> Result<f64, JsValue> {
    safe_i64_to_f64(value, label).map_err(js_err)
}

pub fn f64_from_u64(value: u64, label: &str) -> Result<f64, JsValue> {
    safe_u64_to_f64(value, label).map_err(js_err)
}

pub fn js_sql_host(sql_host: JsValue) -> Result<JsSqlHost, JsValue> {
    JsSqlHost::new(sql_host).map_err(js_err)
}

/// Fluent fallible builder for JS plain objects returned across `wasm-bindgen`.
pub struct JsObj(js_sys::Object);

impl JsObj {
    pub fn new() -> Self {
        Self(js_sys::Object::new())
    }

    pub fn set(self, key: &str, value: impl Into<JsValue>) -> Result<Self, JsValue> {
        js_sys::Reflect::set(&self.0, &JsValue::from_str(key), &value.into())?;
        Ok(self)
    }

    pub fn set_opt(self, key: &str, value: Option<impl Into<JsValue>>) -> Result<Self, JsValue> {
        if let Some(v) = value {
            self.set(key, v)
        } else {
            Ok(self)
        }
    }

    pub fn into_js(self) -> JsValue {
        self.0.into()
    }
}
