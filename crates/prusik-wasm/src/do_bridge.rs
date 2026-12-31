//! Portable Durable Object SQLite bridge (`SqlHostBridge` + `HostSqlSession`)
//! and `wasm32` JavaScript adapter (`JsSqlHost`) connecting Cloudflare Durable
//! Object `SqlStorage` to `prusik-sqlite`.

use prusik_ports::PortError;
use prusik_sqlite::codec::decode_rows;
use prusik_sqlite::firehose::{self, DeliveredFrame};
use prusik_sqlite::repo::rpc::preflight_staged_push;
use prusik_sqlite::repo::schema::{init_staged_index_tables, migrate_repo};
use prusik_sqlite::rpc_util::encode_result;
use prusik_sqlite::{
    MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, SqlParam, SqlRow, SqlSession, validate_sql_params,
};
use prusik_types::{RepoDid, Tid};

#[cfg(target_arch = "wasm32")]
pub use self::js::JsSqlHost;

/// Sentinel error message returned from a [`SqlHostBridge::transaction_sync`]
/// callback to trigger a SQLite rollback when the Rust transaction closure
/// returned `Err(PortError)`.
pub const TX_ROLLBACK_SENTINEL: &str = "__PRUSIK_TX_ROLLBACK__";

/// Low-level synchronous SQLite host bridge implemented by [`JsSqlHost`] on
/// `wasm32` and by in-memory mocks in native unit tests.
pub trait SqlHostBridge {
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<usize, String>;
    fn query_raw(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<u8>, String>;
    fn exec_batch(&self, sql: &str) -> Result<(), String>;
    fn transaction_sync(&self, f: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String>;
}

/// Validates that a JS `number` (`f64`) is a finite exact integer within
/// `[MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT]`.
pub fn js_f64_to_i64(value: f64, label: &str) -> Result<i64, String> {
    if !value.is_finite()
        || value.fract() != 0.0
        || value < MIN_PORTABLE_SQL_INT as f64
        || value > MAX_PORTABLE_SQL_INT as f64
    {
        return Err(format!(
            "{label} must be a finite safe integer, got {value}"
        ));
    }

    Ok(value as i64)
}

/// Validates that a JS `number` (`f64`) is a non-negative finite exact integer
/// within `[0, MAX_PORTABLE_SQL_INT]`.
pub fn js_f64_to_u64(value: f64, label: &str) -> Result<u64, String> {
    if !value.is_finite()
        || value.fract() != 0.0
        || value < 0.0
        || value > MAX_PORTABLE_SQL_INT as f64
    {
        return Err(format!(
            "{label} must be a non-negative finite safe integer, got {value}"
        ));
    }

    Ok(value as u64)
}

/// Converts a Rust `i64` to a JS `number` (`f64`) after checking safe integer
/// bounds.
pub fn safe_i64_to_f64(value: i64, label: &str) -> Result<f64, String> {
    if !(MIN_PORTABLE_SQL_INT..=MAX_PORTABLE_SQL_INT).contains(&value) {
        return Err(format!(
            "{label} value {value} exceeds JS safe integer range"
        ));
    }

    Ok(value as f64)
}

/// Converts a Rust `u64` to a JS `number` (`f64`) after checking safe integer
/// bounds.
pub fn safe_u64_to_f64(value: u64, label: &str) -> Result<f64, String> {
    if value > MAX_PORTABLE_SQL_INT as u64 {
        return Err(format!(
            "{label} value {value} exceeds JS safe integer range"
        ));
    }

    Ok(value as f64)
}

/// Maps a raw SQL host error message into the corresponding [`PortError`].
pub fn map_host_err(err: String) -> PortError {
    if err.contains("UNIQUE constraint failed") || err.contains("PRIMARY KEY constraint failed") {
        PortError::AlreadyExists(err)
    } else {
        PortError::Internal(err)
    }
}

/// [`SqlSession`] implementation backed by any [`SqlHostBridge`].
pub struct HostSqlSession<'a, H: SqlHostBridge + ?Sized>(&'a H);

impl<'a, H: SqlHostBridge + ?Sized> HostSqlSession<'a, H> {
    pub const fn new(host: &'a H) -> Self {
        Self(host)
    }
}

impl<H: SqlHostBridge + ?Sized> SqlSession for HostSqlSession<'_, H> {
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<usize, PortError> {
        validate_sql_params(params)?;
        self.0.exec(sql, params).map_err(map_host_err)
    }

    fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError> {
        validate_sql_params(params)?;
        let raw = self.0.query_raw(sql, params).map_err(map_host_err)?;

        decode_rows(&raw)
    }

    fn exec_batch(&self, sql: &str) -> Result<(), PortError> {
        self.0.exec_batch(sql).map_err(map_host_err)
    }

    fn transaction<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        let mut f = Some(f);
        let mut result: Option<Result<T, PortError>> = None;
        let mut cb = || -> Result<(), String> {
            let Some(func) = f.take() else {
                return Err("transaction callback invoked more than once".to_owned());
            };
            match func(self) {
                Ok(val) => {
                    result = Some(Ok(val));
                    Ok(())
                }
                Err(port_err) => {
                    result = Some(Err(port_err));
                    Err(TX_ROLLBACK_SENTINEL.to_owned())
                }
            }
        };

        match self.0.transaction_sync(&mut cb) {
            Ok(()) => result.unwrap_or_else(|| {
                Err(PortError::Internal(
                    "SQL host transactionSync returned without executing callback".to_owned(),
                ))
            }),
            Err(err) if err == TX_ROLLBACK_SENTINEL => match result {
                Some(Err(port_err)) => Err(port_err),
                Some(Ok(_)) | None => Err(PortError::Internal(
                    "SQL host aborted transaction with rollback sentinel unexpectedly".to_owned(),
                )),
            },
            Err(err) => Err(map_host_err(err)),
        }
    }
}

/// Runs repository schema migrations and initializes/cleans transient staged
/// pack index tables.
pub fn migrate_repo_bridge<H: SqlHostBridge + ?Sized>(
    host: &H,
    now_secs: i64,
) -> Result<(), PortError> {
    let session = HostSqlSession::new(host);
    migrate_repo(&session, now_secs)?;
    init_staged_index_tables(&session)
}

/// Validates a staged `commitPush` payload before streaming its out-of-band
/// pack index from object storage, returning a JSON-encoded `RpcEnvelope`
/// (`{"ok":"<pack_id>"}` or `{"err":...}`).
pub fn repo_preflight_push_bridge<H: SqlHostBridge + ?Sized>(
    host: &H,
    payload_json: &str,
) -> String {
    let session = HostSqlSession::new(host);
    encode_result(&preflight_staged_push(&session, payload_json))
}

/// Idempotently sequences, stamps, stores, and retains a public firehose frame.
pub fn firehose_deliver_bridge<H: SqlHostBridge + ?Sized>(
    host: &H,
    repo_did: &str,
    rev: &str,
    frame_bytes: &[u8],
    now_secs: i64,
) -> Result<DeliveredFrame, PortError> {
    let did = RepoDid::new(repo_did)
        .map_err(|err| PortError::InvalidInput(format!("invalid repo_did: {err}")))?;
    let tid =
        Tid::new(rev).map_err(|err| PortError::InvalidInput(format!("invalid rev: {err}")))?;
    let session = HostSqlSession::new(host);

    firehose::deliver_public_frame(&session, &did, &tid, frame_bytes, now_secs)
}

#[cfg(target_arch = "wasm32")]
mod js {
    use prusik_sqlite::{MAX_PORTABLE_SQL_INT, SqlParam};
    use wasm_bindgen::closure::ScopedClosure;
    use wasm_bindgen::prelude::wasm_bindgen;
    use wasm_bindgen::{JsCast, JsValue};

    use super::SqlHostBridge;

    #[wasm_bindgen]
    extern "C" {
        type JsSqlHostBinding;

        #[wasm_bindgen(method, structural, catch)]
        fn exec(
            this: &JsSqlHostBinding,
            sql: &str,
            params: &js_sys::Array,
        ) -> Result<JsValue, JsValue>;

        #[wasm_bindgen(method, structural, catch, js_name = "queryRaw")]
        fn query_raw(
            this: &JsSqlHostBinding,
            sql: &str,
            params: &js_sys::Array,
        ) -> Result<JsValue, JsValue>;

        #[wasm_bindgen(method, structural, catch, js_name = "execBatch")]
        fn exec_batch(this: &JsSqlHostBinding, sql: &str) -> Result<(), JsValue>;

        #[wasm_bindgen(method, structural, catch, js_name = "transactionSync")]
        fn transaction_sync(
            this: &JsSqlHostBinding,
            cb: &ScopedClosure<dyn FnMut() -> Result<(), JsValue>>,
        ) -> Result<(), JsValue>;

        #[wasm_bindgen(catch, js_name = "String")]
        fn js_stringify(val: &JsValue) -> Result<String, JsValue>;
    }

    fn format_js_error(val: &JsValue) -> String {
        if let Some(err) = val.dyn_ref::<js_sys::Error>() {
            let msg: String = err.message().into();
            if !msg.is_empty() {
                return msg;
            }
            return err.to_string().into();
        }
        if let Some(s) = val.as_string() {
            return s;
        }
        if val.is_object()
            && let Ok(msg) = js_sys::Reflect::get(val, &JsValue::from_str("message"))
            && let Some(s) = msg.as_string()
            && !s.is_empty()
        {
            return s;
        }

        js_stringify(val).unwrap_or_else(|_| format!("{val:?}"))
    }

    fn encode_params(params: &[SqlParam<'_>]) -> js_sys::Array {
        let arr = js_sys::Array::new_with_length(params.len() as u32);
        for (idx, param) in params.iter().enumerate() {
            let js_val = match *param {
                SqlParam::Null => JsValue::NULL,
                SqlParam::Int(n) => JsValue::from_f64(n as f64),
                SqlParam::Text(s) => JsValue::from_str(s),
                SqlParam::Blob(b) => js_sys::Uint8Array::from(b).into(),
            };
            arr.set(idx as u32, js_val);
        }

        arr
    }

    /// JavaScript-backed [`SqlHostBridge`] wrapping a Durable Object SQL host
    /// object exposing `exec`, `queryRaw`, `execBatch`, and `transactionSync`.
    pub struct JsSqlHost {
        host: JsSqlHostBinding,
    }

    impl JsSqlHost {
        pub fn new(host: JsValue) -> Result<Self, String> {
            if !host.is_object() {
                return Err("SqlHost must be a non-null JavaScript object".to_owned());
            }

            Ok(Self {
                host: host.unchecked_into(),
            })
        }
    }

    impl SqlHostBridge for JsSqlHost {
        fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<usize, String> {
            let js_params = encode_params(params);
            let raw = self
                .host
                .exec(sql, &js_params)
                .map_err(|err| format_js_error(&err))?;
            let count = raw
                .as_f64()
                .ok_or_else(|| "SqlHost.exec must return a number".to_owned())?;
            if !count.is_finite()
                || count.fract() != 0.0
                || count < 0.0
                || count > MAX_PORTABLE_SQL_INT as f64
            {
                return Err(format!("SqlHost.exec returned invalid row count: {count}"));
            }

            Ok(count as usize)
        }

        fn query_raw(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<u8>, String> {
            let js_params = encode_params(params);
            let raw = self
                .host
                .query_raw(sql, &js_params)
                .map_err(|err| format_js_error(&err))?;
            let arr = raw
                .dyn_into::<js_sys::Uint8Array>()
                .map_err(|_| "SqlHost.queryRaw must return a Uint8Array".to_owned())?;

            Ok(arr.to_vec())
        }

        fn exec_batch(&self, sql: &str) -> Result<(), String> {
            self.host
                .exec_batch(sql)
                .map_err(|err| format_js_error(&err))
        }

        fn transaction_sync(
            &self,
            f: &mut dyn FnMut() -> Result<(), String>,
        ) -> Result<(), String> {
            let mut closure_fn =
                || -> Result<(), JsValue> { f().map_err(|msg| JsValue::from_str(&msg)) };
            let cb = ScopedClosure::borrow_mut(&mut closure_fn);

            self.host
                .transaction_sync(&cb)
                .map_err(|err| format_js_error(&err))
        }
    }
}
