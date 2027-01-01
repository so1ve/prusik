//! Durable Object SQLite bridge (`JsSqlSession`) and JS safe-integer
//! boundary helpers connecting Cloudflare DO `SqlStorage` to `prusik-sqlite`.

use prusik_ports::PortError;
use prusik_sqlite::{MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT};

#[cfg(target_arch = "wasm32")]
pub use self::js::JsSqlSession;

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

#[cfg(target_arch = "wasm32")]
mod js {
    use prusik_ports::PortError;
    use prusik_sqlite::codec::decode_rows;
    use prusik_sqlite::{SqlParam, SqlRow, SqlSession, validate_sql_params};
    use wasm_bindgen::closure::ScopedClosure;
    use wasm_bindgen::prelude::wasm_bindgen;
    use wasm_bindgen::{JsCast, JsValue};

    use super::map_host_err;
    use crate::bridge::format_js_error;

    const TX_ROLLBACK_SENTINEL: &str = "__PRUSIK_TX_ROLLBACK__";

    #[wasm_bindgen]
    extern "C" {
        type JsSqlHostBinding;

        #[wasm_bindgen(method, structural, catch)]
        fn exec(this: &JsSqlHostBinding, sql: &str, params: &js_sys::Array) -> Result<(), JsValue>;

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

    /// Concrete [`SqlSession`] backed directly by a Durable Object `SqlHost`.
    pub struct JsSqlSession(JsSqlHostBinding);

    impl JsSqlSession {
        pub fn new(host: JsValue) -> Result<Self, String> {
            if !host.is_object() {
                return Err("SqlHost must be a non-null JavaScript object".to_owned());
            }

            Ok(Self(host.unchecked_into()))
        }
    }

    impl SqlSession for JsSqlSession {
        fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<(), PortError> {
            validate_sql_params(params)?;
            let js_params = encode_params(params);

            self.0
                .exec(sql, &js_params)
                .map_err(|err| map_host_err(format_js_error(&err)))
        }

        fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError> {
            validate_sql_params(params)?;
            let js_params = encode_params(params);
            let raw = self
                .0
                .query_raw(sql, &js_params)
                .map_err(|err| map_host_err(format_js_error(&err)))?;
            let arr = raw.dyn_into::<js_sys::Uint8Array>().map_err(|_| {
                PortError::Internal("SqlHost.queryRaw must return a Uint8Array".to_owned())
            })?;

            decode_rows(&arr.to_vec())
        }

        fn exec_batch(&self, sql: &str) -> Result<(), PortError> {
            self.0
                .exec_batch(sql)
                .map_err(|err| map_host_err(format_js_error(&err)))
        }

        fn transaction<T>(
            &self,
            f: impl FnOnce(&Self) -> Result<T, PortError>,
        ) -> Result<T, PortError> {
            let mut f = Some(f);
            let mut result: Option<Result<T, PortError>> = None;

            let mut closure_fn = || -> Result<(), JsValue> {
                let Some(func) = f.take() else {
                    return Err(JsValue::from_str(
                        "transaction callback invoked more than once",
                    ));
                };

                match func(self) {
                    Ok(val) => {
                        result = Some(Ok(val));
                        Ok(())
                    }
                    Err(port_err) => {
                        result = Some(Err(port_err));
                        Err(JsValue::from_str(TX_ROLLBACK_SENTINEL))
                    }
                }
            };

            let tx_res = {
                let cb = ScopedClosure::borrow_mut(&mut closure_fn);
                self.0.transaction_sync(&cb)
            };

            match tx_res {
                Ok(()) => result.unwrap_or_else(|| {
                    Err(PortError::Internal(
                        "SQL host transactionSync returned without executing callback".to_owned(),
                    ))
                }),
                Err(err) => {
                    let msg = format_js_error(&err);
                    if msg == TX_ROLLBACK_SENTINEL {
                        match result {
                            Some(Err(port_err)) => Err(port_err),
                            Some(Ok(_)) | None => Err(PortError::Internal(
                                "SQL host aborted transaction with rollback sentinel unexpectedly"
                                    .to_owned(),
                            )),
                        }
                    } else {
                        Err(map_host_err(msg))
                    }
                }
            }
        }
    }
}
