//! [`ObjectStore`] adapter with optional zero-copy R2 stream deferral.

use std::ops::Range;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_ports::{
    BoxFuture, ByteStream, ListPage, ObjectMeta, ObjectStore, PortError, PresignRequest,
    PresignedUrl, PutOptions,
};

use crate::bridge::HostBridge;
use crate::dto::R2StreamSpec;

/// Maximum bytes read into WASM memory for ATProto blob MIME sniffing when
/// deferring the full download to Cloudflare R2 streaming.
const BLOB_SNIFF_BYTES: u64 = 512;

/// Controls whether a read-only R2 download route defers its response body to
/// zero-copy Worker streaming (`r2StreamJson`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDeferralMode {
    None,
    AtprotoBlob,
    LfsObject,
}

/// Recorded zero-copy R2 stream target captured during a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredR2Stream {
    pub spec: R2StreamSpec,
    /// When set (ATProto `sync.getBlob`), overrides the `Content-Length` header
    /// computed from the 512-byte sniff buffer with the true object byte size.
    pub override_content_length: Option<u64>,
}

#[derive(Default)]
struct StreamDeferralState {
    last_head: Option<(String, u64)>,
    deferred: Option<DeferredR2Stream>,
}

/// [`ObjectStore`] adapter delegating to `HostBridge::r2_*`, with optional
/// zero-copy R2 stream deferral for blob & LFS downloads.
pub struct BridgeObjectStore<B> {
    bridge: Arc<B>,
    deferral_mode: StreamDeferralMode,
    state: Mutex<StreamDeferralState>,
}

impl<B: HostBridge> BridgeObjectStore<B> {
    pub fn new(bridge: Arc<B>, deferral_mode: StreamDeferralMode) -> Self {
        Self {
            bridge,
            deferral_mode,
            state: Mutex::new(StreamDeferralState::default()),
        }
    }

    pub fn take_deferred_stream(&self) -> Option<DeferredR2Stream> {
        self.state.lock().unwrap().deferred.take()
    }

    fn record_head(&self, key: &str, size: u64) {
        self.state.lock().unwrap().last_head = Some((key.to_owned(), size));
    }

    fn cached_head_size(&self, key: &str) -> Option<u64> {
        let guard = self.state.lock().unwrap();
        match &guard.last_head {
            Some((k, size)) if k == key => Some(*size),
            _ => None,
        }
    }

    fn record_deferred(&self, deferred: DeferredR2Stream) {
        self.state.lock().unwrap().deferred = Some(deferred);
    }
}

impl<B: HostBridge> ObjectStore for BridgeObjectStore<B> {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        Box::pin(async move {
            let Some(json) = self.bridge.r2_head(key).await? else {
                return Ok(None);
            };
            let meta: ObjectMeta = serde_json::from_str(&json)
                .map_err(|err| PortError::Corrupt(format!("invalid ObjectMeta JSON: {err}")))?;
            if self.deferral_mode == StreamDeferralMode::LfsObject && key.starts_with("lfs/") {
                self.record_head(key, meta.size);
            }

            Ok(Some(meta))
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            if self.deferral_mode == StreamDeferralMode::AtprotoBlob && key.starts_with("blobs/") {
                let Some(meta) = self.head(key).await? else {
                    return Ok(None);
                };
                if meta.size == 0 {
                    return Ok(Some(Bytes::new()));
                }
                let sniff_len = meta.size.min(BLOB_SNIFF_BYTES);
                let prefix = self.bridge.r2_get_range(key, 0, sniff_len).await?;
                self.record_deferred(DeferredR2Stream {
                    spec: R2StreamSpec {
                        key: key.to_owned(),
                        offset: None,
                        length: None,
                    },
                    override_content_length: Some(meta.size),
                });

                return Ok(Some(prefix));
            }

            self.bridge.r2_get(key).await
        })
    }

    fn get_stream<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        Box::pin(async move {
            if self.deferral_mode == StreamDeferralMode::LfsObject && key.starts_with("lfs/") {
                let size = match self.cached_head_size(key) {
                    Some(sz) => sz,
                    None => match self.head(key).await? {
                        Some(meta) => meta.size,
                        None => return Ok(None),
                    },
                };
                if size > 0 {
                    self.record_deferred(DeferredR2Stream {
                        spec: R2StreamSpec {
                            key: key.to_owned(),
                            offset: None,
                            length: None,
                        },
                        override_content_length: None,
                    });
                }
                let empty: ByteStream = Box::pin(futures::stream::empty());

                return Ok(Some(empty));
            }
            let Some(bytes) = self.get(key).await? else {
                return Ok(None);
            };
            let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(bytes) }));

            Ok(Some(stream))
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        Box::pin(async move {
            if range.end <= range.start {
                return Ok(Bytes::new());
            }
            if self.deferral_mode == StreamDeferralMode::LfsObject && key.starts_with("lfs/") {
                self.record_deferred(DeferredR2Stream {
                    spec: R2StreamSpec {
                        key: key.to_owned(),
                        offset: Some(range.start),
                        length: Some(range.end - range.start),
                    },
                    override_content_length: None,
                });

                return Ok(Bytes::new());
            }

            self.bridge.r2_get_range(key, range.start, range.end).await
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let opts_json = serde_json::to_string(&opts)
                .map_err(|err| PortError::Internal(format!("serialize PutOptions: {err}")))?;

            self.bridge.r2_put(key, body, opts_json).await
        })
    }

    fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            if keys.is_empty() {
                return Ok(());
            }
            let keys_json = serde_json::to_string(keys)
                .map_err(|err| PortError::Internal(format!("serialize delete keys: {err}")))?;

            self.bridge.r2_delete_batch(keys_json).await
        })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>> {
        Box::pin(async move {
            let json = self.bridge.r2_list(prefix, cursor, limit).await?;

            serde_json::from_str(&json)
                .map_err(|err| PortError::Corrupt(format!("invalid ListPage JSON: {err}")))
        })
    }

    fn presign<'a>(
        &'a self,
        req: PresignRequest,
    ) -> BoxFuture<'a, Result<Option<PresignedUrl>, PortError>> {
        Box::pin(async move {
            let req_json = serde_json::to_string(&req)
                .map_err(|err| PortError::Internal(format!("serialize PresignRequest: {err}")))?;
            let Some(json) = self.bridge.r2_presign(req_json).await? else {
                return Ok(None);
            };
            let presigned: PresignedUrl = serde_json::from_str(&json)
                .map_err(|err| PortError::Corrupt(format!("invalid PresignedUrl JSON: {err}")))?;

            Ok(Some(presigned))
        })
    }
}
