//! [`ObjectStore`] implementation for [`BridgePorts`] over `HostBridge::r2_*`.

use std::ops::Range;

use bytes::Bytes;
use prusik_ports::{
    BoxFuture, ByteStream, ListPage, ObjectMeta, ObjectStore, PortError, PresignRequest,
    PresignedUrl, PutOptions,
};

use super::BridgePorts;

impl ObjectStore for BridgePorts {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        Box::pin(async move {
            let Some(json) = self.bridge.r2_head(key).await? else {
                return Ok(None);
            };
            let meta: ObjectMeta = serde_json::from_str(&json)
                .map_err(|err| PortError::Corrupt(format!("invalid ObjectMeta JSON: {err}")))?;

            Ok(Some(meta))
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move { self.bridge.r2_get(key).await })
    }

    fn get_stream<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        Box::pin(async move {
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
            if range.start > range.end {
                return Err(PortError::InvalidInput(format!(
                    "invalid byte range {}..{}",
                    range.start, range.end
                )));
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
