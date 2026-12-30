//! [`ObjectStore`] implementation for [`BridgePorts`] over `HostBridge::r2_*`.

use std::ops::Range;

use bytes::Bytes;
use prusik_ports::{
    ListPage, ObjectMeta, ObjectStore, PortError, PresignRequest, PresignedUrl, PutOptions,
    portable_async_trait,
};

use super::BridgePorts;

#[portable_async_trait]
impl ObjectStore for BridgePorts {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, PortError> {
        let Some(json) = self.bridge.r2_head(key).await? else {
            return Ok(None);
        };
        let meta: ObjectMeta = serde_json::from_str(&json)
            .map_err(|err| PortError::Corrupt(format!("invalid ObjectMeta JSON: {err}")))?;

        Ok(Some(meta))
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, PortError> {
        self.bridge.r2_get(key).await
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, PortError> {
        if range.start > range.end {
            return Err(PortError::InvalidInput(format!(
                "invalid byte range {}..{}",
                range.start, range.end
            )));
        }

        self.bridge.r2_get_range(key, range.start, range.end).await
    }

    async fn put(&self, key: &str, body: Bytes, opts: PutOptions) -> Result<(), PortError> {
        let opts_json = serde_json::to_string(&opts)
            .map_err(|err| PortError::Internal(format!("serialize PutOptions: {err}")))?;

        self.bridge.r2_put(key, body, opts_json).await
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<(), PortError> {
        if keys.is_empty() {
            return Ok(());
        }
        let keys_json = serde_json::to_string(keys)
            .map_err(|err| PortError::Internal(format!("serialize delete keys: {err}")))?;

        self.bridge.r2_delete_batch(keys_json).await
    }

    async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ListPage, PortError> {
        let json = self.bridge.r2_list(prefix, cursor, limit).await?;

        serde_json::from_str(&json)
            .map_err(|err| PortError::Corrupt(format!("invalid ListPage JSON: {err}")))
    }

    async fn presign(&self, req: PresignRequest) -> Result<Option<PresignedUrl>, PortError> {
        let req_json = serde_json::to_string(&req)
            .map_err(|err| PortError::Internal(format!("serialize PresignRequest: {err}")))?;
        let Some(json) = self.bridge.r2_presign(req_json).await? else {
            return Ok(None);
        };
        let presigned: PresignedUrl = serde_json::from_str(&json)
            .map_err(|err| PortError::Corrupt(format!("invalid PresignedUrl JSON: {err}")))?;

        Ok(Some(presigned))
    }
}
