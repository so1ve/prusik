#![forbid(unsafe_code)]
//! Git LFS Batch API v1 and direct object transfer handling over
//! [`prusik_ports::ObjectStore`].
//!
//! Supports direct presigned R2/S3 uploads and downloads when the backing
//! [`ObjectStore`] provides presigned URLs, and falls back cleanly to
//! knot-hosted `/{repo_path}/info/lfs/objects/{oid}` endpoints with proper
//! `authenticated` semantics, ETag/Range downloads, and streaming SHA-256
//! upload verification. Compiles cleanly on both native targets and
//! `wasm32-unknown-unknown`.

pub mod batch;
pub mod transfer;
pub mod types;

pub use batch::{
    LfsConfig, handle_batch, object_href, parse_batch_request, plan_batch, validate_batch_request,
};
pub use prusik_ports::http_preconditions::{
    ByteRange, RangeError, etag_matches, if_range_allows, parse_single_byte_range,
};
pub use transfer::{
    LfsGetBody, LfsGetResponse, LfsPutOutcome, get_object, parse_content_length, put_object,
};
pub use types::{
    BASIC_TRANSFER, BATCH_MEDIA_TYPE, BatchAction, BatchActions, BatchObject, BatchObjectError,
    BatchOperation, BatchRef, BatchRequest, BatchResponse, BatchResponseObject,
    DEFAULT_MAX_OBJECT_BYTES, DEFAULT_PRESIGN_EXPIRES_SECS, HASH_ALGO_SHA256, HashAlgo,
    IMMUTABLE_CACHE_CONTROL, LfsError, LfsOid, MAX_BATCH_BODY_BYTES, MAX_BATCH_OBJECTS,
    PRIVATE_CACHE_CONTROL, TransferAdapter, lfs_object_key,
};
