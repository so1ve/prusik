#![forbid(unsafe_code)]
//! Streaming Git packfile engine (SHA-1 & SHA-256), thin-pack repair, pkt-line
//! v0/v1/v2 wire codec, async coalesced pack reader, and partial clone
//! filtering.

mod builder;
mod bundle;
mod commit_cache;
mod compact;
mod delta;
mod emit;
mod error;
mod filter;
mod fsck;
mod hash;
mod object;
mod pack;
mod pack_format;
mod pack_stream;
mod pkt;
mod reader;
mod remote;
mod wire;

pub use builder::{BuiltPack, PackBuildRequest, build_pack};
pub use bundle::{bundle_object_key, encode_git_bundle};
pub use compact::{
    CompactedPack, CompactionPolicy, DEFAULT_INLINE_PACK_THRESHOLD_BYTES, DEFAULT_MAX_L0_BYTES,
    DEFAULT_MIN_L0_PACKS, DEFAULT_RETIRE_GRACE_SECS, compact_packs, should_compact,
};
pub use error::GitError;
pub use filter::FetchFilter;
pub use fsck::fsck_object;
pub use object::{ParsedTreeEntry, extract_commit_row, parse_tag_target, parse_tree_entries};
pub use pack::{IngestedPack, ingest_pack};
pub use pack_stream::{PackFeedStatus, PackStreamFramer};
pub use pkt::{
    DELIM_PKT, FLUSH_PKT, MAX_PKT_DATA, MAX_PKT_LEN, MAX_SIDEBAND_DATA, PktLine, RESPONSE_END_PKT,
    SidebandChannel, parse_hex_len, parse_pkt_lines, parse_sideband, push_hex_len, truncate_utf8,
    write_band_chunks, write_data, write_delim, write_flush, write_line_truncated, write_str,
};
pub use reader::{PackObjectReader, pack_object_key};
pub use remote::{
    GIT_PROTOCOL_HEADER, GIT_PROTOCOL_V2, RECEIVE_PACK_ADVERT_MIME, RECEIVE_PACK_REQUEST_MIME,
    RECEIVE_PACK_RESULT_MIME, RemoteDiscovery, RemoteProtocol, RemoteRef,
    UPLOAD_ARCHIVE_REQUEST_MIME, UPLOAD_ARCHIVE_RESULT_MIME, UPLOAD_PACK_ADVERT_MIME,
    UPLOAD_PACK_REQUEST_MIME, UPLOAD_PACK_RESULT_MIME, discover_remote_refs, fetch_remote_pack,
};
pub use wire::{
    BundleUriEntry, BundleUriRequest, DeepenSpec, FetchNegotiation, FetchRequest, LsRefsRequest,
    MultiAckMode, ObjectInfoRequest, PackTransferOptions, ReceiveCommand, ReceivePackRequest,
    RefClassification, RefStatus, SideBandMode, UploadPackRequest, V1UploadCaps,
    V1UploadPackRequest, V2FetchResponseOpts, advertise_receive_pack, advertise_upload_pack_v1,
    advertise_upload_pack_v2, format_bundle_uri_response, format_ls_refs_response,
    format_object_info_response, format_receive_pack_report, format_v1_upload_pack_acks_only,
    format_v1_upload_pack_response, format_v2_error, format_v2_fetch_acks_only,
    format_v2_fetch_response, gunzip_bounded, is_protocol_v2, parse_receive_pack_request,
    parse_upload_pack_request,
};
