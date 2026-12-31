#![forbid(unsafe_code)]
//! Streaming Git packfile engine (SHA-1 & SHA-256), thin-pack repair, pkt-line
//! v0/v1/v2 wire codec, async coalesced pack reader, and partial clone
//! filtering.

pub mod builder;
pub mod compact;
pub mod delta;
mod emit;
pub mod error;
pub mod filter;
pub mod hash;
pub mod pack;
pub mod pack_stream;
pub mod pkt;
pub mod reader;
pub mod remote;
pub mod wire;

pub use builder::{BuiltPack, PackBuildRequest, build_pack};
pub use compact::{
    CompactedPack, CompactionPolicy, DEFAULT_INLINE_PACK_THRESHOLD_BYTES, DEFAULT_MAX_L0_BYTES,
    DEFAULT_MIN_L0_PACKS, DEFAULT_RETIRE_GRACE_SECS, compact_packs, should_compact,
};
pub use delta::apply_delta;
pub use error::GitError;
pub use filter::{FetchFilter, NormalizedFilter};
pub use hash::{PackHasher, try_compute_object_oid};
pub use pack::{
    IngestedPack, PACK_MAGIC, PACK_VERSION, ParsedTreeEntry, RawEntryKind, compress_entry,
    decode_entry_header, empty_pack, encode_entry_header, extract_commit_row, gunzip_bounded,
    inflate_bounded, ingest_pack, parse_tag_target, parse_tree_entries, verify_connectivity,
};
pub use pack_stream::{PackFeedStatus, PackStreamFramer};
pub use pkt::{
    DELIM_PKT, FLUSH_PKT, MAX_PKT_DATA, MAX_PKT_LEN, MAX_SIDEBAND_DATA, PktLine, RESPONSE_END_PKT,
    SidebandChannel, parse_hex_len, parse_pkt_lines, parse_sideband, push_hex_len, truncate_utf8,
    write_band_chunks, write_data, write_delim, write_flush, write_line_truncated, write_str,
};
pub use reader::{
    DEFAULT_COALESCE_GAP_BYTES, DEFAULT_MAX_COALESCE_SPAN_BYTES, PackObjectReader, coalesce_ranges,
    pack_object_key,
};
pub use remote::{
    RemoteDiscovery, RemoteProtocol, RemoteRef, discover_remote_refs, fetch_remote_pack,
};
pub use wire::{
    DEFAULT_AGENT, DeepenSpec, FetchNegotiation, FetchRequest, LsRefsRequest, MultiAckMode,
    ObjectInfoRequest, PackTransferOptions, ReceiveCommand, ReceivePackRequest, RefClassification,
    RefStatus, SideBandMode, UploadPackRequest, V1UploadCaps, V1UploadPackRequest,
    V2FetchResponseOpts, advertise_receive_pack, advertise_upload_pack_v1,
    advertise_upload_pack_v2, format_ls_refs_response, format_object_info_response,
    format_receive_pack_report, format_v1_upload_pack_acks_only, format_v1_upload_pack_response,
    format_v2_error, format_v2_fetch_acks_only, format_v2_fetch_response, is_protocol_v2,
    parse_receive_pack_request, parse_upload_pack_request,
};
