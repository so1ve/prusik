#![forbid(unsafe_code)]
//! Streaming Git packfile engine (SHA-1 & SHA-256), thin-pack repair, pkt-line
//! v0/v1/v2 wire codec, async coalesced pack reader, and partial clone
//! filtering.

pub mod builder;
pub mod compact;
pub mod delta;
pub mod error;
pub mod filter;
pub mod graph;
pub mod hash;
pub mod pack;
pub mod pkt;
pub mod reader;
pub mod remote;
pub mod wire;

pub use builder::{BuiltPack, PackBuildRequest, build_pack, write_pack_from_objects};
pub use compact::{
    CompactedPack, CompactionPolicy, DEFAULT_MAX_L0_BYTES, DEFAULT_MIN_L0_PACKS,
    DEFAULT_RETIRE_GRACE_SECS, compact_packs, should_compact,
};
pub use delta::{apply_delta, encode_copy_insert_delta};
pub use error::GitError;
pub use filter::{FetchFilter, NormalizedFilter};
pub use graph::{ancestry_reaches, ancestry_reaches_with_reader};
pub use hash::{PackHasher, try_compute_object_oid};
pub use pack::{
    IngestedPack, PACK_MAGIC, PACK_VERSION, RawEntryKind, UnpackedObject, compress_entry,
    decode_entry_header, empty_pack, encode_entry_header, encode_ofs_delta_offset,
    extract_commit_row, gunzip_bounded, inflate_bounded, ingest_pack, unpack_pack,
    verify_connectivity,
};
pub use pkt::{
    DELIM_PKT, FLUSH_PKT, MAX_PKT_DATA, MAX_PKT_LEN, MAX_SIDEBAND_DATA, PktLine, RESPONSE_END_PKT,
    SidebandChannel, parse_pkt_lines, parse_sideband, truncate_utf8, write_band, write_band_chunks,
    write_data, write_delim, write_flush, write_line_truncated, write_response_end, write_str,
};
pub use reader::{
    DEFAULT_COALESCE_GAP_BYTES, DEFAULT_MAX_COALESCE_SPAN_BYTES, PackObjectReader, coalesce_ranges,
    pack_object_key,
};
pub use remote::{
    RemoteDiscovery, RemoteProtocol, RemoteRef, discover_remote_refs, fetch_remote_pack,
};
pub use wire::{
    DEFAULT_AGENT, DeepenSpec, FetchRequest, LsRefsRequest, ObjectInfoRequest, ReceiveCommand,
    ReceivePackRequest, RefClassification, RefStatus, UploadPackRequest, V1UploadCaps,
    V1UploadPackRequest, V2FetchResponseOpts, advertise_receive_pack, advertise_receive_pack_raw,
    advertise_upload_pack_v1, advertise_upload_pack_v1_raw, advertise_upload_pack_v2,
    advertise_upload_pack_v2_raw, format_ls_refs_response, format_object_info_response,
    format_receive_pack_report, format_v1_upload_pack_acks_only, format_v1_upload_pack_response,
    format_v2_error, format_v2_fetch_acks_only, format_v2_fetch_response, is_protocol_v2,
    is_public_ref, is_reserved_ref, parse_receive_pack_request, parse_upload_pack_request,
};
