//! Git Smart HTTP / wire protocol v0/v1/v2 advertisement, `upload-pack`, and
//! `receive-pack` codecs.

pub mod advertise;
pub mod receive_pack;
pub mod upload_pack;

pub use advertise::{
    advertise_receive_pack, advertise_receive_pack_raw, advertise_upload_pack_v1,
    advertise_upload_pack_v1_raw, advertise_upload_pack_v2, advertise_upload_pack_v2_raw,
};
use prusik_types::{ObjectFormat, Oid, RefName};
pub use receive_pack::{
    ReceiveCommand, ReceivePackRequest, RefClassification, RefStatus, format_receive_pack_report,
    parse_receive_pack_request,
};
pub use upload_pack::{
    DeepenSpec, FetchRequest, LsRefsRequest, ObjectInfoRequest, UploadPackRequest, V1UploadCaps,
    V1UploadPackRequest, V2FetchResponseOpts, format_ls_refs_response, format_object_info_response,
    format_v1_upload_pack_acks_only, format_v1_upload_pack_response, format_v2_error,
    format_v2_fetch_acks_only, format_v2_fetch_response, parse_upload_pack_request,
};

use crate::error::GitError;

/// Default Git protocol agent identifier advertised by `prusik`.
pub const DEFAULT_AGENT: &str = "prusik/0.1";

/// Returns `true` if the `Git-Protocol` HTTP header requests Git wire protocol
/// v2.
///
/// Protocol tokens are colon-separated (e.g. `version=2` or
/// `foo=bar:version=2`).
pub fn is_protocol_v2(git_protocol_header: Option<&str>) -> bool {
    git_protocol_header.is_some_and(|hdr| hdr.split(':').any(|token| token.trim() == "version=2"))
}

/// Returns `true` for knot-reserved internal namespaces (`refs/tngl`,
/// `refs/cobs`, `refs/cob-checkpoints`, `refs/hidden`, `refs/atproto`,
/// `refs/knot`) matching exact top-level segments after `refs/` (both
/// `refs/<ns>` and `refs/<ns>/...`), while permitting public branches such as
/// `refs/heads/hidden`.
pub fn is_reserved_ref(name: &str) -> bool {
    RefName::reserved_namespace_str(name).is_some()
}

/// Returns `true` if `name` is a public ref visible in Smart HTTP
/// advertisements.
pub fn is_public_ref(name: &str) -> bool {
    RefName::is_public_str(name)
}

pub(super) fn parse_typed_oid(hex: &str, expected_format: ObjectFormat) -> Result<Oid, GitError> {
    let oid = Oid::from_hex(hex)
        .map_err(|_| GitError::Protocol(format!("malformed object id: {hex:?}")))?;
    if oid.format() != expected_format {
        return Err(GitError::UnsupportedObjectFormat {
            expected: expected_format,
            actual: oid.format(),
        });
    }
    Ok(oid)
}

pub(super) fn trim_lf(s: &str) -> &str {
    s.strip_suffix('\n').unwrap_or(s)
}

pub(super) fn sanitize_report_text(s: &str) -> String {
    s.replace(['\r', '\n', '\0'], " ")
}

pub(super) fn sanitize_truncated(s: &str, max_bytes: usize) -> String {
    sanitize_report_text(crate::pkt::truncate_utf8(s, max_bytes))
}
