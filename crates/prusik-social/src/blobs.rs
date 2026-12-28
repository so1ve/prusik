//! Blob MIME sniffing, HTML rejection, markup embed validation, and async blob
//! admission.

use prusik_ports::{ObjectStore, RepoMetaStore};
use prusik_types::{BlobCid, RepoDid, Visibility};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};

use crate::{IMAGE_EMBED_TYPE, SocialError, SocialResult, VIDEO_EMBED_TYPE};

pub const OCTET_STREAM: &str = "application/octet-stream";
pub const BLOB_CSP: &str = "default-src 'none'; sandbox";
pub const SNIFF_BYTES: usize = 512;

pub const MAX_IMAGE_BYTES: u64 = 1_000_000;
pub const MAX_VIDEO_BYTES: u64 = 5_000_000;
pub const MAX_ARTIFACT_BYTES: u64 = 52_428_800;
pub const MAX_UPLOAD_BYTES: u64 = 200_000_000;

/// Canonical object-store key for a repository ATProto blob.
pub fn blob_object_key(repo: &RepoDid, cid: BlobCid) -> String {
    format!("blobs/{}/{cid}", repo.as_str())
}

/// Returns `true` for HTML/XHTML MIME types that must never be served or
/// admitted as blobs.
pub fn is_html_mime(mime: &str) -> bool {
    let normalized = mime.trim().to_ascii_lowercase();
    normalized.starts_with("text/html") || normalized.starts_with("application/xhtml")
}

/// Sniffs magic bytes (within the first [`SNIFF_BYTES`] bytes) to detect safe
/// known media types.
///
/// Recognizes PNG, JPEG, GIF, WEBP, BMP, PDF, ISO BMFF (`video/mp4`,
/// `image/avif`, `image/heic`, `image/heic-sequence`, `image/heif`,
/// `image/heif-sequence`), and SVG.
pub fn sniff_mime(bytes: &[u8]) -> Option<&'static str> {
    let prefix = &bytes[..bytes.len().min(SNIFF_BYTES)];
    match prefix {
        [0x89, b'P', b'N', b'G', ..] => Some("image/png"),
        [0xFF, 0xD8, 0xFF, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', ..] => Some("image/gif"),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some("image/webp"),
        [b'B', b'M', size @ ..] if size.len() >= 4 && size[..4] != [0, 0, 0, 0] => {
            Some("image/bmp")
        }
        [b'%', b'P', b'D', b'F', ..] => Some("application/pdf"),
        [_, _, _, _, b'f', b't', b'y', b'p', ..] => sniff_bmff(prefix),
        text if is_svg(text) => Some("image/svg+xml"),
        _ => None,
    }
}

fn sniff_bmff(prefix: &[u8]) -> Option<&'static str> {
    let (header, box_size) = match u32::from_be_bytes(*prefix.first_chunk::<4>()?) {
        0 => (8usize, prefix.len()),
        1 => {
            let size = u64::from_be_bytes(*prefix.get(8..)?.first_chunk::<8>()?);
            (16usize, usize::try_from(size).unwrap_or(usize::MAX))
        }
        size => (8usize, size as usize),
    };
    let payload = prefix.get(header..box_size.min(prefix.len()))?;
    let major = payload.first_chunk::<4>()?;
    let (compatible, _) = payload.get(8..)?.as_chunks::<4>();
    let mut heif = None;
    let mut mp4 = false;
    for brand in std::iter::once(major).chain(compatible.iter()) {
        match brand {
            b"avif" | b"avis" => return Some("image/avif"),
            b"heic" | b"heix" => return Some("image/heic"),
            b"hevc" | b"hevx" => return Some("image/heic-sequence"),
            b"mif1" => {
                heif.get_or_insert("image/heif");
            }
            b"msf1" => {
                heif.get_or_insert("image/heif-sequence");
            }
            b"isom" | [b'i', b's', b'o', b'2'..=b'9'] | b"mp41" | b"mp42" | b"avc1" | b"M4V " => {
                mp4 = true;
            }
            _ => {}
        }
    }
    heif.or(mp4.then_some("video/mp4"))
}

fn is_svg(prefix: &[u8]) -> bool {
    let bare = prefix
        .strip_prefix(b"\xEF\xBB\xBF".as_slice())
        .unwrap_or(prefix);
    let bare = bare.trim_ascii_start();
    bare.starts_with(b"<svg")
        || (bare.starts_with(b"<?xml") && bare.windows(4).any(|window| window == b"<svg"))
}

/// Determines the stored MIME type for an uploaded blob: sniffed bytes win over
/// any client `Content-Type` hint; empty, `*/*`, and HTML hints are sanitized
/// to `application/octet-stream`.
pub fn detect_mime(bytes: &[u8], hint: Option<&str>) -> String {
    if let Some(mime) = sniff_mime(bytes) {
        return mime.to_owned();
    }
    match hint.map(str::trim) {
        None | Some("") | Some("*/*") => OCTET_STREAM.to_owned(),
        Some(h) if is_html_mime(h) => OCTET_STREAM.to_owned(),
        Some(h) => h.to_owned(),
    }
}

/// Validates a claimed blob MIME type in a record (must be non-empty and never
/// HTML).
pub fn validate_blob_mime(mime: &str, what: &str) -> SocialResult<()> {
    if mime.trim().is_empty() {
        return Err(SocialError::invalid_request(format!(
            "An {what}'s `mimeType` is missing."
        )));
    }
    if is_html_mime(mime) {
        return Err(SocialError::invalid_request(format!(
            "An {what}'s `mimeType` is never html, and this one is {mime}. Please use \
             `application/octet-stream` instead."
        )));
    }
    Ok(())
}

/// Validates raw bytes submitted to `com.atproto.repo.uploadBlob` and produces
/// its [`ClaimedBlob`].
pub fn validate_upload_blob(bytes: &[u8], content_type: Option<&str>) -> SocialResult<ClaimedBlob> {
    if bytes.is_empty() {
        return Err(SocialError::invalid_request(
            "This upload's body is empty; please send the attachment bytes as the body.",
        ));
    }
    let size = bytes.len() as u64;
    if size > MAX_UPLOAD_BYTES {
        return Err(SocialError::request_too_large(format!(
            "An attachment is at most {MAX_UPLOAD_BYTES} bytes, and this upload sends {size}."
        )));
    }
    Ok(ClaimedBlob {
        cid: BlobCid::from_bytes(bytes),
        mime_type: detect_mime(bytes, content_type),
        size,
    })
}

/// Canonical response headers for `com.atproto.sync.getBlob`.
pub fn blob_download_headers(
    bytes: &[u8],
    visibility: Visibility,
) -> (&'static str, &'static str, &'static str, &'static str) {
    let content_type = sniff_mime(bytes).unwrap_or(OCTET_STREAM);
    let cache_control = match visibility {
        Visibility::Public => "public, max-age=31536000, immutable",
        Visibility::Private => "private, no-store",
    };
    (content_type, "nosniff", BLOB_CSP, cache_control)
}

/// ATProto blob reference embedded in a record or returned from `uploadBlob`.
///
/// Serializes as `{"$type": "blob", "ref": ..., "mimeType": ..., "size": ...}`
/// in both JSON (where `ref` is `{"$link": "..."}`) and DAG-CBOR (where `ref`
/// is a native CBOR tag-42 CID).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClaimedBlob {
    pub cid: BlobCid,
    pub mime_type: String,
    pub size: u64,
}

#[derive(Deserialize)]
struct BlobInputRaw {
    #[serde(rename = "$type", default)]
    kind: Option<String>,
    #[serde(rename = "ref")]
    cid: BlobCid,
    #[serde(rename = "mimeType")]
    mime_type: String,
    size: u64,
}

#[derive(Serialize)]
struct BlobEncoding<'a> {
    #[serde(rename = "$type")]
    kind: &'static str,
    #[serde(rename = "ref")]
    cid: BlobCid,
    #[serde(rename = "mimeType")]
    mime_type: &'a str,
    size: u64,
}

impl Serialize for ClaimedBlob {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        BlobEncoding {
            kind: "blob",
            cid: self.cid,
            mime_type: &self.mime_type,
            size: self.size,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ClaimedBlob {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = BlobInputRaw::deserialize(deserializer)?;
        if let Some(kind) = raw.kind
            && kind != "blob"
        {
            return Err(serde::de::Error::custom(format!(
                "expected blob `$type` to be \"blob\", got \"{kind}\""
            )));
        }
        Ok(Self {
            cid: raw.cid,
            mime_type: raw.mime_type,
            size: raw.size,
        })
    }
}

/// Validated markdown attachment embed (`org.tangled.markup.embed.image` or
/// `...video`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MarkupEmbed {
    Image(ClaimedBlob),
    Video(ClaimedBlob),
}

impl MarkupEmbed {
    pub fn blob(&self) -> &ClaimedBlob {
        match self {
            Self::Image(b) | Self::Video(b) => b,
        }
    }

    pub fn from_raw(
        kind: &str,
        image: Option<ClaimedBlob>,
        video: Option<ClaimedBlob>,
    ) -> SocialResult<Self> {
        match (kind, image, video) {
            (IMAGE_EMBED_TYPE, Some(blob), None) => {
                validate_blob_mime(&blob.mime_type, "attachment")?;
                if !blob.mime_type.starts_with("image/") {
                    return Err(SocialError::invalid_request(format!(
                        "A {IMAGE_EMBED_TYPE} markup embed takes image/* attachments, and this \
                         one's `mimeType` is {}.",
                        blob.mime_type
                    )));
                }
                if blob.size > MAX_IMAGE_BYTES {
                    return Err(SocialError::invalid_request(format!(
                        "An attachment of {} bytes is over the {MAX_IMAGE_BYTES}-byte limit.",
                        blob.size
                    )));
                }
                Ok(Self::Image(blob))
            }
            (VIDEO_EMBED_TYPE, None, Some(blob)) => {
                validate_blob_mime(&blob.mime_type, "attachment")?;
                if blob.mime_type != "video/mp4" {
                    return Err(SocialError::invalid_request(format!(
                        "A {VIDEO_EMBED_TYPE} markup embed takes video/mp4 attachments, and this \
                         one's `mimeType` is {}.",
                        blob.mime_type
                    )));
                }
                if blob.size > MAX_VIDEO_BYTES {
                    return Err(SocialError::invalid_request(format!(
                        "An attachment of {} bytes is over the {MAX_VIDEO_BYTES}-byte limit.",
                        blob.size
                    )));
                }
                Ok(Self::Video(blob))
            }
            (other, ..) => Err(SocialError::invalid_request(format!(
                "A markup embed's `$type` is {IMAGE_EMBED_TYPE} or {VIDEO_EMBED_TYPE}, and this \
                 one is `{other}`."
            ))),
        }
    }
}

impl Serialize for MarkupEmbed {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        match self {
            Self::Image(blob) => {
                map.serialize_entry("$type", IMAGE_EMBED_TYPE)?;
                map.serialize_entry("image", blob)?;
            }
            Self::Video(blob) => {
                map.serialize_entry("$type", VIDEO_EMBED_TYPE)?;
                map.serialize_entry("video", blob)?;
            }
        }
        map.end()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkupEmbedRaw {
    #[serde(rename = "$type")]
    kind: String,
    #[serde(default)]
    image: Option<ClaimedBlob>,
    #[serde(default)]
    video: Option<ClaimedBlob>,
}

impl<'de> Deserialize<'de> for MarkupEmbed {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = MarkupEmbedRaw::deserialize(deserializer)?;
        Self::from_raw(&raw.kind, raw.image, raw.video)
            .map_err(|err| serde::de::Error::custom(&err.message))
    }
}

/// Verifies every claimed blob referenced by a social record against
/// `ObjectStore` and `RepoMetaStore`:
/// 1. Rejects empty or HTML MIME types.
/// 2. Confirms the blob exists in `ObjectStore` at `blobs/<repo_did>/<cid>`.
/// 3. Confirms stored byte length matches the claimed `size` (both in
///    `ObjectStore` and in `RepoMetaStore`, if registered).
/// 4. Reads up to [`SNIFF_BYTES`] from `ObjectStore` and verifies that if magic
///    bytes match a known MIME type, it equals the claimed `mimeType`.
pub async fn verify_blob_admission(
    repo: &RepoDid,
    claimed: &[ClaimedBlob],
    objects: &dyn ObjectStore,
    meta: &dyn RepoMetaStore,
) -> SocialResult<()> {
    for blob in claimed {
        validate_blob_mime(&blob.mime_type, "blob")?;

        let key = blob_object_key(repo, blob.cid);
        let obj_meta = objects
            .head(&key)
            .await
            .map_err(SocialError::from)?
            .ok_or_else(|| {
                SocialError::invalid_request(format!(
                    "The blob {} isn't in this repo's blob store. Please upload it with \
                     `com.atproto.repo.uploadBlob` before the record that references it, thanks.",
                    blob.cid
                ))
            })?;

        if obj_meta.size != blob.size {
            return Err(SocialError::invalid_request(format!(
                "The blob {} is stored as {} bytes, but the record claims {}. Please re-upload \
                 it and copy the size `uploadBlob` returned, thanks.",
                blob.cid, obj_meta.size, blob.size
            )));
        }

        if let Some(registered) = meta
            .get_blob_meta(repo, blob.cid)
            .await
            .map_err(SocialError::from)?
        {
            if registered.size != blob.size {
                return Err(SocialError::invalid_request(format!(
                    "The blob {} is registered as {} bytes, but the record claims {}. Please \
                     re-upload it and copy the size `uploadBlob` returned, thanks.",
                    blob.cid, registered.size, blob.size
                )));
            }
            if is_html_mime(&registered.mime_type) {
                return Err(SocialError::invalid_request(format!(
                    "The blob {} has disallowed html mimeType {}.",
                    blob.cid, registered.mime_type
                )));
            }
        }

        let sniff_len = obj_meta.size.min(SNIFF_BYTES as u64);
        if sniff_len > 0 {
            let prefix = objects
                .get_range(&key, 0..sniff_len)
                .await
                .map_err(SocialError::from)?;
            if let Some(actual) = sniff_mime(&prefix)
                && actual != blob.mime_type
            {
                return Err(SocialError::invalid_request(format!(
                    "The blob {} reads as {actual} on this knot, but the record claims {}. \
                     Please use the `mimeType` from the upload, thanks.",
                    blob.cid, blob.mime_type
                )));
            }
        }
    }
    Ok(())
}
