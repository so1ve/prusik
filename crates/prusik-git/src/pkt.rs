use crate::error::GitError;

/// Maximum total length of a single pkt-line including its 4-byte hex length
/// prefix.
pub const MAX_PKT_LEN: usize = 65_520;

/// Maximum data payload bytes in a single pkt-line (`MAX_PKT_LEN - 4`).
pub const MAX_PKT_DATA: usize = MAX_PKT_LEN - 4;

/// Maximum payload bytes in a single sideband packet (`MAX_PKT_DATA - 1`
/// channel byte).
pub const MAX_SIDEBAND_DATA: usize = MAX_PKT_DATA - 1;

pub const FLUSH_PKT: &[u8; 4] = b"0000";
pub const DELIM_PKT: &[u8; 4] = b"0001";
pub const RESPONSE_END_PKT: &[u8; 4] = b"0002";

/// A single Git pkt-line frame (v0/v1/v2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktLine<'a> {
    Data(&'a [u8]),
    Flush,
    Delim,
    ResponseEnd,
}

/// Git sideband multiplexing channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SidebandChannel {
    /// Primary payload (packfile or report-status).
    Data = 1,
    /// Human-readable progress messages printed to stderr.
    Progress = 2,
    /// Fatal error message aborting the stream.
    Error = 3,
}

impl SidebandChannel {
    pub const fn as_byte(self) -> u8 {
        self as u8
    }

    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Data),
            2 => Some(Self::Progress),
            3 => Some(Self::Error),
            _ => None,
        }
    }
}

fn parse_hex_len(prefix: &[u8]) -> Result<usize, GitError> {
    if prefix.len() != 4 {
        return Err(GitError::Protocol(
            "truncated pkt-line length prefix".into(),
        ));
    }
    let mut len = 0usize;
    for &b in prefix {
        let nibble = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => {
                return Err(GitError::Protocol(format!(
                    "invalid pkt-line length prefix {:?}",
                    String::from_utf8_lossy(prefix)
                )));
            }
        };
        len = (len << 4) | nibble;
    }
    Ok(len)
}

/// Iterates pkt-line frames in `input`, yielding `(PktLine,
/// byte_offset_after_frame)`.
///
/// If `stop_after_flushes` is `Some(n)`, iteration stops immediately after the
/// `n`-th `0000` flush packet (leaving any trailing payload such as a packfile
/// unconsumed). Any malformed length prefix or truncated frame terminates the
/// iterator after yielding a single error.
pub fn parse_pkt_lines(
    input: &[u8],
    stop_after_flushes: Option<usize>,
) -> impl Iterator<Item = Result<(PktLine<'_>, usize), GitError>> + '_ {
    let mut pos = 0usize;
    let mut flushes = 0usize;
    let mut stopped = false;

    std::iter::from_fn(move || {
        if stopped || pos >= input.len() {
            return None;
        }
        if pos + 4 > input.len() {
            stopped = true;
            return Some(Err(GitError::Protocol(
                "truncated pkt-line length prefix".into(),
            )));
        }
        let len = match parse_hex_len(&input[pos..pos + 4]) {
            Ok(len) => len,
            Err(err) => {
                stopped = true;
                return Some(Err(err));
            }
        };
        match len {
            0 => {
                pos += 4;
                flushes += 1;
                if stop_after_flushes == Some(flushes) {
                    stopped = true;
                }
                Some(Ok((PktLine::Flush, pos)))
            }
            1 => {
                pos += 4;
                Some(Ok((PktLine::Delim, pos)))
            }
            2 => {
                pos += 4;
                Some(Ok((PktLine::ResponseEnd, pos)))
            }
            3 => {
                stopped = true;
                Some(Err(GitError::Protocol(
                    "reserved pkt-line length 0003".into(),
                )))
            }
            n if n > MAX_PKT_LEN => {
                stopped = true;
                Some(Err(GitError::Protocol(format!(
                    "pkt-line length {n} exceeds maximum {MAX_PKT_LEN}"
                ))))
            }
            n => {
                let end = pos + n;
                if end > input.len() {
                    stopped = true;
                    return Some(Err(GitError::Protocol(format!(
                        "truncated pkt-line payload: expected {n} bytes, only {} available",
                        input.len() - pos
                    ))));
                }
                let payload = &input[pos + 4..end];
                pos = end;
                Some(Ok((PktLine::Data(payload), pos)))
            }
        }
    })
}

/// Writes a single data pkt-line frame into `out`.
pub fn write_data(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), GitError> {
    if payload.len() > MAX_PKT_DATA {
        return Err(GitError::Protocol(format!(
            "pkt-line payload length {} exceeds maximum {MAX_PKT_DATA}",
            payload.len()
        )));
    }
    write_len_prefix(out, payload.len() + 4);
    out.extend_from_slice(payload);
    Ok(())
}

/// Truncates `s` to at most `max_bytes` bytes on a UTF-8 character boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Writes a UTF-8 string as a single data pkt-line frame.
pub fn write_str(out: &mut Vec<u8>, line: &str) -> Result<(), GitError> {
    write_data(out, line.as_bytes())
}

/// Writes a single UTF-8 pkt-line terminated by `'\n'`, truncating `content`
/// on a UTF-8 character boundary if needed so the frame never exceeds
/// [`MAX_PKT_DATA`].
pub fn write_line_truncated(out: &mut Vec<u8>, content: &str) {
    let body = content.strip_suffix('\n').unwrap_or(content);
    let truncated = truncate_utf8(body, MAX_PKT_DATA - 1);
    write_len_prefix(out, truncated.len() + 1 + 4);
    out.extend_from_slice(truncated.as_bytes());
    out.push(b'\n');
}

/// Writes a `0000` flush packet.
pub fn write_flush(out: &mut Vec<u8>) {
    out.extend_from_slice(FLUSH_PKT);
}

/// Writes a `0001` delimiter packet (protocol v2).
pub fn write_delim(out: &mut Vec<u8>) {
    out.extend_from_slice(DELIM_PKT);
}

/// Writes a `0002` response-end packet (protocol v2).
pub fn write_response_end(out: &mut Vec<u8>) {
    out.extend_from_slice(RESPONSE_END_PKT);
}

/// Writes a single sideband packet on `channel`.
pub fn write_band(
    out: &mut Vec<u8>,
    channel: SidebandChannel,
    payload: &[u8],
) -> Result<(), GitError> {
    if payload.len() > MAX_SIDEBAND_DATA {
        return Err(GitError::Protocol(format!(
            "sideband payload length {} exceeds maximum {MAX_SIDEBAND_DATA}",
            payload.len()
        )));
    }
    write_len_prefix(out, payload.len() + 5);
    out.push(channel.as_byte());
    out.extend_from_slice(payload);
    Ok(())
}

/// Writes arbitrary-length `data` split across one or more sideband packets on
/// `channel`.
pub fn write_band_chunks(out: &mut Vec<u8>, channel: SidebandChannel, data: &[u8]) {
    for chunk in data.chunks(MAX_SIDEBAND_DATA) {
        write_len_prefix(out, chunk.len() + 5);
        out.push(channel.as_byte());
        out.extend_from_slice(chunk);
    }
}

/// Splits a sideband data pkt-line payload into its channel and inner bytes.
pub fn parse_sideband(payload: &[u8]) -> Result<(SidebandChannel, &[u8]), GitError> {
    let (&band, rest) = payload
        .split_first()
        .ok_or_else(|| GitError::Protocol("empty sideband packet".into()))?;
    let channel = SidebandChannel::from_byte(band)
        .ok_or_else(|| GitError::Protocol(format!("unknown sideband channel {band}")))?;
    Ok((channel, rest))
}

fn write_len_prefix(out: &mut Vec<u8>, len: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(HEX[(len >> 12) & 0xf]);
    out.push(HEX[(len >> 8) & 0xf]);
    out.push(HEX[(len >> 4) & 0xf]);
    out.push(HEX[len & 0xf]);
}
