const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Encodes arbitrary bytes as lowercase hexadecimal.
pub fn lowercase_hex(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for &byte in data {
        out.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        out.push(HEX_DIGITS[usize::from(byte & 0x0f)] as char);
    }

    out
}

/// Decodes two ASCII hexadecimal digits into a single byte.
pub fn decode_hex_byte(hi: u8, lo: u8) -> Option<u8> {
    let hi = (hi as char).to_digit(16)?;
    let lo = (lo as char).to_digit(16)?;
    Some(((hi << 4) | lo) as u8)
}

/// Decodes a hexadecimal string (case-insensitive) into bytes.
pub fn decode_hex(text: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    let bytes = text.as_ref();
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        out.push(decode_hex_byte(pair[0], pair[1])?);
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips() {
        let cases: &[(&[u8], &str)] = &[
            (&[], ""),
            (&[0x00], "00"),
            (&[0xff], "ff"),
            (
                &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
                "0123456789abcdef",
            ),
        ];
        for &(input, hex) in cases {
            assert_eq!(lowercase_hex(input), hex);
            assert_eq!(decode_hex(hex).as_deref(), Some(input));
        }
        assert_eq!(decode_hex("AB").as_deref(), Some(&[0xab][..]));
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
    }
}
