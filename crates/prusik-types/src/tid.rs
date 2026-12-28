use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::error::ParseError;

/// Fixed byte length of an ATProto TID.
pub const TID_LEN: usize = 13;

/// Maximum 53-bit microsecond timestamp representable in a standard TID (top
/// bit = 0).
pub const MAX_TID_TIMESTAMP_MICROS: u64 = (1u64 << 53) - 1;

/// Maximum 10-bit clock identifier representable in a TID.
pub const MAX_TID_CLOCK_ID: u16 = 0x03ff;

const ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

fn decode_char(b: u8) -> Option<u8> {
    match b {
        b'2'..=b'7' => Some(b - b'2'),
        b'a'..=b'z' => Some(b - b'a' + 6),
        _ => None,
    }
}

/// ATProto Timestamp Identifier (TID).
///
/// Always 13 ASCII characters from the `base32-sortable` alphabet
/// (`234567abcdefghijklmnopqrstuvwxyz`), with the first character restricted to
/// `234567abcdefghij` per the ATProto TID specification. Lexicographical order
/// matches chronological `(timestamp_micros, clock_id)` order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid([u8; TID_LEN]);

impl Tid {
    /// Parses and validates an ATProto TID string.
    pub fn new(value: impl AsRef<str>) -> Result<Self, ParseError> {
        let s = value.as_ref();
        let bytes = s.as_bytes();
        if bytes.len() != TID_LEN {
            return Err(ParseError::invalid("TID", s));
        }
        let first = decode_char(bytes[0]).ok_or_else(|| ParseError::invalid("TID", s))?;
        if first >= 16 {
            return Err(ParseError::invalid("TID", s));
        }
        for &b in &bytes[1..] {
            if decode_char(b).is_none() {
                return Err(ParseError::invalid("TID", s));
            }
        }
        let mut out = [0u8; TID_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Constructs a TID from a 53-bit Unix microsecond timestamp and 10-bit
    /// clock ID.
    pub fn from_parts(timestamp_micros: u64, clock_id: u16) -> Result<Self, ParseError> {
        if timestamp_micros > MAX_TID_TIMESTAMP_MICROS {
            return Err(ParseError::invalid(
                "TID timestamp",
                timestamp_micros.to_string(),
            ));
        }
        if clock_id > MAX_TID_CLOCK_ID {
            return Err(ParseError::invalid("TID clock_id", clock_id.to_string()));
        }
        let raw = (timestamp_micros << 10) | u64::from(clock_id);
        Ok(Self::from_u64(raw))
    }

    /// Encodes a 64-bit unsigned integer into a 13-character base32-sortable
    /// TID.
    pub fn from_u64(mut value: u64) -> Self {
        let mut buf = [0u8; TID_LEN];
        for i in (0..TID_LEN).rev() {
            buf[i] = ALPHABET[(value & 0x1f) as usize];
            value >>= 5;
        }
        Self(buf)
    }

    /// Decodes the underlying 64-bit integer value.
    pub fn as_u64(self) -> u64 {
        let mut val = 0u64;
        for &b in &self.0 {
            let digit = u64::from(decode_char(b).expect("validated TID byte"));
            val = (val << 5) | digit;
        }
        val
    }

    /// Returns the timestamp component in Unix microseconds.
    pub fn timestamp_micros(self) -> u64 {
        (self.as_u64() & !(1u64 << 63)) >> 10
    }

    /// Returns the 10-bit clock identifier.
    pub fn clock_id(self) -> u16 {
        (self.as_u64() & u64::from(MAX_TID_CLOCK_ID)) as u16
    }

    /// Generates a TID strictly greater than `prev` (if any) at `now_micros`.
    pub fn next_after(prev: Option<Self>, now_micros: u64, clock_id: u16) -> Self {
        let clock_id = clock_id & MAX_TID_CLOCK_ID;
        let ts = now_micros.min(MAX_TID_TIMESTAMP_MICROS);
        let candidate = Self::from_u64((ts << 10) | u64::from(clock_id));
        match prev {
            Some(prev) if candidate <= prev => {
                let bumped_ts = prev
                    .timestamp_micros()
                    .saturating_add(1)
                    .min(MAX_TID_TIMESTAMP_MICROS);
                Self::from_u64((bumped_ts << 10) | u64::from(clock_id))
            }
            _ => candidate,
        }
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).expect("TID bytes are valid ASCII")
    }
}

impl AsRef<str> for Tid {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Debug for Tid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Tid").field(&self.as_str()).finish()
    }
}

impl fmt::Display for Tid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Tid {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl Serialize for Tid {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Tid {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::new(raw).map_err(serde::de::Error::custom)
    }
}

/// Stateful monotonic TID generator requiring `&mut self`.
#[derive(Debug, Clone)]
pub struct TidGenerator {
    last_micros: u64,
    clock_id: u16,
}

impl TidGenerator {
    pub fn new(clock_id: u16) -> Self {
        Self {
            last_micros: 0,
            clock_id: clock_id & MAX_TID_CLOCK_ID,
        }
    }

    pub fn clock_id(&self) -> u16 {
        self.clock_id
    }

    /// Mints the next strictly monotonic TID given the current Unix microsecond
    /// timestamp.
    pub fn next(&mut self, now_micros: u64) -> Tid {
        let clamped = now_micros.min(MAX_TID_TIMESTAMP_MICROS);
        let ts = if clamped > self.last_micros {
            clamped
        } else {
            self.last_micros
                .saturating_add(1)
                .min(MAX_TID_TIMESTAMP_MICROS)
        };
        self.last_micros = ts;
        Tid::from_u64((ts << 10) | u64::from(self.clock_id))
    }
}

/// Lock-free atomic monotonic TID generator safe to share across tasks via
/// `&self`.
#[derive(Debug)]
pub struct TidClock {
    last_micros: AtomicU64,
    clock_id: u16,
}

impl TidClock {
    pub fn new(clock_id: u16) -> Self {
        Self {
            last_micros: AtomicU64::new(0),
            clock_id: clock_id & MAX_TID_CLOCK_ID,
        }
    }

    pub fn clock_id(&self) -> u16 {
        self.clock_id
    }

    /// Mints the next strictly monotonic TID given the current Unix microsecond
    /// timestamp.
    pub fn next(&self, now_micros: u64) -> Tid {
        let clamped = now_micros.min(MAX_TID_TIMESTAMP_MICROS);
        let mut prev = self.last_micros.load(Ordering::Acquire);
        loop {
            let next_ts = if clamped > prev {
                clamped
            } else {
                prev.saturating_add(1).min(MAX_TID_TIMESTAMP_MICROS)
            };
            match self.last_micros.compare_exchange_weak(
                prev,
                next_ts,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Tid::from_u64((next_ts << 10) | u64::from(self.clock_id)),
                Err(actual) => prev = actual,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tid_parse_and_validate() {
        let valid = ["3lubrptx57d22", "2222222222222", "jzzzzzzzzzzzz"];
        for s in valid {
            let tid = Tid::new(s).expect("valid TID");
            assert_eq!(tid.as_str(), s);
            assert_eq!(tid.to_string(), s);
        }

        let invalid = [
            "",
            "3lubrptx57d2",   // 12 chars
            "3lubrptx57d222", // 14 chars
            "k222222222222",  // first char out of 234567abcdefghij
            "z222222222222",  // first char out of range
            "3lubrptx57d01",  // '0' and '1' not in alphabet
            "3lubrptx57d89",  // '8' and '9' not in alphabet
            "3LUBRPTX57D22",  // uppercase forbidden
        ];
        for s in invalid {
            assert!(Tid::new(s).is_err(), "expected invalid TID: {s:?}");
        }
    }

    #[test]
    fn tid_parts_round_trip() {
        let ts = 1_735_000_000_123_456u64;
        let clock_id = 777u16;
        let tid = Tid::from_parts(ts, clock_id).unwrap();
        assert_eq!(tid.timestamp_micros(), ts);
        assert_eq!(tid.clock_id(), clock_id);
        assert_eq!(tid.as_str().len(), TID_LEN);
        assert_eq!(Tid::new(tid.as_str()).unwrap(), tid);

        assert!(Tid::from_parts(MAX_TID_TIMESTAMP_MICROS + 1, 0).is_err());
        assert!(Tid::from_parts(100, MAX_TID_CLOCK_ID + 1).is_err());
    }

    #[test]
    fn tid_generator_is_strictly_monotonic_even_when_clock_stalls_or_rewinds() {
        let mut generator = TidGenerator::new(42);
        let t1 = generator.next(1_700_000_000_000_000);
        let t2 = generator.next(1_700_000_000_000_000); // same timestamp
        let t3 = generator.next(1_600_000_000_000_000); // clock went backwards
        let t4 = generator.next(1_800_000_000_000_000); // clock jumped forward

        assert!(t1 < t2);
        assert!(t2 < t3);
        assert!(t3 < t4);
        assert!(t1.as_str() < t2.as_str());
        assert!(t2.as_str() < t3.as_str());
        assert!(t3.as_str() < t4.as_str());
        assert_eq!(t2.timestamp_micros(), t1.timestamp_micros() + 1);
        assert_eq!(t3.timestamp_micros(), t2.timestamp_micros() + 1);
    }

    #[test]
    fn tid_clock_is_strictly_monotonic() {
        let clock = TidClock::new(9);
        let mut prev = clock.next(1_000);
        for _ in 0..100 {
            let next = clock.next(1_000);
            assert!(next > prev);
            prev = next;
        }
    }

    #[test]
    fn tid_next_after_bumps_if_not_greater() {
        let base = Tid::from_parts(5_000, 100).unwrap();
        let next = Tid::next_after(Some(base), 4_000, 1);
        assert!(next > base);
        assert_eq!(next.timestamp_micros(), 5_001);
        assert_eq!(next.clock_id(), 1);
    }

    #[test]
    fn tid_serde_round_trip() {
        let tid = Tid::new("3lubrptx57d22").unwrap();
        let json = serde_json::to_string(&tid).unwrap();
        assert_eq!(json, "\"3lubrptx57d22\"");
        let parsed: Tid = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, tid);
        assert!(serde_json::from_str::<Tid>("\"invalid\"").is_err());
    }
}
