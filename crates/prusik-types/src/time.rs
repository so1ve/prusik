use std::fmt;

use chrono::{DateTime, FixedOffset, SecondsFormat};
use serde::{Deserialize, Serialize};

/// Unix timestamp in whole seconds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UnixSeconds(pub i64);

impl UnixSeconds {
    pub const fn new(value: i64) -> Self {
        Self(value)
    }

    pub const fn get(self) -> i64 {
        self.0
    }

    pub const fn saturating_add_secs(self, secs: i64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    /// Formats this timestamp with `offset_seconds` (seconds east of UTC,
    /// falling back to UTC if out of range) as RFC 3339 whole seconds (using
    /// `Z` for UTC).
    pub fn to_rfc3339(self, offset_seconds: i32) -> String {
        let offset = FixedOffset::east_opt(offset_seconds)
            .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap());
        DateTime::from_timestamp(self.0, 0)
            .unwrap_or_default()
            .with_timezone(&offset)
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    /// Formats this timestamp in UTC as RFC 3339 whole seconds (`...Z`).
    pub fn to_rfc3339_utc(self) -> String {
        self.to_rfc3339(0)
    }
}

impl fmt::Display for UnixSeconds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_seconds_formats_rfc3339_utc_and_offsets() {
        let ts = UnixSeconds::new(1_700_000_000);
        assert_eq!(ts.to_rfc3339_utc(), "2023-11-14T22:13:20Z");
        assert_eq!(
            ts.to_rfc3339(5 * 3600 + 30 * 60),
            "2023-11-15T03:43:20+05:30"
        );
        assert_eq!(ts.to_rfc3339(-7 * 3600), "2023-11-14T15:13:20-07:00");
        // Out-of-range offset falls back to UTC.
        assert_eq!(ts.to_rfc3339(i32::MAX), "2023-11-14T22:13:20Z");
    }
}
