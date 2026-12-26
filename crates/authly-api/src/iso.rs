//! UTC ISO-8601 formatting for Unix-second timestamps, matching how
//! upstream JavaScript `Date` objects serialize to JSON
//! (`Date.prototype.toJSON` → `YYYY-MM-DDTHH:MM:SS.sssZ`, millisecond
//! precision).

/// Formats a Unix-seconds timestamp as an ISO-8601 UTC string with
/// millisecond precision (`2026-12-24T06:13:14.000Z`), the JSON
/// serialization of upstream `Date` values.
///
/// Negative timestamps (before the epoch) are clamped to the epoch
/// rather than producing proleptic dates; authentication timestamps are
/// never expected before 1970.
#[must_use]
pub fn iso8601(unix_secs: i64) -> String {
    let secs = unix_secs.max(0);
    let days = secs / 86_400;
    let secs_of_day = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000Z")
}

/// Days-since-epoch to civil (year, month, day) — Howard Hinnant's
/// `civil_from_days` algorithm. Valid for the full `i64` day range we
/// clamp to non-negative.
const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00.000Z");
        // Vectors cross-checked against Python's datetime.fromtimestamp.
        assert_eq!(iso8601(1_798_178_394), "2026-12-25T05:59:54.000Z");
        assert_eq!(iso8601(1_798_156_800), "2026-12-25T00:00:00.000Z");
        assert_eq!(iso8601(1_798_156_801), "2026-12-25T00:00:01.000Z");
        assert_eq!(iso8601(1_798_243_199), "2026-12-25T23:59:59.000Z");
        // Leap-year day: 2024-02-29T12:00:00Z = 1709208000.
        assert_eq!(iso8601(1_709_208_000), "2024-02-29T12:00:00.000Z");
        // Epoch boundaries of a day.
        assert_eq!(iso8601(86_399), "1970-01-01T23:59:59.000Z");
        assert_eq!(iso8601(86_400), "1970-01-02T00:00:00.000Z");
    }

    #[test]
    fn negative_timestamps_clamp_to_the_epoch() {
        assert_eq!(iso8601(-1), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601(-100_000), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn year_rollover() {
        // 2023-12-31T23:59:59Z = 1704067199.
        assert_eq!(iso8601(1_704_067_199), "2023-12-31T23:59:59.000Z");
        // 2024-01-01T00:00:00Z = 1704067200.
        assert_eq!(iso8601(1_704_067_200), "2024-01-01T00:00:00.000Z");
    }
}
