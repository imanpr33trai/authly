//! Injectable time source for deterministic behavior and tests.

use std::time::{SystemTime, UNIX_EPOCH};

/// Source of the current time.
///
/// Authentication logic must take time from this trait instead of reading
/// the system clock directly, so tests can inject deterministic time.
pub trait Clock: Send + Sync {
    /// Current Unix time in whole seconds.
    fn now_unix(&self) -> i64;
}

/// The real system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        // A clock set before the Unix epoch is treated as time zero rather
        // than panicking; authentication must never abort on clock skew.
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }
}

/// A clock frozen at a fixed time, for deterministic tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock {
    now: i64,
}

impl FixedClock {
    /// Creates a clock that always reports `now_unix` seconds.
    #[must_use]
    pub const fn at(now_unix: i64) -> Self {
        Self { now: now_unix }
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.now
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_clock_returns_the_frozen_time() {
        assert_eq!(FixedClock::at(1_234_567).now_unix(), 1_234_567);
    }

    #[test]
    fn system_clock_reports_a_plausible_unix_time() {
        let now = SystemClock.now_unix();
        // 2026-01-01 is 1767225600; the system clock should be at or after
        // the project's development window and before year 2100.
        assert!(
            (1_767_225_600..4_102_444_800).contains(&now),
            "implausible system time: {now}"
        );
    }
}
