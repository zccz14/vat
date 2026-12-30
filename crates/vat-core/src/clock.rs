use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Returns the current host wall-clock timestamp in Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

/// Serializable snapshot of a vat's dual-time-domain state for telemetry and
/// verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockSnapshot {
    pub host_now_ms: i64,
    pub guest_monotonic_ms: u64,
    pub guest_wall_ms: i64,
    pub wall_drift_ms: i64,
    pub accumulated_pause_ms: u64,
    pub is_paused: bool,
}

/// Tracks dual time domains for a Brain-in-a-Vat session:
/// - Guest monotonic time excludes host-controlled pause intervals so blocked
///   tool waits or snapshots never trigger guest timeout storms.
/// - Guest wall time can be relaxed toward host UTC at idle safe points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualClock {
    host_origin_ms: i64,
    host_now_ms: i64,
    accumulated_pause_ms: u64,
    paused_at_ms: Option<i64>,
    wall_offset_ms: i64,
}

impl DualClock {
    pub fn new(host_now_ms: i64) -> Self {
        Self {
            host_origin_ms: host_now_ms,
            host_now_ms,
            accumulated_pause_ms: 0,
            paused_at_ms: None,
            wall_offset_ms: 0,
        }
    }

    /// Advances host wall time to `host_now_ms` (monotonic non-decreasing).
    pub fn advance_host(&mut self, host_now_ms: i64) {
        if host_now_ms > self.host_now_ms {
            self.host_now_ms = host_now_ms;
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused_at_ms.is_some()
    }

    /// Elapsed milliseconds of the currently active pause (`0` if not paused).
    pub fn current_pause_elapsed_ms(&self) -> u64 {
        self.paused_at_ms
            .map(|started| (self.host_now_ms - started).max(0) as u64)
            .unwrap_or(0)
    }

    /// Pauses the guest's internal clock at the current host timestamp.
    pub fn pause(&mut self) {
        if self.paused_at_ms.is_none() {
            self.paused_at_ms = Some(self.host_now_ms);
        }
    }

    /// Resumes the guest clock and deducts the elapsed pause interval from
    /// internal monotonic time. Returns the duration of this pause.
    pub fn resume(&mut self) -> Duration {
        let Some(started) = self.paused_at_ms.take() else {
            return Duration::ZERO;
        };
        let elapsed_ms = (self.host_now_ms - started).max(0) as u64;
        self.accumulated_pause_ms = self.accumulated_pause_ms.saturating_add(elapsed_ms);
        self.wall_offset_ms = self.wall_offset_ms.saturating_sub(elapsed_ms as i64);
        Duration::from_millis(elapsed_ms)
    }

    /// Guest monotonic elapsed time since vat creation, excluding all pauses.
    pub fn guest_monotonic(&self) -> Duration {
        let effective_host = self.paused_at_ms.unwrap_or(self.host_now_ms);
        let raw_ms = (effective_host - self.host_origin_ms).max(0) as u64;
        Duration::from_millis(raw_ms.saturating_sub(self.accumulated_pause_ms))
    }

    /// Guest wall clock in Unix milliseconds.
    pub fn guest_wall_ms(&self) -> i64 {
        let effective_host = self.paused_at_ms.unwrap_or(self.host_now_ms);
        effective_host + self.wall_offset_ms
    }

    /// Current drift between guest wall clock and host UTC (`guest - host`).
    pub fn wall_drift_ms(&self) -> i64 {
        self.guest_wall_ms() - self.host_now_ms
    }

    /// Total milliseconds deducted across completed pause intervals (plus any
    /// active pause elapsed so far).
    pub fn accumulated_pause_ms(&self) -> u64 {
        let active_ms = self
            .paused_at_ms
            .map(|started| (self.host_now_ms - started).max(0) as u64)
            .unwrap_or(0);
        self.accumulated_pause_ms.saturating_add(active_ms)
    }

    /// Relaxes guest wall clock toward host UTC at an idle safe point, stepping
    /// by at most `max_step` so the guest never sees an abrupt jump unless
    /// requested.
    pub fn relax_wall_toward_host(&mut self, max_step: Duration) {
        if self.is_paused() {
            return;
        }
        let step = max_step.as_millis().min(i64::MAX as u128) as i64;
        if self.wall_offset_ms < 0 {
            self.wall_offset_ms = (self.wall_offset_ms + step).min(0);
        } else if self.wall_offset_ms > 0 {
            self.wall_offset_ms = (self.wall_offset_ms - step).max(0);
        }
    }

    /// Immediately aligns guest wall clock to host UTC at an idle safe point
    /// before network activity (TLS/OAuth).
    pub fn snap_wall_to_host(&mut self) {
        if !self.is_paused() {
            self.wall_offset_ms = 0;
        }
    }

    /// Captures a serializable telemetry snapshot of the clock.
    pub fn snapshot(&self) -> ClockSnapshot {
        ClockSnapshot {
            host_now_ms: self.host_now_ms,
            guest_monotonic_ms: self.guest_monotonic().as_millis().min(u64::MAX as u128) as u64,
            guest_wall_ms: self.guest_wall_ms(),
            wall_drift_ms: self.wall_drift_ms(),
            accumulated_pause_ms: self.accumulated_pause_ms(),
            is_paused: self.is_paused(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_freezes_monotonic_and_deducts_elapsed_time() {
        let mut clock = DualClock::new(1_000);
        clock.advance_host(1_500);
        assert_eq!(clock.guest_monotonic(), Duration::from_millis(500));

        clock.pause();
        clock.advance_host(61_500);
        assert_eq!(clock.guest_monotonic(), Duration::from_millis(500));
        assert_eq!(clock.accumulated_pause_ms(), 60_000);

        let paused = clock.resume();
        assert_eq!(paused, Duration::from_secs(60));
        assert_eq!(clock.guest_monotonic(), Duration::from_millis(500));
        assert_eq!(clock.wall_drift_ms(), -60_000);

        clock.advance_host(62_000);
        assert_eq!(clock.guest_monotonic(), Duration::from_millis(1_000));
    }

    #[test]
    fn relax_and_snap_align_wall_clock_only_when_unpaused() {
        let mut clock = DualClock::new(10_000);
        clock.pause();
        clock.advance_host(20_000);
        // Relaxing while paused is a no-op.
        clock.relax_wall_toward_host(Duration::from_secs(5));
        assert_eq!(clock.guest_wall_ms(), 10_000);

        clock.resume();
        assert_eq!(clock.wall_drift_ms(), -10_000);

        clock.relax_wall_toward_host(Duration::from_secs(4));
        assert_eq!(clock.wall_drift_ms(), -6_000);

        clock.snap_wall_to_host();
        assert_eq!(clock.wall_drift_ms(), 0);
        assert_eq!(clock.guest_wall_ms(), 20_000);
    }
}
