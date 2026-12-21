use std::time::{Duration, Instant};

/// Default wall-clock outage resilience window (`600 s` = 10 minutes per consecutive stall).
/// Allows multi-GB SMB3 and S3 backups to ride out 2–5+ minute Internet, ISP router, or Tailscale
/// tunnel outages cleanly without aborting or restarting from byte 0.
pub const DEFAULT_OUTAGE_TOLERANCE_SECS: u64 = 600;

/// Maximum configurable outage resilience window (`3600 s` = 1 hour).
pub const MAX_OUTAGE_TOLERANCE_SECS: u64 = 3600;

#[cfg(not(test))]
const DEFAULT_BACKOFF_SCHEDULE: &[Duration] = &[
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
    Duration::from_secs(20),
    Duration::from_secs(30),
];

#[cfg(test)]
const DEFAULT_BACKOFF_SCHEDULE: &[Duration] = &[
    Duration::from_millis(1),
    Duration::from_millis(2),
    Duration::from_millis(4),
    Duration::from_millis(8),
    Duration::from_millis(10),
    Duration::from_millis(15),
];

/// Wall-clock backoff policy governing inline reconnect/retry loops during network outages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutageRetryPolicy {
    pub max_outage: Duration,
    pub backoff_schedule: &'static [Duration],
}

impl OutageRetryPolicy {
    /// Builds a policy from an operator-configured tolerance in seconds (`0` disables retries;
    /// values above [`MAX_OUTAGE_TOLERANCE_SECS`] are clamped).
    #[must_use]
    pub const fn from_tolerance_secs(secs: u64) -> Self {
        let clamped = if secs > MAX_OUTAGE_TOLERANCE_SECS {
            MAX_OUTAGE_TOLERANCE_SECS
        } else {
            secs
        };
        Self {
            max_outage: Duration::from_secs(clamped),
            backoff_schedule: DEFAULT_BACKOFF_SCHEDULE,
        }
    }

    /// Disables outage retries completely (fail-fast mode for interactive connectivity tests).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            max_outage: Duration::ZERO,
            backoff_schedule: DEFAULT_BACKOFF_SCHEDULE,
        }
    }

    /// Custom policy constructor for deterministic tests and specialized callers.
    #[must_use]
    pub const fn with_schedule(
        max_outage: Duration,
        backoff_schedule: &'static [Duration],
    ) -> Self {
        Self {
            max_outage,
            backoff_schedule,
        }
    }
}

impl Default for OutageRetryPolicy {
    fn default() -> Self {
        Self::from_tolerance_secs(DEFAULT_OUTAGE_TOLERANCE_SECS)
    }
}

/// Stateful, progress-resetting wall-clock budget for riding out transient storage/network outages.
///
/// Each consecutive failure advances along the capped exponential backoff schedule until
/// `elapsed_in_stall >= policy.max_outage`. Whenever forward progress occurs (e.g., bytes ACK'd
/// on an SMB3 stream or an S3 part completes), calling [`Self::record_progress`] resets the
/// consecutive outage timer and attempt counter so multiple independent outages during a
/// multi-hour transfer each receive a full recovery window.
#[derive(Debug, Clone)]
pub struct OutageBudget {
    policy: OutageRetryPolicy,
    stall_started_at: Option<Instant>,
    consecutive_attempts: usize,
    total_recoveries: u32,
}

impl OutageBudget {
    #[must_use]
    pub const fn new(policy: OutageRetryPolicy) -> Self {
        Self {
            policy,
            stall_started_at: None,
            consecutive_attempts: 0,
            total_recoveries: 0,
        }
    }

    #[must_use]
    pub const fn max_outage(&self) -> Duration {
        self.policy.max_outage
    }

    #[must_use]
    pub const fn consecutive_attempts(&self) -> usize {
        self.consecutive_attempts
    }

    #[must_use]
    pub const fn total_recoveries(&self) -> u32 {
        self.total_recoveries
    }

    #[must_use]
    pub fn elapsed_in_stall(&self, now: Instant) -> Duration {
        self.stall_started_at.map_or(Duration::ZERO, |started| {
            now.saturating_duration_since(started)
        })
    }

    /// Marks forward transfer progress, resetting the consecutive outage clock and attempt counter.
    pub fn record_progress(&mut self) {
        if self.stall_started_at.is_some() || self.consecutive_attempts > 0 {
            self.total_recoveries = self.total_recoveries.saturating_add(1);
            self.stall_started_at = None;
            self.consecutive_attempts = 0;
        }
    }

    /// Computes the next backoff delay for a transient failure at `now`, or `None` once the
    /// outage tolerance budget has been exhausted.
    pub fn next_delay_at(&mut self, now: Instant) -> Option<Duration> {
        if self.policy.max_outage.is_zero() {
            return None;
        }
        let started = *self.stall_started_at.get_or_insert(now);
        let elapsed = now.saturating_duration_since(started);
        if elapsed >= self.policy.max_outage {
            return None;
        }
        let remaining = self.policy.max_outage.saturating_sub(elapsed);
        let base_delay = self
            .policy
            .backoff_schedule
            .get(self.consecutive_attempts)
            .or_else(|| self.policy.backoff_schedule.last())
            .copied()
            .unwrap_or(Duration::from_secs(1));
        let capped = base_delay.min(remaining);
        self.consecutive_attempts = self.consecutive_attempts.saturating_add(1);
        Some(capped)
    }

    /// Computes the next backoff delay at `Instant::now()`.
    pub fn next_delay(&mut self) -> Option<Duration> {
        self.next_delay_at(Instant::now())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn policy_clamps_max_and_disabled_returns_none_immediately() {
        assert_eq!(
            OutageRetryPolicy::default().max_outage,
            Duration::from_secs(DEFAULT_OUTAGE_TOLERANCE_SECS)
        );
        assert_eq!(
            OutageRetryPolicy::from_tolerance_secs(99_999).max_outage,
            Duration::from_secs(MAX_OUTAGE_TOLERANCE_SECS)
        );
        assert_eq!(
            OutageRetryPolicy::from_tolerance_secs(MAX_OUTAGE_TOLERANCE_SECS).max_outage,
            Duration::from_secs(MAX_OUTAGE_TOLERANCE_SECS)
        );

        let mut disabled = OutageBudget::new(OutageRetryPolicy::disabled());
        assert_eq!(disabled.max_outage(), Duration::ZERO);
        assert_eq!(disabled.next_delay(), None);
        assert_eq!(disabled.consecutive_attempts(), 0);
    }

    #[test]
    fn outage_budget_rides_out_multi_minute_disconnect_and_resets_after_progress() {
        const PROD_SCHEDULE: &[Duration] = &[
            Duration::from_secs(2),
            Duration::from_secs(4),
            Duration::from_secs(8),
            Duration::from_secs(15),
            Duration::from_secs(20),
            Duration::from_secs(30),
        ];
        let policy = OutageRetryPolicy::with_schedule(Duration::from_secs(300), PROD_SCHEDULE);
        let mut budget = OutageBudget::new(policy);

        let t0 = Instant::now();
        assert_eq!(budget.elapsed_in_stall(t0), Duration::ZERO);

        // Simulate a 3-minute (180 s) continuous outage: advances through full backoff schedule
        // without exhausting the 300 s budget.
        let mut cursor = t0;
        let expected_first_six = [2u64, 4, 8, 15, 20, 30];
        for (idx, exp_secs) in expected_first_six.iter().enumerate() {
            let d = budget.next_delay_at(cursor).expect("within 300 s budget");
            assert_eq!(d, Duration::from_secs(*exp_secs));
            assert_eq!(budget.consecutive_attempts(), idx + 1);
            cursor += d;
        }
        // Further retries stay capped at 30 s through 180 s+.
        while cursor.duration_since(t0) < Duration::from_secs(180) {
            let d = budget.next_delay_at(cursor).expect("within 300 s budget");
            assert_eq!(d, Duration::from_secs(30));
            cursor += d;
        }
        assert!(budget.elapsed_in_stall(cursor) >= Duration::from_secs(180));
        assert_eq!(budget.total_recoveries(), 0);

        // Link recovers and bytes flow -> outage clock & attempt counter reset cleanly.
        budget.record_progress();
        assert_eq!(budget.consecutive_attempts(), 0);
        assert_eq!(budget.total_recoveries(), 1);
        assert_eq!(budget.elapsed_in_stall(cursor), Duration::ZERO);
        // Repeated record_progress without an intervening stall is a no-op.
        budget.record_progress();
        assert_eq!(budget.total_recoveries(), 1);

        // Second independent outage starts back at 2 s and gets a fresh 300 s window.
        let t2 = cursor + Duration::from_secs(600);
        assert_eq!(budget.next_delay_at(t2), Some(Duration::from_secs(2)));
        assert_eq!(
            budget.next_delay_at(t2 + Duration::from_secs(295)),
            Some(Duration::from_secs(4))
        );
        // Final retry clamps remaining time so we never overshoot max_outage.
        assert_eq!(
            budget.next_delay_at(t2 + Duration::from_secs(298)),
            Some(Duration::from_secs(2))
        );
        // At exact budget exhaustion, returns None.
        assert_eq!(budget.next_delay_at(t2 + Duration::from_secs(300)), None);
    }

    #[test]
    fn empty_schedule_falls_back_to_one_second_without_spinning() {
        let policy = OutageRetryPolicy::with_schedule(Duration::from_secs(5), &[]);
        let mut budget = OutageBudget::new(policy);
        let t0 = Instant::now();
        assert_eq!(budget.next_delay_at(t0), Some(Duration::from_secs(1)));
        assert_eq!(budget.next_delay_at(t0 + Duration::from_secs(5)), None);
    }
}
