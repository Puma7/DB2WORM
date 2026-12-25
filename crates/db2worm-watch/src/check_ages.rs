//! How long the contents of the stored files have gone without a confirmed checksum check.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use db2worm_core::OperationId;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::audit::WatchConfig;

/// Part of the checksum caches. Caches of older versions do not have it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CheckAges {
    /// Since when a file without a usable checksum waits for its check: first seen, or last
    /// confirmed before it changed.
    #[serde(default)]
    waiting_since: HashMap<String, i64>,
    /// The limit in hours and since when it applies. Checks from before were not made for it, so an
    /// update or a shorter limit does not raise an alarm at once.
    #[serde(default)]
    limit: Option<(i64, i64)>,
}

/// A stored file whose checksum can be compared, by its key in the cache.
pub(crate) struct CheckableFile {
    pub(crate) key: String,
    pub(crate) file_name: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct CheckAgeSummary {
    pub(crate) oldest_check_at_utc: Option<DateTime<Utc>>,
    pub(crate) overdue: usize,
    pub(crate) problem: Option<String>,
}

impl CheckAges {
    /// Keeps the time of the last check of a file whose cached checksum no longer counts.
    pub(crate) fn invalidated(&mut self, key: &str, verified_at_epoch: i64) {
        self.waiting_since
            .entry(key.to_string())
            .or_insert(verified_at_epoch);
    }

    /// Whether the file changed since its last check or was never checked.
    pub(crate) fn is_waiting(&self, key: &str) -> bool {
        self.waiting_since.contains_key(key)
    }

    /// Compares the last check of every file with the limit, at the end of an audit. `checked_at`
    /// gives the time of the last check from the cache, `seen` holds the keys that still exist.
    pub(crate) fn summarize(
        &mut self,
        cfg: &WatchConfig,
        op_id: OperationId,
        now_epoch: i64,
        files: &[CheckableFile],
        seen: &HashSet<String>,
        checked_at: impl Fn(&str) -> Option<i64>,
    ) -> CheckAgeSummary {
        let limit_hours = cfg.scrub_max_age_hours;
        let limit_from = match self.limit {
            Some((hours, from)) if hours == limit_hours && from <= now_epoch => from,
            _ => now_epoch,
        };
        self.limit = Some((limit_hours, limit_from));
        // A time in the future comes from a wrong clock and proves nothing.
        let checked_at = |key: &str| checked_at(key).filter(|at| *at <= now_epoch);
        self.waiting_since
            .retain(|key, _| seen.contains(key) && checked_at(key).is_none());

        let mut oldest: Option<(i64, &str)> = None;
        let mut overdue = 0usize;
        for file in files {
            let since = match checked_at(&file.key) {
                Some(at) => at,
                None => {
                    let since = self
                        .waiting_since
                        .entry(file.key.clone())
                        .or_insert(now_epoch);
                    *since = (*since).min(now_epoch);
                    *since
                }
            };
            if oldest.is_none_or(|(at, _)| since < at) {
                oldest = Some((since, &file.file_name));
            }
            let late_secs = now_epoch - since.max(limit_from);
            overdue += usize::from(limit_hours > 0 && late_secs > limit_hours.saturating_mul(3600));
        }
        // Without numbers and names: a text that changes with every audit would alert every time.
        let problem = (overdue > 0).then(|| {
            format!(
                "The contents of some archives or recovery sidecars have not been checked for more than {limit_hours} h, so damage could go unnoticed. Next step: Give the checks more time with DB2WORM_SCRUB_MAX_MINUTES (0 = no limit) or look for a slow storage"
            )
        });
        if let Some((_, file_name)) = oldest.filter(|_| overdue > 0) {
            warn!(operation_id = %op_id, overdue, oldest = %file_name, limit_hours, "Checksum checks are overdue");
        }
        CheckAgeSummary {
            oldest_check_at_utc: oldest.and_then(|(at, _)| DateTime::from_timestamp(at, 0)),
            overdue,
            problem,
        }
    }

    /// While the contents are not checked at all, no limit runs.
    pub(crate) fn suspend(&mut self) {
        self.limit = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3600;

    fn summarize(
        ages: &mut CheckAges,
        limit_hours: i64,
        now_epoch: i64,
        checked: &[(&str, i64)],
    ) -> (Option<i64>, usize) {
        let cfg = WatchConfig {
            scrub_max_age_hours: limit_hours,
            ..WatchConfig::default()
        };
        let files = ["a", "b"].map(|name| CheckableFile {
            key: name.to_string(),
            file_name: format!("{name}.lzl"),
        });
        let seen = files.iter().map(|f| f.key.clone()).collect();
        let summary = ages.summarize(&cfg, OperationId::new(), now_epoch, &files, &seen, |key| {
            checked.iter().find(|(k, _)| *k == key).map(|(_, at)| *at)
        });
        assert_eq!(summary.problem.is_some(), summary.overdue > 0);
        (
            summary.oldest_check_at_utc.map(|t| t.timestamp()),
            summary.overdue,
        )
    }

    #[test]
    fn unchecked_files_count_from_when_they_were_first_seen() {
        let mut ages = CheckAges::default();
        let start = 1_000 * HOUR;
        assert_eq!(summarize(&mut ages, 72, start, &[]), (Some(start), 0));
        let a = [("a", start + HOUR)];
        let at_limit = start + 72 * HOUR;
        assert_eq!(summarize(&mut ages, 72, at_limit, &a), (Some(start), 0));
        assert_eq!(summarize(&mut ages, 72, at_limit + 1, &a), (Some(start), 1));
        let both = [a[0], ("b", at_limit + 1)];
        assert_eq!(
            summarize(&mut ages, 72, at_limit + 1, &both),
            (Some(start + HOUR), 0)
        );
        // The check made the waiting time void.
        assert!(ages.waiting_since.is_empty());
        // Without a limit nothing is overdue, but the age stays visible.
        let later = start + 1_000 * HOUR;
        assert_eq!(
            summarize(&mut ages, 0, later, &both),
            (Some(start + HOUR), 0)
        );
    }

    #[test]
    fn a_new_limit_starts_now_and_a_wrong_clock_proves_nothing() {
        // An old cache, or a limit that got shorter: the old checks were not late.
        let mut ages = CheckAges::default();
        let now = 1_000 * HOUR;
        let old = [("a", now - 160 * HOUR), ("b", now)];
        assert_eq!(summarize(&mut ages, 72, now, &old).1, 0);
        assert_eq!(summarize(&mut ages, 72, now + 73 * HOUR, &old).1, 2);
        assert_eq!(summarize(&mut ages, 48, now + 73 * HOUR, &old).1, 0);
        ages.suspend();
        assert_eq!(summarize(&mut ages, 48, now + 200 * HOUR, &old).1, 0);

        let mut ages = CheckAges::default();
        let future = [("a", now + 9_000 * HOUR), ("b", now + 80 * HOUR)];
        assert_eq!(summarize(&mut ages, 72, now, &future).0, Some(now));
        assert_eq!(summarize(&mut ages, 72, now + 100 * HOUR, &future).1, 1);
    }

    #[test]
    fn a_changed_file_keeps_the_time_of_its_last_check() {
        let mut ages = CheckAges::default();
        let now = 1_000 * HOUR;
        summarize(&mut ages, 72, now, &[("a", now), ("b", now)]);
        ages.invalidated("a", now);
        let later = now + 73 * HOUR;
        ages.invalidated("a", later);
        assert_eq!(
            summarize(&mut ages, 72, later, &[("b", later)]),
            (Some(now), 1)
        );
    }
}
