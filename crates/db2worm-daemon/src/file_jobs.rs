//! Schedule of the backup jobs for files and folders (Beta).

use chrono::{DateTime, Utc};
pub use db2worm_core::file_job::{
    FILE_JOB_SCOPE, FileJobConfig, MAX_FULL_EVERY_DAYS, validate_file_jobs,
};

use crate::config::{DaemonConfig, OperatingMode};
use crate::jobs::JobScheduleConfig;
use crate::schedule_clock::{ScheduleClock, due_job_runs, next_job_run};
use crate::scheduler::ScheduledAction;

fn schedule(job: &FileJobConfig) -> JobScheduleConfig {
    JobScheduleConfig {
        full_interval_hours: 24,
        full_hour_utc: job.start_hour,
        full_minute_utc: job.start_minute,
        run_weekdays: job.weekdays.clone(),
        diff_enabled: false,
        log_enabled: false,
        ..JobScheduleConfig::default()
    }
}

#[must_use]
pub fn is_due(
    job: &FileJobConfig,
    cfg: &DaemonConfig,
    last_check: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    // The operating mode protects the backup chain of a database. Files have none.
    !due_job_runs(
        &schedule(job),
        OperatingMode::Production,
        ScheduleClock::Local(cfg.time_zone()),
        last_check,
        now,
    )
    .is_empty()
}

#[must_use]
pub fn next_run(
    job: &FileJobConfig,
    cfg: &DaemonConfig,
    after: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    next_job_run(
        &schedule(job),
        OperatingMode::Production,
        ScheduledAction::FullRegular,
        ScheduleClock::Local(cfg.time_zone()),
        after,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn job() -> FileJobConfig {
        let folder = if cfg!(windows) {
            r"D:\Images"
        } else {
            "/srv/images"
        };
        FileJobConfig {
            id: "images".to_string(),
            name: "Images".to_string(),
            folders: vec![folder.into()],
            ..FileJobConfig::default()
        }
    }

    #[test]
    fn a_job_runs_at_local_time_in_test_mode_too() {
        let mut cfg = DaemonConfig::default();
        cfg.server.timezone = "Europe/Berlin".to_string();
        assert_eq!(cfg.mode, OperatingMode::Test);
        let at = |raw: &str| raw.parse::<DateTime<Utc>>().unwrap();
        // 2026-12-23 is a Wednesday; 20:00 in Berlin is 19:00 UTC.
        let mut images = job();
        let due = |job: &FileJobConfig, from, to| is_due(job, &cfg, Some(at(from)), at(to));
        assert!(due(&images, "2026-12-23T18:59:30Z", "2026-12-23T19:00:10Z"));
        assert!(!due(
            &images,
            "2026-12-23T19:00:10Z",
            "2026-12-23T19:01:10Z"
        ));
        // The server was off at that time.
        assert!(due(&images, "2026-12-23T18:00:00Z", "2026-12-23T22:00:00Z"));
        assert_eq!(
            next_run(&images, &cfg, at("2026-12-23T19:00:10Z")),
            Some(at("2026-12-24T19:00:00Z"))
        );
        images.weekdays = vec![1];
        assert!(!due(
            &images,
            "2026-12-23T18:59:30Z",
            "2026-12-23T19:00:10Z"
        ));
        assert_eq!(
            next_run(&images, &cfg, at("2026-12-23T19:00:10Z")),
            Some(at("2026-12-28T19:00:00Z"))
        );
    }
}
