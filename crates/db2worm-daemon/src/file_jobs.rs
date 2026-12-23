//! Settings and schedule of the backup jobs for files and folders (Beta).

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use db2worm_core::file_index::archive_path;
use serde::{Deserialize, Serialize};

use crate::config::{DaemonConfig, OperatingMode};
use crate::jobs::{ArchiveFormat, JobScheduleConfig, slugify_id};
use crate::schedule_clock::{ScheduleClock, due_job_runs, next_job_run};
use crate::scheduler::ScheduledAction;

/// Prefix of the alert scope and of the coordinator key of a file backup job.
pub const FILE_JOB_SCOPE: &str = "files:";

pub const MAX_FULL_EVERY_DAYS: u32 = 366;

/// One `[[file_jobs]]` entry. Its files go to the same storage as the databases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileJobConfig {
    /// Also the folder name on the storage, so it never changes.
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub folders: Vec<PathBuf>,
    /// Names like `*.tmp`, or paths like `/srv/images/cache`. `*` and `?` are wildcards.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// Start time in `server.timezone`, whatever `schedule_time_basis` says.
    pub start_hour: u32,
    pub start_minute: u32,
    /// ISO weekdays, 1 = Monday to 7 = Sunday.
    pub weekdays: Vec<u32>,
    /// The runs in between store only new and changed files.
    pub full_every_days: u32,
    /// `seven_zip` or `lz_lab`.
    pub format: ArchiveFormat,
    pub encrypt: bool,
}

impl Default for FileJobConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            folders: Vec::new(),
            exclude: Vec::new(),
            start_hour: 20,
            start_minute: 0,
            weekdays: (1..=7).collect(),
            full_every_days: 30,
            format: ArchiveFormat::SevenZip,
            encrypt: true,
        }
    }
}

impl FileJobConfig {
    fn schedule(&self) -> JobScheduleConfig {
        JobScheduleConfig {
            full_interval_hours: 24,
            full_hour_utc: self.start_hour,
            full_minute_utc: self.start_minute,
            run_weekdays: self.weekdays.clone(),
            diff_enabled: false,
            log_enabled: false,
            ..JobScheduleConfig::default()
        }
    }

    #[must_use]
    pub fn is_due(
        &self,
        cfg: &DaemonConfig,
        last_check: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> bool {
        // The operating mode protects the backup chain of a database. Files have none.
        !due_job_runs(
            &self.schedule(),
            OperatingMode::Production,
            ScheduleClock::Local(cfg.time_zone()),
            last_check,
            now,
        )
        .is_empty()
    }

    #[must_use]
    pub fn next_run(&self, cfg: &DaemonConfig, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        next_job_run(
            &self.schedule(),
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            ScheduleClock::Local(cfg.time_zone()),
            after,
        )
    }

    #[must_use]
    pub fn alert_scope(&self) -> String {
        format!("{FILE_JOB_SCOPE}{}", self.id)
    }
}

/// Checks all `[[file_jobs]]`. The messages say what to change.
pub fn validate_file_jobs(jobs: &[FileJobConfig]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for job in jobs {
        let name = job.name.trim();
        if name.is_empty() {
            return Err("a file backup job needs a name".to_string());
        }
        if job.id.is_empty() || slugify_id(&job.id) != job.id {
            return Err(format!(
                "file backup job '{name}': the id '{}' may only contain a-z, 0-9 and single dashes",
                job.id
            ));
        }
        if !seen.insert(job.id.as_str()) {
            return Err(format!(
                "file backup job '{name}': another job already uses the id '{}'; choose another name",
                job.id
            ));
        }
        if job.start_hour > 23 || job.start_minute > 59 {
            return Err(format!(
                "file backup job '{name}': the start time is invalid"
            ));
        }
        if job.weekdays.is_empty() || job.weekdays.iter().any(|day| !(1..=7).contains(day)) {
            return Err(format!(
                "file backup job '{name}': choose at least one weekday (1 = Monday to 7 = Sunday)"
            ));
        }
        if !(1..=MAX_FULL_EVERY_DAYS).contains(&job.full_every_days) {
            return Err(format!(
                "file backup job '{name}': full_every_days must be within 1..={MAX_FULL_EVERY_DAYS}"
            ));
        }
        if !matches!(job.format, ArchiveFormat::SevenZip | ArchiveFormat::LzLab) {
            return Err(format!(
                "file backup job '{name}': format must be seven_zip or lz_lab"
            ));
        }
        validate_folders(name, &job.folders)?;
    }
    Ok(())
}

fn validate_folders(job: &str, folders: &[PathBuf]) -> Result<(), String> {
    if folders.is_empty() {
        return Err(format!(
            "file backup job '{job}': enter at least one folder"
        ));
    }
    let mut known: Vec<(String, String)> = Vec::new();
    for folder in folders {
        let shown = folder.display().to_string();
        let path = Some(folder)
            .filter(|f| f.is_absolute())
            .and_then(|_| archive_path(&shown))
            .ok_or_else(|| {
                format!(
                    "file backup job '{job}': '{shown}' is not a complete path, for example /srv/images or D:\\Images"
                )
            })?;
        for (other, other_shown) in &known {
            let is_inside = |inner: &str, outer: &str| {
                inner == outer || outer.is_empty() || inner.starts_with(&format!("{outer}/"))
            };
            if is_inside(&path, other) || is_inside(other, &path) {
                return Err(format!(
                    "file backup job '{job}': '{shown}' and '{other_shown}' overlap; keep only the outer folder"
                ));
            }
        }
        known.push((path, shown));
    }
    Ok(())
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
    fn invalid_jobs_are_refused_with_a_hint() {
        let check = |change: fn(&mut FileJobConfig)| {
            let mut changed = job();
            change(&mut changed);
            validate_file_jobs(&[changed]).unwrap_err()
        };
        assert_eq!(validate_file_jobs(&[job()]), Ok(()));
        assert!(check(|j| j.name = " ".to_string()).contains("needs a name"));
        assert!(check(|j| j.id = "../x".to_string()).contains("may only contain"));
        assert!(check(|j| j.start_hour = 24).contains("start time"));
        assert!(check(|j| j.start_minute = 60).contains("start time"));
        assert!(check(|j| j.weekdays.clear()).contains("weekday"));
        assert!(check(|j| j.weekdays = vec![8]).contains("weekday"));
        assert!(check(|j| j.full_every_days = 0).contains("full_every_days"));
        assert!(check(|j| j.full_every_days = 367).contains("full_every_days"));
        assert!(check(|j| j.format = ArchiveFormat::None).contains("format"));
        assert!(check(|j| j.folders.clear()).contains("at least one folder"));
        assert!(check(|j| j.folders = vec!["images".into()]).contains("complete path"));
        assert!(check(|j| j.folders.push(j.folders[0].join("cache"))).contains("overlap"));
        assert!(check(|j| j.folders.insert(0, j.folders[0].join("cache"))).contains("overlap"));
        assert!(
            validate_file_jobs(&[job(), job()])
                .unwrap_err()
                .contains("already uses the id")
        );
        let mut neighbour = job();
        neighbour.folders.push(if cfg!(windows) {
            r"D:\Images2".into()
        } else {
            "/srv/images2".into()
        });
        assert_eq!(validate_file_jobs(&[neighbour]), Ok(()));
    }

    #[test]
    fn a_job_runs_at_local_time_in_test_mode_too() {
        let mut cfg = DaemonConfig::default();
        cfg.server.timezone = "Europe/Berlin".to_string();
        assert_eq!(cfg.mode, OperatingMode::Test);
        let at = |raw: &str| raw.parse::<DateTime<Utc>>().unwrap();
        // 2026-12-23 is a Wednesday; 20:00 in Berlin is 19:00 UTC.
        let mut images = job();
        let due = |job: &FileJobConfig, from, to| job.is_due(&cfg, Some(at(from)), at(to));
        assert!(due(&images, "2026-12-23T18:59:30Z", "2026-12-23T19:00:10Z"));
        assert!(!due(
            &images,
            "2026-12-23T19:00:10Z",
            "2026-12-23T19:01:10Z"
        ));
        // The server was off at that time.
        assert!(due(&images, "2026-12-23T18:00:00Z", "2026-12-23T22:00:00Z"));
        assert_eq!(
            images.next_run(&cfg, at("2026-12-23T19:00:10Z")),
            Some(at("2026-12-24T19:00:00Z"))
        );
        images.weekdays = vec![1];
        assert!(!due(
            &images,
            "2026-12-23T18:59:30Z",
            "2026-12-23T19:00:10Z"
        ));
        assert_eq!(
            images.next_run(&cfg, at("2026-12-23T19:00:10Z")),
            Some(at("2026-12-28T19:00:00Z"))
        );
    }
}
