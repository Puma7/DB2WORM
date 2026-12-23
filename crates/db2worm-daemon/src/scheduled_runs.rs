//! Journal of scheduled backups that were dispatched but have not finished yet.
//!
//! The scheduler watermark only says which minutes were evaluated. A run that was still queued or
//! running when the daemon stopped would therefore be lost until its next regular time. The journal
//! keeps such runs, and the next daemon start dispatches each of them once more.

use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use db2worm_core::OperationId;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::ServerRole;
use crate::config::DaemonConfig;
use crate::scheduler::{ScheduledAction, validate_action_for_mode};

const SCHEDULED_RUNS_FILE: &str = "scheduled_runs.json";
/// Older interrupted runs are not repeated; same limit as the scheduler's catch-up.
const MAX_RETRY_AGE_HOURS: i64 = 24;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ScheduledRun {
    pub operation_id: OperationId,
    /// `None` for the legacy top-level `[schedule]`.
    pub job_id: Option<String>,
    pub action: ScheduledAction,
    pub dispatched_utc: DateTime<Utc>,
    /// The run already is the repetition of an interrupted one and is not repeated again.
    #[serde(default)]
    pub retried: bool,
    /// `job_id` names a `[[file_jobs]]` entry, not one of `[[jobs]]`.
    #[serde(default)]
    pub is_file_job: bool,
}

impl ScheduledRun {
    /// The file backup job, if this is one.
    pub fn file_job_id(&self) -> Option<&str> {
        self.job_id.as_deref().filter(|_| self.is_file_job)
    }
}

#[derive(Debug, Default)]
pub(crate) struct ScheduledRuns {
    runs: Vec<ScheduledRun>,
    dirty: bool,
}

impl ScheduledRuns {
    /// Reads the runs that the previous daemon process left unfinished. An unreadable journal only
    /// costs the repetition, so it is reported and dropped.
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join(SCHEDULED_RUNS_FILE);
        let runs = match std::fs::read(&path) {
            Ok(raw) => serde_json::from_slice(&raw).unwrap_or_else(|err| {
                warn!(path = %path.display(), error = %err, "Corrupt journal of scheduled runs; interrupted backups are not repeated");
                Vec::new()
            }),
            Err(err) => {
                if err.kind() != std::io::ErrorKind::NotFound {
                    warn!(path = %path.display(), error = %err, "Failed to read the journal of scheduled runs; interrupted backups are not repeated");
                }
                Vec::new()
            }
        };
        Self { runs, dirty: false }
    }

    /// Takes all runs of the previous process and returns those that are worth repeating.
    pub fn take_retryable(&mut self, cfg: &DaemonConfig, now: DateTime<Utc>) -> Vec<ScheduledRun> {
        self.dirty |= !self.runs.is_empty();
        std::mem::take(&mut self.runs)
            .into_iter()
            .filter(|run| is_retryable(run, cfg, now))
            .collect()
    }

    pub fn record(&mut self, run: ScheduledRun) {
        if !self
            .runs
            .iter()
            .any(|known| known.operation_id == run.operation_id)
        {
            self.runs.push(run);
            self.dirty = true;
        }
    }

    /// Drops every run that `is_settled` reports as finished.
    pub fn settle(&mut self, is_settled: impl Fn(OperationId) -> bool) {
        let before = self.runs.len();
        self.runs.retain(|run| !is_settled(run.operation_id));
        self.dirty |= self.runs.len() != before;
    }

    /// Writes the journal when it changed since the last save.
    pub fn save_if_changed(&mut self, data_dir: &Path) {
        if !self.dirty {
            return;
        }
        match crate::write_json_atomic(data_dir, SCHEDULED_RUNS_FILE, &self.runs) {
            Ok(()) => self.dirty = false,
            Err(err) => warn!(error = %err, "Failed to persist the journal of scheduled runs"),
        }
    }
}

fn is_retryable(run: &ScheduledRun, cfg: &DaemonConfig, now: DateTime<Utc>) -> bool {
    let age = now.signed_duration_since(run.dispatched_utc);
    if run.retried
        || age > Duration::hours(MAX_RETRY_AGE_HOURS)
        || cfg.server.role == ServerRole::Hotspare
    {
        return false;
    }
    if let Some(id) = run.file_job_id() {
        // The operating mode only protects the backup chain of databases.
        return cfg.file_jobs.iter().any(|job| job.enabled && job.id == id);
    }
    if validate_action_for_mode(cfg.mode, run.action).is_err() {
        return false;
    }
    match &run.job_id {
        Some(id) => cfg.jobs.iter().any(|job| {
            job.enabled && job.schedule.run_missed_backups && job.id.eq_ignore_ascii_case(id)
        }),
        None => cfg.runs_legacy_schedule(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::config::OperatingMode;
    use crate::jobs::BackupJobConfig;

    fn run(job_id: Option<&str>, action: ScheduledAction, now: DateTime<Utc>) -> ScheduledRun {
        ScheduledRun {
            operation_id: OperationId::new(),
            job_id: job_id.map(str::to_string),
            action,
            dispatched_utc: now,
            retried: false,
            is_file_job: false,
        }
    }

    fn production_config() -> DaemonConfig {
        let job = BackupJobConfig {
            id: "nightly".to_string(),
            enabled: true,
            ..BackupJobConfig::default()
        };
        DaemonConfig {
            mode: OperatingMode::Production,
            jobs: vec![job],
            ..DaemonConfig::default()
        }
    }

    #[test]
    fn unfinished_runs_survive_a_restart_and_finished_ones_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        let mut runs = ScheduledRuns::load(dir.path());
        runs.save_if_changed(dir.path());
        assert!(!dir.path().join(SCHEDULED_RUNS_FILE).exists());

        let done = run(Some("nightly"), ScheduledAction::Log, now);
        let open = run(Some("NIGHTLY"), ScheduledAction::FullRegular, now);
        runs.record(done.clone());
        runs.record(open.clone());
        runs.record(open.clone());
        runs.settle(|id| id == done.operation_id);
        runs.save_if_changed(dir.path());

        let cfg = production_config();
        let mut next = ScheduledRuns::load(dir.path());
        assert_eq!(next.take_retryable(&cfg, now), vec![open]);
        next.save_if_changed(dir.path());
        assert!(
            ScheduledRuns::load(dir.path())
                .take_retryable(&cfg, now)
                .is_empty()
        );

        std::fs::write(dir.path().join(SCHEDULED_RUNS_FILE), b"{broken").unwrap();
        assert!(ScheduledRuns::load(dir.path()).runs.is_empty());
    }

    #[test]
    fn only_current_and_wanted_runs_are_repeated() {
        let now = Utc::now();
        let cfg = production_config();
        let full = run(Some("nightly"), ScheduledAction::FullRegular, now);
        assert!(is_retryable(&full, &cfg, now));
        assert!(is_retryable(&full, &cfg, now + Duration::hours(24)));
        assert!(!is_retryable(&full, &cfg, now + Duration::hours(25)));

        let mut again = full.clone();
        again.retried = true;
        assert!(!is_retryable(&again, &cfg, now));
        let unknown = run(Some("removed"), ScheduledAction::Log, now);
        assert!(!is_retryable(&unknown, &cfg, now));
        // Named jobs exist, so the legacy schedule is not active.
        let legacy = run(None, ScheduledAction::FullRegular, now);
        assert!(!is_retryable(&legacy, &cfg, now));

        let mut test_mode = production_config();
        test_mode.mode = OperatingMode::Test;
        assert!(!is_retryable(&full, &test_mode, now));
        let mut hotspare = production_config();
        hotspare.server.role = ServerRole::Hotspare;
        assert!(!is_retryable(&full, &hotspare, now));
        let mut no_catch_up = production_config();
        no_catch_up.jobs[0].schedule.run_missed_backups = false;
        assert!(!is_retryable(&full, &no_catch_up, now));
        let mut disabled = production_config();
        disabled.jobs[0].enabled = false;
        assert!(!is_retryable(&full, &disabled, now));

        let mut file_run = run(Some("images"), ScheduledAction::FullRegular, now);
        file_run.is_file_job = true;
        assert!(!is_retryable(&file_run, &cfg, now));
        let mut files = test_mode;
        files.file_jobs = vec![crate::file_jobs::FileJobConfig {
            id: "images".to_string(),
            enabled: true,
            ..Default::default()
        }];
        assert!(is_retryable(&file_run, &files, now));
        assert!(!is_retryable(&file_run, &files, now + Duration::hours(25)));
        files.file_jobs[0].enabled = false;
        assert!(!is_retryable(&file_run, &files, now));

        let mut legacy_only = production_config();
        legacy_only.jobs.clear();
        assert!(is_retryable(&legacy, &legacy_only, now));
    }
}
