//! Drops open incidents whose job, task or action no longer runs. The dead-man's switch is pinged
//! only when no incident is open, so an orphaned one would silence it forever.

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{DatabaseEngine, NetworkProfile, is_system_database};
use db2worm_notify::{AlertState, ScopedIncident};
use tracing::{info, warn};

use crate::config::{DaemonConfig, OperatingMode};
use crate::jobs::{BackupJobConfig, ServerRole};
use crate::schedule_clock::next_run;
use crate::scheduler::ScheduledAction;

/// No later run settles the failure of an action that only ran by hand (a restore test, the FULL of
/// a failed cutover). It stays visible this long after it failed.
const UNSCHEDULED_INCIDENT_HOURS: i64 = 24;

/// Persists the pruned `daemon_alert_state.json`. Call with the full configuration, not with the
/// per-job copy that carries synthetic `databases`.
pub(crate) async fn prune_orphaned_alert_scopes(cfg: &DaemonConfig) {
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let path = cfg.data_dir.join("daemon_alert_state.json");
    if !path.is_file() {
        return;
    }
    let Ok(mut state) = AlertState::load(&path) else {
        return;
    };
    let before = state.scoped.len();
    let now = Utc::now();
    state
        .scoped
        .retain(|scope, incident| is_live_scope(cfg, scope, incident, now));
    if state.scoped.len() == before {
        return;
    }
    info!(
        removed = before - state.scoped.len(),
        "Closed open incidents of jobs and actions that no longer run"
    );
    if let Err(err) = state.save(&path) {
        warn!(error = %err, "Could not save alert state after closing orphaned incidents");
    }
}

fn is_live_scope(
    cfg: &DaemonConfig,
    scope: &str,
    incident: &ScopedIncident,
    now: DateTime<Utc>,
) -> bool {
    // What follows the ID, or `None` when the scope belongs to another ID.
    let tail_after = |rest: &str, id: &str| {
        rest.strip_prefix(id.trim().to_ascii_lowercase().as_str())
            .filter(|tail| tail.is_empty() || tail.starts_with(':'))
            .map(|tail| tail.trim_start_matches(':').to_string())
    };
    let failed_recently = incident
        .last_failed_utc
        .or(incident.last_notified_utc)
        .is_some_and(|at| (now - at).abs() < Duration::hours(UNSCHEDULED_INCIDENT_HOURS));
    // Nothing on a standby server runs the backup jobs, so nothing would ever close their incidents.
    let backs_up = cfg.server.role != ServerRole::Hotspare;
    if let Some(rest) = scope.strip_prefix("job:") {
        cfg.jobs.iter().filter(|j| j.enabled).any(|job| {
            tail_after(rest, &job.id).is_some_and(|action| {
                if action == "post_script" {
                    return backs_up && runs_post_script(job);
                }
                failed_recently
                    || parse_action(&action).is_some_and(|a| is_scheduled(cfg, job, a, now))
            })
        })
    } else if let Some(rest) = scope.strip_prefix("standby:") {
        cfg.restore_tasks
            .iter()
            .any(|t| t.enabled && tail_after(rest, &t.id).is_some())
    } else if let Some(id) = scope.strip_prefix(crate::file_jobs::FILE_JOB_SCOPE) {
        // Only a later run closes the incident, so a paused job must not leave one behind.
        backs_up && cfg.file_jobs.iter().any(|j| j.enabled && j.id == id)
    } else if scope.starts_with("tailscale.") {
        cfg.network_profile == NetworkProfile::TailscaleStrict
    } else if scope == crate::lzl_health::CHECK_SCOPE {
        crate::lzl_health::is_checked(cfg)
    } else if scope == crate::fleet::WATCHER_SCOPE {
        crate::fleet::expects_watcher(cfg)
    } else {
        // Bare action scopes belong to the legacy `[[databases]]` schedule.
        cfg.runs_legacy_schedule()
            && (failed_recently
                || parse_action(scope).is_none_or(|a| is_legacy_scheduled(cfg, a, now)))
    }
}

fn parse_action(name: &str) -> Option<ScheduledAction> {
    [
        ScheduledAction::FullCopyOnly,
        ScheduledAction::FullRegular,
        ScheduledAction::Diff,
        ScheduledAction::Log,
        ScheduledAction::RestoreTest,
    ]
    .into_iter()
    .find(|action| format!("{action:?}") == name)
}

fn runs_post_script(job: &BackupJobConfig) -> bool {
    job.scripts.enabled
        && job
            .scripts
            .after_backup_script
            .as_deref()
            .is_some_and(|script| !script.trim().is_empty())
}

fn is_scheduled(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    action: ScheduledAction,
    now: DateTime<Utc>,
) -> bool {
    // A `copy_only` job runs the regular FULL of the production schedule as COPY_ONLY.
    let planned = match (action, cfg.mode) {
        (ScheduledAction::FullRegular, _) if job.options.copy_only => return false,
        (ScheduledAction::FullCopyOnly, OperatingMode::Production) if job.options.copy_only => {
            ScheduledAction::FullRegular
        }
        (ScheduledAction::Diff | ScheduledAction::Log, _) if !job.takes_diff_and_log(cfg) => {
            return false;
        }
        _ => action,
    };
    cfg.server.role != ServerRole::Hotspare && job.next_run(cfg, planned, now).is_some()
}

fn is_legacy_scheduled(cfg: &DaemonConfig, action: ScheduledAction, now: DateTime<Utc>) -> bool {
    let mut enabled = cfg.databases.iter().filter(|d| d.enabled).peekable();
    // Without any database the schedule still runs and reports exactly that.
    if matches!(action, ScheduledAction::Diff | ScheduledAction::Log)
        && enabled.peek().is_some()
        && !enabled
            .any(|d| d.engine == DatabaseEngine::MsSql && !is_system_database(d.engine, &d.name))
    {
        return false;
    }
    cfg.server.role != ServerRole::Hotspare
        && next_run(&cfg.schedule, cfg.mode, action, cfg.schedule_clock(), now).is_some()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn job(id: &str, enabled: bool) -> BackupJobConfig {
        BackupJobConfig {
            id: id.to_string(),
            enabled,
            ..Default::default()
        }
    }

    async fn remaining(cfg: &DaemonConfig, scopes: &[&str]) -> Vec<String> {
        let path = cfg.data_dir.join("daemon_alert_state.json");
        let mut state = AlertState::default();
        for scope in scopes {
            state
                .scoped
                .insert((*scope).to_string(), ScopedIncident::default());
        }
        state.save(&path).unwrap();
        prune_orphaned_alert_scopes(cfg).await;
        AlertState::load(&path)
            .unwrap()
            .scoped
            .into_keys()
            .collect()
    }

    #[tokio::test]
    async fn only_incidents_of_active_jobs_survive() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            mode: OperatingMode::Production,
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        // No state file: nothing is created.
        prune_orphaned_alert_scopes(&cfg).await;
        assert!(!dir.path().join("daemon_alert_state.json").exists());

        // Pure legacy configuration keeps its bare action scopes.
        assert_eq!(remaining(&cfg, &["Log"]).await, ["Log"]);

        cfg.jobs = vec![job("Shop", true), job("off", false)];
        assert_eq!(
            remaining(
                &cfg,
                &[
                    "Log",
                    "job:gone:Log",
                    "job:off:Log",
                    "job:shop:Log",
                    "job:shop2:Log",
                    "standby:gone:sync",
                    "tailscale.derp",
                ],
            )
            .await,
            ["job:shop:Log"]
        );
        cfg.network_profile = NetworkProfile::TailscaleStrict;
        assert_eq!(
            remaining(&cfg, &["tailscale.derp"]).await,
            ["tailscale.derp"]
        );

        let file_job = |id: &str, enabled| crate::file_jobs::FileJobConfig {
            id: id.to_string(),
            enabled,
            ..Default::default()
        };
        cfg.file_jobs = vec![file_job("images", true), file_job("off", false)];
        let scopes = ["files:gone", "files:images", "files:off"];
        assert_eq!(remaining(&cfg, &scopes).await, ["files:images"]);
        cfg.server.role = ServerRole::Hotspare;
        assert!(remaining(&cfg, &scopes).await.is_empty());
        cfg.server.role = ServerRole::Backup;

        cfg.jobs.clear();
        cfg.restore_tasks = vec![crate::jobs::RestoreMirrorTaskConfig {
            id: "Mirror".to_string(),
            enabled: true,
            ..Default::default()
        }];
        let scopes = ["Log", "standby:mirror", "standby:mirror:sync", "standby:x"];
        assert_eq!(
            remaining(&cfg, &scopes).await,
            ["standby:mirror", "standby:mirror:sync"]
        );
        cfg.restore_tasks[0].enabled = false;
        assert!(remaining(&cfg, &scopes).await.is_empty());
    }

    #[test]
    fn incidents_of_actions_that_no_longer_run_are_closed() {
        let now = Utc::now();
        let mut cfg = DaemonConfig {
            jobs: vec![job("shop", true)],
            ..Default::default()
        };
        let live = |cfg: &DaemonConfig, action: &str, failed_hours_ago: i64| {
            let incident = ScopedIncident {
                last_failed_utc: Some(now - Duration::hours(failed_hours_ago)),
                ..Default::default()
            };
            is_live_scope(cfg, &format!("job:shop:{action}"), &incident, now)
        };
        // Test mode: a failed cutover is worth seeing, but only for a day.
        assert!(live(&cfg, "FullCopyOnly", 900));
        for action in ["FullRegular", "Log", "Diff", "RestoreTest"] {
            assert!(live(&cfg, action, 23), "{action}");
            assert!(!live(&cfg, action, 25), "{action}");
        }

        cfg.mode = OperatingMode::Production;
        for action in ["FullRegular", "Log", "Diff"] {
            assert!(live(&cfg, action, 900), "{action}");
        }
        assert!(!live(&cfg, "FullCopyOnly", 25));
        cfg.jobs[0].schedule.log_enabled = false;
        cfg.jobs[0].schedule.restore_test_enabled = true;
        assert!(!live(&cfg, "Log", 25) && live(&cfg, "RestoreTest", 900));
        cfg.jobs[0].options.copy_only = true;
        assert!(live(&cfg, "FullCopyOnly", 900) && !live(&cfg, "FullRegular", 25));

        // The script is switched off, so nothing can settle its failure.
        assert!(!live(&cfg, "post_script", 0));
        cfg.jobs[0].scripts.enabled = true;
        cfg.jobs[0].scripts.after_backup_script = Some("done.sh".to_string());
        assert!(live(&cfg, "post_script", 900));

        // The hotspare role pauses all backup jobs.
        cfg.server.role = ServerRole::Hotspare;
        assert!(!live(&cfg, "FullCopyOnly", 25));

        // The plain schedule follows the same rule. Files of older versions lack the failure time.
        let mut legacy = DaemonConfig::default();
        let old = ScopedIncident {
            last_notified_utc: Some(now - Duration::hours(25)),
            ..Default::default()
        };
        assert!(!is_live_scope(&legacy, "Log", &old, now));
        legacy.mode = OperatingMode::Production;
        assert!(is_live_scope(&legacy, "Log", &old, now));
        assert!(!is_live_scope(&legacy, "FullCopyOnly", &old, now));
    }

    #[tokio::test]
    async fn the_alert_about_a_watcher_ends_with_the_watcher() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let scope = crate::fleet::WATCHER_SCOPE;
        assert!(remaining(&cfg, &[scope]).await.is_empty());
        cfg.watcher_status_path = Some(dir.path().join("gone.json"));
        assert_eq!(remaining(&cfg, &[scope]).await, [scope]);
    }
}
