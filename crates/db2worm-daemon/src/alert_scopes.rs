//! Drops open incidents whose job or task no longer runs. The dead-man's switch is pinged only when
//! no incident is open, so an orphaned one would silence it forever.

use db2worm_core::NetworkProfile;
use db2worm_notify::AlertState;
use tracing::{info, warn};

use crate::config::DaemonConfig;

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
    state.scoped.retain(|scope, _| is_live_scope(cfg, scope));
    if state.scoped.len() == before {
        return;
    }
    info!(
        removed = before - state.scoped.len(),
        "Closed open incidents of removed, renamed or disabled jobs"
    );
    if let Err(err) = state.save(&path) {
        warn!(error = %err, "Could not save alert state after closing orphaned incidents");
    }
}

fn is_live_scope(cfg: &DaemonConfig, scope: &str) -> bool {
    let belongs_to = |rest: &str, id: &str| {
        rest.strip_prefix(id.trim().to_ascii_lowercase().as_str())
            .is_some_and(|tail| tail.is_empty() || tail.starts_with(':'))
    };
    if let Some(rest) = scope.strip_prefix("job:") {
        cfg.jobs
            .iter()
            .any(|j| j.enabled && belongs_to(rest, &j.id))
    } else if let Some(rest) = scope.strip_prefix("standby:") {
        cfg.restore_tasks
            .iter()
            .any(|t| t.enabled && belongs_to(rest, &t.id))
    } else if scope.starts_with("tailscale.") {
        cfg.network_profile == NetworkProfile::TailscaleStrict
    } else {
        // Bare action scopes belong to the legacy `[[databases]]` schedule.
        cfg.databases.iter().any(|d| d.enabled)
            || (cfg.jobs.is_empty() && cfg.restore_tasks.is_empty())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::jobs::BackupJobConfig;
    use db2worm_notify::ScopedIncident;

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
}
