//! What this server knows about the other servers: the main server, the standby server and the
//! watcher.
//!
//! The servers never connect to each other, so that a hacked one cannot reach the next. This module
//! only judges what already arrives here: the backups that a mirror found in the storage, and the
//! report that `db2worm-watch` wrote. A server that leaves no such trace is shown as unknown.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{AuditEvent, OperationId, atomic_replace_file};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, ProblemKey,
    plan_scoped_alert_transition,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::config::{DaemonConfig, StorageKind};
use crate::executor::hydrated_notify_config;
use crate::health_verdict::is_watcher_silent;
use crate::jobs::{RestoreMirrorTaskConfig, ServerRole};
use crate::standby::{StandbyDbState, StandbyStateStore};
use crate::status::{WATCHER_STATUS_FILENAME, WatcherStatusSnapshot, load_watcher_status_snapshot};
use crate::web::AppState;

/// Alert scope of a watcher that stopped reporting.
pub const WATCHER_SCOPE: &str = "watcher.silent";

const WATCHER_SEEN_FILE: &str = "watcher_seen.json";
const LOOK_EVERY_SECS: u64 = 300;
/// Clocks of two machines may differ this much before a report counts as dated in the future.
const CLOCK_TOLERANCE_MINUTES: i64 = 10;

/// What is known about a main server from its backups in the storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainServerState {
    /// New backups arrive. Databases without new ones are listed, because only they have a problem.
    Reporting { missing: Vec<String> },
    /// None of its databases gets new backups any more.
    Silent,
    /// The last look at the storage is too old to tell.
    NotLooked,
    /// No backup was mirrored yet.
    NoBackupYet,
    /// This server took over.
    TakenOver,
    /// Every mirror of it is stopped, so nobody looks.
    Paused,
}

/// One main server whose backups this server mirrors. It is identified by its folder in the storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MainServer {
    pub folder: String,
    pub mirrors: Vec<String>,
    pub state: MainServerState,
    /// Time of the newest backup that was applied here.
    pub last_backup_utc: Option<DateTime<Utc>>,
    /// When the alert comes if no newer backup arrives.
    pub alert_from_utc: Option<DateTime<Utc>>,
}

/// Whether `task` mirrors the backups of another server and not those that this one makes itself.
fn mirrors_other_server(cfg: &DaemonConfig, task: &RestoreMirrorTaskConfig) -> bool {
    let follows_own_job = task
        .source_job_id
        .as_deref()
        .is_some_and(|id| !id.trim().is_empty());
    !follows_own_job
        && (cfg.server.role == ServerRole::Hotspare
            || folder_key(cfg, &task.source_worm_subdir) != folder_key(cfg, &cfg.storage.subdir))
}

/// Names a folder in the storage. Only SMB shares ignore upper and lower case.
fn folder_key(cfg: &DaemonConfig, folder: &str) -> String {
    let key = folder
        .trim()
        .replace('\\', "/")
        .trim_matches('/')
        .to_string();
    if cfg.storage.kind() != StorageKind::Smb {
        key
    } else {
        key.to_lowercase()
    }
}

/// The main servers that this server mirrors, in the order of the mirrors.
#[must_use]
pub fn main_servers(
    cfg: &DaemonConfig,
    standby: &StandbyStateStore,
    now: DateTime<Utc>,
) -> Vec<MainServer> {
    let mut groups: Vec<(String, Vec<&RestoreMirrorTaskConfig>)> = Vec::new();
    for task in cfg
        .restore_tasks
        .iter()
        .filter(|t| mirrors_other_server(cfg, t))
    {
        let key = folder_key(cfg, &task.source_worm_subdir);
        match groups.iter_mut().find(|(known, _)| *known == key) {
            Some((_, tasks)) => tasks.push(task),
            None => groups.push((key, vec![task])),
        }
    }
    groups
        .into_iter()
        .map(|(_, tasks)| judge_main_server(&tasks, standby, now))
        .collect()
}

fn judge_main_server(
    tasks: &[&RestoreMirrorTaskConfig],
    standby: &StandbyStateStore,
    now: DateTime<Utc>,
) -> MainServer {
    let all: Vec<&StandbyDbState> = tasks.iter().flat_map(|t| standby.mirrors_of(t)).collect();
    let active = || tasks.iter().filter(|t| t.enabled);
    let missing: Vec<&StandbyDbState> = active().flat_map(|t| standby.silent_sources(t)).collect();
    // A backup was due since the last look, so that look proves nothing any more.
    let arriving_until: Vec<DateTime<Utc>> = active()
        .flat_map(|t| standby.mirrors_by_delivery(t).0)
        .filter_map(|e| e.newer_backup_expected_by_utc)
        .filter(|expected| now <= *expected)
        .collect();
    let is_taken_over = !all.is_empty() && all.iter().all(|e| e.promoted_at_utc.is_some());

    let state = if is_taken_over {
        MainServerState::TakenOver
    } else if active().next().is_none() {
        MainServerState::Paused
    } else if !arriving_until.is_empty() {
        let mut names: Vec<String> = missing.iter().map(|e| e.source_database.clone()).collect();
        names.sort();
        names.dedup();
        MainServerState::Reporting { missing: names }
    } else if !missing.is_empty() {
        MainServerState::Silent
    } else if all.iter().any(|e| {
        e.newer_backup_expected_by_utc
            .or(e.covered_until_utc)
            .is_some()
    }) {
        MainServerState::NotLooked
    } else {
        MainServerState::NoBackupYet
    };
    let is_reporting = matches!(state, MainServerState::Reporting { .. });
    MainServer {
        folder: tasks
            .first()
            .map(|t| t.source_worm_subdir.trim().to_string())
            .unwrap_or_default(),
        mirrors: tasks.iter().map(|t| t.name.clone()).collect(),
        state,
        last_backup_utc: all.iter().filter_map(|e| e.covered_until_utc).max(),
        alert_from_utc: arriving_until.into_iter().min().filter(|_| is_reporting),
    }
}

/// When the last report of the watcher arrived here. Kept on disk, because an unreachable report
/// carries no date.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WatcherSeen {
    /// Date inside the last report, by the clock of the watcher. `None` until one could be read.
    reported_at_utc: Option<DateTime<Utc>>,
    /// When this server first saw that report, or first looked for one.
    seen_at_utc: DateTime<Utc>,
}

impl WatcherSeen {
    fn load(data_dir: &Path) -> Option<Self> {
        let raw = std::fs::read_to_string(data_dir.join(WATCHER_SEEN_FILE)).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let tmp = data_dir.join(format!(".{WATCHER_SEEN_FILE}.{}.tmp", OperationId::new()));
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        atomic_replace_file(&tmp, &data_dir.join(WATCHER_SEEN_FILE)).map_err(std::io::Error::other)
    }

    /// A report dated in the future would look fresh forever, so its arrival counts instead.
    fn last_sign_utc(&self) -> DateTime<Utc> {
        self.reported_at_utc
            .filter(|at| *at <= self.seen_at_utc + Duration::minutes(CLOCK_TOLERANCE_MINUTES))
            .unwrap_or(self.seen_at_utc)
    }
}

/// The watcher as this server sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatcherView {
    pub path: PathBuf,
    /// `None` when the report cannot be read right now.
    pub report: Option<WatcherStatusSnapshot>,
    /// The last report, or the first look when none could ever be read.
    pub last_sign_utc: DateTime<Utc>,
    pub was_ever_seen: bool,
    pub is_silent: bool,
    seen: WatcherSeen,
}

/// Where the report is expected. `None` without a watcher: no path is set and the default file does
/// not exist. Deleting the default file is how a watcher is retired.
fn expected_watcher_report(cfg: &DaemonConfig) -> Option<PathBuf> {
    cfg.watcher_status_path.clone().or_else(|| {
        let path = cfg.data_dir.join(WATCHER_STATUS_FILENAME);
        path.is_file().then_some(path)
    })
}

/// Whether this server expects reports of a watcher.
#[must_use]
pub fn expects_watcher(cfg: &DaemonConfig) -> bool {
    expected_watcher_report(cfg).is_some()
}

/// Reads the report of the watcher. Changes nothing on disk.
#[must_use]
pub fn look_at_watcher(cfg: &DaemonConfig, now: DateTime<Utc>) -> Option<WatcherView> {
    let path = expected_watcher_report(cfg)?;
    let report = load_watcher_status_snapshot(cfg);
    let reported_at_utc = report.as_ref().map(|r| r.checked_at_utc);
    let seen = WatcherSeen::load(&cfg.data_dir)
        .filter(|seen| reported_at_utc.is_none() || seen.reported_at_utc == reported_at_utc)
        .unwrap_or(WatcherSeen {
            reported_at_utc,
            seen_at_utc: now,
        });
    let last_sign_utc = seen.last_sign_utc();
    Some(WatcherView {
        path,
        report,
        last_sign_utc,
        was_ever_seen: seen.reported_at_utc.is_some(),
        is_silent: is_watcher_silent(last_sign_utc, now),
        seen,
    })
}

/// Raises an alert when the watcher stops reporting, until the service stops. A silent main server
/// is reported by the mirrors.
pub(crate) async fn watch(state: Arc<AppState>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(LOOK_EVERY_SECS)) => {}
            _ = shutdown.changed() => return,
        }
        let cfg = state.config_snapshot();
        tokio::select! {
            () = check_watcher(&state, &cfg, Utc::now()) => {}
            _ = shutdown.changed() => return,
        }
    }
}

async fn check_watcher(state: &AppState, cfg: &DaemonConfig, now: DateTime<Utc>) {
    let cfg_bg = cfg.clone();
    let view = tokio::task::spawn_blocking(move || {
        let view = look_at_watcher(&cfg_bg, now);
        let known = WatcherSeen::load(&cfg_bg.data_dir);
        match &view {
            Some(view) if known.as_ref() != Some(&view.seen) => {
                if let Err(err) = view.seen.save(&cfg_bg.data_dir) {
                    warn!(error = %err, "Could not save {WATCHER_SEEN_FILE}");
                }
            }
            None if known.is_some() => {
                let _ = std::fs::remove_file(cfg_bg.data_dir.join(WATCHER_SEEN_FILE));
            }
            _ => {}
        }
        view
    })
    .await
    .ok()
    .flatten();
    if let Some(view) = view {
        report_watcher(state, cfg, &view, now).await;
    } else {
        crate::alert_scopes::prune_orphaned_alert_scopes(cfg).await;
    }
}

/// Opens or closes the alert about a silent watcher.
async fn report_watcher(
    state: &AppState,
    cfg: &DaemonConfig,
    view: &WatcherView,
    now: DateTime<Utc>,
) {
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let alerts_path = cfg.data_dir.join("daemon_alert_state.json");
    let current = AlertState::load(&alerts_path).unwrap_or_default();
    let keys = if view.is_silent {
        vec![ProblemKey::new("watcher", "report", "E_WATCHER_SILENT")]
    } else {
        Vec::new()
    };
    let (decision, mut next) = plan_scoped_alert_transition(
        &current,
        WATCHER_SCOPE,
        &keys,
        cfg.notify.reminder_hours,
        now,
    );
    let op_id = OperationId::new();
    let since = cfg
        .display_clock(db2worm_core::Locale::En)
        .minute(view.last_sign_utc);
    let message = match decision {
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. } => {
            let what = if view.was_ever_seen {
                format!("The last report of db2worm-watch is from {since}.")
            } else {
                format!("No report of db2worm-watch could be read since {since}.")
            };
            let detail = format!("{what} Report file: {}", view.path.display());
            // A message that got through nowhere is planned again on every look.
            if !current.scoped.contains_key(WATCHER_SCOPE)
                && let Ok(catalog) = state.catalog.lock()
            {
                let _ = catalog.record_audit_event(&AuditEvent::failure(
                    op_id,
                    WATCHER_SCOPE,
                    "E_WATCHER_SILENT",
                    detail.clone(),
                ));
            }
            Some(NotificationMessage {
                operation_id: op_id,
                severity: "WARNING".to_string(),
                title: "DB2WORM: the watcher does not report any more".to_string(),
                body: format!(
                    "{detail}\nUntil it reports again, nobody checks the stored backups independently.\nNext step: check whether db2worm-watch still runs. If you no longer use it, remove watcher_status_path from db2worm.toml and delete the report file."
                ),
            })
        }
        AlertDecision::SendRecovery => Some(NotificationMessage {
            operation_id: op_id,
            severity: "RECOVERY".to_string(),
            title: "ALL CLEAR: the watcher reports again".to_string(),
            body: format!("Last report of db2worm-watch: {since}."),
        }),
        AlertDecision::SuppressDuplicate | AlertDecision::HealthyNoOp => None,
    };
    if let Some(message) = message {
        let is_delivered = match Notifier::new(hydrated_notify_config(cfg)) {
            Ok(notifier) => {
                let report = notifier.dispatch_report(&message).await;
                notifier.confirms_delivery(&report)
            }
            Err(_) => false,
        };
        if !is_delivered {
            next.mark_undelivered(&current, WATCHER_SCOPE);
        }
    }
    if next != current
        && let Err(err) = next.save(&alerts_path)
    {
        warn!(error = %err, "Could not save the alert about the watcher");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use db2worm_core::DatabaseEngine;

    use super::*;

    fn hours(n: i64) -> Duration {
        Duration::hours(n)
    }

    fn task(id: &str, folder: &str) -> RestoreMirrorTaskConfig {
        RestoreMirrorTaskConfig {
            id: id.to_string(),
            name: format!("Mirror {id}"),
            enabled: true,
            source_worm_subdir: folder.to_string(),
            ..Default::default()
        }
    }

    /// A mirrored database, with hours relative to `now`: last look and when a backup is due.
    fn mirror(task: &str, db: &str, now: DateTime<Utc>, looked: i64, due: i64) -> StandbyDbState {
        let mut e = StandbyDbState::empty(task, db, db, db, DatabaseEngine::MsSql);
        e.last_sync_utc = Some(now + hours(looked));
        e.newer_backup_expected_by_utc = Some(now + hours(due));
        e.covered_until_utc = Some(now + hours(looked - 1));
        e
    }

    fn hotspare(tasks: Vec<RestoreMirrorTaskConfig>) -> DaemonConfig {
        let mut cfg = DaemonConfig {
            restore_tasks: tasks,
            ..Default::default()
        };
        cfg.server.role = ServerRole::Hotspare;
        cfg
    }

    #[test]
    fn a_main_server_is_judged_by_the_backups_that_arrive() {
        let now = Utc::now();
        let mut cfg = hotspare(vec![task("a", "DB2WORM")]);
        let judge = |cfg: &DaemonConfig, entries: Vec<StandbyDbState>| {
            let mut store = StandbyStateStore::default();
            entries.into_iter().for_each(|e| store.upsert(e));
            main_servers(cfg, &store, now).remove(0)
        };
        assert_eq!(judge(&cfg, vec![]).state, MainServerState::NoBackupYet);

        let fine = judge(
            &cfg,
            vec![
                mirror("a", "erp", now, 0, 5),
                mirror("a", "shop", now, 0, 3),
            ],
        );
        assert_eq!(fine.state, MainServerState::Reporting { missing: vec![] });
        assert_eq!(fine.alert_from_utc, Some(now + hours(3)));
        assert_eq!(fine.last_backup_utc, Some(now - hours(1)));

        // One database without backups does not make the server silent.
        let partly = judge(
            &cfg,
            vec![
                mirror("a", "erp", now, 0, 5),
                mirror("a", "shop", now, 0, -1),
            ],
        );
        assert_eq!(
            partly.state,
            MainServerState::Reporting {
                missing: vec!["shop".to_string()]
            }
        );
        let silent = judge(&cfg, vec![mirror("a", "erp", now, 0, -1)]);
        assert_eq!(silent.state, MainServerState::Silent);
        assert_eq!(silent.alert_from_utc, None);
        // The last look was before the backup was due: nobody knows whether it came.
        let blind = judge(&cfg, vec![mirror("a", "erp", now, -3, -1)]);
        assert_eq!(blind.state, MainServerState::NotLooked);
        // Written by a version that did not note yet when a backup is due.
        let mut old = mirror("a", "erp", now, 0, 5);
        old.newer_backup_expected_by_utc = None;
        assert_eq!(judge(&cfg, vec![old]).state, MainServerState::NotLooked);

        let mut promoted = mirror("a", "erp", now, 0, -1);
        promoted.promoted_at_utc = Some(now);
        assert_eq!(
            judge(&cfg, vec![promoted]).state,
            MainServerState::TakenOver
        );
        // The mirror now follows another database than the one that took over.
        let mut promoted = mirror("a", "erp", now, 0, -1);
        promoted.promoted_at_utc = Some(now);
        cfg.restore_tasks[0].source_database = "shop".to_string();
        let switched = judge(&cfg, vec![promoted]);
        assert_eq!(switched.state, MainServerState::NoBackupYet);
        assert_eq!(switched.last_backup_utc, None);
        cfg.restore_tasks[0].source_database = "*".to_string();
        cfg.restore_tasks[0].enabled = false;
        assert_eq!(
            judge(&cfg, vec![mirror("a", "erp", now, 0, 5)]).state,
            MainServerState::Paused
        );
    }

    #[test]
    fn mirrors_of_one_folder_belong_to_one_server_and_own_backups_to_none() {
        let store = StandbyStateStore::default();
        let mut cfg = hotspare(vec![
            task("a", "DB2WORM"),
            task("b", "\\db2worm\\"),
            task("c", "berlin/sql1"),
        ]);
        let found = main_servers(&cfg, &store, Utc::now());
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].mirrors, ["Mirror a", "Mirror b"]);
        assert_eq!(found[1].folder, "berlin/sql1");
        // Other storages tell upper from lower case.
        cfg.storage.local_path = Some(PathBuf::from("/srv/worm"));
        assert_eq!(main_servers(&cfg, &store, Utc::now()).len(), 3);
        cfg.storage.local_path = None;
        cfg.storage.s3_endpoint = Some("https://s3.example".to_string());
        assert_eq!(main_servers(&cfg, &store, Utc::now()).len(), 3);
        cfg.storage.s3_endpoint = None;
        cfg.storage.sftp_host = Some("sftp.example".to_string());
        assert_eq!(main_servers(&cfg, &store, Utc::now()).len(), 3);
        cfg.storage.sftp_host = None;

        // A server that also makes backups mirrors itself from its own folder or its own job.
        cfg.server.role = ServerRole::Combined;
        cfg.storage.subdir = "DB2WORM".to_string();
        cfg.restore_tasks[2].source_job_id = Some("nightly".to_string());
        assert!(main_servers(&cfg, &store, Utc::now()).is_empty());
        cfg.restore_tasks[2].source_job_id = Some(" ".to_string());
        assert_eq!(main_servers(&cfg, &store, Utc::now()).len(), 1);
    }

    fn write_report(path: &Path, at: DateTime<Utc>) {
        let json = serde_json::json!({ "checked_at_utc": at, "healthy": true });
        std::fs::write(path, json.to_string()).unwrap();
    }

    #[tokio::test]
    async fn a_silent_watcher_raises_one_alert_and_an_all_clear() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let catalog = db2worm_catalog::CatalogStore::open(&dir.path().join("cat.db")).unwrap();
        let state = AppState::new(cfg.clone(), catalog, dir.path().join("db2worm.toml"));
        let now = Utc::now();
        let is_open = || {
            AlertState::load(&dir.path().join("daemon_alert_state.json"))
                .unwrap_or_default()
                .scoped
                .contains_key(WATCHER_SCOPE)
        };
        let default_file = dir.path().join(WATCHER_STATUS_FILENAME);

        // Without a watcher there is nothing to miss.
        check_watcher(&state, &cfg, now).await;
        assert!(!is_open() && look_at_watcher(&cfg, now).is_none());

        write_report(&default_file, now);
        check_watcher(&state, &cfg, now).await;
        assert!(!is_open());
        check_watcher(&state, &cfg, now + hours(71)).await;
        assert!(!is_open());
        check_watcher(&state, &cfg, now + hours(73)).await;
        check_watcher(&state, &cfg, now + hours(74)).await;
        assert!(is_open());
        let logged = state
            .catalog
            .lock()
            .unwrap()
            .list_audit_events(None, 50)
            .unwrap();
        assert_eq!(
            logged.iter().filter(|e| e.action == WATCHER_SCOPE).count(),
            1
        );

        write_report(&default_file, now + hours(75));
        check_watcher(&state, &cfg, now + hours(75)).await;
        assert!(!is_open());

        // A report from the future is only as fresh as its arrival.
        write_report(&default_file, now + hours(9000));
        check_watcher(&state, &cfg, now + hours(76)).await;
        assert!(!is_open());
        check_watcher(&state, &cfg, now + hours(76 + 73)).await;
        assert!(is_open());

        // Deleting the default file retires the watcher.
        std::fs::remove_file(&default_file).unwrap();
        check_watcher(&state, &cfg, now + hours(150)).await;
        assert!(!is_open() && !dir.path().join(WATCHER_SEEN_FILE).exists());

        // A report at a set path is missed even if it never arrived.
        cfg.watcher_status_path = Some(dir.path().join("nas/watcher_status.json"));
        check_watcher(&state, &cfg, now + hours(150)).await;
        assert!(!is_open());
        check_watcher(&state, &cfg, now + hours(150 + 73)).await;
        assert!(is_open());
        let view = look_at_watcher(&cfg, now + hours(150 + 73)).unwrap();
        assert!(!view.was_ever_seen && view.report.is_none());
    }
}
