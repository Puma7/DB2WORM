//! One honest answer to "are my databases backed up?" for the overview page and `status`.
//!
//! The verdict is only green when nothing speaks against it: every database of an enabled job has a
//! recent backup, no incident is open and the last checks passed.

use chrono::{DateTime, Duration, Utc};
use db2worm_catalog::{
    CatalogStore, ChainBreak, DatabaseSummary, PassedRestoreTest, RestoreTestRecord,
};
use db2worm_core::{
    BackupKind, DatabaseEngine, Locale, NetworkProfile, WormProtectionLevel, is_system_database,
};
use db2worm_notify::{AlertState, Notifier};
use db2worm_storage::NasVendorProfile;
use serde::{Deserialize, Serialize};

use crate::config::{DaemonConfig, DatabaseTargetConfig, OperatingMode};
use crate::disk_need::StagingNeed;
use crate::executor::WormProbeState;
use crate::jobs::{DatabaseSelectionMode, ServerRole};
use crate::local_time::DisplayClock;
use crate::lzl_health::{DamageKind, LzlHealth, is_checked};
use crate::pipeline::ObservedTailscaleLinkState;
use crate::producers::build_source_id;
use crate::schedule_clock::next_run;
use crate::scheduler::ScheduledAction;
use crate::standby::StandbyStateStore;
use crate::status::{WatcherStatusSnapshot, compute_next_runs};

/// A planned backup counts as missed when nothing arrived this long after its start time.
const FULL_GRACE_HOURS: i64 = 3;
const LOG_GRACE_MINUTES: i64 = 60;
/// A new server gets this long before the missing restore test is mentioned.
const FIRST_RESTORE_TEST_DAYS: i64 = 7;
/// A restore test older than this says little about the backups of today.
const RESTORE_TEST_MAX_AGE_DAYS: i64 = 35;
/// The NAS watcher runs at least once a day in every documented setup.
const WATCHER_SILENT_DAYS: i64 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthLevel {
    Ok,
    /// Worth knowing; the backups are fine.
    Hint,
    Warning,
    Problem,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthFinding {
    pub level: HealthLevel,
    pub text: String,
    /// Button text and web page that lead to the solution.
    pub action: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthVerdict {
    pub level: HealthLevel,
    pub headline: String,
    /// What the headline leaves open: the next run, or how far the backups reach despite a problem.
    pub detail: String,
    /// Everything found, most urgent first.
    pub findings: Vec<HealthFinding>,
}

/// What the verdict is based on besides the configuration.
#[derive(Debug, Clone, Copy)]
pub struct HealthFacts<'a> {
    pub summaries: &'a [DatabaseSummary],
    pub alerts: &'a AlertState,
    pub standby: &'a StandbyStateStore,
    /// Why the state of the mirrors could not be read. The scheduler stops them until it can.
    pub standby_state_error: Option<&'a str>,
    pub known_databases: &'a crate::coverage::KnownDatabases,
    pub lzl: &'a LzlHealth,
    pub last_restore_test: Option<&'a RestoreTestRecord>,
    pub restore_tests: &'a RestoreTestHistory,
    /// Jobs whose next full backup does not fit on the drive.
    pub staging_shortages: &'a [StagingNeed],
    pub watcher: Option<&'a WatcherStatusSnapshot>,
    pub pending_uploads: usize,
    /// Free and required gigabytes when the local drive is too full.
    pub low_disk_gb: Option<(u64, u64)>,
    pub worm_over_quota: bool,
    /// Whether the last look at the Tailscale link found a relay. `None` when nobody looked yet.
    pub nas_link_relayed: Option<bool>,
    pub worm_check: WormCheck,
    /// `None` when the caller cannot see running jobs.
    pub job_running: Option<bool>,
}

/// What the catalog knows about full restore tests.
#[derive(Debug, Clone, Default)]
pub struct RestoreTestHistory {
    /// The latest passed test of every database.
    pub latest_passed: Vec<PassedRestoreTest>,
    pub first_backup: Option<DateTime<Utc>>,
}

impl RestoreTestHistory {
    #[must_use]
    pub fn load(catalog: &CatalogStore) -> Self {
        Self {
            latest_passed: catalog.latest_passed_restore_tests().unwrap_or_default(),
            first_backup: catalog.first_known_backup_utc().unwrap_or_default(),
        }
    }
}

/// Whether backups take the slow detour over a Tailscale relay, as far as known.
#[must_use]
pub fn nas_link_relayed(
    cfg: &DaemonConfig,
    link: Option<&ObservedTailscaleLinkState>,
) -> Option<bool> {
    let link = link.filter(|_| cfg.network_profile == NetworkProfile::TailscaleStrict)?;
    (link.is_relayed || link.is_direct).then_some(link.is_relayed)
}

/// What is known about the deletion protection of a NAS that claims to lock files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WormCheck {
    /// Confirmed, or the target makes no such claim.
    Fine,
    Missing,
    /// The follow-up check after the lock delay of the NAS is still due.
    Running,
    /// The check deleted or overwrote its own test file.
    Unprotected,
}

/// Time for the follow-up check itself after the lock delay.
const WORM_RECHECK_GRACE_MINUTES: i64 = 5;

#[must_use]
pub fn worm_check(
    cfg: &DaemonConfig,
    probe: Option<&WormProbeState>,
    now_utc: DateTime<Utc>,
) -> WormCheck {
    let claims_lock = matches!(
        cfg.storage.vendor_profile,
        NasVendorProfile::SynologyWriteOnce | NasVendorProfile::UbiquitiUniFiEnas
    );
    if !claims_lock || cfg.is_unused() {
        return WormCheck::Fine;
    }
    match probe {
        Some(p) if p.observed_level != WormProtectionLevel::Standard => WormCheck::Fine,
        Some(p) if p.is_conclusive => WormCheck::Unprotected,
        Some(p)
            if p.recheck_at_utc.is_some_and(|due| {
                now_utc < due + Duration::minutes(WORM_RECHECK_GRACE_MINUTES)
            }) =>
        {
            WormCheck::Running
        }
        // Never checked, or the follow-up check got lost in a restart.
        _ => WormCheck::Missing,
    }
}

struct Findings {
    is_de: bool,
    list: Vec<HealthFinding>,
}

impl Findings {
    fn add(
        &mut self,
        level: HealthLevel,
        text: (String, String),
        action: (&str, &str),
        path: &str,
    ) {
        let (de, en) = text;
        self.list.push(HealthFinding {
            level,
            text: if self.is_de { de } else { en },
            action: if self.is_de { action.0 } else { action.1 }.to_string(),
            path: path.to_string(),
        });
    }
}

const SHOW_CAUSE: (&str, &str) = ("Ursache ansehen", "Show the cause");
/// Where the deletion protection of the storage is checked.
pub(crate) const WORM_TEST_PAGE: &str = "/settings#section-worm-test";
const FAILURES: &str = "/history?outcome=failure";

/// Judges the whole server.
#[must_use]
pub fn judge_health(
    cfg: &DaemonConfig,
    facts: &HealthFacts<'_>,
    now_utc: DateTime<Utc>,
    locale: Locale,
) -> HealthVerdict {
    let clock = cfg.display_clock(locale);
    let mut found = Findings {
        is_de: locale == Locale::De,
        list: Vec::new(),
    };
    let backs_up = cfg.server.role != ServerRole::Hotspare;
    let mirrors = cfg.restore_tasks.iter().any(|t| t.enabled);

    let covered_until = if backs_up {
        judge_databases(cfg, facts, now_utc, &clock, &mut found)
    } else {
        None
    };
    let mirrored_until = judge_standby(cfg, facts, &mut found);
    judge_incidents(cfg, facts, now_utc, &clock, &mut found);
    judge_storage(facts, now_utc, &clock, &mut found);
    judge_archives(cfg, facts.lzl, now_utc, &clock, &mut found);
    if !cfg.is_unused()
        && !Notifier::new(cfg.notify.clone()).is_ok_and(|notifier| notifier.has_alert_channels())
    {
        found.add(
            HealthLevel::Hint,
            (
                "Bei Problemen wird niemand benachrichtigt.".to_string(),
                "Nobody is notified when something goes wrong.".to_string(),
            ),
            ("Benachrichtigung einrichten", "Set up notifications"),
            "/settings#section-alerts",
        );
    }
    if backs_up && cfg.mode == OperatingMode::Test && !cfg.has_no_databases() {
        found.add(
            HealthLevel::Hint,
            (
                "Testbetrieb: DB2WORM macht nur Vollsicherungen und stört kein anderes Backup-Programm."
                    .to_string(),
                "Test mode: DB2WORM only makes full backups and does not disturb another backup tool."
                    .to_string(),
            ),
            ("Zum Produktivbetrieb wechseln", "Switch to production"),
            "/settings#section-cutover",
        );
    }
    let makes_backups =
        backs_up && (cfg.jobs.iter().any(|j| j.enabled) || cfg.databases.iter().any(|d| d.enabled));
    let has_taken_over = cfg.restore_tasks.iter().any(|t| {
        facts
            .standby
            .entries_for_task(&t.id)
            .iter()
            .any(|db| db.promoted_at_utc.is_some())
    });
    if !makes_backups && has_taken_over {
        found.add(
            HealthLevel::Problem,
            (
                "Dieser Server hat übernommen, macht aber noch keine Sicherungen.".to_string(),
                "This server took over but makes no backups yet.".to_string(),
            ),
            ("Nächste Schritte ansehen", "Show the next steps"),
            "/standby",
        );
    } else if !makes_backups && !mirrors && !cfg.restore_tasks.is_empty() {
        found.add(
            HealthLevel::Problem,
            (
                "Die Spiegelung ist angehalten.".to_string(),
                "The mirror is stopped.".to_string(),
            ),
            ("Zum Ersatzserver", "Open Standby Server"),
            "/standby",
        );
    } else if !makes_backups && !mirrors && !cfg.runs_file_jobs() {
        found.add(
            HealthLevel::Problem,
            (
                "Es ist keine Sicherung eingerichtet oder alle Jobs sind ausgeschaltet."
                    .to_string(),
                "No backup is set up, or all jobs are switched off.".to_string(),
            ),
            ("Einrichtung starten", "Start setup"),
            "/setup",
        );
    }

    let mut findings = found.list;
    findings.sort_by_key(|f| std::cmp::Reverse(f.level));
    let level = findings.first().map_or(HealthLevel::Ok, |f| f.level);
    let reach = covered_until
        .map(|t| (true, t))
        .or(mirrored_until.map(|t| (false, t)));
    let (headline, detail) = phrase(
        cfg,
        level,
        &findings,
        reach,
        latest_backup(facts.summaries),
        now_utc,
        locale,
    );
    HealthVerdict {
        level,
        headline,
        detail,
        findings,
    }
}

fn phrase(
    cfg: &DaemonConfig,
    level: HealthLevel,
    findings: &[HealthFinding],
    reach: Option<(bool, DateTime<Utc>)>,
    latest: Option<(BackupKind, DateTime<Utc>)>,
    now_utc: DateTime<Utc>,
    locale: Locale,
) -> (String, String) {
    let clock = &cfg.display_clock(locale);
    let is_de = locale == Locale::De;
    let reach_text = reach.map(|(is_backup, t)| {
        let when = spoken_time(clock, t, now_utc, locale);
        match (is_backup, is_de) {
            (true, true) => format!("Alles gesichert bis {when}"),
            (true, false) => format!("Everything is backed up until {when}"),
            (false, true) => format!("Ersatzserver ist auf dem Stand von {when}"),
            (false, false) => format!("The standby server is up to date as of {when}"),
        }
    });
    if level >= HealthLevel::Warning {
        let first = findings.first().map_or("", |f| f.text.as_str());
        let headline = if is_de {
            format!("Achtung: {first}")
        } else {
            format!("Attention: {first}")
        };
        let detail = match reach {
            Some((true, t)) => {
                let when = spoken_time(clock, t, now_utc, locale);
                if is_de {
                    format!("Wiederherstellen ist möglich bis {when}.")
                } else {
                    format!("You can restore up to {when}.")
                }
            }
            _ => String::new(),
        };
        return (headline, detail);
    }
    let headline = reach_text.unwrap_or_else(|| {
        if is_de {
            "Eingerichtet, die erste Sicherung steht noch aus".to_string()
        } else {
            "Set up, waiting for the first backup".to_string()
        }
    });
    let last = latest.map(|(kind, t)| {
        let when = spoken_time(clock, t, now_utc, locale);
        let kind = kind.as_str();
        if is_de {
            format!("Letzte Sicherung: {kind}, {when}.")
        } else {
            format!("Last backup: {kind}, {when}.")
        }
    });
    let next = compute_next_runs(cfg, now_utc).first().map(|run| {
        let when = spoken_time(clock, run.next_run_utc, now_utc, locale);
        if is_de {
            format!("Nächste Sicherung: {when}.")
        } else {
            format!("Next backup: {when}.")
        }
    });
    let detail: Vec<String> = last.into_iter().chain(next).collect();
    (headline, detail.join(" "))
}

/// The newest backup of any database, so that a LOG shows up next to the last full backup.
fn latest_backup(summaries: &[DatabaseSummary]) -> Option<(BackupKind, DateTime<Utc>)> {
    summaries
        .iter()
        .flat_map(|s| {
            [
                (BackupKind::Full, s.latest_full_utc),
                (BackupKind::Diff, s.latest_diff_utc),
                (BackupKind::Log, s.latest_log_utc),
            ]
        })
        .filter_map(|(kind, at)| Some((kind, at?)))
        .max_by_key(|(_, at)| *at)
}

/// `06:12 Uhr`, `gestern, 22:05 Uhr` or `18.12.2026, 22:05 Uhr`.
fn spoken_time(
    clock: &DisplayClock,
    t: DateTime<Utc>,
    now_utc: DateTime<Utc>,
    locale: Locale,
) -> String {
    let day = clock.day(t);
    let is_day = |offset: i64| day == clock.day(now_utc + Duration::days(offset));
    match locale {
        Locale::De => {
            let time = clock.format(t, "%H:%M Uhr");
            if is_day(0) {
                time
            } else if is_day(-1) {
                format!("gestern, {time}")
            } else if is_day(1) {
                format!("morgen, {time}")
            } else {
                format!("{}, {time}", clock.format(t, "%d.%m.%Y"))
            }
        }
        Locale::En => {
            let time = clock.format(t, "%H:%M");
            if is_day(0) {
                format!("{time} today")
            } else if is_day(-1) {
                format!("{time} yesterday")
            } else if is_day(1) {
                format!("{time} tomorrow")
            } else {
                format!("{time} on {day}")
            }
        }
    }
}

/// A database that an enabled job (or the plain schedule) is responsible for.
struct Covered<'a> {
    name: String,
    is_system: bool,
    summary: Option<&'a DatabaseSummary>,
    next_full: Box<dyn Fn(DateTime<Utc>) -> Option<DateTime<Utc>> + 'a>,
    next_log: Box<dyn Fn(DateTime<Utc>) -> Option<DateTime<Utc>> + 'a>,
    log_interval_minutes: u32,
    is_tested_elsewhere: bool,
}

/// Checks every database for missing or late backups and returns how far all of them reach.
fn judge_databases(
    cfg: &DaemonConfig,
    facts: &HealthFacts<'_>,
    now_utc: DateTime<Utc>,
    clock: &DisplayClock,
    found: &mut Findings,
) -> Option<DateTime<Utc>> {
    let mut reach: Option<DateTime<Utc>> = None;
    // System databases only get a daily FULL. They must not hide how far the others reach.
    let mut system_reach: Option<DateTime<Utc>> = None;
    let mut without_backup = Vec::new();
    let mut unrecoverable = Vec::new();
    // Databases with an overdue FULL or LOG, with the oldest backup of each group.
    let mut late_full = LateGroup::default();
    let mut late_log = LateGroup::default();
    let covered = covered_databases(cfg, facts, clock, found);
    let unsaved = crate::coverage::unsaved_databases(cfg, facts.known_databases, facts.standby);
    note_unsaved(&unsaved, found);
    note_uncovered(cfg, facts, &covered, &unsaved, found);
    note_broken_chains(&covered, found);
    note_untested(cfg, facts, &covered, now_utc, found);
    for db in covered {
        let Some(last_full) = db.summary.and_then(|s| s.latest_full_utc) else {
            without_backup.push(db.name);
            continue;
        };
        // There are backups, but none of them forms a chain that can be restored.
        let Some(until) = db.summary.and_then(|s| s.recoverable_until_utc) else {
            unrecoverable.push(db.name);
            continue;
        };
        let so_far = if db.is_system {
            &mut system_reach
        } else {
            &mut reach
        };
        *so_far = Some(so_far.map_or(until, |r| r.min(until)));

        let full_grace = Duration::hours(FULL_GRACE_HOURS);
        if (db.next_full)(last_full).is_some_and(|due| due + full_grace < now_utc) {
            late_full.add(db.name, last_full);
            continue;
        }
        // Databases without a log chain (SIMPLE recovery, logical dumps) never have a LOG backup.
        if let Some(log) = db.summary.and_then(|s| s.latest_log_utc) {
            let last = log.max(last_full);
            let log_grace =
                Duration::minutes((i64::from(db.log_interval_minutes) * 3).max(LOG_GRACE_MINUTES));
            if (db.next_log)(last).is_some_and(|due| due + log_grace < now_utc) {
                late_log.add(db.name, last);
            }
        }
    }

    let is_running = facts.job_running == Some(true);
    let (running_de, running_en) = if is_running {
        (" Gerade läuft ein Job.", " A job is running right now.")
    } else {
        ("", "")
    };
    let link = |idle: (&'static str, &'static str)| {
        if is_running {
            (
                ("Fortschritt ansehen", "Show progress"),
                "/backup-jobs#live-activity",
            )
        } else {
            (idle, "/backup-jobs")
        }
    };
    let all_covered = without_backup.is_empty() && unrecoverable.is_empty();
    if !unrecoverable.is_empty() {
        let (action, path) = link(("Vollsicherung starten", "Run a full backup"));
        let (names_de, names_en) = name_list(&unrecoverable);
        found.add(
            HealthLevel::Problem,
            (
                format!("Aus den Sicherungen von {names_de} lässt sich nichts wiederherstellen, weil sie nicht zusammenpassen.{running_de}"),
                format!("The backups of {names_en} do not fit together, so nothing can be restored from them.{running_en}"),
            ),
            action,
            path,
        );
    }
    if !without_backup.is_empty() {
        let (action, path) = link(("Jetzt sichern", "Back up now"));
        let (names_de, names_en) = name_list(&without_backup);
        found.add(
            HealthLevel::Warning,
            (
                format!("Noch keine Sicherung von {names_de}.{running_de}"),
                format!("No backup yet of {names_en}.{running_en}"),
            ),
            action,
            path,
        );
    }
    let locale = if found.is_de { Locale::De } else { Locale::En };
    for (group, kind_de, kind_en) in [
        (late_full, "Die Vollsicherung", "The full backup"),
        (late_log, "Die LOG-Sicherung", "The LOG backup"),
    ] {
        let Some(oldest) = group.oldest else {
            continue;
        };
        let when = spoken_time(clock, oldest, now_utc, locale);
        let (action, path) = link(("Job ansehen", "Show the job"));
        let (names_de, names_en) = name_list(&group.names);
        found.add(
            // A running job may be about to catch up, and `status` cannot see running jobs.
            if facts.job_running == Some(false) {
                HealthLevel::Problem
            } else {
                HealthLevel::Warning
            },
            (
                format!("{kind_de} von {names_de} ist überfällig (zuletzt {when}).{running_de}"),
                format!("{kind_en} of {names_en} is overdue (last one {when}).{running_en}"),
            ),
            action,
            path,
        );
    }
    reach.or(system_reach).filter(|_| all_covered)
}

/// Points out databases of the configured servers that no enabled job covers.
fn note_unsaved(unsaved: &[crate::coverage::UnsavedDatabase], found: &mut Findings) {
    let names = |is_system: bool| -> Vec<String> {
        unsaved
            .iter()
            .filter(|d| !d.is_ignored && d.is_system == is_system)
            .map(|d| d.name.clone())
            .collect()
    };
    for (names, note_de, note_en) in [
        (names(false), "", ""),
        (
            names(true),
            " Dort speichert der SQL Server Anmeldungen und Agent-Jobs.",
            " SQL Server keeps logins and Agent jobs there.",
        ),
    ] {
        if names.is_empty() {
            continue;
        }
        let (names_de, names_en) = name_list(&names);
        found.add(
            HealthLevel::Hint,
            (
                format!("Kein aktiver Job sichert {names_de}.{note_de}"),
                format!("No enabled job backs up {names_en}.{note_en}"),
            ),
            ("Ansehen und entscheiden", "Review and decide"),
            "/settings#section-unsaved-databases",
        );
    }
}

/// Points out databases whose newest backups are stored but cannot be restored, because something
/// before them is missing.
fn note_broken_chains(covered: &[Covered<'_>], found: &mut Findings) {
    let names = |kind: ChainBreak| -> Vec<String> {
        covered
            .iter()
            .filter(|db| {
                // Without any recoverable point the database is reported on its own.
                db.summary.is_some_and(|s| {
                    s.recoverable_until_utc.is_some() && s.chain_break == Some(kind)
                })
            })
            .map(|db| db.name.clone())
            .collect()
    };
    let gaps = names(ChainBreak::LogGap);
    if !gaps.is_empty() {
        let (names_de, names_en) = name_list(&gaps);
        found.add(
            HealthLevel::Problem,
            (
                format!("Bei {names_de} fehlt eine LOG-Sicherung. Die neueren lassen sich deshalb nicht wiederherstellen. Eine Vollsicherung behebt das."),
                format!("A LOG backup of {names_en} is missing, so the newer ones cannot be restored. A full backup fixes this."),
            ),
            ("Vollsicherung starten", "Run a full backup"),
            "/backup-jobs",
        );
    }
    let orphans = names(ChainBreak::DiffWithoutBase);
    if !orphans.is_empty() {
        let (names_de, names_en) = name_list(&orphans);
        found.add(
            HealthLevel::Problem,
            (
                format!("Die neueste DIFF-Sicherung von {names_de} ist unbrauchbar: Ihre Vollsicherung stammt nicht von DB2WORM. Eine neue Vollsicherung behebt das."),
                format!("The newest DIFF backup of {names_en} is useless: the full backup it builds on is not one of DB2WORM's. A new full backup fixes this."),
            ),
            ("Vollsicherung starten", "Run a full backup"),
            "/backup-jobs",
        );
    }
}

/// Points out databases with old backups that no enabled job covers anymore.
fn note_uncovered(
    cfg: &DaemonConfig,
    facts: &HealthFacts<'_>,
    covered: &[Covered<'_>],
    unsaved: &[crate::coverage::UnsavedDatabase],
    found: &mut Findings,
) {
    let takes_all = |engine: DatabaseEngine| {
        cfg.jobs.iter().any(|j| {
            j.enabled
                && j.selection_mode == DatabaseSelectionMode::AllNonSystem
                && cfg
                    .connections
                    .iter()
                    .any(|c| c.engine == engine && c.id.eq_ignore_ascii_case(&j.connection_id))
        })
    };
    let names: Vec<String> = facts
        .summaries
        .iter()
        .filter(|s| {
            let is_noted = unsaved
                .iter()
                .any(|d| !d.is_ignored && d.name.eq_ignore_ascii_case(&s.database_name));
            !takes_all(s.engine)
                && !is_noted
                && !crate::coverage::is_source_ignored(
                    cfg,
                    s.source_id.as_deref(),
                    &s.database_name,
                )
                && !covered.iter().any(|c| {
                    db2worm_core::db_names_match(s.engine, &c.name, &s.database_name)
                        && c.summary.is_none_or(|known| known.engine == s.engine)
                })
        })
        .map(|s| s.database_name.clone())
        .collect();
    // Without any job the missing backup plan is reported as a whole.
    if covered.is_empty() || names.is_empty() {
        return;
    }
    let (names_de, names_en) = name_list(&names);
    found.add(
        HealthLevel::Hint,
        (
            format!("Kein aktiver Job sichert {names_de}, obwohl es ältere Sicherungen gibt."),
            format!("No enabled job backs up {names_en}, although older backups exist."),
        ),
        ("Jobs ansehen", "Show the jobs"),
        "/backup-jobs",
    );
}

/// Whether the test restored this database and not one of the same name on another server.
fn is_test_of(test: &PassedRestoreTest, db: &DatabaseSummary) -> bool {
    let key = |source: &str| db2worm_core::source_id_key(db.engine, source);
    db2worm_core::db_names_match(db.engine, &test.database_name, &db.database_name)
        && match (&test.source_id, &db.source_id) {
            (Some(tested), Some(wanted)) => key(tested) == key(wanted),
            // Old tests and old backups do not name their server.
            _ => true,
        }
}

/// Points out databases whose backups were never restored as a test, or not for a long time.
fn note_untested(
    cfg: &DaemonConfig,
    facts: &HealthFacts<'_>,
    covered: &[Covered<'_>],
    now_utc: DateTime<Utc>,
    found: &mut Findings,
) {
    let is_new = facts
        .restore_tests
        .first_backup
        .is_none_or(|t| t + Duration::days(FIRST_RESTORE_TEST_DAYS) > now_utc);
    // A failed test is reported on its own, and a standby server restores every backup anyway.
    let has_failed = facts
        .last_restore_test
        .is_some_and(|t| !t.passed && !t.is_archive_only());
    if is_new || has_failed || cfg.restore_tasks.iter().any(|t| t.enabled) {
        return;
    }
    let mut never = Vec::new();
    let mut long_ago = Vec::new();
    // The restore test only checks the archive of `master`, so system databases are left out.
    for db in covered
        .iter()
        .filter(|db| !db.is_tested_elsewhere && !db.is_system)
    {
        // DB2WORM cannot replay physical PostgreSQL backups in a test.
        let Some(summary) = db
            .summary
            .filter(|s| s.latest_full_utc.is_some() && !s.pg_physical_pitr)
        else {
            continue;
        };
        let last_test = facts
            .restore_tests
            .latest_passed
            .iter()
            .filter(|t| is_test_of(t, summary))
            .map(|t| t.tested_at_utc)
            .max();
        match last_test {
            None => never.push(db.name.clone()),
            Some(t) if t + Duration::days(RESTORE_TEST_MAX_AGE_DAYS) < now_utc => {
                long_ago.push(db.name.clone());
            }
            Some(_) => {}
        }
    }
    let action = ("Restore-Test einrichten", "Set up a restore test");
    if !never.is_empty() {
        let (de, en) = name_list(&never);
        found.add(
            HealthLevel::Hint,
            (
                format!("Noch nie zur Probe wiederhergestellt: {de}. Erst ein Restore-Test zeigt, dass die Sicherungen im Ernstfall funktionieren."),
                format!("Never restored as a test: {en}. Only a restore test shows that the backups work in an emergency."),
            ),
            action,
            "/backup-jobs",
        );
    }
    if !long_ago.is_empty() {
        let (de, en) = name_list(&long_ago);
        found.add(
            HealthLevel::Hint,
            (
                format!("Der letzte bestandene Restore-Test von {de} ist mehr als {RESTORE_TEST_MAX_AGE_DAYS} Tage her."),
                format!("The last passed restore test of {en} is more than {RESTORE_TEST_MAX_AGE_DAYS} days old."),
            ),
            action,
            "/backup-jobs",
        );
    }
}

#[derive(Default)]
struct LateGroup {
    names: Vec<String>,
    oldest: Option<DateTime<Utc>>,
}

impl LateGroup {
    fn add(&mut self, name: String, last: DateTime<Utc>) {
        self.names.push(name);
        self.oldest = Some(self.oldest.map_or(last, |o| o.min(last)));
    }
}

/// `„a“, „b“ und 3 weiteren` in German and English. Several jobs may cover the same database.
fn name_list(names: &[String]) -> (String, String) {
    let mut unique: Vec<&str> = Vec::new();
    for name in names {
        if !unique.contains(&name.as_str()) {
            unique.push(name);
        }
    }
    // One name more is not worth hiding.
    let shown = if unique.len() <= 3 { unique.len() } else { 2 };
    let list = |open: &str, close: &str| {
        let quoted: Vec<String> = unique[..shown]
            .iter()
            .map(|n| format!("{open}{n}{close}"))
            .collect();
        quoted.join(", ")
    };
    let (mut de, mut en) = (list("„", "“"), list("'", "'"));
    let rest = unique.len() - shown;
    if rest > 0 {
        de.push_str(&format!(" und {rest} weiteren"));
        en.push_str(&format!(" and {rest} more"));
    }
    (de, en)
}

fn covered_databases<'a>(
    cfg: &'a DaemonConfig,
    facts: &HealthFacts<'a>,
    clock: &DisplayClock,
    found: &mut Findings,
) -> Vec<Covered<'a>> {
    let mode = cfg.mode;
    let schedule_clock = cfg.schedule_clock();
    let full = match mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    // Another server may back up a database of the same name. Only old backups have no source.
    let from_source = |s: &DatabaseSummary, target: &DatabaseTargetConfig| {
        s.engine == target.engine
            && s.source_id.as_deref().is_none_or(|source| {
                source
                    .trim()
                    .eq_ignore_ascii_case(&build_source_id(target, &s.database_name))
            })
    };
    let find = |target: &DatabaseTargetConfig| {
        facts
            .summaries
            .iter()
            .filter(|s| {
                db2worm_core::db_names_match(target.engine, &s.database_name, &target.name)
                    && from_source(s, target)
            })
            .max_by_key(|s| s.latest_full_utc)
    };
    let mut out: Vec<Covered<'a>> = Vec::new();

    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        let Some(conn) = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))
        else {
            continue;
        };
        let sched = &job.schedule;
        let mut cover = |name: &str, summary: Option<&'a DatabaseSummary>| {
            out.push(Covered {
                name: name.to_string(),
                is_system: is_system_database(conn.engine, name),
                summary,
                next_full: Box::new(move |after| job.next_run(cfg, full, after)),
                next_log: Box::new(move |after| job.next_run(cfg, ScheduledAction::Log, after)),
                log_interval_minutes: sched.log_interval_minutes,
                is_tested_elsewhere: sched.restore_tested_elsewhere,
            });
        };
        match job.selection_mode {
            DatabaseSelectionMode::Selected => {
                for name in job.selected_databases.iter().map(|n| n.trim()) {
                    if !name.is_empty() {
                        cover(name, find(&conn.to_database_target(name, &job.options)));
                    }
                }
            }
            DatabaseSelectionMode::AllNonSystem => {
                let server = conn.to_database_target("", &job.options);
                let of_server = || {
                    facts.summaries.iter().filter(|s| {
                        from_source(s, &server) && !is_system_database(s.engine, &s.database_name)
                    })
                };
                let Some(newest) = of_server().filter_map(|s| s.latest_full_utc).max() else {
                    cover(&job.name, None);
                    continue;
                };
                // The job itself decides which databases exist. One that later runs left out was
                // most likely dropped or renamed, so it must not keep the light red.
                let left_out = |last: DateTime<Utc>| {
                    job.next_run(cfg, full, last)
                        .is_some_and(|due| due + Duration::hours(24) < newest)
                };
                for s in of_server() {
                    match s.latest_full_utc {
                        Some(last) if left_out(last) => found.add(
                            HealthLevel::Hint,
                            (
                                format!(
                                    "„{}“ wird seit {} nicht mehr mitgesichert. Gibt es die Datenbank noch?",
                                    s.database_name,
                                    clock.day(last)
                                ),
                                format!(
                                    "'{}' has not been included since {}. Does the database still exist?",
                                    s.database_name,
                                    clock.day(last)
                                ),
                            ),
                            ("Job ansehen", "Show the job"),
                            "/backup-jobs",
                        ),
                        _ => cover(&s.database_name, Some(s)),
                    }
                }
            }
        }
    }

    if cfg.runs_legacy_schedule() {
        let sched = &cfg.schedule;
        for db in cfg.databases.iter().filter(|d| d.enabled) {
            out.push(Covered {
                name: db.name.clone(),
                is_system: is_system_database(db.engine, &db.name),
                summary: find(db),
                next_full: Box::new(move |after| {
                    next_run(sched, mode, full, schedule_clock, after)
                }),
                next_log: Box::new(move |after| {
                    next_run(sched, mode, ScheduledAction::Log, schedule_clock, after)
                }),
                log_interval_minutes: sched.log_interval_minutes,
                is_tested_elsewhere: false,
            });
        }
    }
    out
}

/// Checks the mirrored databases and returns how far the furthest-behind one reaches.
fn judge_standby(
    cfg: &DaemonConfig,
    facts: &HealthFacts<'_>,
    found: &mut Findings,
) -> Option<DateTime<Utc>> {
    let mut reach: Option<DateTime<Utc>> = None;
    if let Some(err) = facts.standby_state_error
        && cfg.restore_tasks.iter().any(|t| t.enabled)
    {
        found.add(
            HealthLevel::Problem,
            (
                format!("Die Spiegelung steht still, weil ihr gespeicherter Stand nicht lesbar ist: {err}"),
                format!("The mirror is stopped because its saved state cannot be read: {err}"),
            ),
            ("Zum Ersatzserver", "Open Standby Server"),
            "/standby",
        );
    }
    for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
        let found_before = found.list.len();
        let silent = facts.standby.silent_sources(task);
        for db in facts.standby.entries_for_task(&task.id) {
            if db.promoted_at_utc.is_some() {
                continue;
            }
            if let Some(until) = db.covered_until_utc {
                reach = Some(reach.map_or(until, |r| r.min(until)));
            }
            let name = &db.target_database;
            if db.check_incomplete() {
                found.add(
                    HealthLevel::Problem,
                    (
                        format!("Die Integritätsprüfung von „{name}“ auf dem Ersatzserver wurde nicht zu Ende geführt."),
                        format!("The integrity check of '{name}' on the standby server did not finish."),
                    ),
                    SHOW_CAUSE,
                    "/standby",
                );
            } else if db.last_checkdb_passed == Some(false) {
                found.add(
                    HealthLevel::Problem,
                    (
                        format!("Die Integritätsprüfung von „{name}“ auf dem Ersatzserver ist fehlgeschlagen."),
                        format!("The integrity check of '{name}' on the standby server failed."),
                    ),
                    SHOW_CAUSE,
                    "/standby",
                );
            } else if db.last_error.is_some() {
                found.add(
                    HealthLevel::Problem,
                    (
                        format!("„{name}“ wird nicht mehr auf den Ersatzserver übertragen."),
                        format!("'{name}' is no longer copied to the standby server."),
                    ),
                    SHOW_CAUSE,
                    "/standby",
                );
            } else if silent.contains(&db) {
                let name = &db.source_database;
                found.add(
                    HealthLevel::Problem,
                    (
                        format!("Vom Hauptserver kommt keine neue Sicherung von „{name}“ mehr an."),
                        format!("No new backup of '{name}' arrives from the main server."),
                    ),
                    SHOW_CAUSE,
                    "/standby",
                );
            }
        }
        // A run that fails before its first database (network, storage) leaves only an alert.
        let scope = format!("standby:{}:sync", task.id.trim());
        let alert_open = facts
            .alerts
            .scoped
            .keys()
            .any(|key| key.eq_ignore_ascii_case(&scope));
        if alert_open && found.list.len() == found_before {
            let name = &task.name;
            found.add(
                HealthLevel::Problem,
                (
                    format!("Die Übertragung „{name}“ auf den Ersatzserver ist fehlgeschlagen."),
                    format!("The copy '{name}' to the standby server failed."),
                ),
                SHOW_CAUSE,
                "/standby",
            );
        }
    }
    reach
}

/// Open alerts and the last restore test.
fn judge_incidents(
    cfg: &DaemonConfig,
    facts: &HealthFacts<'_>,
    now_utc: DateTime<Utc>,
    clock: &DisplayClock,
    found: &mut Findings,
) {
    if let Some(test) = facts.last_restore_test
        && !(test.passed && test.checkdb_passed)
        && !test.is_archive_only()
    {
        let (name, day) = (&test.database_name, clock.day(test.tested_at_utc));
        found.add(
            HealthLevel::Problem,
            (
                format!("Der Restore-Test von „{name}“ ist am {day} fehlgeschlagen."),
                format!("The restore test of '{name}' failed on {day}."),
            ),
            SHOW_CAUSE,
            FAILURES,
        );
    }
    let test_reported = found.list.iter().any(|f| f.path == FAILURES);
    for scope in facts.alerts.scoped.keys() {
        if scope.starts_with("tailscale.") {
            // Only the next job closes the relay alert. A later look at the link knows better.
            let text = if scope != "tailscale.derp" {
                (
                    "Die Tailscale-Anmeldung dieses Servers läuft bald ab.",
                    "The Tailscale login of this server expires soon.",
                )
            } else if facts.nas_link_relayed.is_none() {
                (
                    "Die Verbindung zum NAS lief zuletzt über einen Umweg (DERP-Relay).",
                    "The connection to the NAS last took a detour (DERP relay).",
                )
            } else {
                continue;
            };
            found.add(
                HealthLevel::Warning,
                (text.0.to_string(), text.1.to_string()),
                ("Verbindung prüfen", "Check the connection"),
                "/settings#tailscale-direct-panel",
            );
            continue;
        }
        if let Some(id) = scope.strip_prefix(crate::file_jobs::FILE_JOB_SCOPE) {
            let name = cfg
                .file_jobs
                .iter()
                .find(|j| j.id == id)
                .map_or(id, |j| j.name.as_str());
            found.add(
                HealthLevel::Problem,
                (
                    format!("Die letzte Datei-Sicherung „{name}“ war nicht vollständig."),
                    format!("The last file backup '{name}' was not complete."),
                ),
                SHOW_CAUSE,
                "/files",
            );
            continue;
        }
        // Scopes are `job:<id>:<action>` or a bare action of the plain schedule. Mirrored databases
        // (`standby:…`) are judged in `judge_standby`.
        let (job, action) = match scope.strip_prefix("job:") {
            Some(rest) => {
                let (id, action) = rest.rsplit_once(':').unwrap_or((rest, ""));
                (
                    cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(id)),
                    action,
                )
            }
            None if scope.starts_with("standby:") => continue,
            // Judged in `judge_archives`.
            None if scope == crate::lzl_health::CHECK_SCOPE => continue,
            None if scope == crate::fleet::WATCHER_SCOPE => {
                // `judge_storage` already says so when the report is there and old.
                if !facts
                    .watcher
                    .is_some_and(|w| is_watcher_silent(w.checked_at_utc, now_utc))
                {
                    found.add(
                        HealthLevel::Warning,
                        (
                            "Der NAS-Wächter meldet sich nicht mehr. Läuft er noch?".to_string(),
                            "The NAS watcher does not report any more. Is it still running?"
                                .to_string(),
                        ),
                        ("Alle Server ansehen", "Show all servers"),
                        "/servers",
                    );
                }
                continue;
            }
            None => (None, scope.as_str()),
        };
        let (what_de, what_en) = match action.to_ascii_lowercase().as_str() {
            // The failed test itself already says more than its alert.
            "restoretest" if test_reported => continue,
            "restoretest" => ("Der letzte Restore-Test", "The last restore test"),
            "fullcopyonly" | "fullregular" => ("Die letzte Vollsicherung", "The last full backup"),
            "diff" => ("Die letzte DIFF-Sicherung", "The last DIFF backup"),
            "log" => ("Die letzte LOG-Sicherung", "The last LOG backup"),
            "post_script" => (
                "Das Skript nach der Sicherung",
                "The script after the backup",
            ),
            _ => ("Der letzte Lauf", "The last run"),
        };
        let (of_de, of_en) = job.map_or_else(Default::default, |j| {
            (
                format!(" von Job „{}“", j.name),
                format!(" of job '{}'", j.name),
            )
        });
        found.add(
            HealthLevel::Problem,
            (
                format!("{what_de}{of_de} ist fehlgeschlagen."),
                format!("{what_en}{of_en} failed."),
            ),
            SHOW_CAUSE,
            FAILURES,
        );
    }
}

/// Whether `.lzl` archives can still be unpacked.
fn judge_archives(
    cfg: &DaemonConfig,
    lzl: &LzlHealth,
    now_utc: DateTime<Utc>,
    clock: &DisplayClock,
    found: &mut Findings,
) {
    if is_checked(cfg) && lzl.has_failed_check() {
        found.add(
            HealthLevel::Problem,
            (
                "Die tägliche Prüfung von LZLab ist fehlgeschlagen. Stelle Jobs mit .lzl auf 7-Zip um, bis die Ursache gefunden ist.".to_string(),
                "The daily LZLab check failed. Switch jobs with .lzl to 7-Zip until the cause is found.".to_string(),
            ),
            SHOW_CAUSE,
            FAILURES,
        );
    } else if is_checked(cfg) && lzl.is_check_overdue(now_utc) {
        found.add(
            HealthLevel::Warning,
            (
                "Die tägliche Prüfung von LZLab ist seit Tagen nicht gelaufen. Die Ursache steht im Protokoll des Dienstes.".to_string(),
                "The daily LZLab check has not run for days. The log of the service names the cause.".to_string(),
            ),
            ("LZLab prüfen", "Check LZLab"),
            "/settings#section-lzlab",
        );
    }
    let damages = lzl.recent_damages(now_utc);
    for kind in [DamageKind::Lost, DamageKind::Repaired, DamageKind::BadPack] {
        let mut of_kind = damages.iter().filter(|d| d.kind == kind);
        let Some(newest) = of_kind.next() else {
            continue;
        };
        let (name, day) = (&newest.file_name, clock.day(newest.seen_at_utc));
        let (level, de, en) = match kind {
            DamageKind::Lost => (
                HealthLevel::Problem,
                format!(
                    "Das Archiv {name} ist beschädigt und ließ sich am {day} nicht reparieren. Mache eine neue Vollsicherung."
                ),
                format!(
                    "The archive {name} is damaged and could not be repaired on {day}. Make a new full backup."
                ),
            ),
            DamageKind::Repaired => (
                HealthLevel::Warning,
                format!(
                    "Das Archiv {name} war am {day} beschädigt und wurde repariert. Prüfe den Speicher und mache eine neue Vollsicherung."
                ),
                format!(
                    "The archive {name} was damaged on {day} and has been repaired. Check the storage and make a new full backup."
                ),
            ),
            DamageKind::BadPack => (
                HealthLevel::Warning,
                format!(
                    "Ein neues Archiv war am {day} fehlerhaft und wurde verworfen. Prüfe Arbeitsspeicher und Festplatte dieses Servers."
                ),
                format!(
                    "A new archive was faulty on {day} and was thrown away. Check the memory and the disk of this server."
                ),
            ),
        };
        let more = of_kind.count();
        let (more_de, more_en) = if more > 0 {
            (format!(" Weitere: {more}."), format!(" Others: {more}."))
        } else {
            Default::default()
        };
        found.add(level, (de + &more_de, en + &more_en), SHOW_CAUSE, FAILURES);
    }
}

/// Whether the last watcher report is too old to say anything.
pub(crate) fn is_watcher_silent(checked_at_utc: DateTime<Utc>, now_utc: DateTime<Utc>) -> bool {
    now_utc - checked_at_utc > Duration::days(WATCHER_SILENT_DAYS)
}

fn judge_storage(
    facts: &HealthFacts<'_>,
    now_utc: DateTime<Utc>,
    clock: &DisplayClock,
    found: &mut Findings,
) {
    // An old report says nothing about the backups of today, whether it was good or bad.
    if let Some(watch) = facts
        .watcher
        .filter(|w| is_watcher_silent(w.checked_at_utc, now_utc))
    {
        let day = clock.day(watch.checked_at_utc);
        found.add(
            HealthLevel::Warning,
            (
                format!(
                    "Der NAS-Wächter hat sich seit dem {day} nicht mehr gemeldet. Läuft er noch?"
                ),
                format!("The NAS watcher has not reported since {day}. Is it still running?"),
            ),
            ("Details ansehen", "Show details"),
            "#watcher-details",
        );
    } else if let Some(watch) = facts.watcher.filter(|w| !w.healthy) {
        let n = watch.problems.len();
        let day = clock.day(watch.checked_at_utc);
        found.add(
            HealthLevel::Problem,
            (
                format!("Der NAS-Wächter meldet am {day} {n} Problem(e) mit den gespeicherten Sicherungen."),
                format!("The NAS watcher reported {n} problem(s) with the stored backups on {day}."),
            ),
            ("Details ansehen", "Show details"),
            "#watcher-details",
        );
    }
    if let Some((free, needed)) = facts.low_disk_gb {
        found.add(
            HealthLevel::Problem,
            (
                format!("Auf dem Server sind nur noch {free} GB frei, nötig sind {needed} GB. Bitte Platz schaffen."),
                format!("Only {free} GB are free on this server, {needed} GB are needed. Please free up space."),
            ),
            ("Grenzwert ansehen", "Show the limit"),
            "/settings#section-server",
        );
    }
    // A running backup occupies the very space that this compares.
    if facts.job_running == Some(false) {
        for need in facts.staging_shortages {
            let (name, dir) = (&need.database, need.dir.display());
            let (required, free) = (need.required_gb(), need.available_gb());
            found.add(
                HealthLevel::Problem,
                (
                    format!("Für die nächste Vollsicherung von „{name}“ reicht der Platz nicht: nötig sind {required} GB, frei sind {free} GB in {dir}."),
                    format!("The next full backup of '{name}' does not fit: it needs {required} GB, {free} GB are free in {dir}."),
                ),
                ("Job ansehen", "Show the job"),
                "/backup-jobs",
            );
        }
    }
    if facts.pending_uploads > 0 {
        let n = facts.pending_uploads;
        found.add(
            HealthLevel::Warning,
            (
                format!("{n} Sicherung(en) liegen nur auf diesem Server und warten auf das NAS."),
                format!("{n} backup(s) are only on this server and wait for the NAS."),
            ),
            ("Speicherziel prüfen", "Check the storage"),
            "/settings#section-storage",
        );
    }
    if facts.worm_over_quota {
        found.add(
            HealthLevel::Warning,
            (
                "Die gesperrten Sicherungen werden mehr Platz brauchen, als auf dem NAS vorgesehen ist.".to_string(),
                "The locked backups will need more space than the NAS has for them.".to_string(),
            ),
            ("Aufbewahrung anpassen", "Adjust retention"),
            "/settings#section-retention",
        );
    }
    if facts.nas_link_relayed == Some(true) {
        found.add(
            HealthLevel::Warning,
            (
                "Die Verbindung zum NAS läuft über einen Umweg (DERP-Relay) und ist deshalb sehr langsam.".to_string(),
                "The connection to the NAS takes a detour (DERP relay) and is therefore very slow.".to_string(),
            ),
            ("Verbindung beheben", "Fix the connection"),
            "/settings#tailscale-direct-panel",
        );
    }
    let protection = match facts.worm_check {
        WormCheck::Fine => None,
        WormCheck::Missing => Some((
            HealthLevel::Hint,
            "Noch nicht geprüft, ob das NAS die Sicherungen wirklich vor Löschen schützt.",
            "Not checked yet whether the NAS really protects the backups from deletion.",
            ("Schutz jetzt prüfen", "Check protection now"),
        )),
        WormCheck::Running => Some((
            HealthLevel::Hint,
            "Der Löschschutz wird gerade geprüft. Das NAS sperrt Dateien erst nach einigen Minuten, danach steht hier das Ergebnis.",
            "The deletion protection is being checked. The NAS locks files only after some minutes; the result appears here afterwards.",
            ("Details ansehen", "Show details"),
        )),
        WormCheck::Unprotected => Some((
            HealthLevel::Warning,
            "Das NAS schützt die Sicherungen nicht vor Löschen: Die Testdatei ließ sich löschen oder überschreiben.",
            "The NAS does not protect the backups from deletion: the test file could be deleted or overwritten.",
            ("Einstellung prüfen", "Check the setting"),
        )),
    };
    if let Some((level, de, en, action)) = protection {
        found.add(
            level,
            (de.to_string(), en.to_string()),
            action,
            WORM_TEST_PAGE,
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::DatabaseTargetConfig;
    use crate::jobs::{
        BackupJobConfig, DbmsConnectionConfig, JobScheduleConfig, RestoreMirrorTaskConfig,
    };
    use crate::standby::StandbyDbState;
    use chrono::TimeZone;
    use db2worm_core::OperationId;
    use db2worm_notify::ScopedIncident;

    fn at(day: u32, hour: u32, minute: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 6, day, hour, minute, 0).unwrap()
    }

    /// 10 June, noon in UTC. The jobs start their FULL at 01:05 UTC.
    fn noon() -> DateTime<Utc> {
        at(10, 12, 0)
    }

    fn summary(
        name: &str,
        full: Option<DateTime<Utc>>,
        log: Option<DateTime<Utc>>,
    ) -> DatabaseSummary {
        DatabaseSummary {
            database_name: name.to_string(),
            engine: DatabaseEngine::MsSql,
            source_id: None,
            latest_full_utc: full,
            latest_diff_utc: None,
            latest_log_utc: log,
            latest_uploaded_utc: full,
            recoverable_until_utc: log.or(full),
            backup_count: 1,
            total_archive_bytes: 1,
            worm_level: WormProtectionLevel::Verified,
            worm_lock_until_utc: None,
            pg_physical_pitr: false,
            chain_break: None,
        }
    }

    fn config(selected: &[&str]) -> DaemonConfig {
        let mut cfg = DaemonConfig {
            mode: OperatingMode::Production,
            ..DaemonConfig::default()
        };
        cfg.server.timezone = "UTC".to_string();
        cfg.notify.webhook_urls = vec!["https://hooks.example.com/a".to_string()];
        cfg.connections.push(DbmsConnectionConfig {
            id: "main".to_string(),
            name: "Main".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.jobs.push(BackupJobConfig {
            id: "nightly".to_string(),
            name: "Nachts".to_string(),
            enabled: true,
            connection_id: "main".to_string(),
            selection_mode: if selected.is_empty() {
                DatabaseSelectionMode::AllNonSystem
            } else {
                DatabaseSelectionMode::Selected
            },
            selected_databases: selected.iter().map(|s| (*s).to_string()).collect(),
            schedule: JobScheduleConfig::default(),
            ..Default::default()
        });
        cfg
    }

    /// Everything about the server that is not a database, all in order.
    #[derive(Default)]
    struct Fixture {
        summaries: Vec<DatabaseSummary>,
        alerts: AlertState,
        standby: StandbyStateStore,
        known: crate::coverage::KnownDatabases,
        test: Option<RestoreTestRecord>,
        watcher: Option<WatcherStatusSnapshot>,
        history: RestoreTestHistory,
        shortages: Vec<StagingNeed>,
        lzl: LzlHealth,
    }

    impl Fixture {
        fn healthy(names: &[&str]) -> Self {
            Self {
                summaries: names
                    .iter()
                    .map(|n| summary(n, Some(at(10, 1, 9)), Some(at(10, 11, 55))))
                    .collect(),
                ..Self::default()
            }
        }

        fn facts(&self) -> HealthFacts<'_> {
            HealthFacts {
                summaries: &self.summaries,
                alerts: &self.alerts,
                standby: &self.standby,
                standby_state_error: None,
                known_databases: &self.known,
                lzl: &self.lzl,
                last_restore_test: self.test.as_ref(),
                restore_tests: &self.history,
                staging_shortages: &self.shortages,
                watcher: self.watcher.as_ref(),
                pending_uploads: 0,
                low_disk_gb: None,
                worm_over_quota: false,
                nas_link_relayed: None,
                worm_check: WormCheck::Fine,
                job_running: Some(false),
            }
        }

        fn judge(&self, cfg: &DaemonConfig) -> HealthVerdict {
            judge_health(cfg, &self.facts(), noon(), Locale::De)
        }

        fn alert(mut self, scope: &str) -> Self {
            self.alerts
                .scoped
                .insert(scope.to_string(), ScopedIncident::default());
            self
        }
    }

    #[test]
    fn green_names_the_time_that_all_databases_reach_and_the_next_run() {
        let mut fx = Fixture::healthy(&["shop", "erp"]);
        fx.summaries[1].recoverable_until_utc = Some(at(10, 11, 45));
        let verdict = fx.judge(&config(&["shop", "erp"]));
        assert_eq!(verdict.level, HealthLevel::Ok, "{verdict:?}");
        assert_eq!(verdict.headline, "Alles gesichert bis 11:45 Uhr");
        let (last, next) = verdict.detail.split_once(". ").unwrap();
        assert_eq!(last, "Letzte Sicherung: LOG, 11:55 Uhr");
        assert!(next.starts_with("Nächste Sicherung: "), "{next}");
        assert!(verdict.findings.is_empty());
        let en = judge_health(&config(&["shop", "erp"]), &fx.facts(), noon(), Locale::En);
        assert_eq!(en.headline, "Everything is backed up until 11:45 today");
        assert!(en.detail.starts_with("Last backup: LOG, "), "{}", en.detail);
        assert_eq!(latest_backup(&[]), None);
    }

    #[test]
    fn missing_and_old_restore_tests_are_a_hint() {
        let cfg = config(&["shop", "erp"]);
        let mut fx = Fixture::healthy(&["shop", "erp"]);
        fx.history.first_backup = Some(at(8, 1, 0));
        assert!(fx.judge(&cfg).findings.is_empty(), "too new to complain");
        let mut system = Fixture::healthy(&["master"]);
        system.history.first_backup = Some(at(1, 1, 0));
        let of_system = system.judge(&config(&["master"]));
        assert!(of_system.findings.iter().all(|f| !f.text.contains("Probe")));

        fx.history.first_backup = Some(at(1, 1, 0));
        let test = |name: &str, tested_at_utc| PassedRestoreTest {
            database_name: name.to_string(),
            source_id: None,
            tested_at_utc,
        };
        fx.history.latest_passed = vec![test("SHOP", noon() - Duration::days(36))];
        let verdict = fx.judge(&cfg);
        assert_eq!(verdict.level, HealthLevel::Hint);
        let texts: Vec<&str> = verdict.findings.iter().map(|f| f.text.as_str()).collect();
        assert!(texts[0].starts_with("Noch nie zur Probe wiederhergestellt: „erp“."));
        assert!(texts[1].contains("von „shop“ ist mehr als 35 Tage her"));

        fx.history
            .latest_passed
            .extend([test("shop", noon()), test("erp", noon())]);
        assert!(fx.judge(&cfg).findings.is_empty());

        let mut shop = fx.summaries[0].clone();
        shop.source_id = Some("mssql:sql01:1433:-:shop".to_string());
        let mut of_server = |source: &str| {
            fx.history.latest_passed[1].source_id = Some(source.to_string());
            is_test_of(&fx.history.latest_passed[1], &shop)
        };
        assert!(of_server("mssql:SQL01:1433:-:shop"));
        assert!(!of_server("mssql:other:1433:-:shop"));

        fx.history.latest_passed.clear();
        let mut elsewhere = cfg.clone();
        elsewhere.jobs[0].schedule.restore_tested_elsewhere = true;
        assert!(fx.judge(&elsewhere).findings.is_empty());
        for s in &mut fx.summaries {
            s.pg_physical_pitr = true;
        }
        assert!(fx.judge(&cfg).findings.is_empty());
    }

    #[test]
    fn a_full_backup_that_will_not_fit_is_a_problem_while_no_job_runs() {
        const GIB: u64 = db2worm_core::GIB;
        let mut fx = Fixture::healthy(&["shop"]);
        fx.shortages.push(StagingNeed {
            database: "shop".to_string(),
            dir: "/data/staging".into(),
            required_bytes: 258 * GIB,
            available_bytes: 100 * GIB,
        });
        let verdict = fx.judge(&config(&["shop"]));
        assert_eq!(verdict.level, HealthLevel::Problem);
        assert!(
            verdict.findings[0]
                .text
                .contains("nötig sind 258 GB, frei sind 100 GB in /data/staging")
        );
        let facts = HealthFacts {
            job_running: Some(true),
            ..fx.facts()
        };
        let running = judge_health(&config(&["shop"]), &facts, noon(), Locale::En);
        assert!(running.findings.is_empty(), "{running:?}");
    }

    #[test]
    fn overdue_backups_are_one_finding_per_kind() {
        let names = ["a", "b", "c", "d", "e"];
        let mut fx = Fixture::healthy(&names);
        for s in &mut fx.summaries[..4] {
            s.latest_full_utc = Some(at(8, 1, 9));
        }
        fx.summaries[4].latest_log_utc = Some(at(10, 9, 0));
        let cfg = config(&names);
        let verdict = fx.judge(&cfg);
        assert_eq!(verdict.level, HealthLevel::Problem);
        let texts: Vec<&str> = verdict.findings.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Die Vollsicherung von „a“, „b“ und 2 weiteren ist überfällig (zuletzt 08.06.2026, 01:09 Uhr).",
                "Die LOG-Sicherung von „e“ ist überfällig (zuletzt 09:00 Uhr).",
            ]
        );
        assert_eq!(verdict.headline, format!("Achtung: {}", texts[0]));
        assert!(
            verdict
                .detail
                .starts_with("Wiederherstellen ist möglich bis")
        );

        // A running job may be catching up, so this is not an alarm yet.
        let facts = HealthFacts {
            job_running: Some(true),
            ..fx.facts()
        };
        let running = judge_health(&cfg, &facts, noon(), Locale::De);
        assert_eq!(running.level, HealthLevel::Warning);
        assert!(running.headline.ends_with("Gerade läuft ein Job."));
        assert_eq!(running.findings[0].path, "/backup-jobs#live-activity");
    }

    #[test]
    fn a_late_backup_gets_a_grace_period() {
        let mut fx = Fixture::healthy(&["shop"]);
        fx.summaries[0].latest_full_utc = Some(at(9, 1, 9));
        let judge = |now| judge_health(&config(&["shop"]), &fx.facts(), now, Locale::De).level;
        assert_eq!(judge(at(10, 4, 4)), HealthLevel::Ok);
        assert_eq!(judge(at(10, 4, 6)), HealthLevel::Problem);
    }

    #[test]
    fn a_database_without_a_backup_is_never_green() {
        let fx = Fixture::healthy(&["shop"]);
        let verdict = fx.judge(&config(&["shop", "neu"]));
        assert_eq!(verdict.level, HealthLevel::Warning);
        assert_eq!(verdict.headline, "Achtung: Noch keine Sicherung von „neu“.");
        // Without a common point in time nothing is promised.
        assert!(verdict.detail.is_empty());
    }

    #[test]
    fn a_dropped_database_becomes_a_hint_when_the_job_takes_all_databases() {
        let mut fx = Fixture::healthy(&["shop", "alt"]);
        fx.summaries[1].latest_full_utc = Some(at(1, 1, 9));
        let verdict = fx.judge(&config(&[]));
        assert_eq!(verdict.level, HealthLevel::Hint, "{verdict:?}");
        assert_eq!(verdict.headline, "Alles gesichert bis 11:55 Uhr");
        assert!(verdict.findings[0].text.contains("„alt“ wird seit"));

        let empty = Fixture::default().judge(&config(&[]));
        assert_eq!(empty.level, HealthLevel::Warning);
        assert!(empty.headline.contains("„Nachts“"));
    }

    #[test]
    fn damaged_archives_and_failed_checks_are_never_green() {
        use crate::lzl_health::{CheckOutcome, Damage, LzlCheck};
        let mut cfg = config(&["shop"]);
        cfg.jobs[0].compression.format = crate::jobs::ArchiveFormat::LzLab;
        let judge = |cfg: &DaemonConfig, lzl: LzlHealth| {
            let mut fx = Fixture::healthy(&["shop"]);
            fx.lzl = lzl;
            fx.judge(cfg)
        };
        let checked = |outcome| LzlHealth {
            last_check: Some(LzlCheck {
                at_utc: noon(),
                outcome,
                program_sha256: String::new(),
                detail: String::new(),
            }),
            ..LzlHealth::default()
        };
        assert_eq!(
            judge(&cfg, checked(CheckOutcome::Passed)).level,
            HealthLevel::Ok
        );
        let failed = judge(&cfg, checked(CheckOutcome::Failed));
        assert_eq!(failed.level, HealthLevel::Problem);
        assert!(
            failed
                .headline
                .contains("Prüfung von LZLab ist fehlgeschlagen")
        );
        let overdue = LzlHealth {
            watched_since_utc: Some(at(1, 12, 0)),
            ..checked(CheckOutcome::NotRun)
        };
        assert_eq!(judge(&cfg, overdue.clone()).level, HealthLevel::Warning);
        // Without any use of LZLab the old state says nothing.
        assert_eq!(judge(&config(&["shop"]), overdue).level, HealthLevel::Ok);

        for (kind, level, text) in [
            (DamageKind::Lost, HealthLevel::Problem, "ließ sich am"),
            (
                DamageKind::Repaired,
                HealthLevel::Warning,
                "wurde repariert",
            ),
            (DamageKind::BadPack, HealthLevel::Warning, "wurde verworfen"),
        ] {
            let damage = |name: &str| Damage {
                file_name: name.to_string(),
                kind,
                seen_at_utc: at(9, 12, 0),
                detail: String::new(),
                is_reported: true,
                is_logged: true,
            };
            let lzl = LzlHealth {
                damages: vec![damage("a.lzl"), damage("b.lzl")],
                ..LzlHealth::default()
            };
            let verdict = judge(&cfg, lzl);
            assert_eq!(verdict.level, level);
            assert_eq!(verdict.findings.len(), 1);
            assert!(verdict.headline.contains(text), "{}", verdict.headline);
            assert!(verdict.headline.ends_with("Weitere: 1."));
        }
    }

    #[test]
    fn backups_that_cannot_be_restored_turn_the_light_red() {
        let mut fx = Fixture::healthy(&["shop", "crm"]);
        fx.summaries[1].recoverable_until_utc = None;
        let verdict = fx.judge(&config(&["shop", "crm"]));
        assert_eq!(verdict.level, HealthLevel::Problem);
        assert!(
            verdict
                .headline
                .contains("„crm“ lässt sich nichts wiederherstellen")
        );
        // No promise for all databases.
        assert!(verdict.detail.is_empty(), "{}", verdict.detail);
    }

    #[test]
    fn a_broken_chain_is_a_problem_even_with_fresh_backups() {
        for (kind, de, en) in [
            (
                ChainBreak::LogGap,
                "Bei „crm“ fehlt eine LOG-Sicherung",
                "A LOG backup of 'crm' is missing",
            ),
            (
                ChainBreak::DiffWithoutBase,
                "DIFF-Sicherung von „crm“ ist unbrauchbar",
                "newest DIFF backup of 'crm' is useless",
            ),
        ] {
            let mut fx = Fixture::healthy(&["shop", "crm"]);
            fx.summaries[1].chain_break = Some(kind);
            let cfg = config(&["shop", "crm"]);
            let verdict = fx.judge(&cfg);
            assert_eq!(verdict.level, HealthLevel::Problem);
            assert!(verdict.headline.contains(de), "{}", verdict.headline);
            let verdict = judge_health(&cfg, &fx.facts(), noon(), Locale::En);
            assert!(verdict.headline.contains(en), "{}", verdict.headline);
        }
    }

    #[test]
    fn a_backup_from_another_server_does_not_count() {
        let mut other = Fixture::healthy(&["shop"]);
        other.summaries[0].source_id = Some("mssql:10.0.0.9:default:-:shop".to_string());
        let mut own = Fixture::healthy(&["shop"]);
        own.summaries[0].source_id = Some("MSSQL:127.0.0.1:default:-:SHOP".to_string());
        for selected in [&["shop"][..], &[]] {
            let verdict = other.judge(&config(selected));
            assert_eq!(verdict.level, HealthLevel::Warning, "{verdict:?}");
            assert!(verdict.headline.contains("Noch keine Sicherung"));
            assert_eq!(own.judge(&config(selected)).level, HealthLevel::Ok);
        }
    }

    #[test]
    fn a_database_that_left_the_job_is_a_hint() {
        let fx = Fixture::healthy(&["shop", "alt"]);
        let verdict = fx.judge(&config(&["shop"]));
        assert_eq!(verdict.level, HealthLevel::Hint);
        assert!(verdict.findings[0].text.contains("sichert „alt“"));
    }

    #[test]
    fn the_plain_schedule_is_judged_too() {
        let mut cfg = config(&["shop"]);
        cfg.jobs.clear();
        cfg.databases.push(DatabaseTargetConfig {
            name: "shop".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: None,
            username: None,
            password_env: None,
            windows_auth: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            sql_compress: true,
            enabled: true,
        });
        let mut fx = Fixture::healthy(&["SHOP"]);
        assert_eq!(fx.judge(&cfg).level, HealthLevel::Ok);
        fx.summaries[0].latest_full_utc = Some(at(5, 1, 9));
        assert_eq!(fx.judge(&cfg).level, HealthLevel::Problem);
    }

    #[test]
    fn open_alerts_turn_the_light_red_and_name_the_job() {
        let cfg = config(&["shop"]);
        for (scope, expected) in [
            (
                "job:nightly:Diff",
                "Die letzte DIFF-Sicherung von Job „Nachts“ ist fehlgeschlagen.",
            ),
            (
                "job:nightly:post_script",
                "Das Skript nach der Sicherung von Job „Nachts“ ist fehlgeschlagen.",
            ),
            (
                "FullRegular",
                "Die letzte Vollsicherung ist fehlgeschlagen.",
            ),
            ("Log", "Die letzte LOG-Sicherung ist fehlgeschlagen."),
            ("RestoreTest", "Der letzte Restore-Test ist fehlgeschlagen."),
            ("anything", "Der letzte Lauf ist fehlgeschlagen."),
        ] {
            let verdict = Fixture::healthy(&["shop"]).alert(scope).judge(&cfg);
            assert_eq!(verdict.level, HealthLevel::Problem, "{scope}");
            assert_eq!(verdict.findings[0].text, expected, "{scope}");
        }
        let link = Fixture::healthy(&["shop"])
            .alert("tailscale.preflight")
            .judge(&cfg);
        assert_eq!(link.level, HealthLevel::Warning);
        assert!(link.findings[0].text.contains("Anmeldung"));

        // A relay alert stays until the next job, but a direct link seen since then outweighs it.
        let relayed = Fixture::healthy(&["shop"]).alert("tailscale.derp");
        for (seen, findings) in [(None, 1), (Some(true), 1), (Some(false), 0)] {
            let facts = HealthFacts {
                nas_link_relayed: seen,
                ..relayed.facts()
            };
            let verdict = judge_health(&cfg, &facts, noon(), Locale::De);
            assert_eq!(verdict.findings.len(), findings, "{seen:?}");
        }
        let mut with_files = cfg.clone();
        with_files.file_jobs = vec![crate::file_jobs::FileJobConfig {
            id: "images".to_string(),
            name: "Bilder".to_string(),
            ..Default::default()
        }];
        let files = Fixture::healthy(&["shop"])
            .alert("files:images")
            .judge(&with_files);
        assert_eq!(files.level, HealthLevel::Problem);
        assert!(files.findings[0].text.contains("Bilder"));
        assert_eq!(files.findings[0].path, "/files");
        with_files.jobs.clear();
        assert_eq!(
            Fixture::default().judge(&with_files).level,
            HealthLevel::Ok,
            "a server that only backs up files is set up"
        );
        let mirror = Fixture::healthy(&["shop"])
            .alert("standby:x:sync")
            .judge(&cfg);
        assert_eq!(mirror.level, HealthLevel::Ok);
    }

    #[test]
    fn a_failed_restore_test_is_reported_once() {
        let mut fx = Fixture::healthy(&["shop"]).alert("job:nightly:RestoreTest");
        let mut test = RestoreTestRecord {
            operation_id: OperationId::new(),
            database_name: "shop".to_string(),
            tested_at_utc: at(10, 3, 0),
            target_point_in_time_utc: at(10, 1, 9),
            duration_secs: 5,
            files_restored: 1,
            checkdb_passed: false,
            passed: false,
            summary: "Msg 8921".to_string(),
            source_id: None,
        };
        fx.test = Some(test.clone());
        let verdict = fx.judge(&config(&["shop"]));
        assert_eq!(verdict.findings.len(), 1, "{verdict:?}");
        assert!(verdict.headline.contains("Restore-Test von „shop“"));

        // An archive-only check is not a failure.
        test.summary = "Archive verified, no target server".to_string();
        fx.test = Some(test);
        fx.alerts = AlertState::default();
        assert_eq!(fx.judge(&config(&["shop"])).level, HealthLevel::Ok);
    }

    #[test]
    fn the_link_counts_only_when_its_path_is_known() {
        let mut cfg = config(&["shop"]);
        let mut link: ObservedTailscaleLinkState = serde_json::from_value(serde_json::json!({
            "checked_at_utc": "2026-06-10T11:00:00Z",
            "target_ip": "100.64.0.10",
            "link_mode_label": "Idle",
            "is_direct": false,
            "is_relayed": false,
        }))
        .unwrap();
        cfg.network_profile = NetworkProfile::TailscaleStrict;
        assert_eq!(nas_link_relayed(&cfg, None), None);
        assert_eq!(nas_link_relayed(&cfg, Some(&link)), None);
        link.is_direct = true;
        assert_eq!(nas_link_relayed(&cfg, Some(&link)), Some(false));
        (link.is_direct, link.is_relayed) = (false, true);
        assert_eq!(nas_link_relayed(&cfg, Some(&link)), Some(true));
        cfg.network_profile = NetworkProfile::OfflineLan;
        assert_eq!(nas_link_relayed(&cfg, Some(&link)), None);
    }

    #[test]
    fn the_protection_check_tells_early_from_final_results() {
        let mut cfg = config(&["shop"]);
        cfg.storage.vendor_profile = NasVendorProfile::SynologyWriteOnce;
        let probe = |level, is_conclusive, recheck_at_utc| WormProbeState {
            target_id: "nas".to_string(),
            observed_level: level,
            probed_at_utc: at(10, 11, 50),
            is_conclusive,
            recheck_at_utc,
        };
        let open = WormProtectionLevel::Standard;
        for (state, expected) in [
            (None, WormCheck::Missing),
            // Written by an older version.
            (Some(probe(open, false, None)), WormCheck::Missing),
            (
                Some(probe(open, false, Some(at(10, 11, 56)))),
                WormCheck::Running,
            ),
            // The service was restarted before the follow-up check.
            (
                Some(probe(open, false, Some(at(10, 11, 55)))),
                WormCheck::Missing,
            ),
            (Some(probe(open, true, None)), WormCheck::Unprotected),
            (
                Some(probe(WormProtectionLevel::Verified, true, None)),
                WormCheck::Fine,
            ),
        ] {
            assert_eq!(
                worm_check(&cfg, state.as_ref(), noon()),
                expected,
                "{state:?}"
            );
        }
        cfg.storage.vendor_profile = NasVendorProfile::GenericSmb;
        assert_eq!(worm_check(&cfg, None, noon()), WormCheck::Fine);
        cfg.storage.vendor_profile = NasVendorProfile::UbiquitiUniFiEnas;
        assert_eq!(worm_check(&cfg, None, noon()), WormCheck::Missing);
        assert_eq!(
            worm_check(&DaemonConfig::default(), None, noon()),
            WormCheck::Fine
        );
    }

    #[test]
    fn storage_and_server_findings_have_their_own_weight() {
        let cfg = config(&["shop"]);
        let mut fx = Fixture::healthy(&["shop"]);
        let level = |facts: HealthFacts<'_>| {
            let v = judge_health(&cfg, &facts, noon(), Locale::En);
            assert_eq!(v.findings.len(), 1);
            v.level
        };
        let ok = fx.facts();
        let warning = HealthLevel::Warning;
        assert_eq!(
            level(HealthFacts {
                pending_uploads: 2,
                ..ok
            }),
            warning
        );
        assert_eq!(
            level(HealthFacts {
                worm_over_quota: true,
                ..ok
            }),
            warning
        );
        assert_eq!(
            level(HealthFacts {
                nas_link_relayed: Some(true),
                ..ok
            }),
            warning
        );
        assert_eq!(
            level(HealthFacts {
                low_disk_gb: Some((3, 20)),
                ..ok
            }),
            HealthLevel::Problem
        );
        assert_eq!(
            level(HealthFacts {
                worm_check: WormCheck::Missing,
                ..ok
            }),
            HealthLevel::Hint
        );
        assert_eq!(
            level(HealthFacts {
                worm_check: WormCheck::Running,
                ..ok
            }),
            HealthLevel::Hint
        );
        assert_eq!(
            level(HealthFacts {
                worm_check: WormCheck::Unprotected,
                ..ok
            }),
            warning
        );
        fx.watcher = serde_json::from_value(serde_json::json!({
            "checked_at_utc": "2026-06-10T11:00:00Z",
            "healthy": false,
            "problems": ["hash mismatch"],
        }))
        .unwrap();
        assert_eq!(level(fx.facts()), HealthLevel::Problem);
        // A watcher that stopped proves nothing, whatever it reported last.
        for healthy in [true, false] {
            let watcher = fx.watcher.as_mut().unwrap();
            watcher.healthy = healthy;
            watcher.checked_at_utc = at(7, 11, 0);
            assert_eq!(level(fx.facts()), warning);
        }
        // Its alert says the same, unless the report cannot be read any more.
        fx = fx.alert(crate::fleet::WATCHER_SCOPE);
        assert_eq!(fx.judge(&cfg).findings.len(), 1);
        fx.watcher = None;
        let unread = fx.judge(&cfg);
        assert_eq!((unread.level, unread.findings.len()), (warning, 1));
        assert_eq!(unread.findings[0].path, "/servers");
    }

    #[test]
    fn databases_without_a_job_are_hints_until_the_operator_decides() {
        let mut cfg = config(&["shop"]);
        let mut fx = Fixture::healthy(&["shop"]);
        fx.known.servers.insert(
            crate::coverage::server_key(&cfg.connections[0]),
            crate::coverage::KnownServer {
                checked_at_utc: noon(),
                databases: ["master", "msdb", "shop", "erp"].map(String::from).to_vec(),
            },
        );
        // An old backup of `erp` does not repeat the finding.
        fx.summaries.push(summary("erp", Some(at(1, 1, 9)), None));
        let verdict = fx.judge(&cfg);
        assert_eq!(verdict.level, HealthLevel::Hint);
        assert_eq!(verdict.headline, "Alles gesichert bis 11:55 Uhr");
        let texts: Vec<&str> = verdict.findings.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Kein aktiver Job sichert „erp“.",
                "Kein aktiver Job sichert „master“, „msdb“. Dort speichert der SQL Server Anmeldungen und Agent-Jobs.",
            ]
        );
        cfg.ignored_databases = ["main/erp", "master", "msdb"].map(String::from).to_vec();
        assert_eq!(fx.judge(&cfg).level, HealthLevel::Ok);
    }

    #[test]
    fn system_databases_do_not_hide_how_far_the_others_reach() {
        let mut cfg = config(&["shop", "msdb"]);
        let mut fx = Fixture::healthy(&["shop"]);
        fx.summaries.push(summary("msdb", Some(at(10, 1, 6)), None));
        let verdict = fx.judge(&cfg);
        assert_eq!(verdict.level, HealthLevel::Ok, "{verdict:?}");
        assert_eq!(verdict.headline, "Alles gesichert bis 11:55 Uhr");

        // A job for all user databases is not responsible for an old backup of `msdb`.
        cfg.jobs[0].selection_mode = DatabaseSelectionMode::AllNonSystem;
        fx.summaries[1].latest_full_utc = Some(at(9, 1, 6));
        fx.summaries[1].recoverable_until_utc = Some(at(9, 1, 6));
        assert_eq!(fx.judge(&cfg).headline, "Alles gesichert bis 11:55 Uhr");
        assert!(!format!("{:?}", fx.judge(&cfg).findings).contains("msdb"));
    }

    #[test]
    fn a_hotspare_is_judged_by_its_mirrors() {
        let mut cfg = config(&["shop"]);
        cfg.jobs.clear();
        cfg.server.role = ServerRole::Hotspare;
        assert_eq!(
            Fixture::default().judge(&cfg).level,
            HealthLevel::Problem,
            "a standby server without mirrors protects nothing"
        );
        cfg.restore_tasks.push(RestoreMirrorTaskConfig {
            id: "mirror".to_string(),
            enabled: true,
            ..Default::default()
        });
        let mut fx = Fixture::default();
        let mut db = StandbyDbState::empty("mirror", "shop", "shop", "shop", DatabaseEngine::MsSql);
        db.covered_until_utc = Some(at(9, 22, 5));
        fx.standby.upsert(db.clone());
        assert_eq!(
            fx.judge(&cfg).headline,
            "Ersatzserver ist auf dem Stand von gestern, 22:05 Uhr"
        );
        // The run failed before it reached a database, so only the alert knows.
        fx = fx.alert("standby:mirror:sync");
        assert!(fx.judge(&cfg).headline.contains("ist fehlgeschlagen"));
        fx.alerts.scoped.clear();
        db.last_sync_utc = Some(at(10, 11, 0));
        db.newer_backup_expected_by_utc = Some(at(10, 10, 0));
        fx.standby.upsert(db.clone());
        fx = fx.alert("standby:mirror:silent");
        let verdict = fx.judge(&cfg);
        assert!(
            verdict.headline.contains("keine neue Sicherung von „shop“"),
            "{verdict:?}"
        );
        assert_eq!(verdict.findings.len(), 1, "one cause, one line");
        db.newer_backup_expected_by_utc = Some(at(10, 12, 0));
        db.last_error = Some("offline".to_string());
        fx.standby.upsert(db.clone());
        let verdict = fx.judge(&cfg);
        assert!(verdict.headline.contains("nicht mehr"));
        assert_eq!(verdict.findings.len(), 1, "one cause, one line");
        fx.alerts.scoped.clear();
        db.last_checkdb_passed = Some(false);
        fx.standby.upsert(db.clone());
        assert!(fx.judge(&cfg).headline.contains("fehlgeschlagen"));
        db.last_checkdb_summary = Some("connection closed".to_string());
        fx.standby.upsert(db.clone());
        assert!(fx.judge(&cfg).headline.contains("nicht zu Ende geführt"));
        cfg.restore_tasks[0].enabled = false;
        assert!(fx.judge(&cfg).headline.contains("angehalten"));
        // After a failover the database is live and no longer mirrored, so it needs backups here.
        db.promoted_at_utc = Some(at(10, 8, 0));
        fx.standby.upsert(db);
        assert!(fx.judge(&cfg).headline.contains("hat übernommen"));
        let mut main_server = config(&["shop"]);
        main_server.restore_tasks = cfg.restore_tasks;
        let mut backed_up = Fixture::healthy(&["shop"]);
        backed_up.standby = fx.standby;
        assert_eq!(backed_up.judge(&main_server).level, HealthLevel::Ok);
    }

    #[test]
    fn missing_notifications_and_test_mode_are_hints() {
        let mut cfg = config(&["shop"]);
        cfg.mode = OperatingMode::Test;
        cfg.notify = Default::default();
        let verdict = Fixture::healthy(&["shop"]).judge(&cfg);
        assert_eq!(verdict.level, HealthLevel::Hint);
        assert_eq!(verdict.findings.len(), 2);
        assert!(verdict.headline.starts_with("Alles gesichert"));

        cfg.jobs[0].enabled = false;
        let off = Fixture::healthy(&["shop"]).judge(&cfg);
        assert_eq!(off.level, HealthLevel::Problem);
        assert!(off.headline.contains("keine Sicherung eingerichtet"));
    }
}
