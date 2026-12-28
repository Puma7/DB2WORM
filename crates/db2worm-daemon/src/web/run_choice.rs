//! The choice behind "Choose…" of a backup job: one kind of backup for some of its databases.

use super::*;
use crate::coverage::server_key;
use crate::executor::{has_pending_full, has_stored_full};
use crate::producers::build_source_id;
use db2worm_catalog::ChainBreak;

/// Why there is no DIFF or LOG; empty when there is one.
#[derive(Clone, Default)]
pub(super) struct Blocked {
    pub(super) diff: String,
    pub(super) log: String,
}

impl Blocked {
    fn reason(&self, kind: BackupKind) -> &str {
        match kind {
            BackupKind::Full => "",
            BackupKind::Diff => &self.diff,
            BackupKind::Log => &self.log,
        }
    }

    fn both(reason: String) -> Self {
        Self {
            diff: reason.clone(),
            log: reason,
        }
    }
}

pub(super) struct RunChoiceView {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) connection_name: String,
    pub(super) kind: BackupKind,
    /// In test mode and for copy-only jobs the full backup leaves the chain of other tools alone.
    pub(super) is_copy_only: bool,
    /// What the whole job does not offer.
    pub(super) blocked: Blocked,
    pub(super) databases: Vec<DatabaseChoiceView>,
}

pub(super) struct DatabaseChoiceView {
    pub(super) name: String,
    pub(super) is_checked: bool,
    pub(super) last_full: String,
    pub(super) last_diff: String,
    pub(super) last_log: String,
    /// What this database needs right now; empty when all is well.
    pub(super) hint: String,
    pub(super) blocked: Blocked,
}

impl RunChoiceView {
    /// Keeps what the operator chose when the form comes back with an error.
    pub(super) fn with_input(mut self, kind: Option<BackupKind>, databases: &[String]) -> Self {
        self.kind = kind.unwrap_or(BackupKind::Full);
        for db in &mut self.databases {
            db.is_checked = databases.contains(&db.name);
        }
        self
    }

    /// Why this kind of backup of these databases would be useless or impossible.
    pub(super) fn check(
        &self,
        kind: BackupKind,
        databases: &[String],
        locale: Locale,
    ) -> Result<(), String> {
        if databases.is_empty() {
            return Err(say!(
                locale,
                "Bitte mindestens eine Datenbank auswählen.",
                "Please choose at least one database."
            ));
        }
        let reason = self.blocked.reason(kind);
        if !reason.is_empty() {
            return Err(say!(
                locale,
                "{reason} Bitte stattdessen FULL wählen.",
                "{reason} Please choose FULL instead."
            ));
        }
        for name in databases {
            let Some(db) = self.databases.iter().find(|db| db.name == *name) else {
                return Err(say!(
                    locale,
                    "Die Datenbank „{name}“ gehört nicht zu diesem Backup-Job. Bitte neu auswählen.",
                    "The database '{name}' is not part of this backup job. Please choose again."
                ));
            };
            let reason = db.blocked.reason(kind);
            if !reason.is_empty() {
                return Err(say!(
                    locale,
                    "{name}: {reason} Bitte FULL wählen oder diese Datenbank abwählen.",
                    "{name}: {reason} Please choose FULL or untick this database."
                ));
            }
        }
        Ok(())
    }
}

pub(super) fn parse_kind(raw: &str) -> Option<BackupKind> {
    [BackupKind::Full, BackupKind::Diff, BackupKind::Log]
        .into_iter()
        .find(|kind| kind.as_str() == raw)
}

/// The databases of a job without asking the server. For "all databases" that is the daily list, or
/// before its first run what has been backed up so far.
fn databases_of_job(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    conn: &DbmsConnectionConfig,
    summaries: &[DatabaseSummary],
) -> Vec<String> {
    if job.selection_mode == DatabaseSelectionMode::Selected {
        return job.selected_databases.clone();
    }
    let mut names = match KnownDatabases::load(&cfg.data_dir)
        .servers
        .remove(&server_key(conn))
    {
        Some(server) => server.databases,
        None => summaries
            .iter()
            .filter(|s| is_summary_of(s, conn, job, &s.database_name))
            .map(|s| s.database_name.clone())
            .collect(),
    };
    names.retain(|name| !db2worm_core::is_system_database(conn.engine, name));
    names.sort_by_key(|name| name.to_lowercase());
    names
}

fn is_summary_of(
    summary: &DatabaseSummary,
    conn: &DbmsConnectionConfig,
    job: &BackupJobConfig,
    name: &str,
) -> bool {
    let source_id = build_source_id(&conn.to_database_target(name, &job.options), name);
    summary.engine == conn.engine
        && summary.source_id.as_deref().is_some_and(|known| {
            db2worm_core::source_id_key(conn.engine, known)
                == db2worm_core::source_id_key(conn.engine, &source_id)
        })
}

/// `None` when the job or its server is not in the configuration.
pub(super) fn build_run_choice(
    state: &AppState,
    cfg: &DaemonConfig,
    job_id: &str,
    locale: Locale,
) -> Option<RunChoiceView> {
    let job = cfg
        .jobs
        .iter()
        .find(|j| j.id.eq_ignore_ascii_case(job_id.trim()))?;
    let conn = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))?;
    let summaries = {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        state.cached_database_summaries(&cat, Some(&cfg.storage.target_id))
    };
    let is_test = cfg.mode == OperatingMode::Test;

    let blocked = if !job.takes_diff_and_log(cfg) {
        Blocked::both(say!(
            locale,
            "Für diese Datenbanken gibt es nur Vollsicherungen.",
            "These databases only have full backups."
        ))
    } else if is_test {
        Blocked::both(say!(
            locale,
            "Im Testbetrieb laufen nur Vollsicherungen.",
            "In test mode only full backups run."
        ))
    } else {
        let diff = if job.options.copy_only {
            say!(
                locale,
                "Dieser Job macht nur Kopien (COPY_ONLY). Darauf kann kein DIFF aufbauen.",
                "This job only makes copies (COPY_ONLY). A DIFF cannot build on them."
            )
        } else {
            String::new()
        };
        // Another program may back up the log then, and a single LOG would tear its chain.
        let log = if job.schedule.log_enabled {
            String::new()
        } else {
            say!(
                locale,
                "Die Protokollsicherung (LOG) ist in diesem Job ausgeschaltet.",
                "Transaction log backups (LOG) are switched off in this job."
            )
        };
        Blocked { diff, log }
    };

    let clock = cfg.display_clock(locale);
    let time = |at: Option<DateTime<Utc>>| at.map_or_else(|| "–".to_string(), |t| clock.minute(t));
    let databases = databases_of_job(cfg, job, conn, &summaries)
        .into_iter()
        .map(|name| {
            let summary = summaries.iter().find(|s| is_summary_of(s, conn, job, &name));
            let source_id = build_source_id(&conn.to_database_target(&name, &job.options), &name);
            let has_regular_full =
                has_stored_full(&state.catalog, &name, &source_id, &cfg.storage.target_id)
                    || has_pending_full(&cfg.data_dir, &name, conn.engine, &source_id);
            let has_any_full = has_regular_full || summary.is_some_and(|s| s.latest_full_utc.is_some());
            let chain_break = summary.and_then(|s| s.chain_break);
            let only_full = conn.engine != DatabaseEngine::MsSql
                || db2worm_core::is_system_database(conn.engine, &name);

            let diff_blocked = if only_full {
                say!(locale, "Nur Vollsicherung möglich.", "Only full backups are possible.")
            } else if !has_regular_full {
                say!(
                    locale,
                    "Braucht zuerst eine Vollsicherung.",
                    "Needs a full backup first."
                )
            } else if chain_break == Some(ChainBreak::DiffWithoutBase) {
                say!(
                    locale,
                    "Braucht eine neue Vollsicherung: Die letzte stammt von einem anderen Programm.",
                    "Needs a new full backup: the last one was made by another program."
                )
            } else {
                String::new()
            };
            let log_blocked = if only_full {
                diff_blocked.clone()
            } else if !has_any_full {
                say!(
                    locale,
                    "Braucht zuerst eine Vollsicherung.",
                    "Needs a full backup first."
                )
            } else {
                String::new()
            };
            let is_diff_enough = diff_blocked.is_empty() && !job.options.copy_only;
            let hint = if !has_any_full {
                say!(locale, "Noch keine Vollsicherung", "No full backup yet")
            } else if chain_break == Some(ChainBreak::LogGap) && is_diff_enough {
                say!(
                    locale,
                    "Lücke in den LOG-Sicherungen: FULL oder DIFF schließt sie",
                    "Gap in the LOG backups: FULL or DIFF closes it"
                )
            } else if chain_break.is_some() {
                say!(
                    locale,
                    "Kette unterbrochen: Vollsicherung nötig",
                    "Broken chain: needs a full backup"
                )
            } else if !only_full && !is_test && !job.options.copy_only && !has_regular_full {
                say!(
                    locale,
                    "Bisher nur eine Test-Vollsicherung",
                    "Only a test full backup so far"
                )
            } else {
                String::new()
            };
            DatabaseChoiceView {
                is_checked: !hint.is_empty(),
                last_full: time(summary.and_then(|s| s.latest_full_utc)),
                last_diff: time(summary.and_then(|s| s.latest_diff_utc)),
                last_log: time(summary.and_then(|s| s.latest_log_utc)),
                hint,
                blocked: Blocked {
                    diff: diff_blocked,
                    log: log_blocked,
                },
                name,
            }
        })
        .collect();
    Some(RunChoiceView {
        id: job.id.clone(),
        name: job.name.clone(),
        connection_name: conn.name.clone(),
        kind: BackupKind::Full,
        is_copy_only: is_test || job.options.copy_only,
        blocked,
        databases,
    })
}
