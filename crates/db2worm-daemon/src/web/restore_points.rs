//! What the restore page offers: the states a database can go back to, and plain words for a state
//! that cannot be restored.

use super::wizards::manifest_recoverable_boundary_utc;
use super::*;
use crate::status::ChainGenerationSummary;
use db2worm_catalog::CatalogBackupRow;
use db2worm_core::{BackupId, BackupManifest};
use db2worm_db_mssql::MsSqlError;
use db2worm_db_postgres::PgError;
use db2worm_restore::{RestoreError, select_postgres_best_reachable_strategy};

/// Full backups listed before the rest is folded away.
const SHOWN_CHAINS: usize = 5;
/// LOG backups listed with a link of their own. Any other time can be typed.
const MAX_LISTED_LOGS: usize = 300;

/// One backup as a link that restores the state at its end.
pub(super) struct RestorePointView {
    pub(super) label: String,
    /// Value of `stop_at` in the link.
    pub(super) stop_at: String,
    pub(super) is_selected: bool,
}

/// LOG backups of one hour, so that a day of them fits on the screen.
pub(super) struct LogHourView {
    pub(super) hour: String,
    pub(super) logs: Vec<RestorePointView>,
}

/// A full backup with the backups that build on it.
pub(super) struct RestoreChainView {
    pub(super) full: RestorePointView,
    pub(super) age: String,
    /// E.g. `1 DIFF, 7 LOG`; empty for a full backup on its own.
    pub(super) later: String,
    /// The end of the chain, as `stop_at` and for display.
    pub(super) until: RestorePointView,
    pub(super) has_gap: bool,
    /// The state chosen on the page belongs to this chain, so its backups are listed.
    pub(super) is_open: bool,
    pub(super) diffs: Vec<RestorePointView>,
    pub(super) log_hours: Vec<LogHourView>,
    /// Older LOG backups that are not listed.
    pub(super) hidden_logs: usize,
}

/// Why the chosen state cannot be restored and what works instead.
pub(super) struct RestoreProblemView {
    pub(super) title: String,
    pub(super) help: String,
    /// The best state that can be restored instead.
    pub(super) instead: Option<RestorePointView>,
    /// Original message for support; empty when the title says it all.
    pub(super) details: String,
}

/// PostgreSQL archives some small files that are needed for a restore but hold no state of their
/// own.
fn is_auxiliary(m: &BackupManifest) -> bool {
    m.pg_pitr
        .as_ref()
        .is_some_and(|p| p.auxiliary_file_name.is_some())
}

/// First and last state that the backups can restore.
pub(super) fn restorable_range(
    rows: &[CatalogBackupRow],
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let states = || {
        rows.iter()
            .map(|r| &r.manifest)
            .filter(|m| !is_auxiliary(m))
            .map(manifest_recoverable_boundary_utc)
    };
    let first_full = rows
        .iter()
        .map(|r| &r.manifest)
        .filter(|m| m.backup_kind == BackupKind::Full)
        .map(manifest_recoverable_boundary_utc)
        .min();
    Some((first_full.or_else(|| states().min())?, states().max()?))
}

fn point(at: DateTime<Utc>, label: String, chosen: Option<DateTime<Utc>>) -> RestorePointView {
    RestorePointView {
        label,
        // `Z` instead of `+00:00`: a plus sign in a link means a space.
        stop_at: percent_encode_query_value(
            &at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
        ),
        is_selected: chosen == Some(at),
    }
}

/// Lists the chains, newest first. `chosen` is the requested time and `planned_full` the archive
/// that a restore of it starts with.
pub(super) fn restore_chains(
    generations: &[ChainGenerationSummary],
    manifests: &[BackupManifest],
    chosen: Option<DateTime<Utc>>,
    planned_full: Option<&str>,
    clock: &DisplayClock,
    now_utc: DateTime<Utc>,
    locale: Locale,
) -> (Vec<RestoreChainView>, Vec<RestoreChainView>) {
    let by_id: HashMap<BackupId, &BackupManifest> =
        manifests.iter().map(|m| (m.backup_id, m)).collect();
    let members = |g: &ChainGenerationSummary| -> Vec<&BackupManifest> {
        g.member_ids
            .iter()
            .filter_map(|id| by_id.get(id).copied())
            .filter(|m| !is_auxiliary(m))
            .collect()
    };
    // The backup that was clicked decides. A typed time is between two backups, so the plan does.
    let clicked = generations.iter().position(|g| {
        chosen.is_some_and(|at| {
            members(g)
                .into_iter()
                .any(|m| manifest_recoverable_boundary_utc(m) == at)
        })
    });
    let open = clicked.or_else(|| {
        chosen?;
        generations.iter().position(|g| {
            members(g)
                .first()
                .is_some_and(|full| Some(full.archive_file_name.as_str()) == planned_full)
        })
    });

    let mut chains: Vec<RestoreChainView> = generations
        .iter()
        .enumerate()
        .filter_map(|(index, g)| {
            let members = members(g);
            let full = members.first()?;
            let full_at = manifest_recoverable_boundary_utc(full);
            let of_kind = |kind: BackupKind| {
                let mut times: Vec<DateTime<Utc>> = members
                    .iter()
                    .filter(|m| m.backup_kind == kind)
                    .map(|m| manifest_recoverable_boundary_utc(m))
                    .collect();
                times.sort_unstable();
                times
            };
            let (diffs, logs) = (of_kind(BackupKind::Diff), of_kind(BackupKind::Log));
            let later: Vec<String> = [(diffs.len(), "DIFF"), (logs.len(), "LOG")]
                .iter()
                .filter(|(count, _)| *count > 0)
                .map(|(count, kind)| format!("{count} {kind}"))
                .collect();
            let is_open = open == Some(index);
            let hidden_logs = logs.len().saturating_sub(MAX_LISTED_LOGS);
            let mut log_hours: Vec<LogHourView> = Vec::new();
            if is_open {
                for at in &logs[hidden_logs..] {
                    let hour = clock.format(*at, "%Y-%m-%d %H:00");
                    if log_hours.last().is_none_or(|h| h.hour != hour) {
                        log_hours.push(LogHourView {
                            hour,
                            logs: Vec::new(),
                        });
                    }
                    if let Some(last) = log_hours.last_mut() {
                        last.logs
                            .push(point(*at, clock.format(*at, "%H:%M"), chosen));
                    }
                }
            }
            Some(RestoreChainView {
                full: point(full_at, clock.format(full_at, "%Y-%m-%d %H:%M"), chosen),
                age: age_label(full_at, now_utc, locale),
                later: later.join(", "),
                until: point(
                    g.covered_until_utc,
                    clock.format(g.covered_until_utc, "%Y-%m-%d %H:%M"),
                    chosen,
                ),
                has_gap: g.has_lsn_gap,
                is_open,
                diffs: diffs
                    .iter()
                    .filter(|_| is_open)
                    .map(|at| point(*at, clock.format(*at, "%Y-%m-%d %H:%M"), chosen))
                    .collect(),
                log_hours,
                hidden_logs,
            })
        })
        .collect();
    let older = chains.split_off(chains.len().min(SHOWN_CHAINS));
    (chains, older)
}

/// The best state up to `target_utc`, or the first one if everything is newer than that.
fn best_instead(
    manifests: &[BackupManifest],
    is_postgres: bool,
    target_utc: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    let best = if is_postgres {
        select_postgres_best_reachable_strategy(manifests, target_utc)
            .ok()
            .map(|(strategy, _)| match strategy {
                PgRestoreStrategy::PhysicalPitr(plan) => plan.covered_until_utc,
                PgRestoreStrategy::LogicalDump(m) => m.created_at_utc,
            })
    } else {
        build_mssql_best_reachable_from_manifests(manifests, target_utc)
            .ok()
            .map(|best| best.plan.covered_until_utc)
    };
    best.or_else(|| {
        manifests
            .iter()
            .filter(|m| m.backup_kind == BackupKind::Full)
            .map(manifest_recoverable_boundary_utc)
            .min()
    })
}

/// Puts the error of the chain check into plain words.
pub(super) fn explain_plan_error(
    err: &RestoreError,
    manifests: &[BackupManifest],
    is_postgres: bool,
    target_utc: Option<DateTime<Utc>>,
    clock: &DisplayClock,
    locale: Locale,
) -> RestoreProblemView {
    let instead_at = best_instead(manifests, is_postgres, target_utc);
    let instead = instead_at.map(|at| point(at, clock.second(at), None));
    // The chain check can also report the missing next LOG as a gap.
    let newest = manifests
        .iter()
        .filter(|m| !is_auxiliary(m))
        .map(manifest_recoverable_boundary_utc)
        .max();
    let is_only_too_late = target_utc > newest && instead_at >= newest;
    let (title, help) = match err {
        RestoreError::MsSql(MsSqlError::LogGapDetected { .. })
        | RestoreError::Postgres(PgError::WalGapDetected { .. })
            if !is_only_too_late =>
        {
            (
                say!(
                    locale,
                    "Bis zu diesem Zeitpunkt fehlt eine Sicherung dazwischen",
                    "A backup is missing before this point in time"
                ),
                say!(
                    locale,
                    "LOG-Sicherungen bauen lückenlos aufeinander auf. Hinter einer Lücke lassen sie sich nicht mehr einspielen. Ältere Stände davor sind nicht betroffen. Eine neue Vollsicherung macht neue Stände wieder möglich.",
                    "LOG backups build on each other without gaps. After a gap they cannot be restored. Older states before it are not affected. A new full backup makes new states possible again."
                ),
            )
        }
        RestoreError::MsSql(
            MsSqlError::TargetTimeNotCovered { .. } | MsSqlError::LogGapDetected { .. },
        )
        | RestoreError::Postgres(
            PgError::TargetTimeNotCovered { .. } | PgError::WalGapDetected { .. },
        ) => (
            say!(
                locale,
                "So weit reichen die Sicherungen noch nicht",
                "The backups do not reach that far yet"
            ),
            say!(
                locale,
                "Es fehlt nichts: Der gewünschte Zeitpunkt liegt nur nach der letzten Sicherung. Nimm den letzten möglichen Stand oder warte auf die nächste LOG-Sicherung.",
                "Nothing is missing: the requested time is just later than the last backup. Take the last possible state or wait for the next LOG backup."
            ),
        ),
        RestoreError::MsSql(MsSqlError::NoFullBackupFound)
        | RestoreError::Postgres(PgError::NoBaseBackupFound)
        | RestoreError::NoManifestsFound(_) => {
            if instead.is_some() {
                (
                    say!(
                        locale,
                        "Für diesen Zeitpunkt gibt es keine Vollsicherung",
                        "There is no full backup for this point in time"
                    ),
                    say!(
                        locale,
                        "Jede Wiederherstellung beginnt mit einer Vollsicherung. Die erste ist neuer als der gewünschte Zeitpunkt.",
                        "Every restore starts with a full backup. The first one is newer than the requested time."
                    ),
                )
            } else {
                (
                    say!(
                        locale,
                        "Es gibt noch keine Vollsicherung dieser Datenbank",
                        "There is no full backup of this database yet"
                    ),
                    say!(
                        locale,
                        "Jede Wiederherstellung beginnt mit einer Vollsicherung. Starte eine unter Backup-Jobs.",
                        "Every restore starts with a full backup. Start one under Backup Jobs."
                    ),
                )
            }
        }
        _ => (
            say!(
                locale,
                "Dieser Stand lässt sich nicht prüfen",
                "This state cannot be checked"
            ),
            say!(
                locale,
                "Wähle einen anderen Stand. Bleibt der Fehler, hilft die Meldung unter „Technische Einzelheiten“ weiter.",
                "Choose another state. If the error stays, the message under “Technical details” helps to find the cause."
            ),
        ),
    };
    RestoreProblemView {
        title,
        help,
        instead,
        details: err.to_string(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod unit_tests {
    use super::*;
    use crate::web::tests::stored_backup_manifest;
    use db2worm_core::MsSqlLsnMetadata;

    fn at(hour: u32, minute: u32) -> DateTime<Utc> {
        format!("2026-12-10T{hour:02}:{minute:02}:00Z")
            .parse()
            .unwrap()
    }

    /// A backup that ran for one minute and reached the catalog two minutes later.
    fn backup(
        kind: BackupKind,
        start: DateTime<Utc>,
        lsn: (u64, u64),
        base: u64,
    ) -> BackupManifest {
        let finish = start + chrono::Duration::minutes(1);
        let stored = finish + chrono::Duration::minutes(2);
        BackupManifest {
            engine: DatabaseEngine::MsSql,
            backup_kind: kind,
            created_at_utc: stored,
            created_at_epoch: stored.timestamp(),
            archive_file_name: format!("shop_{}_{}.7z", kind.as_str(), start.format("%H%M")),
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: lsn.0.to_string(),
                last_lsn: lsn.1.to_string(),
                checkpoint_lsn: lsn.0.to_string(),
                database_backup_lsn: base.to_string(),
                backup_set_guid: format!("guid-{}", lsn.0),
                differential_base_guid: None,
                recovery_fork_id: "fork".to_string(),
                is_damaged: false,
                backup_start_utc: Some(start),
                backup_finish_utc: Some(finish),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(),
                has_backup_checksums: None,
            }),
            ..stored_backup_manifest()
        }
    }

    /// A copy-only full backup from the test phase, then a full backup with three LOG backups.
    fn after_the_switch() -> Vec<BackupManifest> {
        let mut early = backup(BackupKind::Full, at(8, 0), (100, 110), 0);
        early.is_copy_only = true;
        vec![
            early,
            backup(BackupKind::Full, at(12, 0), (200, 210), 0),
            backup(BackupKind::Log, at(12, 30), (190, 300), 200),
            backup(BackupKind::Log, at(12, 40), (300, 400), 200),
            backup(BackupKind::Log, at(13, 10), (400, 500), 200),
        ]
    }

    fn rows(manifests: &[BackupManifest]) -> Vec<CatalogBackupRow> {
        manifests
            .iter()
            .map(|m| CatalogBackupRow {
                target_id: "nas".to_string(),
                rel_path: m.archive_file_name.clone(),
                manifest: m.clone(),
                verified_worm_level: WormProtectionLevel::Verified,
            })
            .collect()
    }

    fn chains(
        manifests: &[BackupManifest],
        chosen: Option<DateTime<Utc>>,
        planned_full: Option<&str>,
    ) -> (Vec<RestoreChainView>, Vec<RestoreChainView>) {
        let now = at(14, 0);
        let generations = build_database_chain_overview(&rows(manifests), 30, now);
        let clock = DisplayClock::for_zone("UTC", Locale::De);
        restore_chains(
            &generations,
            manifests,
            chosen,
            planned_full,
            &clock,
            now,
            Locale::De,
        )
    }

    #[test]
    fn every_listed_state_can_be_restored() {
        let manifests = after_the_switch();
        let clock = DisplayClock::for_zone("Europe/Berlin", Locale::De);
        let (first, last) = restorable_range(&rows(&manifests)).unwrap();
        assert_eq!((first, last), (at(8, 1), at(13, 10)));

        let mut listed = 0;
        for chosen in [at(8, 1), at(12, 1)] {
            let (shown, older) = chains(&manifests, Some(chosen), None);
            assert_eq!((shown.len(), older.len()), (2, 0));
            for chain in &shown {
                let logs = chain.log_hours.iter().flat_map(|h| &h.logs);
                for point in [&chain.full, &chain.until].into_iter().chain(logs) {
                    let target = clock.parse(&point.stop_at.replace("%3A", ":")).unwrap();
                    let plan = build_mssql_plan_from_manifests(&manifests, Some(target));
                    assert!(plan.is_ok(), "{}: {:?}", point.label, plan.err());
                    listed += 1;
                }
            }
        }
        assert_eq!(listed, 11, "two times two chains, and the three LOG once");
    }

    #[test]
    fn only_the_chosen_chain_lists_its_log_backups_by_hour() {
        let manifests = after_the_switch();
        let (closed, _) = chains(&manifests, None, None);
        assert!(closed.iter().all(|c| !c.is_open && c.log_hours.is_empty()));
        assert_eq!(closed[0].later, "3 LOG");
        assert_eq!(closed[1].later, "");

        let (clicked, _) = chains(&manifests, Some(at(12, 40)), None);
        assert!(clicked[0].is_open && !clicked[1].is_open);
        let hours: Vec<_> = clicked[0]
            .log_hours
            .iter()
            .map(|h| (h.hour.as_str(), h.logs.len()))
            .collect();
        assert_eq!(hours, [("2026-12-10 12:00", 2), ("2026-12-10 13:00", 1)]);
        assert!(clicked[0].log_hours[0].logs[1].is_selected);

        // A typed time between two backups belongs to the chain that the plan starts with.
        let full = manifests[1].archive_file_name.as_str();
        let (typed, _) = chains(&manifests, Some(at(12, 45)), Some(full));
        assert!(typed[0].is_open);
    }

    #[test]
    fn long_lists_are_cut() {
        let mut manifests: Vec<_> = (0..7)
            .map(|h| backup(BackupKind::Full, at(h, 0), (h.into(), h.into()), 0))
            .collect();
        let (shown, older) = chains(&manifests, None, None);
        assert_eq!((shown.len(), older.len()), (SHOWN_CHAINS, 2));

        manifests.truncate(1);
        for i in 0..MAX_LISTED_LOGS as u64 + 5 {
            let start = at(1, 0) + chrono::Duration::minutes(i as i64);
            manifests.push(backup(BackupKind::Log, start, (i, i + 1), 0));
        }
        let (shown, _) = chains(&manifests, Some(at(0, 1)), None);
        let listed: usize = shown[0].log_hours.iter().map(|h| h.logs.len()).sum();
        assert_eq!((listed, shown[0].hidden_logs), (MAX_LISTED_LOGS, 5));
    }

    #[test]
    fn errors_say_what_is_wrong_and_what_works_instead() {
        let clock = DisplayClock::for_zone("UTC", Locale::De);
        let problem = |manifests: &[BackupManifest], target| {
            let err = build_mssql_plan_from_manifests(manifests, target).unwrap_err();
            explain_plan_error(&err, manifests, false, target, &clock, Locale::De)
        };
        let label = |p: &RestoreProblemView| p.instead.as_ref().map(|i| i.label.clone());

        let mut with_gap = after_the_switch();
        with_gap.remove(3);
        let gap = problem(&with_gap, Some(at(13, 5)));
        assert!(gap.title.contains("fehlt eine Sicherung"), "{}", gap.title);
        assert_eq!(label(&gap).as_deref(), Some("2026-12-10 12:30:00 UTC"));
        assert!(!gap.details.is_empty());

        let future = problem(&after_the_switch(), Some(at(13, 30)));
        assert!(future.title.contains("So weit"), "{}", future.title);
        assert_eq!(label(&future).as_deref(), Some("2026-12-10 13:10:00 UTC"));

        let early = problem(&after_the_switch(), Some(at(7, 0)));
        assert!(
            early.title.contains("keine Vollsicherung"),
            "{}",
            early.title
        );
        assert_eq!(label(&early).as_deref(), Some("2026-12-10 08:01:00 UTC"));

        let none = problem(&after_the_switch()[2..], None);
        assert!(
            none.title.contains("noch keine Vollsicherung"),
            "{}",
            none.title
        );
        assert!(none.instead.is_none());

        let manifests = after_the_switch();
        let explain = |err: RestoreError| {
            explain_plan_error(&err, &manifests, false, None, &clock, Locale::En)
        };
        let late = explain(RestoreError::MsSql(MsSqlError::TargetTimeNotCovered {
            covered_until: "13:10".to_string(),
            requested: "14:00".to_string(),
        }));
        assert!(late.title.contains("do not reach that far"));
        assert!(late.help.starts_with("Nothing is missing"));
        let other = explain(RestoreError::InvalidTargetName("disk".to_string()));
        assert!(other.title.contains("cannot be checked"));
        assert!(other.details.contains("disk"));
    }

    /// The German page for the backups, with `stop_at` as the requested time.
    fn page(manifests: &[BackupManifest], stop_at: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let catalog = CatalogStore::open(&dir.path().join("catalog.db")).unwrap();
        for m in manifests {
            catalog
                .record_backup("nas", &m.archive_file_name, m)
                .unwrap();
        }
        let cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let state = AppState::new(cfg.clone(), catalog, dir.path().join("db2worm.toml"));
        let params = UiParams {
            db: Some("shop".to_string()),
            stop_at: Some(stop_at.to_string()),
            ..Default::default()
        };
        crate::web::restore::render_restore_page(&state, &cfg, &params, Locale::De, Theme::Light).0
    }

    #[test]
    fn an_older_dump_is_not_shown_as_the_requested_time() {
        let dump = BackupManifest {
            created_at_utc: at(8, 0),
            created_at_epoch: at(8, 0).timestamp(),
            ..stored_backup_manifest()
        };
        let exact = page(std::slice::from_ref(&dump), "2026-12-10T08:00:00Z");
        assert!(exact.contains("Gewählter Stand") && !exact.contains("Älterer Stand"));
        let later = page(&[dump], "2026-12-10T12:00:00Z");
        assert!(later.contains("Älterer Stand") && !later.contains("Kette vollständig"));
        assert!(later.contains("Änderungen nach dem gezeigten Stand fehlen"));
    }

    #[test]
    fn an_exact_time_can_be_typed_even_if_only_an_old_chain_has_logs() {
        let day = |d: i64| at(1, 0) + chrono::Duration::days(d);
        let mut manifests: Vec<_> = (0..26u32)
            .map(|i| {
                let lsn = 1000 * u64::from(i + 1);
                let mut m = backup(BackupKind::Full, day(i.into()), (lsn, lsn + 10), 0);
                m.archive_file_name = format!("shop_FULL_{i}.7z");
                m
            })
            .collect();
        assert!(!page(&manifests, "").contains(r#"id="stop_at_custom""#));
        manifests.push(backup(BackupKind::Log, at(2, 0), (1005, 1500), 1000));
        assert!(page(&manifests, "").contains(r#"id="stop_at_custom""#));
    }
}
