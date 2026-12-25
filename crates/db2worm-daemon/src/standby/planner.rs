use super::*;

/// Rendered execution plan for an automated Restore / Warm-Standby Mirror task.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyRestorePlan {
    pub task_id: String,
    pub task_name: String,
    pub source_database: String,
    pub target_database: String,
    pub target_connection_name: String,
    pub engine: String,
    pub restore_mode: RestoreMirrorMode,
    pub step_count: usize,
    pub covered_until_utc: String,
    pub script_preview: String,
}

/// Computes a verified Restore / Warm-Standby Mirror plan from WORM manifests for `task` targeting `target_conn`.
/// Supports wildcard `*` across all matching databases for the target engine, native `MsSqlRecoveryClause`
/// rendering with safe path quoting, Linux/Windows separator handling, and honest PostgreSQL globals/mode notes (#96).
pub fn build_standby_restore_plan(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    manifests: &[BackupManifest],
) -> Result<StandbyRestorePlan, String> {
    let relocate_str = match task.relocate_data_dir.as_ref() {
        Some(p) => {
            let s = p.display().to_string();
            if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                return Err("relocate_data_dir must not contain newlines or NUL bytes".to_string());
            }
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    let src_trimmed = task.source_database.trim();
    if src_trimmed.is_empty() {
        return Err(
            "Restore task source_database must not be empty (use '*' for all databases)."
                .to_string(),
        );
    }
    let wildcard = src_trimmed == "*";
    let mut grouped: BTreeMap<String, Vec<BackupManifest>> = BTreeMap::new();
    for m in manifests {
        if m.engine != target_conn.engine {
            continue;
        }
        // `*` means all user databases. The standby server keeps its own `master` and `msdb`.
        if wildcard && db2worm_core::is_system_database(m.engine, &m.database_name) {
            continue;
        }
        if !wildcard
            && !db2worm_core::db_names_match(target_conn.engine, &m.database_name, src_trimmed)
        {
            continue;
        }
        let raw_key = m
            .source_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&m.database_name);
        let key = db2worm_core::source_id_key(target_conn.engine, raw_key);
        grouped.entry(key).or_default().push(m.clone());
    }

    if grouped.is_empty() {
        return Err(if wildcard {
            format!(
                "No active {:?} backup manifests available in catalog for standby task.",
                target_conn.engine
            )
        } else {
            format!(
                "No active {:?} backups found for source database '{}'.",
                target_conn.engine,
                task.source_database.trim()
            )
        });
    }

    let custom_target = task
        .target_database_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_linux_target = relocate_str.as_deref().is_some_and(|s| s.starts_with('/'));

    let grouped_vec: Vec<(String, Vec<BackupManifest>)> = grouped.into_iter().collect();
    let target_inputs: Vec<(String, String)> = grouped_vec
        .iter()
        .map(|(k, ms)| (k.clone(), ms[0].database_name.clone()))
        .collect();
    let resolved_targets =
        disambiguate_standby_targets(target_conn.engine, wildcard, custom_target, &target_inputs);

    let mut source_dbs = Vec::with_capacity(grouped_vec.len());
    let mut target_dbs = Vec::with_capacity(grouped_vec.len());
    let mut total_steps = 0usize;
    let mut earliest_covered: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut script_blocks = Vec::with_capacity(grouped_vec.len());

    for ((_, filtered), target_db) in grouped_vec.into_iter().zip(resolved_targets) {
        let source_db = filtered[0].database_name.clone();

        let (step_count, covered_utc, block) = match target_conn.engine {
            DatabaseEngine::MsSql => {
                let plan = build_mssql_plan_from_manifests(&filtered, None).map_err(|e| {
                    format!("Failed to resolve MS SQL restore chain for '{source_db}': {e}")
                })?;
                let mut native_steps = Vec::with_capacity(plan.steps.len());
                for (idx, step) in plan.steps.iter().enumerate() {
                    let matched = filtered
                        .iter()
                        .find(|m| m.archive_file_name == step.file_path);
                    let native_path = if is_linux_target {
                        if let Some(m) = matched {
                            format!(
                                "/var/tmp/db2worm-standby/step_{idx:03}_{}/{}",
                                m.backup_id, m.original_file_name
                            )
                        } else {
                            format!("/var/tmp/db2worm-standby/step_{idx:03}/{}", step.file_path)
                        }
                    } else if let Some(m) = matched {
                        format!(
                            r"C:\DB2WORM-Standby\step_{idx:03}_{}\{}",
                            m.backup_id, m.original_file_name
                        )
                    } else {
                        format!(r"C:\DB2WORM-Standby\step_{idx:03}\{}", step.file_path)
                    };
                    native_steps.push((step.backup_kind, native_path));
                }
                let first_full = plan.steps.first();
                let recovery_clause = match task.restore_mode {
                    RestoreMirrorMode::Recovery => MsSqlRecoveryClause::Recovery,
                    RestoreMirrorMode::NoRecovery => MsSqlRecoveryClause::NoRecovery,
                    RestoreMirrorMode::Standby => MsSqlRecoveryClause::Standby {
                        undo_file_path: build_standby_undo_path(
                            relocate_str.as_deref().unwrap_or(r"C:\DB2WORM-Standby"),
                            &target_db,
                        ),
                    },
                };
                let per_step_logical_files: Vec<Vec<_>> =
                    plan.steps.iter().map(|s| s.logical_files.clone()).collect();
                let script = generate_mssql_restore_script_with_options(
                    &target_db,
                    &native_steps,
                    &MsSqlRestoreScriptOptions {
                        allow_overwrite: task.overwrite_existing,
                        stop_at_utc: None,
                        server_utc_offset_minutes: plan
                            .steps
                            .last()
                            .and_then(|s| s.server_utc_offset_minutes)
                            .or_else(|| first_full.and_then(|s| s.server_utc_offset_minutes)),
                        logical_files: first_full
                            .map(|s| s.logical_files.as_slice())
                            .unwrap_or(&[]),
                        per_step_logical_files: &per_step_logical_files,
                        relocate_data_dir: relocate_str.as_deref(),
                        recovery_clause,
                        use_checksum: plan
                            .steps
                            .iter()
                            .all(|s| s.has_backup_checksums.unwrap_or(true)),
                        skip_restore_test_suffix_guard: true,
                    },
                )
                .map_err(|e| {
                    format!("Failed to render MS SQL standby script for '{source_db}': {e}")
                })?;
                (plan.steps.len(), plan.covered_until_utc, script)
            }
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
                match select_postgres_restore_strategy(&filtered, None).map_err(|e| {
                    format!("Failed to select PostgreSQL backup for '{source_db}': {e}")
                })? {
                    PgRestoreStrategy::PhysicalPitr(plan) => {
                        let prep_cmd = format!(
                            "db2worm-restore ... prepare --engine postgres --database {source_db} --output-dir ./restore-kit"
                        );
                        let runbook = render_pg_pitr_prepare_runbook(
                            &source_db,
                            &prep_cmd,
                            plan.base_backup.timeline_id,
                            plan.wal_segments.len(),
                            plan.covered_until_utc,
                            plan.target_utc,
                            "./restore-kit",
                            cfg!(windows),
                        );
                        let script = format!(
                            "# NOTE: '{source_db}' uses cluster-level PostgreSQL physical PITR (pg_basebackup + WAL) and cannot be mirrored via per-database Warm-Standby pg_restore.\n{runbook}"
                        );
                        (1 + plan.wal_segments.len(), plan.covered_until_utc, script)
                    }
                    PgRestoreStrategy::LogicalDump(manifest) => {
                        let safe_db = sanitize_identifier(&manifest.database_name);
                        let globals_name = format!("{safe_db}_globals.sql");
                        let has_globals = matches!(
                            manifest.pg_globals_status,
                            Some(
                                PgGlobalsStatus::Included
                                    | PgGlobalsStatus::IncludedNoRolePasswords
                            )
                        );
                        let mut script = generate_postgres_restore_script_with_options(
                            &target_db,
                            task.overwrite_existing,
                            true,
                            &manifest.original_file_name,
                            has_globals.then_some(globals_name.as_str()),
                        )
                        .map_err(|e| {
                            format!(
                                "Failed to render PostgreSQL standby script for '{source_db}': {e}"
                            )
                        })?;
                        if task.restore_mode != RestoreMirrorMode::Recovery {
                            script = format!(
                                "# NOTE: PostgreSQL logical pg_dump restores always finish online (RECOVERY); {:?} applies to SQL Server log shipping.\n{script}",
                                task.restore_mode
                            );
                        }
                        (1, manifest.created_at_utc, script)
                    }
                }
            }
        };

        source_dbs.push(source_db);
        target_dbs.push(target_db);
        total_steps += step_count;
        earliest_covered = Some(match earliest_covered {
            Some(prev) => prev.min(covered_utc),
            None => covered_utc,
        });
        script_blocks.push(block);
    }

    let covered = earliest_covered
        .map(|ts| ts.to_rfc3339())
        .unwrap_or_default();
    let (engine_label, header) = match target_conn.engine {
        DatabaseEngine::MsSql => (
            "MsSql".to_string(),
            format!(
                "-- Standby Mirror Target: {} ({})\n-- Source WORM Subdir: {}\n-- Mode: {:?}\n-- Databases ({}): {}\n\n",
                target_conn.name,
                target_conn.host,
                task.source_worm_subdir,
                task.restore_mode,
                source_dbs.len(),
                source_dbs.join(", ")
            ),
        ),
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => (
            "PostgreSql".to_string(),
            format!(
                "# Standby Mirror Target: {} ({})\n# Source WORM Subdir: {}\n# Databases ({}): {}\n\n",
                target_conn.name,
                target_conn.host,
                task.source_worm_subdir,
                source_dbs.len(),
                source_dbs.join(", ")
            ),
        ),
    };

    Ok(StandbyRestorePlan {
        task_id: task.id.clone(),
        task_name: task.name.clone(),
        source_database: source_dbs.join(", "),
        target_database: target_dbs.join(", "),
        target_connection_name: target_conn.name.clone(),
        engine: engine_label,
        restore_mode: task.restore_mode,
        step_count: total_steps,
        covered_until_utc: covered,
        script_preview: format!("{header}{}", script_blocks.join("\n\n")),
    })
}

/// Deterministic incremental sync plan comparing WORM backup chain against live standby state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandbySyncDecision {
    UpToDate,
    /// Transitions a `RESTORING` (`NORECOVERY`) DB to read-only `STANDBY` without needing a full reseed (#113).
    TransitionToStandby,
    /// Refuses automatic overwrite because the standby DB was promoted to production or brought ONLINE after prior mirroring (#113).
    RefusedPromotedOrOnline {
        reason: String,
    },
    ApplyIncremental {
        steps: Vec<BackupHeaderInfo>,
    },
    FullReseed {
        reason: String,
        steps: Vec<BackupHeaderInfo>,
    },
}

pub(super) fn opt_eq_ignore_ascii_case(a: Option<&str>, b: &str) -> bool {
    a.is_some_and(|v| v.eq_ignore_ascii_case(b))
}

/// How long a mirror waits for the next LOG while newer FULL or DIFF backups exist before it is
/// rebuilt from them.
const LOG_BRIDGE_WAIT_HOURS: i64 = 24;

/// Returns the chain from the FULL that seeded the mirror, when it still carries the mirror forward.
///
/// A new FULL does not interrupt the LOG chain. Following the old chain spares the daily rebuild,
/// during which no failover target exists. DIFFs of the new FULL cannot be applied to such a mirror,
/// so the old FULL stays its anchor. `None` means the mirror needs the `newest` chain.
#[must_use]
pub(super) fn follow_seeded_chain(
    manifests: &[BackupManifest],
    newest: &RestorePlan,
    prev: &StandbyDbState,
    now_utc: DateTime<Utc>,
) -> Option<RestorePlan> {
    let seed_guid = prev.applied_full_guid.as_deref()?;
    let new_full = newest.steps.first()?;
    if new_full.backup_set_guid.eq_ignore_ascii_case(seed_guid) {
        return None;
    }
    let old_chain: Vec<BackupManifest> = manifests
        .iter()
        .filter(|m| {
            m.backup_kind != BackupKind::Full
                || m.mssql_lsn
                    .as_ref()
                    .is_some_and(|l| l.backup_set_guid.eq_ignore_ascii_case(seed_guid))
        })
        .cloned()
        .collect();
    let followed = build_mssql_plan_from_manifests(&old_chain, None).ok()?;
    let last = followed.steps.last()?;
    // LSNs of different recovery forks are not comparable: the source was restored in between.
    if !last
        .recovery_fork_id
        .eq_ignore_ascii_case(&new_full.recovery_fork_id)
    {
        return None;
    }
    if last.last_lsn >= newest.steps.last()?.last_lsn {
        return Some(followed);
    }
    // The wait starts at the first FULL or DIFF past the old chain. Later ones do not restart it.
    let waiting_since = manifests_to_mssql_headers(manifests)
        .ok()?
        .iter()
        .filter(|h| h.backup_kind != BackupKind::Log && !h.is_damaged)
        .filter(|h| {
            h.recovery_fork_id
                .eq_ignore_ascii_case(&last.recovery_fork_id)
        })
        .filter(|h| h.last_lsn > last.last_lsn)
        .map(|h| h.backup_finish_utc)
        .min()
        .unwrap_or(new_full.backup_finish_utc);
    let waiting_for_log = last.backup_kind == BackupKind::Log
        && now_utc - waiting_since < chrono::Duration::hours(LOG_BRIDGE_WAIT_HOURS);
    waiting_for_log.then_some(followed)
}

/// Next step for a mirror behind the failover fence.
pub(super) const MIRROR_AGAIN_HINT: &str = "Next step: if this server should become the standby again, press Mirror Again on the Standby Server page.";

pub(super) const ABSENT_TARGET_REASON: &str = "The database from the earlier failover still exists on the target server and may hold production data; refusing to overwrite it. Next step: back it up if you still need it, then drop it there; the next sync builds a new mirror.";

/// Computes the minimal MS SQL restore action (`UpToDate`, `TransitionToStandby`, `ApplyIncremental`,
/// `FullReseed`, or `RefusedPromotedOrOnline` when failover protection trips, #113).
#[must_use]
pub fn plan_incremental_standby_sync(
    plan: &RestorePlan,
    prev_state: Option<&StandbyDbState>,
    db_state: TargetDbState,
    restore_mode: RestoreMirrorMode,
) -> StandbySyncDecision {
    if let Some(prev) = prev_state
        && let Some(promoted_at) = prev.promoted_at_utc
    {
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: format!(
                "Standby database '{}' was promoted to production at {} (failover fence active); refusing automatic overwrite. {MIRROR_AGAIN_HINT}",
                prev.target_database,
                promoted_at.to_rfc3339()
            ),
        };
    }
    if prev_state.is_some_and(|p| p.requires_absent_target) && db_state != TargetDbState::NotFound {
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: ABSENT_TARGET_REASON.to_string(),
        };
    }

    let Some(full_step) = plan.steps.first() else {
        return StandbySyncDecision::UpToDate;
    };
    let latest_lsn = plan.steps.last().map_or(0, |s| s.last_lsn);

    if restore_mode == RestoreMirrorMode::Recovery {
        if db_state == TargetDbState::Online
            && let Some(prev) = prev_state
            && opt_eq_ignore_ascii_case(
                prev.applied_full_guid.as_deref(),
                &full_step.backup_set_guid,
            )
            && prev.applied_last_lsn.as_deref() == Some(latest_lsn.to_string().as_str())
        {
            return StandbySyncDecision::UpToDate;
        }
        return StandbySyncDecision::FullReseed {
            reason: "Recovery mode requires full restore to update online copy".to_string(),
            steps: plan.steps.clone(),
        };
    }

    if db_state == TargetDbState::NotFound {
        return StandbySyncDecision::FullReseed {
            reason: "Target standby database does not exist yet".to_string(),
            steps: plan.steps.clone(),
        };
    }
    if db_state == TargetDbState::Online {
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: "Target database is ONLINE; refusing automatic WITH REPLACE re-seed in NORECOVERY/STANDBY mode to protect live data (#14, #113)."
                .to_string(),
        };
    }
    if !matches!(db_state, TargetDbState::Restoring | TargetDbState::Standby) {
        // RECOVERING, SUSPECT, OFFLINE and so on: this may be a promoted database after a reboot.
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: format!(
                "Target database is {db_state:?} instead of RESTORING/STANDBY and may hold live data; refusing automatic overwrite. Next step: check it on the target server. If it is only a broken mirror, drop it and the next sync rebuilds it."
            ),
        };
    }

    let Some(prev) = prev_state else {
        return StandbySyncDecision::FullReseed {
            reason: "No prior standby cursor recorded".to_string(),
            steps: plan.steps.clone(),
        };
    };
    if !opt_eq_ignore_ascii_case(
        prev.applied_full_guid.as_deref(),
        &full_step.backup_set_guid,
    ) {
        return StandbySyncDecision::FullReseed {
            reason: "New FULL backup anchor detected in WORM storage".to_string(),
            steps: plan.steps.clone(),
        };
    }
    if !opt_eq_ignore_ascii_case(
        prev.applied_recovery_fork_id.as_deref(),
        &full_step.recovery_fork_id,
    ) {
        return StandbySyncDecision::FullReseed {
            reason: "Recovery fork changed".to_string(),
            steps: plan.steps.clone(),
        };
    }
    let Some(prev_lsn) = prev
        .applied_last_lsn
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
    else {
        return StandbySyncDecision::FullReseed {
            reason: "Prior standby LSN cursor missing".to_string(),
            steps: plan.steps.clone(),
        };
    };

    if latest_lsn <= prev_lsn {
        if restore_mode == RestoreMirrorMode::Standby && db_state == TargetDbState::Restoring {
            return StandbySyncDecision::TransitionToStandby;
        }
        return StandbySyncDecision::UpToDate;
    }

    let pending: Vec<BackupHeaderInfo> = plan.steps[1..]
        .iter()
        .filter(|s| s.last_lsn > prev_lsn)
        .cloned()
        .collect();
    let Some(first_pending) = pending.first() else {
        if restore_mode == RestoreMirrorMode::Standby && db_state == TargetDbState::Restoring {
            return StandbySyncDecision::TransitionToStandby;
        }
        return StandbySyncDecision::UpToDate;
    };

    if first_pending.backup_kind == BackupKind::Diff || first_pending.first_lsn <= prev_lsn {
        StandbySyncDecision::ApplyIncremental { steps: pending }
    } else {
        StandbySyncDecision::FullReseed {
            reason: "Incremental LSN continuity mismatch; re-seeding from FULL".to_string(),
            steps: plan.steps.clone(),
        }
    }
}

/// Time by which a newer backup should have arrived, judging by the rhythm of the stored ones.
///
/// The hotspare does not know the schedule of the main server. The longest gap between two backups
/// of the last week also covers a weekend without backups.
#[must_use]
pub(super) fn newer_backup_expected_by(manifests: &[BackupManifest]) -> Option<DateTime<Utc>> {
    let mut times: Vec<DateTime<Utc>> = manifests.iter().map(|m| m.created_at_utc).collect();
    times.sort_unstable();
    let newest = *times.last()?;
    let gaps: Vec<_> = times.windows(2).map(|w| (w[1], w[1] - w[0])).collect();
    // A few backups made by hand on the first day say nothing about the rhythm.
    let least = if newest - times[0] < chrono::Duration::days(7) {
        chrono::Duration::hours(24)
    } else {
        chrono::Duration::zero()
    };
    let longest = gaps
        .iter()
        .filter(|(end, _)| newest - *end < chrono::Duration::days(7))
        .map(|(_, gap)| *gap)
        .fold(least, chrono::Duration::max);
    Some(newest + (longest * 3 / 2).max(chrono::Duration::hours(MIN_SILENCE_HOURS)))
}

/// A large FULL can hold up the LOG backups behind it for hours. That is not an outage yet.
const MIN_SILENCE_HOURS: i64 = 6;

/// Time before which a rebuild from the FULL `full_guid` is not tried again automatically.
#[must_use]
pub(super) fn seed_retry_not_before(
    failure: Option<&SeedFailure>,
    full_guid: &str,
) -> Option<DateTime<Utc>> {
    let failure = failure.filter(|f| f.full_guid.eq_ignore_ascii_case(full_guid))?;
    // 10, 20, 40 minutes and so on, up to 6 hours.
    let minutes = 10_i64
        .saturating_mul(1 << failure.count.saturating_sub(1).min(10))
        .min(6 * 60);
    Some(failure.last_failed_utc + chrono::Duration::minutes(minutes))
}

/// Compares the file sizes from the manifests with the free space on the SQL Server volumes, so that
/// a full disk is noticed before the download. Without sizes only the check after the download runs.
#[allow(clippy::too_many_arguments)]
pub(super) async fn check_volume_space_before_download(
    executor: &dyn StandbyTargetExecutor,
    steps: &[BackupHeaderInfo],
    restored_db: &str,
    overwrite_target_db: Option<&str>,
    data_dir: &str,
    log_dir: &str,
    work_dir: &Path,
) -> Result<(), String> {
    ensure_mssql_restore_rights(executor).await?;
    if steps.is_empty() || steps.iter().any(|s| s.logical_files.is_empty()) {
        return Ok(());
    }
    let files: Vec<(BackupKind, String)> = steps
        .iter()
        .map(|s| (s.backup_kind, s.file_path.clone()))
        .collect();
    let (logical_files, dests, _) = super::discover_added_step_files(
        restored_db,
        &files,
        steps,
        steps[0].logical_files.clone(),
        1,
        data_dir,
        log_dir,
        work_dir,
        executor,
    )
    .await?;
    check_mssql_target_volume_space(
        executor,
        &logical_files,
        &dests,
        data_dir,
        log_dir,
        overwrite_target_db,
    )
    .await
}

/// Refuses a restore that the login may not run, before a large archive is downloaded for it.
pub(super) async fn ensure_mssql_restore_rights(
    executor: &dyn StandbyTargetExecutor,
) -> Result<(), String> {
    match executor.mssql_login_without_restore_rights().await {
        Ok(None) => Ok(()),
        Ok(Some(login)) => Err(missing_restore_rights_error(&login)),
        Err(err) => {
            warn!(error = %err, "Could not check the restore rights of the SQL Server login; continuing");
            Ok(())
        }
    }
}

fn missing_restore_rights_error(login: &str) -> String {
    format!(
        "SQL Server login '{login}' may not restore databases. Next step: run as administrator on this SQL Server: {}",
        db2worm_db_mssql::grant_restore_role_sql(login)
    )
}

/// How long a nightly check that could not start in its hour (another job was running) is caught up.
const CHECKDB_CATCH_UP_HOURS: i64 = 4;

/// Start of the nightly CHECKDB slot that `now_utc` falls into, including the catch-up time.
fn checkdb_slot_start(hour: u32, now_wall: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let today = now_wall.date_naive().and_hms_opt(hour, 0, 0)?.and_utc();
    let slot = if today <= now_wall {
        today
    } else {
        today - chrono::Duration::days(1)
    };
    (now_wall - slot < chrono::Duration::hours(CHECKDB_CATCH_UP_HOURS)).then_some(slot)
}

/// Whether a CHECKDB attempt at `attempted` already covers the nightly slot.
fn covers_checkdb_slot(attempted: DateTime<Utc>, slot: DateTime<Utc>) -> bool {
    // An attempt shortly after midnight may be the catch-up of the previous night.
    let previous_night_ends =
        slot - chrono::Duration::days(1) + chrono::Duration::hours(CHECKDB_CATCH_UP_HOURS);
    attempted >= slot
        || (attempted.date_naive() == slot.date_naive() && attempted >= previous_night_ends)
}

/// Decides whether isolated `DBCC CHECKDB` / PostgreSQL verification should run for this database now.
/// Enforces case-insensitive GUID matching and a cooldown on repeated failures for the same FULL so a
/// corrupted backup never causes a 24/7 infinite full-restore loop (#113).
#[must_use]
pub fn should_run_checkdb(
    task: &RestoreMirrorTaskConfig,
    prev_state: Option<&StandbyDbState>,
    current_full_id: &str,
    force_verify: bool,
    clock: ScheduleClock,
    now_utc: DateTime<Utc>,
) -> bool {
    if force_verify {
        return true;
    }
    if !task.verify_checkdb {
        return false;
    }
    if let Some(hour) = task.checkdb_hour_utc {
        let now_wall = clock.to_wall(now_utc);
        let Some(slot) = checkdb_slot_start(hour, now_wall) else {
            return false;
        };
        if let Some(prev) = prev_state {
            let done = prev
                .last_attempted_checkdb_utc
                .or(prev.last_checkdb_utc)
                .is_some_and(|t| covers_checkdb_slot(clock.to_wall(t), slot));
            let same_full =
                opt_eq_ignore_ascii_case(prev.verified_full_guid.as_deref(), current_full_id)
                    || opt_eq_ignore_ascii_case(
                        prev.last_attempted_checkdb_full_guid.as_deref(),
                        current_full_id,
                    );
            // The catch-up time is only for a missed check, not for a second one after a new FULL.
            if done && (same_full || now_wall.hour() != hour) {
                return false;
            }
        }
        return true;
    }
    if let Some(prev) = prev_state {
        if opt_eq_ignore_ascii_case(prev.verified_full_guid.as_deref(), current_full_id) {
            return false;
        }
        if opt_eq_ignore_ascii_case(
            prev.last_attempted_checkdb_full_guid.as_deref(),
            current_full_id,
        ) && let Some(attempted_at) = prev.last_attempted_checkdb_utc.or(prev.last_checkdb_utc)
        {
            let elapsed = (now_utc - attempted_at).abs();
            if elapsed < chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS) {
                return false;
            }
        }
    }
    true
}

/// Evaluates whether the background scheduler should dispatch a warm-standby / nightly CHECKDB task.
#[must_use]
pub fn standby_task_is_due(
    task: &RestoreMirrorTaskConfig,
    state: &StandbyStateStore,
    last_dispatched_utc: Option<DateTime<Utc>>,
    clock: ScheduleClock,
    now_utc: DateTime<Utc>,
) -> bool {
    if !task.enabled {
        return false;
    }
    let entries = state.entries_for_task(&task.id);
    // If every tracked DB for this task was promoted to production, do NOT keep scheduling syncs (#113).
    if !entries.is_empty() && entries.iter().all(|e| e.promoted_at_utc.is_some()) {
        return false;
    }
    let last_recorded_sync = entries.iter().filter_map(|e| e.last_sync_utc).max();
    // Every run touches all databases it still finds backups of. An older entry belongs to a database
    // that is gone, and no run would ever check it.
    let is_left_behind = |e: &StandbyDbState| {
        e.last_sync_utc
            .zip(last_recorded_sync)
            .is_some_and(|(own, newest)| newest - own > chrono::Duration::days(2))
    };
    let effective_last_sync = match (last_dispatched_utc, last_recorded_sync) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if task.poll_interval_minutes > 0 {
        let interval = chrono::Duration::minutes(i64::from(task.poll_interval_minutes));
        // Use `.abs()` so backward NTP jumps exceeding the poll interval never freeze standby forever (#124).
        if effective_last_sync.is_none_or(|t| now_utc.signed_duration_since(t).abs() >= interval) {
            return true;
        }
    }

    if task.verify_checkdb
        && let Some(hour) = task.checkdb_hour_utc
        && let Some(slot) = checkdb_slot_start(hour, clock.to_wall(now_utc))
    {
        let recent_dispatch = last_dispatched_utc.is_some_and(|t| {
            now_utc.signed_duration_since(t).abs() < chrono::Duration::minutes(15)
        });
        if !recent_dispatch
            && (entries.is_empty()
                || entries.iter().any(|e| {
                    e.promoted_at_utc.is_none()
                        && !is_left_behind(e)
                        && e.last_attempted_checkdb_utc
                            .or(e.last_checkdb_utc)
                            .is_none_or(|t| !covers_checkdb_slot(clock.to_wall(t), slot))
                }))
        {
            return true;
        }
    }

    false
}

/// Builds the OS-appropriate standby `.undo` path for SQL Server `WITH STANDBY`.
/// Uses `build_relocate_file_stem` so DBs like `Sales.EU` and `Sales EU` never collide,
/// and preserves Linux root `"/"` (#70).
#[must_use]
pub fn build_standby_undo_path(base_dir: &str, target_db: &str) -> String {
    let raw = base_dir.trim();
    let stem = db2worm_db_mssql::build_relocate_file_stem(target_db);
    if raw.starts_with('/') {
        let clean = raw.trim_end_matches('/');
        if clean.is_empty() {
            format!("/{stem}_standby.undo")
        } else {
            format!("{clean}/{stem}_standby.undo")
        }
    } else {
        let clean = raw.trim_end_matches(['\\', '/']);
        format!(r"{clean}\{stem}_standby.undo")
    }
}

pub(super) fn has_active_checkdb_failure(state: &StandbyDbState, current_id: &str) -> bool {
    state.last_checkdb_passed == Some(false)
        && opt_eq_ignore_ascii_case(
            state.last_attempted_checkdb_full_guid.as_deref(),
            current_id,
        )
}

fn is_windows_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') || raw.contains('\\')
}

fn normalize_volume_prefix(raw: &str, windows: bool) -> String {
    let trimmed = raw.trim();
    if windows {
        let mut s = trimmed.replace('/', "\\").to_ascii_lowercase();
        if !s.ends_with('\\') {
            s.push('\\');
        }
        s
    } else {
        let mut s = trimmed.replace('\\', "/");
        if !s.starts_with('/') {
            s.insert(0, '/');
        }
        if s.len() > 1 && !s.ends_with('/') {
            s.push('/');
        }
        s
    }
}

fn match_mssql_volume<'a>(
    target_dir: &str,
    volumes: &'a [MsSqlVolumeInfo],
) -> Option<&'a MsSqlVolumeInfo> {
    let windows = is_windows_path(target_dir);
    let norm_dir = normalize_volume_prefix(target_dir, windows);
    // Only accept volumes whose verified mount point (or, on Linux SQL Server where
    // `volume_mount_point` is NULL, an existing SQL Server database directory) is an exact or
    // ancestor prefix of `target_dir`. Never guess space from an unrelated sibling mount such as
    // `/var/opt/mssql/data` when restoring to `/mnt/restore`!
    volumes
        .iter()
        .filter_map(|vol| {
            let norm_mount = normalize_volume_prefix(&vol.volume_mount_point, windows);
            let matched = if vol.is_linux_path_fallback && norm_mount == "/" {
                norm_dir == "/"
            } else {
                norm_dir.starts_with(&norm_mount)
            };
            if matched {
                Some((norm_mount.len(), vol))
            } else {
                None
            }
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, vol)| vol)
}

fn normalize_physical_file_path(path: &str) -> String {
    let trimmed = path.trim();
    if is_windows_path(trimmed) {
        let mut s = trimmed.replace('/', "\\").to_ascii_lowercase();
        while s.ends_with('\\') && s.len() > 3 {
            s.pop();
        }
        s
    } else {
        let mut s = trimmed.replace('\\', "/");
        while s.contains("//") {
            s = s.replace("//", "/");
        }
        if s.len() > 1 {
            s = s.trim_end_matches('/').to_string();
        }
        s
    }
}

/// Renders a two-step PostgreSQL physical PITR recovery runbook for pre-staging previews
/// (`/restore`, Wizard 3, and standby plan previews).
///
/// Pre-staging previews do not yet have a canonicalized `wal_archive` directory or the extracted
/// `<oid>.tar` tablespace inventory from `base.tar`. Instead of emitting a standalone script with
/// relative `restore_command` paths (which PostgreSQL resolves relative to `PGDATA`) or omitting
/// user-defined tablespaces, this runbook directs operators to run `db2worm-restore prepare` and
/// then execute the generated `restore-pitr.sh` / `restore-pitr.ps1` script inside the staged kit
/// (which uses canonical absolute paths and preserves every discovered tablespace tar).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn render_pg_pitr_prepare_runbook(
    database_label: &str,
    prep_cmd: &str,
    timeline_id: u32,
    wal_segment_count: usize,
    covered_until_utc: DateTime<Utc>,
    target_utc: Option<DateTime<Utc>>,
    output_dir: &str,
    windows: bool,
) -> String {
    let target_desc = match target_utc {
        Some(ts) => ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        None => format!(
            "latest reachable ({})",
            covered_until_utc.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        ),
    };
    let clean_dir = output_dir.trim_end_matches(['/', '\\']);
    if windows {
        let win_dir = clean_dir.replace('/', "\\");
        format!(
            "# PostgreSQL Physical PITR Recovery Runbook ({database_label})\n\
             # Timeline: {timeline_id} | WAL segments: {wal_segment_count} | Target: {target_desc}\n\
             #\n\
             # IMPORTANT: Do NOT configure relative paths in postgresql.auto.conf (PostgreSQL\n\
             # evaluates restore_command relative to PGDATA) and do NOT skip user-defined\n\
             # <oid>.tar tablespaces. `db2worm-restore prepare` verifies the full chain,\n\
             # resolves canonical absolute paths, discovers every tablespace tar, and writes\n\
             # `{win_dir}\\restore-pitr.ps1` ready for offline cluster recovery.\n\
             \n\
             # Step 1: Download, decrypt & verify the physical PITR kit from WORM storage:\n\
             {prep_cmd}\n\
             \n\
             # Step 2: Inspect and run the generated kit script (canonical wal_archive + tablespaces):\n\
             #   Stop PostgreSQL and set $env:PGDATA to a nonexistent target path (let the script create it), then run:\n\
             Get-Content \"{win_dir}\\restore-pitr.ps1\"\n\
             # $env:PGDATA = \"C:\\PostgreSQL\\pitr_recovery\"; & \"{win_dir}\\restore-pitr.ps1\"\n"
        )
    } else {
        format!(
            "#!/usr/bin/env bash\n\
             set -euo pipefail\n\
             # PostgreSQL Physical PITR Recovery Runbook ({database_label})\n\
             # Timeline: {timeline_id} | WAL segments: {wal_segment_count} | Target: {target_desc}\n\
             #\n\
             # IMPORTANT: Do NOT configure relative paths in postgresql.auto.conf (PostgreSQL\n\
             # evaluates restore_command relative to PGDATA) and do NOT skip user-defined\n\
             # <oid>.tar tablespaces. `db2worm-restore prepare` verifies the full chain,\n\
             # resolves canonical absolute paths, discovers every tablespace tar, and writes\n\
             # `{clean_dir}/restore-pitr.sh` ready for offline cluster recovery.\n\
             \n\
             # Step 1: Download, decrypt & verify the physical PITR kit from WORM storage:\n\
             {prep_cmd}\n\
             \n\
             # Step 2: Inspect and run the generated kit script (canonical wal_archive + tablespaces):\n\
             #   Stop PostgreSQL and set PGDATA to a nonexistent target path (let the script create it), then run:\n\
             cat \"{clean_dir}/restore-pitr.sh\"\n\
             # sudo -u postgres PGDATA=/var/lib/postgresql/pitr_recovery bash \"{clean_dir}/restore-pitr.sh\"\n"
        )
    }
}

/// Validates that the SQL Server target data and log volumes returned by `sys.dm_os_volume_stats`
/// have enough free space for every file's allocated `Size` from `RESTORE FILELISTONLY` plus
/// `reserve_bytes`. Combines data + log sizes whenever both resolve to the same volume mount.
pub fn validate_mssql_restore_volume_space(
    files: &[MsSqlLogicalFile],
    data_dir: &str,
    log_dir: &str,
    volumes: &[MsSqlVolumeInfo],
    reserve_bytes: u64,
) -> Result<(), String> {
    validate_mssql_restore_volume_space_with_existing(
        files,
        &[],
        data_dir,
        log_dir,
        volumes,
        reserve_bytes,
        &[],
    )
}

/// Same as [`validate_mssql_restore_volume_space`], additionally crediting existing allocated
/// physical files of the target database (`existing_target_files`) whose exact normalized paths
/// match the relocated destination paths (`relocated_dests`) during `WITH REPLACE` overwrites.
/// New or relocated destination paths that do not match an existing target file retain the full
/// allocation requirement.
pub fn validate_mssql_restore_volume_space_with_existing(
    files: &[MsSqlLogicalFile],
    relocated_dests: &[String],
    data_dir: &str,
    log_dir: &str,
    volumes: &[MsSqlVolumeInfo],
    reserve_bytes: u64,
    existing_target_files: &[MsSqlDbFileAllocation],
) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    let mut existing_by_path: HashMap<String, u64> = HashMap::new();
    for alloc in existing_target_files {
        let norm = normalize_physical_file_path(&alloc.physical_name);
        if !norm.is_empty() {
            let entry = existing_by_path.entry(norm).or_insert(0);
            *entry = entry.saturating_add(alloc.size_bytes);
        }
    }

    let mut required_by_volume: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();
    for (idx, file) in files.iter().enumerate() {
        let target_dir = if file.file_type.eq_ignore_ascii_case("L") {
            log_dir
        } else {
            data_dir
        };
        let Some(vol) = match_mssql_volume(target_dir, volumes) else {
            return Err(format!(
                "Cannot verify SQL Server free space for restore target directory '{target_dir}': SQL Server reports no matching volume (check that the directory exists on this server and that the login has the server role sysadmin) — aborting before RESTORE"
            ));
        };
        // On Linux SQL Server (`is_linux_path_fallback = true`), `sys.dm_os_volume_stats` returns
        // NULL mount points so separate directories on the same filesystem produce distinct paths.
        // Aggregate fallback entries conservatively by filesystem `total_bytes` (taking the lowest
        // reported `available_bytes`) so shared-filesystem data + log allocations are ALWAYS summed!
        let agg_key = if vol.is_linux_path_fallback {
            format!("linux_fs:{}", vol.total_bytes)
        } else {
            normalize_volume_prefix(
                &vol.volume_mount_point,
                is_windows_path(&vol.volume_mount_point),
            )
        };
        let reusable = relocated_dests
            .get(idx)
            .and_then(|dest| existing_by_path.remove(&normalize_physical_file_path(dest)))
            .unwrap_or(0);
        let additional_bytes = file.size_bytes.unwrap_or(0).saturating_sub(reusable);
        let entry = required_by_volume
            .entry(agg_key)
            .or_insert_with(|| (vol.volume_mount_point.clone(), 0, vol.available_bytes));
        entry.1 = entry.1.saturating_add(additional_bytes);
        entry.2 = entry.2.min(vol.available_bytes);
    }
    for (_key, (mount, required_bytes, available_bytes)) in required_by_volume {
        let total_needed = required_bytes.saturating_add(reserve_bytes);
        if total_needed > available_bytes {
            return Err(format!(
                "Insufficient free space on SQL Server target volume '{mount}': restore requires {:.2} GiB + {:.2} GiB reserve ({:.2} GiB total), only {:.2} GiB available — aborting before RESTORE",
                required_bytes as f64 / GIB as f64,
                reserve_bytes as f64 / GIB as f64,
                total_needed as f64 / GIB as f64,
                available_bytes as f64 / GIB as f64,
            ));
        }
    }
    Ok(())
}

/// Queries target SQL Server volume free space and validates it against relocated restore file
/// allocations plus the configured reserve BEFORE crossing the Point of No Return.
/// When `overwrite_target_db` is `Some`, queries existing target allocations in `sys.master_files`
/// so in-place `WITH REPLACE` re-seeds only require net growth plus reserve.
/// If volume statistics cannot be queried (e.g. missing `VIEW SERVER STATE` during emergency DR),
/// logs a warning and allows recovery to proceed rather than blocking DR.
pub(super) async fn check_mssql_target_volume_space(
    executor: &dyn StandbyTargetExecutor,
    logical_files: &[MsSqlLogicalFile],
    relocated_dests: &[String],
    data_dir: &str,
    log_dir: &str,
    overwrite_target_db: Option<&str>,
) -> Result<(), String> {
    let existing_files = match overwrite_target_db {
        Some(db_name) => match executor.query_mssql_db_file_allocations(db_name).await {
            Ok(files) => files,
            Err(err) => {
                warn!(
                    db = %db_name,
                    error = %err,
                    "Could not query existing SQL Server file allocations for overwrite space credit; checking full size"
                );
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    match executor.query_mssql_volume_stats().await {
        Ok(vols) => validate_mssql_restore_volume_space_with_existing(
            logical_files,
            relocated_dests,
            data_dir,
            log_dir,
            &vols,
            executor.volume_reserve_bytes(),
            &existing_files,
        ),
        Err(err) => {
            warn!(
                error = %err,
                "SQL Server volume free-space check unavailable; continuing restore without volume pre-check"
            );
            Ok(())
        }
    }
}
