use super::*;

/// Builds a live transfer-progress callback forwarding WORM download byte counters to `progress`.
pub(super) fn make_transfer_progress_cb(
    progress: Option<&crate::JobProgressHandle>,
) -> Option<TransferProgressCallback> {
    progress.map(|p| {
        let handle = p.clone();
        Arc::new(move |ev: db2worm_storage::TransferProgress| {
            handle.update_transfer_progress(ev.direction, ev.bytes_done, ev.total_bytes);
        }) as TransferProgressCallback
    })
}

/// Pluggable execution layer for live MS SQL & PostgreSQL warm-standby targets (production or test double).
#[async_trait]
pub trait StandbyTargetExecutor: Send + Sync {
    async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String>;
    async fn query_mssql_default_dirs(&self) -> Result<(String, String), String>;
    async fn read_mssql_filelist(
        &self,
        server_backup_path: &str,
    ) -> Result<Vec<MsSqlLogicalFile>, String>;
    /// The login of the target server, if it lacks the right to restore databases.
    async fn mssql_login_without_restore_rights(&self) -> Result<Option<String>, String> {
        Ok(None)
    }
    async fn query_mssql_volume_stats(&self) -> Result<Vec<MsSqlVolumeInfo>, String> {
        Err("SQL Server volume free-space check unavailable on this executor".to_string())
    }
    async fn query_mssql_db_file_allocations(
        &self,
        _db_name: &str,
    ) -> Result<Vec<MsSqlDbFileAllocation>, String> {
        Ok(Vec::new())
    }
    /// Minimum free-space reserve (in bytes) preserved on SQL Server target volumes before restore.
    fn volume_reserve_bytes(&self) -> u64 {
        0
    }
    async fn query_mssql_db_is_managed_restore_test(&self, _db_name: &str) -> Result<bool, String> {
        Ok(false)
    }
    async fn mark_mssql_db_managed_restore_test(&self, _db_name: &str) -> Result<(), String> {
        Ok(())
    }
    async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String>;
    /// Called right before the restore of `files[index]`, so that a run can show it as a step.
    fn begin_restore_step(&self, _files: &[(BackupKind, String)], _index: usize) {}
    /// Reports that the temporary database of a check is dropped next.
    fn begin_cleanup(&self, _db_name: &str) {}
    async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String>;
    async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String>;
    async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String>;
    async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String>;
    fn translate_mssql_backup_path(&self, daemon_local_path: &Path, _work_dir: &Path) -> String {
        daemon_local_path.to_string_lossy().into_owned()
    }
    async fn query_postgres_db_ownership(
        &self,
        _db_name: &str,
    ) -> Result<PgTargetDbOwnership, String> {
        Ok(PgTargetDbOwnership::Foreign)
    }
    /// Whether `db_name` exists, was created by DB2WORM, and was written to since the last sync.
    async fn query_postgres_hotspare(&self, _db_name: &str) -> Result<PgHotspareStatus, String> {
        Ok(PgHotspareStatus::Foreign)
    }
    /// Removes the mark of a promoted mirror, so no later task takes it for its own.
    async fn release_postgres_hotspare(&self, _db_name: &str) -> Result<(), String> {
        Ok(())
    }
    /// Drops the leftover of an interrupted check. A database that DB2WORM did not create stays.
    async fn drop_postgres_check_database(&self, _db_name: &str) -> Result<(), String> {
        Ok(())
    }
    async fn restore_and_verify_postgres(
        &self,
        target_db: &str,
        dump_path: &Path,
        overwrite_existing: bool,
        purpose: PgRestorePurpose,
    ) -> Result<String, String>;
}

/// Per-database execution report from a warm-standby sync / `DBCC CHECKDB` run.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyDbRunResult {
    pub source_database: String,
    pub target_database: String,
    pub sync_action: String,
    pub applied_steps: usize,
    pub covered_until_utc: Option<String>,
    pub checkdb_ran: bool,
    pub checkdb_passed: Option<bool>,
    pub checkdb_summary: Option<String>,
    pub error: Option<String>,
}

/// Overall report for a warm-standby / nightly verification task run.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyTaskRunSummary {
    pub operation_id: OperationId,
    pub task_id: String,
    pub task_name: String,
    pub results: Vec<StandbyDbRunResult>,
    pub succeeded_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
    pub alert_decision: String,
    #[serde(default)]
    pub cancelled: bool,
}

/// Report returned by Emergency Failover (`WITH RECOVERY`) promotion of a standby task.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyPromoteSummary {
    pub operation_id: OperationId,
    pub task_id: String,
    pub promoted_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
}

pub(super) struct StandbyWorkGuard(pub(super) PathBuf);

impl Drop for StandbyWorkGuard {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            #[cfg(windows)]
            for _ in 0..4 {
                std::thread::sleep(Duration::from_millis(150));
                if std::fs::remove_dir_all(&self.0).is_ok() {
                    break;
                }
            }
        }
    }
}

pub(super) struct StandbyProgressScopeGuard<'a>(pub(super) Option<&'a crate::JobProgressHandle>);

impl Drop for StandbyProgressScopeGuard<'_> {
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            p.set_active_pid(None);
            p.set_staging_dir(None);
            p.set_protected_phase(None);
            p.clear_transfer_progress();
        }
    }
}

/// Atomically crosses the Point of No Return for a database restore step (`RESTORE DATABASE` /
/// `pg_restore` / `DBCC CHECKDB` / session disconnect). Returns `false` if the operator already
/// requested cancellation before this gate so the caller aborts without touching the target DB.
pub(super) fn enter_restore_point_of_no_return(
    progress: Option<&crate::JobProgressHandle>,
    phase: &str,
    detail: Option<String>,
) -> bool {
    if let Some(p) = progress {
        if !p.try_enter_protected_phase(crate::ProtectedCancelPhase::RestoreCommitting) {
            return false;
        }
        p.set_phase(phase, detail);
    }
    true
}

/// The temporary database of a check is dropped now; that is not part of the check.
fn enter_cleanup(progress: Option<&crate::JobProgressHandle>, check_db: &str) {
    if let Some(p) = progress {
        p.set_phase("cleanup", Some(check_db.to_string()));
    }
}

enum PreCommitError {
    Cancelled,
    Failed(String),
}

/// Validates MS SQL disaster-recovery relocation paths: always ensures non-empty directories,
/// non-empty file metadata, and unique relocated destination paths, and enforces source-physical-path
/// collision rejection only when `check_source_path_collision` is true (e.g. side-by-side restore
/// on an instance where the live source DB is present).
pub(super) fn validate_mssql_disaster_relocated_moves(
    target_db: &str,
    logical_files: &[MsSqlLogicalFile],
    data_dir: &str,
    log_dir: &str,
    check_source_path_collision: bool,
) -> Result<(), String> {
    if data_dir.trim().is_empty() || log_dir.trim().is_empty() {
        return Err(
            "Target SQL Server relocation directories are empty — configure relocate_data_dir or InstanceDefaultDataPath before running restore (#114)"
                .to_string(),
        );
    }
    if logical_files.is_empty() {
        return Err(
            "RESTORE FILELISTONLY returned 0 logical files; refusing restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let mut saw_primary_data = false;
    let mut seen_dests = std::collections::HashSet::new();
    for (idx, lf) in logical_files.iter().enumerate() {
        let dest =
            build_relocate_dest_path(target_db, idx, lf, data_dir, log_dir, &mut saw_primary_data);
        if !seen_dests.insert(dest.trim().to_ascii_lowercase()) {
            return Err(format!(
                "Refusing restore for '{target_db}': duplicate relocated destination path '{dest}'"
            ));
        }
        if check_source_path_collision && dest.trim().eq_ignore_ascii_case(lf.physical_name.trim())
        {
            return Err(format!(
                "Refusing side-by-side restore for '{target_db}': relocated file '{dest}' collides with live source physical path '{}'",
                lf.physical_name
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn discover_added_step_files(
    target_db: &str,
    files: &[(BackupKind, String)],
    steps: &[db2worm_db_mssql::BackupHeaderInfo],
    mut all_logical_files: Vec<MsSqlLogicalFile>,
    start_idx: usize,
    data_dir: &str,
    log_dir: &str,
    work_dir: &Path,
    executor: &dyn StandbyTargetExecutor,
) -> Result<(Vec<MsSqlLogicalFile>, Vec<String>, Vec<Vec<usize>>), String> {
    let mut known_logical: HashMap<String, usize> = all_logical_files
        .iter()
        .enumerate()
        .map(|(i, lf)| (lf.logical_name.to_ascii_lowercase(), i))
        .collect();
    let mut per_step_new_indices: Vec<Vec<usize>> = vec![Vec::new(); files.len()];
    for idx in start_idx..files.len() {
        let step_meta = &steps[idx];
        let step_files = if !step_meta.logical_files.is_empty() {
            step_meta.logical_files.clone()
        } else {
            let sp = executor.translate_mssql_backup_path(Path::new(&files[idx].1), work_dir);
            executor.read_mssql_filelist(&sp).await.map_err(|err| {
                format!(
                    "Failed reading RESTORE FILELISTONLY for step {}/{}: {err}",
                    idx + 1,
                    files.len()
                )
            })?
        };
        for lf in step_files {
            let key = lf.logical_name.to_ascii_lowercase();
            if let Some(&existing_idx) = known_logical.get(&key) {
                // Track peak file allocation across FULL -> DIFF -> LOG steps so target volume
                // space guards account for file growth occurring after the base FULL (#114).
                if let Some(step_size) = lf.size_bytes {
                    let prev = all_logical_files[existing_idx].size_bytes.unwrap_or(0);
                    all_logical_files[existing_idx].size_bytes = Some(prev.max(step_size));
                }
            } else {
                let new_idx = all_logical_files.len();
                known_logical.insert(key, new_idx);
                all_logical_files.push(lf);
                per_step_new_indices[idx].push(new_idx);
            }
        }
    }
    let mut saw_primary_data = false;
    let relocated_dests: Vec<String> = all_logical_files
        .iter()
        .enumerate()
        .map(|(i, lf)| {
            build_relocate_dest_path(target_db, i, lf, data_dir, log_dir, &mut saw_primary_data)
        })
        .collect();
    Ok((all_logical_files, relocated_dests, per_step_new_indices))
}

pub(crate) fn append_mssql_move_clauses(
    sql: &str,
    new_indices: &[usize],
    all_logical_files: &[MsSqlLogicalFile],
    relocated_dests: &[String],
) -> Result<String, String> {
    let mut move_parts = Vec::with_capacity(new_indices.len());
    for &file_idx in new_indices {
        let lf = &all_logical_files[file_idx];
        let q_log = quote_literal(&lf.logical_name)
            .map_err(|e| format!("Invalid logical file name: {e}"))?;
        let q_dest = quote_literal(&relocated_dests[file_idx])
            .map_err(|e| format!("Invalid relocated path: {e}"))?;
        move_parts.push(format!("MOVE {q_log} TO {q_dest}"));
    }
    let trimmed = sql.trim_end();
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
    Ok(format!("{body}, {};", move_parts.join(", ")))
}

/// Validates that MS SQL relocation directories and `RESTORE FILELISTONLY` metadata are non-empty
/// and that NO relocated destination file path collides with a source production physical path (#114).
pub(crate) fn validate_mssql_relocated_moves(
    target_db: &str,
    logical_files: &[MsSqlLogicalFile],
    data_dir: &str,
    log_dir: &str,
) -> Result<(), String> {
    if data_dir.trim().is_empty() || log_dir.trim().is_empty() {
        return Err(
            "Target SQL Server relocation directories are empty — configure relocate_data_dir or InstanceDefaultDataPath before running isolated restore (#114)"
                .to_string(),
        );
    }
    if logical_files.is_empty() {
        return Err(
            "RESTORE FILELISTONLY returned 0 logical files; refusing isolated restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let mut saw_primary_data = false;
    for (idx, lf) in logical_files.iter().enumerate() {
        let dest =
            build_relocate_dest_path(target_db, idx, lf, data_dir, log_dir, &mut saw_primary_data);
        if dest.trim().eq_ignore_ascii_case(lf.physical_name.trim()) {
            return Err(format!(
                "Refusing isolated restore for '{target_db}': relocated file '{}' collides with source physical path '{}' (#114)",
                dest, lf.physical_name
            ));
        }
    }
    Ok(())
}

pub(super) async fn resolve_mssql_relocate_dirs(
    task: &RestoreMirrorTaskConfig,
    executor: &dyn StandbyTargetExecutor,
) -> Result<(String, String), String> {
    if let Some(ref reloc) = task.relocate_data_dir {
        let s = reloc.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return Ok((s.clone(), s));
        }
    }
    let (data_dir, log_dir) = executor.query_mssql_default_dirs().await.map_err(|e| {
        format!(
            "Failed querying target SQL Server InstanceDefaultDataPath (configure relocate_data_dir explicitly): {e}"
        )
    })?;
    let data_clean = data_dir.trim().to_string();
    if data_clean.is_empty() {
        return Err(
            "Target SQL Server InstanceDefaultDataPath is NULL/empty and relocate_data_dir is not configured — refusing restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let log_clean = if log_dir.trim().is_empty() {
        data_clean.clone()
    } else {
        log_dir.trim().to_string()
    };
    Ok((data_clean, log_clean))
}

pub(super) fn save_standby_state_logged(state_store: &StandbyStateStore, data_dir: &Path) {
    if let Err(err) = state_store.save(data_dir) {
        warn!(error = %err, "Failed persisting standby_state.json (#113)");
    }
}

/// Counts a failed rebuild from the backup `full_id` and adds the time of the next attempt to `err`.
fn record_seed_failure(cur_state: &mut StandbyDbState, full_id: &str, err: &str) -> String {
    let earlier = cur_state
        .seed_failure
        .take()
        .filter(|f| f.full_guid.eq_ignore_ascii_case(full_id))
        .map_or(0, |f| f.count);
    let failed_at = Utc::now();
    let failure = SeedFailure {
        full_guid: full_id.to_string(),
        count: earlier.saturating_add(1),
        last_failed_utc: failed_at,
    };
    let next = seed_retry_not_before(Some(&failure), full_id);
    cur_state.seed_failure = Some(failure);
    next.map_or_else(
        || err.to_string(),
        |next| {
            format!(
                "{err} (next automatic attempt in {} minutes, or press Sync Now)",
                (next - failed_at).num_minutes()
            )
        },
    )
}

/// Last step before a rebuild overwrites the target database.
///
/// The download can take hours, so this looks at the target again: someone may have brought it
/// online meanwhile. Then it forgets the old cursor. An interrupted RESTORE leaves the database in
/// RESTORING, and with the old cursor it would count as up to date.
pub(super) async fn begin_mssql_reseed(
    executor: &dyn StandbyTargetExecutor,
    target_db: &str,
    planned_for: &TargetDbState,
    cur_state: &mut StandbyDbState,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
) -> Result<(), String> {
    let now = executor.query_mssql_db_state(target_db).await?;
    if now != *planned_for {
        return Err(format!(
            "Target database '{target_db}' changed from {planned_for:?} to {now:?} during the download; refusing to overwrite it. Next step: if it is in use now, press Emergency Failover for this task. Otherwise the next sync looks at it again."
        ));
    }
    let mut cleared = cur_state.clone();
    cleared.clear_cursor();
    cleared.requires_absent_target = false;
    state_store.upsert(cleared.clone());
    state_store.save(data_dir).map_err(|err| {
        format!("Could not save the standby state, so '{target_db}' was not touched: {err}")
    })?;
    *cur_state = cleared;
    Ok(())
}

/// Executes Spur 1 (incremental Warm-Standby sync from WORM storage without requiring Server A's SQLite)
/// and Spur 2 (isolated `*_DB2WORM_Check` restore + `DBCC CHECKDB DATA_PURITY` / `pg_restore` with
/// guaranteed drop cleanup and real `RestoreTestRecord` recording).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    Box::pin(execute_standby_task_with_executor_opt(
        task,
        target_conn,
        backend,
        Some(archiver),
        catalog,
        data_dir,
        archive_password,
        executor,
        force_verify,
        op_id,
    ))
    .await
}

/// Extended standby execution entrypoint accepting `Option<&SevenZipArchiver>` so `ArchiveFormat::None`
/// raw native `.bak`/`.trn`/`.dump` timelines sync cleanly even without 7-Zip installed (#115).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor_opt(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    Box::pin(execute_standby_task_with_executor_and_progress(
        task,
        target_conn,
        backend,
        archiver,
        catalog,
        data_dir,
        archive_password,
        executor,
        force_verify,
        op_id,
        None,
    ))
    .await
}

/// Full standby execution entrypoint with live phase/PID/staging progress and race-free
/// Point-of-No-Return cooperative cancellation (cancellable during reconstruction, download,
/// SHA-256 verification, and 7-Zip extraction; protected once SQL `RESTORE` / `CHECKDB` begins).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor_and_progress(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyTaskRunSummary {
    Box::pin(execute_standby_task_with_executor_and_lzlab(
        task,
        target_conn,
        backend,
        archiver,
        None,
        catalog,
        data_dir,
        archive_password,
        executor,
        force_verify,
        ScheduleClock::Utc,
        op_id,
        progress,
    ))
    .await
}

/// Same as [`execute_standby_task_with_executor_and_progress`], also accepting an optional
/// LZLab adapter for automatic `.lzf`/`.lzr` repair and `.lzl` extraction.
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor_and_lzlab(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    clock: ScheduleClock,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyTaskRunSummary {
    let _progress_guard = StandbyProgressScopeGuard(progress);
    let mut summary = StandbyTaskRunSummary {
        operation_id: op_id,
        task_id: task.id.clone(),
        task_name: task.name.clone(),
        results: Vec::new(),
        succeeded_dbs: Vec::new(),
        failed_dbs: Vec::new(),
        alert_decision: "none".to_string(),
        cancelled: false,
    };

    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        summary.cancelled = true;
        summary.alert_decision = "cancelled".to_string();
        return summary;
    }

    let src_trimmed = task.source_database.trim();
    if src_trimmed.is_empty() {
        summary.failed_dbs.push((
            task.id.clone(),
            "Restore task source_database must not be empty (use '*' for all databases)."
                .to_string(),
        ));
        return summary;
    }

    if let Some(p) = progress {
        p.set_phase("reconstructing", Some(task.source_worm_subdir.clone()));
    }
    let scan = async {
        if let Some(p) = progress {
            tokio::select! {
                biased;
                () = p.wait_cancelled_while_unprotected() => None,
                res = db2worm_restore::reconstruct_all_timelines_with_diagnostics(
                    backend,
                    &task.source_worm_subdir,
                ) => Some(res),
            }
        } else {
            Some(
                db2worm_restore::reconstruct_all_timelines_with_diagnostics(
                    backend,
                    &task.source_worm_subdir,
                )
                .await,
            )
        }
    };
    let Some(scanned) = unless_failover_waits_elsewhere(data_dir, &task.id, None, scan)
        .await
        .flatten()
    else {
        summary.cancelled = true;
        summary.alert_decision = "cancelled".to_string();
        return summary;
    };
    let report = match scanned {
        Ok(r) => r,
        Err(err) => {
            summary.failed_dbs.push((
                task.source_worm_subdir.clone(),
                format!(
                    "Failed to scan WORM storage '{}': {err}",
                    task.source_worm_subdir
                ),
            ));
            return summary;
        }
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        summary.cancelled = true;
        summary.alert_decision = "cancelled".to_string();
        return summary;
    }
    if let Some(storage_err) = report.diagnostics.iter().find(|d| d.is_storage_error) {
        summary.failed_dbs.push((
            task.source_worm_subdir.clone(),
            format!(
                "Transient/fatal WORM read error while scanning '{}': {} ({}); refusing standby sync to prevent LSN/state regression (#63)",
                task.source_worm_subdir, storage_err.rel_path, storage_err.reason
            ),
        ));
        return summary;
    }
    let timelines = report.timelines;

    let wildcard = src_trimmed == "*";
    let matching: Vec<_> = timelines
        .into_iter()
        .filter(|t| {
            t.engine == target_conn.engine
                // `*` leaves the standby server its own `master` and `msdb`.
                && ((wildcard
                    && !db2worm_core::is_system_database(t.engine, &t.database_name))
                    || db2worm_core::db_names_match(
                        target_conn.engine,
                        &t.database_name,
                        src_trimmed,
                    ))
        })
        .collect();

    if matching.is_empty() {
        summary.failed_dbs.push((
            task.source_database.clone(),
            format!(
                "No {:?} backups found in WORM folder '{}' matching '{}'",
                target_conn.engine, task.source_worm_subdir, task.source_database
            ),
        ));
        return summary;
    }

    let custom_target = task
        .target_database_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_inputs: Vec<(String, String)> = matching
        .iter()
        .map(|t| {
            let sk = t
                .source_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| t.database_name.clone());
            (
                db2worm_core::source_id_key(target_conn.engine, &sk),
                t.database_name.clone(),
            )
        })
        .collect();
    let resolved_targets =
        disambiguate_standby_targets(target_conn.engine, wildcard, custom_target, &target_inputs);
    let mut state_store = match StandbyStateStore::load_checked(data_dir) {
        Ok(store) => store,
        Err(err) => {
            let msg = format!(
                "Refusing standby sync because standby_state.json could not be loaded (failover fence preserved): {err}"
            );
            warn!(task_id = %task.id, error = %msg, "Standby state store unreadable/corrupt; failing closed (#14)");
            summary.failed_dbs.push((task.id.clone(), msg));
            return summary;
        }
    };
    let now_utc = Utc::now();

    let total_dbs = matching.len();
    for (db_idx, (timeline, mut target_db)) in
        matching.into_iter().zip(resolved_targets).enumerate()
    {
        if let Some(p) = progress {
            p.set_protected_phase(None);
            p.set_active_pid(None);
            p.set_staging_dir(None);
            if p.is_cancelled() {
                summary.cancelled = true;
                summary.alert_decision = "cancelled".to_string();
                break;
            }
            p.set_current_db(Some(timeline.database_name.clone()), db_idx, total_dbs);
        }
        if is_waiting_elsewhere(data_dir, &task.id, Some(&target_db)) {
            summary.cancelled = true;
            summary.alert_decision = "cancelled".to_string();
            continue;
        }
        let source_db = timeline.database_name.clone();
        let source_key = timeline
            .source_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| source_db.clone());

        let mut prev_state = state_store
            .get_for_engine(target_conn.engine, &task.id, &source_key)
            .cloned();
        // Preserve pre-upgrade PostgreSQL disambiguated target DB names computed from raw mixed-case
        // `source_id` hashes so upgrades keep syncing into the existing standby database (#65).
        if let Some(ref prev) = prev_state {
            let canon_key = db2worm_core::source_id_key(target_conn.engine, &source_key);
            let raw_suffix = format!("_{:06x}", fnv1a_32(&source_key) & 0x00ff_ffff);
            let canon_suffix = format!("_{:06x}", fnv1a_32(&canon_key) & 0x00ff_ffff);
            if raw_suffix != canon_suffix
                && let (Some(prev_base), Some(new_base)) = (
                    prev.target_database.strip_suffix(&raw_suffix),
                    target_db.strip_suffix(&canon_suffix),
                )
                && prev_base == new_base
            {
                target_db = prev.target_database.clone();
            }
        }
        // Also match failover fences keyed by `target_db` (created when promote ran without prior state, #70).
        if prev_state
            .as_ref()
            .is_none_or(|p| p.promoted_at_utc.is_none())
            && let Some(promoted_ts) = state_store
                .entries_for_task(&task.id)
                .into_iter()
                .filter(|e| {
                    db2worm_core::db_names_match(target_conn.engine, &e.target_database, &target_db)
                        && e.promoted_at_utc.is_some()
                })
                .filter_map(|e| e.promoted_at_utc)
                .max()
        {
            let mut fenced = prev_state.unwrap_or_else(|| {
                StandbyDbState::empty(
                    &task.id,
                    &source_key,
                    &source_db,
                    &target_db,
                    target_conn.engine,
                )
            });
            fenced.promoted_at_utc = Some(promoted_ts);
            prev_state = Some(fenced);
        }
        if state_store.take_absent_target_mark(target_conn.engine, &task.id, &target_db) {
            let mut marked = prev_state.unwrap_or_else(|| {
                StandbyDbState::empty(
                    &task.id,
                    &source_key,
                    &source_db,
                    &target_db,
                    target_conn.engine,
                )
            });
            marked.requires_absent_target = true;
            state_store.upsert(marked.clone());
            prev_state = Some(marked);
        }
        // An emergency restore into the same database runs in its own lane.
        let target_locks = {
            let target = target_conn.to_database_target(&target_db, &Default::default());
            crate::lanes::database_locks(
                data_dir,
                &crate::producers::build_source_id(&target, &target_db),
            )
        };
        let target_guard = tokio::select! {
            biased;
            () = crate::executor::wait_for_operator_cancel(progress) => {
                summary.cancelled = true;
                summary.alert_decision = "cancelled".to_string();
                break;
            }
            guard = unless_failover_waits_elsewhere(
                data_dir,
                &task.id,
                Some(&target_db),
                target_locks.lock_all(),
            ) => guard,
        };
        let Some(_target_guard) = target_guard else {
            summary.cancelled = true;
            summary.alert_decision = "cancelled".to_string();
            continue;
        };
        // When target SQL Server uses a shared `sql_server_staging_dir`, stage extracted files inside
        // `<data_dir>/staging/_standby_*` so the remote mount exposes them to SQL Server (#114).
        let work_dir = if target_conn.sql_server_staging_dir.is_some() {
            data_dir.join("staging").join(format!(
                "_standby_{op_id}_{}",
                sanitize_identifier(&source_db)
            ))
        } else {
            data_dir
                .join("standby_work")
                .join(format!("{op_id}_{}", sanitize_identifier(&source_db)))
        };
        crate::staging_acl::provision_mssql_work_root(
            &data_dir.join("standby_work"),
            data_dir,
            target_conn,
        )
        .await;
        let _cleanup_guard = StandbyWorkGuard(work_dir.clone());
        if let Some(p) = progress {
            p.set_staging_dir(Some(work_dir.clone()));
        }

        let db_result = match target_conn.engine {
            DatabaseEngine::MsSql => {
                execute_single_mssql_standby_db_with_progress(
                    task,
                    &timeline.manifests,
                    &timeline.manifest_dirs,
                    &source_db,
                    &source_key,
                    &target_db,
                    prev_state,
                    &mut state_store,
                    data_dir,
                    &work_dir,
                    backend,
                    archiver,
                    lzlab,
                    catalog,
                    archive_password,
                    executor,
                    force_verify,
                    clock,
                    now_utc,
                    op_id,
                    progress,
                )
                .await
            }
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
                execute_single_postgres_standby_db_with_progress(
                    task,
                    &timeline.manifests,
                    &timeline.manifest_dirs,
                    &source_db,
                    &source_key,
                    &target_db,
                    prev_state,
                    &mut state_store,
                    data_dir,
                    &work_dir,
                    backend,
                    archiver,
                    lzlab,
                    catalog,
                    archive_password,
                    executor,
                    force_verify,
                    clock,
                    now_utc,
                    op_id,
                    progress,
                )
                .await
            }
        };

        if let Some(p) = progress {
            p.set_protected_phase(None);
            p.set_active_pid(None);
            p.set_staging_dir(None);
            p.set_current_db(None, db_idx + 1, total_dbs);
        }
        if let Some(mut state) = state_store
            .get_for_engine(target_conn.engine, &task.id, &source_key)
            .cloned()
        {
            state.newer_backup_expected_by_utc = newer_backup_expected_by(&timeline.manifests);
            state_store.upsert(state);
        }

        let was_cancelled = db_result.sync_action == "cancelled";
        if was_cancelled {
            summary.cancelled = true;
            summary.alert_decision = "cancelled".to_string();
            summary.results.push(db_result);
            if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                break;
            }
            // Only this database made way for a failover.
            continue;
        }
        if let Some(ref err) = db_result.error {
            summary.failed_dbs.push((source_db.clone(), err.clone()));
        } else {
            summary.succeeded_dbs.push(source_db.clone());
        }
        summary.results.push(db_result);
        if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
            summary.cancelled = true;
            summary.alert_decision = "cancelled".to_string();
            break;
        }
    }

    save_standby_state_logged(&state_store, data_dir);
    summary
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_single_mssql_standby_db(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
) -> StandbyDbRunResult {
    execute_single_mssql_standby_db_with_progress(
        task,
        manifests,
        manifest_dirs,
        source_db,
        source_key,
        target_db,
        prev_state,
        state_store,
        data_dir,
        work_dir,
        backend,
        archiver,
        None,
        catalog,
        archive_password,
        executor,
        force_verify,
        ScheduleClock::Utc,
        now_utc,
        op_id,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_mssql_standby_db_with_progress(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    clock: ScheduleClock,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyDbRunResult {
    let make_cancelled = || StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action: "cancelled".to_string(),
        applied_steps: 0,
        covered_until_utc: None,
        checkdb_ran: false,
        checkdb_passed: None,
        checkdb_summary: None,
        error: None,
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return make_cancelled();
    }
    let on_pid_cb = |pid: Option<u32>| {
        if let Some(p) = progress {
            p.set_active_pid(pid);
        }
    };
    let on_phase_cb = |phase: &str, detail: Option<String>| {
        if let Some(p) = progress {
            p.set_phase(phase, detail);
        }
    };
    let on_warn_cb = |msg: &str| {
        warn!(operation_id = %op_id, db = source_db, "{msg}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "standby.lzlab_repaired",
                msg.to_string(),
            ));
        }
    };
    let previous_passwords = crate::secrets::previous_archive_passwords(data_dir);
    let stage_hooks = RestoreStageHooks {
        cancel_flag: progress.map(|p| p.cancel_handle().cancel_flag()),
        cancel_notify: progress.map(|p| p.cancel_handle().cancel_notify()),
        on_pid: progress.map(|_| &on_pid_cb as RestorePidCallback<'_>),
        on_phase: progress.map(|_| &on_phase_cb as RestorePhaseCallback<'_>),
        transfer_progress: make_transfer_progress_cb(progress),
        lzlab,
        on_warning: Some(&on_warn_cb as RestoreWarningCallback<'_>),
        disk_floor_bytes: executor.volume_reserve_bytes(),
        previous_passwords: &previous_passwords,
    };
    let mut cur_state = prev_state.clone().unwrap_or_else(|| {
        StandbyDbState::empty(
            &task.id,
            source_key,
            source_db,
            target_db,
            DatabaseEngine::MsSql,
        )
    });
    let mut prev_state = prev_state;
    if !db2worm_core::db_names_match(DatabaseEngine::MsSql, &cur_state.target_database, target_db) {
        // The cursor describes the old target, not a database that already has the new name.
        for state in [Some(&mut cur_state), prev_state.as_mut()]
            .into_iter()
            .flatten()
        {
            state.clear_cursor();
            state.seed_failure = None;
        }
    }
    cur_state.target_database = target_db.to_string();

    let plan = match build_mssql_plan_from_manifests(manifests, None) {
        Ok(p) => p,
        Err(err) => {
            let hint = build_mssql_best_reachable_from_manifests(manifests, None)
                .ok()
                .map(|b| {
                    format!(
                        " (best intact fallback: {})",
                        b.plan.covered_until_utc.to_rfc3339()
                    )
                })
                .unwrap_or_default();
            let msg = format!("Broken MS SQL backup chain for '{source_db}': {err}{hint}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "chain_error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let db_state = match executor.query_mssql_db_state(target_db).await {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("Failed querying state of target DB '{target_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    // CHECKDB always verifies the newest chain, the mirror itself may keep following its own FULL.
    let newest_plan = plan;
    let followed = prev_state
        .as_ref()
        .filter(|_| task.restore_mode != RestoreMirrorMode::Recovery)
        .and_then(|prev| follow_seeded_chain(manifests, &newest_plan, prev, now_utc))
        .filter(|p| {
            !matches!(
                plan_incremental_standby_sync(
                    p,
                    prev_state.as_ref(),
                    db_state.clone(),
                    task.restore_mode,
                ),
                StandbySyncDecision::FullReseed { .. }
            )
        });
    let plan = followed.as_ref().unwrap_or(&newest_plan);
    let full_step = &plan.steps[0];
    let latest_step = plan.steps.last().unwrap_or(full_step);
    let latest_backup_id = manifests
        .iter()
        .find(|m| m.archive_file_name == latest_step.file_path)
        .map(|m| m.backup_id.to_string());

    if let Some(ref prev) = prev_state
        && opt_eq_ignore_ascii_case(
            prev.applied_full_guid.as_deref(),
            &full_step.backup_set_guid,
        )
        && opt_eq_ignore_ascii_case(
            prev.applied_recovery_fork_id.as_deref(),
            &full_step.recovery_fork_id,
        )
        && let Some(prev_lsn) = prev
            .applied_last_lsn
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
        && latest_step.last_lsn < prev_lsn
    {
        let msg = format!(
            "Refusing standby sync for '{source_db}': latest visible LSN ({}) is behind applied LSN ({prev_lsn}); refusing cursor regression (#63)",
            latest_step.last_lsn
        );
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(msg.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "error".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(msg),
        };
    }

    let decision = plan_incremental_standby_sync(
        plan,
        prev_state.as_ref(),
        db_state.clone(),
        task.restore_mode,
    );

    let mut reusable_full_chain: Option<Vec<(BackupKind, String)>> = None;
    let mut cached_dirs: Option<(String, String)> = None;
    let mut cached_logical_files: Option<Vec<MsSqlLogicalFile>> = None;
    let mut sync_action = "up_to_date".to_string();
    let mut applied_steps = 0usize;
    let mut seed_attempted = false;

    let sync_res: Result<(), PreCommitError> = match decision {
        StandbySyncDecision::UpToDate => Ok(()),
        StandbySyncDecision::RefusedPromotedOrOnline { reason } => {
            sync_action = "refused_promoted".to_string();
            warn!(task_id = %task.id, db = target_db, reason = %reason, "Refused automatic standby sync due to failover fence (#113)");
            Err(PreCommitError::Failed(reason))
        }
        StandbySyncDecision::TransitionToStandby => {
            sync_action = "mode_transition".to_string();
            match resolve_mssql_relocate_dirs(task, executor).await {
                Err(e) => Err(PreCommitError::Failed(e)),
                Ok((data_d, log_d)) => {
                    cached_dirs = Some((data_d.clone(), log_d));
                    let undo = build_standby_undo_path(&data_d, target_db);
                    match (quote_ident(target_db), quote_literal(&undo)) {
                        (Ok(q_db), Ok(q_undo)) => {
                            if !enter_restore_point_of_no_return(
                                progress,
                                "restoring_db",
                                Some(target_db.to_string()),
                            ) {
                                Err(PreCommitError::Cancelled)
                            } else {
                                let sql = format!(
                                    "USE [master]; RESTORE DATABASE {q_db} WITH STANDBY = {q_undo};"
                                );
                                match executor.execute_mssql_sql(&sql).await {
                                    Ok(()) => {
                                        cur_state.applied_restore_mode =
                                            Some(RestoreMirrorMode::Standby);
                                        applied_steps = 1;
                                        Ok(())
                                    }
                                    Err(e) => Err(PreCommitError::Failed(e)),
                                }
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => Err(PreCommitError::Failed(e.to_string())),
                    }
                }
            }
        }
        StandbySyncDecision::ApplyIncremental { steps } => {
            sync_action = "incremental".to_string();
            let prefix_len = plan.steps.len().saturating_sub(steps.len());
            // What was really applied counts first: files that came with a LOG are not in the FULL.
            let mut seeded_files: Vec<MsSqlLogicalFile> = prev_state
                .as_ref()
                .map(|prev| prev.applied_logical_files.clone())
                .unwrap_or_default();
            let mut seen_seed: std::collections::HashSet<String> = seeded_files
                .iter()
                .map(|lf| lf.logical_name.to_ascii_lowercase())
                .collect();
            for prev_step in &plan.steps[..prefix_len] {
                for lf in &prev_step.logical_files {
                    if seen_seed.insert(lf.logical_name.to_ascii_lowercase()) {
                        seeded_files.push(lf.clone());
                    }
                }
            }
            let mut applied_lf = seeded_files.clone();
            let sub_plan = RestorePlan {
                database_name: plan.database_name.clone(),
                steps,
                stop_at_utc: None,
                covered_until_utc: plan.covered_until_utc,
            };
            let sync_dir = work_dir.join("sync");
            let staging = stage_and_decrypt_chain_with_hooks(
                backend,
                &task.source_worm_subdir,
                manifests,
                Some(manifest_dirs),
                &sub_plan,
                archiver,
                archive_password,
                &sync_dir,
                &stage_hooks,
            );
            let extracted =
                unless_failover_waits_elsewhere(data_dir, &task.id, Some(target_db), staging)
                    .await
                    .unwrap_or(Err(RestoreError::Cancelled))
                    .map_err(|e| match e {
                        RestoreError::Cancelled => PreCommitError::Cancelled,
                        other => PreCommitError::Failed(format!(
                            "Failed staging incremental chain for '{source_db}': {other}"
                        )),
                    });
            if let Some(p) = progress {
                p.clear_transfer_progress();
            }
            match extracted {
                Err(e) => Err(e),
                Ok(files) => match resolve_mssql_relocate_dirs(task, executor).await {
                    Err(e) => Err(PreCommitError::Failed(e)),
                    Ok((data_d, log_d)) => {
                        cached_dirs = Some((data_d.clone(), log_d.clone()));
                        let step_moves = if seeded_files.is_empty() {
                            warn!(
                                task_id = %task.id,
                                db = target_db,
                                "Legacy standby state and manifests lack logical_files; skipping incremental WITH MOVE discovery until next FULL reseed (#70)"
                            );
                            Ok(None)
                        } else {
                            let check_source_collision = !source_db.eq_ignore_ascii_case(target_db)
                                && executor
                                    .query_mssql_db_state(source_db)
                                    .await
                                    .is_ok_and(|s| s != TargetDbState::NotFound);
                            discover_added_step_files(
                                target_db,
                                &files,
                                &sub_plan.steps,
                                seeded_files,
                                0,
                                &data_d,
                                &log_d,
                                work_dir,
                                executor,
                            )
                            .await
                            .and_then(|(all_lf, dests, per_step)| {
                                if per_step.iter().any(|v| !v.is_empty()) {
                                    validate_mssql_disaster_relocated_moves(
                                        target_db,
                                        &all_lf,
                                        &data_d,
                                        &log_d,
                                        check_source_collision,
                                    )?;
                                }
                                Ok(Some((all_lf, dests, per_step)))
                            })
                        };
                        match step_moves {
                            Err(e) => Err(PreCommitError::Failed(e)),
                            Ok(moves_opt) => {
                                // POINT OF NO RETURN: atomically lock out cancel before touching target DB!
                                if !enter_restore_point_of_no_return(
                                    progress,
                                    "restoring_db",
                                    Some(target_db.to_string()),
                                ) {
                                    Err(PreCommitError::Cancelled)
                                } else {
                                    // The download can take long. Somebody may have brought the
                                    // database online by hand in the meantime.
                                    let mut step_err = match executor
                                        .query_mssql_db_state(target_db)
                                        .await
                                    {
                                        Ok(now) if now != db_state => Some(format!(
                                            "The state of '{target_db}' changed during the download from {db_state:?} to {now:?}; nothing was applied. Next step: if you brought it online on purpose, press Emergency Failover for this task"
                                        )),
                                        Ok(TargetDbState::Online | TargetDbState::Standby) => {
                                            executor
                                                .disconnect_mssql_sessions(target_db)
                                                .await
                                                .err()
                                        }
                                        Ok(_) => None,
                                        Err(err) => Some(format!(
                                            "Failed querying state of target DB '{target_db}': {err}"
                                        )),
                                    };
                                    if step_err.is_none() {
                                        for (idx, (kind, local_path)) in files.iter().enumerate() {
                                            let is_last = idx + 1 == files.len();
                                            let recovery = step_recovery_for_mode(
                                                task.restore_mode,
                                                is_last,
                                                &data_d,
                                                target_db,
                                            );
                                            let server_path = executor.translate_mssql_backup_path(
                                                Path::new(local_path),
                                                work_dir,
                                            );
                                            let step_meta = &sub_plan.steps[idx];
                                            let use_checksum =
                                                step_meta.has_backup_checksums.unwrap_or(true);
                                            let mut sql =
                                                match build_mssql_restore_step_sql_with_checksum(
                                                    target_db,
                                                    *kind,
                                                    &server_path,
                                                    &recovery,
                                                    false,
                                                    use_checksum,
                                                    &[],
                                                    None,
                                                    None,
                                                ) {
                                                    Ok(s) => s,
                                                    Err(e) => {
                                                        step_err = Some(e.to_string());
                                                        break;
                                                    }
                                                };
                                            if let Some((ref all_lf, ref dests, ref per_step)) =
                                                moves_opt
                                                && !per_step[idx].is_empty()
                                            {
                                                match append_mssql_move_clauses(
                                                    &sql,
                                                    &per_step[idx],
                                                    all_lf,
                                                    dests,
                                                ) {
                                                    Ok(updated) => sql = updated,
                                                    Err(e) => {
                                                        step_err = Some(e);
                                                        break;
                                                    }
                                                }
                                            }
                                            executor.begin_restore_step(&files, idx);
                                            if let Err(e) = executor.execute_mssql_sql(&sql).await {
                                                step_err = Some(e);
                                                break;
                                            }
                                            // Persist per-step LSN immediately so mid-chain failure never wedges in Msg 4326 (#113)!
                                            applied_steps += 1;
                                            cur_state.applied_full_guid =
                                                Some(full_step.backup_set_guid.clone());
                                            cur_state.applied_recovery_fork_id =
                                                Some(full_step.recovery_fork_id.clone());
                                            cur_state.applied_last_lsn =
                                                Some(step_meta.last_lsn.to_string());
                                            cur_state.covered_until_utc =
                                                Some(step_meta.backup_finish_utc);
                                            cur_state.applied_restore_mode = Some(if is_last {
                                                task.restore_mode
                                            } else {
                                                RestoreMirrorMode::NoRecovery
                                            });
                                            cur_state.last_applied_steps = applied_steps;
                                            if let Some((ref all_lf, _, ref per_step)) = moves_opt {
                                                for &fi in &per_step[idx] {
                                                    applied_lf.push(all_lf[fi].clone());
                                                }
                                            }
                                            if !applied_lf.is_empty() {
                                                cur_state.applied_logical_files =
                                                    applied_lf.clone();
                                            }
                                            state_store.upsert(cur_state.clone());
                                            save_standby_state_logged(state_store, data_dir);
                                        }
                                    }
                                    match step_err {
                                        Some(e) => Err(PreCommitError::Failed(e)),
                                        None => Ok(()),
                                    }
                                }
                            }
                        }
                    }
                },
            }
        }
        StandbySyncDecision::FullReseed { reason, steps: _ } => {
            sync_action = "full_reseed".to_string();
            info!(task_id = %task.id, db = source_db, target = target_db, reason = %reason, "Re-seeding warm-standby database from FULL");
            if db_state != TargetDbState::NotFound && !task.overwrite_existing {
                Err(PreCommitError::Failed(format!(
                    "Target database '{target_db}' already exists ({db_state:?}) and overwrite_existing = false"
                )))
            } else if db_state != TargetDbState::NotFound
                && is_waiting_for(data_dir, &task.id, target_db)
            {
                // A rebuild would destroy the copy that is about to take over.
                sync_action = "kept_for_failover".to_string();
                Err(PreCommitError::Failed(format!(
                    "{NEEDS_REBUILD} '{target_db}' ({reason}). It was not started, so the copy stays as it is."
                )))
            } else if !force_verify
                && let Some(prev) = prev_state.as_ref()
                && let Some(last_error) = prev.last_error.clone()
                && seed_retry_not_before(prev.seed_failure.as_ref(), &full_step.backup_set_guid)
                    .is_some_and(|t| now_utc < t)
            {
                sync_action = "waiting_to_retry".to_string();
                Err(PreCommitError::Failed(last_error))
            } else if let Err(e) = async {
                let (data_d, log_d) = resolve_mssql_relocate_dirs(task, executor).await?;
                check_volume_space_before_download(
                    executor,
                    &plan.steps,
                    target_db,
                    (db_state != TargetDbState::NotFound).then_some(target_db),
                    &data_d,
                    &log_d,
                    work_dir,
                )
                .await
            }
            .await
            {
                Err(PreCommitError::Failed(e))
            } else {
                seed_attempted = true;
                let sync_dir = work_dir.join("sync");
                let staging = stage_and_decrypt_chain_with_hooks(
                    backend,
                    &task.source_worm_subdir,
                    manifests,
                    Some(manifest_dirs),
                    plan,
                    archiver,
                    archive_password,
                    &sync_dir,
                    &stage_hooks,
                );
                let extracted =
                    unless_failover_waits_elsewhere(data_dir, &task.id, Some(target_db), staging)
                        .await
                        .unwrap_or(Err(RestoreError::Cancelled))
                        .map_err(|e| match e {
                            RestoreError::Cancelled => PreCommitError::Cancelled,
                            other => PreCommitError::Failed(format!(
                                "Failed staging FULL chain for '{source_db}': {other}"
                            )),
                        });
                if let Some(p) = progress {
                    p.clear_transfer_progress();
                }
                match extracted {
                    Err(e) => Err(e),
                    Ok(files) => match resolve_mssql_relocate_dirs(task, executor).await {
                        Err(e) => Err(PreCommitError::Failed(e)),
                        Ok((data_d, log_d)) => {
                            cached_dirs = Some((data_d.clone(), log_d.clone()));
                            let first_server_path = executor
                                .translate_mssql_backup_path(Path::new(&files[0].1), work_dir);
                            let lf_res = if full_step.logical_files.is_empty() {
                                executor.read_mssql_filelist(&first_server_path).await
                            } else {
                                Ok(full_step.logical_files.clone())
                            };
                            match lf_res {
                                Err(e) => Err(PreCommitError::Failed(e)),
                                Ok(logical_files) => {
                                    cached_logical_files = Some(logical_files.clone());
                                    let check_source_collision = !source_db
                                        .eq_ignore_ascii_case(target_db)
                                        && executor
                                            .query_mssql_db_state(source_db)
                                            .await
                                            .is_ok_and(|s| s != TargetDbState::NotFound);
                                    let reseed_moves = discover_added_step_files(
                                        target_db,
                                        &files,
                                        &plan.steps,
                                        logical_files.clone(),
                                        1,
                                        &data_d,
                                        &log_d,
                                        work_dir,
                                        executor,
                                    )
                                    .await
                                    .and_then(|(all_lf, dests, per_step)| {
                                        validate_mssql_disaster_relocated_moves(
                                            target_db,
                                            &all_lf,
                                            &data_d,
                                            &log_d,
                                            check_source_collision,
                                        )?;
                                        Ok((all_lf, dests, per_step))
                                    });
                                    match reseed_moves {
                                        Err(e) => Err(PreCommitError::Failed(e)),
                                        Ok((all_lf, dests, per_step)) => {
                                            if let Err(e) = check_mssql_target_volume_space(
                                                executor,
                                                &all_lf,
                                                &dests,
                                                &data_d,
                                                &log_d,
                                                if db_state != TargetDbState::NotFound {
                                                    Some(target_db)
                                                } else {
                                                    None
                                                },
                                            )
                                            .await
                                            {
                                                Err(PreCommitError::Failed(e))
                                            } else if !enter_restore_point_of_no_return(
                                                progress,
                                                "restoring_db",
                                                Some(target_db.to_string()),
                                            ) {
                                                Err(PreCommitError::Cancelled)
                                            } else {
                                                let may_replace = task.overwrite_existing
                                                    && !cur_state.requires_absent_target;
                                                let mut step_err = begin_mssql_reseed(
                                                    executor,
                                                    target_db,
                                                    &db_state,
                                                    &mut cur_state,
                                                    state_store,
                                                    data_dir,
                                                )
                                                .await
                                                .err();
                                                if step_err.is_none()
                                                    && matches!(
                                                        db_state,
                                                        TargetDbState::Online
                                                            | TargetDbState::Standby
                                                    )
                                                    && let Err(e) = executor
                                                        .disconnect_mssql_sessions(target_db)
                                                        .await
                                                {
                                                    step_err = Some(e);
                                                }
                                                if step_err.is_none() {
                                                    let mut applied_lf = logical_files.clone();
                                                    for (idx, (kind, local_path)) in
                                                        files.iter().enumerate()
                                                    {
                                                        let is_first = idx == 0;
                                                        let is_last = idx + 1 == files.len();
                                                        let recovery = step_recovery_for_mode(
                                                            task.restore_mode,
                                                            is_last,
                                                            &data_d,
                                                            target_db,
                                                        );
                                                        let server_path = executor
                                                            .translate_mssql_backup_path(
                                                                Path::new(local_path),
                                                                work_dir,
                                                            );
                                                        let step_meta = &plan.steps[idx];
                                                        let use_checksum = step_meta
                                                            .has_backup_checksums
                                                            .unwrap_or(true);
                                                        let mut sql =
                                                            match build_mssql_restore_step_sql_with_checksum(
                                                                target_db,
                                                                *kind,
                                                                &server_path,
                                                                &recovery,
                                                                is_first && may_replace,
                                                                use_checksum,
                                                                if is_first {
                                                                    logical_files.as_slice()
                                                                } else {
                                                                    &[]
                                                                },
                                                                Some(&data_d),
                                                                Some(&log_d),
                                                            ) {
                                                                Ok(s) => s,
                                                                Err(e) => {
                                                                    step_err = Some(e.to_string());
                                                                    break;
                                                                }
                                                            };
                                                        if !is_first && !per_step[idx].is_empty() {
                                                            match append_mssql_move_clauses(
                                                                &sql,
                                                                &per_step[idx],
                                                                &all_lf,
                                                                &dests,
                                                            ) {
                                                                Ok(updated) => sql = updated,
                                                                Err(e) => {
                                                                    step_err = Some(e);
                                                                    break;
                                                                }
                                                            }
                                                        }
                                                        executor.begin_restore_step(&files, idx);
                                                        if let Err(e) =
                                                            executor.execute_mssql_sql(&sql).await
                                                        {
                                                            step_err = Some(e);
                                                            break;
                                                        }
                                                        // Persist per-step LSN immediately (#113)!
                                                        applied_steps += 1;
                                                        cur_state.applied_full_guid =
                                                            Some(full_step.backup_set_guid.clone());
                                                        cur_state.applied_recovery_fork_id = Some(
                                                            full_step.recovery_fork_id.clone(),
                                                        );
                                                        cur_state.applied_last_lsn =
                                                            Some(step_meta.last_lsn.to_string());
                                                        cur_state.covered_until_utc =
                                                            Some(step_meta.backup_finish_utc);
                                                        cur_state.applied_restore_mode =
                                                            Some(if is_last {
                                                                task.restore_mode
                                                            } else {
                                                                RestoreMirrorMode::NoRecovery
                                                            });
                                                        cur_state.last_applied_steps =
                                                            applied_steps;
                                                        if !is_first {
                                                            for &fi in &per_step[idx] {
                                                                applied_lf.push(all_lf[fi].clone());
                                                            }
                                                        }
                                                        cur_state.applied_logical_files =
                                                            applied_lf.clone();
                                                        state_store.upsert(cur_state.clone());
                                                        save_standby_state_logged(
                                                            state_store,
                                                            data_dir,
                                                        );
                                                    }
                                                }
                                                match step_err {
                                                    Some(e) => Err(PreCommitError::Failed(e)),
                                                    None => {
                                                        reusable_full_chain = Some(files);
                                                        Ok(())
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    };

    match sync_res {
        Err(PreCommitError::Cancelled) => {
            return make_cancelled();
        }
        Err(PreCommitError::Failed(mut err)) => {
            if seed_attempted {
                err = record_seed_failure(&mut cur_state, &full_step.backup_set_guid, &err);
            }
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(err.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action,
                applied_steps,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(err),
            };
        }
        Ok(()) => {}
    }

    if seed_attempted {
        cur_state.seed_failure = None;
    }

    // Commit Spur 1 progress immediately so Spur 2 failures never lose standby LSN cursor,
    // without overwriting cursor on UpToDate or clearing an active CHECKDB corruption error (#55, #63).
    if sync_action != "up_to_date" {
        cur_state.applied_full_guid = Some(full_step.backup_set_guid.clone());
        cur_state.applied_recovery_fork_id = Some(full_step.recovery_fork_id.clone());
        cur_state.applied_last_lsn = Some(latest_step.last_lsn.to_string());
        cur_state.applied_backup_id = latest_backup_id;
        cur_state.covered_until_utc = Some(plan.covered_until_utc);
        cur_state.applied_restore_mode = Some(task.restore_mode);
        cur_state.takeover_candidate_since_utc = None;
    }
    let covered_until_utc = plan.covered_until_utc;
    // Otherwise the mirror waits for the next LOG, which never comes from a lost main server.
    let misses_newest = is_waiting_for(data_dir, &task.id, target_db)
        && newest_plan
            .steps
            .last()
            .is_some_and(|newest| newest.last_lsn > latest_step.last_lsn);
    let plan = &newest_plan;
    let full_step = &plan.steps[0];
    cur_state.last_sync_utc = Some(now_utc);
    cur_state.last_applied_steps = applied_steps;
    if has_active_checkdb_failure(&cur_state, &full_step.backup_set_guid) {
        if cur_state.last_error.is_none() {
            cur_state.last_error = cur_state.last_checkdb_summary.clone();
        }
    } else {
        cur_state.last_error = None;
    }

    // Spur 1 is safely committed; release Point-of-No-Return protection before Spur 2 staging so
    // an operator can still cancel a separate CHECKDB download/extract before its DB commit starts.
    if let Some(p) = progress {
        p.set_protected_phase(None);
    }

    // Spur 2: Isolated nightly / post-FULL restore + DBCC CHECKDB (DATA_PURITY) + guaranteed DROP!
    let mut checkdb_ran = false;
    let mut checkdb_passed = None;
    let mut checkdb_summary = None;
    let mut final_error = misses_newest.then(|| {
        format!(
            "{NEEDS_REBUILD} '{target_db}', because the storage holds a newer FULL or DIFF without the LOGs before it. The rebuild was not started, so the copy stays as it is."
        )
    });

    if !progress.is_some_and(crate::JobProgressHandle::is_cancelled)
        && !is_waiting_for(data_dir, &task.id, target_db)
        && should_run_checkdb(
            task,
            prev_state.as_ref(),
            &full_step.backup_set_guid,
            force_verify,
            clock,
            now_utc,
        )
    {
        let check_started = Instant::now();
        let check_db =
            build_safe_verification_db_name(target_db, DatabaseEngine::MsSql, "_DB2WORM_Check");
        let check_db_touched = AtomicBool::new(false);
        let check = async {
            let files = if let Some(reused) = reusable_full_chain {
                reused
            } else {
                if cached_dirs.is_none() {
                    cached_dirs = Some(
                        resolve_mssql_relocate_dirs(task, executor)
                            .await
                            .map_err(PreCommitError::Failed)?,
                    );
                }
                if let Some((data_d, log_d)) = &cached_dirs {
                    check_volume_space_before_download(
                        executor,
                        &plan.steps,
                        &check_db,
                        Some(&check_db),
                        data_d,
                        log_d,
                        work_dir,
                    )
                    .await
                    .map_err(PreCommitError::Failed)?;
                }
                let verify_dir = work_dir.join("verify");
                let staged = stage_and_decrypt_chain_with_hooks(
                    backend,
                    &task.source_worm_subdir,
                    manifests,
                    Some(manifest_dirs),
                    plan,
                    archiver,
                    archive_password,
                    &verify_dir,
                    &stage_hooks,
                )
                .await;
                if let Some(p) = progress {
                    p.clear_transfer_progress();
                }
                staged.map_err(|e| match e {
                    RestoreError::Cancelled => PreCommitError::Cancelled,
                    other => PreCommitError::Failed(format!(
                        "Failed staging chain for CHECKDB on '{source_db}': {other}"
                    )),
                })?
            };
            let (data_d, log_d) = match cached_dirs {
                Some(pair) => pair,
                None => resolve_mssql_relocate_dirs(task, executor)
                    .await
                    .map_err(PreCommitError::Failed)?,
            };
            let first_server_path =
                executor.translate_mssql_backup_path(Path::new(&files[0].1), work_dir);
            let logical_files = match cached_logical_files {
                Some(lf) => lf,
                None if !full_step.logical_files.is_empty() => full_step.logical_files.clone(),
                None => executor
                    .read_mssql_filelist(&first_server_path)
                    .await
                    .map_err(PreCommitError::Failed)?,
            };
            let (check_all_lf, check_dests, check_per_step) = discover_added_step_files(
                &check_db,
                &files,
                &plan.steps,
                logical_files.clone(),
                1,
                &data_d,
                &log_d,
                work_dir,
                executor,
            )
            .await
            .map_err(PreCommitError::Failed)?;
            validate_mssql_relocated_moves(&check_db, &check_all_lf, &data_d, &log_d)
                .map_err(PreCommitError::Failed)?;
            check_mssql_target_volume_space(
                executor,
                &check_all_lf,
                &check_dests,
                &data_d,
                &log_d,
                Some(&check_db),
            )
            .await
            .map_err(PreCommitError::Failed)?;

            // The steps of the copy are not those of the mirror.
            if let Some(p) = progress {
                p.switch_database(&check_db);
            }
            // POINT OF NO RETURN for Spur 2 CHECKDB restore/drop!
            if !enter_restore_point_of_no_return(progress, "restoring_db", Some(check_db.clone())) {
                return Err(PreCommitError::Cancelled);
            }
            check_db_touched.store(true, Ordering::Relaxed);

            // Clean any leftover check DB from a prior hard crash before restoring (propagating errors, #114).
            if executor
                .query_mssql_db_state(&check_db)
                .await
                .map_err(PreCommitError::Failed)?
                != TargetDbState::NotFound
            {
                executor
                    .drop_mssql_database(&check_db)
                    .await
                    .map_err(PreCommitError::Failed)?;
            }

            let inner = async {
                for (idx, (kind, local_path)) in files.iter().enumerate() {
                    let is_first = idx == 0;
                    let is_last = idx + 1 == files.len();
                    let recovery = if is_last {
                        MsSqlStepRecovery::Recovery
                    } else {
                        MsSqlStepRecovery::NoRecovery
                    };
                    let server_path =
                        executor.translate_mssql_backup_path(Path::new(local_path), work_dir);
                    let use_checksum = plan.steps[idx].has_backup_checksums.unwrap_or(true);
                    let mut sql = build_mssql_restore_step_sql_with_checksum(
                        &check_db,
                        *kind,
                        &server_path,
                        &recovery,
                        false,
                        use_checksum,
                        if is_first {
                            logical_files.as_slice()
                        } else {
                            &[]
                        },
                        Some(&data_d),
                        Some(&log_d),
                    )
                    .map_err(|e| e.to_string())?;
                    if !is_first && !check_per_step[idx].is_empty() {
                        sql = append_mssql_move_clauses(
                            &sql,
                            &check_per_step[idx],
                            &check_all_lf,
                            &check_dests,
                        )?;
                    }
                    executor.begin_restore_step(&files, idx);
                    executor.execute_mssql_sql(&sql).await?;
                }
                executor.run_mssql_checkdb(&check_db).await
            }
            .await;

            // ALWAYS drop temporary verification DB whether restore/CHECKDB succeeded or failed!
            enter_cleanup(progress, &check_db);
            if let Err(drop_err) = executor.drop_mssql_database(&check_db).await {
                warn!(check_db = %check_db, error = %drop_err, "Failed dropping temporary CHECKDB database");
            }
            inner
                .map(|report| (report, files.len()))
                .map_err(PreCommitError::Failed)
        };
        // Neither a failover nor a stopped mirror waits for the check. A later run repeats it.
        let check_res: Result<(CheckDbReport, usize), PreCommitError> =
            match unless_check_must_end(data_dir, progress, check).await {
                Some(res) => res,
                None => {
                    if check_db_touched.load(Ordering::Relaxed) {
                        enter_cleanup(progress, &check_db);
                        drop_interrupted_check(executor, DatabaseEngine::MsSql, &check_db).await;
                    }
                    Err(PreCommitError::Cancelled)
                }
            };

        let duration_secs = check_started.elapsed().as_secs();
        let attempted_at = Utc::now();

        match check_res {
            Err(PreCommitError::Cancelled) => {
                // Operator cancelled Spur 2 before CHECKDB DB restore started, or a failover cut it off:
                // preserve Spur 1 state cleanly without recording a fake CHECKDB failure.
                if sync_action == "up_to_date" {
                    state_store.upsert(cur_state);
                    save_standby_state_logged(state_store, data_dir);
                    return make_cancelled();
                }
            }
            Ok((report, files_restored)) => {
                checkdb_ran = true;
                cur_state.last_attempted_checkdb_full_guid =
                    Some(full_step.backup_set_guid.clone());
                cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                let passed = report.passed;
                let summary_text = if passed {
                    format!(
                        "Live MS SQL restore + DBCC CHECKDB (DATA_PURITY) passed for '{source_db}' via '{check_db}' ({files_restored} file(s), 0 errors) in {duration_secs}s"
                    )
                } else {
                    format!(
                        "{CORRUPTION_FOUND} on '{source_db}' ({} issue(s)): {}",
                        report.issues.len(),
                        report.summary
                    )
                };
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    Some(source_key),
                    plan.covered_until_utc,
                    duration_secs,
                    files_restored,
                    passed,
                    &summary_text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(passed);
                cur_state.last_checkdb_summary = Some(summary_text.clone());
                if passed {
                    cur_state.verified_full_guid = Some(full_step.backup_set_guid.clone());
                    cur_state.last_error = None;
                } else {
                    cur_state.last_error = Some(summary_text.clone());
                    final_error = Some(summary_text.clone());
                }
                checkdb_passed = Some(passed);
                checkdb_summary = Some(summary_text);
            }
            Err(PreCommitError::Failed(err)) => {
                checkdb_ran = true;
                cur_state.last_attempted_checkdb_full_guid =
                    Some(full_step.backup_set_guid.clone());
                cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                let summary_text = keep_known_damage(
                    &cur_state,
                    format!(
                        "Isolated restore / DBCC CHECKDB failed for '{source_db}' in {duration_secs}s: {err}"
                    ),
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    Some(source_key),
                    plan.covered_until_utc,
                    duration_secs,
                    plan.steps.len(),
                    false,
                    &summary_text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(false);
                cur_state.last_checkdb_summary = Some(summary_text.clone());
                cur_state.last_error = Some(summary_text.clone());
                checkdb_passed = Some(false);
                checkdb_summary = Some(summary_text.clone());
                final_error = Some(summary_text);
            }
        }
    }

    state_store.upsert(cur_state);
    save_standby_state_logged(state_store, data_dir);

    StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action,
        applied_steps,
        covered_until_utc: Some(covered_until_utc.to_rfc3339()),
        checkdb_ran,
        checkdb_passed,
        checkdb_summary,
        error: final_error,
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_single_postgres_standby_db(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
) -> StandbyDbRunResult {
    execute_single_postgres_standby_db_with_progress(
        task,
        manifests,
        manifest_dirs,
        source_db,
        source_key,
        target_db,
        prev_state,
        state_store,
        data_dir,
        work_dir,
        backend,
        archiver,
        None,
        catalog,
        archive_password,
        executor,
        force_verify,
        ScheduleClock::Utc,
        now_utc,
        op_id,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_single_postgres_standby_db_with_progress(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    clock: ScheduleClock,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyDbRunResult {
    let make_cancelled = || StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action: "cancelled".to_string(),
        applied_steps: 0,
        covered_until_utc: None,
        checkdb_ran: false,
        checkdb_passed: None,
        checkdb_summary: None,
        error: None,
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return make_cancelled();
    }
    let on_pid_cb = |pid: Option<u32>| {
        if let Some(p) = progress {
            p.set_active_pid(pid);
        }
    };
    let on_phase_cb = |phase: &str, detail: Option<String>| {
        if let Some(p) = progress {
            p.set_phase(phase, detail);
        }
    };
    let on_warn_cb = |msg: &str| {
        warn!(operation_id = %op_id, db = source_db, "{msg}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "standby.lzlab_repaired",
                msg.to_string(),
            ));
        }
    };
    let previous_passwords = crate::secrets::previous_archive_passwords(data_dir);
    let stage_hooks = RestoreStageHooks {
        cancel_flag: progress.map(|p| p.cancel_handle().cancel_flag()),
        cancel_notify: progress.map(|p| p.cancel_handle().cancel_notify()),
        on_pid: progress.map(|_| &on_pid_cb as RestorePidCallback<'_>),
        on_phase: progress.map(|_| &on_phase_cb as RestorePhaseCallback<'_>),
        transfer_progress: make_transfer_progress_cb(progress),
        lzlab,
        on_warning: Some(&on_warn_cb as RestoreWarningCallback<'_>),
        disk_floor_bytes: executor.volume_reserve_bytes(),
        previous_passwords: &previous_passwords,
    };
    let mut cur_state = prev_state.clone().unwrap_or_else(|| {
        StandbyDbState::empty(
            &task.id,
            source_key,
            source_db,
            target_db,
            DatabaseEngine::PostgreSql,
        )
    });
    cur_state.target_database = target_db.to_string();

    if let Some(promoted_at) = cur_state.promoted_at_utc {
        let msg = format!(
            "Standby database '{target_db}' was promoted at {} (failover fence active); refusing automatic overwrite. {MIRROR_AGAIN_HINT}",
            promoted_at.to_rfc3339()
        );
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(msg.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "refused_promoted".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(msg),
        };
    }

    let manifest = match select_postgres_restore_strategy(manifests, None) {
        Ok(PgRestoreStrategy::LogicalDump(m)) => m,
        Ok(PgRestoreStrategy::PhysicalPitr(plan)) => {
            let msg = format!(
                "PostgreSQL target '{source_db}' uses cluster-level physical pg_basebackup + WAL PITR (covered until {}, {} WAL segment(s)) and cannot be mirrored via per-database pg_restore. Next step: Use `db2worm-restore ... prepare --database {source_db}` to stage a full PGDATA PITR recovery kit, or configure a logical pg_dump job for Warm-Standby database mirroring.",
                plan.covered_until_utc.to_rfc3339(),
                plan.wal_segments.len()
            );
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: Some(plan.covered_until_utc.to_rfc3339()),
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
        Err(err) => {
            let msg = format!("No PostgreSQL backup found for '{source_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let latest_id = manifest.backup_id.to_string();
    let target_changed = prev_state
        .as_ref()
        .is_some_and(|p| !p.target_database.trim().is_empty() && p.target_database != target_db);
    if target_changed {
        // Invalidate inherited restore cursor/CHECKDB fields before any failure path can persist
        // `cur_state` with the new `target_database`, so retries never falsely report `up_to_date` (#65).
        cur_state.clear_cursor();
        cur_state.seed_failure = None;
        cur_state.verified_full_guid = None;
        cur_state.last_checkdb_utc = None;
        cur_state.last_checkdb_passed = None;
        cur_state.last_checkdb_summary = None;
        cur_state.last_attempted_checkdb_full_guid = None;
        cur_state.last_attempted_checkdb_utc = None;
    }
    let hotspare = executor.query_postgres_hotspare(target_db).await;
    let unmarked_mirror = !target_changed
        && prev_state
            .as_ref()
            .is_some_and(|p| p.applied_backup_id.is_some() && !p.pg_write_protected);
    // The state file only knows the last restore, so ask the server whether the mirror still exists.
    // Writes to the mirror matter only once a new dump would replace it.
    let is_mirror_there = match &hotspare {
        Ok(PgHotspareStatus::Managed { .. }) => true,
        Ok(PgHotspareStatus::Foreign) => unmarked_mirror,
        Ok(PgHotspareStatus::NotFound) | Err(_) => false,
    };
    let up_to_date = is_mirror_there
        && !target_changed
        && !cur_state.requires_absent_target
        && prev_state
            .as_ref()
            .is_some_and(|p| p.applied_backup_id.as_deref() == Some(latest_id.as_str()));
    if matches!(hotspare, Ok(PgHotspareStatus::NotFound)) {
        cur_state.clear_cursor();
    }
    if !target_changed
        && !up_to_date
        && is_mirror_there
        && let Some(prev_ts) = prev_state.as_ref().and_then(|p| p.covered_until_utc)
        && manifest.created_at_utc < prev_ts
    {
        let msg = format!(
            "Refusing PostgreSQL standby rollback for '{source_db}': latest visible dump ({}) is older than applied dump ({}) (#63)",
            manifest.created_at_utc.to_rfc3339(),
            prev_ts.to_rfc3339()
        );
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(msg.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "error".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(msg),
        };
    }
    let verify_prev = (!target_changed).then_some(prev_state.as_ref()).flatten();
    // A failover that waits for the newest dump has no time for a check, and would cut it off.
    let failover_waits = is_waiting_for(data_dir, &task.id, target_db);
    let need_verify = !failover_waits
        && should_run_checkdb(task, verify_prev, &latest_id, force_verify, clock, now_utc);

    if up_to_date && !need_verify {
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_applied_steps = 0;
        if has_active_checkdb_failure(&cur_state, &latest_id) {
            if cur_state.last_error.is_none() {
                cur_state.last_error = cur_state.last_checkdb_summary.clone();
            }
        } else {
            cur_state.last_error = None;
        }
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "up_to_date".to_string(),
            applied_steps: 0,
            covered_until_utc: Some(manifest.created_at_utc.to_rfc3339()),
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: None,
        };
    }

    if !up_to_date {
        let refusal = match hotspare {
            Ok(PgHotspareStatus::Foreign | PgHotspareStatus::Managed { .. })
                if cur_state.requires_absent_target =>
            {
                Some(("refused_promoted", ABSENT_TARGET_REASON.to_string()))
            }
            Ok(PgHotspareStatus::NotFound | PgHotspareStatus::Managed { written: false }) => None,
            // Mirrors created before the write mark existed.
            Ok(PgHotspareStatus::Foreign) if unmarked_mirror => None,
            Ok(PgHotspareStatus::Foreign) => Some((
                "refused_foreign",
                format!(
                    "Database '{target_db}' already exists on the target server and was not created by DB2WORM; refusing to overwrite it. Next step: choose another target database name, or drop or rename the existing database."
                ),
            )),
            Ok(PgHotspareStatus::Managed { written: true }) => Some((
                "refused_promoted",
                format!(
                    "Hotspare database '{target_db}' was changed since the last sync, or its server lost its statistics (for example in a crash) and changes cannot be ruled out; refusing to overwrite it. Next step: after a failover, press Emergency Failover for this task. If the changes are not needed, drop the database and the next sync rebuilds it."
                ),
            )),
            Err(err) => Some((
                "error",
                format!("Failed querying state of target DB '{target_db}': {err}"),
            )),
        };
        if let Some((action, msg)) = refusal {
            warn!(operation_id = %op_id, task_id = %task.id, db = target_db, reason = %msg, "Refused PostgreSQL hotspare sync");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: action.to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    }

    if !up_to_date
        && !force_verify
        && !failover_waits
        && let Some(last_error) = cur_state.last_error.clone()
        && seed_retry_not_before(cur_state.seed_failure.as_ref(), &latest_id)
            .is_some_and(|t| now_utc < t)
    {
        cur_state.last_sync_utc = Some(now_utc);
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "waiting_to_retry".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(last_error),
        };
    }

    let staging = stage_and_decrypt_postgres_dump_with_hooks(
        backend,
        &task.source_worm_subdir,
        manifest,
        Some(manifest_dirs),
        archiver,
        archive_password,
        work_dir,
        &stage_hooks,
    );
    let dump_stage_res = if up_to_date {
        // Only the check needs this download.
        unless_failover_waits(data_dir, Duration::ZERO, staging).await
    } else {
        unless_failover_waits_elsewhere(data_dir, &task.id, Some(target_db), staging).await
    }
    .unwrap_or(Err(RestoreError::Cancelled));
    if let Some(p) = progress {
        p.clear_transfer_progress();
    }
    let dump_path = match dump_stage_res {
        Ok((dump, _)) => dump,
        Err(RestoreError::Cancelled) => return make_cancelled(),
        Err(err) => {
            let mut msg = format!("Failed staging PostgreSQL dump for '{source_db}': {err}");
            if up_to_date {
                msg = keep_known_damage(&cur_state, msg);
                // Without a recorded attempt every poll would download the dump again.
                let attempted_at = Utc::now();
                cur_state.last_attempted_checkdb_full_guid = Some(latest_id);
                cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(false);
                cur_state.last_checkdb_summary = Some(msg.clone());
            } else {
                msg = record_seed_failure(&mut cur_state, &latest_id, &msg);
            }
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                // A failed check needs its own incident: the next poll skips the check and would
                // otherwise report that everything is fine again.
                checkdb_ran: up_to_date,
                checkdb_passed: up_to_date.then_some(false),
                checkdb_summary: up_to_date.then(|| msg.clone()),
                error: Some(msg),
            };
        }
    };

    let mut sync_action = "up_to_date".to_string();
    let mut applied_steps = 0usize;
    let mut checkdb_ran = false;
    let mut checkdb_passed = None;
    let mut checkdb_summary = None;
    let mut final_error = None;

    if !up_to_date {
        // POINT OF NO RETURN: lock out operator cancellation before pg_restore modifies target DB!
        if !enter_restore_point_of_no_return(progress, "restoring_db", Some(target_db.to_string()))
        {
            return make_cancelled();
        }
        sync_action = "pg_restore".to_string();
        let sync_started = Instant::now();
        match executor
            .restore_and_verify_postgres(
                target_db,
                Path::new(&dump_path),
                task.overwrite_existing && !cur_state.requires_absent_target,
                PgRestorePurpose::Hotspare,
            )
            .await
        {
            Err(err) => {
                let duration_secs = sync_started.elapsed().as_secs();
                let mut err = record_seed_failure(&mut cur_state, &latest_id, &err);
                if need_verify {
                    err = keep_known_damage(&cur_state, err);
                }
                cur_state.last_sync_utc = Some(now_utc);
                cur_state.last_error = Some(err.clone());
                if need_verify {
                    let attempted_at = Utc::now();
                    cur_state.last_attempted_checkdb_full_guid = Some(latest_id);
                    cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_passed = Some(false);
                    cur_state.last_checkdb_summary = Some(err.clone());
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        Some(source_key),
                        manifest.created_at_utc,
                        duration_secs,
                        1,
                        false,
                        &err,
                    );
                }
                state_store.upsert(cur_state);
                save_standby_state_logged(state_store, data_dir);
                return StandbyDbRunResult {
                    source_database: source_db.to_string(),
                    target_database: target_db.to_string(),
                    sync_action,
                    applied_steps: 0,
                    covered_until_utc: None,
                    checkdb_ran: need_verify,
                    checkdb_passed: need_verify.then_some(false),
                    checkdb_summary: need_verify.then(|| err.clone()),
                    error: Some(err),
                };
            }
            Ok(detail) => {
                let duration_secs = sync_started.elapsed().as_secs();
                applied_steps = 1;
                cur_state.pg_write_protected = true;
                cur_state.requires_absent_target = false;
                cur_state.seed_failure = None;
                cur_state.applied_backup_id = Some(latest_id.clone());
                cur_state.covered_until_utc = Some(manifest.created_at_utc);
                // Live pg_restore + relation verification already validated this dump; avoid redundant double-restore (#113)!
                if need_verify {
                    checkdb_ran = true;
                    let attempted_at = Utc::now();
                    let text = format!(
                        "Live PostgreSQL standby restore verified for '{source_db}' into '{target_db}' in {duration_secs}s: {detail}"
                    );
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        Some(source_key),
                        manifest.created_at_utc,
                        duration_secs,
                        1,
                        true,
                        &text,
                    );
                    cur_state.last_attempted_checkdb_full_guid = Some(latest_id.clone());
                    cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_passed = Some(true);
                    cur_state.last_checkdb_summary = Some(text.clone());
                    cur_state.verified_full_guid = Some(latest_id.clone());
                    checkdb_passed = Some(true);
                    checkdb_summary = Some(text);
                }
            }
        }
    }
    cur_state.last_sync_utc = Some(now_utc);
    cur_state.last_applied_steps = applied_steps;
    if has_active_checkdb_failure(&cur_state, &latest_id) {
        if cur_state.last_error.is_none() {
            cur_state.last_error = cur_state.last_checkdb_summary.clone();
        }
    } else {
        cur_state.last_error = None;
    }

    // Isolated re-verification (e.g. `force_verify = true` or scheduled nightly check while mirror is already up-to-date).
    if up_to_date && need_verify {
        let check_db = build_safe_verification_db_name(
            target_db,
            DatabaseEngine::PostgreSql,
            "_db2worm_check",
        );
        // POINT OF NO RETURN for isolated PostgreSQL restore check!
        if !enter_restore_point_of_no_return(progress, PHASE_PG_CHECK, Some(check_db.clone())) {
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return make_cancelled();
        }
        let started = Instant::now();
        let check = executor.restore_and_verify_postgres(
            &check_db,
            Path::new(&dump_path),
            true,
            PgRestorePurpose::Test,
        );
        let Some(res) = unless_check_must_end(data_dir, progress, check).await else {
            // Neither a failover nor a stopped mirror waits for the check. A later run repeats it.
            enter_cleanup(progress, &check_db);
            drop_interrupted_check(executor, DatabaseEngine::PostgreSql, &check_db).await;
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return make_cancelled();
        };
        checkdb_ran = true;
        let duration_secs = started.elapsed().as_secs();
        let attempted_at = Utc::now();
        cur_state.last_attempted_checkdb_full_guid = Some(latest_id.clone());
        cur_state.last_attempted_checkdb_utc = Some(attempted_at);
        match res {
            Ok(detail) => {
                let text = format!(
                    "Live PostgreSQL restore verified for '{source_db}' via '{check_db}' in {duration_secs}s: {detail}"
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    Some(source_key),
                    manifest.created_at_utc,
                    duration_secs,
                    1,
                    true,
                    &text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(true);
                cur_state.last_checkdb_summary = Some(text.clone());
                cur_state.verified_full_guid = Some(latest_id);
                cur_state.last_error = None;
                checkdb_passed = Some(true);
                checkdb_summary = Some(text);
            }
            Err(err) => {
                let text = keep_known_damage(
                    &cur_state,
                    format!(
                        "Isolated PostgreSQL restore check failed for '{source_db}' in {duration_secs}s: {err}"
                    ),
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    Some(source_key),
                    manifest.created_at_utc,
                    duration_secs,
                    1,
                    false,
                    &text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(false);
                cur_state.last_checkdb_summary = Some(text.clone());
                cur_state.last_error = Some(text.clone());
                checkdb_passed = Some(false);
                checkdb_summary = Some(text.clone());
                final_error = Some(text);
            }
        }
    }

    state_store.upsert(cur_state);
    save_standby_state_logged(state_store, data_dir);

    StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action,
        applied_steps,
        covered_until_utc: Some(manifest.created_at_utc.to_rfc3339()),
        checkdb_ran,
        checkdb_passed,
        checkdb_summary,
        error: final_error,
    }
}

pub(super) fn step_recovery_for_mode(
    mode: RestoreMirrorMode,
    is_last: bool,
    data_dir: &str,
    target_db: &str,
) -> MsSqlStepRecovery {
    if !is_last {
        return MsSqlStepRecovery::NoRecovery;
    }
    match mode {
        RestoreMirrorMode::NoRecovery => MsSqlStepRecovery::NoRecovery,
        RestoreMirrorMode::Recovery => MsSqlStepRecovery::Recovery,
        RestoreMirrorMode::Standby => MsSqlStepRecovery::Standby {
            undo_file_path: build_standby_undo_path(data_dir, target_db),
        },
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_standby_restore_test(
    catalog: &Mutex<CatalogStore>,
    op_id: OperationId,
    database_name: &str,
    source_key: Option<&str>,
    target_point_in_time_utc: DateTime<Utc>,
    duration_secs: u64,
    files_restored: usize,
    passed: bool,
    summary: &str,
) {
    // Mint a unique OperationId per database record so wildcard `*` standby tasks never overwrite
    // earlier databases' `RestoreTestRecord` rows (`operation_id` is PRIMARY KEY in SQLite, #113)!
    let record_op_id = OperationId::new();
    let rec = RestoreTestRecord {
        operation_id: record_op_id,
        database_name: database_name.to_string(),
        tested_at_utc: Utc::now(),
        target_point_in_time_utc,
        duration_secs,
        files_restored,
        checkdb_passed: passed,
        passed,
        summary: summary.to_string(),
        // Untagged backups of old versions are stored under the database name.
        source_id: source_key
            .map(str::trim)
            .filter(|key| !key.is_empty() && !key.eq_ignore_ascii_case(database_name))
            .map(str::to_string),
    };
    if let Ok(cat) = catalog.lock() {
        let _ = cat.record_restore_test(&rec);
        let ev = if passed {
            AuditEvent::success(op_id, "standby.checkdb.passed", summary.to_string())
        } else {
            AuditEvent::failure(
                op_id,
                "standby.checkdb.failed",
                "E_CHECKDB_FAILED",
                summary.to_string(),
            )
        };
        let _ = cat.record_audit_event(&ev);
    }
}

/// Start of the result when a check ran to the end and found errors, unlike a check that could not
/// run, for example for lack of space.
pub(crate) const CORRUPTION_FOUND: &str = "DBCC CHECKDB CORRUPTION DETECTED";

/// Start of the error when only a rebuild would bring the newest backups into a mirror that is about
/// to take over.
pub(crate) const NEEDS_REBUILD: &str =
    "The newest backups can only be applied by rebuilding the mirror";

/// Start of the result of a point-in-time restore whose check ran to the end.
pub(super) const RESTORED_AND_CHECKED: &str = "Disaster Recovery restored";

/// Whether a recorded check found errors in the database itself.
pub(crate) fn check_found_errors(test: &RestoreTestRecord) -> bool {
    !test.passed
        && [CORRUPTION_FOUND, RESTORED_AND_CHECKED]
            .iter()
            .any(|start| test.summary.starts_with(start))
}

/// Added to the result of a check that could not finish while damage from an earlier one is open.
pub(super) const DAMAGE_STILL_OPEN: &str =
    "An earlier check found damage, and no check has passed since.";

/// Whether the result of a failed check names errors in the database, found now or by an earlier
/// check, and not only why it could not finish.
pub(crate) fn reports_corruption(text: &str) -> bool {
    text.contains(CORRUPTION_FOUND)
        || text.contains(db2worm_db_postgres::AMCHECK_CORRUPTION)
        || text.contains(DAMAGE_STILL_OPEN)
        || text.starts_with(RESTORED_AND_CHECKED)
}

/// A check that could not finish does not clear damage that an earlier one found.
pub(super) fn keep_known_damage(state: &StandbyDbState, text: String) -> String {
    let open = state.last_checkdb_passed == Some(false)
        && state
            .last_checkdb_summary
            .as_deref()
            .is_some_and(reports_corruption);
    if open && !reports_corruption(&text) {
        format!("{text} {DAMAGE_STILL_OPEN}")
    } else {
        text
    }
}

impl StandbyDbRunResult {
    /// Whether this run found errors in the database itself. A run that only repeats an earlier
    /// result does not count.
    #[must_use]
    pub fn found_corruption(&self) -> bool {
        self.sync_action != "waiting_to_retry"
            && [&self.checkdb_summary, &self.error]
                .into_iter()
                .flatten()
                .any(|text| {
                    text.contains(CORRUPTION_FOUND)
                        || text.contains(db2worm_db_postgres::AMCHECK_CORRUPTION)
                })
    }

    /// Alert code of a failed check.
    #[must_use]
    pub(crate) fn failed_check_code(&self) -> &'static str {
        let corrupt = [&self.checkdb_summary, &self.error]
            .into_iter()
            .flatten()
            .any(|text| reports_corruption(text));
        if corrupt {
            "E_CHECKDB_CORRUPTION"
        } else {
            "E_CHECKDB_INCOMPLETE"
        }
    }
}

/// Emergency Disaster-Recovery Failover: promotes MS SQL warm-standby database(s) from
/// `RESTORING` / `STANDBY` to read-write `ONLINE` (`RESTORE DATABASE [db] WITH RECOVERY`;
/// PostgreSQL mirrors are online already)
/// and persists a hard `promoted_at_utc` failover fence in `standby_state.json` so subsequent
/// scheduler polls can NEVER overwrite the promoted production database (#113).
pub async fn promote_standby_task_with_executor(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    data_dir: &Path,
    target_db_override: Option<&str>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
) -> StandbyPromoteSummary {
    let mut summary = StandbyPromoteSummary {
        operation_id: op_id,
        task_id: task.id.clone(),
        promoted_dbs: Vec::new(),
        failed_dbs: Vec::new(),
    };

    let mut state_store = match StandbyStateStore::load_checked(data_dir) {
        Ok(store) => store,
        Err(err) => {
            summary.failed_dbs.push((
                task.id.clone(),
                format!(
                    "Refusing standby promote because standby_state.json could not be loaded (existing failover fences preserved): {err}"
                ),
            ));
            return summary;
        }
    };
    let targets: Vec<String> = if let Some(explicit) =
        target_db_override.map(str::trim).filter(|s| !s.is_empty())
    {
        vec![explicit.to_string()]
    } else {
        let from_state: Vec<String> = state_store
            .entries_for_task(&task.id)
            .into_iter()
            .map(|e| e.target_database.clone())
            .collect();
        if !from_state.is_empty() {
            from_state
        } else if task.source_database.trim() != "*" && !task.source_database.trim().is_empty() {
            if let Some(explicit_target) = task
                .target_database_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vec![explicit_target.to_string()]
            } else {
                vec![task.source_database.trim().to_string()]
            }
        } else {
            Vec::new()
        }
    };

    if targets.is_empty() {
        summary.failed_dbs.push((
            task.id.clone(),
            "No standby target databases found to promote. Run a sync first or specify a target database."
                .to_string(),
        ));
        return summary;
    }

    let mut state_dirty = false;
    let promoted_now = Utc::now();
    for db in targets {
        let mut mark_promoted = false;
        // PostgreSQL mirrors are already online. Promotion sets the fence that stops further syncs, so
        // it only needs the database to exist, not its write mark, which can be unreadable.
        let db_state = if target_conn.engine == DatabaseEngine::PostgreSql {
            executor
                .query_postgres_db_ownership(&db)
                .await
                .map(|ownership| match ownership {
                    PgTargetDbOwnership::NotFound => TargetDbState::NotFound,
                    PgTargetDbOwnership::ManagedRestoreTest | PgTargetDbOwnership::Foreign => {
                        TargetDbState::Online
                    }
                })
        } else {
            executor.query_mssql_db_state(&db).await
        };
        match db_state {
            Ok(TargetDbState::Online) => {
                summary.promoted_dbs.push(db.clone());
                mark_promoted = true;
            }
            Ok(TargetDbState::NotFound) => {
                summary.failed_dbs.push((
                    db.clone(),
                    format!("Cannot promote '{db}': database does not exist on the target server"),
                ));
            }
            Ok(state) => {
                if state == TargetDbState::Standby
                    && let Err(err) = executor.disconnect_mssql_sessions(&db).await
                {
                    summary.failed_dbs.push((db, err));
                    continue;
                }
                if let Err(err) = executor.promote_mssql_database(&db).await {
                    summary.failed_dbs.push((db, err));
                    continue;
                }
                match executor.query_mssql_db_state(&db).await {
                    Ok(TargetDbState::Online) => {
                        summary.promoted_dbs.push(db.clone());
                        mark_promoted = true;
                    }
                    Ok(other) => summary.failed_dbs.push((
                        db.clone(),
                        format!(
                            "Promote executed for '{db}', but database state is still {other:?}"
                        ),
                    )),
                    Err(err) => summary.failed_dbs.push((db.clone(), err)),
                }
            }
            Err(err) => summary.failed_dbs.push((db.clone(), err)),
        }

        if mark_promoted {
            let prefix = format!("{}::", task.id.trim().to_ascii_lowercase());
            let mut matched_any = false;
            for (k, entry) in &mut state_store.entries {
                if k.starts_with(&prefix)
                    && db2worm_core::db_names_match(target_conn.engine, &entry.target_database, &db)
                {
                    entry.promoted_at_utc = Some(promoted_now);
                    entry.last_error = None;
                    matched_any = true;
                    state_dirty = true;
                }
            }
            if !matched_any {
                let mut fenced = StandbyDbState::empty(&task.id, &db, &db, &db, target_conn.engine);
                fenced.promoted_at_utc = Some(promoted_now);
                state_store.upsert(fenced);
                state_dirty = true;
            }
        }
    }

    if state_dirty && let Err(err) = save_promotion_fence(&state_store, data_dir).await {
        // Without this entry the next sync would take the database for a mirror.
        for db in &summary.promoted_dbs {
            summary.failed_dbs.push((
                db.clone(),
                format!(
                    "'{db}' is online, but DB2WORM could not remember that it took over: {err}. Next step: keep the mirror '{}' switched off, free up space in the data folder, then press Emergency Failover once more",
                    task.id
                ),
            ));
        }
    }
    if target_conn.engine == DatabaseEngine::PostgreSql {
        for db in &summary.promoted_dbs {
            if let Err(err) = executor.release_postgres_hotspare(db).await {
                warn!(operation_id = %op_id, db = %db, error = %err, "Could not remove the hotspare mark from the promoted database");
            }
        }
    }

    summary
}

/// Saves which databases took over. A short lock on the file, for example by a virus scanner, must
/// not lose that.
async fn save_promotion_fence(store: &StandbyStateStore, data_dir: &Path) -> Result<(), String> {
    let mut result = store.save(data_dir);
    for _ in 0..4 {
        if result.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        result = store.save(data_dir);
    }
    result
}
