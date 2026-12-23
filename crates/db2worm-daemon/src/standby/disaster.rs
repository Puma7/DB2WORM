use super::*;

/// Input specification for a guided one-time Disaster Recovery restore (Wizard 3).
#[derive(Debug, Clone)]
pub struct DisasterRestoreRequest {
    pub source_database: String,
    pub source_id: Option<String>,
    pub source_worm_subdir: String,
    pub target_database: String,
    pub stop_at_utc: Option<DateTime<Utc>>,
    pub allow_overwrite: bool,
    pub run_checkdb: bool,
    /// Optional target SQL Server directory override for `WITH MOVE` relocated `.mdf`/`.ldf` files.
    pub relocate_data_dir: Option<PathBuf>,
}

/// Measured outcome of a guided one-time Disaster Recovery restore.
#[derive(Debug, Clone, Serialize)]
pub struct DisasterRestoreOutcome {
    pub operation_id: OperationId,
    pub source_database: String,
    pub target_database: String,
    pub passed: bool,
    #[serde(default)]
    pub cancelled: bool,
    pub files_restored: usize,
    pub duration_secs: u64,
    pub covered_until_utc: Option<String>,
    pub checkdb_passed: Option<bool>,
    pub summary: String,
    pub error: Option<String>,
    /// The restore began to change the target database, so whatever was there before is gone.
    #[serde(default)]
    pub target_touched: bool,
}

pub(super) fn attach_mssql_stopat_clause(
    sql: &str,
    stop_at_utc: DateTime<Utc>,
    server_utc_offset_minutes: Option<i32>,
) -> String {
    let offset_mins = server_utc_offset_minutes.unwrap_or(0);
    let local_iso = chrono::FixedOffset::east_opt(offset_mins.saturating_mul(60))
        .map(|off| {
            stop_at_utc
                .with_timezone(&off)
                .format("%Y-%m-%dT%H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| stop_at_utc.format("%Y-%m-%dT%H:%M:%S").to_string());
    let trimmed = sql.trim_end();
    if let Some(without_semi) = trimmed.strip_suffix(';') {
        format!("{without_semi}, STOPAT = '{local_iso}';")
    } else {
        format!("{trimmed}, STOPAT = '{local_iso}';")
    }
}

/// Executes a guided one-time Point-in-Time Disaster Recovery restore directly from WORM storage
/// onto `target_conn`, verifying SHA-256, enforcing overwrite protection (`allow_overwrite`),
/// relocating files via `WITH MOVE`, bringing the database ONLINE (`WITH RECOVERY`), running
/// `DBCC CHECKDB (DATA_PURITY)` on MS SQL (or keeping the verified PostgreSQL DB online), and
/// recording measured RTO & audit trails.
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_executor(
    req: &DisasterRestoreRequest,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
) -> DisasterRestoreOutcome {
    Box::pin(
        execute_one_time_disaster_restore_with_executor_and_progress(
            req,
            target_conn,
            backend,
            archiver,
            catalog,
            data_dir,
            archive_password,
            executor,
            op_id,
            None,
        ),
    )
    .await
}

/// Full one-time Disaster Recovery entrypoint with live phase/PID/staging progress and race-free
/// Point-of-No-Return cooperative cancellation (cancellable during reconstruction, download,
/// SHA-256 verification, and 7-Zip extraction; protected once session disconnect / `RESTORE` starts).
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_executor_and_progress(
    req: &DisasterRestoreRequest,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    Box::pin(execute_one_time_disaster_restore_with_executor_and_lzlab(
        req,
        target_conn,
        backend,
        archiver,
        None,
        catalog,
        data_dir,
        archive_password,
        executor,
        op_id,
        progress,
    ))
    .await
}

/// Same as [`execute_one_time_disaster_restore_with_executor_and_progress`], also accepting an
/// optional LZLab adapter for automatic `.lzf`/`.lzr` repair and `.lzl` extraction.
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_executor_and_lzlab(
    req: &DisasterRestoreRequest,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    let _progress_guard = StandbyProgressScopeGuard(progress);
    let started = Instant::now();
    let make_cancelled = || {
        DisasterRestoreOutcome {
        operation_id: op_id,
        source_database: req.source_database.clone(),
        target_database: req.target_database.clone(),
        passed: false,
        cancelled: true,
        files_restored: 0,
        duration_secs: started.elapsed().as_secs(),
        covered_until_utc: None,
        checkdb_passed: None,
        summary: "Disaster restore cancelled by operator before database commit (temporary staging files cleaned).".to_string(),
        error: None,
        target_touched: false,
    }
    };
    let target_touched = AtomicBool::new(false);
    let fail = |msg: String| -> DisasterRestoreOutcome {
        let dur = started.elapsed().as_secs();
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "disaster_restore.failed",
                "E_DISASTER_RESTORE",
                msg.clone(),
            ));
        }
        DisasterRestoreOutcome {
            operation_id: op_id,
            source_database: req.source_database.clone(),
            target_database: req.target_database.clone(),
            passed: false,
            cancelled: false,
            files_restored: 0,
            duration_secs: dur,
            covered_until_utc: None,
            checkdb_passed: None,
            summary: msg.clone(),
            error: Some(msg),
            target_touched: target_touched.load(Ordering::Relaxed),
        }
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
        warn!(operation_id = %op_id, db = %req.source_database, "{msg}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "disaster_restore.lzlab_repaired",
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

    let source_db = req.source_database.trim();
    let target_db = req.target_database.trim();
    if source_db.is_empty() || target_db.is_empty() {
        return fail("Source and target database names must not be empty.".to_string());
    }
    let clean_subdir = match normalize_rel_path(&req.source_worm_subdir) {
        Ok(s) => s,
        Err(err) => return fail(format!("Invalid WORM subdir: {err}")),
    };
    if target_conn.engine == DatabaseEngine::MsSql
        && let Err(err) = quote_ident(target_db)
    {
        return fail(format!(
            "Invalid MS SQL target database name '{target_db}': {err}"
        ));
    }

    if let Some(p) = progress {
        p.set_phase("reconstructing", Some(clean_subdir.clone()));
    }
    let scan_report = match if let Some(p) = progress {
        tokio::select! {
            biased;
            () = p.wait_cancelled_while_unprotected() => return make_cancelled(),
            res = reconstruct_all_timelines_with_diagnostics(backend, &clean_subdir) => res,
        }
    } else {
        reconstruct_all_timelines_with_diagnostics(backend, &clean_subdir).await
    } {
        Ok(r) => r,
        Err(err) => {
            return fail(format!(
                "Failed to scan WORM storage '{clean_subdir}': {err}"
            ));
        }
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return make_cancelled();
    }
    if let Some(storage_err) = scan_report.diagnostics.iter().find(|d| d.is_storage_error) {
        return fail(format!(
            "Transient/fatal WORM read error while scanning '{clean_subdir}': {} ({}); refusing disaster restore to prevent incomplete chain recovery",
            storage_err.rel_path, storage_err.reason
        ));
    }
    let timelines = scan_report.timelines;
    let matching_timelines: Vec<_> = timelines
        .into_iter()
        .filter(|t| {
            if t.engine != target_conn.engine
                || !db2worm_core::db_names_match(target_conn.engine, &t.database_name, source_db)
            {
                return false;
            }
            match req.source_id.as_deref().map(str::trim) {
                Some("") => t
                    .source_id
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(str::is_empty),
                Some(sid) => t.source_id.as_deref().map(str::trim).is_some_and(|tsid| {
                    db2worm_core::source_id_key(target_conn.engine, tsid)
                        == db2worm_core::source_id_key(target_conn.engine, sid)
                }),
                None => true,
            }
        })
        .collect();
    if matching_timelines.is_empty() {
        return fail(format!(
            "No {:?} backups found in WORM folder '{clean_subdir}' matching database '{source_db}'.",
            target_conn.engine
        ));
    }
    if matching_timelines.len() > 1 {
        let sources: Vec<String> = matching_timelines
            .iter()
            .map(|t| {
                t.source_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("[legacy/untagged]")
                    .to_string()
            })
            .collect();
        return fail(format!(
            "Ambiguous disaster restore: found {} {:?} timelines for '{source_db}' across multiple sources ({}). Select a specific source_id explicitly.",
            matching_timelines.len(),
            target_conn.engine,
            sources.join(", ")
        ));
    }
    let timeline = matching_timelines
        .into_iter()
        .next()
        .unwrap_or_else(|| unreachable!("matching_timelines verified non-empty above"));

    // When target SQL Server uses a shared `sql_server_staging_dir`, stage extracted files inside
    // `<data_dir>/staging/_disaster_*` so the remote mount exposes them to SQL Server (#114).
    let work_dir = if target_conn.sql_server_staging_dir.is_some() {
        data_dir.join("staging").join(format!("_disaster_{op_id}"))
    } else {
        data_dir
            .join("standby_work")
            .join(format!("disaster_{op_id}"))
    };
    crate::staging_acl::provision_mssql_work_root(
        &data_dir.join("standby_work"),
        data_dir,
        target_conn,
    )
    .await;
    if let Err(err) = std::fs::create_dir_all(&work_dir) {
        return fail(format!(
            "Failed creating disaster-restore working dir '{}': {err}",
            work_dir.display()
        ));
    }
    let _cleanup_guard = StandbyWorkGuard(work_dir.clone());
    if let Some(p) = progress {
        p.set_staging_dir(Some(work_dir.clone()));
    }

    let outcome = match target_conn.engine {
        DatabaseEngine::MsSql => {
            let plan = match build_mssql_plan_from_manifests(&timeline.manifests, req.stop_at_utc) {
                Ok(p) => p,
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "No valid MS SQL restore chain for '{source_db}': {err}"
                    ));
                }
            };

            let existing_state = match executor.query_mssql_db_state(target_db).await {
                Ok(s) => s,
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!("Failed querying target DB '{target_db}': {err}"));
                }
            };
            if existing_state != TargetDbState::NotFound && !req.allow_overwrite {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(format!(
                    "Target database '{target_db}' already exists ({existing_state:?}). Choose a new target name (e.g. '{source_db}_Recovered') or explicitly confirm overwrite."
                ));
            }

            if let Err(err) = ensure_mssql_restore_rights(executor).await {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(err);
            }

            // Resolve SQL Server relocation dirs and run preliminary collision + target volume
            // free-space checks from manifest `logical_files` BEFORE downloading 100+ GiB.
            let (data_d, log_d) = if let Some(ref reloc) = req.relocate_data_dir {
                let s = reloc.display().to_string();
                if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(
                        "relocate_data_dir must not contain newlines or NUL bytes".to_string(),
                    );
                }
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    match executor.query_mssql_default_dirs().await {
                        Ok(dirs) => dirs,
                        Err(err) => {
                            let _ = std::fs::remove_dir_all(&work_dir);
                            return fail(format!(
                                "Failed querying SQL Server default data/log paths: {err}"
                            ));
                        }
                    }
                } else {
                    (trimmed.to_string(), trimmed.to_string())
                }
            } else {
                match executor.query_mssql_default_dirs().await {
                    Ok(dirs) => dirs,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Failed querying SQL Server default data/log paths: {err}"
                        ));
                    }
                }
            };
            // Only reject equality with the historical source physical path when `source_db` is
            // ALSO present on this target SQL Server instance as a different DB (side-by-side
            // restore). On a clean replacement server (where `source_db` is NotFound), matching
            // the lost server's directory layout is valid and expected.
            let check_source_collision = if target_db.eq_ignore_ascii_case(source_db) {
                false
            } else {
                match executor.query_mssql_db_state(source_db).await {
                    Ok(TargetDbState::NotFound) => false,
                    Ok(_) => true,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Failed checking whether source DB '{source_db}' exists on target server: {err}"
                        ));
                    }
                }
            };
            if !plan.steps[0].logical_files.is_empty() {
                let mut pre_logical_files: Vec<MsSqlLogicalFile> = Vec::new();
                let mut pre_idx_by_name: HashMap<String, usize> = HashMap::new();
                for step in &plan.steps {
                    for lf in &step.logical_files {
                        let key = lf.logical_name.to_ascii_lowercase();
                        if let Some(&idx) = pre_idx_by_name.get(&key) {
                            if let Some(step_size) = lf.size_bytes {
                                let prev = pre_logical_files[idx].size_bytes.unwrap_or(0);
                                pre_logical_files[idx].size_bytes = Some(prev.max(step_size));
                            }
                        } else {
                            let idx = pre_logical_files.len();
                            pre_idx_by_name.insert(key, idx);
                            pre_logical_files.push(lf.clone());
                        }
                    }
                }
                let mut saw_primary_pre = false;
                let pre_dests: Vec<String> = pre_logical_files
                    .iter()
                    .enumerate()
                    .map(|(i, lf)| {
                        build_relocate_dest_path(
                            target_db,
                            i,
                            lf,
                            &data_d,
                            &log_d,
                            &mut saw_primary_pre,
                        )
                    })
                    .collect();
                if let Err(err) = validate_mssql_disaster_relocated_moves(
                    target_db,
                    &pre_logical_files,
                    &data_d,
                    &log_d,
                    check_source_collision,
                ) {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(err);
                }
                if let Err(err) = check_mssql_target_volume_space(
                    executor,
                    &pre_logical_files,
                    &pre_dests,
                    &data_d,
                    &log_d,
                    if req.allow_overwrite {
                        Some(target_db)
                    } else {
                        None
                    },
                )
                .await
                {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(err);
                }
            }
            if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                return make_cancelled();
            }

            let stage_res = stage_and_decrypt_chain_with_hooks(
                backend,
                &clean_subdir,
                &timeline.manifests,
                Some(&timeline.manifest_dirs),
                &plan,
                archiver,
                archive_password,
                &work_dir,
                &stage_hooks,
            )
            .await;
            if let Some(p) = progress {
                p.clear_transfer_progress();
            }
            let files = match stage_res {
                Ok(f) => f,
                Err(RestoreError::Cancelled) => return make_cancelled(),
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "Failed downloading/decrypting chain for '{source_db}': {err}"
                    ));
                }
            };
            if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                return make_cancelled();
            }

            let first_server_path =
                executor.translate_mssql_backup_path(Path::new(&files[0].1), &work_dir);
            let full_step = &plan.steps[0];
            let base_logical_files = if !full_step.logical_files.is_empty() {
                full_step.logical_files.clone()
            } else {
                match executor.read_mssql_filelist(&first_server_path).await {
                    Ok(lf) => lf,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!("Failed reading RESTORE FILELISTONLY: {err}"));
                    }
                }
            };
            // Discover files added in subsequent DIFF/LOG steps AND track peak per-file size
            // across the full chain BEFORE touching the target DB or evaluating volume free space.
            let (all_logical_files, relocated_dests, per_step_new_indices) =
                match discover_added_step_files(
                    target_db,
                    &files,
                    &plan.steps,
                    base_logical_files,
                    1,
                    &data_d,
                    &log_d,
                    &work_dir,
                    executor,
                )
                .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(err);
                    }
                };
            if let Err(err) = validate_mssql_disaster_relocated_moves(
                target_db,
                &all_logical_files,
                &data_d,
                &log_d,
                check_source_collision,
            ) {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(err);
            }
            if let Err(err) = check_mssql_target_volume_space(
                executor,
                &all_logical_files,
                &relocated_dests,
                &data_d,
                &log_d,
                if req.allow_overwrite {
                    Some(target_db)
                } else {
                    None
                },
            )
            .await
            {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(err);
            }
            let full_file_count = all_logical_files
                .len()
                .saturating_sub(per_step_new_indices.iter().map(Vec::len).sum::<usize>());

            // POINT OF NO RETURN: atomically lock out operator cancellation right before
            // disconnecting target sessions or executing SQL Server RESTORE DATABASE!
            if !enter_restore_point_of_no_return(
                progress,
                "restoring_db",
                Some(target_db.to_string()),
            ) {
                return make_cancelled();
            }
            target_touched.store(true, Ordering::Relaxed);

            // Disconnect target sessions ONLY AFTER staging and validation succeed so clients
            // cannot reconnect during a long download/decrypt window.
            if existing_state != TargetDbState::NotFound
                && let Err(err) = executor.disconnect_mssql_sessions(target_db).await
            {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(format!(
                    "Failed disconnecting sessions on '{target_db}' before overwrite: {err}"
                ));
            }

            // Select the exact step UTC offset bracketing `stop_at_utc` across DST transitions (#62).
            let offset_windows: Vec<(DateTime<Utc>, DateTime<Utc>, Option<i32>)> = plan
                .steps
                .iter()
                .map(|s| {
                    (
                        s.backup_start_utc,
                        s.backup_finish_utc,
                        s.server_utc_offset_minutes,
                    )
                })
                .collect();
            let (stopat_tz_offset, dst_ambiguous) =
                db2worm_core::select_stopat_offset_minutes(&offset_windows, req.stop_at_utc, None);
            if dst_ambiguous {
                warn!(
                    target_db,
                    stop_at = ?req.stop_at_utc,
                    offset_mins = ?stopat_tz_offset,
                    "STOPAT falls between backup steps spanning a DST transition; verify local offset (#62)"
                );
            }

            let mut executed_steps = 0usize;
            for (idx, (kind, local_path)) in files.iter().enumerate() {
                let is_first = idx == 0;
                let is_last = idx + 1 == files.len();
                let is_pitr_log = req.stop_at_utc.is_some() && *kind == BackupKind::Log;
                // On live PITR, issue RECOVERY on every LOG step so SQL Server brings the DB ONLINE
                // as soon as the log containing STOPAT completes instead of failing with Msg 4338 on
                // subsequent logs that start after STOPAT (#62).
                let recovery = if is_last || is_pitr_log {
                    MsSqlStepRecovery::Recovery
                } else {
                    MsSqlStepRecovery::NoRecovery
                };
                let server_path =
                    executor.translate_mssql_backup_path(Path::new(local_path), &work_dir);
                let step_meta = &plan.steps[idx];
                let use_checksum = step_meta.has_backup_checksums.unwrap_or(true);
                let mut sql = match build_mssql_restore_step_sql_with_checksum(
                    target_db,
                    *kind,
                    &server_path,
                    &recovery,
                    is_first && req.allow_overwrite,
                    use_checksum,
                    if is_first {
                        &all_logical_files[..full_file_count]
                    } else {
                        &[]
                    },
                    Some(&data_d),
                    Some(&log_d),
                ) {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!("Failed building RESTORE SQL: {err}"));
                    }
                };
                if !is_first && !per_step_new_indices[idx].is_empty() {
                    let mut move_parts = Vec::with_capacity(per_step_new_indices[idx].len());
                    for &file_idx in &per_step_new_indices[idx] {
                        let lf = &all_logical_files[file_idx];
                        let q_log = match quote_literal(&lf.logical_name) {
                            Ok(v) => v,
                            Err(err) => {
                                let _ = std::fs::remove_dir_all(&work_dir);
                                return fail(format!("Invalid logical file name: {err}"));
                            }
                        };
                        let q_dest = match quote_literal(&relocated_dests[file_idx]) {
                            Ok(v) => v,
                            Err(err) => {
                                let _ = std::fs::remove_dir_all(&work_dir);
                                return fail(format!("Invalid relocated path: {err}"));
                            }
                        };
                        move_parts.push(format!("MOVE {q_log} TO {q_dest}"));
                    }
                    let trimmed = sql.trim_end();
                    let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
                    sql = format!("{body}, {};", move_parts.join(", "));
                }
                if *kind == BackupKind::Log
                    && let Some(stop_utc) = req.stop_at_utc
                {
                    sql = attach_mssql_stopat_clause(&sql, stop_utc, stopat_tz_offset);
                }
                // For an ONLINE target overwrite, acquire SINGLE_USER atomically inside step 0's
                // batch so reconnecting clients cannot grab the DB before RESTORE WITH REPLACE.
                let atomic_single_user =
                    is_first && req.allow_overwrite && existing_state == TargetDbState::Online;
                if atomic_single_user
                    && let (Ok(q_db), Ok(q_lit)) =
                        (quote_ident(target_db), quote_literal(target_db))
                {
                    let inner = sql.trim_start_matches("USE [master];").trim_start();
                    sql = format!(
                        "USE [master]; IF DATABASEPROPERTYEX({q_lit}, 'Status') = 'ONLINE' ALTER DATABASE {q_db} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; {inner}"
                    );
                }
                executor.begin_restore_step(&files, idx);
                if let Err(err) = executor.execute_mssql_sql(&sql).await {
                    if atomic_single_user
                        && let (Ok(q_db), Ok(q_lit)) =
                            (quote_ident(target_db), quote_literal(target_db))
                    {
                        let _ = executor
                            .execute_mssql_sql(&format!(
                                "USE [master]; IF DATABASEPROPERTYEX({q_lit}, 'UserAccess') = 'SINGLE_USER' ALTER DATABASE {q_db} SET MULTI_USER;"
                            ))
                            .await;
                    }
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "RESTORE step {}/{} ({kind:?}) failed for '{target_db}': {err}",
                        idx + 1,
                        files.len()
                    ));
                }
                executed_steps += 1;
                if is_pitr_log
                    && !is_last
                    && matches!(
                        executor.query_mssql_db_state(target_db).await,
                        Ok(TargetDbState::Online)
                    )
                {
                    break;
                }
            }

            // When PITR `STOPAT` was requested, verify SQL Server actually reached `ONLINE`.
            // If `STOPAT` lies past the final log backup's end timestamp, SQL Server applies the
            // log but leaves the DB in `RESTORING` (Msg 4338) waiting for a later log.
            if req.stop_at_utc.is_some() {
                match executor.query_mssql_db_state(target_db).await {
                    Ok(TargetDbState::Online) => {}
                    Ok(other_state) => {
                        let q_db =
                            quote_ident(target_db).unwrap_or_else(|_| format!("[{target_db}]"));
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "PITR STOPAT target was not reached by the available log backups: database '{target_db}' remains in {other_state:?} state (SQL Server Msg 4338). Provide a later log backup covering STOPAT or bring the database online manually with `RESTORE DATABASE {q_db} WITH RECOVERY;`."
                        ));
                    }
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Failed verifying ONLINE state after PITR STOPAT restore of '{target_db}': {err}"
                        ));
                    }
                }
            }

            let (checkdb_passed, checkdb_note) = if req.run_checkdb {
                if let Some(p) = progress {
                    p.set_phase("checkdb", Some(target_db.to_string()));
                }
                match executor.run_mssql_checkdb(target_db).await {
                    Ok(rep) => (Some(rep.passed), rep.summary),
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Database '{target_db}' restored ONLINE, but DBCC CHECKDB failed: {err}"
                        ));
                    }
                }
            } else {
                (None, "DBCC CHECKDB skipped by operator".to_string())
            };

            let dur = started.elapsed().as_secs();
            let passed = checkdb_passed.unwrap_or(true);
            let covered_iso = plan.covered_until_utc.to_rfc3339();
            let dst_note = if dst_ambiguous {
                " [WARNING: STOPAT spanned a DST transition — verify offset]"
            } else {
                ""
            };
            let summary_text = format!(
                "{RESTORED_AND_CHECKED} '{source_db}' -> '{target_db}' ({executed_steps} file(s), covered until {covered_iso}, RTO {dur}s): {checkdb_note}{dst_note}",
            );
            // Only record a verified restore-test entry when DBCC CHECKDB actually ran;
            // skipping CHECKDB restores the DB without claiming verified integrity.
            if let Some(chk_ok) = checkdb_passed {
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    timeline.source_id.as_deref(),
                    // A log can reach further than the state that was checked.
                    req.stop_at_utc
                        .map_or(plan.covered_until_utc, |t| t.min(plan.covered_until_utc)),
                    dur,
                    executed_steps,
                    chk_ok,
                    &summary_text,
                );
            }
            if let Ok(cat) = catalog.lock() {
                let ev = if passed {
                    AuditEvent::success(op_id, "disaster_restore.complete", summary_text.clone())
                } else {
                    AuditEvent::failure(
                        op_id,
                        "disaster_restore.corrupt",
                        "E_CHECKDB_CORRUPTION",
                        summary_text.clone(),
                    )
                };
                let _ = cat.record_audit_event(&ev);
            }
            DisasterRestoreOutcome {
                operation_id: op_id,
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                passed,
                cancelled: false,
                files_restored: executed_steps,
                duration_secs: dur,
                covered_until_utc: Some(covered_iso),
                checkdb_passed,
                summary: summary_text.clone(),
                error: if passed { None } else { Some(summary_text) },
                target_touched: true,
            }
        }
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            let manifest = match select_postgres_restore_strategy(
                &timeline.manifests,
                req.stop_at_utc,
            ) {
                Ok(PgRestoreStrategy::LogicalDump(m)) => m,
                Ok(PgRestoreStrategy::PhysicalPitr(plan)) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "PostgreSQL '{source_db}' uses cluster-level physical pg_basebackup + WAL PITR (covered until {}, {} WAL segment(s)) and cannot be replayed into a single running database via pg_restore. Next step: Run the generated `db2worm-restore ... prepare --database {source_db}` command from Wizard 3 or /restore to build a bare-metal PGDATA recovery kit.",
                        plan.covered_until_utc.to_rfc3339(),
                        plan.wal_segments.len()
                    ));
                }
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "No eligible PostgreSQL backup found for '{source_db}' in WORM folder '{clean_subdir}': {err}"
                    ));
                }
            };
            let dump_stage_res = stage_and_decrypt_postgres_dump_with_hooks(
                backend,
                &clean_subdir,
                manifest,
                Some(&timeline.manifest_dirs),
                archiver,
                archive_password,
                &work_dir,
                &stage_hooks,
            )
            .await;
            if let Some(p) = progress {
                p.clear_transfer_progress();
            }
            let dump_path = match dump_stage_res {
                Ok((p, _)) => p,
                Err(RestoreError::Cancelled) => return make_cancelled(),
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "Failed staging PostgreSQL dump for '{source_db}': {err}"
                    ));
                }
            };
            // POINT OF NO RETURN: atomically lock out operator cancellation right before pg_restore!
            if !enter_restore_point_of_no_return(
                progress,
                "restoring_db",
                Some(target_db.to_string()),
            ) {
                return make_cancelled();
            }
            target_touched.store(true, Ordering::Relaxed);
            match executor
                .restore_and_verify_postgres(
                    target_db,
                    Path::new(&dump_path),
                    req.allow_overwrite,
                    PgRestorePurpose::Live,
                )
                .await
            {
                Ok(detail) => {
                    let dur = started.elapsed().as_secs();
                    let covered_iso = manifest.created_at_utc.to_rfc3339();
                    let summary_text = format!(
                        "Disaster Recovery restored PostgreSQL '{source_db}' -> '{target_db}' (dump {covered_iso}, RTO {dur}s): {detail}"
                    );
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        timeline.source_id.as_deref(),
                        manifest.created_at_utc,
                        dur,
                        1,
                        true,
                        &summary_text,
                    );
                    if let Ok(cat) = catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            op_id,
                            "disaster_restore.complete",
                            summary_text.clone(),
                        ));
                    }
                    DisasterRestoreOutcome {
                        operation_id: op_id,
                        source_database: source_db.to_string(),
                        target_database: target_db.to_string(),
                        passed: true,
                        cancelled: false,
                        files_restored: 1,
                        duration_secs: dur,
                        covered_until_utc: Some(covered_iso),
                        checkdb_passed: Some(true),
                        summary: summary_text,
                        error: None,
                        target_touched: true,
                    }
                }
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "PostgreSQL restore failed for '{source_db}' -> '{target_db}': {err}"
                    ));
                }
            }
        }
    };

    let _ = std::fs::remove_dir_all(&work_dir);
    outcome
}
