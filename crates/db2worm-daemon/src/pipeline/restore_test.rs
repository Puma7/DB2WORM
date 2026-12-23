use super::*;

struct DirCleanupGuard(PathBuf);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            #[cfg(windows)]
            for _ in 0..4 {
                std::thread::sleep(std::time::Duration::from_millis(150));
                if std::fs::remove_dir_all(&self.0).is_ok() {
                    break;
                }
            }
        }
    }
}

/// Automated Restore-Test runner without a live DB verifier (performs archive/chain verification only
/// and honestly reports `checkdb_passed = false, passed = false` so no false recovery proof is recorded, #4).
pub async fn execute_automated_restore_test(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    archive_password: Option<&SecretString>,
) -> Result<RestoreTestRecord, PipelineError> {
    execute_automated_restore_test_for_source(
        cfg,
        backend,
        archiver,
        catalog,
        database_name,
        None,
        archive_password,
        None,
    )
    .await
}

/// Automated Restore-Test runner with optional `LiveRestoreVerifier` (#4, #65).
pub async fn execute_automated_restore_test_with_verifier(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
) -> Result<RestoreTestRecord, PipelineError> {
    execute_automated_restore_test_for_source(
        cfg,
        backend,
        archiver,
        catalog,
        database_name,
        None,
        archive_password,
        verifier,
    )
    .await
}

/// Automated Restore-Test runner with optional `source_id` disambiguation and `LiveRestoreVerifier` (#4, #65, #95, #103).
#[allow(clippy::too_many_arguments)]
pub async fn execute_automated_restore_test_for_source(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
) -> Result<RestoreTestRecord, PipelineError> {
    execute_automated_restore_test_with_timelines(
        cfg,
        backend,
        Some(archiver),
        catalog,
        database_name,
        source_id,
        archive_password,
        verifier,
        None,
    )
    .await
}

/// Estimates peak local free disk space required in the restore-test work directory BEFORE
/// downloading archives from WORM storage by reusing `db2worm_restore::estimate_required_extract_bytes`
/// (`sum(max(original, archive)) + max(archive)`) plus `reserve_gb * GiB`.
#[must_use]
pub fn estimate_restore_test_local_work_bytes(
    manifests: &[&BackupManifest],
    reserve_gb: u64,
) -> u64 {
    db2worm_restore::estimate_required_extract_bytes(manifests)
        .saturating_add(reserve_gb.saturating_mul(db2worm_core::GIB))
}

fn ensure_restore_test_local_disk_space(
    work_dir: &Path,
    manifests: &[&BackupManifest],
    reserve_gb: u64,
) -> Result<(), PipelineError> {
    let required = estimate_restore_test_local_work_bytes(manifests, reserve_gb);
    match check_available_space(work_dir, required) {
        Ok(_) => Ok(()),
        Err(db2worm_core::CoreError::InsufficientDiskSpace {
            mount,
            available_bytes,
            required_bytes,
        }) => Err(PipelineError::InsufficientStagingDisk {
            mount,
            available: available_bytes,
            required: required_bytes,
        }),
        Err(err) => Err(PipelineError::Core(err)),
    }
}

/// Automated Restore-Test runner supporting optional pre-scanned timelines (single NAS scan per batch, #126),
/// optional 7-Zip (`ArchiveFormat::None` raw `.bak`/`.trn`/`.dump`, #115), bounded verification DB names (#114),
/// and strict `source_id` scoping (#114).
#[allow(clippy::too_many_arguments)]
pub async fn execute_automated_restore_test_with_timelines(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
    pre_scanned_timelines: Option<&[ReconstructedDbTimeline]>,
) -> Result<RestoreTestRecord, PipelineError> {
    execute_automated_restore_test_with_timelines_and_progress(
        cfg,
        backend,
        archiver,
        catalog,
        database_name,
        source_id,
        archive_password,
        verifier,
        pre_scanned_timelines,
        None,
    )
    .await
}

/// Same as [`execute_automated_restore_test_with_timelines`], with live phase/PID/staging
/// reporting and race-free Point-of-No-Return cooperative cancellation: operator cancellation
/// aborts immediately and deletes temporary files during reconstruction, download, SHA-256
/// verification, and 7-Zip extraction, while protecting the live SQL `RESTORE` / `CHECKDB` step.
#[allow(clippy::too_many_arguments)]
pub async fn execute_automated_restore_test_with_timelines_and_progress(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    verifier: Option<&dyn LiveRestoreVerifier>,
    pre_scanned_timelines: Option<&[ReconstructedDbTimeline]>,
    progress: Option<&crate::JobProgressHandle>,
) -> Result<RestoreTestRecord, PipelineError> {
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return Err(PipelineError::Cancelled);
    }
    // The history links its entries to the run by this ID.
    let op_id = progress.map_or_else(OperationId::new, crate::JobProgressHandle::operation_id);
    // A run can test several databases, and each has a row of its own under a unique ID.
    let test_id = if progress.is_some() {
        OperationId::new()
    } else {
        op_id
    };
    let started = Instant::now();
    let work_parent = verifier
        .map(|v| v.staging_work_parent(&cfg.data_dir))
        .unwrap_or_else(|| cfg.data_dir.join("restore_tests"));
    if let Some(v) = verifier {
        v.prepare_work_parent(&work_parent, &cfg.data_dir).await;
    }
    let work_dir = work_parent.join(format!("_restore_test_{test_id}"));
    let _cleanup_guard = DirCleanupGuard(work_dir.clone());
    struct RestoreProgressGuard<'a>(Option<&'a crate::JobProgressHandle>);
    impl Drop for RestoreProgressGuard<'_> {
        fn drop(&mut self) {
            if let Some(p) = self.0 {
                p.set_active_pid(None);
                p.set_staging_dir(None);
                p.set_protected_phase(None);
            }
        }
    }
    let _progress_guard = RestoreProgressGuard(progress);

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
        warn!(operation_id = %op_id, db = database_name, "{msg}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "restore_test.lzlab_repaired",
                msg.to_string(),
            ));
        }
    };
    let dl_progress_cb = progress.map(|p| {
        let handle = p.clone();
        Arc::new(move |ev: db2worm_storage::TransferProgress| {
            handle.update_transfer_progress(ev.direction, ev.bytes_done, ev.total_bytes);
        }) as TransferProgressCallback
    });

    let run_res: Result<RestoreTestRecord, PipelineError> = async {
        check_network_gate(cfg).await?;
        if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
            return Err(PipelineError::Cancelled);
        }
        let restore_lzlab = crate::config::resolve_verified_lzlab_for_restore(cfg)
            .await
            .map_err(PipelineError::Producer)?;
        let previous_passwords = crate::secrets::previous_archive_passwords(&cfg.data_dir);
        let stage_hooks = RestoreStageHooks {
            cancel_flag: progress.map(|p| p.cancel_handle().cancel_flag()),
            cancel_notify: progress.map(|p| p.cancel_handle().cancel_notify()),
            on_pid: progress.map(|_| &on_pid_cb as RestorePidCallback<'_>),
            on_phase: progress.map(|_| &on_phase_cb as RestorePhaseCallback<'_>),
            lzlab: restore_lzlab.as_ref(),
            on_warning: Some(&on_warn_cb as RestoreWarningCallback<'_>),
            transfer_progress: dl_progress_cb,
            disk_floor_bytes: cfg
                .server
                .min_free_disk_gb
                .saturating_mul(db2worm_core::GIB),
            previous_passwords: &previous_passwords,
        };
        let owned_timelines: Vec<ReconstructedDbTimeline>;
        let timelines: &[ReconstructedDbTimeline] = match pre_scanned_timelines {
            Some(pre) => pre,
            None => {
                if let Some(p) = progress {
                    p.set_phase("reconstructing", Some(database_name.to_string()));
                }
                let report = if let Some(p) = progress {
                    tokio::select! {
                        biased;
                        () = p.wait_cancelled_while_unprotected() => return Err(PipelineError::Cancelled),
                        res = db2worm_restore::reconstruct_all_timelines_with_diagnostics(backend, &cfg.storage.subdir) => res?,
                    }
                } else {
                    db2worm_restore::reconstruct_all_timelines_with_diagnostics(
                        backend,
                        &cfg.storage.subdir,
                    )
                    .await?
                };
                if let Some(storage_err) = report.diagnostics.iter().find(|d| d.is_storage_error) {
                    return Err(PipelineError::Producer(format!(
                        "Transient/fatal WORM read error while scanning '{}': {} ({}); refusing restore test to avoid incomplete chain",
                        cfg.storage.subdir, storage_err.rel_path, storage_err.reason
                    )));
                }
                owned_timelines = report.timelines;
                &owned_timelines
            }
        };
        if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
            return Err(PipelineError::Cancelled);
        }
        let clean_source = source_id.map(str::trim).filter(|s| !s.is_empty());
        let timeline = timelines
            .iter()
            .find(|t| {
                t.database_name.eq_ignore_ascii_case(database_name)
                    && match clean_source {
                        Some(sid) => t
                            .source_id
                            .as_deref()
                            .is_some_and(|ts| ts.eq_ignore_ascii_case(sid)),
                        None => true,
                    }
            })
            // Legacy fallback ONLY when source_id is explicitly present on config AND timeline has NO source_id (pre-v1 manifests);
            // NEVER cross-match a different server's explicit `source_id`!
            .or_else(|| {
                clean_source.and_then(|_| {
                    timelines.iter().find(|t| {
                        t.database_name.eq_ignore_ascii_case(database_name)
                            && t.source_id.as_deref().is_none_or(|s| s.trim().is_empty())
                    })
                })
            })
            .cloned()
            .ok_or_else(|| {
                PipelineError::Restore(RestoreError::NoManifestsFound(database_name.to_string()))
            })?;

        std::fs::create_dir_all(&work_dir)?;
        if let Some(p) = progress {
            p.set_staging_dir(Some(work_dir.clone()));
        }
        let is_pg = timeline.engine == DatabaseEngine::PostgreSql;

        if is_pg {
            match select_postgres_restore_strategy(&timeline.manifests, None)? {
                PgRestoreStrategy::PhysicalPitr(plan) => {
                    let history_manifests =
                        select_pg_timeline_history_manifests(&timeline.manifests, plan.base_backup.system_identifier);
                    let mut selected_manifests: Vec<&BackupManifest> = timeline
                        .manifests
                        .iter()
                        .filter(|m| {
                            m.archive_file_name == plan.base_backup.path
                                || plan
                                    .wal_segments
                                    .iter()
                                    .any(|w| w.path == m.archive_file_name)
                        })
                        .collect();
                    for (_, hm) in &history_manifests {
                        selected_manifests.push(*hm);
                    }
                    ensure_restore_test_local_disk_space(
                        &work_dir,
                        &selected_manifests,
                        cfg.server.min_free_disk_gb,
                    )?;
                    let kit = match stage_and_decrypt_postgres_pitr_chain_with_hooks(
                        backend,
                        &cfg.storage.subdir,
                        &timeline.manifests,
                        Some(&timeline.manifest_dirs),
                        &plan,
                        archiver,
                        archive_password,
                        &work_dir,
                        &stage_hooks,
                    )
                    .await
                    {
                        Ok(k) => k,
                        Err(RestoreError::Cancelled) => return Err(PipelineError::Cancelled),
                        Err(err) => return Err(PipelineError::Restore(err)),
                    };
                    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                        return Err(PipelineError::Cancelled);
                    }
                    let base_size = std::fs::metadata(&kit.base_tar_path)?.len();
                    if base_size == 0
                        || !Path::new(&kit.recovery_signal_path).is_file()
                        || !Path::new(&kit.auto_conf_path).is_file()
                    {
                        return Err(PipelineError::Producer(format!(
                            "Staged PostgreSQL physical PITR kit for '{}' is incomplete (base.tar={base_size} B)",
                            timeline.database_name
                        )));
                    }
                    let _script = generate_postgres_pitr_restore_script(
                        &kit.base_tar_path,
                        &kit.wal_archive_dir,
                        plan.base_backup.timeline_id,
                        plan.target_utc,
                        &kit.tablespace_tars,
                        cfg!(windows),
                    )?;
                    let files_restored = 1 + kit.wal_files_staged + kit.history_files_staged;
                    let duration_secs = started.elapsed().as_secs();
                    Ok(RestoreTestRecord {
                        source_id: timeline.source_id.clone(),
                        operation_id: test_id,
                        database_name: timeline.database_name.clone(),
                        tested_at_utc: Utc::now(),
                        target_point_in_time_utc: plan.covered_until_utc,
                        duration_secs,
                        files_restored,
                        checkdb_passed: false,
                        passed: false,
                        summary: format!(
                            "Archive verified & decrypted PostgreSQL physical PITR kit ({files_restored} file(s): base.tar, {} WAL segment(s), {} history file(s), {} tablespace(s)) in {duration_secs}s; offline cluster PGDATA replay not executed automatically",
                            kit.wal_files_staged,
                            kit.history_files_staged,
                            kit.tablespace_tars.len(),
                        ),
                    })
                }
                PgRestoreStrategy::LogicalDump(manifest) => {
                    ensure_restore_test_local_disk_space(
                        &work_dir,
                        &[manifest],
                        cfg.server.min_free_disk_gb,
                    )?;
                    let (dump_path, globals_path) = match stage_and_decrypt_postgres_dump_with_hooks(
                        backend,
                        &cfg.storage.subdir,
                        manifest,
                        Some(&timeline.manifest_dirs),
                        archiver,
                        archive_password,
                        &work_dir,
                        &stage_hooks,
                    )
                    .await
                    {
                        Ok(pair) => pair,
                        Err(RestoreError::Cancelled) => return Err(PipelineError::Cancelled),
                        Err(err) => return Err(PipelineError::Restore(err)),
                    };
                    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                        return Err(PipelineError::Cancelled);
                    }
                    let test_db = crate::standby::build_safe_verification_db_name(
                        &manifest.database_name,
                        DatabaseEngine::PostgreSql,
                        "_RestoreTest",
                    );
                    let _script = generate_postgres_restore_script(
                        &test_db,
                        false,
                        &dump_path,
                        globals_path.as_deref(),
                    )?;
                    // Validate PostgreSQL Custom-format 5-byte magic header (`PGDMP`) without reading full dump into RAM (#4, #95).
                    let mut magic = [0u8; 5];
                    {
                        use std::io::Read;
                        let mut f = std::fs::File::open(&dump_path)?;
                        f.read_exact(&mut magic).map_err(|err| {
                            PipelineError::Producer(format!(
                                "Extracted PostgreSQL payload '{}' is too short or unreadable for PGDMP header check: {err}",
                                dump_path
                            ))
                        })?;
                    }
                    if &magic != b"PGDMP" {
                        return Err(PipelineError::Producer(format!(
                            "Extracted PostgreSQL payload '{}' lacks valid PGDMP custom-format header",
                            dump_path
                        )));
                    }
                    let files_restored = if globals_path.is_some() { 2 } else { 1 };
                    let (passed, checkdb_passed, summary) = if let Some(live) = verifier {
                        // POINT OF NO RETURN: atomically lock out cancellation before pg_restore touches the DB!
                        if let Some(p) = progress {
                            if !p.try_enter_protected_phase(
                                crate::ProtectedCancelPhase::RestoreCommitting,
                            ) {
                                return Err(PipelineError::Cancelled);
                            }
                            p.clear_transfer_progress();
                            p.set_phase("restoring_db", Some(test_db.clone()));
                        }
                        let live_detail = live
                            .verify_postgres_restore(&test_db, &dump_path, globals_path.as_deref())
                            .await?;
                        let duration_secs = started.elapsed().as_secs();
                        (
                            true,
                            true,
                            format!(
                                "Live PostgreSQL restore verified{} for '{}' in {}s: {live_detail}",
                                if globals_path.is_some() {
                                    " (+ globals.sql)"
                                } else {
                                    ""
                                },
                                test_db,
                                duration_secs
                            ),
                        )
                    } else {
                        let duration_secs = started.elapsed().as_secs();
                        (
                            false,
                            false,
                            format!(
                                "Archive verified & decrypted ({files_restored} file(s){}) in {}s; live PostgreSQL restore NOT executed (no restore verifier configured)",
                                if globals_path.is_some() {
                                    ", globals.sql"
                                } else {
                                    ""
                                },
                                duration_secs
                            ),
                        )
                    };
                    let duration_secs = started.elapsed().as_secs();
                    Ok(RestoreTestRecord {
                        source_id: timeline.source_id.clone(),
                        operation_id: test_id,
                        database_name: manifest.database_name.clone(),
                        tested_at_utc: Utc::now(),
                        target_point_in_time_utc: manifest.created_at_utc,
                        duration_secs,
                        files_restored,
                        checkdb_passed,
                        passed,
                        summary,
                    })
                }
            }
        } else {
            let plan = build_mssql_plan_from_manifests(&timeline.manifests, None)?;
            let plan_manifests: Vec<&BackupManifest> = plan
                .steps
                .iter()
                .filter_map(|step| {
                    timeline
                        .manifests
                        .iter()
                        .find(|m| m.archive_file_name == step.file_path)
                })
                .collect();
            ensure_restore_test_local_disk_space(
                &work_dir,
                &plan_manifests,
                cfg.server.min_free_disk_gb,
            )?;
            let extracted = match stage_and_decrypt_chain_with_hooks(
                backend,
                &cfg.storage.subdir,
                &timeline.manifests,
                Some(&timeline.manifest_dirs),
                &plan,
                archiver,
                archive_password,
                &work_dir,
                &stage_hooks,
            )
            .await
            {
                Ok(files) => files,
                Err(RestoreError::Cancelled) => return Err(PipelineError::Cancelled),
                Err(err) => return Err(PipelineError::Restore(err)),
            };
            if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                return Err(PipelineError::Cancelled);
            }

            let test_db = crate::standby::build_safe_verification_db_name(
                &plan.database_name,
                DatabaseEngine::MsSql,
                "_RestoreTest",
            );
            let first_full = plan.steps.first();
            let sql = generate_mssql_restore_script_with_options(
                &test_db,
                &extracted,
                &MsSqlRestoreScriptOptions {
                    allow_overwrite: false,
                    stop_at_utc: None,
                    server_utc_offset_minutes: plan
                        .steps
                        .last()
                        .and_then(|s| s.server_utc_offset_minutes)
                        .or_else(|| first_full.and_then(|s| s.server_utc_offset_minutes)),
                    logical_files: first_full
                        .map(|s| s.logical_files.as_slice())
                        .unwrap_or(&[]),
                    relocate_data_dir: None,
                    use_checksum: plan
                        .steps
                        .iter()
                        .all(|s| s.has_backup_checksums.unwrap_or(true)),
                    ..Default::default()
                },
            )?;
            let (passed, checkdb_passed, summary) = if let Some(live) = verifier {
                // POINT OF NO RETURN: atomically lock out cancellation before SQL Server RESTORE / CHECKDB!
                if let Some(p) = progress {
                    if !p.try_enter_protected_phase(crate::ProtectedCancelPhase::RestoreCommitting)
                    {
                        return Err(PipelineError::Cancelled);
                    }
                    p.clear_transfer_progress();
                    p.set_phase("restoring_db", Some(test_db.clone()));
                }
                let live_detail = live
                    .verify_mssql_restore(&test_db, &extracted, &sql)
                    .await?;
                let duration_secs = started.elapsed().as_secs();
                (
                    true,
                    true,
                    format!(
                        "Live MS SQL restore & DBCC CHECKDB passed ({} archive(s)) for '{}' in {}s: {live_detail}",
                        extracted.len(),
                        test_db,
                        duration_secs
                    ),
                )
            } else {
                let duration_secs = started.elapsed().as_secs();
                (
                    false,
                    false,
                    format!(
                        "Archive verified & decrypted ({} archive(s)) in {}s; live MS SQL restore & DBCC CHECKDB NOT executed (no restore verifier configured)",
                        extracted.len(),
                        duration_secs
                    ),
                )
            };
            let duration_secs = started.elapsed().as_secs();
            Ok(RestoreTestRecord {
                source_id: timeline.source_id.clone(),
                operation_id: test_id,
                database_name: plan.database_name.clone(),
                tested_at_utc: Utc::now(),
                target_point_in_time_utc: plan.covered_until_utc,
                duration_secs,
                files_restored: extracted.len(),
                checkdb_passed,
                passed,
                summary,
            })
        }
    }
    .await;

    match run_res {
        Ok(rec) => {
            let cat = catalog
                .lock()
                .map_err(|_| PipelineError::Producer("Catalog mutex poisoned".to_string()))?;
            cat.record_restore_test(&rec)?;
            if rec.passed {
                cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_test.complete",
                    rec.summary.clone(),
                ))?;
            } else {
                cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_test.archive_only",
                    rec.summary.clone(),
                ))?;
            }
            Ok(rec)
        }
        Err(PipelineError::Cancelled) => {
            // Operator intentionally cancelled before the DB restore Point of No Return:
            // do NOT pollute restore_test history with a fake failure record.
            Err(PipelineError::Cancelled)
        }
        Err(err) => {
            // Always persist failed restore test attempts so older passing records cannot mask failures (#4)!
            if let Ok(cat) = catalog.lock() {
                let failed_rec = RestoreTestRecord {
                    source_id: source_id.map(str::to_string),
                    operation_id: test_id,
                    database_name: database_name.to_string(),
                    tested_at_utc: Utc::now(),
                    target_point_in_time_utc: Utc::now(),
                    duration_secs: started.elapsed().as_secs(),
                    files_restored: 0,
                    checkdb_passed: false,
                    passed: false,
                    summary: format!("Restore test failed: {err}"),
                };
                let _ = cat.record_restore_test(&failed_rec);
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "restore_test.failed",
                    "E_RESTORE_TEST",
                    failed_rec.summary,
                ));
            }
            Err(err)
        }
    }
}
