use super::*;
use crate::run_profile::{
    PHASE_LOCAL_COPY, PHASE_UPLOADING, PHASE_VERIFYING_REMOTE, UPLOAD_PHASES,
};

/// Optional RAII guard that removes a staging directory on error ONLY while armed and no
/// irreplaceable regular `LOG` commit hook has fired. Sharing `committed` via `Arc<AtomicBool>`
/// ensures even a panic or async cancellation after `BACKUP LOG` never deletes the `.trn` (#13, #20).
pub(super) struct ConditionalStagingGuard {
    dir: PathBuf,
    armed: bool,
    committed: Arc<AtomicBool>,
    /// The database server is writing. Whoever drops the guard now does not know the result.
    is_producing: bool,
}

impl ConditionalStagingGuard {
    pub(super) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            armed: true,
            committed: Arc::new(AtomicBool::new(false)),
            is_producing: false,
        }
    }

    pub(super) fn set_producing(&mut self, is_producing: bool) {
        self.is_producing = is_producing;
    }

    pub(super) fn committed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.committed)
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ConditionalStagingGuard {
    fn drop(&mut self) {
        if !self.armed {
            // A preserved directory waits for its upload. A packer that was killed leaves large
            // temporary files there.
            db2worm_archiver::remove_pack_temp_files(&self.dir);
        }
        if self.armed
            && !self.committed.load(Ordering::Acquire)
            && !(self.is_producing && !is_safe_orphaned_non_log_staging_dir(&self.dir))
            && std::fs::remove_dir_all(&self.dir).is_err()
        {
            // On Windows, a freshly-killed 7-Zip or aborted SQL Server session may hold a
            // brief file handle for a few hundred ms; retry briefly so FULL staging cleans up.
            #[cfg(windows)]
            for _ in 0..4 {
                std::thread::sleep(std::time::Duration::from_millis(150));
                if std::fs::remove_dir_all(&self.dir).is_ok() {
                    break;
                }
            }
        }
    }
}

/// Per-job pipeline overrides threaded from `BackupJobConfig` (#89).
#[derive(Debug, Clone)]
pub struct PipelineExecutionOptions {
    pub operation_id: Option<OperationId>,
    pub staging_root_override: Option<PathBuf>,
    pub archive_format: ArchiveFormat,
    pub filename_template: Option<String>,
    pub job_id_slug: Option<String>,
    pub host_label: Option<String>,
    pub subfolder_per_database: bool,
    /// Second copy in a folder of this server, written beside the upload.
    pub local_copy: Option<LocalCopyTarget>,
    /// Skip redundant per-DB `check_network_gate` / `replay_pending_uploads` when already verified by caller batch.
    pub preflight_already_verified: bool,
    /// Optional live coordinator handle for phase/PID/staging progress and cooperative cancellation.
    pub progress: Option<crate::JobProgressHandle>,
    /// LZLab compression profile (`compact`/`lean`/`ratio`) when `archive_format = LzLab`.
    pub lzlab_profile: LzLabProfile,
    /// LZLab codec preset (`zstd`/`zstd_fast1`/`lz4`) when `archive_format = LzLab`.
    pub lzlab_codec: LzLabCodec,
    /// LZLab Zstandard compression level (`1..=19`, default `2`) when `archive_format = LzLab`.
    pub lzlab_zstd_level: u8,
    /// Optional LZLab parity group size `K` (`8`/`16`/`32`/`64`) generating `.lzf` or `.lzr` sidecar.
    pub recovery_parity_k: Option<u8>,
    /// Optional pre-resolved LZLab adapter.
    pub lzlab: Option<LzLabArchiver>,
    /// Explicit operator override bypassing the stuck-`.part` circuit breaker for one run (#59).
    pub override_stuck_part_breaker: bool,
    /// Optional observed network data-plane path label (e.g. `Direct (203.0.113.25:41641)` or
    /// `DERP Relay (fra)`) recorded into `backup.complete` audit logs for instant diagnostics.
    pub network_path_label: Option<String>,
    /// Old backups are only removed if the newest regular FULL is not older than this.
    pub full_max_age_hours: i64,
    /// Opened when a FULL or DIFF starts its own backup, so that LOG backups go on beside it.
    pub log_gate: Option<crate::lanes::LogGate>,
    /// This is a LOG backup beside a FULL or DIFF of the same database, whose files are off limits.
    pub is_beside_data_backup: bool,
}

impl Default for PipelineExecutionOptions {
    fn default() -> Self {
        Self {
            operation_id: None,
            staging_root_override: None,
            archive_format: ArchiveFormat::SevenZip,
            filename_template: None,
            job_id_slug: None,
            host_label: None,
            subfolder_per_database: true,
            local_copy: None,
            preflight_already_verified: false,
            progress: None,
            lzlab_profile: LzLabProfile::Compact,
            lzlab_codec: LzLabCodec::Zstd,
            lzlab_zstd_level: LZLAB_DEFAULT_ZSTD_LEVEL,
            recovery_parity_k: None,
            lzlab: None,
            override_stuck_part_breaker: false,
            network_path_label: None,
            full_max_age_hours: db2worm_catalog::DEFAULT_FRESH_FULL_MAX_HOURS,
            log_gate: None,
            is_beside_data_backup: false,
        }
    }
}

/// Runs the complete end-to-end DB2WORM backup pipeline:
/// Network Gate -> Dynamic DiskGuard -> DB Backup -> Hash-Verified 7-Zip/ZIP (or Raw) ->
/// Atomic WORM Upload (+ Second Local Copy beside it) -> Dual-Check Staging Cleanup -> SQLite Catalog -> Retention.
#[allow(clippy::too_many_arguments)]
pub async fn execute_backup_pipeline(
    cfg: &DaemonConfig,
    producer: &dyn BackupProducer,
    archiver: &SevenZipArchiver,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    backup_kind: BackupKind,
    copy_only: bool,
    estimated_db_bytes: u64,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    disk_guard: &DiskGuardConfig,
) -> Result<BackupJobOutcome, PipelineError> {
    execute_backup_pipeline_with_options(
        cfg,
        producer,
        Some(archiver),
        backend,
        catalog,
        database_name,
        backup_kind,
        copy_only,
        estimated_db_bytes,
        archive_password,
        observed_worm_level,
        disk_guard,
        &PipelineExecutionOptions::default(),
    )
    .await
}

/// Full-featured pipeline entrypoint supporting per-job staging, archive format (`7z` / `zip` / `none`),
/// filename templates, secondary local backup copies, and batch preflight deduplication (#89).
#[allow(clippy::too_many_arguments)]
pub async fn execute_backup_pipeline_with_options(
    cfg: &DaemonConfig,
    producer: &dyn BackupProducer,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    backup_kind: BackupKind,
    copy_only: bool,
    estimated_db_bytes: u64,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    disk_guard: &DiskGuardConfig,
    opts: &PipelineExecutionOptions,
) -> Result<BackupJobOutcome, PipelineError> {
    let op_id = opts.operation_id.unwrap_or_default();
    if opts
        .progress
        .as_ref()
        .is_some_and(crate::JobProgressHandle::is_cancelled)
    {
        return Err(PipelineError::Cancelled);
    }

    // 1. Network Pre-Flight Gate (TailscaleStrict or OfflineLan)
    if !opts.preflight_already_verified {
        let report = check_network_gate(cfg).await?;
        if let (Some(p), Some(mode)) = (&opts.progress, &report.target_link_mode) {
            p.set_network_path(Some(mode.summary_label()), mode.is_relayed());
        }
    }

    // 1b. Fail-closed encryption & LZLab gates BEFORE touching database or staging disk (#58, #89)
    if cfg.encrypt_archives {
        if opts.archive_format == ArchiveFormat::None {
            return Err(PipelineError::UnencryptedArchiveRejected);
        }
        if archive_password.is_none_or(|p| p.expose().trim().is_empty()) {
            return Err(PipelineError::MissingArchivePassword);
        }
    }
    validate_lzlab_job_settings_with_codec(
        opts.archive_format == ArchiveFormat::LzLab,
        opts.lzlab_profile,
        opts.lzlab_codec,
        opts.lzlab_zstd_level,
        opts.recovery_parity_k,
    )
    .map_err(PipelineError::Producer)?;
    let active_lzlab: Option<LzLabArchiver> =
        if opts.archive_format == ArchiveFormat::LzLab || opts.recovery_parity_k.is_some() {
            let lz = match opts.lzlab.clone() {
                Some(lz) => lz,
                None => resolve_lzlab_archiver(cfg, None, true)
                    .map_err(PipelineError::Producer)?
                    .ok_or_else(|| PipelineError::Producer(LZLAB_MISSING.to_string()))?,
            };
            ensure_lzlab_self_tested(&cfg.data_dir, &lz)
                .await
                .map_err(PipelineError::Producer)?;
            Some(lz)
        } else {
            None
        };

    // 1c. Before taking a new non-copy-only backup (LOG, DIFF, or FULL), replay any previously
    // interrupted committed LOG or regular MS SQL FULL base for this DB so LSN and differential
    // chains remain intact (#20, #115). For `BackupKind::Log`, drain pending LOG segments
    // fail-closed first; if a pending FULL hits `CircuitBreakerTripped`, warn and STILL proceed
    // with the LOG backup so SQL Server's `.ldf` transaction log is never starved!
    let adopted = if copy_only {
        0
    } else {
        adopt_leftovers(
            cfg,
            producer,
            catalog,
            database_name,
            backup_kind,
            opts,
            active_lzlab.as_ref(),
        )
        .await?
    };
    let mut missed_copies = Vec::new();
    // Another server may have a database of the same name, with a backup of its own under way.
    let own_source_id = producer
        .source_identity(database_name)
        .map(|(_, source_id)| source_id);
    // With a copy folder the new backup is worth taking during an outage; the older file stays in
    // the journal and is uploaded first once the storage is back.
    let is_bridged_outage = |err: &PipelineError| {
        opts.preflight_already_verified
            && opts
                .local_copy
                .as_ref()
                .is_some_and(|t| t.takes(backup_kind))
            && err.is_storage_failure()
    };
    if (!opts.preflight_already_verified || adopted > 0) && !copy_only {
        if backup_kind == BackupKind::Log {
            let replayed_logs = replay_pending_uploads_filtered(
                cfg,
                archiver,
                backend,
                catalog,
                Some(database_name),
                own_source_id.as_deref(),
                archive_password,
                observed_worm_level,
                Some(disk_guard),
                opts.progress.as_ref(),
                opts.override_stuck_part_breaker,
                PendingReplayKindFilter::LogOnly,
                &mut missed_copies,
            )
            .await;
            match replayed_logs {
                Err(err) if is_bridged_outage(&err) => {
                    warn!(operation_id = %op_id, db = database_name, error = %err, "Could not upload an earlier LOG backup yet; the new one still goes to the copy folder");
                }
                other => {
                    other?;
                }
            }
            if !opts.is_beside_data_backup
                && let Err(err) = replay_pending_uploads_filtered(
                    cfg,
                    archiver,
                    backend,
                    catalog,
                    Some(database_name),
                    own_source_id.as_deref(),
                    archive_password,
                    observed_worm_level,
                    Some(disk_guard),
                    opts.progress.as_ref(),
                    opts.override_stuck_part_breaker,
                    PendingReplayKindFilter::NonLogOnly,
                    &mut missed_copies,
                )
                .await
            {
                if matches!(
                    err,
                    PipelineError::Storage(StorageError::CircuitBreakerTripped { .. })
                ) {
                    warn!(
                        operation_id = %op_id,
                        db = database_name,
                        error = %err,
                        "Pending non-LOG upload hit stuck-.part circuit breaker; proceeding with LOG backup so transaction-log truncation is not starved"
                    );
                } else if !is_bridged_outage(&err) {
                    return Err(err);
                }
            }
        } else {
            let replayed = replay_pending_uploads_with_options(
                cfg,
                archiver,
                backend,
                catalog,
                Some(database_name),
                own_source_id.as_deref(),
                archive_password,
                observed_worm_level,
                Some(disk_guard),
                opts.progress.as_ref(),
                opts.override_stuck_part_breaker,
                &mut missed_copies,
            )
            .await;
            match replayed {
                // The caller has already uploaded everything it could. A new FULL restarts the
                // chain, so a file found just now must not hold it up; it stays in the journal.
                Err(err)
                    if (opts.preflight_already_verified && backup_kind == BackupKind::Full)
                        || is_bridged_outage(&err) =>
                {
                    warn!(operation_id = %op_id, db = database_name, error = %err, "Could not upload an earlier backup yet; the new backup still runs");
                }
                other => {
                    other?;
                }
            }
        }
    }

    // From here on this run only touches its own files. Neither does a LOG backup touch them.
    if backup_kind != BackupKind::Log
        && let Some(ref gate) = opts.log_gate
    {
        gate.open();
    }

    // 2. Dynamic DiskGuard check on an isolated per-DB staging directory (never shared across DBs in a batch, #89, #114)
    let backup_id = BackupId::new();
    let staging_base = opts
        .staging_root_override
        .clone()
        .unwrap_or_else(|| cfg.data_dir.join("staging"));
    let staging_dir = staging_base.join(format!(
        "{op_id}_{}_{backup_id}",
        sanitize_identifier(database_name)
    ));
    std::fs::create_dir_all(&staging_dir)?;
    let mut staging_guard = ConditionalStagingGuard::new(staging_dir.clone());
    // Write deterministic tier marker BEFORE producing files so startup cleanup can safely
    // remove orphaned FULL/DIFF/COPY_ONLY directories while always preserving irreplaceable LOGs.
    let identity = producer.source_identity(database_name);
    let marker_payload = StagingMarker {
        backup_kind,
        copy_only,
        operation_id: op_id,
        created_at_utc: Utc::now(),
        engine: identity.as_ref().map(|(engine, _)| *engine),
        owner: identity.map(|(_, source_id)| StagingOwner {
            database_name: database_name.to_string(),
            source_id,
        }),
    };
    if let Ok(json) = serde_json::to_string(&marker_payload) {
        let _ = std::fs::write(staging_dir.join(STAGING_MARKER_FILE), json);
    }

    struct ProgressScopeGuard(Option<crate::JobProgressHandle>);
    impl Drop for ProgressScopeGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                p.set_active_pid(None);
                p.set_staging_dir(None);
                p.clear_transfer_progress();
                p.set_protected_phase(None);
            }
        }
    }
    let _progress_guard = ProgressScopeGuard(opts.progress.clone());
    if let Some(ref p) = opts.progress {
        p.set_staging_dir(Some(staging_dir.clone()));
    }

    let required = required_staging_bytes(estimated_db_bytes, backup_kind, disk_guard);
    let disk = match check_available_space(&staging_dir, required) {
        Ok(d) => d,
        Err(db2worm_core::CoreError::InsufficientDiskSpace {
            mount,
            available_bytes,
            required_bytes,
        }) => {
            return Err(PipelineError::InsufficientStagingDisk {
                mount,
                available: available_bytes,
                required: required_bytes,
            });
        }
        Err(err) => {
            return Err(PipelineError::Core(err));
        }
    };

    // 3. Native Database Backup (if native BACKUP fails before commit, `staging_guard` cleans up
    //    partial `.bak`/`.trn`; once a non-copy-only `BACKUP LOG` commits, `committed_flag` disarms
    //    cleanup immediately — even on subsequent VERIFYONLY/metadata errors, cancellation, or panic, #13).
    let committed_flag = staging_guard.committed_flag();
    let committed_log_path: Mutex<Option<PathBuf>> = Mutex::new(None);
    let on_irreplaceable_log_committed = |native_path: PathBuf| {
        committed_flag.store(true, Ordering::Release);
        if let Ok(mut slot) = committed_log_path.lock() {
            *slot = Some(native_path);
        }
    };
    let requested_irreplaceable_log = backup_kind == BackupKind::Log && !copy_only;
    if let Some(ref p) = opts.progress {
        if p.is_cancelled() {
            return Err(PipelineError::Cancelled);
        }
        if requested_irreplaceable_log {
            p.set_irreplaceable_log_active(true);
        }
        p.set_encrypted(cfg.encrypt_archives);
        p.set_phase(
            producer.phase(),
            Some(format!("{database_name} ({})", backup_kind.as_str())),
        );
    }
    let produce_fut = producer.produce_backup_with_commit_hook(
        database_name,
        backup_kind,
        copy_only,
        &staging_dir,
        &on_irreplaceable_log_committed,
    );
    staging_guard.set_producing(true);
    let produce_result = if let Some(ref p) = opts.progress
        && !requested_irreplaceable_log
    {
        tokio::select! {
            biased;
            () = p.wait_cancelled_while_unprotected() => Err(PipelineError::Cancelled),
            res = produce_fut => res,
        }
    } else {
        produce_fut.await
    };
    // After a cancellation nobody knows whether SQL Server had just finished the FULL. The guard then
    // keeps it, and the next run looks into the file.
    staging_guard.set_producing(matches!(produce_result, Err(PipelineError::Cancelled)));
    let produced = match produce_result {
        Ok(p) => p,
        Err(err) => {
            if committed_flag.load(Ordering::Acquire) {
                staging_guard.disarm();
                let preserved_path = committed_log_path.lock().ok().and_then(|s| s.clone());
                let is_full_base = preserved_path
                    .as_deref()
                    .and_then(|p| p.extension())
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("bak"))
                    || (backup_kind == BackupKind::Full && !copy_only);
                let note_path = preserved_path
                    .as_deref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| staging_dir.display().to_string());
                let (marker_name, audit_action, audit_code, note_body) = if is_full_base {
                    (
                        "ATTENTION_REQUIRED_FULL_BASE_COMMITTED.txt",
                        "backup.full_base_preserved_after_post_backup_failure",
                        "FULL_BASE_PRESERVED",
                        format!(
                            "DB2WORM preserved this staging directory because a regular BACKUP DATABASE (FULL) completed before a later step failed.\n\
                             Database: {database_name}\n\
                             Native file: {note_path}\n\
                             Operation ID: {op_id}\n\
                             Backup ID: {backup_id}\n\
                             Error: {err}\n\
                             Next step: none if the file is complete. The next backup of this database uploads it, or a new FULL replaces and removes it. Do not delete it before that: later DIFF backups build on it.\n"
                        ),
                    )
                } else {
                    (
                        "ATTENTION_REQUIRED_LOG_COMMITTED.txt",
                        "backup.log_preserved_after_post_backup_failure",
                        "LOG_PRESERVED",
                        format!(
                            "DB2WORM preserved this staging directory because BACKUP LOG completed (or its result is unknown after a timeout or a lost connection) before a later step failed.\n\
                             Database: {database_name}\n\
                             Native file: {note_path}\n\
                             Operation ID: {op_id}\n\
                             Backup ID: {backup_id}\n\
                             Error: {err}\n\
                             Next step: none if the file is complete, because the next backup of this database uploads it. If this folder is still here after that, run a DIFF or FULL backup before you delete it; without the file there is a gap in the LOG chain.\n"
                        ),
                    )
                };
                let marker = staging_dir.join(marker_name);
                let _ = std::fs::write(&marker, note_body);
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        audit_action,
                        audit_code,
                        format!(
                            "Preserved staging dir '{}' for database '{database_name}' after post-commit backup failure: {err}",
                            staging_dir.display()
                        ),
                    ));
                }
                warn!(
                    operation_id = %op_id,
                    db = database_name,
                    staging_dir = %staging_dir.display(),
                    native_file = %note_path,
                    is_full_base,
                    error = %err,
                    "Disarmed staging cleanup because SQL Server already committed an anchor backup; operator attention required (#13)"
                );
            }
            return Err(err);
        }
    };

    if let Some(ref p) = opts.progress {
        p.add_step_bytes(&[producer.phase()], produced.original_size_bytes);
    }

    let now = Utc::now();
    update_staging_marker_engine(&staging_dir, produced.engine);
    // Only SQL Server regular LOG backups truncate the transaction log upon commit; PostgreSQL
    // `archive_command` keeps WAL files in `pg_wal/` until `archive-wal` returns exit 0.
    let is_irreplaceable_log = produced.engine == DatabaseEngine::MsSql
        && produced.backup_kind == BackupKind::Log
        && !produced.is_copy_only;
    // Regular (non-copy-only) MS SQL FULL backups advance SQL Server's differential base upon commit;
    // protect them from mid-compression/verification cancellation until published so subsequent DIFFs stay valid.
    let is_committed_regular_mssql_full = produced.engine == DatabaseEngine::MsSql
        && produced.backup_kind == BackupKind::Full
        && !produced.is_copy_only;
    let is_protected_commit = is_irreplaceable_log || is_committed_regular_mssql_full;
    if is_irreplaceable_log && let Some(ref p) = opts.progress {
        p.set_protected_phase(Some(crate::ProtectedCancelPhase::ActiveLog));
    } else if is_committed_regular_mssql_full && let Some(ref p) = opts.progress {
        p.set_protected_phase(Some(crate::ProtectedCancelPhase::CommittedRegularFull));
    } else if !is_protected_commit
        && opts
            .progress
            .as_ref()
            .is_some_and(crate::JobProgressHandle::is_cancelled)
    {
        return Err(PipelineError::Cancelled);
    }
    let mut pending_rec = if is_protected_commit {
        // CRITICAL (#20): SQL Server has already truncated/marked this regular LOG range reusable,
        // OR a regular MS SQL FULL has already updated the differential base for subsequent DIFFs.
        // Disarm auto-cleanup and journal durably BEFORE compression disk guards / 7-Zip / upload
        // so low-disk aborts or NAS outages NEVER delete the committed `.trn`/`.bak` — once space
        // or storage recovers, pending replay publishes it automatically!
        staging_guard.disarm();
        let rec = PendingUploadRecord {
            backup_id,
            database_name: produced.database_name.clone(),
            engine: produced.engine,
            backup_kind: produced.backup_kind,
            is_copy_only: produced.is_copy_only,
            staging_dir: staging_dir.clone(),
            local_native_path: produced.local_file_path.clone(),
            original_file_name: produced.original_file_name.clone(),
            original_size_bytes: produced.original_size_bytes,
            sidecar_files: produced.sidecar_files.clone(),
            mssql_lsn: produced.mssql_lsn.clone(),
            source_id: produced.source_id.clone(),
            pg_globals_status: produced.pg_globals_status.clone(),
            pg_pitr: produced.pg_pitr.clone(),
            archive_format: opts.archive_format,
            subfolder_per_database: opts.subfolder_per_database,
            local_archive_path: None,
            local_recovery_sidecar_path: None,
            lzlab_profile: opts.lzlab_profile,
            lzlab_codec: opts.lzlab_codec,
            lzlab_zstd_level: opts.lzlab_zstd_level,
            lzlab_threads: active_lzlab.as_ref().and_then(|lz| lz.config().max_threads),
            recovery_parity_k: opts.recovery_parity_k,
            manifest: None,
            local_copy: opts
                .local_copy
                .clone()
                .filter(|t| t.takes(produced.backup_kind)),
            server_free_bytes: disk.available_bytes,
            created_at_utc: now,
        };
        save_pending_record(&cfg.data_dir, &rec)?;
        Some(rec)
    } else {
        None
    };

    // 4. Hash-verified 7-Zip/ZIP compression (or raw unarchived native file when ArchiveFormat::None, #89)
    let base_stem = if let Some(ref tmpl) = opts.filename_template {
        let rendered = render_backup_filename(
            tmpl,
            &produced.database_name,
            produced.backup_kind,
            opts.host_label
                .as_deref()
                .unwrap_or(&cfg.server.server_name),
            opts.job_id_slug.as_deref().unwrap_or("job"),
            now,
        );
        format!("{rendered}_{backup_id}")
    } else {
        format!(
            "{}_{}_{}_{backup_id}",
            sanitize_identifier(&produced.database_name),
            produced.backup_kind.as_str(),
            now.format("%Y%m%dT%H%M%SZ"),
        )
    };
    let mut v2_archive_codec: Option<ArchiveCodec> = None;
    let mut v2_original_sha256: Option<String> = None;
    let mut v2_recovery_sidecar: Option<RecoverySidecarMetadata> = None;
    let mut local_sidecar_path: Option<PathBuf> = None;

    if produced.pg_pitr.is_some()
        && !produced.sidecar_files.is_empty()
        && matches!(
            opts.archive_format,
            ArchiveFormat::None | ArchiveFormat::LzLab
        )
    {
        return Err(PipelineError::Producer(
            "PostgreSQL physical basebackup (pg_basebackup) requires 7-Zip or ZIP archive format to bundle base.tar, backup_manifest, and pg_wal.tar together"
                .to_string(),
        ));
    }

    // PostgreSQL adds WAL, the manifest and further tablespaces beside the main file.
    let native_total_bytes = produced
        .sidecar_files
        .iter()
        .filter_map(|sidecar| std::fs::metadata(sidecar).ok())
        .fold(produced.original_size_bytes, |sum, file| {
            sum.saturating_add(file.len())
        });
    let (
        archive_file_name,
        local_archive_path,
        packed_size,
        packed_sha256,
        packed_encrypted,
        packed_header_encrypted,
        packed_level,
    ) = match opts.archive_format {
        ArchiveFormat::None => {
            if cfg.encrypt_archives {
                return Err(PipelineError::UnencryptedArchiveRejected);
            }
            let default_ext = if produced
                .pg_pitr
                .as_ref()
                .is_some_and(|p| p.wal_segment_name.is_some())
            {
                "wal"
            } else {
                "bak"
            };
            let native_ext = Path::new(&produced.original_file_name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or(default_ext);
            let fname = format!("{base_stem}.{native_ext}");
            let native_path = produced.local_file_path.clone();
            if let Some(ref p) = opts.progress {
                p.set_phase("verifying", Some(fname.clone()));
            }
            let hash_path = native_path.clone();
            let cancel_for_hash = (!is_protected_commit)
                .then(|| {
                    opts.progress
                        .as_ref()
                        .map(|p| p.cancel_handle().cancel_flag())
                })
                .flatten();
            let (sha, size) = match tokio::task::spawn_blocking(move || {
                sha256_file_with_cancel(&hash_path, cancel_for_hash.as_deref())
            })
            .await
            .map_err(|e| PipelineError::Producer(format!("Hash task join failed: {e}")))??
            {
                Some(pair) => pair,
                None => return Err(PipelineError::Cancelled),
            };
            (fname, native_path, size, sha, false, false, 0u8)
        }
        ArchiveFormat::LzLab => {
            let lz = active_lzlab.as_ref().ok_or_else(|| {
                PipelineError::Producer(
                    "LZLab CLI is required for LZLab (.lzl) archive format".to_string(),
                )
            })?;
            let eff_k = opts.recovery_parity_k.unwrap_or(LZLAB_DEFAULT_PARITY_K);
            // Enforce conservative `.lzl` + 2×`.lzr` staging space ceiling (and query `lzlab plan`
            // preflight for exact RAM/disk ceilings) BEFORE LZLab packs anything.
            let (a_max, r_max) =
                estimate_lzlab_lzl_and_lzr_upper_bounds(produced.original_size_bytes, eff_k)
                    .map_err(PipelineError::Producer)?;
            let plan = lz
                .plan_pack(
                    opts.lzlab_profile,
                    opts.lzlab_codec,
                    opts.lzlab_zstd_level,
                    produced.original_size_bytes,
                    eff_k,
                    cfg.encrypt_archives,
                )
                .await
                .map_err(PipelineError::LzLab)?;
            let planned_extra = a_max
                .saturating_add(r_max.saturating_mul(2))
                .max(plan.extra_disk_bytes);
            info!(
                op_id = %op_id,
                db = %produced.database_name,
                codec = %plan.codec,
                estimated_mib = plan.estimated_mib,
                extra_disk_bytes = plan.extra_disk_bytes,
                workers = plan.workers,
                audit_threads = plan.audit_threads,
                "LZLab preflight plan verified"
            );
            let lz_required = planned_extra
                .saturating_add(reserve_for_backup_kind(disk_guard, produced.backup_kind));
            if let Err(err) = check_available_space(&staging_dir, lz_required) {
                return match err {
                    db2worm_core::CoreError::InsufficientDiskSpace {
                        mount,
                        available_bytes,
                        required_bytes,
                    } => Err(PipelineError::InsufficientStagingDisk {
                        mount,
                        available: available_bytes,
                        required: required_bytes,
                    }),
                    other => Err(PipelineError::Core(other)),
                };
            }
            let lzl_fname = format!("{base_stem}.lzl");
            let lzr_fname = format!("{base_stem}.lzr");
            let lzl_path = staging_dir.join(&lzl_fname);
            let lzr_path = staging_dir.join(&lzr_fname);
            let on_pid_cb = |pid: Option<u32>| {
                if let Some(ref p) = opts.progress {
                    p.set_active_pid(pid);
                }
            };
            let on_phase_cb = |phase: &str| {
                if let Some(ref p) = opts.progress {
                    p.set_phase(
                        phase,
                        Some(format!(
                            "{} (LZLab {} {}, K={eff_k})",
                            produced.database_name,
                            opts.lzlab_profile.as_str(),
                            opts.lzlab_codec.cli_token(opts.lzlab_zstd_level),
                        )),
                    );
                }
            };
            let emergency_floor = disk_guard.emergency_floor_bytes();
            let hooks = ArchiveProgressHooks {
                cancel_flag: (!is_protected_commit)
                    .then(|| {
                        opts.progress
                            .as_ref()
                            .map(|p| p.cancel_handle().cancel_flag())
                    })
                    .flatten(),
                cancel_notify: (!is_protected_commit)
                    .then(|| {
                        opts.progress
                            .as_ref()
                            .map(|p| p.cancel_handle().cancel_notify())
                    })
                    .flatten(),
                on_pid: opts
                    .progress
                    .as_ref()
                    .map(|_| &on_pid_cb as &(dyn Fn(Option<u32>) + Send + Sync)),
                on_phase: opts
                    .progress
                    .as_ref()
                    .map(|_| &on_phase_cb as &(dyn Fn(&str) + Send + Sync)),
                disk_floor: (emergency_floor > 0)
                    .then_some((staging_dir.as_path(), emergency_floor)),
            };
            let packed = match lz
                .pack_verified_with_codec(
                    &produced.local_file_path,
                    &lzl_path,
                    &lzr_path,
                    opts.lzlab_profile,
                    opts.lzlab_codec,
                    opts.lzlab_zstd_level,
                    eff_k,
                    archive_password.filter(|_| cfg.encrypt_archives),
                    &hooks,
                )
                .await
            {
                Ok(p) => p,
                Err(LzLabError::Cancelled) => return Err(PipelineError::Cancelled),
                Err(LzLabError::DiskFloorBreached {
                    mount,
                    available_bytes,
                    floor_bytes,
                }) => {
                    return Err(PipelineError::InsufficientStagingDisk {
                        mount,
                        available: available_bytes,
                        required: floor_bytes,
                    });
                }
                Err(err) => return Err(PipelineError::LzLab(err)),
            };
            if cfg.encrypt_archives && !packed.encrypted {
                return Err(PipelineError::UnencryptedArchiveRejected);
            }
            v2_archive_codec = Some(ArchiveCodec::LzLabV1);
            v2_original_sha256 = Some(packed.original_sha256);
            v2_recovery_sidecar = Some(RecoverySidecarMetadata {
                file_name: lzr_fname,
                size_bytes: packed.sidecar_size_bytes,
                sha256: packed.sidecar_sha256,
                format: paired_recovery_format(packed.encrypted),
                parity_k: packed.parity_k,
                tool_version: packed.tool_version,
                tool_sha256: Some(packed.tool_sha256),
                status: RecoveryProtectionStatus::Verified,
            });
            local_sidecar_path = Some(packed.sidecar_path);
            (
                lzl_fname,
                packed.archive_path,
                packed.archive_size_bytes,
                packed.archive_sha256,
                packed.encrypted,
                packed.encrypted,
                opts.lzlab_zstd_level,
            )
        }
        ArchiveFormat::SevenZip | ArchiveFormat::Zip => {
            let arch = archiver.ok_or_else(|| {
                PipelineError::Producer(
                    "7-Zip archiver is required for 7z/zip archive format".to_string(),
                )
            })?;
            // Layer 2 DiskGuard: verify remaining free disk space against the *actual* native
            // `.bak`/`.dump` size BEFORE 7-Zip starts writing the sibling archive.
            let comp_required = required_compression_staging_bytes(
                native_total_bytes,
                produced.backup_kind,
                arch.config().compression_level,
                disk_guard,
            );
            if let Err(err) = check_available_space(&staging_dir, comp_required) {
                return match err {
                    db2worm_core::CoreError::InsufficientDiskSpace {
                        mount,
                        available_bytes,
                        required_bytes,
                    } => Err(PipelineError::InsufficientStagingDisk {
                        mount,
                        available: available_bytes,
                        required: required_bytes,
                    }),
                    other => Err(PipelineError::Core(other)),
                };
            }
            let ext = match opts.archive_format {
                ArchiveFormat::Zip => "zip",
                ArchiveFormat::SevenZip | ArchiveFormat::None | ArchiveFormat::LzLab => "7z",
            };
            let fname = format!("{base_stem}.{ext}");
            let out_path = staging_dir.join(&fname);
            let on_pid_cb = |pid: Option<u32>| {
                if let Some(ref p) = opts.progress {
                    p.set_active_pid(pid);
                }
            };
            let on_phase_cb = |phase: &str| {
                if let Some(ref p) = opts.progress {
                    p.set_phase(
                        phase,
                        Some(format!(
                            "{} (L{}, {}T)",
                            produced.database_name,
                            arch.config().compression_level,
                            arch.config().max_threads.unwrap_or(2)
                        )),
                    );
                }
            };
            let emergency_floor = disk_guard.emergency_floor_bytes();
            let hooks = ArchiveProgressHooks {
                cancel_flag: (!is_protected_commit)
                    .then(|| {
                        opts.progress
                            .as_ref()
                            .map(|p| p.cancel_handle().cancel_flag())
                    })
                    .flatten(),
                cancel_notify: (!is_protected_commit)
                    .then(|| {
                        opts.progress
                            .as_ref()
                            .map(|p| p.cancel_handle().cancel_notify())
                    })
                    .flatten(),
                on_pid: opts
                    .progress
                    .as_ref()
                    .map(|_| &on_pid_cb as &(dyn Fn(Option<u32>) + Send + Sync)),
                on_phase: opts
                    .progress
                    .as_ref()
                    .map(|_| &on_phase_cb as &(dyn Fn(&str) + Send + Sync)),
                disk_floor: (emergency_floor > 0)
                    .then_some((staging_dir.as_path(), emergency_floor)),
            };
            let packed = match arch
                .compress_files_with_hooks(
                    &produced.local_file_path,
                    &produced.sidecar_files,
                    &out_path,
                    archive_password,
                    &hooks,
                )
                .await
            {
                Ok(p) => p,
                Err(ArchiverError::Cancelled) => return Err(PipelineError::Cancelled),
                Err(ArchiverError::DiskFloorBreached {
                    mount,
                    available_bytes,
                    floor_bytes,
                }) => {
                    return Err(PipelineError::InsufficientStagingDisk {
                        mount,
                        available: available_bytes,
                        required: floor_bytes,
                    });
                }
                Err(err) => return Err(PipelineError::Archiver(err)),
            };
            if cfg.encrypt_archives && !packed.encrypted {
                return Err(PipelineError::UnencryptedArchiveRejected);
            }
            (
                fname,
                packed.archive_path,
                packed.archive_size_bytes,
                packed.archive_sha256,
                packed.encrypted,
                packed.header_encrypted,
                packed.compression_level,
            )
        }
    };

    if let Some(ref p) = opts.progress {
        p.add_step_bytes(&["hashing_source"], produced.original_size_bytes);
        p.add_step_bytes(
            &["compressing", "compressing_and_verifying"],
            native_total_bytes,
        );
    }

    // Path 1 (LZLab): Attach detached `.lzf` (`LZRF01`) parity protection to an existing
    // sealed `.7z`/`.zip`/raw backup without touching encryption or modifying the archive bytes.
    if opts.archive_format != ArchiveFormat::LzLab
        && let Some(parity_k) = opts.recovery_parity_k
    {
        let lz = active_lzlab.as_ref().ok_or_else(|| {
            PipelineError::Producer(
                "LZLab CLI is required for .lzf detached parity protection".to_string(),
            )
        })?;
        let est_lzf =
            estimate_lzlab_lzf_bytes(packed_size, parity_k).map_err(PipelineError::Producer)?;
        let lzf_required =
            est_lzf.saturating_add(reserve_for_backup_kind(disk_guard, produced.backup_kind));
        if let Err(err) = check_available_space(&staging_dir, lzf_required) {
            return match err {
                db2worm_core::CoreError::InsufficientDiskSpace {
                    mount,
                    available_bytes,
                    required_bytes,
                } => Err(PipelineError::InsufficientStagingDisk {
                    mount,
                    available: available_bytes,
                    required: required_bytes,
                }),
                other => Err(PipelineError::Core(other)),
            };
        }
        let lzf_fname = format!("{archive_file_name}.lzf");
        let lzf_path = staging_dir.join(&lzf_fname);
        let on_pid_cb = |pid: Option<u32>| {
            if let Some(ref p) = opts.progress {
                p.set_active_pid(pid);
            }
        };
        let on_phase_cb = |phase: &str| {
            if let Some(ref p) = opts.progress {
                p.set_phase(
                    phase,
                    Some(format!("{} (.lzf K={parity_k})", produced.database_name)),
                );
            }
        };
        let emergency_floor = disk_guard.emergency_floor_bytes();
        let lzf_hooks = ArchiveProgressHooks {
            cancel_flag: (!is_protected_commit)
                .then(|| {
                    opts.progress
                        .as_ref()
                        .map(|p| p.cancel_handle().cancel_flag())
                })
                .flatten(),
            cancel_notify: (!is_protected_commit)
                .then(|| {
                    opts.progress
                        .as_ref()
                        .map(|p| p.cancel_handle().cancel_notify())
                })
                .flatten(),
            on_pid: opts
                .progress
                .as_ref()
                .map(|_| &on_pid_cb as &(dyn Fn(Option<u32>) + Send + Sync)),
            on_phase: opts
                .progress
                .as_ref()
                .map(|_| &on_phase_cb as &(dyn Fn(&str) + Send + Sync)),
            disk_floor: (emergency_floor > 0).then_some((staging_dir.as_path(), emergency_floor)),
        };
        let sc = match lz
            .protect_file(
                &local_archive_path,
                &lzf_path,
                parity_k,
                &packed_sha256,
                &lzf_hooks,
            )
            .await
        {
            Ok(s) => s,
            Err(LzLabError::Cancelled) => return Err(PipelineError::Cancelled),
            Err(LzLabError::DiskFloorBreached {
                mount,
                available_bytes,
                floor_bytes,
            }) => {
                return Err(PipelineError::InsufficientStagingDisk {
                    mount,
                    available: available_bytes,
                    required: floor_bytes,
                });
            }
            Err(err) => return Err(PipelineError::LzLab(err)),
        };
        v2_archive_codec = Some(match opts.archive_format {
            ArchiveFormat::SevenZip => ArchiveCodec::SevenZip,
            ArchiveFormat::Zip => ArchiveCodec::Zip,
            ArchiveFormat::None => ArchiveCodec::None,
            ArchiveFormat::LzLab => ArchiveCodec::LzLabV1,
        });
        if opts.archive_format == ArchiveFormat::None {
            v2_original_sha256 = Some(packed_sha256.clone());
        }
        v2_recovery_sidecar = Some(RecoverySidecarMetadata {
            file_name: lzf_fname,
            size_bytes: sc.sidecar_size_bytes,
            sha256: sc.sidecar_sha256,
            format: RecoverySidecarFormat::Lzrf01,
            parity_k: sc.parity_k,
            tool_version: sc.tool_version,
            tool_sha256: Some(sc.tool_sha256),
            status: RecoveryProtectionStatus::Verified,
        });
        local_sidecar_path = Some(sc.sidecar_path);
    }

    // Honest PostgreSQL globals status for `ArchiveFormat::None` / `ArchiveFormat::LzLab`: single-file
    // uploads do not bundle sibling `globals.sql`, so never claim `Included` when sidecar wasn't uploaded (#115).
    let effective_pg_globals = match opts.archive_format {
        ArchiveFormat::None | ArchiveFormat::LzLab
            if produced.engine == DatabaseEngine::PostgreSql =>
        {
            match produced.pg_globals_status {
                Some(PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords) => {
                    Some(PgGlobalsStatus::Skipped)
                }
                other => other,
            }
        }
        _ => produced.pg_globals_status,
    };

    // Record `original_sha256` on PostgreSQL WAL-PITR log/auxiliary manifests (`.wal`, `.history`,
    // `.backup`) so idempotent `archive_command` retries verify byte-for-byte identity even when
    // stored inside encrypted `.7z`/`.zip` archives.
    if v2_original_sha256.is_none()
        && produced
            .pg_pitr
            .as_ref()
            .is_some_and(|p| p.wal_segment_name.is_some() || p.auxiliary_file_name.is_some())
    {
        let raw_sha = if opts.archive_format == ArchiveFormat::None {
            packed_sha256.clone()
        } else {
            let raw_path = produced.local_file_path.clone();
            let (sha, _) = tokio::task::spawn_blocking(move || sha256_file(&raw_path))
                .await
                .map_err(|e| {
                    PipelineError::Producer(format!("WAL hash task join failed: {e}"))
                })??;
            sha
        };
        v2_original_sha256 = Some(raw_sha);
        if v2_archive_codec.is_none() {
            v2_archive_codec = Some(match opts.archive_format {
                ArchiveFormat::SevenZip => ArchiveCodec::SevenZip,
                ArchiveFormat::Zip => ArchiveCodec::Zip,
                ArchiveFormat::None => ArchiveCodec::None,
                ArchiveFormat::LzLab => ArchiveCodec::LzLabV1,
            });
        }
    }

    let honest_worm = cfg.storage.vendor_profile.clamp_level(observed_worm_level);
    let schema_version = if v2_archive_codec.is_some()
        || v2_original_sha256.is_some()
        || v2_recovery_sidecar.is_some()
    {
        MANIFEST_SCHEMA_VERSION_V2
    } else {
        MANIFEST_SCHEMA_VERSION
    };
    let mut manifest = BackupManifest {
        schema_version,
        backup_id,
        engine: produced.engine,
        database_name: produced.database_name.clone(),
        backup_kind: produced.backup_kind,
        is_copy_only: produced.is_copy_only,
        created_at_utc: now,
        created_at_epoch: now.timestamp(),
        archive_file_name,
        archive_size_bytes: packed_size,
        archive_sha256: packed_sha256,
        original_file_name: produced.original_file_name,
        original_size_bytes: produced.original_size_bytes,
        encrypted: packed_encrypted,
        header_encrypted: packed_header_encrypted,
        compression_level: packed_level,
        server_free_bytes: disk.available_bytes,
        worm_level_at_upload: honest_worm,
        mssql_lsn: produced.mssql_lsn,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: produced.source_id,
        pg_globals_status: effective_pg_globals,
        archive_codec: v2_archive_codec,
        original_sha256: v2_original_sha256,
        recovery_sidecar: v2_recovery_sidecar,
        lzlab_variant: (v2_archive_codec == Some(ArchiveCodec::LzLabV1)).then_some(
            LzLabArchiveVariant {
                profile: opts.lzlab_profile,
                codec: opts.lzlab_codec,
            },
        ),
        worm_lock_until_utc: initial_worm_lock_until(
            honest_worm,
            cfg.storage.worm_lock_days,
            Utc::now(),
        ),
        pg_pitr: produced.pg_pitr,
    };

    // Persist the verified archive (+ optional parity sidecar) BEFORE updating `pending_uploads` or
    // deleting the raw native backup so power loss during WORM upload can never leave a journal
    // pointing to an unsynced/missing file while the native backup was already removed.
    let archive_durable = sync_verified_archive_durable(
        opts.archive_format,
        &local_archive_path,
        local_sidecar_path.as_deref(),
        &produced.local_file_path,
        op_id,
        &manifest.database_name,
    )
    .await;

    if manifest.backup_kind == BackupKind::Full
        && let Some(slot) = opts.progress.as_ref().and_then(|p| p.real_sample())
    {
        // A step of its own, so that the copy does not count as packing time.
        if let Some(ref p) = opts.progress {
            p.set_phase("copying_sample", Some(manifest.database_name.clone()));
        }
        let slot = Arc::clone(slot);
        let native = produced.local_file_path.clone();
        let backup = crate::real_benchmark::RealBackupInfo::of(&manifest);
        let floor_bytes = disk_guard.emergency_floor_bytes();
        let copied =
            tokio::task::spawn_blocking(move || slot.offer(&native, backup, floor_bytes)).await;
        if let Err(err) = copied {
            warn!(operation_id = %op_id, error = %err, "Copying the benchmark sample stopped");
        }
    }

    if archive_durable {
        if let Some(ref mut rec) = pending_rec {
            rec.local_archive_path = Some(local_archive_path.clone());
            rec.local_recovery_sidecar_path = local_sidecar_path.clone();
            rec.manifest = Some(manifest.clone());
            save_pending_record(&cfg.data_dir, rec)?;
        }
        cleanup_native_after_verified_archive(
            opts.archive_format,
            &local_archive_path,
            &produced.local_file_path,
            &produced.sidecar_files,
            op_id,
            &manifest.database_name,
        );
    }

    // 5. Atomic WORM-safe upload (.part -> remote size verify -> rename -> optional sidecar -> .manifest.json)
    // Atomically cross into ProtectedCancelPhase::Uploading so cancel requests never race into the
    // upload window and strand a WORM-locked `.part` file.
    if let Some(ref p) = opts.progress {
        if !is_protected_commit
            && !p.try_enter_protected_phase(crate::ProtectedCancelPhase::Uploading)
        {
            return Err(PipelineError::Cancelled);
        }
        p.set_phase("uploading", Some(manifest.archive_file_name.clone()));
    }
    let upload_opts = UploadOptions {
        subfolder_per_database: opts.subfolder_per_database,
        verify_remote_archive_sha256: cfg.storage.remote_verify_mode
            == RemoteVerifyMode::FullSha256,
        local_recovery_sidecar_path: local_sidecar_path.clone(),
        override_stuck_part_breaker: cfg.storage.override_stuck_part_breaker
            || opts.override_stuck_part_breaker,
        ..Default::default()
    };
    let stored_bytes = super::local_copy::stored_bytes(&manifest);
    let upload_started = Instant::now();
    let progress_cb =
        make_transfer_progress_callback(opts.progress.as_ref(), manifest.archive_file_name.clone());
    let upload = async {
        let uploaded = with_live_network_path(
            opts.progress.as_ref(),
            NETWORK_PATH_INTERVAL,
            || observe_network_path(cfg, op_id),
            with_live_transport_badge(
                backend,
                opts.progress.as_ref(),
                upload_backup_atomic_with_progress(
                    backend,
                    &cfg.storage.subdir,
                    &local_archive_path,
                    &manifest,
                    &upload_opts,
                    progress_cb,
                ),
            ),
        )
        .await;
        // The local copy may still be running; its time does not belong to the upload.
        if let Some(ref p) = opts.progress {
            p.end_step(PHASE_UPLOADING);
            p.end_step(PHASE_VERIFYING_REMOTE);
            if let Err(ref err) = uploaded.0 {
                p.fail_step(UPLOAD_PHASES, &err.to_string());
            }
        }
        uploaded
    };
    let local_target = opts
        .local_copy
        .as_ref()
        .filter(|t| t.takes(manifest.backup_kind));
    // The second copy runs beside the upload and does not depend on it: when the NAS fails, this
    // copy is the backup that is left.
    let local_copy = async {
        let target = local_target?;
        if let Some(ref p) = opts.progress {
            p.begin_side_step(PHASE_LOCAL_COPY);
        }
        let copied = write_local_copy(
            cfg,
            opts.staging_root_override.as_deref(),
            target,
            &local_archive_path,
            local_sidecar_path.as_deref(),
            &manifest,
            op_id,
        )
        .await;
        if let Some(ref p) = opts.progress {
            p.end_step(PHASE_LOCAL_COPY);
            match copied {
                Ok(_) => p.add_step_bytes(&[PHASE_LOCAL_COPY], stored_bytes),
                Err(ref err) => p.fail_step(&[PHASE_LOCAL_COPY], err),
            }
        }
        Some(copied)
    };
    let ((uploaded, live_network_path), local_copy) =
        if local_target.is_some_and(|t| t.only_on_failure) {
            let uploaded = upload.await;
            let copied = match uploaded.0 {
                Err(_) => local_copy.await,
                Ok(_) => {
                    drop(local_copy);
                    None
                }
            };
            (uploaded, copied)
        } else {
            tokio::join!(upload, local_copy)
        };
    let (local_copy_path, local_copy_error) = match local_copy {
        Some(Ok(path)) => (Some(path), None),
        Some(Err(detail)) => (None, Some(detail)),
        None => (None, None),
    };
    if local_copy_path.is_some()
        && let Some(ref mut rec) = pending_rec
    {
        // The copy is done, so a later replay only has to upload.
        rec.local_copy = None;
        if uploaded.is_err() {
            save_pending_record(&cfg.data_dir, rec)?;
        }
    }
    if let Some(ref detail) = local_copy_error
        && let Ok(cat) = catalog.lock()
    {
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "backup.local_copy_failed",
            "E_LOCAL_COPY",
            format!("{}: {detail}", manifest.database_name),
        ));
    }
    let uploaded = match (uploaded, local_copy_path) {
        (Ok(uploaded), _) => uploaded,
        (Err(err), Some(path)) => {
            return Err(PipelineError::OnlyLocalCopy {
                path,
                source: Box::new(err.into()),
            });
        }
        (Err(err), None) => return Err(err.into()),
    };
    let network_path_label = live_network_path.or_else(|| opts.network_path_label.clone());
    // Propagate server-verified per-object WORM lock status (e.g. S3 Object Lock HEAD
    // `retain-until-date`) immediately so the SQLite catalog
    // matches the published remote `.manifest.json`.
    let lock_status = match uploaded.verified_worm_status {
        Some(status) => Some(status),
        None => backend
            .verify_artifact_lock_status(&uploaded.archive_rel_path)
            .await
            .ok()
            .flatten(),
    };
    let verified_worm = match lock_status {
        Some(status) => cfg.storage.vendor_profile.clamp_level(status.level),
        None => honest_worm,
    };
    manifest.worm_lock_until_utc = uploaded.published_worm_lock_until_utc;
    if !matches!(
        verified_worm,
        WormProtectionLevel::Configured | WormProtectionLevel::Verified
    ) {
        manifest.worm_lock_until_utc = None;
    } else if manifest.worm_lock_until_utc.is_none() {
        manifest.worm_lock_until_utc = lock_status.and_then(|s| s.retain_until_utc);
    }
    let telemetry = backend.transport_telemetry().await;
    let transport_badge = telemetry.as_ref().map(format_transport_telemetry_badge);
    if let Some(ref p) = opts.progress {
        if let Some(ref badge) = transport_badge {
            p.set_transport_detail(Some(badge.clone()));
        }
        p.clear_transfer_progress();
    }
    let total_transfer_elapsed = upload_started.elapsed();
    let pure_upload_elapsed = if uploaded.upload_elapsed_ms > 0 {
        std::time::Duration::from_millis(uploaded.upload_elapsed_ms)
    } else {
        total_transfer_elapsed
    };
    let verify_elapsed = std::time::Duration::from_millis(uploaded.verify_elapsed_ms);
    let upload_elapsed_ms = pure_upload_elapsed.as_millis() as u64;
    let verify_elapsed_ms = uploaded.verify_elapsed_ms;
    let upload_throughput =
        format_transfer_throughput(manifest.archive_size_bytes, pure_upload_elapsed);
    let verify_throughput = (cfg.storage.remote_verify_mode == RemoteVerifyMode::FullSha256
        && verify_elapsed_ms > 0)
        .then(|| format_transfer_throughput(manifest.archive_size_bytes, verify_elapsed));
    info!(
        operation_id = %op_id,
        db = %manifest.database_name,
        archive = %uploaded.archive_rel_path,
        size_bytes = manifest.archive_size_bytes,
        total_elapsed_ms = total_transfer_elapsed.as_millis() as u64,
        upload_elapsed_ms,
        verify_elapsed_ms,
        throughput = %upload_throughput,
        verify_throughput = verify_throughput.as_deref().unwrap_or("-"),
        network_path = network_path_label.as_deref().unwrap_or("-"),
        remote_verify_mode = cfg.storage.remote_verify_mode.as_str(),
        transport_protocol = telemetry.as_ref().map(|t| t.protocol.as_str()).unwrap_or("generic"),
        smb_dialect = telemetry.as_ref().and_then(|t| t.dialect.as_deref()).unwrap_or("-"),
        smb_cipher = telemetry.as_ref().and_then(|t| t.encryption_cipher.as_deref()).unwrap_or("-"),
        effective_chunk_bytes = telemetry.as_ref().map(|t| t.effective_chunk_bytes).unwrap_or(0),
        active_streams = telemetry.as_ref().map(|t| t.active_streams).unwrap_or(0),
        resumes_used = telemetry.as_ref().map(|t| t.resumes_used).unwrap_or(0),
        "Backup archive upload throughput recorded"
    );
    super::benchmark::save_backup_upload_speed(
        &cfg.data_dir,
        &cfg.storage,
        stored_bytes,
        pure_upload_elapsed,
        Utc::now(),
    );

    // 6. Dual-Check local staging cleanup (confirm remote archive & manifest size before delete!)
    if let Some(ref p) = opts.progress {
        p.set_phase("cleanup", Some(manifest.database_name.clone()));
    }
    let stored = async {
        let archive_size = file_size_with_retry(backend, &uploaded.archive_rel_path).await?;
        let manifest_size = file_size_with_retry(backend, &uploaded.manifest_rel_path).await?;
        let is_sidecar_ok = match (
            uploaded.recovery_sidecar_rel_path.as_deref(),
            manifest.recovery_sidecar.as_ref(),
        ) {
            (Some(sc_rel), Some(sc)) => {
                file_size_with_retry(backend, sc_rel).await? == Some(sc.size_bytes)
            }
            (None, None) => true,
            _ => false,
        };
        if archive_size != Some(manifest.archive_size_bytes)
            || manifest_size.unwrap_or(0) == 0
            || !is_sidecar_ok
        {
            return Err(PipelineError::RemoteVerificationFailed(
                uploaded.archive_rel_path.clone(),
            ));
        }
        Ok(())
    }
    .await;
    // The history shows an upload as done only once the storage confirmed the files.
    if let Some(ref p) = opts.progress {
        match stored {
            Ok(()) => {
                p.add_step_bytes(&[PHASE_UPLOADING], stored_bytes);
                p.add_step_bytes(&[PHASE_VERIFYING_REMOTE], stored_bytes);
            }
            Err(ref err) => p.fail_step(UPLOAD_PHASES, &err.to_string()),
        }
    }
    stored?;
    staging_guard.disarm();
    // The catalog must know the backup before its journal goes away. If the write fails, the journal
    // stays, and the next run finds the uploaded file and records it.
    let recorded = catalog
        .lock()
        .map_err(|_| PipelineError::Producer("Catalog mutex poisoned".to_string()))
        .and_then(|cat| {
            cat.record_backup(
                &cfg.storage.target_id,
                &uploaded.archive_rel_path,
                &manifest,
            )
            .map_err(PipelineError::from)
        });
    if let Err(err) = recorded {
        if pending_rec.is_none() {
            let _ = std::fs::remove_dir_all(&staging_dir);
        }
        return Err(err);
    }
    // Remove pending journal BEFORE staging directory so a crash between calls cannot wedge the LOG chain (#24).
    if pending_rec.is_some() {
        let _ = std::fs::remove_file(pending_record_path(&cfg.data_dir, backup_id));
    }
    let staging_cleaned = std::fs::remove_dir_all(&staging_dir).is_ok();

    // 7. Record the audit event in reconstructible SQLite catalog (never hold Mutex across `.await`)
    let (existing, all_manifests, pending_rows) = {
        let cat = catalog
            .lock()
            .map_err(|_| PipelineError::Producer("Catalog mutex poisoned".to_string()))?;
        if verified_worm != honest_worm {
            let _ =
                cat.update_worm_level(manifest.backup_id, &cfg.storage.target_id, verified_worm);
        }
        let verify_detail = if let Some(ref v_rate) = verify_throughput {
            format!(
                "{} in {:.1}s ({v_rate})",
                cfg.storage.remote_verify_mode.as_str(),
                verify_elapsed.as_secs_f64()
            )
        } else {
            cfg.storage.remote_verify_mode.as_str().to_string()
        };
        let path_suffix = network_path_label
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|p| format!(", path={p}"))
            .unwrap_or_default();
        let transport_suffix = transport_badge
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|b| format!(", transport={b}"))
            .unwrap_or_default();
        cat.record_audit_event(&AuditEvent::success(
            op_id,
            "backup.complete",
            format!(
                "{} {} uploaded ({} B, upload={:.1}s ({}), verify={}, total={:.1}s, worm={:?}{}{})",
                manifest.database_name,
                manifest.backup_kind.as_str(),
                manifest.archive_size_bytes,
                pure_upload_elapsed.as_secs_f64(),
                upload_throughput,
                verify_detail,
                total_transfer_elapsed.as_secs_f64(),
                verified_worm,
                path_suffix,
                transport_suffix
            ),
        ))?;
        // Read ALL active/pending_delete rows for this DB+target and scope strictly by `(engine, source_id)` (#30, #121)!
        let matches_source = |m: &BackupManifest| -> bool {
            if m.engine != manifest.engine {
                return false;
            }
            match (
                m.source_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
                manifest
                    .source_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty()),
            ) {
                (Some(a), Some(b)) => {
                    db2worm_core::source_id_key(manifest.engine, a)
                        == db2worm_core::source_id_key(manifest.engine, b)
                }
                (None, None) => true,
                _ => false,
            }
        };
        let rows: Vec<_> = cat
            .list_backups_for_retention(&manifest.database_name, &cfg.storage.target_id)?
            .into_iter()
            .filter(|r| r.manifest.engine == manifest.engine && matches_source(&r.manifest))
            .collect();
        let pending: Vec<_> = cat
            .list_pending_deletes(&manifest.database_name, &cfg.storage.target_id)?
            .into_iter()
            .filter(|r| r.manifest.engine == manifest.engine && matches_source(&r.manifest))
            .collect();
        let manifests: Vec<BackupManifest> = rows.iter().map(|r| r.manifest.clone()).collect();
        (rows, manifests, pending)
    };
    if is_committed_regular_mssql_full {
        remove_superseded_fulls(
            cfg,
            opts,
            manifest.source_id.as_deref(),
            manifest.created_at_utc,
        );
    }

    // 7b. Run optional post-backup SQL hook ONLY after WORM upload, cleanup, and cataloging succeeded
    // so a hook error can NEVER delete an already-truncated regular `.trn` (#114)!
    let after_backup_sql_error = producer
        .run_after_backup_hook(&manifest.database_name)
        .await
        .err()
        .map(|err| err.to_string());
    if let Some(ref detail) = after_backup_sql_error {
        warn!(operation_id = %op_id, db = %manifest.database_name, error = %detail, "After-backup SQL failed; the backup itself is stored");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "backup.after_sql_failed",
                "E_AFTER_BACKUP_SQL",
                format!("{}: {detail}", manifest.database_name),
            ));
        }
    }

    // 8. Dependency- & WORM-aware retention sweep with lifecycle reconciliation (#8, #30, #67).
    // Skip full catalog retention + remote `_worm_probes` listing on frequent `Log` backups unless
    // there are already `pending_delete` rows to reconcile (FULL/DIFF runs always sweep).
    let mut retention_deleted = 0usize;
    let mut retention_aborted_no_fresh_full = false;
    let should_run_retention = backup_kind != BackupKind::Log || !pending_rows.is_empty();
    // Another sweep or an emergency restore is active: the next backup sweeps again.
    let retention_gate = should_run_retention
        .then(|| crate::lanes::RETENTION_GATE.try_write().ok())
        .flatten();
    if retention_gate.is_some() {
        let policy = RetentionPolicy {
            retention_days: cfg.storage.retention_days,
            worm_lock_days: cfg.storage.worm_lock_days,
            require_fresh_full_hours: opts.full_max_age_hours,
        };
        let ret_plan = plan_retention(&all_manifests, &policy, Utc::now());
        retention_aborted_no_fresh_full = ret_plan.aborted_no_fresh_full;
        if ret_plan.aborted_no_fresh_full {
            warn!(
                operation_id = %op_id,
                db = %manifest.database_name,
                max_age_hours = opts.full_max_age_hours,
                "Retention cleanup skipped for regular backups: no fresh regular FULL (#67)"
            );
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "retention.skipped",
                    format!(
                        "{}: retention deferred for regular chain (no fresh regular FULL within {}h)",
                        manifest.database_name, opts.full_max_age_hours
                    ),
                ));
            }
        }

        // Reconcile previously partial `pending_delete` rows + newly eligible `ret_plan.deletable` rows.
        // When `aborted_no_fresh_full` is set, only finish removing manifests whose archive is ALREADY gone;
        // restore any still-present archive back to `LIFECYCLE_ACTIVE` so no intact anchor is deleted (#98).
        let mut to_purge: Vec<db2worm_catalog::CatalogBackupRow> = Vec::new();
        let mut purge_ids: std::collections::HashSet<BackupId> = std::collections::HashSet::new();
        for row in pending_rows {
            if ret_plan.aborted_no_fresh_full {
                match backend.file_size(&row.rel_path).await {
                    Ok(None) => {
                        purge_ids.insert(row.manifest.backup_id);
                        to_purge.push(row);
                    }
                    Ok(Some(_)) => {
                        warn!(
                            path = %row.rel_path,
                            "Retention aborted (no fresh FULL); restoring still-present pending_delete row to active (#98)"
                        );
                        if let Ok(cat) = catalog.lock() {
                            let _ = cat.mark_backup_lifecycle(
                                row.manifest.backup_id,
                                &row.target_id,
                                LIFECYCLE_ACTIVE,
                            );
                        }
                    }
                    Err(err) => {
                        warn!(path = %row.rel_path, error = %err, "Unable to inspect pending_delete row while retention aborted");
                    }
                }
            } else {
                purge_ids.insert(row.manifest.backup_id);
                to_purge.push(row);
            }
        }
        let existing_by_id: std::collections::HashMap<BackupId, usize> = existing
            .iter()
            .enumerate()
            .map(|(i, r)| (r.manifest.backup_id, i))
            .collect();
        for candidate in &ret_plan.deletable {
            if let Some(&idx) = existing_by_id.get(&candidate.backup_id)
                && purge_ids.insert(candidate.backup_id)
            {
                to_purge.push(existing[idx].clone());
            }
        }

        for row in &to_purge {
            if let Ok(cat) = catalog.lock() {
                let _ = cat.mark_backup_lifecycle(
                    row.manifest.backup_id,
                    &row.target_id,
                    LIFECYCLE_PENDING_DELETE,
                );
            }
            let archive_gone = match backend.delete_all_versions(&row.rel_path).await {
                Ok(_) | Err(StorageError::NotFound(_)) => true,
                Err(StorageError::AccessDenied { .. }) => {
                    // Active WORM compliance lock on NAS — expected, restore to active until lock expires.
                    warn!(path = %row.rel_path, "Skipping WORM-locked file during retention");
                    if let Ok(cat) = catalog.lock() {
                        let _ = cat.mark_backup_lifecycle(
                            row.manifest.backup_id,
                            &row.target_id,
                            LIFECYCLE_ACTIVE,
                        );
                    }
                    false
                }
                Err(err) => {
                    // Any non-NotFound delete failure means the archive may still exist on storage:
                    // restore `LIFECYCLE_ACTIVE` so catalogs/restores and fresh-full guards remain honest (#98).
                    warn!(path = %row.rel_path, error = %err, "Retention archive delete failed; restoring lifecycle to active (#98)");
                    if let Ok(cat) = catalog.lock() {
                        let _ = cat.mark_backup_lifecycle(
                            row.manifest.backup_id,
                            &row.target_id,
                            LIFECYCLE_ACTIVE,
                        );
                    }
                    false
                }
            };

            if archive_gone {
                let sidecar_gone = if let Some(sc) = row.manifest.recovery_sidecar.as_ref() {
                    let parent = row.rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
                    let sidecar_rel = join_rel(parent, &sc.file_name);
                    match backend.delete_all_versions(&sidecar_rel).await {
                        Ok(_) | Err(StorageError::NotFound(_)) => true,
                        Err(StorageError::AccessDenied { .. }) => {
                            warn!(path = %sidecar_rel, "Recovery sidecar still WORM-locked during retention; keeping pending_delete");
                            false
                        }
                        Err(err) => {
                            warn!(path = %sidecar_rel, error = %err, "Retention recovery sidecar delete deferred; keeping pending_delete");
                            false
                        }
                    }
                } else {
                    true
                };
                let manifest_rel =
                    format!("{}{}", row.rel_path, db2worm_core::MANIFEST_FILE_SUFFIX);
                let manifest_gone = match backend.delete_all_versions(&manifest_rel).await {
                    Ok(_) | Err(StorageError::NotFound(_)) => true,
                    Err(StorageError::AccessDenied { .. }) => {
                        warn!(path = %manifest_rel, "Manifest still WORM-locked during retention; keeping pending_delete");
                        false
                    }
                    Err(err) => {
                        warn!(path = %manifest_rel, error = %err, "Retention manifest delete deferred; keeping pending_delete");
                        false
                    }
                };
                if sidecar_gone && manifest_gone {
                    if let Ok(cat) = catalog.lock() {
                        let _ = cat.mark_backup_lifecycle(
                            row.manifest.backup_id,
                            &row.target_id,
                            LIFECYCLE_DELETED,
                        );
                    }
                    retention_deleted += 1;
                }
            }
        }

        // Best-effort cleanup of expired probe/test files in `<subdir>/_worm_probes/` once past WORM & retention windows.
        let _ = cleanup_expired_worm_probes(backend, cfg, Utc::now()).await;
    }

    info!(
        operation_id = %op_id,
        db = %manifest.database_name,
        kind = manifest.backup_kind.as_str(),
        archive = %uploaded.archive_rel_path,
        retention_deleted,
        "DB2WORM backup pipeline completed"
    );

    Ok(BackupJobOutcome {
        operation_id: op_id,
        manifest,
        remote_archive_path: uploaded.archive_rel_path,
        remote_manifest_path: uploaded.manifest_rel_path,
        staging_cleaned,
        retention_deleted,
        retention_aborted_no_fresh_full,
        after_backup_sql_error,
        local_copy_error: local_copy_error
            .or_else(|| missed_copies.pop().map(|(_, detail)| detail)),
    })
}

/// Result returned by `db2wormd archive-wal` after verifying a single PostgreSQL WAL segment on WORM.
/// The upload is complete and verified when its size is checked once more, so a short network
/// hiccup in that check must not fail the whole backup.
async fn file_size_with_retry(
    backend: &dyn StorageBackend,
    rel_path: &str,
) -> Result<Option<u64>, StorageError> {
    for delay_secs in [1, 5, 15] {
        match backend.file_size(rel_path).await {
            Ok(size) => return Ok(size),
            Err(err) => {
                warn!(path = rel_path, error = %err, delay_secs, "Remote size check failed; retrying");
                tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
            }
        }
    }
    backend.file_size(rel_path).await
}

#[derive(Debug, Clone, Serialize)]
pub struct PgWalArchiveOutcome {
    pub operation_id: OperationId,
    pub database_name: String,
    pub wal_file: String,
    pub timeline_id: u32,
    pub backup_id: Option<BackupId>,
    pub archive_file_name: Option<String>,
    pub last_commit_utc: Option<DateTime<Utc>>,
    pub already_archived: bool,
}

struct StaticPgWalProducer {
    wal_path: PathBuf,
    wal_file: String,
    source_id: Option<String>,
    pitr: PgPitrMetadata,
}

#[async_trait]
impl BackupProducer for StaticPgWalProducer {
    fn source_identity(&self, _database_name: &str) -> Option<(DatabaseEngine, String)> {
        self.source_id
            .clone()
            .map(|source_id| (DatabaseEngine::PostgreSql, source_id))
    }

    async fn produce_backup(
        &self,
        database_name: &str,
        _backup_kind: BackupKind,
        _copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        let dest = staging_dir.join(&self.wal_file);
        std::fs::copy(&self.wal_path, &dest)?;
        let size = std::fs::metadata(&dest)?.len();
        Ok(ProducedBackup {
            engine: DatabaseEngine::PostgreSql,
            database_name: database_name.to_string(),
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            local_file_path: dest,
            sidecar_files: Vec::new(),
            original_file_name: self.wal_file.clone(),
            original_size_bytes: size,
            mssql_lsn: None,
            source_id: self.source_id.clone(),
            pg_globals_status: None,
            pg_pitr: Some(self.pitr.clone()),
        })
    }
}

/// Resolved PostgreSQL job context (`source_id`, `encrypt`, `password_env`, `archive_format`,
/// `recovery_parity_k`, and `subfolder_per_database`) matching `db_name` so `db2wormd archive-wal`
/// uses the exact same timeline identity, folder layout, parity, and encryption settings/secret as
/// the scheduled `pg_basebackup` job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PgWalJobContext {
    pub source_id: Option<String>,
    pub encrypt: bool,
    pub password_env: String,
    pub archive_format: ArchiveFormat,
    pub recovery_parity_k: Option<u8>,
    pub subfolder_per_database: bool,
}

fn push_unique_wal_ctx(list: &mut Vec<PgWalJobContext>, item: PgWalJobContext) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// The configured databases and jobs, active or switched off, that `db_name` belongs to. Only the most
/// specific kind of match counts.
fn matching_pg_wal_contexts(
    cfg: &DaemonConfig,
    db_name: &str,
    default_format: ArchiveFormat,
    is_enabled: bool,
) -> Vec<PgWalJobContext> {
    let mut tier1: Vec<PgWalJobContext> = Vec::new();
    for d in cfg.databases.iter().filter(|d| d.enabled == is_enabled) {
        if d.engine == DatabaseEngine::PostgreSql && d.name == db_name {
            push_unique_wal_ctx(
                &mut tier1,
                PgWalJobContext {
                    source_id: Some(crate::producers::build_source_id(d, db_name)),
                    encrypt: cfg.encrypt_archives,
                    password_env: "DB2WORM_7Z_PASSWORD".to_string(),
                    archive_format: default_format,
                    recovery_parity_k: None,
                    subfolder_per_database: true,
                },
            );
        }
    }
    let mut tier2: Vec<PgWalJobContext> = Vec::new();
    let mut tier3: Vec<PgWalJobContext> = Vec::new();
    for job in cfg.jobs.iter().filter(|j| j.enabled == is_enabled) {
        let Some(conn) = cfg
            .connections
            .iter()
            .find(|c| c.id == job.connection_id && c.engine == DatabaseEngine::PostgreSql)
        else {
            continue;
        };
        let is_physical =
            job.options.pg_backup_mode == crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal;
        let explicitly_selected = job.selected_databases.iter().any(|s| s == db_name);
        let wildcard_selected =
            job.selection_mode == crate::jobs::DatabaseSelectionMode::AllNonSystem;
        let mk_ctx = || {
            let target = conn.to_database_target(db_name, &job.options);
            let pw_env = job.compression.password_env.trim();
            PgWalJobContext {
                source_id: Some(crate::producers::build_source_id(&target, db_name)),
                encrypt: job.compression.encrypt,
                password_env: if pw_env.is_empty() {
                    "DB2WORM_7Z_PASSWORD".to_string()
                } else {
                    pw_env.to_string()
                },
                archive_format: job.compression.format,
                recovery_parity_k: job.compression.recovery_parity_k,
                subfolder_per_database: job.options.subfolder_per_database,
            }
        };
        if is_physical && explicitly_selected {
            push_unique_wal_ctx(&mut tier1, mk_ctx());
        } else if explicitly_selected {
            push_unique_wal_ctx(&mut tier2, mk_ctx());
        } else if is_physical && wildcard_selected {
            push_unique_wal_ctx(&mut tier3, mk_ctx());
        }
    }

    if !tier1.is_empty() {
        tier1
    } else if !tier2.is_empty() {
        tier2
    } else {
        tier3
    }
}

/// Resolves the deterministic PostgreSQL job context matching `db_name` so `pg_basebackup` FULLs
/// and archived WAL/history `LOG` items reconstruct into one unified timeline with matching
/// encryption credentials, folder layout, and optional LZLab parity sidecars. Fails closed when
/// multiple distinct connections or conflicting archive configurations ambiguously match `db_name`.
pub(super) fn resolve_pg_wal_job_context(
    cfg: &DaemonConfig,
    db_name: &str,
) -> Result<PgWalJobContext, PipelineError> {
    let default_format = if cfg.encrypt_archives {
        ArchiveFormat::SevenZip
    } else {
        ArchiveFormat::None
    };
    // A job that is switched off counts only when no active one matches, so that a replaced job does
    // not stop PostgreSQL from archiving.
    let mut chosen = matching_pg_wal_contexts(cfg, db_name, default_format, true);
    if chosen.is_empty() {
        chosen = matching_pg_wal_contexts(cfg, db_name, default_format, false);
    }
    match chosen.len() {
        0 => Ok(PgWalJobContext {
            source_id: None,
            encrypt: cfg.encrypt_archives,
            password_env: "DB2WORM_7Z_PASSWORD".to_string(),
            archive_format: default_format,
            recovery_parity_k: None,
            subfolder_per_database: true,
        }),
        1 => Ok(chosen.into_iter().next().unwrap_or(PgWalJobContext {
            source_id: None,
            encrypt: cfg.encrypt_archives,
            password_env: "DB2WORM_7Z_PASSWORD".to_string(),
            archive_format: default_format,
            recovery_parity_k: None,
            subfolder_per_database: true,
        })),
        _ => {
            let summary = chosen
                .iter()
                .map(|c| {
                    format!(
                        "{} (encrypt={}, env={}, fmt={:?})",
                        c.source_id.as_deref().unwrap_or("<none>"),
                        c.encrypt,
                        c.password_env,
                        c.archive_format
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            Err(PipelineError::Producer(format!(
                "Ambiguous PostgreSQL backup configuration for archive-wal database '{db_name}': multiple jobs/connections matched ({summary}). Configure distinct database/cluster names or matching archive settings per PostgreSQL job."
            )))
        }
    }
}

/// Archives a single completed PostgreSQL WAL segment (or `.backup` / `.history` auxiliary archive
/// file) to WORM storage through the full DB2WORM security pipeline (Network Gate -> AES-256 7-Zip
/// -> Atomic WORM Upload -> Remote SHA-256 Verify). Designed for PostgreSQL `archive_command`:
/// returns `Ok` ONLY after remote verification succeeds (or idempotently if an identical byte-for-byte
/// object is already active in the local catalog AND verified present on remote storage).
#[allow(clippy::too_many_arguments)]
pub async fn archive_postgres_wal_segment_with_backend(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    wal_path: &Path,
    wal_file: &str,
    database_name: &str,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    op_id: OperationId,
    progress: Option<crate::JobProgressHandle>,
) -> Result<PgWalArchiveOutcome, PipelineError> {
    const MAX_PG_WAL_FILE_BYTES: u64 = 1024 * 1024 * 1024;
    const MIN_PG_WAL_SEGSIZE_BYTES: u64 = 1024 * 1024;

    let db_name = database_name.trim();
    if db_name.is_empty() {
        return Err(PipelineError::Producer(
            "database_name must not be empty for archive-wal".to_string(),
        ));
    }
    let clean_wal = wal_file.trim();
    let parsed_kind = db2worm_db_postgres::parse_pg_archive_filename(clean_wal).map_err(|e| {
        PipelineError::Producer(format!("Invalid PostgreSQL WAL archive filename: {e}"))
    })?;
    let timeline_id = parsed_kind.timeline_id();
    let canonical_name = parsed_kind.canonical_name().to_string();

    let meta = std::fs::symlink_metadata(wal_path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PipelineError::Producer(format!(
            "WAL source '{}' must be a regular non-symlink file",
            wal_path.display()
        )));
    }
    let file_size = meta.len();
    if file_size == 0 || file_size > MAX_PG_WAL_FILE_BYTES {
        return Err(PipelineError::Producer(format!(
            "WAL source '{}' size ({file_size} B) is outside valid range 1..={MAX_PG_WAL_FILE_BYTES}",
            wal_path.display()
        )));
    }

    let hash_src = wal_path.to_path_buf();
    let (incoming_sha256, _) = tokio::task::spawn_blocking(move || sha256_file(&hash_src))
        .await
        .map_err(|e| PipelineError::Producer(format!("WAL hash task join failed: {e}")))??;

    // Auxiliary files carry no cluster identity themselves; the running cluster's control file does.
    let system_identifier = match &parsed_kind {
        db2worm_db_postgres::PgArchiveFileKind::WalSegment { .. }
        | db2worm_db_postgres::PgArchiveFileKind::PartialSegment { .. } => {
            db2worm_db_postgres::read_wal_system_identifier(wal_path)
        }
        db2worm_db_postgres::PgArchiveFileKind::BackupHistory { .. }
        | db2worm_db_postgres::PgArchiveFileKind::TimelineHistory { .. } => {
            db2worm_db_postgres::read_control_file_system_identifier(wal_path)
        }
    };

    // Resolve the matching PostgreSQL job/source identity BEFORE idempotency/collision lookups so
    // migrating a cluster label to a new host never collides with or reuses an older host's WALs.
    let wal_ctx = resolve_pg_wal_job_context(cfg, db_name)?;

    // Idempotency & collision check: never silently skip on colliding WAL bytes (e.g. re-initialized
    // cluster reusing a segment name) and always verify remote WORM presence before returning Ok.
    let existing_matches = {
        let cat = catalog.lock().map_err(|_| {
            PipelineError::Producer("Catalog mutex poisoned during archive-wal".to_string())
        })?;
        cat.list_all_active_for_database(db_name)?
            .into_iter()
            .filter(|row| {
                row.target_id == cfg.storage.target_id
                    && row.manifest.engine == DatabaseEngine::PostgreSql
                    && row.manifest.backup_kind == BackupKind::Log
                    && row.manifest.source_id.as_deref() == wal_ctx.source_id.as_deref()
                    && row.manifest.pg_pitr.as_ref().is_some_and(|p| {
                        // A re-initialised cluster legitimately repeats names: not a collision.
                        db2worm_db_postgres::pg_system_identifiers_compatible(
                            p.system_identifier,
                            system_identifier,
                        ) && (p
                            .wal_segment_name
                            .as_deref()
                            .is_some_and(|w| w.eq_ignore_ascii_case(&canonical_name))
                            || p.auxiliary_file_name
                                .as_deref()
                                .is_some_and(|a| a.eq_ignore_ascii_case(&canonical_name)))
                    })
            })
            .collect::<Vec<_>>()
    };

    for row in &existing_matches {
        if row.manifest.original_size_bytes != file_size {
            return Err(PipelineError::Producer(format!(
                "Conflicting PostgreSQL WAL archive '{canonical_name}': existing archived size ({} B) differs from incoming file ({file_size} B)",
                row.manifest.original_size_bytes
            )));
        }
        let stored_raw_sha = row.manifest.original_sha256.as_deref().or_else(|| {
            (row.manifest.effective_codec() == ArchiveCodec::None)
                .then_some(row.manifest.archive_sha256.as_str())
        });
        if let Some(stored_sha) = stored_raw_sha
            && !stored_sha.eq_ignore_ascii_case(&incoming_sha256)
        {
            return Err(PipelineError::Producer(format!(
                "Conflicting PostgreSQL WAL archive '{canonical_name}': incoming SHA-256 differs from already-archived WORM object (refusing to overwrite or recycle)"
            )));
        }
    }

    for row in existing_matches.iter().rev() {
        let manifest_rel = format!("{}{}", row.rel_path, db2worm_core::MANIFEST_FILE_SUFFIX);
        let archive_ok = backend
            .file_size(&row.rel_path)
            .await?
            .is_some_and(|sz| sz == row.manifest.archive_size_bytes);
        let manifest_ok = backend
            .file_size(&manifest_rel)
            .await?
            .is_some_and(|sz| sz > 0);
        if archive_ok && manifest_ok {
            let stored_raw_sha = row.manifest.original_sha256.as_deref().or_else(|| {
                (row.manifest.effective_codec() == ArchiveCodec::None)
                    .then_some(row.manifest.archive_sha256.as_str())
            });
            if stored_raw_sha.is_some() {
                return Ok(PgWalArchiveOutcome {
                    operation_id: op_id,
                    database_name: db_name.to_string(),
                    wal_file: canonical_name,
                    timeline_id,
                    backup_id: Some(row.manifest.backup_id),
                    archive_file_name: Some(row.manifest.archive_file_name.clone()),
                    last_commit_utc: row
                        .manifest
                        .pg_pitr
                        .as_ref()
                        .and_then(|p| p.last_commit_utc),
                    already_archived: true,
                });
            }
            return Err(PipelineError::Producer(format!(
                "Existing archived PostgreSQL WAL '{canonical_name}' lacks original_sha256; refusing unverified idempotent skip"
            )));
        }
    }

    let (pitr, last_commit_utc) = match parsed_kind {
        db2worm_db_postgres::PgArchiveFileKind::WalSegment { .. } => {
            let wal_segsize = if file_size.is_power_of_two()
                && (MIN_PG_WAL_SEGSIZE_BYTES..=MAX_PG_WAL_FILE_BYTES).contains(&file_size)
            {
                file_size
            } else {
                db2worm_db_postgres::DEFAULT_PG_WAL_SEGSIZE_BYTES
            };
            let mut pg_tool_cfg =
                db2worm_db_postgres::PgConfig::new("127.0.0.1", 5432, "postgres", None);
            if let Some(bin_dir) = std::env::var_os("DB2WORM_PG_BIN_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
            {
                pg_tool_cfg.pg_bin_dir = Some(bin_dir);
            }
            let scan =
                db2worm_db_postgres::extract_pg_wal_last_commit_utc(&pg_tool_cfg, wal_path).await;
            (
                PgPitrMetadata {
                    timeline_id,
                    start_wal: None,
                    stop_wal: None,
                    wal_segment_name: Some(canonical_name.clone()),
                    auxiliary_file_name: None,
                    wal_segsize_bytes: Some(wal_segsize),
                    last_commit_utc: scan.last_commit_utc,
                    total_uncompressed_bytes: None,
                    system_identifier,
                    wal_commits_inspected: scan.inspected,
                },
                scan.last_commit_utc,
            )
        }
        db2worm_db_postgres::PgArchiveFileKind::BackupHistory { .. }
        | db2worm_db_postgres::PgArchiveFileKind::PartialSegment { .. }
        | db2worm_db_postgres::PgArchiveFileKind::TimelineHistory { .. } => (
            PgPitrMetadata {
                timeline_id,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: None,
                auxiliary_file_name: Some(canonical_name.clone()),
                wal_segsize_bytes: None,
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier,
                wal_commits_inspected: false,
            },
            None,
        ),
    };

    if wal_ctx.encrypt && wal_ctx.archive_format == ArchiveFormat::None {
        return Err(PipelineError::UnencryptedArchiveRejected);
    }
    let mut effective_cfg = cfg.clone();
    effective_cfg.encrypt_archives = wal_ctx.encrypt;
    let producer = StaticPgWalProducer {
        wal_path: wal_path.to_path_buf(),
        wal_file: canonical_name.clone(),
        source_id: wal_ctx.source_id,
        pitr,
    };
    let archive_format = if wal_ctx.encrypt || archiver.is_some() {
        match wal_ctx.archive_format {
            ArchiveFormat::Zip => ArchiveFormat::Zip,
            ArchiveFormat::SevenZip | ArchiveFormat::None | ArchiveFormat::LzLab => {
                ArchiveFormat::SevenZip
            }
        }
    } else {
        ArchiveFormat::None
    };
    let disk_guard = DiskGuardConfig::with_min_free_gb(cfg.server.min_free_disk_gb, 200);
    let lzlab_archiver = if wal_ctx.recovery_parity_k.is_some() {
        match resolve_lzlab_archiver(cfg, None, true) {
            Ok(Some(arch)) => {
                ensure_lzlab_self_tested(&cfg.data_dir, &arch)
                    .await
                    .map_err(PipelineError::Producer)?;
                Some(arch)
            }
            Ok(None) => {
                return Err(PipelineError::Producer(LZLAB_MISSING.to_string()));
            }
            Err(err) => return Err(PipelineError::Producer(err)),
        }
    } else {
        None
    };
    let pipe_opts = PipelineExecutionOptions {
        operation_id: Some(op_id),
        archive_format,
        subfolder_per_database: wal_ctx.subfolder_per_database,
        recovery_parity_k: wal_ctx.recovery_parity_k,
        lzlab: lzlab_archiver,
        progress,
        ..Default::default()
    };

    let outcome = execute_backup_pipeline_with_options(
        &effective_cfg,
        &producer,
        archiver,
        backend,
        catalog,
        db_name,
        BackupKind::Log,
        false,
        file_size,
        archive_password,
        observed_worm_level,
        &disk_guard,
        &pipe_opts,
    )
    .await?;

    Ok(PgWalArchiveOutcome {
        operation_id: op_id,
        database_name: db_name.to_string(),
        wal_file: canonical_name,
        timeline_id,
        backup_id: Some(outcome.manifest.backup_id),
        archive_file_name: Some(outcome.manifest.archive_file_name),
        last_commit_utc,
        already_archived: false,
    })
}

/// High-level CLI entrypoint for `db2wormd archive-wal`: opens configured storage, resolves Vault/env
/// archive password (honoring the matching physical job's `compression.encrypt`, `password_env`, and
/// archive format) and 7-Zip binary, and archives the WAL segment atomically onto WORM storage.
pub async fn archive_postgres_wal_segment(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    wal_path: &Path,
    wal_file: &str,
    database_name: &str,
    op_id: OperationId,
    progress: Option<crate::JobProgressHandle>,
) -> Result<PgWalArchiveOutcome, PipelineError> {
    let db_name = database_name.trim();
    if db_name.is_empty() {
        return Err(PipelineError::Producer(
            "database_name must not be empty for archive-wal".to_string(),
        ));
    }
    let wal_ctx = resolve_pg_wal_job_context(cfg, db_name)?;
    let archive_pw = if wal_ctx.encrypt {
        if wal_ctx.archive_format == ArchiveFormat::None {
            return Err(PipelineError::UnencryptedArchiveRejected);
        }
        match crate::secrets::resolve_secret(&cfg.data_dir, &wal_ctx.password_env) {
            Some(secret) => Some(secret),
            None => return Err(PipelineError::MissingArchivePassword),
        }
    } else {
        None
    };
    let smb_pw = crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD");
    let backend = open_configured_storage(cfg, smb_pw.as_ref()).await?;
    let sz_kind = match wal_ctx.archive_format {
        ArchiveFormat::Zip => ArchiveFormatKind::Zip,
        ArchiveFormat::SevenZip | ArchiveFormat::None | ArchiveFormat::LzLab => {
            ArchiveFormatKind::SevenZip
        }
    };
    let archiver = if wal_ctx.encrypt {
        let mut sz = SevenZipConfig::discover()?;
        sz.format = sz_kind;
        Some(SevenZipArchiver::new(sz)?)
    } else if wal_ctx.archive_format == ArchiveFormat::None {
        None
    } else {
        SevenZipConfig::discover().ok().and_then(|mut sz| {
            sz.format = sz_kind;
            SevenZipArchiver::new(sz).ok()
        })
    };
    let observed_worm =
        crate::executor::load_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id);
    let outcome = archive_postgres_wal_segment_with_backend(
        cfg,
        backend.as_ref(),
        archiver.as_ref(),
        catalog,
        wal_path,
        wal_file,
        db_name,
        archive_pw.as_ref(),
        observed_worm,
        op_id,
        progress,
    )
    .await;
    let _ = backend.close().await;
    outcome
}
