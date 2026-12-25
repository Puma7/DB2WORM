//! Puts the files of a backup into an empty folder of this server.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use db2worm_catalog::CatalogStore;
use db2worm_core::{AuditEvent, BackupId, BackupManifest, DatabaseEngine, GIB, OperationId};
use db2worm_restore::files::{FileRestoreRequest, RestoredFiles, restore_files};
use db2worm_restore::{
    RestoreError, RestorePhaseCallback, RestorePidCallback, RestoreStageHooks,
    RestoreWarningCallback, reconstruct_all_timelines_with_diagnostics,
};
use db2worm_storage::{
    StorageBackend, StorageError, TransferProgress, TransferProgressCallback, join_rel,
};
use tracing::warn;

use super::{Failure, describe_paths, open_catalog, read_passwords, record, storage_config};
use crate::config::DaemonConfig;
use crate::executor::{
    ActionRunSummary, check_network_gate_with_outage_retry, executor_outage_policy,
    open_configured_storage_with_outage_retry, wait_for_operator_cancel,
};
use crate::pipeline::PipelineError;
use crate::scheduler::ScheduledAction;
use crate::web::AppState;
use crate::{JobProgressHandle, Lane};

/// Coordinator key of [`spawn_file_catalog_scan`].
pub(crate) const FILE_SCAN_KEY: &str = "catalog:read-files";

#[derive(Debug, Clone)]
pub(crate) struct FileRestore {
    /// Name shown in the list of runs.
    pub(crate) job_name: String,
    pub(crate) backup_id: BackupId,
    pub(crate) target_dir: PathBuf,
    /// Original path of one file or folder. `None` restores everything.
    pub(crate) only: Option<String>,
}

/// A new folder next to the data of DB2WORM.
pub(crate) fn default_restore_target(data_dir: &Path, job_id: &str, now: DateTime<Utc>) -> PathBuf {
    data_dir
        .join("restored-files")
        .join(format!("{job_id}-{}", now.format("%Y%m%d-%H%M%S")))
}

/// Starts the restore in the background, beside running backups.
pub(crate) fn spawn_file_restore(state: &Arc<AppState>, restore: FileRestore) -> OperationId {
    state.coordinator.spawn_progress_task_in(
        Lane::Emergency,
        Arc::clone(state),
        ScheduledAction::RestoreTest,
        // Without `.` and doubled separators, so that the same folder is always the same key.
        format!(
            "file-restore:{}",
            restore
                .target_dir
                .components()
                .collect::<PathBuf>()
                .display()
        ),
        true,
        restore.job_name.clone(),
        true,
        move |state, op_id, progress| async move {
            let cfg = state.config_snapshot();
            run_file_restore(&cfg, &restore, &state.catalog, op_id, &progress).await
        },
    )
}

pub(super) async fn run_file_restore(
    cfg: &DaemonConfig,
    restore: &FileRestore,
    main_catalog: &Mutex<CatalogStore>,
    op_id: OperationId,
    progress: &JobProgressHandle,
) -> ActionRunSummary {
    let target = restore.target_dir.display();
    let result = tokio::select! {
        biased;
        () = wait_for_operator_cancel(Some(progress)) => Err(PipelineError::Cancelled.into()),
        _gate = crate::lanes::RETENTION_GATE.read() => {
            Box::pin(fetch_and_unpack(cfg, restore, main_catalog, progress)).await
        }
    };
    let mut summary = ActionRunSummary {
        operation_id: op_id,
        action: ScheduledAction::RestoreTest,
        succeeded_dbs: Vec::new(),
        failed_dbs: Vec::new(),
        preflight_warnings: Vec::new(),
        alert_decision: String::new(),
        dead_man_pinged: false,
    };
    let result = result.and_then(|done| {
        if done.failed.is_empty() {
            return Ok(format!(
                "{}: {} file(s) restored into '{target}'",
                restore.job_name, done.files
            ));
        }
        Err(Failure::new(
            "E_FILES_MISSING",
            format!(
                "{} file(s) are in '{target}', but {} could not be written: {}. Next step: restore again into another folder or drive",
                done.files,
                done.failed.len(),
                describe_paths(&done.failed)
            ),
        ))
    });
    match result {
        Ok(detail) => {
            record(
                main_catalog,
                &AuditEvent::success(op_id, "file_restore.complete", detail.clone()),
            );
            summary.succeeded_dbs.push(restore.job_name.clone());
            summary.preflight_warnings.push(detail);
            summary.alert_decision = "file_restore_done".to_string();
        }
        Err(failure) if failure.is_cancelled() => {
            summary.preflight_warnings.push(format!(
                "Cancelled by operator; '{target}' may hold a part of the files"
            ));
            summary.alert_decision = "cancelled".to_string();
        }
        Err(Failure { code, message }) => {
            record(
                main_catalog,
                &AuditEvent::failure(
                    op_id,
                    "file_restore.failed",
                    code,
                    format!("{}: {message}", restore.job_name),
                ),
            );
            summary.failed_dbs.push((restore.job_name.clone(), message));
            summary.alert_decision = "file_restore_failed".to_string();
        }
    }
    summary
}

async fn fetch_and_unpack(
    cfg: &DaemonConfig,
    restore: &FileRestore,
    main_catalog: &Mutex<CatalogStore>,
    progress: &JobProgressHandle,
) -> Result<RestoredFiles, Failure> {
    let cfg = &storage_config(cfg);
    let op_id = progress.operation_id();
    let backend = connect(cfg, progress).await?;
    let work_dir = cfg
        .data_dir
        .join("standby_work")
        .join(format!("files_{op_id}"));
    let result = unpack(
        cfg,
        restore,
        main_catalog,
        backend.as_ref(),
        &work_dir,
        progress,
    )
    .await;
    let _ = std::fs::remove_dir_all(&work_dir);
    progress.set_staging_dir(None);
    let _ = backend.close().await;
    result
}

async fn unpack(
    cfg: &DaemonConfig,
    restore: &FileRestore,
    main_catalog: &Mutex<CatalogStore>,
    backend: &dyn StorageBackend,
    work_dir: &Path,
    progress: &JobProgressHandle,
) -> Result<RestoredFiles, Failure> {
    let op_id = progress.operation_id();
    let subdir = &cfg.storage.subdir;
    progress.set_phase("reconstructing", Some(restore.job_name.clone()));
    let report = tokio::select! {
        biased;
        () = progress.wait_cancelled() => return Err(PipelineError::Cancelled.into()),
        report = reconstruct_all_timelines_with_diagnostics(backend, subdir) => report?,
    };
    let timeline = report
        .timelines
        .iter()
        .find(|t| t.manifests.iter().any(|m| m.backup_id == restore.backup_id))
        .ok_or_else(|| {
            let unreadable = report
                .diagnostics
                .iter()
                .find(|d| d.is_storage_error)
                .map_or_else(String::new, |d| format!(" ({}: {})", d.rel_path, d.reason));
            Failure::new(
                "E_RESTORE",
                format!("This backup is not on the storage{unreadable}. Next step: read the list of backups from the storage again and choose another one"),
            )
        })?;
    let lzlab = crate::config::resolve_verified_lzlab_for_restore(cfg)
        .await
        .map_err(|err| Failure::new("E_LZLAB", err))?;
    let archive_password =
        crate::secrets::resolve_secret_checked(&cfg.data_dir, "DB2WORM_7Z_PASSWORD").map_err(
            |err| {
                Failure::new(
                    "E_VAULT_ACCESS",
                    crate::secrets::format_vault_access_hint(&cfg.data_dir, &err),
                )
            },
        )?;
    let previous_passwords = crate::secrets::previous_archive_passwords(&cfg.data_dir);
    progress.set_staging_dir(Some(work_dir.to_path_buf()));

    let on_pid = |pid: Option<u32>| progress.set_active_pid(pid);
    let on_phase = |phase: &str, detail: Option<String>| progress.set_phase(phase, detail);
    let on_warning = |text: &str| {
        warn!(operation_id = %op_id, "{text}");
        record(
            main_catalog,
            &AuditEvent::success(op_id, "file_restore.repaired", text.to_string()),
        );
    };
    let for_transfer = progress.clone();
    let hooks = RestoreStageHooks {
        cancel_flag: Some(progress.cancel_handle().cancel_flag()),
        cancel_notify: Some(progress.cancel_handle().cancel_notify()),
        on_pid: Some(&on_pid as RestorePidCallback<'_>),
        on_phase: Some(&on_phase as RestorePhaseCallback<'_>),
        transfer_progress: Some(Arc::new(move |ev: TransferProgress| {
            for_transfer.update_transfer_progress(ev.direction, ev.bytes_done, ev.total_bytes);
        }) as TransferProgressCallback),
        lzlab: lzlab.as_ref(),
        on_warning: Some(&on_warning as RestoreWarningCallback<'_>),
        disk_floor_bytes: cfg.server.min_free_disk_gb.min(5) * GIB,
        previous_passwords: &previous_passwords,
    };
    let request = FileRestoreRequest {
        backup_id: Some(restore.backup_id),
        target_dir: &restore.target_dir,
        work_dir,
        only: restore.only.as_deref(),
    };
    Ok(restore_files(
        backend,
        subdir,
        timeline,
        request,
        archive_password.as_ref(),
        &hooks,
    )
    .await?)
}

impl From<RestoreError> for Failure {
    fn from(err: RestoreError) -> Self {
        match err {
            RestoreError::Cancelled => PipelineError::Cancelled.into(),
            err => PipelineError::Restore(err).into(),
        }
    }
}

/// Reads the list of file backups from the storage again, for example on a new server.
pub(crate) fn spawn_file_catalog_scan(state: &Arc<AppState>, title: String) -> OperationId {
    state.coordinator.spawn_progress_task_in(
        Lane::Emergency,
        Arc::clone(state),
        ScheduledAction::RestoreTest,
        FILE_SCAN_KEY.to_string(),
        true,
        title.clone(),
        true,
        move |state, op_id, progress| async move {
            let cfg = storage_config(&state.config_snapshot());
            let result = Box::pin(read_catalog_from_storage(&cfg, &progress)).await;
            let mut summary = ActionRunSummary {
                operation_id: op_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: Vec::new(),
                failed_dbs: Vec::new(),
                preflight_warnings: Vec::new(),
                alert_decision: "file_catalog_read".to_string(),
                dead_man_pinged: false,
            };
            match result {
                Ok(count) => {
                    let detail = format!("Found {count} file backup(s) on the storage");
                    record(
                        &state.catalog,
                        &AuditEvent::success(op_id, "file_catalog.read", detail.clone()),
                    );
                    summary.succeeded_dbs.push(title);
                    summary.preflight_warnings.push(detail);
                }
                Err(failure) if failure.is_cancelled() => {
                    summary.alert_decision = "cancelled".to_string();
                }
                Err(Failure { code, message }) => {
                    record(
                        &state.catalog,
                        &AuditEvent::failure(op_id, "file_catalog.read", code, message.clone()),
                    );
                    summary.failed_dbs.push((title, message));
                    summary.alert_decision = "file_catalog_failed".to_string();
                }
            }
            summary
        },
    )
}

pub(super) async fn read_catalog_from_storage(
    cfg: &DaemonConfig,
    progress: &JobProgressHandle,
) -> Result<usize, Failure> {
    let backend = connect(cfg, progress).await?;
    progress.set_phase("reconstructing", Some(cfg.storage.subdir.clone()));
    let report = tokio::select! {
        biased;
        () = progress.wait_cancelled() => Err(RestoreError::Cancelled),
        report = reconstruct_all_timelines_with_diagnostics(backend.as_ref(), &cfg.storage.subdir) => report,
    };
    let _ = backend.close().await;
    let report = match report {
        // No server has backed up files yet.
        Err(RestoreError::Storage(StorageError::NotFound(_))) => return Ok(0),
        report => report?,
    };
    let found: Vec<(String, &BackupManifest)> = report
        .timelines
        .iter()
        .filter(|t| t.engine == DatabaseEngine::Files)
        .flat_map(|t| {
            t.manifests.iter().filter_map(|m| {
                let dir = t.manifest_dirs.get(&m.backup_id)?;
                Some((join_rel(dir, &m.archive_file_name), m))
            })
        })
        .collect();
    let rows: Vec<(&str, &str, &BackupManifest)> = found
        .iter()
        .map(|(path, m)| (cfg.storage.target_id.as_str(), path.as_str(), *m))
        .collect();
    let count = open_catalog(&cfg.data_dir)
        .map_err(|err| Failure::new("E_CATALOG", err))?
        .record_backups_batch(&rows)
        .map_err(PipelineError::from)?;
    if let Some(skipped) = report.diagnostics.first() {
        return Err(Failure::new(
            "E_CATALOG_RECONSTRUCT_INCOMPLETE",
            format!(
                "{count} backup(s) found, but {} could not be read, first {}: {}. Next step: check the storage and read the list again",
                report.diagnostics.len(),
                skipped.rel_path,
                skipped.reason
            ),
        ));
    }
    Ok(count)
}

async fn connect(
    cfg: &DaemonConfig,
    progress: &JobProgressHandle,
) -> Result<Box<dyn StorageBackend>, Failure> {
    let op_id = progress.operation_id();
    let (smb_password, _) = read_passwords(cfg, false)?;
    let policy = executor_outage_policy(cfg);
    check_network_gate_with_outage_retry(cfg, policy, Some(progress), op_id).await?;
    Ok(open_configured_storage_with_outage_retry(
        cfg,
        policy,
        smb_password.as_ref(),
        None,
        Some(progress),
        op_id,
    )
    .await?)
}
