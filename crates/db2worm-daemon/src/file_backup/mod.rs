//! Backs up and restores the files and folders of `[[file_jobs]]` (Beta).
//!
//! A run packs the files into one tar file, which then takes the same way as a database backup:
//! compress, encrypt, upload, check. A FULL holds everything, a DIFF what changed since the FULL.
//! These backups have a catalog of their own, so nothing about the databases changes.

mod frozen;
mod pack;
mod restore;
mod scan;
mod sqlite;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use db2worm_archiver::{LzLabArchiver, SevenZipArchiver, SevenZipConfig};
use db2worm_catalog::{CatalogBackupRow, CatalogStore};
use db2worm_core::file_index::{EntryKind, FileIndex, INDEX_VERSION, IndexEntry};
use db2worm_core::{
    AuditEvent, BackupId, BackupKind, BackupManifest, DiskGuardConfig, FILE_BACKUP_DIR, GIB,
    MANIFEST_FILE_SUFFIX, OperationId, SecretString, available_space_bytes,
};
use db2worm_notify::ProblemKey;
use db2worm_storage::{StorageBackend, join_rel};
use serde::{Deserialize, Serialize};
use tracing::warn;

use self::frozen::SourceView;
use self::pack::{FileProducer, PackRequest};
pub(crate) use self::restore::{
    FILE_SCAN_KEY, FileRestore, default_restore_target, spawn_file_catalog_scan, spawn_file_restore,
};
use self::scan::{Problem, Scan, scan};
use crate::config::{DaemonConfig, LZLAB_MISSING, resolve_lzlab_archiver};
use crate::executor::{
    ActionRunSummary, check_network_gate_with_outage_retry, executor_outage_policy,
    finalize_with_notify_opts, load_observed_worm_level, open_configured_storage_with_outage_retry,
    pipeline_error_code, report_tailscale_warnings,
};
use crate::file_jobs::FileJobConfig;
use crate::jobs::ArchiveFormat;
use crate::pipeline::{
    LocalCopyTarget, NETWORK_PATH_INTERVAL, PipelineError, PipelineExecutionOptions,
    execute_backup_pipeline_with_options, has_copy, observe_network_path, with_live_network_path,
    write_local_copy,
};
use crate::run_profile::{PHASE_LOCAL_COPY, PHASE_SCANNING_FILES};
use crate::scheduler::ScheduledAction;
use crate::web::AppState;
use crate::{JobProgressHandle, Lane, write_json_atomic};

const CATALOG_FILE: &str = "files-catalog.db";
/// Holds the file list of the last FULL of each job.
const BASE_DIR: &str = "file_jobs";
/// Ids of the snapshots that a run made, so that the next one can remove them after a crash.
const SNAPSHOT_LIST: &str = "snapshots.txt";
/// Pictures and documents hardly get smaller, so the archive may need as much space as the files.
const STAGING_PERCENT: u64 = 200;
/// Keeps a FULL that ran a bit late from moving the next one by a day.
const FULL_TOLERANCE: Duration = Duration::hours(1);
/// Problems named in a message; the number of all of them is always there.
const SHOWN_PROBLEMS: usize = 5;

/// The FULL that the next DIFF builds on.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaseState {
    backup_id: BackupId,
    created_at_utc: DateTime<Utc>,
    source_id: String,
    target_id: String,
    subdir: String,
    /// Archive on the storage.
    rel_path: String,
    archive_bytes: u64,
    entries: Vec<IndexEntry>,
}

impl BaseState {
    fn file_name(job_id: &str) -> String {
        format!("{job_id}.json")
    }

    /// `None` makes the next backup a FULL, which is always right.
    fn load(data_dir: &Path, job_id: &str) -> Option<Self> {
        let path = data_dir.join(BASE_DIR).join(Self::file_name(job_id));
        let raw = std::fs::read(&path).ok()?;
        serde_json::from_slice(&raw)
            .inspect_err(|err| {
                warn!(path = %path.display(), error = %err, "Unreadable file list; the next file backup is a full one");
            })
            .ok()
    }

    fn save(&self, data_dir: &Path, job_id: &str) -> std::io::Result<()> {
        let dir = data_dir.join(BASE_DIR);
        write_json_atomic(&dir, &Self::file_name(job_id), self)
    }

    /// The server still has the same name, storage and folder, and the catalog knows no newer FULL
    /// of this server on this storage. An encrypted job never builds on an unencrypted FULL.
    fn is_current(&self, cfg: &DaemonConfig, source_id: &str, rows: &[CatalogBackupRow]) -> bool {
        let newest_full = rows
            .iter()
            .filter(|r| {
                r.manifest.backup_kind == BackupKind::Full
                    && r.target_id == self.target_id
                    && r.manifest
                        .source_id
                        .as_deref()
                        .is_none_or(|id| id == source_id)
            })
            .max_by_key(|r| r.manifest.created_at_utc);
        self.source_id == source_id
            && self.target_id == cfg.storage.target_id
            && self.subdir == cfg.storage.subdir
            && newest_full.is_some_and(|r| {
                r.manifest.backup_id == self.backup_id
                    && (r.manifest.encrypted || !cfg.encrypt_archives)
            })
    }

    fn is_overdue(&self, full_every_days: u32, now: DateTime<Utc>) -> bool {
        now - self.created_at_utc >= Duration::days(i64::from(full_every_days)) - FULL_TOLERANCE
    }
}

/// Forgets the last FULL of a deleted job, so that a new job with the same name starts with its own.
pub(crate) fn forget_base(data_dir: &Path, job_id: &str) {
    let path = data_dir.join(BASE_DIR).join(BaseState::file_name(job_id));
    if let Err(err) = std::fs::remove_file(&path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        warn!(path = %path.display(), error = %err, "The file list of a deleted job could not be removed");
    }
}

/// The second copy of the backups of `job`, if it has a folder for it. In the folder they lie apart
/// from the databases, as on the storage.
pub(crate) fn local_copy_target(job: &FileJobConfig) -> Option<LocalCopyTarget> {
    let dir = job.local_copy_dir.as_ref()?;
    Some(LocalCopyTarget {
        root: dir.join(FILE_BACKUP_DIR),
        subfolder_per_database: true,
        retention_days: job.local_copy_retention_days,
        full_max_age_hours: Some(full_max_age_hours(job)),
        ..LocalCopyTarget::default()
    })
}

/// How old the newest FULL of a healthy job can get, before the cleanup of old backups stops: the
/// next FULL can wait for the next chosen weekday, and may fail for two days.
fn full_max_age_hours(job: &FileJobConfig) -> i64 {
    (i64::from(job.full_every_days) + 7 + 2) * 24
}

/// Why a run failed, with the next step.
#[derive(Debug)]
struct Failure {
    code: &'static str,
    message: String,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.code == pipeline_error_code(&PipelineError::Cancelled)
    }
}

impl From<PipelineError> for Failure {
    fn from(err: PipelineError) -> Self {
        Self::new(pipeline_error_code(&err), err.to_string())
    }
}

/// Opens the catalog of the file backups. A damaged one starts empty; the page can fill it again
/// from the storage.
pub(crate) fn open_catalog(data_dir: &Path) -> Result<CatalogStore, String> {
    let (store, damaged) =
        CatalogStore::open_or_replace_damaged(&data_dir.join(CATALOG_FILE)).map_err(|err| {
            format!("the list of file backups cannot be opened: {err}. Next step: check the free space and the rights of '{}'", data_dir.display())
        })?;
    if let Some(moved_to) = damaged {
        warn!(moved_to = %moved_to.display(), "The list of file backups was damaged and starts empty");
    }
    Ok(store)
}

/// Where file backups are on the storage, below its root.
#[must_use]
pub(crate) fn storage_subdir(cfg: &DaemonConfig) -> String {
    join_rel(
        cfg.storage.subdir.trim_matches(['/', '\\']),
        FILE_BACKUP_DIR,
    )
}

/// The same configuration, but for the folder of the file backups.
fn storage_config(cfg: &DaemonConfig) -> DaemonConfig {
    let mut files_cfg = cfg.clone();
    files_cfg.storage.subdir = storage_subdir(cfg);
    files_cfg
}

fn source_id(job_id: &str) -> String {
    let server = sysinfo::System::host_name().unwrap_or_else(|| "server".to_string());
    format!("files:{}:{job_id}", server.to_lowercase())
}

/// The first paths with their reasons.
fn describe_paths(problems: &[Problem]) -> String {
    let mut text = problems
        .iter()
        .take(SHOWN_PROBLEMS)
        .map(|(path, reason)| format!("{path} ({reason})"))
        .collect::<Vec<_>>()
        .join(", ");
    if problems.len() > SHOWN_PROBLEMS {
        text.push_str(&format!(" and {} more", problems.len() - SHOWN_PROBLEMS));
    }
    text
}

/// What could not be read, and what to do.
fn describe_problems(problems: &[Problem]) -> String {
    let text = describe_paths(problems);
    let next_step = if cfg!(windows) {
        "check that the drive is connected, that no program locks the files and that the DB2WORM service may read them"
    } else {
        "check that the drive is connected and that the user db2worm may read the files, for example with: sudo setfacl -R -m u:db2worm:rX,d:u:db2worm:rX <folder>"
    };
    format!(
        "Not readable: {text}. Next step: {next_step}. If something is meant to be missing, remove it from the job"
    )
}

fn record(catalog: &Mutex<CatalogStore>, event: &AuditEvent) {
    if let Ok(cat) = catalog.lock() {
        let _ = cat.record_audit_event(event);
    }
}

/// Starts a backup of the job in the background. A second start while it runs returns the first.
pub(crate) fn spawn_file_backup(state: &Arc<AppState>, job_id: &str) -> OperationId {
    let cfg = state.config_snapshot();
    let name = cfg
        .file_jobs
        .iter()
        .find(|job| job.id == job_id)
        .map_or_else(|| job_id.to_string(), |job| job.name.clone());
    let job_id = job_id.to_string();
    state.coordinator.spawn_progress_task_in(
        Lane::Heavy,
        Arc::clone(state),
        ScheduledAction::FullRegular,
        format!("{}{job_id}", crate::file_jobs::FILE_JOB_SCOPE),
        true,
        name,
        true,
        move |state, op_id, progress| async move {
            // Read again: the run may have waited behind a long backup.
            let cfg = state.config_snapshot();
            let Some(job) = cfg.file_jobs.iter().find(|job| job.id == job_id) else {
                return cancelled(op_id, "The job was deleted before it started".to_string());
            };
            run_file_backup(&cfg, job, &state.catalog, op_id, &progress).await
        },
    )
}

fn cancelled(op_id: OperationId, note: String) -> ActionRunSummary {
    ActionRunSummary {
        operation_id: op_id,
        action: ScheduledAction::FullRegular,
        succeeded_dbs: Vec::new(),
        failed_dbs: Vec::new(),
        preflight_warnings: vec![note],
        alert_decision: "cancelled".to_string(),
        dead_man_pinged: false,
    }
}

/// What a finished backup stored.
struct Stored {
    kind: BackupKind,
    files: usize,
    changed: usize,
    archive: String,
    problems: Vec<Problem>,
    /// See [`SourceView::failure`].
    snapshot_failure: Option<String>,
    local_copy_error: Option<String>,
    /// The next FULL is due, but would lose the folders that cannot be read.
    is_full_waiting: bool,
}

async fn run_file_backup(
    cfg: &DaemonConfig,
    job: &FileJobConfig,
    main_catalog: &Mutex<CatalogStore>,
    op_id: OperationId,
    progress: &JobProgressHandle,
) -> ActionRunSummary {
    let mut warnings = Vec::new();
    let result = Box::pin(back_up(cfg, job, op_id, progress, &mut warnings)).await;
    let failure = match result {
        Ok(stored) => {
            let detail = format!(
                "{}: {} backup of {} file(s), {} of them new or changed, stored as {}",
                job.name,
                stored.kind.as_str(),
                stored.files,
                stored.changed,
                stored.archive
            );
            record(
                main_catalog,
                &AuditEvent::success(op_id, "file_backup.complete", detail),
            );
            let missing = (!stored.problems.is_empty()).then(|| {
                Failure::new(
                    "E_FILES_MISSING",
                    format!(
                        "The backup is stored, but {} file(s) or folder(s) are missing, incomplete or in an older version. {}{}{}",
                        stored.problems.len(),
                        describe_problems(&stored.problems),
                        stored.snapshot_failure.map_or_else(String::new, |reason| {
                            format!(". Windows could not make a snapshot of the drive, so files in use could not be read ({reason})")
                        }),
                        if stored.is_full_waiting {
                            ". The next full backup is due, but waits until all folders can be read. Until then the backups keep growing and old ones are not removed"
                        } else {
                            ""
                        }
                    ),
                )
            });
            let copy = stored.local_copy_error.map(|detail| {
                Failure::new(
                    "E_LOCAL_COPY",
                    format!("The backup is stored, but the second copy failed: {detail}. Next step: check the folder and its free space, then start the backup again"),
                )
            });
            match (missing, copy) {
                (Some(missing), Some(copy)) => Some(Failure::new(
                    missing.code,
                    format!("{}. {}", missing.message, copy.message),
                )),
                (missing, copy) => missing.or(copy),
            }
        }
        Err(failure) if failure.is_cancelled() => {
            return cancelled(op_id, "Cancelled by operator".to_string());
        }
        Err(failure) => Some(failure),
    };
    let scope = job.alert_scope();
    let (succeeded, failed, keys) = match failure {
        None => (vec![job.name.clone()], Vec::new(), Vec::new()),
        Some(Failure { code, message }) => {
            record(
                main_catalog,
                &AuditEvent::failure(
                    op_id,
                    "file_backup.failed",
                    code,
                    format!("{}: {message}", job.name),
                ),
            );
            (
                Vec::new(),
                vec![(job.name.clone(), message)],
                vec![ProblemKey::new(&job.id, &scope, code)],
            )
        }
    };
    // The heartbeat stands for the databases, so a file backup never sends it.
    finalize_with_notify_opts(
        cfg,
        op_id,
        ScheduledAction::FullRegular,
        &scope,
        succeeded,
        failed,
        keys,
        warnings,
        true,
        true,
    )
    .await
}

/// Passwords for the storage and the archive. Fails instead of ever storing plain text.
fn read_passwords(
    cfg: &DaemonConfig,
    encrypt: bool,
) -> Result<(Option<SecretString>, Option<SecretString>), Failure> {
    let read = |key: &str| {
        crate::secrets::resolve_secret_checked(&cfg.data_dir, key).map_err(|err| {
            Failure::new(
                "E_VAULT_ACCESS",
                crate::secrets::format_vault_access_hint(&cfg.data_dir, &err),
            )
        })
    };
    let smb = if cfg.storage.kind() == crate::config::StorageKind::Smb {
        read("DB2WORM_SMB_PASSWORD")?
    } else {
        None
    };
    let archive = if encrypt {
        Some(read("DB2WORM_7Z_PASSWORD")?.ok_or_else(|| {
            Failure::new(
                "E_MISSING_7Z_PASSWORD",
                "The job encrypts its backups, but no archive password is saved. Next step: save it in the settings, or switch off encryption for this job",
            )
        })?)
    } else {
        None
    };
    Ok((smb, archive))
}

fn prepare_archiver(
    cfg: &DaemonConfig,
    format: ArchiveFormat,
) -> Result<(Option<SevenZipArchiver>, Option<LzLabArchiver>), Failure> {
    if format == ArchiveFormat::LzLab {
        let lzlab = resolve_lzlab_archiver(cfg, None, true)
            .and_then(|lz| lz.ok_or_else(|| LZLAB_MISSING.to_string()))
            .map_err(|err| Failure::new("E_LZLAB", err))?;
        return Ok((None, Some(lzlab)));
    }
    let seven_zip = SevenZipConfig::discover().and_then(|mut config| {
        config.compression_level = 1;
        config.max_threads = Some(db2worm_archiver::recommended_auto_threads());
        config.low_priority = true;
        SevenZipArchiver::new(config)
    });
    seven_zip.map(|archiver| (Some(archiver), None)).map_err(|err| {
        Failure::new(
            "E_7ZIP",
            format!("7-Zip is not available: {err}. Next step: install 7-Zip, or choose LZLab in the job"),
        )
    })
}

async fn back_up(
    cfg: &DaemonConfig,
    job: &FileJobConfig,
    op_id: OperationId,
    progress: &JobProgressHandle,
    warnings: &mut Vec<String>,
) -> Result<Stored, Failure> {
    let mut cfg = storage_config(cfg);
    cfg.encrypt_archives = job.encrypt;
    let cfg = &cfg;
    let (smb_password, archive_password) = read_passwords(cfg, job.encrypt)?;
    let (seven_zip, lzlab) = prepare_archiver(cfg, job.format)?;
    let policy = executor_outage_policy(cfg);
    let report = check_network_gate_with_outage_retry(cfg, policy, Some(progress), op_id).await?;
    let network_path_label = report.target_link_mode.as_ref().map(|mode| {
        progress.set_network_path(Some(mode.summary_label()), mode.is_relayed());
        mode.summary_label()
    });
    warnings.extend(report.warnings);
    report_tailscale_warnings(cfg, op_id, warnings).await;
    let backend = open_configured_storage_with_outage_retry(
        cfg,
        policy,
        smb_password.as_ref(),
        None,
        Some(progress),
        op_id,
    )
    .await?;
    let options = PipelineExecutionOptions {
        operation_id: Some(op_id),
        archive_format: job.format,
        job_id_slug: Some(job.id.clone()),
        host_label: sysinfo::System::host_name(),
        preflight_already_verified: true,
        progress: Some(progress.clone()),
        lzlab,
        network_path_label,
        local_copy: local_copy_target(job),
        full_max_age_hours: full_max_age_hours(job),
        ..PipelineExecutionOptions::default()
    };
    let stored = pack_and_store(
        cfg,
        job,
        backend.as_ref(),
        seven_zip.as_ref(),
        archive_password.as_ref(),
        &options,
        progress,
    )
    .await;
    let _ = backend.close().await;
    stored
}

async fn pack_and_store(
    cfg: &DaemonConfig,
    job: &FileJobConfig,
    backend: &dyn StorageBackend,
    seven_zip: Option<&SevenZipArchiver>,
    archive_password: Option<&SecretString>,
    options: &PipelineExecutionOptions,
    progress: &JobProgressHandle,
) -> Result<Stored, Failure> {
    let op_id = progress.operation_id();
    let source_id = source_id(&job.id);
    let started_at = Utc::now();
    let catalog = open_catalog(&cfg.data_dir).map_err(|err| Failure::new("E_CATALOG", err))?;
    let rows = catalog
        .list_all_active_for_database(&job.id)
        .map_err(PipelineError::from)?;
    let base = usable_base(cfg, job, &source_id, &rows, backend).await?;

    progress.set_phase(PHASE_SCANNING_FILES, Some(job.name.clone()));
    let cancel = progress.cancel_handle().cancel_flag();
    let (found, base) = scan_in_background(cfg, job, base, started_at, Arc::clone(&cancel)).await?;
    if !found.found.iter().any(|f| f.entry.kind == EntryKind::File) {
        return Err(Failure::new(
            "E_NO_FILES",
            if found.problems.is_empty() {
                "The folders of this job hold no files. Next step: check the folders and the exclusions of the job".to_string()
            } else {
                format!(
                    "No files could be read, so nothing was stored. {}",
                    describe_problems(&found.problems)
                )
            },
        ));
    }

    let snapshot_failure = found.view.failure().map(str::to_string);
    let is_full_waiting = base
        .as_ref()
        .is_some_and(|b| b.is_overdue(job.full_every_days, started_at));
    let kind = if base.is_some() {
        BackupKind::Diff
    } else {
        BackupKind::Full
    };
    let disk_guard =
        DiskGuardConfig::with_min_free_gb(cfg.server.min_free_disk_gb, STAGING_PERCENT);
    let bytes = if base.is_some() {
        found.bytes_to_read()
    } else {
        found.found.iter().map(|f| f.entry.size).sum()
    };
    let full_of_diff = base.as_ref().and_then(|b| {
        let row = rows.iter().find(|r| r.manifest.backup_id == b.backup_id)?;
        Some((b.rel_path.clone(), row.manifest.clone()))
    });
    let producer = FileProducer::new(
        source_id.clone(),
        PackRequest {
            index: FileIndex {
                version: INDEX_VERSION,
                job_name: job.name.clone(),
                created_at_utc: started_at,
                base_backup_id: base.as_ref().map(|b| b.backup_id),
                folders: job
                    .folders
                    .iter()
                    .map(|f| f.display().to_string())
                    .collect(),
                entries: Vec::new(),
            },
            scan: found,
            base,
            cancel,
            min_free_bytes: disk_guard.emergency_floor_bytes(),
        },
    );
    let catalog = Mutex::new(catalog);
    let run = execute_backup_pipeline_with_options(
        cfg,
        &producer,
        seven_zip,
        backend,
        &catalog,
        &job.id,
        kind,
        false,
        staging_estimate(bytes, kind),
        archive_password,
        load_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id),
        &disk_guard,
        options,
    );
    let observe = || async {
        if !progress.is_transferring() {
            return None;
        }
        observe_network_path(cfg, op_id).await
    };
    let (outcome, _) = with_live_network_path(
        Some(progress),
        NETWORK_PATH_INTERVAL,
        observe,
        Box::pin(run),
    )
    .await;
    let mut outcome = outcome?;
    if let (None, Some(target), Some((rel_path, full))) =
        (&outcome.local_copy_error, &options.local_copy, full_of_diff)
    {
        outcome.local_copy_error =
            add_full_to_copy(cfg, target, backend, &rel_path, &full, progress)
                .await
                .err();
    }
    let packed = producer.into_packed().ok_or_else(|| {
        Failure::new(
            "E_PRODUCER",
            "The list of files got lost. Next step: start the backup again",
        )
    })?;
    let files = |keep: fn(&IndexEntry) -> bool| {
        packed
            .index
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::File && keep(e))
            .count()
    };
    let stored = Stored {
        kind,
        files: files(|_| true),
        changed: files(|e| !e.is_in_base),
        archive: outcome.remote_archive_path.clone(),
        problems: packed.problems,
        local_copy_error: outcome.local_copy_error,
        snapshot_failure,
        is_full_waiting,
    };
    if kind == BackupKind::Full {
        let base = BaseState {
            backup_id: outcome.manifest.backup_id,
            created_at_utc: started_at,
            source_id,
            target_id: cfg.storage.target_id.clone(),
            subdir: cfg.storage.subdir.clone(),
            rel_path: outcome.remote_archive_path,
            archive_bytes: outcome.manifest.archive_size_bytes,
            entries: packed.index.entries,
        };
        if let Err(err) = base.save(&cfg.data_dir, &job.id) {
            warn!(operation_id = %op_id, error = %err, "File list not saved; the next file backup is a full one again");
        }
    }
    Ok(stored)
}

/// Fetches the FULL of a DIFF from the storage if the second copy lacks it, because the folder is
/// new or an earlier copy failed. Without it the copied DIFF could not be restored.
async fn add_full_to_copy(
    cfg: &DaemonConfig,
    target: &LocalCopyTarget,
    backend: &dyn StorageBackend,
    rel_path: &str,
    full: &BackupManifest,
    progress: &JobProgressHandle,
) -> Result<(), String> {
    if has_copy(target, full) {
        return Ok(());
    }
    let op_id = progress.operation_id();
    progress.begin_side_step(PHASE_LOCAL_COPY);
    let work_dir = cfg
        .data_dir
        .join("standby_work")
        .join(format!("files_{op_id}"));
    let copy = async {
        std::fs::create_dir_all(&work_dir).map_err(|err| err.to_string())?;
        let sidecar = full.recovery_sidecar.as_ref();
        let needed = full
            .archive_size_bytes
            .saturating_add(sidecar.map_or(0, |sc| sc.size_bytes))
            .saturating_add(cfg.server.min_free_disk_gb.min(5) * GIB);
        if available_space_bytes(&work_dir).is_ok_and(|free| free < needed) {
            return Err(format!("not enough free space in '{}'", work_dir.display()));
        }
        let archive = work_dir.join(&full.archive_file_name);
        backend
            .read_file_to_local(rel_path, &archive)
            .await
            .map_err(|err| err.to_string())?;
        let local_sidecar = match sidecar {
            Some(sc) => {
                let dir = rel_path.rsplit_once('/').map_or("", |(dir, _)| dir);
                let local = work_dir.join(&sc.file_name);
                backend
                    .read_file_to_local(&join_rel(dir, &sc.file_name), &local)
                    .await
                    .map_err(|err| err.to_string())?;
                Some(local)
            }
            None => None,
        };
        write_local_copy(
            cfg,
            None,
            target,
            &archive,
            local_sidecar.as_deref(),
            full,
            op_id,
        )
        .await
    };
    let copied = tokio::select! {
        biased;
        () = progress.wait_cancelled() => Err("cancelled".to_string()),
        copied = copy => copied,
    };
    let _ = std::fs::remove_dir_all(&work_dir);
    progress.end_step(PHASE_LOCAL_COPY);
    match copied {
        Ok(_) => {
            progress.add_step_bytes(&[PHASE_LOCAL_COPY], full.archive_size_bytes);
            Ok(())
        }
        Err(err) => {
            let err = format!(
                "the full backup that the changes build on is missing in the folder and could not be added: {err}"
            );
            progress.fail_step(&[PHASE_LOCAL_COPY], &err);
            Err(err)
        }
    }
}

/// The pipeline plans half of a database for a DIFF. Here the size is known, and the archive needs
/// the same again.
fn staging_estimate(bytes: u64, kind: BackupKind) -> u64 {
    match kind {
        BackupKind::Diff => bytes.saturating_mul(4),
        BackupKind::Full | BackupKind::Log => bytes,
    }
}

async fn usable_base(
    cfg: &DaemonConfig,
    job: &FileJobConfig,
    source_id: &str,
    rows: &[CatalogBackupRow],
    backend: &dyn StorageBackend,
) -> Result<Option<BaseState>, Failure> {
    let Some(base) = BaseState::load(&cfg.data_dir, &job.id)
        .filter(|base| base.is_current(cfg, source_id, rows))
    else {
        return Ok(None);
    };
    let on_storage = backend
        .file_size(&base.rel_path)
        .await
        .map_err(PipelineError::from)?;
    let manifest = backend
        .file_size(&format!("{}{MANIFEST_FILE_SUFFIX}", base.rel_path))
        .await
        .map_err(PipelineError::from)?;
    if on_storage != Some(base.archive_bytes) || manifest.is_none() {
        warn!(job = %job.id, archive = %base.rel_path, "The last full file backup is missing or damaged on the storage; making a new one");
        return Ok(None);
    }
    Ok(Some(base))
}

/// Lists the files and decides between FULL and DIFF: without a base in the result it is a FULL.
async fn scan_in_background(
    cfg: &DaemonConfig,
    job: &FileJobConfig,
    base: Option<BaseState>,
    now: DateTime<Utc>,
    cancel: Arc<AtomicBool>,
) -> Result<(Scan, Option<BaseState>), Failure> {
    let own_folders: Vec<PathBuf> = std::iter::once(cfg.data_dir.clone())
        .chain(cfg.storage.local_path.clone())
        // Also those of other jobs. Only the part that DB2WORM fills: the folder itself may be a
        // whole OneDrive.
        .chain(
            cfg.file_jobs
                .iter()
                .chain(std::iter::once(job))
                .filter_map(local_copy_target)
                .map(|target| target.root),
        )
        .collect();
    let job = job.clone();
    let snapshot_list = cfg.data_dir.join(BASE_DIR).join(SNAPSHOT_LIST);
    tokio::task::spawn_blocking(move || {
        let view = SourceView::freeze(&job.folders, snapshot_list);
        let mut found = scan(&job, &own_folders, view, base.as_ref(), &cancel)?;
        // While a folder is out of reach, a FULL would sooner or later drop its last backup.
        let base = base
            .filter(|b| !b.is_overdue(job.full_every_days, now) || !found.unreadable.is_empty());
        if let Some(ref base) = base {
            found.compare_with(base);
        }
        Some((found, base))
    })
    .await
    .map_err(|err| Failure::new("E_PRODUCER", format!("Reading the folders stopped: {err}")))?
    .ok_or_else(|| PipelineError::Cancelled.into())
}
