use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use db2worm_archiver::{
    ArchiveFormatKind, ArchiveProgressHooks, ArchiverError, LzLabArchiver, LzLabError,
    SevenZipArchiver, SevenZipConfig,
};
use db2worm_catalog::{
    CatalogStore, LIFECYCLE_ACTIVE, LIFECYCLE_DELETED, LIFECYCLE_PENDING_DELETE, RestoreTestRecord,
    RetentionPolicy, plan_retention,
};
use db2worm_core::{
    ArchiveCodec, AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine,
    DiskGuardConfig, LZLAB_DEFAULT_PARITY_K, LZLAB_DEFAULT_ZSTD_LEVEL, Locale, LzLabArchiveVariant,
    LzLabCodec, LzLabProfile, MANIFEST_SCHEMA_VERSION, MANIFEST_SCHEMA_VERSION_V2,
    MsSqlLsnMetadata, NetworkProfile, OperationId, PgGlobalsStatus, RecoveryProtectionStatus,
    RecoverySidecarFormat, RecoverySidecarMetadata, SecretString, SmbTransportEncryption,
    WormProtectionLevel, atomic_replace_file, check_available_space, estimate_lzlab_lzf_bytes,
    estimate_lzlab_lzl_and_lzr_upper_bounds, required_compression_staging_bytes,
    required_staging_bytes, sanitize_identifier, sha256_file, sha256_file_with_cancel,
    validate_lzlab_job_settings_with_codec,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, ReconstructedDbTimeline, RestoreError, RestorePhaseCallback,
    RestorePidCallback, RestoreStageHooks, RestoreWarningCallback, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script,
    select_latest_postgres_manifest, stage_and_decrypt_chain_with_hooks,
    stage_and_decrypt_postgres_dump_with_hooks,
};
use db2worm_storage::{
    LocalStorageBackend, S3Config, S3ObjectLockBackend, S3ObjectLockMode, SMB_MAX_PARALLEL_STREAMS,
    Smb3Config, Smb3NegotiatedInfo, Smb3StorageBackend, StorageBackend, StorageError,
    TransferDirection, TransferProgressCallback, UploadOptions, extract_host_from_endpoint,
    join_rel, normalize_rel_path, upload_backup_atomic_with_progress,
};
use db2worm_tailscale::{PreflightReport, TailscaleConfig, run_preflight};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

use crate::config::{
    DaemonConfig, RemoteVerifyMode, ensure_lzlab_self_tested, extract_tailscale_ip_from_storage,
    resolve_lzlab_archiver,
};
use crate::jobs::{ArchiveFormat, render_backup_filename};

#[derive(Debug, Error)]
pub enum PipelineError {
    #[error("Network pre-flight gate blocked backup: {0}")]
    PreflightBlocked(String),

    #[error(
        "Staging disk guard blocked backup on '{mount}': available {available} B < required {required} B"
    )]
    InsufficientStagingDisk {
        mount: String,
        available: u64,
        required: u64,
    },

    #[error("Storage target configuration incomplete: {0}")]
    InvalidStorageConfig(String),

    #[error(
        "Archive encryption is enabled (encrypt_archives = true) but DB2WORM_7Z_PASSWORD is missing or blank"
    )]
    MissingArchivePassword,

    #[error("Refusing to upload unencrypted archive while encrypt_archives = true")]
    UnencryptedArchiveRejected,

    #[error("Backup producer failed: {0}")]
    Producer(String),

    #[error("Database skipped because it is not ONLINE: {0}")]
    DatabaseSkippedOffline(String),

    #[error("Remote verification failed before local cleanup for '{0}'")]
    RemoteVerificationFailed(String),

    #[error("Tailscale error: {0}")]
    Tailscale(#[from] db2worm_tailscale::TailscaleError),

    #[error("Archiver error: {0}")]
    Archiver(#[from] db2worm_archiver::ArchiverError),

    #[error("LZLab error: {0}")]
    LzLab(#[from] LzLabError),

    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("Catalog error: {0}")]
    Catalog(#[from] db2worm_catalog::CatalogError),

    #[error("Restore error: {0}")]
    Restore(#[from] db2worm_restore::RestoreError),

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("Backup operation cancelled by operator")]
    Cancelled,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Marker filename written inside each per-operation staging directory so startup orphan cleanup
/// can deterministically distinguish disposable FULL/DIFF/COPY_ONLY directories from irreplaceable
/// non-copy-only `BACKUP LOG` directories.
pub const STAGING_MARKER_FILE: &str = ".db2worm_staging.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StagingMarker {
    backup_kind: BackupKind,
    copy_only: bool,
    operation_id: OperationId,
    created_at_utc: chrono::DateTime<Utc>,
    #[serde(default)]
    engine: Option<DatabaseEngine>,
}

/// Updates (or writes) `.db2worm_staging.json` inside `dir` when a producer dynamically upgrades
/// the effective backup tier (for example `broken_chain_behavior = make_full_backup` upgrading a
/// DIFF/LOG into a regular MS SQL FULL before dispatching `BACKUP DATABASE`).
pub(crate) fn update_staging_marker(dir: &Path, backup_kind: BackupKind, copy_only: bool) {
    let path = dir.join(STAGING_MARKER_FILE);
    let mut marker = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<StagingMarker>(&raw).ok())
        .unwrap_or_else(|| StagingMarker {
            backup_kind,
            copy_only,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
        });
    marker.backup_kind = backup_kind;
    marker.copy_only = copy_only;
    if let Ok(json) = serde_json::to_string(&marker) {
        let _ = std::fs::write(&path, json);
    }
}

fn update_staging_marker_engine(dir: &Path, engine: DatabaseEngine) {
    let path = dir.join(STAGING_MARKER_FILE);
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(mut marker) = serde_json::from_str::<StagingMarker>(&raw)
    {
        marker.engine = Some(engine);
        if let Ok(json) = serde_json::to_string(&marker) {
            let _ = std::fs::write(&path, json);
        }
    }
}

/// Flushes a single file's data and metadata to durable storage.
fn sync_file_only(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        // On Windows `FlushFileBuffers` (`sync_all`) requires write access on the handle.
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?;
        f.sync_all()?;
    }
    #[cfg(not(windows))]
    {
        let f = std::fs::File::open(path)?;
        f.sync_all()?;
    }
    Ok(())
}

/// Flushes a file's containing directory entry on Unix so renames become crash-durable.
fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(parent)?.sync_all()?;
        }
    }
    #[cfg(windows)]
    {
        let _ = path;
    }
    Ok(())
}

/// Flushes a file's data and metadata (and on Unix its parent directory entry) to durable storage
/// so power loss after a subsequent unlink cannot leave a missing or truncated replacement file.
fn sync_file_and_parent_dir(path: &Path) -> std::io::Result<()> {
    sync_file_only(path)?;
    sync_parent_dir(path)
}

const fn reserve_for_backup_kind(disk_guard: &DiskGuardConfig, kind: BackupKind) -> u64 {
    match kind {
        BackupKind::Full => disk_guard.full_reserve_bytes,
        BackupKind::Diff => disk_guard.diff_reserve_bytes,
        BackupKind::Log => disk_guard.log_reserve_bytes,
    }
}

async fn sync_verified_archive_durable(
    archive_format: ArchiveFormat,
    local_archive_path: &Path,
    local_sidecar_path: Option<&Path>,
    local_native_path: &Path,
    op_id: OperationId,
    database_name: &str,
) -> bool {
    if archive_format == ArchiveFormat::None && local_sidecar_path.is_none()
        || (local_archive_path == local_native_path && local_sidecar_path.is_none())
    {
        return true;
    }
    if !local_archive_path.is_file() {
        return false;
    }
    if let Some(sc) = local_sidecar_path
        && !sc.is_file()
    {
        return false;
    }
    let path = local_archive_path.to_path_buf();
    let sidecar = local_sidecar_path.map(Path::to_path_buf);
    let res = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        sync_file_and_parent_dir(&path)?;
        if let Some(sc) = sidecar {
            sync_file_and_parent_dir(&sc)?;
        }
        Ok(())
    })
    .await;
    match res {
        Ok(Ok(())) => true,
        Ok(Err(err)) => {
            warn!(
                operation_id = %op_id,
                db = database_name,
                archive = %local_archive_path.display(),
                error = %err,
                "Failed syncing verified archive to durable storage; retaining raw native backup until upload finishes"
            );
            false
        }
        Err(err) => {
            warn!(
                operation_id = %op_id,
                db = database_name,
                archive = %local_archive_path.display(),
                error = %err,
                "Archive durability sync task panicked; retaining raw native backup until upload finishes"
            );
            false
        }
    }
}

/// Computes the initial per-object WORM lock expiry timestamp frozen at the moment the
/// remote object is first uploaded to policy-backed WORM targets (e.g. Synology WriteOnce /
/// QNAP SnapLock) where the storage backend does not expose a per-object retain-until API.
///
/// Using the actual remote upload timestamp (`uploaded_at_utc`) rather than native backup
/// creation time ensures slow compressions or delayed pending-upload replays never record
/// prematurely expired lock deadlines on newly uploaded WORM objects.
///
/// For native Object Lock backends (S3), `upload_backup_atomic_with_progress` subsequently
/// overrides this with the true server-assigned `x-amz-object-lock-retain-until-date` header
/// (or clears it to `None` when the uploaded object is actually mutable `Standard`).
pub(crate) fn initial_worm_lock_until(
    honest_worm: WormProtectionLevel,
    worm_lock_days: u32,
    uploaded_at_utc: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    if worm_lock_days == 0
        || !matches!(
            honest_worm,
            WormProtectionLevel::Configured | WormProtectionLevel::Verified
        )
    {
        return None;
    }
    Some(uploaded_at_utc + chrono::Duration::days(i64::from(worm_lock_days)))
}

/// Removes the raw native backup file (`.bak`/`.trn`/`.dump`) and optional sidecars immediately
/// after 7-Zip/ZIP creation, `7z t` integrity verification, SHA-256 hashing, durable archive
/// synchronization, and (for protected commits) durable `pending_uploads` journal persistence —
/// freeing local staging disk space BEFORE starting the potentially slow WORM network upload.
fn cleanup_native_after_verified_archive(
    archive_format: ArchiveFormat,
    local_archive_path: &Path,
    local_native_path: &Path,
    sidecar_files: &[PathBuf],
    op_id: OperationId,
    database_name: &str,
) {
    if archive_format == ArchiveFormat::None
        || local_archive_path == local_native_path
        || !local_archive_path.is_file()
    {
        return;
    }
    if local_native_path.is_file() {
        match std::fs::remove_file(local_native_path) {
            Ok(()) => {
                info!(
                    operation_id = %op_id,
                    db = database_name,
                    archive = %local_archive_path.display(),
                    "Deleted raw native backup immediately after verified 7-Zip/ZIP creation before WORM upload"
                );
            }
            Err(err) => {
                warn!(
                    operation_id = %op_id,
                    db = database_name,
                    path = %local_native_path.display(),
                    error = %err,
                    "Failed removing raw native backup after archive verification (will clean up with staging dir)"
                );
            }
        }
    }
    for sc in sidecar_files {
        if sc != local_archive_path && sc.is_file() {
            let _ = std::fs::remove_file(sc);
        }
    }
}

/// Output produced by a database engine adapter (MS SQL or PostgreSQL) into local staging.
#[derive(Debug, Clone)]
pub struct ProducedBackup {
    pub engine: DatabaseEngine,
    pub database_name: String,
    pub backup_kind: BackupKind,
    pub is_copy_only: bool,
    pub local_file_path: PathBuf,
    pub sidecar_files: Vec<PathBuf>,
    pub original_file_name: String,
    pub original_size_bytes: u64,
    pub mssql_lsn: Option<MsSqlLsnMetadata>,
    pub source_id: Option<String>,
    pub pg_globals_status: Option<PgGlobalsStatus>,
}

/// Optional live database verifier for automated restore tests (#4).
/// Only when a live verifier executes an isolated restore + consistency check (`DBCC CHECKDB` / `pg_restore`)
/// may a `RestoreTestRecord` report `passed = true` and `checkdb_passed = true`.
#[async_trait]
pub trait LiveRestoreVerifier: Send + Sync {
    /// Parent directory under which temporary restore-test extraction subdirectories are created.
    /// Defaults to `<data_dir>/restore_tests`; remote SQL Server connections using `sql_server_staging_dir`
    /// override this to `<data_dir>/staging` so SQL Server can access extracted backups (#114).
    fn staging_work_parent(&self, data_dir: &Path) -> PathBuf {
        data_dir.join("restore_tests")
    }

    async fn verify_mssql_restore(
        &self,
        target_db: &str,
        steps: &[(BackupKind, String)],
        script_sql: &str,
    ) -> Result<String, PipelineError>;

    async fn verify_postgres_restore(
        &self,
        target_db: &str,
        dump_path: &str,
        globals_path: Option<&str>,
    ) -> Result<String, PipelineError>;
}

/// Cleans up leftover transient restore-test, standby, and disaster-recovery directories under
/// `<data_dir>/restore_tests` and `<data_dir>/staging/_{restore_test,standby,disaster}_*`,
/// orphaned non-LOG FULL/DIFF/COPY_ONLY staging directories, and stale downloaded update artifacts
/// under `<data_dir>/updates` on daemon startup (#65, #114).
///
/// Fail-safe LOG protection: any staging directory referenced by `<data_dir>/pending_uploads`,
/// containing `ATTENTION_REQUIRED_LOG_COMMITTED.txt`, containing any `.trn` file, or marked as a
/// non-copy-only `LOG` backup (or when `pending_uploads` cannot be parsed cleanly) is NEVER deleted.
pub fn cleanup_stale_restore_test_dirs(data_dir: &Path) -> usize {
    cleanup_stale_staging_dirs(data_dir, &[])
}

/// Same as [`cleanup_stale_restore_test_dirs`], also inspecting optional custom per-job
/// `temp_staging_dir` roots for orphaned DB2WORM-created FULL/DIFF/COPY_ONLY directories.
pub fn cleanup_stale_staging_dirs(data_dir: &Path, extra_staging_roots: &[PathBuf]) -> usize {
    let mut removed = 0;
    let root = data_dir.join("restore_tests");
    if let Ok(rd) = std::fs::read_dir(&root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && std::fs::remove_dir_all(&p).is_ok() {
                removed += 1;
            }
        }
    }

    // Fail-closed: only inspect regular per-operation backup staging dirs if `pending_uploads`
    // parses cleanly without corrupt/unreadable journals.
    let pending_protected: Option<std::collections::HashSet<PathBuf>> =
        match list_pending_uploads_checked(data_dir, None, None) {
            Ok(records) => {
                let mut set = std::collections::HashSet::new();
                for rec in records {
                    set.insert(rec.staging_dir.clone());
                    if let Ok(canon) = std::fs::canonicalize(&rec.staging_dir) {
                        set.insert(canon);
                    }
                }
                Some(set)
            }
            Err(err) => {
                warn!(
                    error = %err,
                    "Skipping orphaned backup staging cleanup because pending_uploads could not be parsed cleanly"
                );
                None
            }
        };

    let mut staging_roots: Vec<PathBuf> = vec![data_dir.join("staging")];
    for extra in extra_staging_roots {
        if !extra.as_os_str().is_empty() && !staging_roots.iter().any(|existing| existing == extra)
        {
            staging_roots.push(extra.clone());
        }
    }

    for (root_idx, staging) in staging_roots.iter().enumerate() {
        let is_default_staging = root_idx == 0;
        let Ok(rd) = std::fs::read_dir(staging) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            let is_transient_dir = is_default_staging
                && (name_str.starts_with("_restore_test_")
                    || name_str.starts_with("_standby_")
                    || name_str.starts_with("_disaster_"));
            if is_transient_dir {
                if std::fs::remove_dir_all(&p).is_ok() {
                    removed += 1;
                }
                continue;
            }
            let Some(ref protected) = pending_protected else {
                continue;
            };
            if !is_db2worm_op_staging_dir_name(&name_str) {
                continue;
            }
            if protected.contains(&p)
                || std::fs::canonicalize(&p)
                    .ok()
                    .is_some_and(|canon| protected.contains(&canon))
            {
                continue;
            }
            if is_safe_orphaned_non_log_staging_dir(&p) && std::fs::remove_dir_all(&p).is_ok() {
                warn!(
                    staging_dir = %p.display(),
                    "Removed orphaned non-LOG backup staging directory left by a prior crash/restart"
                );
                removed += 1;
            }
        }
    }
    crate::updater::cleanup_stale_update_downloads(data_dir);
    removed
}

fn is_ulid_token(raw: &str) -> bool {
    raw.len() == 26 && raw.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Matches DB2WORM's per-operation staging directory pattern `<op_ulid>_<db>_<backup_ulid>` so
/// user directories inside custom `temp_staging_dir` folders are never touched.
fn is_db2worm_op_staging_dir_name(name: &str) -> bool {
    let Some((first, rest)) = name.split_once('_') else {
        return false;
    };
    let Some((middle, last)) = rest.rsplit_once('_') else {
        return false;
    };
    !middle.is_empty() && is_ulid_token(first) && is_ulid_token(last)
}

fn is_recognized_legacy_non_anchor_artifact(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with("_diff.bak")
        || lower.ends_with("_full.dump")
        || lower.ends_with("_globals.sql")
        || (lower.contains("_diff_") && (lower.ends_with(".7z") || lower.ends_with(".zip")))
}

/// Fail-safe predicate: returns `true` ONLY when `dir` is definitely an orphaned disposable
/// staging directory (`COPY_ONLY`, `DIFF`, PostgreSQL `pg_dump`, or empty pre-backup dir) with
/// zero `.trn` files, zero log-committed markers, zero symlinks, and zero potentially-committed
/// regular MS SQL `FULL` base backups (whose deletion would orphan subsequent `DIFF` backups).
fn is_safe_orphaned_non_log_staging_dir(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut marker: Option<StagingMarker> = None;
    let mut saw_marker_file = false;
    let mut other_files: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            return false;
        };
        if meta.file_type().is_symlink() || meta.is_dir() {
            return false;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case("ATTENTION_REQUIRED_LOG_COMMITTED.txt")
            || name.eq_ignore_ascii_case("ATTENTION_REQUIRED_FULL_BASE_COMMITTED.txt")
        {
            return false;
        }
        if name.to_ascii_lowercase().ends_with(".trn") {
            return false;
        }
        if name == STAGING_MARKER_FILE {
            saw_marker_file = true;
            let Ok(raw) = std::fs::read_to_string(&p) else {
                return false;
            };
            let Ok(parsed) = serde_json::from_str::<StagingMarker>(&raw) else {
                return false;
            };
            marker = Some(parsed);
        } else {
            other_files.push(name);
        }
    }
    if saw_marker_file {
        let Some(m) = marker else {
            return false;
        };
        if m.copy_only {
            return true;
        }
        let has_full_bak = other_files
            .iter()
            .any(|n| n.to_ascii_lowercase().ends_with("_full.bak"));
        let has_full_archive = other_files.iter().any(|n| {
            let lower = n.to_ascii_lowercase();
            lower.contains("_full_")
                && (lower.ends_with(".7z") || lower.ends_with(".zip") || lower.ends_with(".lzl"))
        });
        if m.backup_kind == BackupKind::Diff {
            // Defense-in-depth: even if `broken_chain_behavior = make_full_backup` upgraded a
            // DIFF into a regular MS SQL FULL before crashing, never delete a `*_FULL.bak` or
            // FULL archive whose differential base may already be committed in SQL Server.
            return !has_full_bak && !has_full_archive;
        }
        if m.backup_kind == BackupKind::Full {
            // Regular (non-copy-only) MS SQL FULL may have already changed the differential base.
            // Only remove when empty (crashed before any file was created) or strictly PostgreSQL
            // (`engine == PostgreSql` or `.dump` present and no `.bak`), preserving any
            // potentially-committed MS SQL FULL.
            let has_bak = other_files
                .iter()
                .any(|n| n.to_ascii_lowercase().ends_with(".bak"));
            let has_pg_dump = other_files
                .iter()
                .any(|n| n.to_ascii_lowercase().ends_with(".dump"));
            let is_pg = m.engine == Some(DatabaseEngine::PostgreSql);
            return !has_bak && (other_files.is_empty() || has_pg_dump || is_pg);
        }
        return false;
    }
    other_files
        .iter()
        .all(|name| is_recognized_legacy_non_anchor_artifact(name))
}

/// Pluggable backup producer (MS SQL, PostgreSQL, or deterministic test double).
#[async_trait]
pub trait BackupProducer: Send + Sync {
    async fn produce_backup(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError>;

    /// Produces a backup while notifying `on_irreplaceable_log_committed` immediately after a
    /// non-copy-only `BACKUP LOG` completes (or times out post-dispatch), before verification or
    /// metadata queries run, so staging cleanup is disarmed even on cancellation/panic (#13).
    async fn produce_backup_with_commit_hook(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
        _on_irreplaceable_log_committed: &(dyn Fn(PathBuf) + Send + Sync),
    ) -> Result<ProducedBackup, PipelineError> {
        self.produce_backup(database_name, backup_kind, copy_only, staging_dir)
            .await
    }

    /// Optional post-backup SQL hook executed ONLY after the backup is safely published/journaled
    /// so a hook failure can NEVER trigger staging deletion of an already-truncated regular `.trn` (#114).
    async fn run_after_backup_hook(&self, _database_name: &str) -> Result<(), PipelineError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct BackupJobOutcome {
    pub operation_id: OperationId,
    pub manifest: BackupManifest,
    pub remote_archive_path: String,
    pub remote_manifest_path: String,
    pub staging_cleaned: bool,
    pub retention_deleted: usize,
    pub retention_aborted_no_fresh_full: bool,
}

/// Single-source-of-truth storage factory for daemon jobs and Web UI actions.
/// Priority: `local_path` -> `s3_endpoint` (S3 Object Lock) -> `smb_unc` (Pure-Rust SMB3).
pub async fn open_configured_storage(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    open_configured_storage_with_s3_override(cfg, smb_password, None).await
}

/// Same as [`open_configured_storage`], with optional in-memory one-time S3 credentials
/// `(access_key, secret_key)` so Web UI / Wizard connectivity tests can probe unsaved S3
/// endpoints without exposing stored daemon Vault/env credentials (#92).
pub async fn open_configured_storage_with_s3_override(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    s3_keys_override: Option<(&SecretString, &SecretString)>,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    if let Some(local) = &cfg.storage.local_path {
        return Ok(Box::new(LocalStorageBackend::new(local)?));
    }
    if let Some(endpoint) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bucket = cfg
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PipelineError::InvalidStorageConfig(
                    "`storage.s3_bucket` is required for S3 Object Lock targets.".to_string(),
                )
            })?;
        let region = cfg
            .storage
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("us-east-1");
        let ak_env = cfg
            .storage
            .s3_access_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_ACCESS_KEY");
        let sk_env = cfg
            .storage
            .s3_secret_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_SECRET_KEY");
        let (access_key, secret_key) = if let Some((ak, sk)) = s3_keys_override {
            (ak.expose().to_string(), sk.clone())
        } else {
            let access_key = crate::secrets::resolve_secret(&cfg.data_dir, ak_env)
                .map(|s| s.expose().to_string())
                .ok_or_else(|| {
                    PipelineError::InvalidStorageConfig(format!(
                        "S3 access key '{ak_env}' is missing (set env var or save in Settings -> Secret Vault)."
                    ))
                })?;
            let secret_key =
                crate::secrets::resolve_secret(&cfg.data_dir, sk_env).ok_or_else(|| {
                    PipelineError::InvalidStorageConfig(format!(
                        "S3 secret key '{sk_env}' is missing (set env var or save in Settings -> Secret Vault)."
                    ))
                })?;
            (access_key, secret_key)
        };
        let lock_mode = cfg
            .storage
            .s3_object_lock_mode
            .or(if cfg.storage.worm_lock_days > 0 {
                Some(S3ObjectLockMode::Compliance)
            } else {
                None
            });
        let s3 = S3ObjectLockBackend::new(S3Config {
            endpoint: endpoint.to_string(),
            region: region.to_string(),
            bucket: bucket.to_string(),
            prefix: String::new(),
            access_key_id: access_key,
            secret_access_key: secret_key,
            object_lock_mode: lock_mode,
            retention_days: cfg.storage.worm_lock_days,
            allow_insecure_http: false,
            // `0` activates adaptive S3 multipart sizing (8 MiB < 10 GiB, 16 MiB >= 10 GiB).
            multipart_part_size_bytes: 0,
            ca_cert_path: cfg.storage.s3_ca_cert_path.clone(),
        })?;
        return Ok(Box::new(s3));
    }
    let unc = cfg.storage.smb_unc.as_deref().ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "Configure `storage.local_path`, `storage.s3_endpoint`, or `storage.smb_unc`."
                .to_string(),
        )
    })?;
    let user = cfg.storage.smb_username.as_deref().ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "`storage.smb_username` is required for SMB targets.".to_string(),
        )
    })?;
    let pass = smb_password.ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "SMB password missing (set `DB2WORM_SMB_PASSWORD`).".to_string(),
        )
    })?;
    let mut smb_cfg = Smb3Config::new(unc, user, pass.clone());
    smb_cfg.require_encryption = effective_smb_require_encryption(cfg);
    smb_cfg.adaptive_large_mtu = cfg.storage.smb_adaptive_large_mtu;
    smb_cfg.parallel_streams = cfg
        .storage
        .smb_parallel_streams
        .clamp(1, SMB_MAX_PARALLEL_STREAMS);
    Ok(Box::new(Smb3StorageBackend::connect(&smb_cfg).await?))
}

/// Defense-in-depth runtime guard for SMB3 transport encryption delegating to `db2worm-core`'s
/// Single Source of Truth policy (`smb_transport_requires_encryption`).
#[must_use]
pub fn effective_smb_require_encryption(cfg: &DaemonConfig) -> bool {
    db2worm_core::smb_transport_requires_encryption(
        cfg.network_profile,
        cfg.storage.smb_transport_encryption,
        extract_tailscale_ip_from_storage(&cfg.storage).is_some(),
    )
}

/// Formats negotiated storage transport telemetry (SMB3 dialect/cipher/chunk/streams/resumes or
/// S3 multipart) into a concise human-readable badge for live transfer cards and audit logs.
#[must_use]
pub fn format_transport_telemetry_badge(
    telemetry: &db2worm_storage::StorageTransferTelemetry,
) -> String {
    let mut parts = Vec::new();
    if let Some(ref dialect) = telemetry.dialect {
        parts.push(dialect.clone());
    } else {
        parts.push(telemetry.protocol.to_ascii_uppercase());
    }
    if let Some(ref cipher) = telemetry.encryption_cipher {
        parts.push(cipher.clone());
    }
    if telemetry.effective_chunk_bytes > 0 {
        let kib = telemetry.effective_chunk_bytes / 1024;
        if telemetry.active_streams > 0 {
            parts.push(format!(
                "{kib} KiB × {} stream(s)",
                telemetry.active_streams
            ));
        } else {
            parts.push(format!("{kib} KiB"));
        }
    } else if telemetry.active_streams > 1 {
        parts.push(format!("{} streams", telemetry.active_streams));
    }
    if telemetry.resumes_used > 0 {
        parts.push(format!("{} resume(s)", telemetry.resumes_used));
    }
    parts.join(" · ")
}

/// Formats transfer throughput in decimal SI units (`MB/s (Mbit/s)`) matching NIC/WAN link ratings.
#[must_use]
pub fn format_transfer_throughput(bytes: u64, elapsed: std::time::Duration) -> String {
    if bytes == 0 {
        return "0.0 MB/s (0.0 Mbit/s)".to_string();
    }
    let secs = elapsed.as_secs_f64().max(0.001);
    let mb_per_sec = (bytes as f64) / 1_000_000.0 / secs;
    let mbit_per_sec = (bytes as f64) * 8.0 / 1_000_000.0 / secs;
    format!("{mb_per_sec:.1} MB/s ({mbit_per_sec:.1} Mbit/s)")
}

/// Extracts the configured remote storage host (from `s3_endpoint` or `smb_unc`) when `local_path` is unset (#70).
#[must_use]
pub fn extract_remote_storage_host(cfg: &DaemonConfig) -> Option<String> {
    if cfg.storage.local_path.is_some() {
        return None;
    }
    if let Some(ep) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(authority) = extract_host_from_endpoint(ep)
    {
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            authority.split(':').next().unwrap_or(&authority)
        };
        if !host.is_empty() {
            return Some(host.to_string());
        }
    }
    if let Some(unc) = cfg
        .storage
        .smb_unc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let stripped = unc.trim_start_matches(['\\', '/']);
        let host = stripped.split(['\\', '/']).next().unwrap_or("").trim();
        if !host.is_empty() {
            return Some(host.trim_matches(['[', ']']).to_string());
        }
    }
    None
}

/// Checks network pre-flight (TailscaleStrict or OfflineLan) BEFORE opening any storage connection,
/// verifies `tailscale_target_ip` matches the remote storage host when both are IPs, and returns the
/// full `PreflightReport` so callers surface key-expiry & unattended-mode warnings (#70).
pub async fn check_network_gate(cfg: &DaemonConfig) -> Result<PreflightReport, PipelineError> {
    let storage_host = extract_remote_storage_host(cfg);
    let storage_ip = storage_host
        .as_deref()
        .and_then(|h| h.parse::<IpAddr>().ok());

    let target_ip: IpAddr = match cfg
        .tailscale_target_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let ip: IpAddr = raw.parse().map_err(|e| {
                PipelineError::PreflightBlocked(format!("invalid tailscale_target_ip '{raw}': {e}"))
            })?;
            if cfg.network_profile == NetworkProfile::TailscaleStrict
                && let Some(s_ip) = storage_ip
                && s_ip != ip
            {
                return Err(PipelineError::PreflightBlocked(format!(
                    "tailscale_target_ip ({ip}) does not match configured remote storage host IP ({s_ip}). Update tailscale_target_ip in Settings to '{s_ip}', or switch network_profile to 'offline_lan' if not using Tailscale."
                )));
            }
            ip
        }
        None if cfg.network_profile == NetworkProfile::OfflineLan => {
            storage_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        }
        None => match storage_ip {
            Some(derived) => derived,
            None => {
                return Err(PipelineError::PreflightBlocked(
                    "tailscale_target_ip is required when network_profile = tailscale_strict (or switch network_profile to 'offline_lan' in Settings if not using Tailscale)"
                        .to_string(),
                ));
            }
        },
    };

    let ts_cfg = TailscaleConfig {
        profile: cfg.network_profile,
        ..Default::default()
    };
    let report = match run_preflight(&ts_cfg, target_ip).await {
        Ok(r) => r,
        Err(err) => {
            return Err(PipelineError::PreflightBlocked(format!(
                "{err}. Hint: switch Network Profile to 'Air-Gapped Offline LAN' in Settings if testing without Tailscale, or install/start Tailscale and set the matching Tailscale Target IP."
            )));
        }
    };
    for w in &report.warnings {
        warn!(target_ip = %target_ip, warning = %w, "Tailscale pre-flight warning");
    }
    if !report.passed {
        return Err(PipelineError::PreflightBlocked(format!(
            "{} (Hint: switch Network Profile to 'Air-Gapped Offline LAN' if not using Tailscale, or verify Tailscale Target IP in Settings.)",
            report.errors.join("; ")
        )));
    }
    Ok(report)
}

fn default_pending_archive_format() -> ArchiveFormat {
    ArchiveFormat::SevenZip
}

fn default_pending_subfolder_per_db() -> bool {
    true
}

const fn default_pending_lzlab_zstd_level() -> u8 {
    LZLAB_DEFAULT_ZSTD_LEVEL
}

/// Durable journal entry persisted after a native regular `LOG` backup succeeds so an interrupted
/// compression or upload can be retried before the next `LOG` is taken without losing transactions (#20, #115).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingUploadRecord {
    pub backup_id: BackupId,
    pub database_name: String,
    pub engine: DatabaseEngine,
    pub backup_kind: BackupKind,
    pub is_copy_only: bool,
    pub staging_dir: PathBuf,
    pub local_native_path: PathBuf,
    pub original_file_name: String,
    pub original_size_bytes: u64,
    #[serde(default)]
    pub sidecar_files: Vec<PathBuf>,
    pub mssql_lsn: Option<MsSqlLsnMetadata>,
    #[serde(default)]
    pub source_id: Option<String>,
    #[serde(default)]
    pub pg_globals_status: Option<PgGlobalsStatus>,
    #[serde(default = "default_pending_archive_format")]
    pub archive_format: ArchiveFormat,
    #[serde(default = "default_pending_subfolder_per_db")]
    pub subfolder_per_database: bool,
    #[serde(default)]
    pub local_archive_path: Option<PathBuf>,
    #[serde(default)]
    pub local_recovery_sidecar_path: Option<PathBuf>,
    #[serde(default)]
    pub lzlab_profile: LzLabProfile,
    #[serde(default)]
    pub lzlab_codec: LzLabCodec,
    #[serde(default = "default_pending_lzlab_zstd_level")]
    pub lzlab_zstd_level: u8,
    #[serde(default)]
    pub recovery_parity_k: Option<u8>,
    #[serde(default)]
    pub manifest: Option<BackupManifest>,
    pub server_free_bytes: u64,
    pub created_at_utc: chrono::DateTime<Utc>,
}

fn pending_uploads_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("pending_uploads")
}

fn pending_record_path(data_dir: &Path, backup_id: BackupId) -> PathBuf {
    pending_uploads_dir(data_dir).join(format!("{backup_id}.json"))
}

fn save_pending_record(data_dir: &Path, rec: &PendingUploadRecord) -> Result<(), PipelineError> {
    let dir = pending_uploads_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    let path = pending_record_path(data_dir, rec.backup_id);
    let tmp = dir.join(format!(".{}.tmp", OperationId::new()));
    let json = serde_json::to_string_pretty(rec)
        .map_err(|e| PipelineError::Producer(format!("pending journal serialize: {e}")))?;
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    db2worm_core::atomic_replace_file(&tmp, &path)?;
    #[cfg(unix)]
    {
        std::fs::File::open(&dir)?.sync_all()?;
    }
    Ok(())
}

/// Lists all persisted pending uploads (oldest first) for a specific database (or all DBs when `None`, #20).
pub fn list_pending_uploads(
    data_dir: &Path,
    database_name: Option<&str>,
) -> Vec<PendingUploadRecord> {
    list_pending_uploads_for_source(data_dir, database_name, None)
}

/// Lists persisted pending uploads filtered by database name and optional `source_id` (#20, #103).
/// Fail-closed variant for backup/replay paths: propagates directory read errors and unreadable or
/// corrupt `.json` pending LOG journals so a subsequent `BACKUP LOG` can never skip an un-uploaded
/// truncated `.trn` segment (#53).
pub fn list_pending_uploads_checked(
    data_dir: &Path,
    database_name: Option<&str>,
    source_id: Option<&str>,
) -> Result<Vec<PendingUploadRecord>, PipelineError> {
    let dir = pending_uploads_dir(data_dir);
    if !dir.try_exists()? {
        return Ok(Vec::new());
    }
    let entries = std::fs::read_dir(&dir)?;
    let mut records = Vec::new();
    for entry_res in entries {
        let entry = entry_res?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = std::fs::read_to_string(&path).map_err(|e| {
            PipelineError::Producer(format!(
                "Failed reading pending LOG upload journal '{}': {e}",
                path.display()
            ))
        })?;
        let rec: PendingUploadRecord = serde_json::from_str(&raw).map_err(|e| {
            PipelineError::Producer(format!(
                "Corrupt pending LOG upload journal '{}': {e}",
                path.display()
            ))
        })?;
        if database_name.is_none_or(|db| rec.database_name.eq_ignore_ascii_case(db))
            && source_id.is_none_or(|sid| {
                rec.source_id
                    .as_deref()
                    .is_none_or(|rs| rs.eq_ignore_ascii_case(sid))
            })
        {
            records.push(rec);
        }
    }
    records.sort_by_key(|r| r.created_at_utc);
    Ok(records)
}

/// Best-effort read-only listing of persisted pending uploads for UI/status views (#20, #103).
pub fn list_pending_uploads_for_source(
    data_dir: &Path,
    database_name: Option<&str>,
    source_id: Option<&str>,
) -> Vec<PendingUploadRecord> {
    let dir = pending_uploads_dir(data_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let raw = match std::fs::read_to_string(&path) {
            Ok(r) => r,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "Skipping unreadable pending LOG upload journal in read-only view");
                continue;
            }
        };
        let rec = match serde_json::from_str::<PendingUploadRecord>(&raw) {
            Ok(r) => r,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "Skipping corrupt pending LOG upload journal in read-only view");
                continue;
            }
        };
        if database_name.is_none_or(|db| rec.database_name.eq_ignore_ascii_case(db))
            && source_id.is_none_or(|sid| {
                rec.source_id
                    .as_deref()
                    .is_none_or(|rs| rs.eq_ignore_ascii_case(sid))
            })
        {
            records.push(rec);
        }
    }
    records.sort_by_key(|r| r.created_at_utc);
    records
}

/// Replays any pending regular `LOG` uploads whose compression, upload, or manifest publication was
/// interrupted previously, ensuring zero LSN gaps before taking the next `LOG` (#20, #115).
pub async fn replay_pending_uploads(
    cfg: &DaemonConfig,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: Option<&str>,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
) -> Result<usize, PipelineError> {
    replay_pending_uploads_for_source(
        cfg,
        archiver,
        backend,
        catalog,
        database_name,
        None,
        archive_password,
        observed_worm_level,
    )
    .await
}

/// Replays pending uploads scoped to an optional `source_id`, supporting `ArchiveFormat::SevenZip`,
/// `ArchiveFormat::Zip`, and `ArchiveFormat::None` raw native segments with encryption & atomic manifest publication (#20, #98, #103, #115).
#[allow(clippy::too_many_arguments)]
pub async fn replay_pending_uploads_for_source(
    cfg: &DaemonConfig,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: Option<&str>,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
) -> Result<usize, PipelineError> {
    replay_pending_uploads_with_disk_guard(
        cfg,
        archiver,
        backend,
        catalog,
        database_name,
        source_id,
        archive_password,
        observed_worm_level,
        None,
    )
    .await
}

/// Safely reconstructs a freed native backup + sidecars from a SHA-256-verified cached plaintext
/// archive when `encrypt_archives` was switched from `false` to `true` before a pending upload
/// could finish. Never removes the cached plaintext archive until the native files and updated
/// pending journal are durably written to staging.
async fn reconstruct_native_from_plaintext_archive(
    cfg: &DaemonConfig,
    rec: &mut PendingUploadRecord,
    arch_path: &Path,
    expected_archive_sha256: &str,
    archiver: Option<&SevenZipArchiver>,
    disk_guard: Option<&DiskGuardConfig>,
    op_id: OperationId,
) -> Result<(), PipelineError> {
    let arch = archiver.ok_or_else(|| {
        PipelineError::Producer(
            "7-Zip archiver is required to reconstruct native backup from cached plaintext archive for encrypted replay"
                .to_string(),
        )
    })?;

    let hash_path = arch_path.to_path_buf();
    let (actual_sha, _) = tokio::task::spawn_blocking(move || sha256_file(&hash_path))
        .await
        .map_err(|e| PipelineError::Producer(format!("Hash task join failed: {e}")))??;
    if !actual_sha.eq_ignore_ascii_case(expected_archive_sha256) {
        return Err(PipelineError::Producer(format!(
            "Cached plaintext pending archive '{}' failed SHA-256 verification before encryption upgrade (expected {expected_archive_sha256}, actual {actual_sha})",
            arch_path.display()
        )));
    }

    if let Some(dg) = disk_guard {
        let tier_reserve = match rec.backup_kind {
            BackupKind::Full => dg.full_reserve_bytes,
            BackupKind::Diff => dg.diff_reserve_bytes,
            BackupKind::Log => dg.log_reserve_bytes,
        };
        let required = tier_reserve.saturating_add(rec.original_size_bytes);
        if let Err(err) = check_available_space(&rec.staging_dir, required) {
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
    }

    let recover_dir = rec.staging_dir.join(format!(".reencrypt_{op_id}"));
    struct RecoverDirGuard(PathBuf);
    impl Drop for RecoverDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    std::fs::create_dir_all(&recover_dir)?;
    let _recover_guard = RecoverDirGuard(recover_dir.clone());

    arch.extract_archive(arch_path, &recover_dir, None).await?;

    let expected_native_name = rec
        .local_native_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(rec.original_file_name.as_str());
    let extracted_native = recover_dir.join(expected_native_name);
    let native_meta = std::fs::metadata(&extracted_native).map_err(|_| {
        PipelineError::Producer(format!(
            "Reconstructed plaintext archive '{}' did not contain expected native file '{expected_native_name}'",
            arch_path.display()
        ))
    })?;
    if native_meta.len() != rec.original_size_bytes {
        return Err(PipelineError::Producer(format!(
            "Reconstructed native file '{expected_native_name}' size {} B differs from expected {} B",
            native_meta.len(),
            rec.original_size_bytes
        )));
    }

    let mut sidecar_moves: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(rec.sidecar_files.len());
    for sc in &rec.sidecar_files {
        let Some(sc_name) = sc
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
        else {
            return Err(PipelineError::Producer(format!(
                "Invalid sidecar path '{}' in pending upload record",
                sc.display()
            )));
        };
        let extracted_sc = recover_dir.join(sc_name);
        if !extracted_sc.is_file() {
            return Err(PipelineError::Producer(format!(
                "Reconstructed plaintext archive '{}' is missing expected sidecar '{sc_name}'",
                arch_path.display()
            )));
        }
        sidecar_moves.push((extracted_sc, sc.clone()));
    }

    // Crash-safe ordering:
    // 1) Sync every extracted file INSIDE the private temp dir BEFORE exposing any file at its
    //    final staging path so power loss can never leave an unsynced/incomplete native file.
    // 2) Rename sidecars first and the primary native file LAST so `local_native_path` never
    //    appears until every sidecar is already durably in place.
    // 3) Sync destination parent directories on Unix, then persist the updated pending journal,
    //    and ONLY THEN remove the plaintext archive.
    let mut pre_rename_sync = vec![extracted_native.clone()];
    for (src, _) in &sidecar_moves {
        pre_rename_sync.push(src.clone());
    }
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        for p in pre_rename_sync {
            sync_file_only(&p)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| PipelineError::Producer(format!("Extracted native sync task panicked: {e}")))??;

    let mut parent_sync_targets: Vec<PathBuf> = Vec::with_capacity(sidecar_moves.len() + 1);
    for (src, dst) in sidecar_moves {
        if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        db2worm_core::atomic_replace_file(&src, &dst)?;
        parent_sync_targets.push(dst);
    }
    if let Some(parent) = rec
        .local_native_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    db2worm_core::atomic_replace_file(&extracted_native, &rec.local_native_path)?;
    parent_sync_targets.push(rec.local_native_path.clone());

    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        for p in parent_sync_targets {
            sync_parent_dir(&p)?;
        }
        Ok(())
    })
    .await
    .map_err(|e| PipelineError::Producer(format!("Restored dir sync task panicked: {e}")))??;

    rec.local_archive_path = None;
    rec.manifest = None;
    save_pending_record(&cfg.data_dir, rec)?;
    if arch_path != rec.local_native_path.as_path() {
        let _ = std::fs::remove_file(arch_path);
    }
    Ok(())
}

fn make_transfer_progress_callback(
    progress: Option<&crate::JobProgressHandle>,
    archive_label: String,
) -> Option<TransferProgressCallback> {
    let handle = progress?.clone();
    Some(Arc::new(move |ev| {
        if ev.direction == TransferDirection::VerifyRead && ev.bytes_done == 0 {
            handle.set_phase("verifying_remote", Some(archive_label.clone()));
        }
        handle.update_transfer_progress(ev.direction, ev.bytes_done, ev.total_bytes);
    }))
}

/// Same as [`replay_pending_uploads_for_source`], optionally enforcing Layer 2 pre-compression
/// DiskGuard and the 5-second emergency disk-floor watchdog when compressing pending `.trn`/`.bak`
/// segments (such as a committed regular MS SQL `FULL` whose initial compression aborted on low disk).
#[allow(clippy::too_many_arguments)]
pub async fn replay_pending_uploads_with_disk_guard(
    cfg: &DaemonConfig,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: Option<&str>,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    disk_guard: Option<&DiskGuardConfig>,
) -> Result<usize, PipelineError> {
    replay_pending_uploads_with_disk_guard_and_progress(
        cfg,
        archiver,
        backend,
        catalog,
        database_name,
        source_id,
        archive_password,
        observed_worm_level,
        disk_guard,
        None,
    )
    .await
}

/// Same as [`replay_pending_uploads_with_disk_guard`], additionally publishing live upload &
/// remote SHA-256 verification progress to `progress` so replayed multi-GB segments remain visible in the UI.
#[allow(clippy::too_many_arguments)]
pub async fn replay_pending_uploads_with_disk_guard_and_progress(
    cfg: &DaemonConfig,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: Option<&str>,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    disk_guard: Option<&DiskGuardConfig>,
    progress: Option<&crate::JobProgressHandle>,
) -> Result<usize, PipelineError> {
    replay_pending_uploads_with_options(
        cfg,
        archiver,
        backend,
        catalog,
        database_name,
        source_id,
        archive_password,
        observed_worm_level,
        disk_guard,
        progress,
        false,
    )
    .await
}

/// Same as [`replay_pending_uploads_with_disk_guard_and_progress`], additionally propagating
/// an explicit operator `override_stuck_part_breaker` flag to `UploadOptions` when recovering
/// from WORM-locked `.part` leftovers.
#[allow(clippy::too_many_arguments)]
pub async fn replay_pending_uploads_with_options(
    cfg: &DaemonConfig,
    archiver: Option<&SevenZipArchiver>,
    backend: &dyn StorageBackend,
    catalog: &Mutex<CatalogStore>,
    database_name: Option<&str>,
    source_id: Option<&str>,
    archive_password: Option<&SecretString>,
    observed_worm_level: WormProtectionLevel,
    disk_guard: Option<&DiskGuardConfig>,
    progress: Option<&crate::JobProgressHandle>,
    override_stuck_part_breaker: bool,
) -> Result<usize, PipelineError> {
    let pending = list_pending_uploads_checked(&cfg.data_dir, database_name, source_id)?;
    if pending.is_empty() {
        return Ok(0);
    }
    if cfg.encrypt_archives && archive_password.is_none_or(|p| p.expose().trim().is_empty()) {
        return Err(PipelineError::MissingArchivePassword);
    }

    let mut replayed = 0usize;
    let honest_worm = cfg.storage.vendor_profile.clamp_level(observed_worm_level);

    for mut rec in pending {
        let op_id = OperationId::new();
        // If `encrypt_archives` is now active while a pending segment was created under an
        // unencrypted format (`None` or `LzLab`), safely upgrade it to encrypted `SevenZip`
        // whenever its intact native input is still on disk and 7-Zip is available — preventing
        // format/encryption switches from permanently wedging the MS SQL LOG chain.
        if cfg.encrypt_archives
            && matches!(
                rec.archive_format,
                ArchiveFormat::None | ArchiveFormat::LzLab
            )
        {
            let native_complete = rec.local_native_path.is_file()
                && std::fs::metadata(&rec.local_native_path)
                    .is_ok_and(|meta| meta.len() == rec.original_size_bytes)
                && rec.sidecar_files.iter().all(|sc| sc.is_file());
            let has_7z = archiver.is_some()
                || SevenZipConfig::discover()
                    .and_then(SevenZipArchiver::new)
                    .is_ok();
            if !native_complete || !has_7z {
                return Err(PipelineError::UnencryptedArchiveRejected);
            }
            warn!(
                operation_id = %op_id,
                backup_id = %rec.backup_id,
                previous_format = ?rec.archive_format,
                "Pending segment used unencrypted format while encrypt_archives = true; upgrading replay to encrypted 7-Zip from intact native input"
            );
            let mut durable_paths = vec![rec.local_native_path.clone()];
            durable_paths.extend(rec.sidecar_files.iter().cloned());
            tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                for p in durable_paths {
                    sync_file_and_parent_dir(&p)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| PipelineError::Producer(format!("Native sync task panicked: {e}")))??;
            let stale_arch = rec.local_archive_path.take();
            let stale_sc = rec.local_recovery_sidecar_path.take();
            rec.manifest = None;
            rec.archive_format = ArchiveFormat::SevenZip;
            save_pending_record(&cfg.data_dir, &rec)?;
            if let Some(arch) = stale_arch
                && arch != rec.local_native_path
            {
                let _ = std::fs::remove_file(&arch);
            }
            if let Some(sc) = stale_sc {
                let _ = std::fs::remove_file(&sc);
            }
        }
        // 1) Ensure encrypted/compressed archive (or raw native file) + optional recovery sidecar + manifest exist locally
        //    (never reuse a plaintext cache when encryption is enabled, #98).
        let cached_pair = match (&rec.local_archive_path, &rec.manifest) {
            (Some(arch), Some(m))
                if arch.is_file()
                    && (m.recovery_sidecar.is_none()
                        || rec
                            .local_recovery_sidecar_path
                            .as_ref()
                            .is_some_and(|p| p.is_file())) =>
            {
                Some((
                    arch.clone(),
                    rec.local_recovery_sidecar_path.clone(),
                    m.clone(),
                ))
            }
            _ => None,
        };
        let cached_valid = match cached_pair {
            Some((arch, sc_opt, m)) if cfg.encrypt_archives && !m.encrypted => {
                let native_complete = rec.local_native_path.is_file()
                    && std::fs::metadata(&rec.local_native_path)
                        .is_ok_and(|meta| meta.len() == rec.original_size_bytes)
                    && rec.sidecar_files.iter().all(|sc| sc.is_file());
                if !native_complete {
                    if arch == rec.local_native_path {
                        return Err(PipelineError::UnencryptedArchiveRejected);
                    }
                    warn!(
                        operation_id = %op_id,
                        backup_id = %rec.backup_id,
                        "Cached pending archive is unencrypted while encrypt_archives = true and native input is absent/incomplete; reconstructing native input for encrypted recompression"
                    );
                    reconstruct_native_from_plaintext_archive(
                        cfg,
                        &mut rec,
                        &arch,
                        &m.archive_sha256,
                        archiver,
                        disk_guard,
                        op_id,
                    )
                    .await?;
                } else {
                    warn!(
                        operation_id = %op_id,
                        backup_id = %rec.backup_id,
                        "Cached pending archive is unencrypted while encrypt_archives = true; re-compressing encrypted (#98)"
                    );
                    // Ensure native files & updated journal are durable before removing the plaintext archive.
                    let mut durable_paths = vec![rec.local_native_path.clone()];
                    durable_paths.extend(rec.sidecar_files.iter().cloned());
                    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
                        for p in durable_paths {
                            sync_file_and_parent_dir(&p)?;
                        }
                        Ok(())
                    })
                    .await
                    .map_err(|e| {
                        PipelineError::Producer(format!("Native sync task panicked: {e}"))
                    })??;
                    rec.local_archive_path = None;
                    rec.local_recovery_sidecar_path = None;
                    rec.manifest = None;
                    save_pending_record(&cfg.data_dir, &rec)?;
                    if arch != rec.local_native_path {
                        let _ = std::fs::remove_file(&arch);
                    }
                    if let Some(sc_path) = sc_opt {
                        let _ = std::fs::remove_file(&sc_path);
                    }
                }
                None
            }
            other => other,
        };
        let (local_archive_path, local_sidecar_path, mut manifest) = match cached_valid {
            Some(triple) => triple,
            None => {
                if !rec.local_native_path.is_file() {
                    // If a prior run crashed after remote WORM verification + staging deletion but
                    // before deleting the pending `.json` journal, verify remote archive+manifest
                    // and finalize cleanly instead of wedging the LOG chain permanently (#24).
                    if let Some(mut m) = rec.manifest.clone() {
                        let clean_base = db2worm_storage::normalize_rel_path(&cfg.storage.subdir)?;
                        let target_dir = if rec.subfolder_per_database {
                            db2worm_storage::join_rel(
                                &db2worm_storage::join_rel(
                                    &clean_base,
                                    &sanitize_identifier(&m.database_name),
                                ),
                                m.backup_kind.as_str(),
                            )
                        } else {
                            db2worm_storage::join_rel(&clean_base, m.backup_kind.as_str())
                        };
                        let archive_rel =
                            db2worm_storage::join_rel(&target_dir, &m.archive_file_name);
                        let manifest_rel =
                            db2worm_storage::join_rel(&target_dir, &m.manifest_file_name());
                        if backend.file_size(&archive_rel).await? == Some(m.archive_size_bytes)
                            && backend.file_size(&manifest_rel).await?.unwrap_or(0) > 0
                        {
                            let (remote_sha, _) =
                                backend.compute_remote_sha256(&archive_rel).await?;
                            if remote_sha.eq_ignore_ascii_case(&m.archive_sha256) {
                                // Refresh per-object WORM lock metadata from the already-published remote manifest
                                // and live backend HEAD check so the SQLite catalog matches WORM ground truth.
                                if let Ok(raw) =
                                    backend.read_bytes_capped(&manifest_rel, 1024 * 1024).await
                                    && let Ok(text) = String::from_utf8(raw)
                                    && let Ok(remote_m) = BackupManifest::from_json(&text)
                                {
                                    m.worm_lock_until_utc = remote_m.worm_lock_until_utc;
                                }
                                let verified_status = backend
                                    .verify_artifact_lock_status(&archive_rel)
                                    .await
                                    .ok()
                                    .flatten();
                                let verified_worm = verified_status
                                    .map(|s| cfg.storage.vendor_profile.clamp_level(s.level))
                                    .unwrap_or(m.worm_level_at_upload);
                                if !matches!(
                                    verified_worm,
                                    WormProtectionLevel::Configured | WormProtectionLevel::Verified
                                ) {
                                    m.worm_lock_until_utc = None;
                                } else if m.worm_lock_until_utc.is_none() {
                                    m.worm_lock_until_utc =
                                        verified_status.and_then(|s| s.retain_until_utc);
                                }
                                let mut sidecar_warning: Option<String> = None;
                                if let Some(ref sc) = m.recovery_sidecar {
                                    let sidecar_rel =
                                        db2worm_storage::join_rel(&target_dir, &sc.file_name);
                                    let sc_present =
                                        backend.file_size(&sidecar_rel).await.ok().flatten()
                                            == Some(sc.size_bytes);
                                    if !sc_present {
                                        let msg = format!(
                                            "Finalized already-published {} segment '{}' ({}), but recovery sidecar '{}' is missing or size-mismatched on WORM storage",
                                            m.backup_kind.as_str(),
                                            m.database_name,
                                            m.archive_file_name,
                                            sc.file_name
                                        );
                                        warn!(
                                            operation_id = %op_id,
                                            db = %m.database_name,
                                            sidecar = %sidecar_rel,
                                            "{msg}"
                                        );
                                        sidecar_warning = Some(msg);
                                    }
                                }
                                if let Ok(cat) = catalog.lock() {
                                    cat.record_backup(&cfg.storage.target_id, &archive_rel, &m)?;
                                    if verified_worm != m.worm_level_at_upload {
                                        let _ = cat.update_worm_level(
                                            m.backup_id,
                                            &cfg.storage.target_id,
                                            verified_worm,
                                        );
                                    }
                                    if let Some(warn_msg) = sidecar_warning {
                                        let _ = cat.record_audit_event(&AuditEvent::failure(
                                            op_id,
                                            "backup.pending_sidecar_missing",
                                            "W_SIDECAR_MISSING",
                                            warn_msg,
                                        ));
                                    }
                                    let _ = cat.record_audit_event(&AuditEvent::success(
                                        op_id,
                                        "backup.pending_replayed",
                                        format!(
                                            "Finalized already-published {} segment '{}' ({})",
                                            m.backup_kind.as_str(),
                                            m.database_name,
                                            m.archive_file_name
                                        ),
                                    ));
                                }
                                let _ = std::fs::remove_file(pending_record_path(
                                    &cfg.data_dir,
                                    rec.backup_id,
                                ));
                                let _ = std::fs::remove_dir_all(&rec.staging_dir);
                                replayed += 1;
                                continue;
                            }
                        }
                    }
                    return Err(PipelineError::Producer(format!(
                        "Pending {} segment '{}' is missing its native file '{}' on disk — manual investigation required before continuing log chain",
                        rec.backup_kind.as_str(),
                        rec.backup_id,
                        rec.local_native_path.display()
                    )));
                }
                let base_stem = format!(
                    "{}_{}_{}_{}",
                    sanitize_identifier(&rec.database_name),
                    rec.backup_kind.as_str(),
                    rec.created_at_utc.format("%Y%m%dT%H%M%SZ"),
                    rec.backup_id
                );
                let replay_lzlab = if rec.archive_format == ArchiveFormat::LzLab
                    || rec.recovery_parity_k.is_some()
                {
                    let lz = resolve_lzlab_archiver(cfg, None, true)
                        .map_err(PipelineError::Producer)?
                        .ok_or_else(|| {
                            PipelineError::Producer(
                                "LZLab Beta CLI is required to replay pending LZLab segment"
                                    .to_string(),
                            )
                        })?;
                    ensure_lzlab_self_tested(&cfg.data_dir, &lz)
                        .await
                        .map_err(PipelineError::Producer)?;
                    Some(lz)
                } else {
                    None
                };

                let mut v2_codec: Option<ArchiveCodec> = None;
                let mut v2_orig_sha: Option<String> = None;
                let mut v2_sidecar: Option<RecoverySidecarMetadata> = None;
                let mut replay_sidecar_path: Option<PathBuf> = None;

                let (
                    archive_file_name,
                    arch_path,
                    packed_size,
                    packed_sha256,
                    packed_encrypted,
                    packed_header_encrypted,
                    packed_level,
                    pg_globals_status,
                ) = match rec.archive_format {
                    ArchiveFormat::None => {
                        if cfg.encrypt_archives {
                            return Err(PipelineError::UnencryptedArchiveRejected);
                        }
                        let default_ext = match rec.backup_kind {
                            BackupKind::Log => "trn",
                            BackupKind::Full | BackupKind::Diff => "bak",
                        };
                        let native_ext = Path::new(&rec.original_file_name)
                            .extension()
                            .and_then(|e| e.to_str())
                            .unwrap_or(default_ext);
                        let fname = format!("{base_stem}.{native_ext}");
                        let hash_path = rec.local_native_path.clone();
                        let (sha, size) =
                            tokio::task::spawn_blocking(move || sha256_file(&hash_path))
                                .await
                                .map_err(|e| {
                                    PipelineError::Producer(format!("Hash task join failed: {e}"))
                                })??;
                        let pg_status = match &rec.pg_globals_status {
                            Some(
                                PgGlobalsStatus::Included
                                | PgGlobalsStatus::IncludedNoRolePasswords,
                            ) => Some(PgGlobalsStatus::Skipped),
                            other => other.clone(),
                        };
                        (
                            fname,
                            rec.local_native_path.clone(),
                            size,
                            sha,
                            false,
                            false,
                            0u8,
                            pg_status,
                        )
                    }
                    ArchiveFormat::LzLab => {
                        if cfg.encrypt_archives {
                            return Err(PipelineError::UnencryptedArchiveRejected);
                        }
                        let lz = replay_lzlab.as_ref().ok_or_else(|| {
                            PipelineError::Producer(
                                "LZLab CLI is required to replay pending .lzl segment".to_string(),
                            )
                        })?;
                        let eff_k = rec.recovery_parity_k.unwrap_or(LZLAB_DEFAULT_PARITY_K);
                        let native_bytes = std::fs::metadata(&rec.local_native_path)
                            .map(|m| m.len())
                            .unwrap_or(rec.original_size_bytes);
                        let plan = lz
                            .plan_pack(
                                rec.lzlab_profile,
                                rec.lzlab_codec,
                                rec.lzlab_zstd_level,
                                native_bytes,
                                eff_k,
                            )
                            .await
                            .map_err(PipelineError::LzLab)?;
                        if let Some(dg) = disk_guard {
                            let (a_max, r_max) =
                                estimate_lzlab_lzl_and_lzr_upper_bounds(native_bytes, eff_k)
                                    .map_err(PipelineError::Producer)?;
                            let lz_required = a_max
                                .saturating_add(r_max.saturating_mul(2))
                                .max(plan.extra_disk_bytes)
                                .saturating_add(reserve_for_backup_kind(dg, rec.backup_kind));
                            if let Err(err) = check_available_space(&rec.staging_dir, lz_required) {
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
                        }
                        let fname = format!("{base_stem}.lzl");
                        let lzr_name = format!("{base_stem}.lzr");
                        let out_lzl = rec.staging_dir.join(&fname);
                        let out_lzr = rec.staging_dir.join(&lzr_name);
                        let _ = std::fs::remove_file(&out_lzl);
                        let _ = std::fs::remove_file(&out_lzr);
                        let emergency_floor = disk_guard
                            .map(DiskGuardConfig::emergency_floor_bytes)
                            .unwrap_or(0);
                        let replay_hooks = ArchiveProgressHooks {
                            disk_floor: (emergency_floor > 0)
                                .then_some((rec.staging_dir.as_path(), emergency_floor)),
                            ..Default::default()
                        };
                        let packed = match lz
                            .pack_verified_with_codec(
                                &rec.local_native_path,
                                &out_lzl,
                                &out_lzr,
                                rec.lzlab_profile,
                                rec.lzlab_codec,
                                rec.lzlab_zstd_level,
                                eff_k,
                                &replay_hooks,
                            )
                            .await
                        {
                            Ok(p) => p,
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
                        v2_codec = Some(ArchiveCodec::LzLabV1);
                        v2_orig_sha = Some(packed.original_sha256);
                        v2_sidecar = Some(RecoverySidecarMetadata {
                            file_name: lzr_name,
                            size_bytes: packed.sidecar_size_bytes,
                            sha256: packed.sidecar_sha256,
                            format: RecoverySidecarFormat::Lzlr01,
                            parity_k: packed.parity_k,
                            tool_version: packed.tool_version,
                            tool_sha256: Some(packed.tool_sha256),
                            status: RecoveryProtectionStatus::Verified,
                        });
                        replay_sidecar_path = Some(packed.sidecar_path);
                        let pg_status = match &rec.pg_globals_status {
                            Some(
                                PgGlobalsStatus::Included
                                | PgGlobalsStatus::IncludedNoRolePasswords,
                            ) => Some(PgGlobalsStatus::Skipped),
                            other => other.clone(),
                        };
                        (
                            fname,
                            packed.archive_path,
                            packed.archive_size_bytes,
                            packed.archive_sha256,
                            false,
                            false,
                            rec.lzlab_zstd_level,
                            pg_status,
                        )
                    }
                    ArchiveFormat::SevenZip | ArchiveFormat::Zip => {
                        let fallback_archiver;
                        let arch = match archiver {
                            Some(a) => a,
                            None => {
                                fallback_archiver = SevenZipConfig::discover()
                                    .and_then(SevenZipArchiver::new)
                                    .map_err(|err| {
                                        PipelineError::Producer(format!(
                                            "7-Zip archiver is required to replay pending 7z/zip segment: {err}"
                                        ))
                                    })?;
                                &fallback_archiver
                            }
                        };
                        let desired_kind = match rec.archive_format {
                            ArchiveFormat::Zip => ArchiveFormatKind::Zip,
                            ArchiveFormat::SevenZip
                            | ArchiveFormat::None
                            | ArchiveFormat::LzLab => ArchiveFormatKind::SevenZip,
                        };
                        let ext = match desired_kind {
                            ArchiveFormatKind::Zip => "zip",
                            ArchiveFormatKind::SevenZip => "7z",
                        };
                        // Build a replay archiver matching `rec.archive_format` so changing a job
                        // between `7z` and `zip` never writes a container mismatched with its extension (#24).
                        let owned_replay_archiver;
                        let replay_arch = if arch.config().format == desired_kind {
                            arch
                        } else {
                            let mut replay_cfg = arch.config().clone();
                            replay_cfg.format = desired_kind;
                            replay_cfg.extra_switches.clear();
                            owned_replay_archiver = SevenZipArchiver::new(replay_cfg)?;
                            &owned_replay_archiver
                        };
                        if let Some(dg) = disk_guard {
                            let mut native_total_bytes = std::fs::metadata(&rec.local_native_path)
                                .map(|m| m.len())
                                .unwrap_or(rec.original_size_bytes);
                            for sc in &rec.sidecar_files {
                                if let Ok(m) = std::fs::metadata(sc) {
                                    native_total_bytes = native_total_bytes.saturating_add(m.len());
                                }
                            }
                            let comp_required = required_compression_staging_bytes(
                                native_total_bytes,
                                rec.backup_kind,
                                replay_arch.config().compression_level,
                                dg,
                            );
                            if let Err(err) = check_available_space(&rec.staging_dir, comp_required)
                            {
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
                        }
                        let fname = format!("{base_stem}.{ext}");
                        let out_path = rec.staging_dir.join(&fname);
                        let _ = std::fs::remove_file(&out_path);
                        let emergency_floor = disk_guard
                            .map(DiskGuardConfig::emergency_floor_bytes)
                            .unwrap_or(0);
                        let replay_hooks = ArchiveProgressHooks {
                            disk_floor: (emergency_floor > 0)
                                .then_some((rec.staging_dir.as_path(), emergency_floor)),
                            ..Default::default()
                        };
                        let packed = match replay_arch
                            .compress_files_with_hooks(
                                &rec.local_native_path,
                                &rec.sidecar_files,
                                &out_path,
                                archive_password,
                                &replay_hooks,
                            )
                            .await
                        {
                            Ok(p) => p,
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
                            out_path,
                            packed.archive_size_bytes,
                            packed.archive_sha256,
                            packed.encrypted,
                            packed.header_encrypted,
                            packed.compression_level,
                            rec.pg_globals_status.clone(),
                        )
                    }
                };
                // Path 1 on replay: attach `.lzf` detached parity if configured on 7z/zip/none!
                if rec.archive_format != ArchiveFormat::LzLab
                    && let Some(k) = rec.recovery_parity_k
                {
                    let lz = replay_lzlab.as_ref().ok_or_else(|| {
                        PipelineError::Producer(
                            "LZLab CLI is required to regenerate .lzf parity on pending replay"
                                .to_string(),
                        )
                    })?;
                    if let Some(dg) = disk_guard {
                        let est_lzf = estimate_lzlab_lzf_bytes(packed_size, k)
                            .map_err(PipelineError::Producer)?;
                        let lzf_required =
                            est_lzf.saturating_add(reserve_for_backup_kind(dg, rec.backup_kind));
                        if let Err(err) = check_available_space(&rec.staging_dir, lzf_required) {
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
                    }
                    let lzf_name = format!("{archive_file_name}.lzf");
                    let lzf_path = rec.staging_dir.join(&lzf_name);
                    let _ = std::fs::remove_file(&lzf_path);
                    let emergency_floor = disk_guard
                        .map(DiskGuardConfig::emergency_floor_bytes)
                        .unwrap_or(0);
                    let replay_lzf_hooks = ArchiveProgressHooks {
                        disk_floor: (emergency_floor > 0)
                            .then_some((rec.staging_dir.as_path(), emergency_floor)),
                        ..Default::default()
                    };
                    let sc = match lz
                        .protect_file(&arch_path, &lzf_path, k, &packed_sha256, &replay_lzf_hooks)
                        .await
                    {
                        Ok(sc) => sc,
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
                    v2_codec = Some(match rec.archive_format {
                        ArchiveFormat::SevenZip => ArchiveCodec::SevenZip,
                        ArchiveFormat::Zip => ArchiveCodec::Zip,
                        ArchiveFormat::None => ArchiveCodec::None,
                        ArchiveFormat::LzLab => ArchiveCodec::LzLabV1,
                    });
                    if rec.archive_format == ArchiveFormat::None {
                        v2_orig_sha = Some(packed_sha256.clone());
                    }
                    v2_sidecar = Some(RecoverySidecarMetadata {
                        file_name: lzf_name,
                        size_bytes: sc.sidecar_size_bytes,
                        sha256: sc.sidecar_sha256,
                        format: RecoverySidecarFormat::Lzrf01,
                        parity_k: sc.parity_k,
                        tool_version: sc.tool_version,
                        tool_sha256: Some(sc.tool_sha256),
                        status: RecoveryProtectionStatus::Verified,
                    });
                    replay_sidecar_path = Some(sc.sidecar_path);
                }

                let schema_version = if v2_codec.is_some() || v2_sidecar.is_some() {
                    MANIFEST_SCHEMA_VERSION_V2
                } else {
                    MANIFEST_SCHEMA_VERSION
                };
                let manifest = BackupManifest {
                    schema_version,
                    backup_id: rec.backup_id,
                    engine: rec.engine,
                    database_name: rec.database_name.clone(),
                    backup_kind: rec.backup_kind,
                    is_copy_only: rec.is_copy_only,
                    created_at_utc: rec.created_at_utc,
                    created_at_epoch: rec.created_at_utc.timestamp(),
                    archive_file_name,
                    archive_size_bytes: packed_size,
                    archive_sha256: packed_sha256,
                    original_file_name: rec.original_file_name.clone(),
                    original_size_bytes: rec.original_size_bytes,
                    encrypted: packed_encrypted,
                    header_encrypted: packed_header_encrypted,
                    compression_level: packed_level,
                    server_free_bytes: rec.server_free_bytes,
                    worm_level_at_upload: honest_worm,
                    mssql_lsn: rec.mssql_lsn.clone(),
                    tool_version: env!("CARGO_PKG_VERSION").to_string(),
                    source_id: rec.source_id.clone(),
                    pg_globals_status,
                    archive_codec: v2_codec,
                    original_sha256: v2_orig_sha,
                    recovery_sidecar: v2_sidecar,
                    lzlab_variant: (v2_codec == Some(ArchiveCodec::LzLabV1)).then_some(
                        LzLabArchiveVariant {
                            profile: rec.lzlab_profile,
                            codec: rec.lzlab_codec,
                        },
                    ),
                    // Frozen right when the remote object is actually uploaded (below), not from
                    // the potentially days-old `rec.created_at_utc`.
                    worm_lock_until_utc: None,
                };
                let archive_durable = sync_verified_archive_durable(
                    rec.archive_format,
                    &arch_path,
                    replay_sidecar_path.as_deref(),
                    &rec.local_native_path,
                    op_id,
                    &manifest.database_name,
                )
                .await;
                if archive_durable {
                    rec.local_archive_path = Some(arch_path.clone());
                    rec.local_recovery_sidecar_path = replay_sidecar_path.clone();
                    rec.manifest = Some(manifest.clone());
                    save_pending_record(&cfg.data_dir, &rec)?;
                    cleanup_native_after_verified_archive(
                        rec.archive_format,
                        &arch_path,
                        &rec.local_native_path,
                        &rec.sidecar_files,
                        op_id,
                        &manifest.database_name,
                    );
                }
                (arch_path, replay_sidecar_path, manifest)
            }
        };

        // 2) Publish idempotently: if the final archive (and no sidecar) already landed before a prior manifest crash (#20),
        // verify remote SHA-256 and publish only the missing `.manifest.json`; otherwise run atomic upload
        // (which natively handles idempotent WORM pair reuse when a recovery sidecar is present)!
        let clean_base = db2worm_storage::normalize_rel_path(&cfg.storage.subdir)?;
        let target_dir = if rec.subfolder_per_database {
            db2worm_storage::join_rel(
                &db2worm_storage::join_rel(
                    &clean_base,
                    &sanitize_identifier(&manifest.database_name),
                ),
                manifest.backup_kind.as_str(),
            )
        } else {
            db2worm_storage::join_rel(&clean_base, manifest.backup_kind.as_str())
        };
        let archive_rel = db2worm_storage::join_rel(&target_dir, &manifest.archive_file_name);
        let manifest_rel = db2worm_storage::join_rel(&target_dir, &manifest.manifest_file_name());

        let (replay_throughput, replay_verified_worm_status) = if manifest
            .recovery_sidecar
            .is_none()
            && backend.file_size(&archive_rel).await? == Some(manifest.archive_size_bytes)
        {
            let (remote_sha, _) = backend.compute_remote_sha256(&archive_rel).await?;
            if !remote_sha.eq_ignore_ascii_case(&manifest.archive_sha256) {
                return Err(PipelineError::Storage(
                    StorageError::RemoteChecksumMismatch {
                        path: archive_rel,
                        expected: manifest.archive_sha256,
                        actual: remote_sha,
                    },
                ));
            }
            let verified_status = backend
                .verify_artifact_lock_status(&archive_rel)
                .await
                .ok()
                .flatten();
            if backend.file_size(&manifest_rel).await?.unwrap_or(0) == 0 {
                if let Some(lock_status) = verified_status {
                    let eff_level = cfg.storage.vendor_profile.clamp_level(lock_status.level);
                    manifest.worm_lock_until_utc = if matches!(
                        eff_level,
                        WormProtectionLevel::Configured | WormProtectionLevel::Verified
                    ) {
                        lock_status
                            .retain_until_utc
                            .or(manifest.worm_lock_until_utc)
                    } else {
                        None
                    };
                }
                let manifest_json = manifest.to_pretty_json()?;
                if backend.supports_atomic_direct_put() {
                    match backend
                        .write_bytes(&manifest_rel, manifest_json.as_bytes())
                        .await
                    {
                        Ok(()) | Err(StorageError::AlreadyExists(_)) => {}
                        Err(err) => return Err(PipelineError::Storage(err)),
                    }
                } else {
                    // Atomic `.part` -> `rename_no_replace` manifest publish on SMB/local shares (#98),
                    // using a per-attempt nonce so a WORM-locked leftover `.part` never deadlocks retries (#53).
                    let op_str = op_id.to_string();
                    let nonce = op_str.get(18..26).unwrap_or(op_str.as_str());
                    let manifest_part = {
                        let base_name = manifest_rel.rsplit('/').next().unwrap_or(&manifest_rel);
                        let parent = manifest_rel.rsplit_once('/').map_or("", |(dir, _)| dir);
                        let part_name = if base_name.len() + nonce.len() + 6 <= 255 {
                            format!("{base_name}.{nonce}.part")
                        } else {
                            format!(".db2worm_m_{nonce}.part")
                        };
                        db2worm_storage::join_rel(parent, &part_name)
                    };
                    if let Err(err) = backend
                        .write_bytes(&manifest_part, manifest_json.as_bytes())
                        .await
                    {
                        let _ = backend.delete_file(&manifest_part).await;
                        return Err(PipelineError::Storage(err));
                    }
                    match backend
                        .rename_no_replace(&manifest_part, &manifest_rel)
                        .await
                    {
                        Ok(()) => {}
                        Err(StorageError::AlreadyExists(_)) => {
                            let _ = backend.delete_file(&manifest_part).await;
                        }
                        Err(err) => {
                            let _ = backend.delete_file(&manifest_part).await;
                            return Err(PipelineError::Storage(err));
                        }
                    }
                }
            } else if let Ok(raw) = backend.read_bytes_capped(&manifest_rel, 1024 * 1024).await
                && let Ok(text) = String::from_utf8(raw)
                && let Ok(remote_m) = BackupManifest::from_json(&text)
            {
                manifest.worm_lock_until_utc = remote_m.worm_lock_until_utc;
            }
            (None, verified_status)
        } else {
            // Freeze policy-backed WORM lock expiry at actual remote upload time when the archive
            // is being uploaded for the first time (never from a potentially days-old `created_at_utc`).
            // If the remote archive already landed during an earlier interrupted attempt, keep the
            // earlier recorded deadline (or let S3 HEAD override it inside `upload_backup_atomic`).
            let archive_already_on_remote = backend.file_size(&archive_rel).await?.is_some();
            if !archive_already_on_remote {
                let effective_upload_worm = cfg
                    .storage
                    .vendor_profile
                    .clamp_level(manifest.worm_level_at_upload);
                manifest.worm_lock_until_utc = initial_worm_lock_until(
                    effective_upload_worm,
                    cfg.storage.worm_lock_days,
                    Utc::now(),
                );
                // Durably persist the refreshed upload-time lock deadline in the pending journal
                // BEFORE uploading so a crash between archive upload and manifest publication
                // never reverts to a stale/missing deadline on the next replay attempt.
                rec.manifest = Some(manifest.clone());
                save_pending_record(&cfg.data_dir, &rec)?;
            }
            let upload_opts = UploadOptions {
                subfolder_per_database: rec.subfolder_per_database,
                verify_remote_archive_sha256: cfg.storage.remote_verify_mode
                    == RemoteVerifyMode::FullSha256,
                local_recovery_sidecar_path: local_sidecar_path.clone(),
                allow_idempotent_retry: true,
                override_stuck_part_breaker,
                ..Default::default()
            };
            let replay_label = format!("Replay: {}", manifest.archive_file_name);
            if let Some(p) = progress {
                p.set_protected_phase(Some(crate::ProtectedCancelPhase::Uploading));
                p.set_phase("uploading", Some(replay_label.clone()));
                if let Some(ref pre_tel) = backend.transport_telemetry().await {
                    p.set_transport_detail(Some(format_transport_telemetry_badge(pre_tel)));
                }
            }
            let upload_started = Instant::now();
            let progress_cb = make_transfer_progress_callback(progress, replay_label);
            let upload_res = upload_backup_atomic_with_progress(
                backend,
                &cfg.storage.subdir,
                &local_archive_path,
                &manifest,
                &upload_opts,
                progress_cb,
            )
            .await;
            if let Some(p) = progress {
                if let Some(ref post_tel) = backend.transport_telemetry().await {
                    p.set_transport_detail(Some(format_transport_telemetry_badge(post_tel)));
                }
                p.clear_transfer_progress();
                p.set_protected_phase(None);
            }
            let uploaded = upload_res?;
            manifest.worm_lock_until_utc = uploaded.published_worm_lock_until_utc;
            let upload_elapsed = upload_started.elapsed();
            let throughput =
                format_transfer_throughput(manifest.archive_size_bytes, upload_elapsed);
            info!(
                operation_id = %op_id,
                db = %manifest.database_name,
                archive = %manifest.archive_file_name,
                size_bytes = manifest.archive_size_bytes,
                upload_elapsed_ms = upload_elapsed.as_millis() as u64,
                throughput = %throughput,
                remote_verify_mode = cfg.storage.remote_verify_mode.as_str(),
                "Pending backup archive upload completed"
            );
            (Some(throughput), uploaded.verified_worm_status)
        };

        // 3) Dual-check remote presence before deleting staging & pending journal record!
        if backend.file_size(&archive_rel).await? != Some(manifest.archive_size_bytes)
            || backend.file_size(&manifest_rel).await?.unwrap_or(0) == 0
        {
            return Err(PipelineError::RemoteVerificationFailed(archive_rel));
        }

        let replay_verified_worm = replay_verified_worm_status
            .map(|s| cfg.storage.vendor_profile.clamp_level(s.level))
            .unwrap_or(manifest.worm_level_at_upload);
        if !matches!(
            replay_verified_worm,
            WormProtectionLevel::Configured | WormProtectionLevel::Verified
        ) {
            manifest.worm_lock_until_utc = None;
        } else if manifest.worm_lock_until_utc.is_none() {
            manifest.worm_lock_until_utc =
                replay_verified_worm_status.and_then(|s| s.retain_until_utc);
        }

        if let Ok(cat) = catalog.lock() {
            cat.record_backup(&cfg.storage.target_id, &archive_rel, &manifest)?;
            if replay_verified_worm != manifest.worm_level_at_upload {
                let _ = cat.update_worm_level(
                    manifest.backup_id,
                    &cfg.storage.target_id,
                    replay_verified_worm,
                );
            }
            let speed_note = replay_throughput
                .as_deref()
                .map_or_else(String::new, |tp| format!(", {tp}"));
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "backup.pending_replayed",
                format!(
                    "Replayed interrupted {} segment '{}' ({}{})",
                    manifest.backup_kind.as_str(),
                    manifest.database_name,
                    manifest.archive_file_name,
                    speed_note
                ),
            ));
        }

        // Remove pending journal BEFORE staging directory so a crash between calls leaves only
        // a harmless staging folder rather than permanently wedging the LOG chain (#24).
        let _ = std::fs::remove_file(pending_record_path(&cfg.data_dir, rec.backup_id));
        let _ = std::fs::remove_dir_all(&rec.staging_dir);
        info!(
            operation_id = %op_id,
            db = %manifest.database_name,
            backup_id = %manifest.backup_id,
            "Successfully replayed pending upload segment"
        );
        replayed += 1;
    }

    Ok(replayed)
}

/// Optional RAII guard that removes a staging directory on error ONLY while armed and no
/// irreplaceable regular `LOG` commit hook has fired. Sharing `committed` via `Arc<AtomicBool>`
/// ensures even a panic or async cancellation after `BACKUP LOG` never deletes the `.trn` (#13, #20).
struct ConditionalStagingGuard {
    dir: PathBuf,
    armed: bool,
    committed: Arc<AtomicBool>,
}

impl ConditionalStagingGuard {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            armed: true,
            committed: Arc::new(AtomicBool::new(false)),
        }
    }

    fn committed_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.committed)
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ConditionalStagingGuard {
    fn drop(&mut self) {
        if self.armed
            && !self.committed.load(Ordering::Acquire)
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
    pub local_backup_copy_dir: Option<PathBuf>,
    /// Skip redundant per-DB `check_network_gate` / `replay_pending_uploads` when already verified by caller batch.
    pub preflight_already_verified: bool,
    /// Optional live coordinator handle for phase/PID/staging progress and cooperative cancellation.
    pub progress: Option<crate::JobProgressHandle>,
    /// LZLab 0.7.2 compression profile (`compact`/`lean`/`ratio`) when `archive_format = LzLab` (Beta).
    pub lzlab_profile: LzLabProfile,
    /// LZLab 0.7.2 codec preset (`zstd`/`zstd_fast1`/`lz4`) when `archive_format = LzLab` (Beta).
    pub lzlab_codec: LzLabCodec,
    /// LZLab Zstandard compression level (`1..=19`, default `2`) when `archive_format = LzLab` (Beta).
    pub lzlab_zstd_level: u8,
    /// Optional LZLab parity group size `K` (`8`/`16`/`32`/`64`) generating `.lzf` or `.lzr` sidecar (Beta).
    pub recovery_parity_k: Option<u8>,
    /// Optional pre-resolved external LZLab 0.7.2 (CLI 3) binary adapter.
    pub lzlab: Option<LzLabArchiver>,
    /// Explicit operator override bypassing the stuck-`.part` circuit breaker for one run (#59).
    pub override_stuck_part_breaker: bool,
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
            local_backup_copy_dir: None,
            preflight_already_verified: false,
            progress: None,
            lzlab_profile: LzLabProfile::Compact,
            lzlab_codec: LzLabCodec::Zstd,
            lzlab_zstd_level: LZLAB_DEFAULT_ZSTD_LEVEL,
            recovery_parity_k: None,
            lzlab: None,
            override_stuck_part_breaker: false,
        }
    }
}

/// Runs the complete end-to-end DB2WORM backup pipeline:
/// Network Gate -> Dynamic DiskGuard -> DB Backup -> Hash-Verified 7-Zip/ZIP (or Raw) ->
/// Atomic WORM Upload -> Optional Local Mirror Copy -> Dual-Check Staging Cleanup -> SQLite Catalog -> Retention.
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

    // 1b. Fail-closed encryption & LZLab Beta gates BEFORE touching database or staging disk (#58, #89)
    if cfg.encrypt_archives {
        if matches!(
            opts.archive_format,
            ArchiveFormat::None | ArchiveFormat::LzLab
        ) {
            return Err(PipelineError::UnencryptedArchiveRejected);
        }
        if archive_password.is_none_or(|p| p.expose().trim().is_empty()) {
            return Err(PipelineError::MissingArchivePassword);
        }
    }
    validate_lzlab_job_settings_with_codec(
        opts.archive_format == ArchiveFormat::LzLab,
        cfg.encrypt_archives,
        opts.lzlab_profile,
        opts.lzlab_codec,
        opts.lzlab_zstd_level,
        opts.recovery_parity_k,
        cfg.lzlab.enabled_beta,
    )
    .map_err(PipelineError::Producer)?;
    let active_lzlab: Option<LzLabArchiver> =
        if opts.archive_format == ArchiveFormat::LzLab || opts.recovery_parity_k.is_some() {
            let lz = match opts.lzlab.clone() {
                Some(lz) => lz,
                None => resolve_lzlab_archiver(cfg, None, true)
                    .map_err(PipelineError::Producer)?
                    .ok_or_else(|| {
                        PipelineError::Producer(
                        "LZLab Beta is requested, but no external `lzlab` 0.7.2 CLI is configured"
                            .to_string(),
                    )
                    })?,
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
    // chains remain intact (#20, #115)!
    if !opts.preflight_already_verified && !copy_only {
        replay_pending_uploads_with_options(
            cfg,
            archiver,
            backend,
            catalog,
            Some(database_name),
            None,
            archive_password,
            observed_worm_level,
            Some(disk_guard),
            opts.progress.as_ref(),
            opts.override_stuck_part_breaker,
        )
        .await?;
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
    let marker_payload = StagingMarker {
        backup_kind,
        copy_only,
        operation_id: op_id,
        created_at_utc: Utc::now(),
        engine: None,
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
        p.set_phase(
            "sql_backup",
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
                             Action required: inspect or archive this .bak before deleting; SQL Server already updated the differential base for subsequent DIFF backups.\n"
                        ),
                    )
                } else {
                    (
                        "ATTENTION_REQUIRED_LOG_COMMITTED.txt",
                        "backup.log_preserved_after_post_backup_failure",
                        "LOG_PRESERVED",
                        format!(
                            "DB2WORM preserved this staging directory because BACKUP LOG completed (or timed out after dispatch) before a later step failed.\n\
                             Database: {database_name}\n\
                             Native file: {note_path}\n\
                             Operation ID: {op_id}\n\
                             Backup ID: {backup_id}\n\
                             Error: {err}\n\
                             Action required: inspect the .trn file before deleting; removing it creates an LSN gap.\n"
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

    let now = Utc::now();
    update_staging_marker_engine(&staging_dir, produced.engine);
    let is_irreplaceable_log = produced.backup_kind == BackupKind::Log && !produced.is_copy_only;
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
            archive_format: opts.archive_format,
            subfolder_per_database: opts.subfolder_per_database,
            local_archive_path: None,
            local_recovery_sidecar_path: None,
            lzlab_profile: opts.lzlab_profile,
            lzlab_codec: opts.lzlab_codec,
            lzlab_zstd_level: opts.lzlab_zstd_level,
            recovery_parity_k: opts.recovery_parity_k,
            manifest: None,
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
            let native_ext = Path::new(&produced.original_file_name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("bak");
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
            if cfg.encrypt_archives {
                return Err(PipelineError::UnencryptedArchiveRejected);
            }
            let lz = active_lzlab.as_ref().ok_or_else(|| {
                PipelineError::Producer(
                    "LZLab CLI is required for LZLab (.lzl) archive format".to_string(),
                )
            })?;
            let eff_k = opts.recovery_parity_k.unwrap_or(LZLAB_DEFAULT_PARITY_K);
            // Enforce conservative `.lzl` + 2×`.lzr` staging space ceiling (and query `lzlab plan`
            // preflight for exact RAM/disk ceilings) BEFORE spawning `lzlab pack-verified`.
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
                "LZLab 0.7.2 preflight plan verified"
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
            v2_archive_codec = Some(ArchiveCodec::LzLabV1);
            v2_original_sha256 = Some(packed.original_sha256);
            v2_recovery_sidecar = Some(RecoverySidecarMetadata {
                file_name: lzr_fname,
                size_bytes: packed.sidecar_size_bytes,
                sha256: packed.sidecar_sha256,
                format: RecoverySidecarFormat::Lzlr01,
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
                false,
                false,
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
            let mut native_total_bytes = produced.original_size_bytes;
            for sc in &produced.sidecar_files {
                if let Ok(m) = std::fs::metadata(sc) {
                    native_total_bytes = native_total_bytes.saturating_add(m.len());
                }
            }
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

    // Path 1 (LZLab 0.7.2 Beta): Attach detached `.lzf` (`LZRF01`) parity protection to an existing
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

    let honest_worm = cfg.storage.vendor_profile.clamp_level(observed_worm_level);
    let schema_version = if v2_archive_codec.is_some() || v2_recovery_sidecar.is_some() {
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
        if let Some(ref pre_tel) = backend.transport_telemetry().await {
            p.set_transport_detail(Some(format_transport_telemetry_badge(pre_tel)));
        }
    }
    let upload_opts = UploadOptions {
        subfolder_per_database: opts.subfolder_per_database,
        verify_remote_archive_sha256: cfg.storage.remote_verify_mode
            == RemoteVerifyMode::FullSha256,
        local_recovery_sidecar_path: local_sidecar_path.clone(),
        override_stuck_part_breaker: opts.override_stuck_part_breaker,
        ..Default::default()
    };
    let upload_started = Instant::now();
    let progress_cb =
        make_transfer_progress_callback(opts.progress.as_ref(), manifest.archive_file_name.clone());
    let uploaded = upload_backup_atomic_with_progress(
        backend,
        &cfg.storage.subdir,
        &local_archive_path,
        &manifest,
        &upload_opts,
        progress_cb,
    )
    .await?;
    // Propagate server-verified per-object WORM lock status (e.g. S3 Object Lock HEAD
    // `retain-until-date`) immediately so both the optional secondary local copy and the
    // SQLite catalog match the published remote `.manifest.json`.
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
    let upload_elapsed = upload_started.elapsed();
    let upload_elapsed_ms = upload_elapsed.as_millis() as u64;
    let upload_throughput = format_transfer_throughput(manifest.archive_size_bytes, upload_elapsed);
    info!(
        operation_id = %op_id,
        db = %manifest.database_name,
        archive = %uploaded.archive_rel_path,
        size_bytes = manifest.archive_size_bytes,
        upload_elapsed_ms,
        throughput = %upload_throughput,
        remote_verify_mode = cfg.storage.remote_verify_mode.as_str(),
        transport_protocol = telemetry.as_ref().map(|t| t.protocol.as_str()).unwrap_or("generic"),
        smb_dialect = telemetry.as_ref().and_then(|t| t.dialect.as_deref()).unwrap_or("-"),
        smb_cipher = telemetry.as_ref().and_then(|t| t.encryption_cipher.as_deref()).unwrap_or("-"),
        effective_chunk_bytes = telemetry.as_ref().map(|t| t.effective_chunk_bytes).unwrap_or(0),
        active_streams = telemetry.as_ref().map(|t| t.active_streams).unwrap_or(0),
        resumes_used = telemetry.as_ref().map(|t| t.resumes_used).unwrap_or(0),
        "Backup archive upload throughput recorded"
    );

    // 5b. Optional secondary local backup folder copy: atomic `.part` -> rename on a blocking thread,
    // strictly best-effort so a full/unmounted USB drive NEVER aborts post-WORM cataloging/cleanup (#89, #115).
    if let Some(ref local_copy_root) = opts.local_backup_copy_dir {
        let dest_dir = if opts.subfolder_per_database {
            local_copy_root
                .join(sanitize_identifier(&manifest.database_name))
                .join(manifest.backup_kind.as_str())
        } else {
            local_copy_root.join(manifest.backup_kind.as_str())
        };
        let src_arch = local_archive_path.clone();
        let src_sidecar = local_sidecar_path.clone();
        let dest_sidecar = manifest
            .recovery_sidecar
            .as_ref()
            .map(|sc| dest_dir.join(&sc.file_name));
        let dest_arch = dest_dir.join(&manifest.archive_file_name);
        let dest_manifest = dest_dir.join(manifest.manifest_file_name());
        let manifest_json = manifest.to_pretty_json()?;
        let copy_op_id = op_id;
        let copy_res = tokio::task::spawn_blocking(move || -> std::io::Result<PathBuf> {
            use std::io::Write;
            std::fs::create_dir_all(&dest_dir)?;
            let arch_part = dest_dir.join(format!(
                ".{}.{copy_op_id}.part",
                dest_arch
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("archive")
            ));
            if let Err(err) = std::fs::copy(&src_arch, &arch_part) {
                let _ = std::fs::remove_file(&arch_part);
                return Err(err);
            }
            if let Err(err) = db2worm_core::atomic_replace_file(&arch_part, &dest_arch) {
                let _ = std::fs::remove_file(&arch_part);
                return Err(err);
            }
            if let (Some(sc_src), Some(sc_dest)) = (src_sidecar, dest_sidecar) {
                let sc_part = dest_dir.join(format!(
                    ".{}.{copy_op_id}.part",
                    sc_dest
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("sidecar")
                ));
                if let Err(err) = std::fs::copy(&sc_src, &sc_part) {
                    let _ = std::fs::remove_file(&sc_part);
                    return Err(err);
                }
                if let Err(err) = db2worm_core::atomic_replace_file(&sc_part, &sc_dest) {
                    let _ = std::fs::remove_file(&sc_part);
                    return Err(err);
                }
            }
            let mf_part = dest_dir.join(format!(
                ".{}.{copy_op_id}.part",
                dest_manifest
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("manifest.json")
            ));
            {
                let mut f = std::fs::File::create(&mf_part)?;
                f.write_all(manifest_json.as_bytes())?;
                f.sync_all()?;
            }
            if let Err(err) = db2worm_core::atomic_replace_file(&mf_part, &dest_manifest) {
                let _ = std::fs::remove_file(&mf_part);
                return Err(err);
            }
            Ok(dest_arch)
        })
        .await;
        match copy_res {
            Ok(Ok(dest_archive)) => {
                info!(
                    operation_id = %op_id,
                    dest = %dest_archive.display(),
                    "Copied verified backup & manifest atomically to secondary local backup folder (#89, #115)"
                );
            }
            Ok(Err(err)) => {
                warn!(
                    operation_id = %op_id,
                    error = %err,
                    "Best-effort secondary local backup copy failed (primary WORM backup is intact)"
                );
            }
            Err(err) => {
                warn!(
                    operation_id = %op_id,
                    error = %err,
                    "Best-effort secondary local backup copy task join failed"
                );
            }
        }
    }

    // 6. Dual-Check local staging cleanup (confirm remote archive & manifest size before delete!)
    if let Some(ref p) = opts.progress {
        p.set_phase("cleanup", Some(manifest.database_name.clone()));
    }
    let remote_archive_size = backend.file_size(&uploaded.archive_rel_path).await?;
    let remote_manifest_size = backend.file_size(&uploaded.manifest_rel_path).await?;
    let remote_sidecar_ok = match (
        uploaded.recovery_sidecar_rel_path.as_deref(),
        manifest.recovery_sidecar.as_ref(),
    ) {
        (Some(sc_rel), Some(sc)) => backend.file_size(sc_rel).await? == Some(sc.size_bytes),
        (None, None) => true,
        _ => false,
    };
    if remote_archive_size != Some(manifest.archive_size_bytes)
        || remote_manifest_size.unwrap_or(0) == 0
        || !remote_sidecar_ok
    {
        return Err(PipelineError::RemoteVerificationFailed(
            uploaded.archive_rel_path,
        ));
    }
    staging_guard.disarm();
    // Remove pending journal BEFORE staging directory so a crash between calls cannot wedge the LOG chain (#24).
    if pending_rec.is_some() {
        let _ = std::fs::remove_file(pending_record_path(&cfg.data_dir, backup_id));
    }
    let staging_cleaned = std::fs::remove_dir_all(&staging_dir).is_ok();

    // 7. Record backup & audit event in reconstructible SQLite catalog (never hold Mutex across `.await`)
    let (existing, all_manifests, pending_rows) = {
        let cat = catalog
            .lock()
            .map_err(|_| PipelineError::Producer("Catalog mutex poisoned".to_string()))?;
        cat.record_backup(
            &cfg.storage.target_id,
            &uploaded.archive_rel_path,
            &manifest,
        )?;
        if verified_worm != honest_worm {
            let _ =
                cat.update_worm_level(manifest.backup_id, &cfg.storage.target_id, verified_worm);
        }
        let transport_suffix = transport_badge
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|b| format!(", transport={b}"))
            .unwrap_or_default();
        cat.record_audit_event(&AuditEvent::success(
            op_id,
            "backup.complete",
            format!(
                "{} {} uploaded ({} B in {:.1}s, {}, verify={}, worm={:?}{})",
                manifest.database_name,
                manifest.backup_kind.as_str(),
                manifest.archive_size_bytes,
                upload_elapsed.as_secs_f64(),
                upload_throughput,
                cfg.storage.remote_verify_mode.as_str(),
                verified_worm,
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

    // 7b. Run optional post-backup SQL hook ONLY after WORM upload, cleanup, and cataloging succeeded
    // so a hook error can NEVER delete an already-truncated regular `.trn` (#114)!
    producer
        .run_after_backup_hook(&manifest.database_name)
        .await?;

    // 8. Dependency- & WORM-aware retention sweep with lifecycle reconciliation (#8, #30, #67).
    // Skip full catalog retention + remote `_worm_probes` listing on frequent `Log` backups unless
    // there are already `pending_delete` rows to reconcile (FULL/DIFF runs always sweep).
    let mut retention_deleted = 0usize;
    let mut retention_aborted_no_fresh_full = false;
    let should_run_retention = backup_kind != BackupKind::Log || !pending_rows.is_empty();
    if should_run_retention {
        let policy = RetentionPolicy {
            retention_days: cfg.storage.retention_days,
            worm_lock_days: cfg.storage.worm_lock_days,
            require_fresh_full_hours: 48,
        };
        let ret_plan = plan_retention(&all_manifests, &policy, Utc::now());
        retention_aborted_no_fresh_full = ret_plan.aborted_no_fresh_full;
        if ret_plan.aborted_no_fresh_full {
            warn!(
                operation_id = %op_id,
                db = %manifest.database_name,
                "Retention cleanup skipped for regular backups: no fresh regular FULL within 48h (#67)"
            );
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "retention.skipped",
                    format!(
                        "{}: retention deferred for regular chain (no fresh regular FULL within 48h)",
                        manifest.database_name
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
    })
}

/// Maximum size (16 MiB) allowed for unencrypted `--file` test uploads into `_worm_probes/`.
pub const MAX_TEST_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;

/// Result of a database-free WORM/storage connectivity test upload into `<subdir>/_worm_probes/`.
#[derive(Debug, Clone, Serialize)]
pub struct StorageTestUploadReport {
    pub operation_id: OperationId,
    pub remote_rel_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub verified_remote_sha256: bool,
    pub upload_elapsed_ms: u64,
    pub throughput_summary: String,
    pub preflight_warnings: Vec<String>,
}

/// Default synthetic payload size (`16 MiB`) for the A/B storage upload speed benchmark.
pub const UPLOAD_AB_BENCHMARK_DEFAULT_MIB: u32 = 16;
/// Minimum allowed payload size (`1 MiB`) for the A/B upload speed benchmark.
pub const UPLOAD_AB_BENCHMARK_MIN_MIB: u32 = 1;
/// Maximum allowed payload size (`64 MiB`) for the A/B upload speed benchmark.
pub const UPLOAD_AB_BENCHMARK_MAX_MIB: u32 = 64;
/// Persistent JSON history file stored inside `<data_dir>/`.
pub const UPLOAD_BENCHMARKS_FILE: &str = "upload_benchmarks.json";
/// Maximum number of persisted upload A/B benchmark runs kept in `upload_benchmarks.json`.
pub const MAX_UPLOAD_BENCHMARK_HISTORY: usize = 50;

static UPLOAD_BENCHMARK_STORE_LOCK: Mutex<()> = Mutex::new(());

/// Parses an explicit `smb_transport_encryption` value strictly (`required` | `auto_in_tailscale`),
/// rejecting typos instead of silently falling back.
pub fn parse_smb_transport_encryption_strict(raw: &str) -> Result<SmbTransportEncryption, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "required" => Ok(SmbTransportEncryption::Required),
        "auto_in_tailscale" => Ok(SmbTransportEncryption::AutoInTailscale),
        other => Err(format!(
            "Invalid smb_transport_encryption '{other}' (expected 'required' or 'auto_in_tailscale')"
        )),
    }
}

/// Deterministic bilingual bottleneck classification derived from live A/B upload measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadBenchmarkDiagnosis {
    pub code: String,
    pub summary_en: String,
    pub summary_de: String,
    pub recommendation_en: String,
    pub recommendation_de: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadBenchmarkRunResult {
    pub label: String,
    pub adaptive_large_mtu: bool,
    pub requested_streams: u8,
    pub effective_chunk_bytes: usize,
    pub active_streams: u8,
    pub resumes_used: u32,
    pub bytes_uploaded: u64,
    pub elapsed_ms: u64,
    pub mb_per_sec: f64,
    pub mbit_per_sec: f64,
    pub cleanup_ok: bool,
    pub cleanup_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadAbBenchmarkReport {
    pub operation_id: OperationId,
    #[serde(default = "Utc::now")]
    pub created_at_utc: DateTime<Utc>,
    pub backend_kind: String,
    pub payload_mib: u32,
    pub payload_bytes: u64,
    pub negotiated: Option<Smb3NegotiatedInfo>,
    pub tailscale_link_mode: Option<String>,
    pub smb_encryption_enforced: Option<bool>,
    pub profile_a: UploadBenchmarkRunResult,
    pub profile_b: UploadBenchmarkRunResult,
    pub speedup_factor: f64,
    pub preflight_warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<UploadBenchmarkDiagnosis>,
}

/// Classifies the primary throughput bottleneck observed during an A/B upload benchmark so
/// operators know whether to fix Tailscale NAT/DERP, SMB3 double-encryption, stream/MTU sizing,
/// or accept physical NAS/link saturation.
#[must_use]
pub fn diagnose_upload_bottleneck(
    backend_kind: &str,
    tailscale_link_mode: Option<&str>,
    smb_encryption_enforced: Option<bool>,
    profile_a: &UploadBenchmarkRunResult,
    profile_b: &UploadBenchmarkRunResult,
    speedup_factor: f64,
) -> UploadBenchmarkDiagnosis {
    let ts_lower = tailscale_link_mode
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    // Match active `TailscaleLinkMode::DerpRelay` ("DERP Relay (...)") strictly — never
    // `TailscaleLinkMode::Idle` ("Tailscale Idle (home DERP: ...)"), which is not relayed.
    if ts_lower.starts_with("derp relay") {
        return UploadBenchmarkDiagnosis {
            code: "derp_relay".to_string(),
            summary_en: format!(
                "Tailscale traffic is relayed through DERP ({}), capping throughput at {:.1} MB/s ({:.1} Mbit/s).",
                tailscale_link_mode.unwrap_or("DERP Relay"),
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            summary_de: format!(
                "Der Tailscale-Datenverkehr läuft über ein DERP-Relay ({}) und begrenzt den Durchsatz auf {:.1} MB/s ({:.1} Mbit/s).",
                tailscale_link_mode.unwrap_or("DERP Relay"),
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            recommendation_en: "Enable direct Tailscale P2P (allow UDP 41641 / NAT-PMP / UPnP or configure a static UDP port on server and NAS) before tuning SMB3 streams.".to_string(),
            recommendation_de: "Direkte Tailscale-P2P-Verbindung aktivieren (UDP 41641 / NAT-PMP / UPnP freigeben oder festen UDP-Port auf Server und NAS setzen), bevor SMB3-Streams weiter optimiert werden.".to_string(),
        };
    }
    let total_resumes = profile_a
        .resumes_used
        .saturating_add(profile_b.resumes_used);
    if total_resumes > 0 {
        return UploadBenchmarkDiagnosis {
            code: "connection_instability".to_string(),
            summary_en: format!(
                "Auto-resume recovered from {total_resumes} transient disconnect(s) during the benchmark (Profile B: {:.1} MB/s).",
                profile_b.mb_per_sec
            ),
            summary_de: format!(
                "Auto-Resume hat {total_resumes} kurzzeitige Verbindungsabbrüche während des Benchmarks abgefangen (Profil B: {:.1} MB/s).",
                profile_b.mb_per_sec
            ),
            recommendation_en: "Inspect NIC/VPN packet loss, MTU fragmentation, and NAS SMB idle limits; consider lowering parallel_streams to 1–2 if drops persist.".to_string(),
            recommendation_de: "Paketverluste auf Netzwerkkarte/VPN, MTU-Fragmentierung und NAS-SMB-Limits prüfen; bei wiederholten Abbrüchen parallel_streams auf 1–2 begrenzen.".to_string(),
        };
    }
    if backend_kind == "smb3" && speedup_factor < 0.85 {
        return UploadBenchmarkDiagnosis {
            code: "profile_b_regression".to_string(),
            summary_en: format!(
                "Profile B ({} KiB × {} stream(s): {:.1} MB/s) was significantly slower than the 64 KiB baseline ({:.1} MB/s, factor {:.2}×) — multi-stream contention or Large-MTU overhead likely hurt NAS write throughput.",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                profile_b.mb_per_sec,
                profile_a.mb_per_sec,
                speedup_factor
            ),
            summary_de: format!(
                "Profil B ({} KiB × {} Stream(s): {:.1} MB/s) war deutlich langsamer als die 64-KiB-Basis ({:.1} MB/s, Faktor {:.2}×) — parallele Streams oder Large-MTU-Overhead bremsen vermutlich das NAS-Schreiben.",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                profile_b.mb_per_sec,
                profile_a.mb_per_sec,
                speedup_factor
            ),
            recommendation_en: "Reduce `storage.smb_parallel_streams` to 1 (avoids HDD/RAID write contention) and re-test; if still slower, disable `storage.smb_adaptive_large_mtu`.".to_string(),
            recommendation_de: "`storage.smb_parallel_streams` auf 1 reduzieren (vermeidet HDD-/RAID-Schreibkonflikte) und erneut messen; falls weiter langsamer, `storage.smb_adaptive_large_mtu` deaktivieren.".to_string(),
        };
    }
    if backend_kind == "smb3"
        && smb_encryption_enforced == Some(true)
        && ts_lower.starts_with("direct")
        && profile_b.mb_per_sec < 65.0
    {
        return UploadBenchmarkDiagnosis {
            code: "smb_encryption_over_tailscale".to_string(),
            summary_en: format!(
                "Direct Tailscale link with mandatory SMB3 encryption reached {:.1} MB/s ({:.1} Mbit/s); double encryption (SMB3 AES + WireGuard) may be CPU-limiting the NAS or host.",
                profile_b.mb_per_sec, profile_b.mbit_per_sec
            ),
            summary_de: format!(
                "Direkte Tailscale-Verbindung mit erzwungener SMB3-Verschlüsselung erreichte {:.1} MB/s ({:.1} Mbit/s); doppelte Verschlüsselung (SMB3-AES + WireGuard) bremst möglicherweise NAS- oder Host-CPU.",
                profile_b.mb_per_sec, profile_b.mbit_per_sec
            ),
            recommendation_en: "Re-run this A/B test with Profile B set to `auto_in_tailscale` (requires `tailscale_strict` + literal Tailscale IP in SMB UNC, and NAS SMB encryption set to Auto).".to_string(),
            recommendation_de: "A/B-Test mit Profil B auf `auto_in_tailscale` wiederholen (erfordert `tailscale_strict` + direkte Tailscale-IP im SMB-UNC sowie SMB-Verschlüsselung auf dem NAS auf „Auto“).".to_string(),
        };
    }
    if backend_kind == "smb3" && speedup_factor >= 1.25 {
        return UploadBenchmarkDiagnosis {
            code: "large_mtu_multistream_gain".to_string(),
            summary_en: format!(
                "Profile B ({} KiB × {} stream(s)) improved throughput {:.2}× over the 64 KiB baseline ({:.1} → {:.1} MB/s).",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                speedup_factor,
                profile_a.mb_per_sec,
                profile_b.mb_per_sec
            ),
            summary_de: format!(
                "Profil B ({} KiB × {} Stream(s)) steigerte den Durchsatz um Faktor {:.2}× gegenüber 64-KiB-Basis ({:.1} → {:.1} MB/s).",
                profile_b.effective_chunk_bytes / 1024,
                profile_b.active_streams,
                speedup_factor,
                profile_a.mb_per_sec,
                profile_b.mb_per_sec
            ),
            recommendation_en: "Keep Adaptive Large-MTU and these parallel stream settings saved for production backups.".to_string(),
            recommendation_de: "Adaptives Large-MTU und diese parallele Stream-Anzahl für den Produktivbetrieb gespeichert lassen.".to_string(),
        };
    }
    if backend_kind == "smb3" {
        UploadBenchmarkDiagnosis {
            code: "nas_or_link_ceiling".to_string(),
            summary_en: format!(
                "Baseline ({:.1} MB/s) and Profile B ({:.1} MB/s, {:.1} Mbit/s) are within {:.2}× — transfer is already near the physical link or NAS write ceiling.",
                profile_a.mb_per_sec, profile_b.mb_per_sec, profile_b.mbit_per_sec, speedup_factor
            ),
            summary_de: format!(
                "Basis ({:.1} MB/s) und Profil B ({:.1} MB/s, {:.1} Mbit/s) liegen bei Faktor {:.2}× — die Übertragung arbeitet bereits nahe am Leitungs- oder NAS-Schreiblimit.",
                profile_a.mb_per_sec, profile_b.mb_per_sec, profile_b.mbit_per_sec, speedup_factor
            ),
            recommendation_en: "Current SMB3 transport settings saturate the available path cleanly; keep Adaptive Large-MTU enabled for larger multi-GB archives.".to_string(),
            recommendation_de: "Die aktuellen SMB3-Einstellungen lasten den verfügbaren Pfad bereits sauber aus; Adaptives Large-MTU für große Multi-GB-Archive aktiviert lassen.".to_string(),
        }
    } else {
        UploadBenchmarkDiagnosis {
            code: "nas_or_link_ceiling".to_string(),
            summary_en: format!(
                "Measured {} upload throughput: Pass A {:.1} MB/s, Pass B {:.1} MB/s ({:.1} Mbit/s).",
                backend_kind.to_ascii_uppercase(),
                profile_a.mb_per_sec,
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            summary_de: format!(
                "Gemessener {}-Upload-Durchsatz: Lauf A {:.1} MB/s, Lauf B {:.1} MB/s ({:.1} Mbit/s).",
                backend_kind.to_ascii_uppercase(),
                profile_a.mb_per_sec,
                profile_b.mb_per_sec,
                profile_b.mbit_per_sec
            ),
            recommendation_en: "Both passes reflect your direct backend/network ceiling (SMB3 stream/MTU tuning applies to SMB3 targets only).".to_string(),
            recommendation_de: "Beide Läufe zeigen das reale Ziel-/Netzwerklimit (SMB3-Stream-/MTU-Optionen gelten nur für SMB3-Ziele).".to_string(),
        }
    }
}

/// Atomic JSON store persisting upload A/B benchmark history under `<data_dir>/upload_benchmarks.json`.
pub struct UploadBenchmarkStore;

impl UploadBenchmarkStore {
    #[must_use]
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join(UPLOAD_BENCHMARKS_FILE)
    }

    pub fn load(data_dir: &Path) -> Result<Vec<UploadAbBenchmarkReport>, String> {
        let _guard = UPLOAD_BENCHMARK_STORE_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        Self::load_unlocked(data_dir)
    }

    /// Loads upload benchmark history newest-first (reversing chronological disk order to match
    /// `CompressionBenchmarkStore::load_newest_first`).
    pub fn load_newest_first(data_dir: &Path) -> Result<Vec<UploadAbBenchmarkReport>, String> {
        let mut records = Self::load(data_dir)?;
        records.reverse();
        Ok(records)
    }

    #[must_use]
    pub fn latest(data_dir: &Path) -> Option<UploadAbBenchmarkReport> {
        Self::load(data_dir).ok().and_then(|mut v| v.pop())
    }

    pub fn append(data_dir: &Path, record: &UploadAbBenchmarkReport) -> Result<(), String> {
        let _guard = UPLOAD_BENCHMARK_STORE_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // Propagate actual read/JSON-parse errors instead of silently overwriting an existing
        // history file with a single record (`load_unlocked` already returns `Ok(vec![])` when absent).
        let mut records = Self::load_unlocked(data_dir)?;
        records.push(record.clone());
        if records.len() > MAX_UPLOAD_BENCHMARK_HISTORY {
            let excess = records.len() - MAX_UPLOAD_BENCHMARK_HISTORY;
            records.drain(0..excess);
        }
        std::fs::create_dir_all(data_dir)
            .map_err(|e| format!("failed creating data_dir '{}': {e}", data_dir.display()))?;
        let target = Self::file_path(data_dir);
        let tmp = target.with_extension(format!("tmp.{}", OperationId::new()));
        let json = serde_json::to_string_pretty(&records)
            .map_err(|e| format!("failed serializing upload benchmark history: {e}"))?;
        {
            use std::io::Write as _;
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| format!("failed creating '{}': {e}", tmp.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            f.write_all(json.as_bytes())
                .map_err(|e| format!("failed writing '{}': {e}", tmp.display()))?;
            f.sync_all()
                .map_err(|e| format!("failed fsyncing '{}': {e}", tmp.display()))?;
        }
        atomic_replace_file(&tmp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("failed atomically saving '{}': {e}", target.display())
        })
    }

    fn load_unlocked(data_dir: &Path) -> Result<Vec<UploadAbBenchmarkReport>, String> {
        let path = Self::file_path(data_dir);
        if !path.is_file() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
        serde_json::from_str(&raw).map_err(|e| format!("failed parsing '{}': {e}", path.display()))
    }
}

/// Renders a concise terminal summary of an A/B upload benchmark report for headless Linux/Windows CLI.
#[must_use]
pub fn render_upload_benchmark_text(report: &UploadAbBenchmarkReport, locale: Locale) -> String {
    use std::fmt::Write as _;
    let is_de = locale == Locale::De;
    let mut out = String::with_capacity(768);
    let _ = writeln!(
        out,
        "DB2WORM Upload A/B Benchmark — {} ({} MiB, op={})",
        report.backend_kind.to_ascii_uppercase(),
        report.payload_mib,
        report.operation_id
    );
    let _ = writeln!(out, "{}", "=".repeat(72));
    if let Some(ref neg) = report.negotiated {
        let _ = writeln!(
            out,
            "{:<18} {} | Cipher={} | LargeMTU={} | MaxWrite={} KiB",
            if is_de {
                "SMB3 ausgehandelt:"
            } else {
                "SMB3 Negotiated:"
            },
            neg.dialect,
            neg.encryption_cipher.as_deref().unwrap_or("none"),
            neg.large_mtu,
            neg.max_write_size / 1024
        );
    }
    if let Some(enc) = report.smb_encryption_enforced {
        let _ = writeln!(
            out,
            "{:<18} {}",
            if is_de {
                "SMB3-Verschl.:"
            } else {
                "SMB3 Encryption:"
            },
            if enc {
                if is_de {
                    "Erzwungen (required)"
                } else {
                    "Required"
                }
            } else if is_de {
                "Auto in Tailscale (WireGuard-Tunnel)"
            } else {
                "Auto in Tailscale (WireGuard tunnel)"
            }
        );
    }
    if let Some(ref ts) = report.tailscale_link_mode {
        let _ = writeln!(out, "{:<18} {}", "Tailscale:", ts);
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<28} {:>9} {:>11} {:>8} {:>8} {:>7}",
        if is_de { "Profil" } else { "Profile" },
        "MB/s",
        "Mbit/s",
        if is_de { "Dauer" } else { "Elapsed" },
        "Chunk",
        "Streams"
    );
    let _ = writeln!(out, "{}", "-".repeat(72));
    for p in [&report.profile_a, &report.profile_b] {
        let chunk_str = if p.effective_chunk_bytes > 0 {
            format!("{} KiB", p.effective_chunk_bytes / 1024)
        } else {
            "-".to_string()
        };
        let _ = writeln!(
            out,
            "{:<28} {:>9.1} {:>11.1} {:>6}ms {:>8} {:>7}",
            p.label, p.mb_per_sec, p.mbit_per_sec, p.elapsed_ms, chunk_str, p.active_streams
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<18} {:.2}x (Resumes: A={}, B={})",
        if is_de {
            "Faktor (B/A):"
        } else {
            "Speedup (B/A):"
        },
        report.speedup_factor,
        report.profile_a.resumes_used,
        report.profile_b.resumes_used
    );
    if let Some(ref diag) = report.diagnosis {
        let _ = writeln!(
            out,
            "{:<18} [{}] {}",
            if is_de { "Diagnose:" } else { "Diagnosis:" },
            diag.code,
            if is_de {
                &diag.summary_de
            } else {
                &diag.summary_en
            }
        );
        let _ = writeln!(
            out,
            "{:<18} {}",
            if is_de {
                "Empfehlung:"
            } else {
                "Recommendation:"
            },
            if is_de {
                &diag.recommendation_de
            } else {
                &diag.recommendation_en
            }
        );
    }
    out
}

fn generate_incompressible_benchmark_file(
    path: &Path,
    total_bytes: u64,
) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    let raw = std::fs::File::create(path)?;
    let mut writer = std::io::BufWriter::with_capacity(256 * 1024, raw);
    // Deterministic SplitMix64 stream so NAS Btrfs/ZFS inline compression cannot skew throughput.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15 ^ total_bytes;
    let mut buf = vec![0u8; 64 * 1024];
    let mut remaining = total_bytes;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let mut idx = 0usize;
        while idx < want {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = (want - idx).min(8);
            buf[idx..idx + take].copy_from_slice(&bytes[..take]);
            idx += take;
        }
        writer.write_all(&buf[..want])?;
        remaining -= want as u64;
    }
    writer.flush()?;
    Ok(())
}

fn compute_mb_and_mbit_per_sec(bytes: u64, elapsed: std::time::Duration) -> (f64, f64) {
    if bytes == 0 {
        return (0.0, 0.0);
    }
    let secs = elapsed.as_secs_f64().max(0.001);
    let mb_s = (bytes as f64) / 1_000_000.0 / secs;
    let mbit_s = (bytes as f64) * 8.0 / 1_000_000.0 / secs;
    ((mb_s * 10.0).round() / 10.0, (mbit_s * 10.0).round() / 10.0)
}

/// Runs a live A/B upload throughput benchmark against the configured storage target using an
/// incompressible synthetic `.part` payload (`1..=64 MiB`, default `16 MiB`) inside
/// `<subdir>/_worm_probes/`, deleting each `.part` file immediately after flush+close so WORM
/// auto-lock never locks benchmark data.
///
/// For SMB3 targets:
/// - **Profile A (Baseline):** `64 KiB` fixed chunks × `1` TCP stream using the saved encryption policy
/// - **Profile B (Optimized):** configured `smb_adaptive_large_mtu` (`256 KiB–1 MiB`) × `smb_parallel_streams` (`1..=4`)
pub async fn run_storage_ab_upload_benchmark(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    payload_mib: u32,
) -> Result<UploadAbBenchmarkReport, PipelineError> {
    run_storage_ab_upload_benchmark_with_options(cfg, smb_password, payload_mib, None).await
}

/// Runs a live A/B upload throughput benchmark while optionally overriding SMB3 transport
/// encryption **only for Profile B** (keeping Profile A strictly on the saved encryption policy so
/// the A/B comparison accurately measures the speedup of changing encryption).
pub async fn run_storage_ab_upload_benchmark_with_options(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    payload_mib: u32,
    profile_b_smb_encryption_override: Option<crate::config::SmbTransportEncryption>,
) -> Result<UploadAbBenchmarkReport, PipelineError> {
    let op_id = OperationId::new();
    let clamped_mib = payload_mib.clamp(UPLOAD_AB_BENCHMARK_MIN_MIB, UPLOAD_AB_BENCHMARK_MAX_MIB);
    let payload_bytes = u64::from(clamped_mib) * 1024 * 1024;

    cfg.validate_smb_transport_policy()
        .map_err(PipelineError::InvalidStorageConfig)?;
    let mut cfg_b_policy = cfg.clone();
    if let Some(enc_override) = profile_b_smb_encryption_override {
        cfg_b_policy.storage.smb_transport_encryption = enc_override;
        cfg_b_policy
            .validate_smb_transport_policy()
            .map_err(PipelineError::InvalidStorageConfig)?;
    }
    let preflight = check_network_gate(cfg).await?;
    let tailscale_link_mode = preflight
        .target_link_mode
        .as_ref()
        .map(|m| m.summary_label());

    let tmp = tempfile::tempdir()?;
    let payload_path = tmp.path().join(format!("db2worm_ab_payload_{op_id}.bin"));
    let payload_path_build = payload_path.clone();
    tokio::task::spawn_blocking(move || {
        generate_incompressible_benchmark_file(&payload_path_build, payload_bytes)
    })
    .await
    .map_err(|e| PipelineError::Producer(format!("Benchmark payload generator panicked: {e}")))??;

    let root = normalize_rel_path(&cfg.storage.subdir)?;
    let probe_dir = join_rel(&root, "_worm_probes");
    let rel_a = join_rel(&probe_dir, &format!("db2worm_speedtest_{op_id}_a.part"));
    let rel_b = join_rel(&probe_dir, &format!("db2worm_speedtest_{op_id}_b.part"));

    let is_local = cfg.storage.local_path.is_some();
    let is_s3 = !is_local
        && cfg
            .storage
            .s3_endpoint
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty());

    if !is_local && !is_s3 {
        let unc = cfg.storage.smb_unc.as_deref().ok_or_else(|| {
            PipelineError::InvalidStorageConfig("Configure `storage.smb_unc`.".to_string())
        })?;
        let user = cfg.storage.smb_username.as_deref().ok_or_else(|| {
            PipelineError::InvalidStorageConfig("Configure `storage.smb_username`.".to_string())
        })?;
        let pass = smb_password.ok_or_else(|| {
            PipelineError::InvalidStorageConfig(
                "SMB password missing (set `DB2WORM_SMB_PASSWORD` or save in Secret Vault)."
                    .to_string(),
            )
        })?;
        let require_enc_a = effective_smb_require_encryption(cfg);
        let require_enc_b = effective_smb_require_encryption(&cfg_b_policy);

        // Profile A: Baseline 64 KiB × 1 stream (always preserves saved SMB3 encryption policy)
        let mut cfg_a = Smb3Config::new(unc, user, pass.clone());
        cfg_a.require_encryption = require_enc_a;
        cfg_a.adaptive_large_mtu = false;
        cfg_a.parallel_streams = 1;
        let backend_a = Smb3StorageBackend::connect(&cfg_a).await?;
        let negotiated = backend_a.negotiated_info().await;
        if let Err(err) = backend_a.ensure_dir(&probe_dir).await {
            let _ = backend_a.close().await;
            return Err(PipelineError::Storage(err));
        }
        let started_a = Instant::now();
        let bytes_a = match backend_a.write_file_from_local(&payload_path, &rel_a).await {
            Ok(b) => b,
            Err(err) => {
                let _ = backend_a.delete_file(&rel_a).await;
                let _ = backend_a.close().await;
                return Err(PipelineError::Storage(err));
            }
        };
        let elapsed_a = started_a.elapsed();
        let tel_a = backend_a.last_upload_telemetry();
        let (cleanup_ok_a, cleanup_warn_a) = match backend_a.delete_file(&rel_a).await {
            Ok(()) => (true, None),
            Err(err) => (false, Some(format!("Failed to delete '{rel_a}': {err}"))),
        };
        let _ = backend_a.close().await;
        let (mb_a, mbit_a) = compute_mb_and_mbit_per_sec(bytes_a, elapsed_a);
        let profile_a = UploadBenchmarkRunResult {
            label: "Baseline (64 KiB × 1 stream)".to_string(),
            adaptive_large_mtu: false,
            requested_streams: 1,
            effective_chunk_bytes: tel_a.effective_chunk_bytes,
            active_streams: tel_a.active_streams,
            resumes_used: tel_a.resumes_used,
            bytes_uploaded: bytes_a,
            elapsed_ms: u64::try_from(elapsed_a.as_millis()).unwrap_or(u64::MAX),
            mb_per_sec: mb_a,
            mbit_per_sec: mbit_a,
            cleanup_ok: cleanup_ok_a,
            cleanup_warning: cleanup_warn_a,
        };

        // Profile B: Configured Adaptive Large-MTU × N parallel streams (+ optional Profile B encryption override)
        let target_streams = cfg
            .storage
            .smb_parallel_streams
            .clamp(1, SMB_MAX_PARALLEL_STREAMS);
        let mut cfg_b = Smb3Config::new(unc, user, pass.clone());
        cfg_b.require_encryption = require_enc_b;
        cfg_b.adaptive_large_mtu = cfg.storage.smb_adaptive_large_mtu;
        cfg_b.parallel_streams = target_streams;
        let backend_b = Smb3StorageBackend::connect(&cfg_b).await?;
        let started_b = Instant::now();
        let bytes_b = match backend_b.write_file_from_local(&payload_path, &rel_b).await {
            Ok(b) => b,
            Err(err) => {
                let _ = backend_b.delete_file(&rel_b).await;
                let _ = backend_b.close().await;
                return Err(PipelineError::Storage(err));
            }
        };
        let elapsed_b = started_b.elapsed();
        let tel_b = backend_b.last_upload_telemetry();
        let (cleanup_ok_b, cleanup_warn_b) = match backend_b.delete_file(&rel_b).await {
            Ok(()) => (true, None),
            Err(err) => (false, Some(format!("Failed to delete '{rel_b}': {err}"))),
        };
        let _ = backend_b.close().await;
        let (mb_b, mbit_b) = compute_mb_and_mbit_per_sec(bytes_b, elapsed_b);
        let enc_suffix = if require_enc_a != require_enc_b {
            if require_enc_b {
                " · SMB3 AES-GCM"
            } else {
                " · WireGuard-only"
            }
        } else {
            ""
        };
        let profile_b = UploadBenchmarkRunResult {
            label: format!(
                "{} × {} stream(s){enc_suffix}",
                if cfg.storage.smb_adaptive_large_mtu {
                    "Adaptive Large-MTU"
                } else {
                    "64 KiB"
                },
                target_streams
            ),
            adaptive_large_mtu: cfg.storage.smb_adaptive_large_mtu,
            requested_streams: target_streams,
            effective_chunk_bytes: tel_b.effective_chunk_bytes,
            active_streams: tel_b.active_streams,
            resumes_used: tel_b.resumes_used,
            bytes_uploaded: bytes_b,
            elapsed_ms: u64::try_from(elapsed_b.as_millis()).unwrap_or(u64::MAX),
            mb_per_sec: mb_b,
            mbit_per_sec: mbit_b,
            cleanup_ok: cleanup_ok_b,
            cleanup_warning: cleanup_warn_b,
        };

        let raw_speedup = if elapsed_b.as_secs_f64() > 0.0 {
            elapsed_a.as_secs_f64() / elapsed_b.as_secs_f64()
        } else {
            1.0
        };
        let speedup_factor = (raw_speedup * 100.0).round() / 100.0;
        let diagnosis = Some(diagnose_upload_bottleneck(
            "smb3",
            tailscale_link_mode.as_deref(),
            Some(require_enc_b),
            &profile_a,
            &profile_b,
            speedup_factor,
        ));
        let report = UploadAbBenchmarkReport {
            operation_id: op_id,
            created_at_utc: Utc::now(),
            backend_kind: "smb3".to_string(),
            payload_mib: clamped_mib,
            payload_bytes,
            negotiated,
            tailscale_link_mode,
            smb_encryption_enforced: Some(require_enc_b),
            profile_a,
            profile_b,
            speedup_factor,
            preflight_warnings: preflight.warnings,
            diagnosis,
        };
        if let Err(err) = UploadBenchmarkStore::append(&cfg.data_dir, &report) {
            warn!(operation_id = %op_id, error = %err, "Failed persisting upload benchmark history");
        }
        return Ok(report);
    }

    // Local or S3 backend: execute two clean back-to-back `.part` passes with immediate cleanup.
    let backend = open_configured_storage(cfg, smb_password).await?;
    if let Err(err) = backend.ensure_dir(&probe_dir).await {
        let _ = backend.close().await;
        return Err(PipelineError::Storage(err));
    }
    let backend_kind = if is_s3 { "s3" } else { "local" }.to_string();

    let run_generic = |rel: String, label: String| {
        let payload_ref = payload_path.clone();
        let b = backend.as_ref();
        async move {
            let started = Instant::now();
            let bytes = match b.write_file_from_local(&payload_ref, &rel).await {
                Ok(n) => n,
                Err(err) => {
                    let _ = b.delete_all_versions(&rel).await;
                    return Err(PipelineError::Storage(err));
                }
            };
            let elapsed = started.elapsed();
            let (cleanup_ok, cleanup_warning) = match b.delete_all_versions(&rel).await {
                Ok(_) => (true, None),
                Err(err) => (false, Some(format!("Failed to delete '{rel}': {err}"))),
            };
            let (mb_s, mbit_s) = compute_mb_and_mbit_per_sec(bytes, elapsed);
            Ok((
                UploadBenchmarkRunResult {
                    label,
                    adaptive_large_mtu: false,
                    requested_streams: 1,
                    effective_chunk_bytes: 0,
                    active_streams: 1,
                    resumes_used: 0,
                    bytes_uploaded: bytes,
                    elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                    mb_per_sec: mb_s,
                    mbit_per_sec: mbit_s,
                    cleanup_ok,
                    cleanup_warning,
                },
                elapsed,
            ))
        }
    };

    let res_a = run_generic(rel_a, format!("Pass A ({backend_kind})")).await;
    let (profile_a, elapsed_a) = match res_a {
        Ok(v) => v,
        Err(err) => {
            let _ = backend.close().await;
            return Err(err);
        }
    };
    let res_b = run_generic(rel_b, format!("Pass B ({backend_kind})")).await;
    let _ = backend.close().await;
    let (profile_b, elapsed_b) = res_b?;
    let raw_speedup = if elapsed_b.as_secs_f64() > 0.0 {
        elapsed_a.as_secs_f64() / elapsed_b.as_secs_f64()
    } else {
        1.0
    };
    let speedup_factor = (raw_speedup * 100.0).round() / 100.0;
    let diagnosis = Some(diagnose_upload_bottleneck(
        &backend_kind,
        tailscale_link_mode.as_deref(),
        None,
        &profile_a,
        &profile_b,
        speedup_factor,
    ));
    let report = UploadAbBenchmarkReport {
        operation_id: op_id,
        created_at_utc: Utc::now(),
        backend_kind,
        payload_mib: clamped_mib,
        payload_bytes,
        negotiated: None,
        tailscale_link_mode,
        smb_encryption_enforced: None,
        profile_a,
        profile_b,
        speedup_factor,
        preflight_warnings: preflight.warnings,
        diagnosis,
    };
    if let Err(err) = UploadBenchmarkStore::append(&cfg.data_dir, &report) {
        warn!(operation_id = %op_id, error = %err, "Failed persisting upload benchmark history");
    }
    Ok(report)
}

/// Uploads a small test file (either generated or user-supplied via `--file`) atomically into
/// `<subdir>/_worm_probes/` without needing any database server, then streams it back to verify SHA-256.
/// `_worm_probes` is ignored by `db2worm-watch` and `db2worm-restore` so production chains stay clean.
pub async fn upload_worm_test_file(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    custom_file: Option<&Path>,
    note: Option<&str>,
) -> Result<StorageTestUploadReport, PipelineError> {
    let preflight = check_network_gate(cfg).await?;
    let backend = open_configured_storage(cfg, smb_password).await?;
    let res = upload_worm_test_file_to_backend(
        cfg,
        backend.as_ref(),
        custom_file,
        note,
        preflight.warnings,
    )
    .await;
    let _ = backend.close().await;
    res
}

/// Inner testable upload routine operating on any `StorageBackend`.
/// Cleans up `.part` files on write failure, size mismatch, AND rename failure, and surfaces an
/// explicit WORM Auto-Lock diagnostic when atomic rename returns `AccessDenied`.
pub async fn upload_worm_test_file_to_backend(
    cfg: &DaemonConfig,
    backend: &dyn StorageBackend,
    custom_file: Option<&Path>,
    note: Option<&str>,
    preflight_warnings: Vec<String>,
) -> Result<StorageTestUploadReport, PipelineError> {
    let op_id = OperationId::new();
    let tmp = tempfile::tempdir()?;
    let now = Utc::now();
    let ts = now.format("%Y%m%dT%H%M%SZ");

    let (local_path, file_name): (PathBuf, String) = if let Some(src) = custom_file {
        if !src.is_file() {
            return Err(PipelineError::Producer(format!(
                "Test file '{}' does not exist or is not a regular file",
                src.display()
            )));
        }
        let meta = std::fs::metadata(src)?;
        if meta.len() > MAX_TEST_UPLOAD_BYTES {
            return Err(PipelineError::Producer(format!(
                "Test file '{}' ({} bytes) exceeds the {} MiB safety limit for unencrypted _worm_probes uploads",
                src.display(),
                meta.len(),
                MAX_TEST_UPLOAD_BYTES / (1024 * 1024)
            )));
        }
        let stem = src
            .file_stem()
            .and_then(|s| s.to_str())
            .map(sanitize_identifier)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "file".to_string());
        let ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(sanitize_identifier)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "bin".to_string());
        (
            src.to_path_buf(),
            format!("db2worm_test_{ts}_{op_id}_{stem}.{ext}"),
        )
    } else {
        let clean_note: String = note
            .unwrap_or("DB2WORM storage & WORM connectivity test")
            .trim()
            .chars()
            .take(512)
            .collect();
        let display_note = if clean_note.is_empty() {
            "DB2WORM storage & WORM connectivity test"
        } else {
            &clean_note
        };
        let fname = format!("db2worm_test_{ts}_{op_id}.txt");
        let p = tmp.path().join(&fname);
        let body = format!(
            "DB2WORM WORM & Storage Test File\n\
             timestamp_utc={}\n\
             operation_id={}\n\
             target_id={}\n\
             vendor_profile={:?}\n\
             note={}\n",
            now.to_rfc3339(),
            op_id,
            cfg.storage.target_id,
            cfg.storage.vendor_profile,
            display_note,
        );
        std::fs::write(&p, body.as_bytes())?;
        (p, fname)
    };

    let (local_sha, local_len) = db2worm_core::sha256_file(&local_path)?;
    let root = normalize_rel_path(&cfg.storage.subdir)?;
    let probe_dir = join_rel(&root, "_worm_probes");
    backend.ensure_dir(&probe_dir).await?;
    let final_rel = join_rel(&probe_dir, &file_name);

    let upload_started = Instant::now();
    if backend.supports_atomic_direct_put() {
        backend
            .write_file_from_local(&local_path, &final_rel)
            .await?;
    } else {
        let part_rel = format!("{final_rel}.part");
        if let Err(err) = backend.write_file_from_local(&local_path, &part_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            return Err(PipelineError::Storage(err));
        }
        let remote_part_len = match backend.file_size(&part_rel).await {
            Ok(sz) => sz,
            Err(err) => {
                let _ = backend.delete_file(&part_rel).await;
                return Err(PipelineError::Storage(err));
            }
        };
        if remote_part_len != Some(local_len) {
            let _ = backend.delete_file(&part_rel).await;
            return Err(PipelineError::RemoteVerificationFailed(format!(
                "Remote .part size mismatch for '{part_rel}': expected {local_len} B, got {remote_part_len:?}"
            )));
        }
        if let Err(err) = backend.rename_no_replace(&part_rel, &final_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            if matches!(err, StorageError::AccessDenied { .. }) {
                return Err(PipelineError::RemoteVerificationFailed(format!(
                    "Atomic rename of '{part_rel}' to '{final_rel}' was denied by storage ({err}). Check that your NAS WORM Auto-Lock grace period is >= 10 minutes (Synology WriteOnce / UniFi ENAS) and the SMB account has write+rename permissions."
                )));
            }
            return Err(PipelineError::Storage(err));
        }
    }
    let upload_elapsed = upload_started.elapsed();
    let upload_elapsed_ms = upload_elapsed.as_millis() as u64;
    let throughput_summary = format_transfer_throughput(local_len, upload_elapsed);

    let verify_started = Instant::now();
    let (remote_sha, remote_len) = backend.compute_remote_sha256(&final_rel).await?;
    let verify_elapsed_ms = verify_started.elapsed().as_millis() as u64;
    if remote_sha != local_sha || remote_len != local_len {
        return Err(PipelineError::RemoteVerificationFailed(format!(
            "Remote SHA-256 verification failed for '{final_rel}' (expected {local_sha}/{local_len} B, got {remote_sha}/{remote_len} B)"
        )));
    }

    info!(
        operation_id = %op_id,
        remote = %final_rel,
        size_bytes = local_len,
        upload_elapsed_ms,
        throughput = %throughput_summary,
        verify_elapsed_ms,
        sha256 = %local_sha,
        "WORM storage test file uploaded and SHA-256 verified"
    );

    Ok(StorageTestUploadReport {
        operation_id: op_id,
        remote_rel_path: final_rel,
        size_bytes: local_len,
        sha256: local_sha,
        verified_remote_sha256: true,
        upload_elapsed_ms,
        throughput_summary,
        preflight_warnings,
    })
}

/// Best-effort pruning of expired test/probe files inside `<subdir>/_worm_probes/` once they are
/// older than `max(retention_days, worm_lock_days)` (never touches files still WORM-locked).
pub async fn cleanup_expired_worm_probes(
    backend: &dyn StorageBackend,
    cfg: &DaemonConfig,
    now_utc: chrono::DateTime<Utc>,
) -> usize {
    let Ok(root) = normalize_rel_path(&cfg.storage.subdir) else {
        return 0;
    };
    let probe_dir = join_rel(&root, "_worm_probes");
    let Ok(entries) = backend.list_dir(&probe_dir).await else {
        return 0;
    };
    let max_days = i64::from(
        cfg.storage
            .retention_days
            .max(cfg.storage.worm_lock_days)
            .clamp(1, 365_000),
    );
    let Some(cutoff) = now_utc.checked_sub_signed(chrono::Duration::days(max_days)) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries {
        if entry.is_dir {
            continue;
        }
        let Some(mtime) = entry.modified_at_utc else {
            continue;
        };
        if mtime >= cutoff {
            continue;
        }
        let rel = join_rel(&probe_dir, &entry.name);
        match backend.delete_all_versions(&rel).await {
            Ok(_) => removed += 1,
            Err(StorageError::AccessDenied { .. } | StorageError::NotFound(_)) => {}
            Err(err) => {
                warn!(path = %rel, error = %err, "Deferred expired _worm_probes cleanup");
            }
        }
    }
    removed
}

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
    let op_id = OperationId::new();
    let started = Instant::now();
    let work_parent = verifier
        .map(|v| v.staging_work_parent(&cfg.data_dir))
        .unwrap_or_else(|| cfg.data_dir.join("restore_tests"));
    let work_dir = work_parent.join(format!("_restore_test_{op_id}"));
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
            let manifest = select_latest_postgres_manifest(&timeline.manifests, None)?;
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
                    if !p.try_enter_protected_phase(crate::ProtectedCancelPhase::RestoreCommitting)
                    {
                        return Err(PipelineError::Cancelled);
                    }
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
                operation_id: op_id,
                database_name: manifest.database_name.clone(),
                tested_at_utc: Utc::now(),
                target_point_in_time_utc: manifest.created_at_utc,
                duration_secs,
                files_restored,
                checkdb_passed,
                passed,
                summary,
            })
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
                operation_id: op_id,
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
                cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "restore_test.unverified",
                    "E_RESTORE_UNVERIFIED",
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
                    operation_id: op_id,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_archiver::SevenZipConfig;
    use tempfile::tempdir;

    use super::*;

    struct MockProducer {
        payload: Vec<u8>,
    }

    #[async_trait]
    impl BackupProducer for MockProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let ext = if backup_kind == BackupKind::Log {
                "trn"
            } else {
                "bak"
            };
            let file_name = format!("{database_name}_{}.{ext}", backup_kind.as_str());
            let path = staging_dir.join(&file_name);
            std::fs::write(&path, &self.payload)?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: path,
                sidecar_files: Vec::new(),
                original_file_name: file_name,
                original_size_bytes: self.payload.len() as u64,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "150".to_string(),
                    checkpoint_lsn: "100".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: "guid-pipe-1".to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-pipe-1".to_string(),
                    is_damaged: false,
                    ..Default::default()
                }),
                source_id: None,
                pg_globals_status: None,
            })
        }
    }

    #[tokio::test]
    async fn full_backup_pipeline_and_automated_restore_test_succeed_offline() {
        let Ok(sz_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            eprintln!("Skipping pipeline 7z test: 7z not found");
            return;
        };
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
        let dir = tempdir().unwrap();
        let nas_dir = dir.path().join("nas");

        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir.clone());
        cfg.storage.smb_unc = None;
        cfg.server.min_free_disk_gb = 0;

        let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let producer = MockProducer {
            payload: b"PIPE-TEST-MSSQL-BACKUP".repeat(256),
        };
        let password = SecretString::new("Pipeline-Test-Passphrase!".to_string());
        let guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 100,
        };

        let outcome = execute_backup_pipeline(
            &cfg,
            &producer,
            &archiver,
            &backend,
            &catalog,
            "OrdersDB",
            BackupKind::Full,
            false,
            4096,
            Some(&password),
            WormProtectionLevel::Verified,
            &guard,
        )
        .await
        .unwrap();

        assert!(outcome.staging_cleaned);
        assert_eq!(outcome.manifest.database_name, "OrdersDB");
        assert_eq!(
            outcome.manifest.worm_level_at_upload,
            WormProtectionLevel::Verified
        );

        // 1) Offline archive-only restore test (no live DB verifier) MUST NOT falsely report CHECKDB passed (#4)!
        let unverified_rec = execute_automated_restore_test(
            &cfg,
            &backend,
            &archiver,
            &catalog,
            "OrdersDB",
            Some(&password),
        )
        .await
        .unwrap();
        assert!(!unverified_rec.passed);
        assert!(!unverified_rec.checkdb_passed);
        assert_eq!(unverified_rec.files_restored, 1);

        // 2) Live verifier executing real isolated restore + CHECKDB records `passed = true, checkdb_passed = true` (#4)!
        struct MockLiveVerifier {
            fail_with: Option<&'static str>,
        }
        #[async_trait]
        impl LiveRestoreVerifier for MockLiveVerifier {
            async fn verify_mssql_restore(
                &self,
                _target_db: &str,
                steps: &[(BackupKind, String)],
                script_sql: &str,
            ) -> Result<String, PipelineError> {
                if let Some(msg) = self.fail_with {
                    return Err(PipelineError::Producer(msg.to_string()));
                }
                assert!(!steps.is_empty());
                assert!(script_sql.contains("DBCC CHECKDB"));
                Ok("DBCC CHECKDB found 0 allocation errors and 0 consistency errors".to_string())
            }
            async fn verify_postgres_restore(
                &self,
                _target_db: &str,
                dump_path: &str,
                _globals_path: Option<&str>,
            ) -> Result<String, PipelineError> {
                if let Some(msg) = self.fail_with {
                    return Err(PipelineError::Producer(msg.to_string()));
                }
                assert!(std::path::Path::new(dump_path).is_file());
                Ok("pg_restore into isolated test DB succeeded".to_string())
            }
        }

        let live_ok = MockLiveVerifier { fail_with: None };
        let rec = execute_automated_restore_test_with_verifier(
            &cfg,
            &backend,
            &archiver,
            &catalog,
            "OrdersDB",
            Some(&password),
            Some(&live_ok),
        )
        .await
        .unwrap();
        assert!(rec.passed);
        assert!(rec.checkdb_passed);
        assert_eq!(rec.files_restored, 1);

        // 3) Failing live verifier MUST persist a failed RestoreTestRecord so prior pass cannot mask it (#4)!
        let live_fail = MockLiveVerifier {
            fail_with: Some("DBCC CHECKDB found consistency error 8939"),
        };
        assert!(
            execute_automated_restore_test_with_verifier(
                &cfg,
                &backend,
                &archiver,
                &catalog,
                "OrdersDB",
                Some(&password),
                Some(&live_fail),
            )
            .await
            .is_err()
        );
        let recorded = catalog.lock().unwrap().list_restore_tests(5).unwrap();
        assert_eq!(recorded.len(), 3);
        assert!(!recorded[0].passed);
        assert!(!recorded[0].checkdb_passed);

        // Restore-test extraction dirs under `<data_dir>/restore_tests` must be cleaned up automatically (#65)!
        assert_eq!(cleanup_stale_restore_test_dirs(&cfg.data_dir), 0);

        // PostgreSQL backup pipeline (with globals.sql sidecar) + live restore test!
        struct MockPgProducer;
        #[async_trait]
        impl BackupProducer for MockPgProducer {
            async fn produce_backup(
                &self,
                database_name: &str,
                _backup_kind: BackupKind,
                copy_only: bool,
                staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                let dump_name = format!("{database_name}_FULL.dump");
                let dump_path = staging_dir.join(&dump_name);
                let globals_path = staging_dir.join(format!("{database_name}_globals.sql"));
                std::fs::write(&dump_path, b"PGDMP_TEST_STREAM".repeat(128))?;
                std::fs::write(&globals_path, b"CREATE ROLE app_user;\n")?;
                Ok(ProducedBackup {
                    engine: DatabaseEngine::PostgreSql,
                    database_name: database_name.to_string(),
                    backup_kind: BackupKind::Full,
                    is_copy_only: copy_only,
                    local_file_path: dump_path,
                    sidecar_files: vec![globals_path],
                    original_file_name: dump_name,
                    original_size_bytes: 2176,
                    mssql_lsn: None,
                    source_id: None,
                    pg_globals_status: Some(PgGlobalsStatus::Included),
                })
            }
        }

        let pg_outcome = execute_backup_pipeline(
            &cfg,
            &MockPgProducer,
            &archiver,
            &backend,
            &catalog,
            "shopdb",
            BackupKind::Full,
            false,
            2048,
            Some(&password),
            WormProtectionLevel::Configured,
            &guard,
        )
        .await
        .unwrap();
        assert!(pg_outcome.staging_cleaned);
        assert_eq!(pg_outcome.manifest.engine, DatabaseEngine::PostgreSql);
        assert_eq!(
            pg_outcome.manifest.pg_globals_status,
            Some(PgGlobalsStatus::Included)
        );

        let pg_rec = execute_automated_restore_test_with_verifier(
            &cfg,
            &backend,
            &archiver,
            &catalog,
            "shopdb",
            Some(&password),
            Some(&live_ok),
        )
        .await
        .unwrap();
        assert!(pg_rec.passed);
        assert!(pg_rec.checkdb_passed);
        assert_eq!(pg_rec.files_restored, 2);
        assert!(pg_rec.summary.contains("globals.sql"));
    }

    #[tokio::test]
    async fn pipeline_blocks_on_insufficient_disk_and_invalid_storage_config() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = None;
        cfg.storage.smb_unc = None;
        assert!(matches!(
            open_configured_storage(&cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));

        // SMB missing username / missing password branches
        cfg.storage.smb_unc = Some(r"\\100.64.0.10\sqlbackup".to_string());
        cfg.storage.smb_username = None;
        assert!(matches!(
            open_configured_storage(&cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));
        cfg.storage.smb_username = Some("sqlbackup".to_string());
        assert!(matches!(
            open_configured_storage(&cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));

        // S3 Object Lock missing bucket / missing credentials branches
        let mut s3_cfg = cfg.clone();
        s3_cfg.storage.smb_unc = None;
        s3_cfg.storage.s3_endpoint = Some("https://s3.eu-central-1.amazonaws.com".to_string());
        s3_cfg.storage.s3_bucket = None;
        assert!(matches!(
            open_configured_storage(&s3_cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));
        s3_cfg.storage.s3_bucket = Some("worm-bucket".to_string());
        s3_cfg.storage.s3_access_key_env = Some("DB2WORM_NONEXISTENT_S3_AK_TEST".to_string());
        assert!(matches!(
            open_configured_storage(&s3_cfg, None).await,
            Err(PipelineError::InvalidStorageConfig(_))
        ));

        // Network pre-flight gate error branches (#70: mismatched storage host IP rejected BEFORE storage connect!)
        let mut ts_cfg = cfg.clone();
        ts_cfg.network_profile = NetworkProfile::TailscaleStrict;
        ts_cfg.tailscale_target_ip = None;
        ts_cfg.storage.smb_unc = None;
        assert!(matches!(
            check_network_gate(&ts_cfg).await,
            Err(PipelineError::PreflightBlocked(_))
        ));
        ts_cfg.tailscale_target_ip = Some("not-an-ip".to_string());
        assert!(matches!(
            check_network_gate(&ts_cfg).await,
            Err(PipelineError::PreflightBlocked(_))
        ));
        // Mismatched `tailscale_target_ip` vs `smb_unc` host IP MUST fail closed (#70)!
        ts_cfg.tailscale_target_ip = Some("100.64.0.10".to_string());
        ts_cfg.storage.smb_unc = Some(r"\\192.168.1.50\sqlbackup".to_string());
        ts_cfg.storage.local_path = None;
        let mismatch_err = check_network_gate(&ts_cfg).await.unwrap_err();
        assert!(
            mismatch_err
                .to_string()
                .contains("does not match configured remote storage host IP")
        );
        // Same check for S3 endpoint host IP (#70)
        ts_cfg.storage.smb_unc = None;
        ts_cfg.storage.s3_endpoint = Some("https://192.168.1.50:9000".to_string());
        assert!(
            check_network_gate(&ts_cfg)
                .await
                .unwrap_err()
                .to_string()
                .contains("does not match configured remote storage host IP")
        );

        // Automated restore test on unknown DB returns RestoreError::NoManifestsFound
        let Ok(sz_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
        let backend = LocalStorageBackend::new(dir.path().join("nas")).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        assert!(matches!(
            execute_automated_restore_test(&cfg, &backend, &archiver, &catalog, "UnknownDB", None)
                .await,
            Err(PipelineError::Restore(
                db2worm_restore::RestoreError::NoManifestsFound(_)
            ))
        ));
        let producer = MockProducer {
            payload: b"small".to_vec(),
        };
        // Fail-closed encryption gate: unset, empty, or whitespace password MUST fail BEFORE DB backup!
        let mut enc_cfg = cfg.clone();
        enc_cfg.encrypt_archives = true;
        let zero_guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 100,
        };
        let empty_pw = SecretString::new("");
        let ws_pw = SecretString::new("   \t ");
        for bad_pw in [None, Some(&empty_pw), Some(&ws_pw)] {
            let err = execute_backup_pipeline(
                &enc_cfg,
                &producer,
                &archiver,
                &backend,
                &catalog,
                "OrdersDB",
                BackupKind::Full,
                false,
                1024,
                bad_pw,
                WormProtectionLevel::Standard,
                &zero_guard,
            )
            .await
            .unwrap_err();
            assert!(matches!(err, PipelineError::MissingArchivePassword));
        }

        // Deliberately unencrypted config (`encrypt_archives = false`) succeeds with None password.
        let mut plain_cfg = cfg.clone();
        plain_cfg.encrypt_archives = false;
        let plain_outcome = execute_backup_pipeline(
            &plain_cfg,
            &producer,
            &archiver,
            &backend,
            &catalog,
            "PlainDB",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Standard,
            &zero_guard,
        )
        .await
        .unwrap();
        assert!(!plain_outcome.manifest.encrypted);

        // Impossibly huge reserve MUST trip DiskGuard BEFORE touching DB!
        let mut guard_cfg = cfg.clone();
        guard_cfg.encrypt_archives = false;
        let impossible_guard = DiskGuardConfig {
            full_reserve_bytes: u64::MAX / 2,
            ..Default::default()
        };
        let err = execute_backup_pipeline(
            &guard_cfg,
            &producer,
            &archiver,
            &backend,
            &catalog,
            "OrdersDB",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Standard,
            &impossible_guard,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::InsufficientStagingDisk { .. }));

        // Regression test for #17: PostgreSQL-only deployment with failed RestoreTest MUST NOT send ALL CLEAR when Log runs!
        let mut pg_cfg = cfg.clone();
        pg_cfg.network_profile = NetworkProfile::OfflineLan;
        pg_cfg.encrypt_archives = false;
        pg_cfg.storage.local_path = Some(dir.path().join("pg_nas"));
        pg_cfg.storage.smb_unc = None;
        pg_cfg.databases = vec![crate::config::DatabaseTargetConfig {
            name: "shop_pg".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("postgres".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            sql_compress: false,
            enabled: true,
        }];
        let pg_cat = Mutex::new(CatalogStore::open_in_memory().unwrap());
        // Regression test for #25: Test mode MUST reject manual/scheduled LOG before touching DBs!
        let test_log_blocked = crate::executor::execute_scheduled_action(
            &pg_cfg,
            &pg_cat,
            crate::scheduler::ScheduledAction::Log,
        )
        .await;
        assert!(!test_log_blocked.failed_dbs.is_empty());
        assert!(test_log_blocked.failed_dbs[0].1.contains("Test mode"));

        // Switch to Production mode to verify #17: PostgreSQL-only RestoreTest incident is NOT cleared when Log runs!
        pg_cfg.mode = crate::config::OperatingMode::Production;
        let rt_res = crate::executor::execute_scheduled_action(
            &pg_cfg,
            &pg_cat,
            crate::scheduler::ScheduledAction::RestoreTest,
        )
        .await;
        assert!(!rt_res.failed_dbs.is_empty());
        assert_eq!(rt_res.alert_decision, "send_new_alert");

        let log_res = crate::executor::execute_scheduled_action(
            &pg_cfg,
            &pg_cat,
            crate::scheduler::ScheduledAction::Log,
        )
        .await;
        assert_eq!(log_res.alert_decision, "skipped_inapplicable");
        assert!(!log_res.dead_man_pinged);
        // Active RestoreTest incident MUST STILL be present on disk!
        let persisted =
            db2worm_notify::AlertState::load(&pg_cfg.data_dir.join("daemon_alert_state.json"))
                .unwrap();
        assert!(persisted.scoped.contains_key("RestoreTest"));
    }

    #[tokio::test]
    async fn test_upload_cleans_part_on_write_and_rename_errors_enforces_limit_and_prunes_old_probes()
     {
        use db2worm_storage::RemoteEntry;

        struct FaultyTestBackend {
            inner: LocalStorageBackend,
            fail_write_after_partial: bool,
            deny_rename: bool,
        }

        #[async_trait]
        impl StorageBackend for FaultyTestBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                if self.fail_write_after_partial {
                    let _ = self.inner.write_bytes(rel_dest, b"partial-bytes").await;
                    return Err(StorageError::Smb("simulated write drop".to_string()));
                }
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                if self.deny_rename {
                    return Err(StorageError::AccessDenied {
                        path: from_rel.to_string(),
                        detail: "WORM auto-lock triggered prematurely".to_string(),
                    });
                }
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.inner.delete_file(rel_path).await
            }
        }

        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;
        cfg.storage.retention_days = 1;
        cfg.storage.worm_lock_days = 1;

        // 1. Write failure after partial upload MUST delete `.part` leftover!
        let nas1 = dir.path().join("nas1");
        let write_fail_backend = FaultyTestBackend {
            inner: LocalStorageBackend::new(&nas1).unwrap(),
            fail_write_after_partial: true,
            deny_rename: false,
        };
        let err = upload_worm_test_file_to_backend(
            &cfg,
            &write_fail_backend,
            None,
            Some("write-fail"),
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::Storage(_)));
        assert!(
            write_fail_backend
                .list_dir("DB2WORM/_worm_probes")
                .await
                .unwrap()
                .is_empty(),
            "failed write MUST clean up .part file"
        );

        // 2. Rename AccessDenied MUST delete `.part` AND return clear Auto-Lock guidance!
        let nas2 = dir.path().join("nas2");
        let rename_deny_backend = FaultyTestBackend {
            inner: LocalStorageBackend::new(&nas2).unwrap(),
            fail_write_after_partial: false,
            deny_rename: true,
        };
        let err2 = upload_worm_test_file_to_backend(
            &cfg,
            &rename_deny_backend,
            None,
            Some("rename-deny"),
            Vec::new(),
        )
        .await
        .unwrap_err();
        assert!(
            err2.to_string().contains("Auto-Lock"),
            "expected Auto-Lock diagnostic, got: {err2}"
        );
        assert!(
            rename_deny_backend
                .list_dir("DB2WORM/_worm_probes")
                .await
                .unwrap()
                .is_empty(),
            "failed rename MUST clean up .part file"
        );

        // 3. Oversized custom file (> MAX_TEST_UPLOAD_BYTES) MUST be rejected before upload!
        let huge = dir.path().join("too_big.bin");
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(MAX_TEST_UPLOAD_BYTES + 1).unwrap();
        drop(f);
        let nas3 = dir.path().join("nas3");
        let ok_backend = LocalStorageBackend::new(&nas3).unwrap();
        let size_err =
            upload_worm_test_file_to_backend(&cfg, &ok_backend, Some(&huge), None, Vec::new())
                .await
                .unwrap_err();
        assert!(size_err.to_string().contains("safety limit"));

        // 4. Successful upload + expired probe pruning
        let report =
            upload_worm_test_file_to_backend(&cfg, &ok_backend, None, Some("ok"), Vec::new())
                .await
                .unwrap();
        assert!(report.verified_remote_sha256);
        assert_eq!(
            cleanup_expired_worm_probes(&ok_backend, &cfg, Utc::now()).await,
            0
        );
        let future = Utc::now() + chrono::Duration::days(10);
        assert_eq!(
            cleanup_expired_worm_probes(&ok_backend, &cfg, future).await,
            1
        );

        // 5. Live A/B upload speed benchmark streams incompressible `.part` payloads and deletes both cleanly.
        let ab_dir = tempdir().unwrap();
        let mut ab_cfg = DaemonConfig {
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        ab_cfg.storage.local_path = Some(ab_dir.path().to_path_buf());
        ab_cfg.storage.smb_unc = None;
        let ab_report = run_storage_ab_upload_benchmark(&ab_cfg, None, 1)
            .await
            .unwrap();
        assert_eq!(ab_report.backend_kind, "local");
        assert_eq!(ab_report.payload_mib, 1);
        assert_eq!(ab_report.payload_bytes, 1024 * 1024);
        assert!(ab_report.profile_a.cleanup_ok);
        assert!(ab_report.profile_b.cleanup_ok);
        assert_eq!(ab_report.profile_a.bytes_uploaded, 1024 * 1024);
        assert_eq!(ab_report.profile_b.bytes_uploaded, 1024 * 1024);
        let probe_entries: Vec<_> = std::fs::read_dir(ab_dir.path().join("DB2WORM/_worm_probes"))
            .unwrap()
            .collect();
        assert!(
            probe_entries.is_empty(),
            "benchmark .part files must be deleted immediately"
        );
    }

    #[tokio::test]
    async fn multi_db_pending_log_isolation_raw_replay_flat_layout_and_after_hook_safety() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct FailOnceUploadBackend {
            inner: LocalStorageBackend,
            fail_next_write: AtomicBool,
            simulate_locked_parts: AtomicBool,
        }
        #[async_trait]
        impl StorageBackend for FailOnceUploadBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(
                &self,
                rel_dir: &str,
            ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn list_part_files(
                &self,
                rel_dir: &str,
            ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
                if self.simulate_locked_parts.load(Ordering::SeqCst) {
                    let old_ts = Some(Utc::now() - chrono::Duration::hours(2));
                    return Ok((1..=3)
                        .map(|idx| db2worm_storage::RemoteEntry {
                            name: format!("stuck_{idx}.part"),
                            is_dir: false,
                            size_bytes: 4 * db2worm_core::GIB,
                            modified_at_utc: old_ts,
                        })
                        .collect());
                }
                self.inner.list_part_files(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                if self.fail_next_write.swap(false, Ordering::SeqCst) {
                    return Err(StorageError::Smb(
                        "transient NAS drop during LOG".to_string(),
                    ));
                }
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                if self.simulate_locked_parts.load(Ordering::SeqCst)
                    && rel_path.contains("stuck_")
                    && rel_path.ends_with(".part")
                {
                    return Err(StorageError::AccessDenied {
                        path: rel_path.to_string(),
                        detail: "simulated WORM-locked .part file".to_string(),
                    });
                }
                self.inner.delete_file(rel_path).await
            }
        }

        struct AfterHookFailProducer;
        #[async_trait]
        impl BackupProducer for AfterHookFailProducer {
            async fn produce_backup(
                &self,
                database_name: &str,
                backup_kind: BackupKind,
                copy_only: bool,
                staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                let ext = if backup_kind == BackupKind::Log {
                    "trn"
                } else {
                    "bak"
                };
                let file_name = format!("{database_name}_{}.{ext}", backup_kind.as_str());
                let path = staging_dir.join(&file_name);
                let payload = b"RAW-MSSQL-PAYLOAD".repeat(16);
                std::fs::write(&path, &payload)?;
                Ok(ProducedBackup {
                    engine: DatabaseEngine::MsSql,
                    database_name: database_name.to_string(),
                    backup_kind,
                    is_copy_only: copy_only,
                    local_file_path: path,
                    sidecar_files: Vec::new(),
                    original_file_name: file_name,
                    original_size_bytes: payload.len() as u64,
                    mssql_lsn: Some(MsSqlLsnMetadata {
                        first_lsn: "200".to_string(),
                        last_lsn: "250".to_string(),
                        checkpoint_lsn: "210".to_string(),
                        database_backup_lsn: "100".to_string(),
                        backup_set_guid: "guid-log-raw-1".to_string(),
                        differential_base_guid: None,
                        recovery_fork_id: "fork-raw-1".to_string(),
                        is_damaged: false,
                        ..Default::default()
                    }),
                    source_id: Some(format!("mssql:srv1:1433:-:{database_name}")),
                    pg_globals_status: None,
                })
            }
            async fn run_after_backup_hook(
                &self,
                _database_name: &str,
            ) -> Result<(), PipelineError> {
                Err(PipelineError::Producer(
                    "simulated after_backup_sql error".to_string(),
                ))
            }
        }

        let dir = tempdir().unwrap();
        let nas_dir = dir.path().join("nas");
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir.clone());
        cfg.storage.smb_unc = None;
        cfg.server.min_free_disk_gb = 0;

        let backend = FailOnceUploadBackend {
            inner: LocalStorageBackend::new(&nas_dir).unwrap(),
            fail_next_write: AtomicBool::new(true),
            simulate_locked_parts: AtomicBool::new(false),
        };
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let producer = MockProducer {
            payload: b"RAW-LOG-SEG".repeat(32),
        };
        let guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 100,
        };
        let shared_op_id = OperationId::new();
        let raw_flat_opts = PipelineExecutionOptions {
            operation_id: Some(shared_op_id),
            archive_format: ArchiveFormat::None,
            subfolder_per_database: false,
            preflight_already_verified: true,
            ..Default::default()
        };

        // 1) DB #1 regular LOG upload fails -> `.trn` & PendingUploadRecord MUST survive (#114, #115)!
        assert!(
            execute_backup_pipeline_with_options(
                &cfg,
                &producer,
                None,
                &backend,
                &catalog,
                "db_one",
                BackupKind::Log,
                false,
                1024,
                None,
                WormProtectionLevel::Configured,
                &guard,
                &raw_flat_opts,
            )
            .await
            .is_err()
        );
        let pending = list_pending_uploads(&cfg.data_dir, Some("db_one"));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].archive_format, ArchiveFormat::None);
        assert!(!pending[0].subfolder_per_database);
        assert!(pending[0].local_native_path.is_file());

        // 2) DB #2 runs in the SAME batch with the SAME `op_id` -> MUST NOT delete DB #1's staging dir (#114)!
        let db2_out = execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            None,
            &backend,
            &catalog,
            "db_two",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &raw_flat_opts,
        )
        .await
        .unwrap();
        assert!(
            db2_out.remote_archive_path.starts_with("DB2WORM/FULL/"),
            "flat layout expected DB2WORM/FULL/..., got {}",
            db2_out.remote_archive_path
        );
        assert!(
            pending[0].local_native_path.is_file(),
            "DB #2 cleanup MUST NEVER delete DB #1's pending .trn (#114)!"
        );

        // 3) Replay DB #1's pending `ArchiveFormat::None` LOG with `archiver = None` -> succeeds
        //    (LOG backups bypass the stuck-`.part` breaker so LSN chains are never broken, #115)!
        let replayed = replay_pending_uploads(
            &cfg,
            None,
            &backend,
            &catalog,
            Some("db_one"),
            None,
            WormProtectionLevel::Configured,
        )
        .await
        .unwrap();
        assert_eq!(replayed, 1);
        assert!(list_pending_uploads(&cfg.data_dir, Some("db_one")).is_empty());

        // 3b) A regular MS SQL FULL committed into `pending_uploads` IS blocked by 3 stuck `.part`
        //     files on default replay, and succeeds when `override_stuck_part_breaker = true`!
        backend.fail_next_write.store(true, Ordering::SeqCst);
        let full_fail_err = execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            None,
            &backend,
            &catalog,
            "db_full_breaker",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &raw_flat_opts,
        )
        .await
        .unwrap_err();
        assert!(matches!(full_fail_err, PipelineError::Storage(_)));
        assert_eq!(
            list_pending_uploads(&cfg.data_dir, Some("db_full_breaker")).len(),
            1
        );
        backend.simulate_locked_parts.store(true, Ordering::SeqCst);
        let breaker_err = replay_pending_uploads(
            &cfg,
            None,
            &backend,
            &catalog,
            Some("db_full_breaker"),
            None,
            WormProtectionLevel::Configured,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            breaker_err,
            PipelineError::Storage(db2worm_storage::StorageError::CircuitBreakerTripped { .. })
        ));
        let full_replayed = replay_pending_uploads_with_options(
            &cfg,
            None,
            &backend,
            &catalog,
            Some("db_full_breaker"),
            None,
            None,
            WormProtectionLevel::Configured,
            None,
            None,
            true,
        )
        .await
        .unwrap();
        backend.simulate_locked_parts.store(false, Ordering::SeqCst);
        assert_eq!(full_replayed, 1);
        assert!(list_pending_uploads(&cfg.data_dir, Some("db_full_breaker")).is_empty());

        // 4) Automated restore test on flat `ArchiveFormat::None` backup works with `archiver = None` (#115)!
        let rt = execute_automated_restore_test_with_timelines(
            &cfg, &backend, None, &catalog, "db_two", None, None, None, None,
        )
        .await
        .unwrap();
        assert_eq!(rt.files_restored, 1);

        // 4b) Local work-directory space check aborts BEFORE downloading when insufficient!
        let mut tight_cfg = cfg.clone();
        tight_cfg.server.min_free_disk_gb = 10_000_000; // 10 PB
        let disk_err = execute_automated_restore_test_with_timelines(
            &tight_cfg, &backend, None, &catalog, "db_two", None, None, None, None,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            disk_err,
            PipelineError::InsufficientStagingDisk { .. }
        ));

        // 5) Failing `after_backup_sql` hook runs AFTER WORM upload & cataloging (never deletes .trn, #114)!
        let hook_err = execute_backup_pipeline_with_options(
            &cfg,
            &AfterHookFailProducer,
            None,
            &backend,
            &catalog,
            "db_hook",
            BackupKind::Log,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &raw_flat_opts,
        )
        .await
        .unwrap_err();
        assert!(hook_err.to_string().contains("after_backup_sql"));
        // Backup was ALREADY safely published to WORM & recorded in catalog before hook ran!
        assert!(
            !catalog
                .lock()
                .unwrap()
                .list_backups(Some("db_hook"), 5)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn post_backup_log_failure_preserves_trn_and_pre_commit_failure_cleans_staging() {
        struct PostCommitFailProducer {
            commit_before_fail: bool,
        }

        #[async_trait]
        impl BackupProducer for PostCommitFailProducer {
            async fn produce_backup(
                &self,
                _database_name: &str,
                _backup_kind: BackupKind,
                _copy_only: bool,
                _staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                Err(PipelineError::Producer(
                    "unused direct produce_backup".to_string(),
                ))
            }

            async fn produce_backup_with_commit_hook(
                &self,
                database_name: &str,
                _backup_kind: BackupKind,
                _copy_only: bool,
                staging_dir: &Path,
                on_irreplaceable_log_committed: &(dyn Fn(PathBuf) + Send + Sync),
            ) -> Result<ProducedBackup, PipelineError> {
                let trn_path = staging_dir.join(format!("{database_name}_log.trn"));
                std::fs::write(&trn_path, b"TRUNCATED-LOG-PAYLOAD")?;
                if self.commit_before_fail {
                    on_irreplaceable_log_committed(trn_path);
                    Err(PipelineError::Producer(
                        "simulated RESTORE VERIFYONLY / header failure".to_string(),
                    ))
                } else {
                    Err(PipelineError::Producer(
                        "simulated pre-commit BACKUP LOG failure".to_string(),
                    ))
                }
            }
        }

        let dir = tempdir().unwrap();
        let storage_root = dir.path().join("storage");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&storage_root).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(storage_root);
        let backend = LocalStorageBackend::new(cfg.storage.local_path.as_ref().unwrap()).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let opts = PipelineExecutionOptions {
            archive_format: ArchiveFormat::None,
            ..Default::default()
        };
        let guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            ..Default::default()
        };

        // 1) Post-commit failure MUST preserve the .trn, write marker file, and record audit event (#13).
        let err = execute_backup_pipeline_with_options(
            &cfg,
            &PostCommitFailProducer {
                commit_before_fail: true,
            },
            None,
            &backend,
            &catalog,
            "erp_log_post_fail",
            BackupKind::Log,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &opts,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("VERIFYONLY"));

        let staging_entries: Vec<PathBuf> = std::fs::read_dir(data_dir.join("staging"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(
            staging_entries.len(),
            1,
            "committed .trn staging dir must survive post-BACKUP LOG failure"
        );
        assert!(
            staging_entries[0]
                .join("erp_log_post_fail_log.trn")
                .is_file()
        );
        assert!(
            staging_entries[0]
                .join("ATTENTION_REQUIRED_LOG_COMMITTED.txt")
                .is_file()
        );
        let events = catalog.lock().unwrap().list_audit_events(None, 10).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.action == "backup.log_preserved_after_post_backup_failure")
        );

        // 2) Pre-commit failure (hook never fired) MUST still clean up staging dir.
        let pre_err = execute_backup_pipeline_with_options(
            &cfg,
            &PostCommitFailProducer {
                commit_before_fail: false,
            },
            None,
            &backend,
            &catalog,
            "erp_log_pre_fail",
            BackupKind::Log,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &opts,
        )
        .await
        .unwrap_err();
        assert!(pre_err.to_string().contains("pre-commit"));
        let remaining: Vec<PathBuf> = std::fs::read_dir(data_dir.join("staging"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(remaining.len(), 1);
        assert!(remaining[0].ends_with(staging_entries[0].file_name().unwrap()));

        // 3) Guard dropped with committed=true (e.g. panic or future cancellation) keeps dir intact.
        let cancel_dir = data_dir.join("cancel_staging_test");
        std::fs::create_dir_all(&cancel_dir).unwrap();
        let trn = cancel_dir.join("cancel.trn");
        std::fs::write(&trn, b"KEEP").unwrap();
        {
            let guard = ConditionalStagingGuard::new(cancel_dir.clone());
            guard.committed_flag().store(true, Ordering::Release);
        }
        assert!(trn.is_file());
    }

    #[tokio::test]
    async fn pending_log_finalizes_cleanly_when_local_files_removed_after_remote_publish() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let nas_dir = dir.path().join("nas");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&nas_dir).unwrap();

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir.clone());
        cfg.storage.subdir = "DB2WORM".to_string();

        let backend = LocalStorageBackend::new(&nas_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

        let backup_id = BackupId::new();
        let created = Utc::now();
        let base =
            BackupManifest::build_base_name("erp_crash", BackupKind::Log, created, backup_id);
        let archive_name = format!("{base}.trn");
        let tmp_local = dir.path().join(&archive_name);
        std::fs::write(&tmp_local, b"committed-log-bytes").unwrap();
        let (sha, sz) = sha256_file(&tmp_local).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id,
            engine: DatabaseEngine::MsSql,
            database_name: "erp_crash".to_string(),
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: archive_name.clone(),
            archive_size_bytes: sz,
            archive_sha256: sha,
            original_file_name: "erp_crash.trn".to_string(),
            original_size_bytes: sz,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * 1024 * 1024,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: Some("mssql:srv:1433:-:erp_crash".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
        };
        let upload_opts = UploadOptions {
            subfolder_per_database: true,
            ..Default::default()
        };
        let _ = upload_backup_atomic_with_progress(
            &backend,
            "DB2WORM",
            &tmp_local,
            &manifest,
            &upload_opts,
            None,
        )
        .await
        .unwrap();

        // Simulate crash between staging removal and pending `.json` removal (#24).
        let missing_staging = data_dir.join("staging").join("gone");
        let rec = PendingUploadRecord {
            backup_id,
            database_name: "erp_crash".to_string(),
            engine: DatabaseEngine::MsSql,
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            staging_dir: missing_staging.clone(),
            local_native_path: missing_staging.join("erp_crash.trn"),
            original_file_name: "erp_crash.trn".to_string(),
            original_size_bytes: sz,
            sidecar_files: Vec::new(),
            mssql_lsn: None,
            source_id: Some("mssql:srv:1433:-:erp_crash".to_string()),
            pg_globals_status: None,
            archive_format: ArchiveFormat::None,
            subfolder_per_database: true,
            local_archive_path: None,
            local_recovery_sidecar_path: None,
            lzlab_profile: LzLabProfile::Compact,
            lzlab_codec: LzLabCodec::Zstd,
            lzlab_zstd_level: LZLAB_DEFAULT_ZSTD_LEVEL,
            recovery_parity_k: None,
            manifest: Some(manifest),
            server_free_bytes: 100 * 1024 * 1024,
            created_at_utc: created,
        };
        save_pending_record(&data_dir, &rec).unwrap();
        assert!(pending_record_path(&data_dir, backup_id).is_file());

        let replayed = replay_pending_uploads_for_source(
            &cfg,
            None,
            &backend,
            &catalog,
            Some("erp_crash"),
            Some("mssql:srv:1433:-:erp_crash"),
            None,
            WormProtectionLevel::Configured,
        )
        .await
        .unwrap();
        assert_eq!(replayed, 1);
        assert!(!pending_record_path(&data_dir, backup_id).exists());
        assert_eq!(
            catalog
                .lock()
                .unwrap()
                .list_backups(Some("erp_crash"), 10)
                .unwrap()
                .len(),
            1
        );

        // Corrupt pending LOG journal MUST fail closed instead of silently skipping (#53).
        let pending_dir = pending_uploads_dir(&data_dir);
        std::fs::create_dir_all(&pending_dir).unwrap();
        std::fs::write(pending_dir.join("corrupt.json"), b"{not-valid-json").unwrap();
        let err = replay_pending_uploads_for_source(
            &cfg,
            None,
            &backend,
            &catalog,
            Some("erp_crash"),
            Some("mssql:srv:1433:-:erp_crash"),
            None,
            WormProtectionLevel::Configured,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::Producer(_)));
    }

    #[tokio::test]
    async fn cleanup_stale_staging_dirs_cleans_orphaned_full_diff_and_preserves_logs() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let staging = data_dir.join("staging");
        let custom_staging = dir.path().join("custom_staging");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(&custom_staging).unwrap();

        let mk_name = |db: &str| format!("{}_{db}_{}", OperationId::new(), BackupId::new());

        // 1. Orphaned COPY_ONLY FULL with `.db2worm_staging.json` -> MUST be cleaned
        let copy_only_full_dir = staging.join(mk_name("eazy"));
        std::fs::create_dir_all(&copy_only_full_dir).unwrap();
        std::fs::write(copy_only_full_dir.join("eazy_FULL.bak"), b"full-bak").unwrap();
        std::fs::write(
            copy_only_full_dir.join(".db2worm_tmp_123.7z"),
            b"partial-7z",
        )
        .unwrap();
        std::fs::write(
            copy_only_full_dir.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Full,
                copy_only: true,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 1b. Orphaned regular (non-copy-only) MS SQL FULL with `.bak` -> MUST be preserved!
        let regular_mssql_full_dir = staging.join(mk_name("prod_full"));
        std::fs::create_dir_all(&regular_mssql_full_dir).unwrap();
        std::fs::write(regular_mssql_full_dir.join("prod_full_FULL.bak"), b"base").unwrap();
        std::fs::write(
            regular_mssql_full_dir.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Full,
                copy_only: false,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 1c. Orphaned PostgreSQL regular FULL (`.dump` + no `.bak`) -> MUST be cleaned
        let pg_full_dir = staging.join(mk_name("pgshop"));
        std::fs::create_dir_all(&pg_full_dir).unwrap();
        std::fs::write(pg_full_dir.join("pgshop_FULL.dump"), b"PGDMP").unwrap();
        std::fs::write(
            pg_full_dir.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Full,
                copy_only: false,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 2. Orphaned DIFF with marker -> MUST be cleaned
        let diff_dir = staging.join(mk_name("erp"));
        std::fs::create_dir_all(&diff_dir).unwrap();
        std::fs::write(diff_dir.join("erp_DIFF.bak"), b"diff-bak").unwrap();
        std::fs::write(
            diff_dir.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Diff,
                copy_only: false,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 2b. DIFF-marked dir that was upgraded mid-flight to a regular MS SQL FULL -> MUST be preserved!
        let upgraded_diff_to_full = staging.join(mk_name("upgraded"));
        std::fs::create_dir_all(&upgraded_diff_to_full).unwrap();
        std::fs::write(upgraded_diff_to_full.join("upgraded_FULL.bak"), b"full-bak").unwrap();
        std::fs::write(
            upgraded_diff_to_full.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Diff,
                copy_only: false,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 3. Legacy pre-rc.16 orphaned FULL `.bak` without marker -> MUST be preserved (unknown copy_only)!
        let legacy_full = staging.join(mk_name("legacy"));
        std::fs::create_dir_all(&legacy_full).unwrap();
        std::fs::write(legacy_full.join("legacy_FULL.bak"), b"bak").unwrap();
        std::fs::write(legacy_full.join(".db2worm_tmp_abc.7z"), b"tmp").unwrap();

        // 3b. Legacy pre-rc.16 orphaned DIFF `.bak` without marker -> MUST be cleaned
        let legacy_diff = staging.join(mk_name("legacydiff"));
        std::fs::create_dir_all(&legacy_diff).unwrap();
        std::fs::write(legacy_diff.join("legacydiff_DIFF.bak"), b"diff").unwrap();

        // 4. Orphaned regular LOG with marker -> MUST be preserved!
        let regular_log = staging.join(mk_name("logdb"));
        std::fs::create_dir_all(&regular_log).unwrap();
        std::fs::write(
            regular_log.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Log,
                copy_only: false,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 5. Any directory with `.trn` file (even if marked Full!) -> MUST be preserved!
        let trn_dir = staging.join(mk_name("trndb"));
        std::fs::create_dir_all(&trn_dir).unwrap();
        std::fs::write(trn_dir.join("trndb_LOG.trn"), b"irreplaceable-log").unwrap();
        std::fs::write(
            trn_dir.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Full,
                copy_only: true,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();

        // 6. Directory with ATTENTION_REQUIRED_LOG_COMMITTED.txt -> MUST be preserved!
        let attention_dir = staging.join(mk_name("attndb"));
        std::fs::create_dir_all(&attention_dir).unwrap();
        std::fs::write(
            attention_dir.join("ATTENTION_REQUIRED_LOG_COMMITTED.txt"),
            b"keep",
        )
        .unwrap();

        // 7. Directory referenced by pending_uploads journal -> MUST be preserved!
        let pending_dir = staging.join(mk_name("penddb"));
        std::fs::create_dir_all(&pending_dir).unwrap();
        std::fs::write(pending_dir.join("penddb_FULL.bak"), b"pending").unwrap();
        let pend_bid = BackupId::new();
        save_pending_record(
            &data_dir,
            &PendingUploadRecord {
                backup_id: pend_bid,
                database_name: "penddb".to_string(),
                engine: DatabaseEngine::MsSql,
                backup_kind: BackupKind::Log,
                is_copy_only: false,
                staging_dir: pending_dir.clone(),
                local_native_path: pending_dir.join("penddb_FULL.bak"),
                original_file_name: "penddb_FULL.bak".to_string(),
                original_size_bytes: 7,
                sidecar_files: Vec::new(),
                mssql_lsn: None,
                source_id: None,
                pg_globals_status: None,
                archive_format: ArchiveFormat::None,
                subfolder_per_database: true,
                local_archive_path: None,
                local_recovery_sidecar_path: None,
                lzlab_profile: LzLabProfile::Compact,
                lzlab_codec: LzLabCodec::Zstd,
                lzlab_zstd_level: LZLAB_DEFAULT_ZSTD_LEVEL,
                recovery_parity_k: None,
                manifest: None,
                server_free_bytes: 1024,
                created_at_utc: Utc::now(),
            },
        )
        .unwrap();

        // 8. Custom staging dir: DB2WORM orphaned COPY_ONLY FULL cleaned, unrelated user folder preserved!
        let custom_orphan = custom_staging.join(mk_name("custdb"));
        std::fs::create_dir_all(&custom_orphan).unwrap();
        std::fs::write(custom_orphan.join("custdb_FULL.bak"), b"bak").unwrap();
        std::fs::write(
            custom_orphan.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Full,
                copy_only: true,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();
        let user_folder = custom_staging.join("my_manual_exports");
        std::fs::create_dir_all(&user_folder).unwrap();
        std::fs::write(user_folder.join("notes.txt"), b"do not touch").unwrap();

        let removed = cleanup_stale_staging_dirs(&data_dir, std::slice::from_ref(&custom_staging));
        assert_eq!(
            removed, 5,
            "expected COPY_ONLY FULL, PG FULL, DIFF, legacy DIFF, and custom COPY_ONLY FULL cleaned"
        );
        assert!(!copy_only_full_dir.exists());
        assert!(!pg_full_dir.exists());
        assert!(!diff_dir.exists());
        assert!(!legacy_diff.exists());
        assert!(!custom_orphan.exists());
        assert!(regular_mssql_full_dir.exists());
        assert!(upgraded_diff_to_full.exists());
        assert!(legacy_full.exists());
        assert!(regular_log.exists());
        assert!(trn_dir.exists());
        assert!(attention_dir.exists());
        assert!(pending_dir.exists());
        assert!(user_folder.exists());

        // 9. Fail-closed on corrupt pending_uploads journal: even an orphaned COPY_ONLY FULL is NOT deleted!
        let full_dir_2 = staging.join(mk_name("eazy2"));
        std::fs::create_dir_all(&full_dir_2).unwrap();
        std::fs::write(full_dir_2.join("eazy2_FULL.bak"), b"bak").unwrap();
        std::fs::write(
            full_dir_2.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Full,
                copy_only: true,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: None,
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            pending_uploads_dir(&data_dir).join("broken.json"),
            b"{corrupt",
        )
        .unwrap();
        assert_eq!(cleanup_stale_staging_dirs(&data_dir, &[]), 0);
        assert!(full_dir_2.exists());
    }

    #[tokio::test]
    async fn pipeline_pre_compression_disk_guard_aborts_and_cleans_full_staging() {
        let Ok(mut sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
            return;
        };
        sz_cfg.compression_level = 1;
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.network_profile = NetworkProfile::OfflineLan;
        cfg.storage.local_path = Some(worm_dir.clone());
        let backend = LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

        struct HugeReportedProducer;
        #[async_trait]
        impl BackupProducer for HugeReportedProducer {
            async fn produce_backup(
                &self,
                database_name: &str,
                backup_kind: BackupKind,
                copy_only: bool,
                staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                let file_name = format!("{database_name}_FULL.bak");
                let path = staging_dir.join(&file_name);
                std::fs::write(&path, b"tiny-test-payload")?;
                Ok(ProducedBackup {
                    engine: DatabaseEngine::MsSql,
                    database_name: database_name.to_string(),
                    backup_kind,
                    is_copy_only: copy_only,
                    local_file_path: path,
                    sidecar_files: Vec::new(),
                    original_file_name: file_name,
                    // Simulated gigantic `.bak` (1 PB) so Layer 2 pre-compression DiskGuard trips deterministically.
                    original_size_bytes: 1_000_000_000_000_000,
                    mssql_lsn: None,
                    source_id: None,
                    pg_globals_status: None,
                })
            }
        }

        let zero_pre_guard = DiskGuardConfig {
            full_reserve_bytes: 0,
            diff_reserve_bytes: 0,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 150,
        };
        let err = execute_backup_pipeline_with_options(
            &cfg,
            &HugeReportedProducer,
            Some(&archiver),
            &backend,
            &catalog,
            "GiantDB",
            BackupKind::Full,
            true,
            0, // pre-backup passes with 0; Layer 2 pre-compression MUST trip on actual `.bak` size!
            None,
            WormProtectionLevel::Configured,
            &zero_pre_guard,
            &PipelineExecutionOptions {
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::InsufficientStagingDisk { .. }));

        // Staging dir MUST have been automatically removed by ConditionalStagingGuard for COPY_ONLY!
        let staging_root = data_dir.join("staging");
        let remaining: usize = std::fs::read_dir(&staging_root)
            .map(|rd| rd.count())
            .unwrap_or(0);
        assert_eq!(
            remaining, 0,
            "COPY_ONLY FULL staging dir must be auto-cleaned after Layer 2 DiskGuard abort"
        );
        assert!(list_pending_uploads(&data_dir, Some("GiantDB")).is_empty());

        // Part 2: Regular (non-copy-only) MS SQL FULL has already updated SQL Server's
        // differential base upon commit — Layer 2 DiskGuard abort MUST preserve the `.bak` and
        // journal it in `pending_uploads` so it publishes automatically once disk space recovers!
        let regular_err = execute_backup_pipeline_with_options(
            &cfg,
            &HugeReportedProducer,
            Some(&archiver),
            &backend,
            &catalog,
            "RegularBaseDB",
            BackupKind::Full,
            false,
            0,
            None,
            WormProtectionLevel::Configured,
            &zero_pre_guard,
            &PipelineExecutionOptions {
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            regular_err,
            PipelineError::InsufficientStagingDisk { .. }
        ));
        let pending = list_pending_uploads(&data_dir, Some("RegularBaseDB"));
        assert_eq!(
            pending.len(),
            1,
            "Committed regular MS SQL FULL must be journaled in pending_uploads on DiskGuard abort"
        );
        assert_eq!(pending[0].backup_kind, BackupKind::Full);
        assert!(!pending[0].is_copy_only);
        assert!(
            pending[0].local_native_path.is_file(),
            "Committed regular MS SQL FULL .bak must be preserved on disk"
        );

        // Replaying while disk space is STILL insufficient fails cleanly and preserves the `.bak`!
        let tight_replay_guard = DiskGuardConfig {
            full_reserve_bytes: 1_000_000_000_000_000,
            diff_reserve_bytes: 1_000_000_000_000_000,
            log_reserve_bytes: 0,
            staging_multiplier_percent: 150,
        };
        let replay_blocked = replay_pending_uploads_with_disk_guard(
            &cfg,
            Some(&archiver),
            &backend,
            &catalog,
            Some("RegularBaseDB"),
            None,
            None,
            WormProtectionLevel::Configured,
            Some(&tight_replay_guard),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            replay_blocked,
            PipelineError::InsufficientStagingDisk { .. }
        ));
        assert!(pending[0].local_native_path.is_file());
        assert_eq!(
            list_pending_uploads(&data_dir, Some("RegularBaseDB")).len(),
            1
        );

        // Once disk space recovers, replay compresses & uploads the preserved regular FULL to WORM,
        // records it in the catalog, removes the pending journal, and cleans up staging!
        let replayed = replay_pending_uploads_with_disk_guard(
            &cfg,
            Some(&archiver),
            &backend,
            &catalog,
            Some("RegularBaseDB"),
            None,
            None,
            WormProtectionLevel::Configured,
            Some(&zero_pre_guard),
        )
        .await
        .unwrap();
        assert_eq!(replayed, 1);
        assert!(list_pending_uploads(&data_dir, Some("RegularBaseDB")).is_empty());
        assert!(!pending[0].staging_dir.exists());
        assert_eq!(
            catalog
                .lock()
                .unwrap()
                .list_backups(Some("RegularBaseDB"), 10)
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn early_native_cleanup_deletes_bak_before_worm_upload_and_preserves_pending_replay() {
        let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
            return;
        };
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&worm_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let inner_backend = LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: true,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir.clone());
        let pw = SecretString::new("EarlyCleanupPass!2026");

        struct SidecarProducer {
            recorded_native: Arc<Mutex<Option<PathBuf>>>,
            recorded_sidecar: Arc<Mutex<Option<PathBuf>>>,
        }

        #[async_trait]
        impl BackupProducer for SidecarProducer {
            async fn produce_backup(
                &self,
                database_name: &str,
                backup_kind: BackupKind,
                copy_only: bool,
                staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                let native = staging_dir.join(format!("{database_name}_FULL.bak"));
                let sidecar = staging_dir.join(format!("{database_name}_extra.txt"));
                std::fs::write(&native, b"RAW-120GB-SIMULATED-BACKUP-DATA").unwrap();
                std::fs::write(&sidecar, b"SIDECAR-METADATA").unwrap();
                *self.recorded_native.lock().unwrap() = Some(native.clone());
                *self.recorded_sidecar.lock().unwrap() = Some(sidecar.clone());
                Ok(ProducedBackup {
                    engine: DatabaseEngine::MsSql,
                    database_name: database_name.to_string(),
                    backup_kind,
                    is_copy_only: copy_only,
                    local_file_path: native,
                    sidecar_files: vec![sidecar],
                    original_file_name: format!("{database_name}_FULL.bak"),
                    original_size_bytes: b"RAW-120GB-SIMULATED-BACKUP-DATA".len() as u64,
                    mssql_lsn: Some(MsSqlLsnMetadata {
                        first_lsn: "100".to_string(),
                        last_lsn: "200".to_string(),
                        checkpoint_lsn: "150".to_string(),
                        database_backup_lsn: "100".to_string(),
                        backup_set_guid: "guid-early-clean".to_string(),
                        differential_base_guid: None,
                        recovery_fork_id: "fork-early-clean".to_string(),
                        is_damaged: false,
                        ..Default::default()
                    }),
                    source_id: None,
                    pg_globals_status: None,
                })
            }
        }

        struct UploadCheckBackend<'a> {
            inner: &'a LocalStorageBackend,
            expected_deleted_native: Arc<Mutex<Option<PathBuf>>>,
            expected_deleted_sidecar: Arc<Mutex<Option<PathBuf>>>,
            native_was_deleted_before_upload: Arc<AtomicBool>,
            fail_write: Arc<AtomicBool>,
        }

        #[async_trait]
        impl StorageBackend for UploadCheckBackend<'_> {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(
                &self,
                rel_dir: &str,
            ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                let native_gone = self
                    .expected_deleted_native
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|p| !p.exists());
                let sidecar_gone = self
                    .expected_deleted_sidecar
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|p| !p.exists());
                if native_gone && sidecar_gone {
                    self.native_was_deleted_before_upload
                        .store(true, Ordering::Release);
                }
                if self.fail_write.load(Ordering::Acquire) {
                    return Err(StorageError::Io(std::io::Error::other(
                        "simulated NAS outage during upload",
                    )));
                }
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.inner.delete_file(rel_path).await
            }
        }

        let rec_native = Arc::new(Mutex::new(None));
        let rec_sidecar = Arc::new(Mutex::new(None));
        let producer = SidecarProducer {
            recorded_native: Arc::clone(&rec_native),
            recorded_sidecar: Arc::clone(&rec_sidecar),
        };
        let native_deleted_before_upload = Arc::new(AtomicBool::new(false));
        let fail_write = Arc::new(AtomicBool::new(false));
        let check_backend = UploadCheckBackend {
            inner: &inner_backend,
            expected_deleted_native: Arc::clone(&rec_native),
            expected_deleted_sidecar: Arc::clone(&rec_sidecar),
            native_was_deleted_before_upload: Arc::clone(&native_deleted_before_upload),
            fail_write: Arc::clone(&fail_write),
        };
        let guard = DiskGuardConfig::with_min_free_gb(0, 150);

        // 1) Normal encrypted 7-Zip run: raw `.bak` + sidecar MUST be deleted BEFORE upload begins!
        let out = execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            Some(&archiver),
            &check_backend,
            &catalog,
            "EarlyCleanDB",
            BackupKind::Full,
            true,
            1024,
            Some(&pw),
            WormProtectionLevel::Configured,
            &guard,
            &PipelineExecutionOptions {
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(out.staging_cleaned);
        assert!(
            native_deleted_before_upload.load(Ordering::Acquire),
            "raw .bak and sidecar must be deleted immediately after verified 7-Zip BEFORE upload starts"
        );

        // 2) Protected regular MS SQL FULL whose upload fails: `.bak` is ALREADY freed before
        //    upload, `.7z` + pending_uploads survive, and replay publishes `.7z` cleanly!
        native_deleted_before_upload.store(false, Ordering::Release);
        fail_write.store(true, Ordering::Release);
        let err = execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            Some(&archiver),
            &check_backend,
            &catalog,
            "ProtectedEarlyDB",
            BackupKind::Full,
            false,
            1024,
            Some(&pw),
            WormProtectionLevel::Configured,
            &guard,
            &PipelineExecutionOptions {
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::Storage(_)));
        assert!(native_deleted_before_upload.load(Ordering::Acquire));

        let pending = list_pending_uploads(&data_dir, Some("ProtectedEarlyDB"));
        assert_eq!(pending.len(), 1);
        assert!(
            !pending[0].local_native_path.exists(),
            "raw .bak should already be freed after verified encrypted 7z + journal save"
        );
        assert!(
            pending[0]
                .local_archive_path
                .as_ref()
                .is_some_and(|p| p.is_file()),
            "verified encrypted .7z must survive in staging until WORM upload succeeds"
        );

        // Once NAS recovers, replay publishes the cached `.7z` cleanly without needing `.bak`!
        fail_write.store(false, Ordering::Release);
        let replayed = replay_pending_uploads_with_disk_guard(
            &cfg,
            Some(&archiver),
            &inner_backend,
            &catalog,
            Some("ProtectedEarlyDB"),
            None,
            Some(&pw),
            WormProtectionLevel::Configured,
            Some(&guard),
        )
        .await
        .unwrap();
        assert_eq!(replayed, 1);
        assert!(list_pending_uploads(&data_dir, Some("ProtectedEarlyDB")).is_empty());
        assert!(!pending[0].staging_dir.exists());

        // 3) Orphaned PostgreSQL FULL staging dir with only `.7z` left (raw `.dump` already freed)
        //    IS safely cleaned by startup orphan cleanup thanks to `engine = PostgreSql` marker!
        let pg_orphan = data_dir.join("staging").join(format!(
            "{}_PgEarly_{}",
            OperationId::new(),
            BackupId::new()
        ));
        std::fs::create_dir_all(&pg_orphan).unwrap();
        std::fs::write(
            pg_orphan.join(STAGING_MARKER_FILE),
            serde_json::to_string(&StagingMarker {
                backup_kind: BackupKind::Full,
                copy_only: false,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: Some(DatabaseEngine::PostgreSql),
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::write(pg_orphan.join("PgEarly_FULL_1.7z"), b"orphaned-pg-7z").unwrap();
        assert_eq!(cleanup_stale_staging_dirs(&data_dir, &[]), 1);
        assert!(!pg_orphan.exists());

        // 4) Encryption upgrade after early native cleanup: unencrypted regular MS SQL FULL fails
        //    upload (`.bak` + sidecar already freed, plaintext `.7z` cached), then operator enables
        //    `encrypt_archives = true` -> replay reconstructs `.bak` + sidecar from plaintext `.7z`,
        //    recompresses AES-256 encrypted, frees `.bak` again, and uploads encrypted to WORM!
        let mut plain_cfg = cfg.clone();
        plain_cfg.encrypt_archives = false;
        native_deleted_before_upload.store(false, Ordering::Release);
        fail_write.store(true, Ordering::Release);
        let err_plain = execute_backup_pipeline_with_options(
            &plain_cfg,
            &producer,
            Some(&archiver),
            &check_backend,
            &catalog,
            "UpgradeEncryptDB",
            BackupKind::Full,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &PipelineExecutionOptions {
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err_plain, PipelineError::Storage(_)));
        assert!(native_deleted_before_upload.load(Ordering::Acquire));

        let pending_plain = list_pending_uploads(&data_dir, Some("UpgradeEncryptDB"));
        assert_eq!(pending_plain.len(), 1);
        assert!(!pending_plain[0].local_native_path.exists());
        assert!(
            pending_plain[0]
                .manifest
                .as_ref()
                .is_some_and(|m| !m.encrypted)
        );

        // Now operator turns on encryption and NAS recovers -> replay MUST upgrade & succeed!
        fail_write.store(false, Ordering::Release);
        let upgraded = replay_pending_uploads_with_disk_guard(
            &cfg,
            Some(&archiver),
            &inner_backend,
            &catalog,
            Some("UpgradeEncryptDB"),
            None,
            Some(&pw),
            WormProtectionLevel::Configured,
            Some(&guard),
        )
        .await
        .unwrap();
        assert_eq!(upgraded, 1);
        assert!(list_pending_uploads(&data_dir, Some("UpgradeEncryptDB")).is_empty());
        assert!(!pending_plain[0].staging_dir.exists());

        let upgraded_rows = catalog
            .lock()
            .unwrap()
            .list_backups(Some("UpgradeEncryptDB"), 10)
            .unwrap();
        assert_eq!(upgraded_rows.len(), 1);
        assert!(upgraded_rows[0].manifest.encrypted);
        assert!(upgraded_rows[0].manifest.header_encrypted);

        // Verify the uploaded encrypted archive on WORM decrypts back to the exact original `.bak` + sidecar!
        let verify_dir = dir.path().join("verify_upgraded");
        let uploaded_arch = worm_dir.join(&upgraded_rows[0].rel_path);
        assert!(uploaded_arch.is_file());
        archiver
            .extract_archive(&uploaded_arch, &verify_dir, Some(&pw))
            .await
            .unwrap();
        assert_eq!(
            std::fs::read(verify_dir.join("UpgradeEncryptDB_FULL.bak")).unwrap(),
            b"RAW-120GB-SIMULATED-BACKUP-DATA"
        );
        assert_eq!(
            std::fs::read(verify_dir.join("UpgradeEncryptDB_extra.txt")).unwrap(),
            b"SIDECAR-METADATA"
        );

        // 5) Durability sync returns false if archive cannot be synced (e.g. missing path),
        //    ensuring callers retain the raw native backup instead of deleting it prematurely.
        assert!(
            !sync_verified_archive_durable(
                ArchiveFormat::SevenZip,
                &dir.path().join("missing-archive.7z"),
                None,
                &dir.path().join("raw.bak"),
                OperationId::new(),
                "SyncFailDB",
            )
            .await
        );
    }

    #[tokio::test]
    async fn smb_encryption_guard_throughput_telemetry_and_fast_verify_pipeline() {
        use std::sync::atomic::AtomicUsize;

        use crate::config::SmbTransportEncryption;

        // 1. Defense-in-depth runtime SMB3 encryption guard
        let mut cfg = DaemonConfig {
            network_profile: NetworkProfile::TailscaleStrict,
            ..Default::default()
        };
        cfg.storage.smb_unc = Some(r"\\100.64.10.20\sqlbackup".to_string());
        cfg.storage.smb_transport_encryption = SmbTransportEncryption::Required;
        assert!(effective_smb_require_encryption(&cfg));

        cfg.storage.smb_transport_encryption = SmbTransportEncryption::AutoInTailscale;
        assert!(!effective_smb_require_encryption(&cfg));

        let mut offline_cfg = cfg.clone();
        offline_cfg.network_profile = NetworkProfile::OfflineLan;
        assert!(effective_smb_require_encryption(&offline_cfg));

        let mut lan_ip_cfg = cfg.clone();
        lan_ip_cfg.storage.smb_unc = Some(r"\\192.168.1.10\sqlbackup".to_string());
        assert!(effective_smb_require_encryption(&lan_ip_cfg));

        let mut host_cfg = cfg.clone();
        host_cfg.storage.smb_unc = Some(r"\\synology.local\sqlbackup".to_string());
        assert!(effective_smb_require_encryption(&host_cfg));

        // 2. Throughput formatting (zero bytes, normal speed, sub-ms floor)
        assert_eq!(
            format_transfer_throughput(0, std::time::Duration::from_secs(2)),
            "0.0 MB/s (0.0 Mbit/s)"
        );
        assert_eq!(
            format_transfer_throughput(50_000_000, std::time::Duration::from_secs(1)),
            "50.0 MB/s (400.0 Mbit/s)"
        );
        assert_eq!(
            format_transfer_throughput(1_000_000, std::time::Duration::ZERO),
            "1000.0 MB/s (8000.0 Mbit/s)"
        );

        // 3. Pipeline with `RemoteVerifyMode::SizeAndManifestOnly` skips remote SHA-256 readback
        //    and records throughput + verify mode in `backup.complete` audit telemetry.
        struct CountingVerifyBackend {
            inner: LocalStorageBackend,
            sha_calls: AtomicUsize,
        }

        #[async_trait]
        impl StorageBackend for CountingVerifyBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(
                &self,
                d: &str,
            ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(&self, l: &Path, r: &str) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn compute_remote_sha256(&self, r: &str) -> Result<(String, u64), StorageError> {
                self.sha_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.compute_remote_sha256(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.inner.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.inner.overwrite_existing(r, d).await
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                self.inner.delete_file(r).await
            }
        }

        struct FastVerifyProducer;
        #[async_trait]
        impl BackupProducer for FastVerifyProducer {
            async fn produce_backup(
                &self,
                database_name: &str,
                backup_kind: BackupKind,
                copy_only: bool,
                staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                let fname = format!("{database_name}_FULL.bak");
                let p = staging_dir.join(&fname);
                let payload = vec![0x42u8; 4096];
                std::fs::write(&p, &payload)?;
                Ok(ProducedBackup {
                    engine: DatabaseEngine::MsSql,
                    database_name: database_name.to_string(),
                    backup_kind,
                    is_copy_only: copy_only,
                    local_file_path: p,
                    sidecar_files: Vec::new(),
                    original_file_name: fname,
                    original_size_bytes: payload.len() as u64,
                    mssql_lsn: None,
                    pg_globals_status: None,
                    source_id: None,
                })
            }
        }

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();

        let mut pipe_cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..Default::default()
        };
        pipe_cfg.storage.local_path = Some(worm_dir.clone());
        pipe_cfg.storage.smb_unc = None;
        pipe_cfg.storage.remote_verify_mode = RemoteVerifyMode::SizeAndManifestOnly;

        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let backend = CountingVerifyBackend {
            inner: LocalStorageBackend::new(&worm_dir).unwrap(),
            sha_calls: AtomicUsize::new(0),
        };
        let guard = DiskGuardConfig::with_min_free_gb(0, 150);

        let outcome = execute_backup_pipeline_with_options(
            &pipe_cfg,
            &FastVerifyProducer,
            None,
            &backend,
            &catalog,
            "FastTelemetryDB",
            BackupKind::Full,
            true,
            4096,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &PipelineExecutionOptions {
                archive_format: ArchiveFormat::None,
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(outcome.staging_cleaned);
        assert_eq!(backend.sha_calls.load(Ordering::SeqCst), 0);

        let events = catalog.lock().unwrap().list_audit_events(None, 10).unwrap();
        assert!(
            events.iter().any(|e| e.action == "backup.complete"
                && e.detail.contains("MB/s")
                && e.detail.contains("Mbit/s")
                && e.detail.contains("verify=size_and_manifest_only")),
            "backup.complete audit event must record throughput and verify mode: {events:?}"
        );

        // 4. StorageTestUploadReport includes throughput telemetry
        let report =
            upload_worm_test_file_to_backend(&pipe_cfg, &backend, None, Some("speed"), Vec::new())
                .await
                .unwrap();
        assert!(report.throughput_summary.contains("MB/s"));
        assert!(report.throughput_summary.contains("Mbit/s"));
    }

    #[tokio::test]
    async fn lzlab_beta_pipeline_lzf_and_lzl_upload_bitflip_autorepair_and_retention() {
        use db2worm_archiver::lzlab::mock_lzlab;
        use db2worm_core::sha256_file;

        struct SyntheticDbProducer {
            payload: Vec<u8>,
        }

        #[async_trait]
        impl BackupProducer for SyntheticDbProducer {
            async fn produce_backup(
                &self,
                database_name: &str,
                backup_kind: BackupKind,
                copy_only: bool,
                staging_dir: &Path,
            ) -> Result<ProducedBackup, PipelineError> {
                let fname = format!("{database_name}_FULL.bak");
                let local = staging_dir.join(&fname);
                std::fs::write(&local, &self.payload)?;
                Ok(ProducedBackup {
                    engine: DatabaseEngine::MsSql,
                    database_name: database_name.to_string(),
                    backup_kind,
                    is_copy_only: copy_only,
                    local_file_path: local,
                    original_file_name: fname,
                    original_size_bytes: self.payload.len() as u64,
                    sidecar_files: Vec::new(),
                    mssql_lsn: Some(MsSqlLsnMetadata {
                        first_lsn: "100".to_string(),
                        last_lsn: "200".to_string(),
                        checkpoint_lsn: "150".to_string(),
                        database_backup_lsn: "100".to_string(),
                        backup_set_guid: "00000000-0000-0000-0000-000000000101".to_string(),
                        differential_base_guid: None,
                        recovery_fork_id: "00000000-0000-0000-0000-000000000102".to_string(),
                        is_damaged: false,
                        ..Default::default()
                    }),
                    source_id: Some(format!("mssql:localhost:1433:-:{database_name}")),
                    pg_globals_status: None,
                })
            }
        }

        let bin = mock_lzlab::build_mock_lzlab_binary();
        let (bin_sha, _) = sha256_file(&bin).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        let mirror_dir = dir.path().join("local_copy");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();

        let cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: false,
            storage: crate::config::StorageTargetConfig {
                local_path: Some(worm_dir.clone()),
                smb_unc: None,
                ..Default::default()
            },
            lzlab: crate::config::LzLabDaemonConfig {
                enabled_beta: true,
                binary_path: Some(bin),
                expected_sha256: Some(bin_sha),
                ..Default::default()
            },
            ..Default::default()
        };

        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let backend = LocalStorageBackend::new(&worm_dir).unwrap();
        let guard = DiskGuardConfig::with_min_free_gb(0, 150);
        let payload = b"MSSQL-LZLAB-BETA-INTEGRATION-TEST-PAYLOAD-1234567890".repeat(256);
        let producer = SyntheticDbProducer {
            payload: payload.clone(),
        };

        // 1. Path 2: `.lzl` + `.lzr` (Beta) full backup pipeline with secondary local copy
        let lzl_out = execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            None,
            &backend,
            &catalog,
            "LzBetaDB",
            BackupKind::Full,
            true,
            payload.len() as u64,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &PipelineExecutionOptions {
                archive_format: ArchiveFormat::LzLab,
                lzlab_profile: LzLabProfile::Compact,
                lzlab_codec: LzLabCodec::ZstdFast1,
                lzlab_zstd_level: 2,
                recovery_parity_k: Some(32),
                local_backup_copy_dir: Some(mirror_dir.clone()),
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(lzl_out.manifest.schema_version, MANIFEST_SCHEMA_VERSION_V2);
        assert_eq!(lzl_out.manifest.archive_codec, Some(ArchiveCodec::LzLabV1));
        assert_eq!(
            lzl_out.manifest.effective_lzlab_codec(),
            Some(LzLabCodec::ZstdFast1)
        );
        assert!(lzl_out.manifest.original_sha256.is_some());
        let lzr_meta = lzl_out.manifest.recovery_sidecar.as_ref().unwrap();
        assert_eq!(lzr_meta.format, RecoverySidecarFormat::Lzlr01);
        assert_eq!(lzr_meta.parity_k, 32);
        assert!(lzl_out.staging_cleaned);
        assert!(
            mirror_dir
                .join("LzBetaDB")
                .join("FULL")
                .join(&lzr_meta.file_name)
                .is_file()
        );

        // Corrupt the remote `.lzl` on WORM -> automated restore test auto-repairs via `.lzr` & passes!
        let remote_lzl_path = worm_dir.join(&lzl_out.remote_archive_path);
        let mut damaged = std::fs::read(&remote_lzl_path).unwrap();
        damaged[88] ^= 0xFF;
        std::fs::write(&remote_lzl_path, &damaged).unwrap();

        let test_rec = execute_automated_restore_test_with_timelines(
            &cfg,
            &backend,
            None,
            &catalog,
            "LzBetaDB",
            lzl_out.manifest.source_id.as_deref(),
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(test_rec.files_restored, 1, "restore test: {test_rec:?}");
        assert!(
            test_rec.summary.contains("Archive verified"),
            "expected archive verification summary: {test_rec:?}"
        );
        let events = catalog.lock().unwrap().list_audit_events(None, 20).unwrap();
        assert!(
            events
                .iter()
                .any(|e| e.action == "restore_test.lzlab_repaired"),
            "expected restore_test.lzlab_repaired audit event: {events:?}"
        );

        // 2. Path 1: Raw `.bak` + `.lzf` (`LZRF01`) detached parity sidecar
        let lzf_out = execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            None,
            &backend,
            &catalog,
            "LzfBetaDB",
            BackupKind::Full,
            true,
            payload.len() as u64,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &PipelineExecutionOptions {
                archive_format: ArchiveFormat::None,
                recovery_parity_k: Some(16),
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(lzf_out.manifest.schema_version, MANIFEST_SCHEMA_VERSION_V2);
        let lzf_meta = lzf_out.manifest.recovery_sidecar.as_ref().unwrap();
        assert_eq!(lzf_meta.format, RecoverySidecarFormat::Lzrf01);
        assert_eq!(lzf_meta.parity_k, 16);

        // 3. Encryption guard: `.lzl` with `encrypt_archives = true` MUST fail closed before touching DB!
        let mut enc_cfg = cfg.clone();
        enc_cfg.encrypt_archives = true;
        let enc_err = execute_backup_pipeline_with_options(
            &enc_cfg,
            &producer,
            None,
            &backend,
            &catalog,
            "BlockedEncDB",
            BackupKind::Full,
            true,
            payload.len() as u64,
            Some(&SecretString::new("StrongPass!1")),
            WormProtectionLevel::Configured,
            &guard,
            &PipelineExecutionOptions {
                archive_format: ArchiveFormat::LzLab,
                preflight_already_verified: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(enc_err, PipelineError::UnencryptedArchiveRejected));
    }

    #[tokio::test]
    async fn upload_benchmark_store_diagnosis_strict_parser_and_text_rendering_work() {
        assert_eq!(
            parse_smb_transport_encryption_strict("required").unwrap(),
            SmbTransportEncryption::Required
        );
        assert_eq!(
            parse_smb_transport_encryption_strict(" AUTO_IN_TAILSCALE ").unwrap(),
            SmbTransportEncryption::AutoInTailscale
        );
        assert!(parse_smb_transport_encryption_strict("invalid").is_err());

        let base = UploadBenchmarkRunResult {
            label: "Baseline (64 KiB × 1 stream)".to_string(),
            adaptive_large_mtu: false,
            requested_streams: 1,
            effective_chunk_bytes: 64 * 1024,
            active_streams: 1,
            resumes_used: 0,
            bytes_uploaded: 16 * 1024 * 1024,
            elapsed_ms: 800,
            mb_per_sec: 20.0,
            mbit_per_sec: 160.0,
            cleanup_ok: true,
            cleanup_warning: None,
        };
        let mut opt = base.clone();
        opt.label = "Adaptive Large-MTU × 2 stream(s)".to_string();
        opt.adaptive_large_mtu = true;
        opt.effective_chunk_bytes = 1024 * 1024;
        opt.active_streams = 2;
        opt.mb_per_sec = 45.0;
        opt.mbit_per_sec = 360.0;

        // 1) DERP relay takes highest diagnostic precedence.
        let d_derp = diagnose_upload_bottleneck(
            "smb3",
            Some("DERP Relay (fra)"),
            Some(true),
            &base,
            &opt,
            2.25,
        );
        assert_eq!(d_derp.code, "derp_relay");
        assert!(d_derp.recommendation_de.contains("41641"));

        // 1b) Idle peer home-DERP metadata ("Tailscale Idle (home DERP: fra)") is NOT an active relay!
        let d_idle = diagnose_upload_bottleneck(
            "smb3",
            Some("Tailscale Idle (home DERP: fra)"),
            Some(true),
            &base,
            &opt,
            2.25,
        );
        assert_eq!(
            d_idle.code, "large_mtu_multistream_gain",
            "idle home-DERP metadata must not trigger derp_relay diagnosis"
        );

        // 2) Resumes flag connection instability.
        let mut flaky = opt.clone();
        flaky.resumes_used = 2;
        let d_res = diagnose_upload_bottleneck(
            "smb3",
            Some("Direct (10.0.0.5:41641)"),
            Some(true),
            &base,
            &flaky,
            1.5,
        );
        assert_eq!(d_res.code, "connection_instability");

        // 3) Direct Tailscale + mandatory SMB3 encryption below 65 MB/s recommends auto_in_tailscale.
        let d_enc = diagnose_upload_bottleneck(
            "smb3",
            Some("Direct (10.0.0.5:41641)"),
            Some(true),
            &base,
            &opt,
            2.25,
        );
        assert_eq!(d_enc.code, "smb_encryption_over_tailscale");
        assert!(d_enc.recommendation_en.contains("auto_in_tailscale"));

        // 4) Large-MTU + multi-stream speedup >= 1.25x without double-encryption bottleneck.
        let mut fast = opt.clone();
        fast.mb_per_sec = 110.0;
        fast.mbit_per_sec = 880.0;
        let d_gain = diagnose_upload_bottleneck(
            "smb3",
            Some("Direct (10.0.0.5:41641)"),
            Some(false),
            &base,
            &fast,
            5.5,
        );
        assert_eq!(d_gain.code, "large_mtu_multistream_gain");

        // 5) Significant Profile B slowdown must report `profile_b_regression`, not link saturation.
        let d_reg = diagnose_upload_bottleneck("smb3", None, Some(true), &fast, &base, 0.20);
        assert_eq!(d_reg.code, "profile_b_regression");
        assert!(d_reg.recommendation_en.contains("smb_parallel_streams"));

        // 6) Saturated SMB3 link and generic S3/local ceiling.
        let d_sat = diagnose_upload_bottleneck("smb3", None, Some(false), &fast, &fast, 1.02);
        assert_eq!(d_sat.code, "nas_or_link_ceiling");
        let d_local = diagnose_upload_bottleneck("local", None, None, &base, &base, 1.0);
        assert_eq!(d_local.code, "nas_or_link_ceiling");

        // 6) Live local benchmark persists into `upload_benchmarks.json` & enforces 50-entry cap.
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let nas_dir = dir.path().join("nas");
        std::fs::create_dir_all(&nas_dir).unwrap();
        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir);
        cfg.storage.smb_unc = None;

        let report = run_storage_ab_upload_benchmark(&cfg, None, 1)
            .await
            .expect("local upload benchmark should succeed");
        assert_eq!(report.backend_kind, "local");
        assert_eq!(
            report.diagnosis.as_ref().map(|d| d.code.as_str()),
            Some("nas_or_link_ceiling")
        );
        let stored = UploadBenchmarkStore::load(&data_dir).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].operation_id, report.operation_id);
        assert_eq!(
            UploadBenchmarkStore::latest(&data_dir)
                .unwrap()
                .operation_id,
            report.operation_id
        );

        let txt_en = render_upload_benchmark_text(&report, Locale::En);
        let txt_de = render_upload_benchmark_text(&report, Locale::De);
        assert!(txt_en.contains("Speedup (B/A):"));
        assert!(txt_de.contains("Diagnose:"));

        // Cap at MAX_UPLOAD_BENCHMARK_HISTORY (50)
        for _ in 0..55 {
            UploadBenchmarkStore::append(&data_dir, &report).unwrap();
        }
        assert_eq!(
            UploadBenchmarkStore::load(&data_dir).unwrap().len(),
            MAX_UPLOAD_BENCHMARK_HISTORY
        );
        let newest_first = UploadBenchmarkStore::load_newest_first(&data_dir).unwrap();
        assert_eq!(newest_first.len(), MAX_UPLOAD_BENCHMARK_HISTORY);
        assert_eq!(newest_first[0].operation_id, report.operation_id);

        // Corrupt existing upload_benchmarks.json must NOT be silently wiped by append()!
        let hist_path = UploadBenchmarkStore::file_path(&data_dir);
        let corrupt_payload = b"[{corrupt-json-preserve-me";
        std::fs::write(&hist_path, corrupt_payload).unwrap();
        assert!(
            UploadBenchmarkStore::append(&data_dir, &report).is_err(),
            "append must fail closed when existing history file is unreadable/malformed"
        );
        assert_eq!(
            std::fs::read(&hist_path).unwrap(),
            corrupt_payload,
            "corrupt upload_benchmarks.json must remain intact on append error"
        );

        // Profile B encryption override rejects policy violations (OfflineLan + AutoInTailscale)
        let rej = run_storage_ab_upload_benchmark_with_options(
            &cfg,
            None,
            1,
            Some(crate::config::SmbTransportEncryption::AutoInTailscale),
        )
        .await;
        assert!(matches!(rej, Err(PipelineError::InvalidStorageConfig(_))));
    }

    #[tokio::test]
    async fn restore_test_persists_failed_record_when_lzlab_init_fails() {
        let dir = tempdir().unwrap();
        let nas_dir = dir.path().join("nas");
        std::fs::create_dir_all(&nas_dir).unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir.clone());
        cfg.storage.smb_unc = None;
        cfg.lzlab.binary_path = Some(dir.path().join("missing-lzlab-binary"));

        let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

        let err = execute_automated_restore_test_with_timelines_and_progress(
            &cfg,
            &backend,
            None,
            &catalog,
            "ProductionDB",
            None,
            None,
            None,
            Some(&[]),
            None,
        )
        .await
        .expect_err("explicit missing LZLab binary must fail restore test");
        assert!(
            matches!(err, PipelineError::Producer(_)),
            "expected producer error for LZLab init failure, got: {err:?}"
        );

        let tests = catalog.lock().unwrap().list_restore_tests(5).unwrap();
        assert_eq!(
            tests.len(),
            1,
            "LZLab initialization failure must persist a failed RestoreTestRecord"
        );
        assert!(!tests[0].passed);
        assert_eq!(tests[0].database_name, "ProductionDB");
        assert!(tests[0].summary.contains("Restore test failed:"));
    }

    #[test]
    fn initial_worm_lock_until_respects_level_and_days() {
        let created = chrono::DateTime::parse_from_rfc3339("2026-12-20T01:05:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let expected = created + chrono::Duration::days(30);
        assert_eq!(
            initial_worm_lock_until(WormProtectionLevel::Configured, 30, created),
            Some(expected)
        );
        assert_eq!(
            initial_worm_lock_until(WormProtectionLevel::Verified, 30, created),
            Some(expected)
        );
        assert_eq!(
            initial_worm_lock_until(WormProtectionLevel::Standard, 30, created),
            None
        );
        assert_eq!(
            initial_worm_lock_until(WormProtectionLevel::SnapshotProtected, 30, created),
            None
        );
        assert_eq!(
            initial_worm_lock_until(WormProtectionLevel::Configured, 0, created),
            None
        );
    }

    #[tokio::test]
    async fn pending_upload_replay_freezes_worm_lock_at_actual_upload_time() {
        let dir = tempdir().unwrap();
        let nas_dir = dir.path().join("nas");
        std::fs::create_dir_all(&nas_dir).unwrap();
        let staging_dir = dir.path().join("staging");
        std::fs::create_dir_all(&staging_dir).unwrap();
        let raw_bak = staging_dir.join("old_full.bak");
        std::fs::write(&raw_bak, b"raw-db-backup-bytes").unwrap();

        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir.clone());
        cfg.storage.smb_unc = None;
        cfg.storage.vendor_profile = db2worm_storage::NasVendorProfile::SynologyWriteOnce;
        cfg.storage.worm_lock_days = 7;

        let ten_days_ago = Utc::now() - chrono::Duration::days(10);
        let rec = PendingUploadRecord {
            backup_id: BackupId::new(),
            database_name: "ReplayDB".to_string(),
            engine: DatabaseEngine::MsSql,
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            staging_dir: staging_dir.clone(),
            local_native_path: raw_bak.clone(),
            original_file_name: "old_full.bak".to_string(),
            original_size_bytes: 19,
            sidecar_files: Vec::new(),
            mssql_lsn: None,
            source_id: None,
            pg_globals_status: None,
            archive_format: ArchiveFormat::None,
            subfolder_per_database: true,
            local_archive_path: None,
            local_recovery_sidecar_path: None,
            lzlab_profile: db2worm_core::LzLabProfile::Compact,
            lzlab_codec: db2worm_core::LzLabCodec::Zstd,
            lzlab_zstd_level: 2,
            recovery_parity_k: None,
            manifest: None,
            server_free_bytes: 1_000_000,
            created_at_utc: ten_days_ago,
        };
        save_pending_record(&cfg.data_dir, &rec).unwrap();

        let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let before_upload = Utc::now();
        let replayed = replay_pending_uploads(
            &cfg,
            None,
            &backend,
            &catalog,
            None,
            None,
            WormProtectionLevel::Configured,
        )
        .await
        .unwrap();
        let after_upload = Utc::now();
        assert_eq!(replayed, 1);

        let rows = catalog
            .lock()
            .unwrap()
            .list_all_active_for_database("ReplayDB")
            .unwrap();
        assert_eq!(rows.len(), 1);
        let lock_until = rows[0]
            .manifest
            .worm_lock_until_utc
            .expect("replayed WORM upload must record lock expiry");
        // Must start at actual remote upload time (~now + 7d), NOT created_at_utc + 7d (already expired 3d ago)!
        assert!(
            lock_until >= before_upload + chrono::Duration::days(7) - chrono::Duration::seconds(2)
                && lock_until
                    <= after_upload + chrono::Duration::days(7) + chrono::Duration::seconds(2),
            "expected lock_until near now+7d, got {lock_until}"
        );
    }
}
