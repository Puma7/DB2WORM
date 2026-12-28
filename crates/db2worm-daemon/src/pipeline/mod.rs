use std::collections::VecDeque;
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
    MsSqlLsnMetadata, NetworkProfile, OperationId, PgGlobalsStatus, PgPitrMetadata,
    RecoveryProtectionStatus, RecoverySidecarFormat, RecoverySidecarMetadata, SecretString,
    SmbTransportEncryption, WormProtectionLevel, atomic_replace_file, check_available_space,
    estimate_lzlab_lzf_bytes, estimate_lzlab_lzl_and_lzr_upper_bounds,
    required_compression_staging_bytes, required_staging_bytes, sanitize_identifier, sha256_file,
    sha256_file_with_cancel, validate_lzlab_job_settings_with_codec,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, PgRestoreStrategy, ReconstructedDbTimeline, RestoreError,
    RestorePhaseCallback, RestorePidCallback, RestoreStageHooks, RestoreWarningCallback,
    build_mssql_plan_from_manifests, generate_mssql_restore_script_with_options,
    generate_postgres_pitr_restore_script, generate_postgres_restore_script,
    select_pg_timeline_history_manifests, select_postgres_restore_strategy,
    stage_and_decrypt_chain_with_hooks, stage_and_decrypt_postgres_dump_with_hooks,
    stage_and_decrypt_postgres_pitr_chain_with_hooks,
};
use db2worm_storage::{
    LocalStorageBackend, S3Config, S3ObjectLockBackend, S3ObjectLockMode, SMB_MAX_PARALLEL_STREAMS,
    SftpConfig, SftpStorageBackend, Smb3Config, Smb3NegotiatedInfo, Smb3StorageBackend,
    StorageBackend, StorageError, TransferDirection, TransferProgressCallback, UploadOptions,
    extract_host_from_endpoint, join_rel, normalize_rel_path, upload_backup_atomic_with_progress,
};
use db2worm_tailscale::{PreflightReport, TailscaleConfig, TailscaleLinkMode, run_preflight};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

use crate::config::{
    DaemonConfig, LZLAB_MISSING, RemoteVerifyMode, SFTP_PASSWORD_KEY, SFTP_PRIVATE_KEY_KEY,
    SftpLogin, StorageKind, ensure_lzlab_self_tested, extract_tailscale_ip_from_storage,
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
    #[error("{0}. The FULL that repairs the chain waits for the running backup of this database")]
    ChainRepairBlocked(String),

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

    #[error(
        "Upload failed, the backup exists only as a second copy at '{}': {source}", path.display()
    )]
    OnlyLocalCopy {
        path: PathBuf,
        source: Box<PipelineError>,
    },

    #[error("Backup operation cancelled by operator")]
    Cancelled,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl PipelineError {
    /// The storage itself failed. The circuit breaker is excluded: it waits for a decision of the
    /// operator and has its own handling.
    pub(crate) fn is_storage_failure(&self) -> bool {
        matches!(self, Self::Storage(cause) if !matches!(cause, StorageError::CircuitBreakerTripped { .. }))
    }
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
    /// Which database the files belong to. Older markers do not say.
    #[serde(default)]
    owner: Option<StagingOwner>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StagingOwner {
    database_name: String,
    source_id: String,
}

fn read_staging_marker(dir: &Path) -> Option<StagingMarker> {
    let raw = std::fs::read_to_string(dir.join(STAGING_MARKER_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Updates (or writes) `.db2worm_staging.json` inside `dir` when a producer dynamically upgrades
/// the effective backup tier (for example `broken_chain_behavior = make_full_backup` upgrading a
/// DIFF/LOG into a regular MS SQL FULL before dispatching `BACKUP DATABASE`).
pub(crate) fn update_staging_marker(dir: &Path, backup_kind: BackupKind, copy_only: bool) {
    let path = dir.join(STAGING_MARKER_FILE);
    let mut marker = read_staging_marker(dir).unwrap_or_else(|| StagingMarker {
        backup_kind,
        copy_only,
        operation_id: OperationId::new(),
        created_at_utc: Utc::now(),
        engine: None,
        owner: None,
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

/// Repair data that LZLab writes next to its archive: `LZLR02` for encrypted, `LZLR01` for plain ones.
pub(crate) const fn paired_recovery_format(encrypted: bool) -> RecoverySidecarFormat {
    if encrypted {
        RecoverySidecarFormat::Lzlr02
    } else {
        RecoverySidecarFormat::Lzlr01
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
    pub pg_pitr: Option<PgPitrMetadata>,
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

    /// Lets the database server read `work_parent` before the first file is extracted there.
    async fn prepare_work_parent(&self, _work_parent: &Path, _data_dir: &Path) {}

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
    for transient in ["restore_tests", "benchmark_tmp"] {
        if let Ok(rd) = std::fs::read_dir(data_dir.join(transient)) {
            for entry in rd.flatten() {
                let in_use = entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(benchmark::UPLOAD_BENCHMARK_TMP_PREFIX.as_str());
                let p = entry.path();
                if !in_use && p.is_dir() && std::fs::remove_dir_all(&p).is_ok() {
                    removed += 1;
                }
            }
        }
    }

    // Fail-closed: only inspect regular per-operation backup staging dirs if `pending_uploads`
    // parses cleanly without corrupt/unreadable journals.
    let pending_protected: Option<std::collections::HashSet<PathBuf>> =
        match leftovers::journaled_staging_dirs(data_dir) {
            Ok(dirs) => Some(dirs),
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
            if leftovers::is_journaled(&p, protected) {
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

/// Folder in the staging directory that `pg_basebackup` writes the cluster copy into.
pub(crate) const PG_BASEBACKUP_DIR: &str = "basebackup";

/// Fail-safe predicate: returns `true` ONLY when `dir` is definitely an orphaned disposable
/// staging directory (`COPY_ONLY`, `DIFF`, PostgreSQL `pg_dump`, files and folders, or empty pre-backup dir) with
/// zero `.trn` files, zero log-committed markers, zero symlinks, and zero potentially-committed
/// regular MS SQL `FULL` base backups (whose deletion would orphan subsequent `DIFF` backups).
fn is_safe_orphaned_non_log_staging_dir(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    let mut marker: Option<StagingMarker> = None;
    let mut saw_marker_file = false;
    let mut other_files: Vec<String> = Vec::new();
    let mut has_base_backup = false;
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            return false;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if meta.is_dir() && name == PG_BASEBACKUP_DIR {
            has_base_backup = true;
            continue;
        }
        if meta.file_type().is_symlink() || meta.is_dir() {
            return false;
        }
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
    if has_base_backup
        && !marker
            .as_ref()
            .is_some_and(|m| m.engine == Some(DatabaseEngine::PostgreSql))
    {
        return false;
    }
    if saw_marker_file {
        let Some(m) = marker else {
            return false;
        };
        if m.copy_only {
            return true;
        }
        if m.engine == Some(DatabaseEngine::Files) {
            // The files themselves are still there, and nothing builds on an unfinished backup.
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
        // A LOG run that ended before SQL Server wrote anything. SQL Server also removes the file
        // itself when the daemon stops during `BACKUP LOG`.
        return other_files.is_empty();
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

    /// Step of the run that produces the native file.
    fn phase(&self) -> &'static str {
        "sql_backup"
    }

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

    /// Engine and `source_id` of a database, so that a later run recognizes files left in staging.
    fn source_identity(&self, _database_name: &str) -> Option<(DatabaseEngine, String)> {
        None
    }

    /// Reads back a native file that an earlier run left in staging after the database server had
    /// finished it. Fails unless the file is a complete backup of `database_name`.
    async fn read_finished_backup(
        &self,
        _database_name: &str,
        native_file: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        Err(PipelineError::Producer(format!(
            "'{}' cannot be read back",
            native_file.display()
        )))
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
    /// Error of the after-backup SQL. The backup itself is stored and cataloged at that point.
    pub after_backup_sql_error: Option<String>,
    /// Why the second copy is missing. The upload succeeded in that case.
    pub local_copy_error: Option<String>,
}

mod backup;
mod benchmark;
mod leftovers;
mod local_copy;
mod replay;
mod restore_test;
mod storage;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

pub use self::backup::{
    PgWalArchiveOutcome, PipelineExecutionOptions, archive_postgres_wal_segment,
    archive_postgres_wal_segment_with_backend, execute_backup_pipeline,
    execute_backup_pipeline_with_options,
};
pub(crate) use self::benchmark::UPLOAD_BENCHMARK_TMP_PREFIX;
pub use self::benchmark::{
    MAX_TEST_UPLOAD_BYTES, MAX_UPLOAD_BENCHMARK_HISTORY, StorageTestUploadReport,
    UPLOAD_AB_BENCHMARK_AUTO_MIB, UPLOAD_AB_BENCHMARK_MAX_GENERIC_MIB, UPLOAD_AB_BENCHMARK_MAX_MIB,
    UPLOAD_AB_MIN_CONCLUSIVE_MS, UPLOAD_BENCHMARKS_FILE, UPLOAD_SPEED_FILE,
    UploadAbBenchmarkReport, UploadBenchmarkDiagnosis, UploadBenchmarkRunResult,
    UploadBenchmarkStore, UploadSpeedEstimate, UploadSpeedSource, cleanup_expired_worm_probes,
    diagnose_upload_bottleneck, latest_upload_speed, parse_smb_transport_encryption_strict,
    render_upload_benchmark_text, run_storage_ab_upload_benchmark,
    run_storage_ab_upload_benchmark_with_options, upload_target_key, upload_worm_test_file,
    upload_worm_test_file_to_backend,
};
pub(crate) use self::local_copy::{
    CopyDatabase, OfflineStorage, check_copy_folder_writable, clean_copy_folder,
    databases_in_copy_folder, has_copy, is_inside, preview_copy_cleanup, write_local_copy,
};
pub use self::local_copy::{
    LocalCopyContent, LocalCopyTarget, cloud_sync_service, local_copy_folder_conflict,
};
pub use self::replay::{
    PendingReplayKindFilter, PendingUploadRecord, list_pending_uploads,
    list_pending_uploads_checked, list_pending_uploads_for_source, replay_pending_uploads,
    replay_pending_uploads_filtered, replay_pending_uploads_for_source,
    replay_pending_uploads_with_disk_guard, replay_pending_uploads_with_disk_guard_and_progress,
    replay_pending_uploads_with_options,
};
pub use self::restore_test::{
    estimate_restore_test_local_work_bytes, execute_automated_restore_test,
    execute_automated_restore_test_for_source, execute_automated_restore_test_with_timelines,
    execute_automated_restore_test_with_timelines_and_progress,
    execute_automated_restore_test_with_verifier,
};
pub use self::storage::{
    ObservedTailscaleLinkState, TAILSCALE_LINK_STATE_FILE, check_network_gate,
    diagnose_configured_tailscale, effective_smb_require_encryption, extract_remote_storage_host,
    format_transfer_throughput, format_transport_telemetry_badge, keeps_transport_protection,
    load_observed_tailscale_link_state, load_observed_tailscale_link_state_for_config,
    open_configured_storage, open_configured_storage_interactive,
    open_configured_storage_with_s3_override, save_observed_tailscale_link_state,
};

#[cfg(test)]
use self::backup::{ConditionalStagingGuard, resolve_pg_wal_job_context};
pub(crate) use self::leftovers::report_leftovers;
use self::leftovers::{adopt_leftovers, remove_superseded_fulls};
#[cfg(test)]
use self::replay::pending_uploads_dir;
use self::replay::{make_transfer_progress_callback, pending_record_path, save_pending_record};
use self::storage::with_live_transport_badge;
pub(crate) use self::storage::{
    NETWORK_PATH_INTERVAL, observe_network_path, with_live_network_path,
};
