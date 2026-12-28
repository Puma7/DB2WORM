use super::local_copy::stored_bytes;
use super::*;
use crate::run_profile::{
    PHASE_LOCAL_COPY, PHASE_UPLOADING, PHASE_VERIFYING_REMOTE, UPLOAD_PHASES,
};

fn default_pending_archive_format() -> ArchiveFormat {
    ArchiveFormat::SevenZip
}

fn default_pending_subfolder_per_db() -> bool {
    true
}

const fn default_pending_lzlab_zstd_level() -> u8 {
    LZLAB_DEFAULT_ZSTD_LEVEL
}

/// Whether the upload failed because another object holds one of the final names of this backup.
fn is_name_taken(
    err: &StorageError,
    names: &[&str],
    target_dir: &str,
    manifest: &BackupManifest,
) -> bool {
    let (StorageError::AlreadyExists(path)
    | StorageError::RemoteSizeMismatch { path, .. }
    | StorageError::RemoteChecksumMismatch { path, .. }
    | StorageError::RemoteManifestInvalid { path, .. }) = err
    else {
        return false;
    };
    names.contains(&path.as_str())
        || manifest
            .recovery_sidecar
            .as_ref()
            .is_some_and(|sc| *path == db2worm_storage::join_rel(target_dir, &sc.file_name))
}

/// Gives a pending backup new names on the storage. Its final names hold other content, and on
/// WORM storage nobody can remove that before the lock ends, so every retry would fail the same
/// way and hold up all later backups. The staged files keep their names.
fn rename_rejected_upload(
    data_dir: &Path,
    rec: &mut PendingUploadRecord,
    mut manifest: BackupManifest,
    err: &StorageError,
    op_id: OperationId,
) -> Result<(), PipelineError> {
    let old_name = manifest.archive_file_name.clone();
    let id = op_id.to_string();
    let suffix = id.get(18..26).unwrap_or(&id);
    let (stem, ext) = old_name
        .rsplit_once('.')
        .map_or((old_name.as_str(), String::new()), |(stem, ext)| {
            (stem, format!(".{ext}"))
        });
    manifest.archive_file_name = format!("{stem}_{suffix}{ext}");
    if let Some(sc) = manifest.recovery_sidecar.as_mut() {
        sc.file_name = match sc.file_name.strip_prefix(old_name.as_str()) {
            Some(tail) => format!("{}{tail}", manifest.archive_file_name),
            None => match sc.file_name.rsplit_once('.') {
                Some((sc_stem, sc_ext)) => format!("{sc_stem}_{suffix}.{sc_ext}"),
                None => format!("{}_{suffix}", sc.file_name),
            },
        };
    }
    warn!(
        operation_id = %op_id,
        db = %manifest.database_name,
        old_name = %old_name,
        new_name = %manifest.archive_file_name,
        error = %err,
        "The storage holds other content under the name of a pending backup; uploading it under a new name"
    );
    rec.manifest = Some(manifest);
    save_pending_record(data_dir, rec)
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
    #[serde(default)]
    pub pg_pitr: Option<PgPitrMetadata>,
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
    /// Compression threads the job asked for; `None` picks them automatically.
    #[serde(default)]
    pub lzlab_threads: Option<u8>,
    #[serde(default)]
    pub recovery_parity_k: Option<u8>,
    #[serde(default)]
    pub manifest: Option<BackupManifest>,
    /// Second copy that is still missing; `None` once it exists or when the job has none.
    #[serde(default)]
    pub local_copy: Option<LocalCopyTarget>,
    pub server_free_bytes: u64,
    pub created_at_utc: chrono::DateTime<Utc>,
}

pub(super) fn pending_uploads_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("pending_uploads")
}

pub(super) fn pending_record_path(data_dir: &Path, backup_id: BackupId) -> PathBuf {
    pending_uploads_dir(data_dir).join(format!("{backup_id}.json"))
}

pub(super) fn save_pending_record(
    data_dir: &Path,
    rec: &PendingUploadRecord,
) -> Result<(), PipelineError> {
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
        let raw = match read_journal(&path) {
            Ok(raw) => raw,
            // A backup that runs beside this one has just finished its upload.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(PipelineError::Producer(format!(
                    "Failed reading pending LOG upload journal '{}': {e}",
                    path.display()
                )));
            }
        };
        let rec: PendingUploadRecord = match serde_json::from_str(&raw) {
            Ok(rec) => rec,
            Err(e) => {
                // A damaged journal must only stop the database it belongs to. If it no longer
                // names one, every database could be affected.
                if let (Some(wanted), Some(owner)) = (database_name, damaged_journal_database(&raw))
                    && !owner.eq_ignore_ascii_case(wanted)
                {
                    continue;
                }
                return Err(PipelineError::Producer(format!(
                    "Corrupt pending LOG upload journal '{}': {e}",
                    path.display()
                )));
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
    Ok(records)
}

/// Reads a journal. On Windows the file is locked for a moment while another run replaces or deletes
/// it.
fn read_journal(path: &Path) -> std::io::Result<String> {
    let mut attempts_left = if cfg!(windows) { 5 } else { 0 };
    loop {
        match std::fs::read_to_string(path) {
            Err(e) if attempts_left > 0 && e.kind() != std::io::ErrorKind::NotFound => {
                attempts_left -= 1;
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            result => return result,
        }
    }
}

/// Database a pending journal belongs to when the journal as a whole no longer parses.
fn damaged_journal_database(raw: &str) -> Option<String> {
    let (_, rest) = raw.split_once("\"database_name\":")?;
    serde_json::Deserializer::from_str(rest)
        .into_iter::<String>()
        .next()?
        .ok()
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
    // `.lzl` names its content only in the manifest, every other archive is opened by 7-Zip.
    let lzl_original = rec.manifest.as_ref().and_then(|m| {
        (m.effective_codec() == ArchiveCodec::LzLabV1)
            .then(|| (m.original_sha256.clone(), m.effective_lzlab_variant()))
    });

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

    let expected_native_name = rec
        .local_native_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(rec.original_file_name.as_str());
    let extracted_native = recover_dir.join(expected_native_name);
    if let Some((original_sha256, variant)) = lzl_original {
        let original_sha256 = original_sha256.ok_or_else(|| {
            PipelineError::Producer(format!(
                "Manifest of pending archive '{}' lacks the SHA-256 of its content",
                arch_path.display()
            ))
        })?;
        let lz = resolve_lzlab_archiver(cfg, rec.lzlab_threads, true)
            .map_err(PipelineError::Producer)?
            .ok_or_else(|| PipelineError::Producer(LZLAB_MISSING.to_string()))?;
        lz.unpack_verified_for_variant(
            arch_path,
            &extracted_native,
            rec.original_size_bytes,
            &original_sha256,
            variant,
            None,
            &ArchiveProgressHooks::default(),
        )
        .await
        .map_err(PipelineError::LzLab)?;
    } else {
        let arch = archiver.ok_or_else(|| {
            PipelineError::Producer(
                "7-Zip archiver is required to reconstruct native backup from cached plaintext archive for encrypted replay"
                    .to_string(),
            )
        })?;
        arch.extract_archive(arch_path, &recover_dir, None).await?;
    }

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

pub(super) fn make_transfer_progress_callback(
    progress: Option<&crate::JobProgressHandle>,
    archive_label: String,
) -> Option<TransferProgressCallback> {
    let handle = progress?.clone();
    Some(Arc::new(move |ev| {
        if ev.direction == TransferDirection::VerifyRead && ev.bytes_done == 0 {
            handle.set_phase("verifying_remote", Some(archive_label.clone()));
        }
        handle.record_transfer(ev);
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
        &mut Vec::new(),
    )
    .await
}

/// Filter selecting which pending upload kinds to replay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingReplayKindFilter {
    /// Replay every pending record (default for FULL/DIFF and explicit replay).
    All,
    /// Replay only committed `BackupKind::Log` records (strict LSN order).
    LogOnly,
    /// Replay only committed non-`Log` records (e.g., regular MS SQL `FULL` differential bases).
    NonLogOnly,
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
    local_copy_errors: &mut Vec<(String, String)>,
) -> Result<usize, PipelineError> {
    replay_pending_uploads_filtered(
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
        override_stuck_part_breaker,
        PendingReplayKindFilter::All,
        local_copy_errors,
    )
    .await
}

/// Replays persisted pending uploads filtered by `kind_filter` so scheduled `LOG` runs can
/// drain committed `LOG` segments fail-closed even when an unrelated pending `FULL` hits the
/// stuck-`.part` circuit breaker (preventing SQL Server `.ldf` transaction-log starvation).
///
/// `local_copy_errors` receives the database and the reason when an uploaded backup got no second
/// copy, also when a later upload fails. Those backups are not kept for another try: the storage
/// has them, and waiting for a missing drive would fill the working folder of the server.
#[allow(clippy::too_many_arguments)]
pub async fn replay_pending_uploads_filtered(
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
    kind_filter: PendingReplayKindFilter,
    local_copy_errors: &mut Vec<(String, String)>,
) -> Result<usize, PipelineError> {
    let pending: Vec<PendingUploadRecord> =
        list_pending_uploads_checked(&cfg.data_dir, database_name, source_id)?
            .into_iter()
            .filter(|rec| match kind_filter {
                PendingReplayKindFilter::All => true,
                PendingReplayKindFilter::LogOnly => rec.backup_kind == BackupKind::Log,
                PendingReplayKindFilter::NonLogOnly => rec.backup_kind != BackupKind::Log,
            })
            .collect();
    if pending.is_empty() {
        return Ok(0);
    }
    if cfg.encrypt_archives && archive_password.is_none_or(|p| p.expose().trim().is_empty()) {
        return Err(PipelineError::MissingArchivePassword);
    }

    let mut replayed = 0usize;
    let honest_worm = cfg.storage.vendor_profile.clamp_level(observed_worm_level);

    // The flag tells whether the backup already got a new name in this run.
    let mut queue: VecDeque<(PendingUploadRecord, bool)> =
        pending.into_iter().map(|rec| (rec, false)).collect();
    while let Some((mut rec, is_renamed)) = queue.pop_front() {
        let op_id = OperationId::new();
        // If `encrypt_archives` is now active while a pending segment was created under an
        // unencrypted format (`None`), safely upgrade it to encrypted `SevenZip`
        // whenever its intact native input is still on disk and 7-Zip is available — preventing
        // format/encryption switches from permanently wedging the MS SQL LOG chain.
        if cfg.encrypt_archives && rec.archive_format == ArchiveFormat::None {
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
                db2worm_archiver::remove_pack_temp_files(&rec.staging_dir);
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
                    let lz = resolve_lzlab_archiver(cfg, rec.lzlab_threads, true)
                        .map_err(PipelineError::Producer)?
                        .ok_or_else(|| PipelineError::Producer(LZLAB_MISSING.to_string()))?;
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
                                cfg.encrypt_archives,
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
                                archive_password.filter(|_| cfg.encrypt_archives),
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
                        if cfg.encrypt_archives && !packed.encrypted {
                            return Err(PipelineError::UnencryptedArchiveRejected);
                        }
                        v2_codec = Some(ArchiveCodec::LzLabV1);
                        v2_orig_sha = Some(packed.original_sha256);
                        v2_sidecar = Some(RecoverySidecarMetadata {
                            file_name: lzr_name,
                            size_bytes: packed.sidecar_size_bytes,
                            sha256: packed.sidecar_sha256,
                            format: paired_recovery_format(packed.encrypted),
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
                            packed.encrypted,
                            packed.encrypted,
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
                    pg_pitr: rec.pg_pitr.clone(),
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
                let err = StorageError::RemoteChecksumMismatch {
                    path: archive_rel,
                    expected: manifest.archive_sha256.clone(),
                    actual: remote_sha,
                };
                if is_renamed {
                    return Err(PipelineError::Storage(err));
                }
                rec.local_archive_path = Some(local_archive_path);
                rec.local_recovery_sidecar_path = local_sidecar_path;
                rename_rejected_upload(&cfg.data_dir, &mut rec, manifest, &err, op_id)?;
                queue.push_front((rec, true));
                continue;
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
                override_stuck_part_breaker: cfg.storage.override_stuck_part_breaker
                    || override_stuck_part_breaker,
                ..Default::default()
            };
            let replay_label = format!("Replay: {}", manifest.archive_file_name);
            if let Some(p) = progress {
                p.set_protected_phase(Some(crate::ProtectedCancelPhase::Uploading));
                p.set_phase("uploading", Some(replay_label.clone()));
            }
            let upload_started = Instant::now();
            let progress_cb = make_transfer_progress_callback(progress, replay_label);
            let (upload_res, _) = with_live_network_path(
                progress,
                NETWORK_PATH_INTERVAL,
                || observe_network_path(cfg, op_id),
                with_live_transport_badge(
                    backend,
                    progress,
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
            if let Some(p) = progress {
                if let Some(ref post_tel) = backend.transport_telemetry().await {
                    p.set_transport_detail(Some(format_transport_telemetry_badge(post_tel)));
                }
                p.clear_transfer_progress();
                p.set_protected_phase(None);
                match upload_res {
                    Ok(_) => {
                        p.add_step_bytes(&[PHASE_UPLOADING], stored_bytes(&manifest));
                        p.add_step_bytes(&[PHASE_VERIFYING_REMOTE], stored_bytes(&manifest));
                    }
                    Err(ref err) => p.fail_step(UPLOAD_PHASES, &err.to_string()),
                }
            }
            let uploaded = match upload_res {
                Err(err)
                    if !is_renamed
                        && is_name_taken(
                            &err,
                            &[&archive_rel, &manifest_rel],
                            &target_dir,
                            &manifest,
                        ) =>
                {
                    rec.local_archive_path = Some(local_archive_path);
                    rec.local_recovery_sidecar_path = local_sidecar_path;
                    rename_rejected_upload(&cfg.data_dir, &mut rec, manifest, &err, op_id)?;
                    queue.push_front((rec, true));
                    continue;
                }
                other => other?,
            };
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

        // The upload just worked, so an emergency folder has nothing to do.
        if let Some(target) = rec.local_copy.take().filter(|t| !t.only_on_failure) {
            if let Some(p) = progress {
                p.begin_side_step(PHASE_LOCAL_COPY);
            }
            let copied = write_local_copy(
                cfg,
                rec.staging_dir.parent(),
                &target,
                &local_archive_path,
                local_sidecar_path.as_deref(),
                &manifest,
                op_id,
            )
            .await;
            if let Some(p) = progress {
                p.end_step(PHASE_LOCAL_COPY);
                match copied {
                    Ok(_) => p.add_step_bytes(&[PHASE_LOCAL_COPY], stored_bytes(&manifest)),
                    Err(ref err) => p.fail_step(&[PHASE_LOCAL_COPY], err),
                }
            }
            if let Err(detail) = copied {
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "backup.local_copy_failed",
                        "E_LOCAL_COPY",
                        format!("{}: {detail}", manifest.database_name),
                    ));
                }
                local_copy_errors.push((manifest.database_name.clone(), detail));
            }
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
