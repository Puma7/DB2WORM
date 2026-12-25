use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use db2worm_core::{
    BackupId, BackupKind, BackupManifest, GIB, MANIFEST_FILE_SUFFIX, MAX_STUCK_PART_FILES,
    PART_FILE_SUFFIX, WormProtectionLevel, sanitize_identifier,
};
use tracing::{debug, info, warn};

use crate::backend::{
    ArtifactWormStatus, StorageBackend, TransferPlan, TransferProgress, TransferProgressCallback,
    join_rel, normalize_rel_path,
};
use crate::error::StorageError;

/// Default grace period before an unknown `.part` file is treated as abandoned (#16).
pub const DEFAULT_PART_STALE_AGE_SECS: u64 = 3600;
/// Default capacity cap (10 GiB) for locked `.part` files before halting FULL/DIFF tiers (#59).
pub const DEFAULT_MAX_STUCK_PART_BYTES: u64 = 10 * GIB;
/// Maximum allowed `.manifest.json` payload size (4 MiB = 4,194,304 B) to prevent OOM (#105).
pub const MAX_REMOTE_MANIFEST_BYTES: usize = 4_194_304;

fn validate_manifest_byte_len(len: usize, path: &str) -> Result<(), StorageError> {
    if len > MAX_REMOTE_MANIFEST_BYTES {
        return Err(StorageError::RemoteManifestInvalid {
            path: path.to_string(),
            detail: format!("manifest exceeds {MAX_REMOTE_MANIFEST_BYTES} byte safety limit"),
        });
    }
    Ok(())
}

fn active_part_registry() -> &'static Mutex<HashMap<String, usize>> {
    static REGISTRY: OnceLock<Mutex<HashMap<String, usize>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

struct ActivePartGuard {
    rel_path: String,
}

impl ActivePartGuard {
    fn register(rel_path: String) -> Self {
        if let Ok(mut guard) = active_part_registry().lock() {
            *guard.entry(rel_path.clone()).or_insert(0) += 1;
        }
        Self { rel_path }
    }
}

impl Drop for ActivePartGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = active_part_registry().lock()
            && let Some(count) = guard.get_mut(&self.rel_path)
        {
            if *count <= 1 {
                guard.remove(&self.rel_path);
            } else {
                *count -= 1;
            }
        }
    }
}

fn is_active_part(rel_path: &str) -> bool {
    active_part_registry()
        .lock()
        .is_ok_and(|guard| guard.contains_key(rel_path))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOptions {
    /// Minimum age before an unregistered `.part` file is eligible for cleanup/counting (#16).
    pub part_stale_age: Duration,
    /// Locked `.part` file count threshold for FULL/DIFF circuit breaker.
    pub max_stuck_part_count: usize,
    /// Locked `.part` capacity threshold for FULL/DIFF circuit breaker (`0` enforces count-only).
    pub max_stuck_part_bytes: u64,
    /// Documented operator override to keep FULL/DIFF uploads running despite old WORM-locked `.part` files (#59).
    pub override_stuck_part_breaker: bool,
    /// Verify remote archive SHA-256 and manifest readability before returning `Ok` (#37).
    pub verify_remote_content: bool,
    /// Re-read the remote archive over SMB/local storage to verify full SHA-256 before publishing
    /// `.manifest.json` (default `true`). When `false` (and `verify_remote_content = true`),
    /// final remote archive size and `.manifest.json` readability/metadata are still verified
    /// while avoiding a full WAN readback pass (S3 always verifies SHA-256 server-side).
    pub verify_remote_archive_sha256: bool,
    /// When `true` (default), publish under `<subdir>/<db>/<TIER>/`; when `false`, publish flat under `<subdir>/<TIER>/` (#115).
    pub subfolder_per_database: bool,
    /// Optional local path to the verified recovery sidecar (`.lzf` / `.lzr`) when `manifest.recovery_sidecar` is `Some`.
    pub local_recovery_sidecar_path: Option<PathBuf>,
    /// Explicitly permits idempotent verification/reuse of already-published WORM objects on crash-recovery
    /// replay (`replay_pending_uploads`). Fresh uploads keep this `false` so duplicate destinations always fail closed (#50).
    pub allow_idempotent_retry: bool,
}

impl Default for UploadOptions {
    fn default() -> Self {
        Self {
            part_stale_age: Duration::from_secs(DEFAULT_PART_STALE_AGE_SECS),
            max_stuck_part_count: MAX_STUCK_PART_FILES,
            max_stuck_part_bytes: DEFAULT_MAX_STUCK_PART_BYTES,
            override_stuck_part_breaker: false,
            verify_remote_content: true,
            verify_remote_archive_sha256: true,
            subfolder_per_database: true,
            local_recovery_sidecar_path: None,
            allow_idempotent_retry: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadOutcome {
    pub archive_rel_path: String,
    pub recovery_sidecar_rel_path: Option<String>,
    pub manifest_rel_path: String,
    pub cleaned_part_files: usize,
    pub stuck_part_files: usize,
    pub stuck_part_bytes: u64,
    pub stuck_part_warning: Option<String>,
    /// Native per-artifact WORM lock status queried right after archive upload (e.g. S3 `HEAD`).
    pub verified_worm_status: Option<ArtifactWormStatus>,
    /// Final per-object `worm_lock_until_utc` persisted inside the published `.manifest.json`.
    pub published_worm_lock_until_utc: Option<DateTime<Utc>>,
    /// Elapsed milliseconds spent transferring archive (+ optional sidecar) bytes and committing
    /// them onto remote storage, excluding post-upload SHA-256 readback verification.
    pub upload_elapsed_ms: u64,
    /// Elapsed milliseconds spent verifying remote archive/sidecar SHA-256 and published manifest
    /// readability after transfer (makes slow WAN readback immediately visible separately from upload).
    pub verify_elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormProbeResult {
    pub probe_rel_path: String,
    pub detected_level: WormProtectionLevel,
    pub overwrite_blocked: bool,
    pub delete_blocked: bool,
    pub note: String,
}

/// Uploads a verified `.7z` archive and its `.manifest.json` using the WORM-safe atomic protocol
/// with default production safety options (`UploadOptions::default()`).
pub async fn upload_backup_atomic(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    local_archive_path: &Path,
    manifest: &BackupManifest,
) -> Result<UploadOutcome, StorageError> {
    upload_backup_atomic_with_options(
        backend,
        base_subdir,
        local_archive_path,
        manifest,
        &UploadOptions::default(),
    )
    .await
}

fn build_attempt_part_file_name(target_name: &str) -> String {
    let ulid = BackupId::new().to_string();
    let nonce = ulid.get(18..26).unwrap_or(ulid.as_str());
    let candidate = format!("{target_name}.{nonce}.part");
    if candidate.len() <= 255 {
        candidate
    } else {
        format!(".db2worm_{nonce}.part")
    }
}

/// Uploads a verified archive and its `.manifest.json` with explicit concurrency, breaker,
/// and remote-verification options (#16, #27, #37, #50, #59).
pub async fn upload_backup_atomic_with_options(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    local_archive_path: &Path,
    manifest: &BackupManifest,
    options: &UploadOptions,
) -> Result<UploadOutcome, StorageError> {
    upload_backup_atomic_with_progress(
        backend,
        base_subdir,
        local_archive_path,
        manifest,
        options,
        None,
    )
    .await
}

/// Uploads a verified archive (+ optional `.lzf`/`.lzr` parity sidecar) and its `.manifest.json`
/// while streaming live byte-level progress updates to `on_progress`.
pub async fn upload_backup_atomic_with_progress(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    local_archive_path: &Path,
    manifest: &BackupManifest,
    options: &UploadOptions,
    on_progress: Option<TransferProgressCallback>,
) -> Result<UploadOutcome, StorageError> {
    manifest.validate()?;

    let clean_base = normalize_rel_path(base_subdir)?;
    let kind_dir = manifest.backup_kind.as_str();
    let target_dir = if options.subfolder_per_database {
        let db_dir = sanitize_identifier(&manifest.database_name);
        join_rel(&join_rel(&clean_base, &db_dir), kind_dir)
    } else {
        join_rel(&clean_base, kind_dir)
    };

    backend.ensure_dir(&target_dir).await?;

    let (cleaned_part_files, stuck_part_files, stuck_part_bytes) =
        if backend.supports_atomic_direct_put() {
            // Direct-put stores (e.g. S3 single PUT / Multipart Upload) never create `.part` files;
            // skipping directory pagination avoids an unnecessary ListObjectsV2 round-trip per backup (#120).
            (0, 0, 0)
        } else {
            cleanup_leftover_parts(backend, &target_dir, options.part_stale_age, Utc::now()).await?
        };

    let mut stuck_part_warning = None;
    let count_exceeded = stuck_part_files >= options.max_stuck_part_count;
    let bytes_exceeded =
        options.max_stuck_part_bytes == 0 || stuck_part_bytes >= options.max_stuck_part_bytes;
    if stuck_part_files > 0 {
        let msg = format!(
            "{stuck_part_files} WORM-locked '.part' file(s) ({stuck_part_bytes} B) present in '{target_dir}'"
        );
        warn!("{msg}");
        stuck_part_warning = Some(msg);
    }

    // Never block LOG backups due to old WORM-locked `.part` leftovers (#59); for FULL/DIFF trip
    // only when both count & capacity thresholds are exceeded and operator override is not set.
    if manifest.backup_kind != BackupKind::Log
        && count_exceeded
        && bytes_exceeded
        && !options.override_stuck_part_breaker
    {
        return Err(StorageError::CircuitBreakerTripped {
            dir: target_dir,
            stuck_count: stuck_part_files,
            stuck_bytes: stuck_part_bytes,
            max_allowed: options.max_stuck_part_count,
        });
    }

    let archive_rel = join_rel(&target_dir, &manifest.archive_file_name);
    let manifest_name = manifest.manifest_file_name();
    let manifest_rel = join_rel(&target_dir, &manifest_name);

    let sidecar_plan = if let Some(sc) = manifest.recovery_sidecar.as_ref() {
        let local_sc = options
            .local_recovery_sidecar_path
            .as_deref()
            .ok_or_else(|| {
                StorageError::NotFound(format!(
                    "manifest declares recovery_sidecar '{}' but no local_recovery_sidecar_path was supplied",
                    sc.file_name
                ))
            })?;
        let sidecar_rel = join_rel(&target_dir, &sc.file_name);
        Some((sc, local_sc, sidecar_rel))
    } else {
        None
    };

    // Idempotent completion after a crash between publishing `.manifest.json` and clearing the
    // local `pending_uploads` journal: only enabled when `options.allow_idempotent_retry` is set,
    // preserving fail-closed duplicate rejection (#50) for normal uploads.
    if options.allow_idempotent_retry && backend.file_size(&manifest_rel).await?.is_some() {
        let verify_started = Instant::now();
        let remote_manifest = read_remote_manifest_checked(backend, &manifest_rel)
            .await
            .map_err(|err| match err {
                StorageError::RemoteManifestInvalid { .. } => {
                    StorageError::AlreadyExists(manifest_rel.clone())
                }
                // An outage says nothing about the file, so the next run tries again.
                err => err,
            })?;
        if !manifests_match_identity(&remote_manifest, manifest) {
            return Err(StorageError::AlreadyExists(manifest_rel));
        }
        verify_existing_remote_object(
            backend,
            &archive_rel,
            manifest.archive_size_bytes,
            &manifest.archive_sha256,
        )
        .await?;
        let recovery_sidecar_rel_path = if let Some((sc, _, sidecar_rel)) = sidecar_plan {
            verify_existing_remote_object(backend, &sidecar_rel, sc.size_bytes, &sc.sha256).await?;
            Some(sidecar_rel)
        } else {
            None
        };
        let verified_worm_status = backend
            .verify_artifact_lock_status(&archive_rel)
            .await
            .ok()
            .flatten();
        let verify_elapsed_ms = verify_started.elapsed().as_millis() as u64;
        info!(
            archive = %archive_rel,
            sidecar = recovery_sidecar_rel_path.as_deref().unwrap_or("none"),
            manifest = %manifest_rel,
            "Verified already-published immutable backup on idempotent retry"
        );
        return Ok(UploadOutcome {
            archive_rel_path: archive_rel,
            recovery_sidecar_rel_path,
            manifest_rel_path: manifest_rel,
            cleaned_part_files,
            stuck_part_files,
            stuck_part_bytes,
            stuck_part_warning,
            verified_worm_status,
            published_worm_lock_until_utc: remote_manifest.worm_lock_until_utc,
            upload_elapsed_ms: 0,
            verify_elapsed_ms,
        });
    }

    let sidecar_bytes = manifest.recovery_sidecar.as_ref().map(|sc| sc.size_bytes);
    let archive_plan = TransferPlan {
        file_index: 1,
        file_count: if sidecar_bytes.is_some() { 2 } else { 1 },
        bytes_before: 0,
        bytes_all: manifest
            .archive_size_bytes
            .saturating_add(sidecar_bytes.unwrap_or(0)),
        read_back: options.verify_remote_content
            && options.verify_remote_archive_sha256
            && !backend.supports_server_side_sha256(),
    };
    let archive_progress = with_transfer_plan(on_progress.as_ref(), archive_plan);
    let sidecar_progress = with_transfer_plan(
        on_progress.as_ref(),
        TransferPlan {
            file_index: 2,
            bytes_before: manifest.archive_size_bytes,
            ..archive_plan
        },
    );

    let allow_pair_reuse = options.allow_idempotent_retry;
    let mut upload_elapsed = Duration::ZERO;
    let mut verify_elapsed = Duration::ZERO;

    let archive_upload = upload_single_object_atomic(
        backend,
        &target_dir,
        local_archive_path,
        &manifest.archive_file_name,
        &archive_rel,
        manifest.archive_size_bytes,
        &manifest.archive_sha256,
        options,
        allow_pair_reuse,
        archive_progress.clone(),
    )
    .await?;
    let archive_sha_verified = archive_upload.sha_verified;
    upload_elapsed = upload_elapsed.saturating_add(archive_upload.upload_elapsed);
    verify_elapsed = verify_elapsed.saturating_add(archive_upload.verify_elapsed);

    let mut sidecar_sha_verified = false;
    let mut recovery_sidecar_rel_path = None;
    if let Some((sc, local_sc, sidecar_rel)) = sidecar_plan {
        let sidecar_upload = upload_single_object_atomic(
            backend,
            &target_dir,
            local_sc,
            &sc.file_name,
            &sidecar_rel,
            sc.size_bytes,
            &sc.sha256,
            options,
            allow_pair_reuse,
            sidecar_progress.clone(),
        )
        .await?;
        sidecar_sha_verified = sidecar_upload.sha_verified;
        upload_elapsed = upload_elapsed.saturating_add(sidecar_upload.upload_elapsed);
        verify_elapsed = verify_elapsed.saturating_add(sidecar_upload.verify_elapsed);
        recovery_sidecar_rel_path = Some(sidecar_rel);
    }

    // Query native per-object WORM lock status (e.g. S3 Object Lock HEAD `retain-until-date`)
    // right after archive upload so the published `.manifest.json` records the true server-assigned
    // lock expiry (and never persists a fabricated lock expiry for mutable `Standard` objects).
    let mut published_manifest = manifest.clone();
    let verified_worm_status = backend
        .verify_artifact_lock_status(&archive_rel)
        .await
        .ok()
        .flatten();
    if let Some(lock_status) = verified_worm_status {
        published_manifest.worm_lock_until_utc = if matches!(
            lock_status.level,
            WormProtectionLevel::Configured | WormProtectionLevel::Verified
        ) {
            lock_status
                .retain_until_utc
                .or(published_manifest.worm_lock_until_utc)
        } else {
            None
        };
    }
    let manifest_json = published_manifest.to_pretty_json()?;

    // Manifest is always published LAST as the atomic commit signal once archive (+ optional sidecar) are verified.
    if backend.supports_atomic_direct_put() {
        backend
            .write_bytes(&manifest_rel, manifest_json.as_bytes())
            .await?;
    } else {
        let manifest_part_rel =
            join_rel(&target_dir, &build_attempt_part_file_name(&manifest_name));
        let _manifest_part_guard = ActivePartGuard::register(manifest_part_rel.clone());

        if let Err(err) = backend
            .write_bytes(&manifest_part_rel, manifest_json.as_bytes())
            .await
        {
            if !matches!(err, StorageError::AlreadyExists(_)) {
                let _ = backend.delete_file(&manifest_part_rel).await;
            }
            return Err(err);
        }
        if let Err(err) = backend
            .rename_no_replace(&manifest_part_rel, &manifest_rel)
            .await
        {
            let _ = backend.delete_file(&manifest_part_rel).await;
            return Err(err);
        }
    }

    // End-to-end remote content verification BEFORE returning Ok (protects local staging cleanup, #37).
    if options.verify_remote_content {
        let post_verify_started = Instant::now();
        verify_published_backup(
            backend,
            &archive_rel,
            recovery_sidecar_rel_path.as_deref(),
            &manifest_rel,
            &published_manifest,
            archive_sha_verified,
            sidecar_sha_verified,
            options.verify_remote_archive_sha256,
            archive_progress,
            sidecar_progress,
        )
        .await?;
        verify_elapsed = verify_elapsed.saturating_add(post_verify_started.elapsed());
    }

    let upload_elapsed_ms = upload_elapsed.as_millis() as u64;
    let verify_elapsed_ms = verify_elapsed.as_millis() as u64;

    info!(
        archive = %archive_rel,
        sidecar = recovery_sidecar_rel_path.as_deref().unwrap_or("none"),
        manifest = %manifest_rel,
        size = published_manifest.archive_size_bytes,
        upload_elapsed_ms,
        verify_elapsed_ms,
        "Atomic WORM-safe backup upload completed"
    );

    Ok(UploadOutcome {
        archive_rel_path: archive_rel,
        recovery_sidecar_rel_path,
        manifest_rel_path: manifest_rel,
        cleaned_part_files,
        stuck_part_files,
        stuck_part_bytes,
        stuck_part_warning,
        verified_worm_status,
        published_worm_lock_until_utc: published_manifest.worm_lock_until_utc,
        upload_elapsed_ms,
        verify_elapsed_ms,
    })
}

/// Adds the position inside the backup upload to every progress event.
fn with_transfer_plan(
    on_progress: Option<&TransferProgressCallback>,
    plan: TransferPlan,
) -> Option<TransferProgressCallback> {
    let callback = on_progress?.clone();
    Some(Arc::new(move |event: TransferProgress| {
        callback(TransferProgress {
            plan: Some(plan),
            ..event
        });
    }))
}

fn manifests_match_identity(a: &BackupManifest, b: &BackupManifest) -> bool {
    (
        a.backup_id,
        a.archive_file_name.as_str(),
        a.archive_size_bytes,
        a.archive_sha256.to_ascii_lowercase(),
        &a.recovery_sidecar,
    ) == (
        b.backup_id,
        b.archive_file_name.as_str(),
        b.archive_size_bytes,
        b.archive_sha256.to_ascii_lowercase(),
        &b.recovery_sidecar,
    )
}

async fn read_remote_manifest_checked(
    backend: &dyn StorageBackend,
    manifest_rel: &str,
) -> Result<BackupManifest, StorageError> {
    let raw_manifest = backend
        .read_bytes_capped(manifest_rel, MAX_REMOTE_MANIFEST_BYTES)
        .await?;
    validate_manifest_byte_len(raw_manifest.len(), manifest_rel)?;
    let text =
        String::from_utf8(raw_manifest).map_err(|e| StorageError::RemoteManifestInvalid {
            path: manifest_rel.to_string(),
            detail: format!("non-UTF-8 manifest content: {e}"),
        })?;
    BackupManifest::from_json(&text).map_err(|e| StorageError::RemoteManifestInvalid {
        path: manifest_rel.to_string(),
        detail: e.to_string(),
    })
}

async fn verify_existing_remote_object(
    backend: &dyn StorageBackend,
    remote_rel: &str,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), StorageError> {
    let actual_size = backend
        .file_size(remote_rel)
        .await?
        .ok_or_else(|| StorageError::NotFound(remote_rel.to_string()))?;
    if actual_size != expected_size {
        return Err(StorageError::RemoteSizeMismatch {
            path: remote_rel.to_string(),
            expected: expected_size,
            actual: actual_size,
        });
    }
    // Always verify actual remote content SHA-256 before reusing a pre-existing object, even on
    // S3 backends where `supports_server_side_sha256()` only validates bytes uploaded by THIS attempt.
    let (actual_sha, _) = backend.compute_remote_sha256(remote_rel).await?;
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        return Err(StorageError::RemoteChecksumMismatch {
            path: remote_rel.to_string(),
            expected: expected_sha256.to_string(),
            actual: actual_sha,
        });
    }
    Ok(())
}

struct SingleObjectUploadTiming {
    sha_verified: bool,
    upload_elapsed: Duration,
    verify_elapsed: Duration,
}

#[allow(clippy::too_many_arguments)]
async fn upload_single_object_atomic(
    backend: &dyn StorageBackend,
    target_dir: &str,
    local_path: &Path,
    file_name: &str,
    remote_rel: &str,
    expected_size: u64,
    expected_sha256: &str,
    options: &UploadOptions,
    allow_idempotent_worm_reuse: bool,
    on_progress: Option<TransferProgressCallback>,
) -> Result<SingleObjectUploadTiming, StorageError> {
    if allow_idempotent_worm_reuse && backend.file_size(remote_rel).await?.is_some() {
        let verify_started = Instant::now();
        verify_existing_remote_object(backend, remote_rel, expected_size, expected_sha256).await?;
        info!(
            path = %remote_rel,
            size = expected_size,
            "Reusing previously committed immutable WORM artifact on pair retry"
        );
        return Ok(SingleObjectUploadTiming {
            sha_verified: true,
            upload_elapsed: Duration::ZERO,
            verify_elapsed: verify_started.elapsed(),
        });
    }

    if backend.supports_atomic_direct_put() {
        let write_started = Instant::now();
        backend
            .write_file_from_local_with_progress(
                local_path,
                remote_rel,
                Some(expected_sha256),
                on_progress,
            )
            .await?;
        let upload_elapsed = write_started.elapsed();
        let verify_started = Instant::now();
        let remote_size = backend.file_size(remote_rel).await?.unwrap_or(0);
        if remote_size != expected_size {
            return Err(StorageError::RemoteSizeMismatch {
                path: remote_rel.to_string(),
                expected: expected_size,
                actual: remote_size,
            });
        }
        return Ok(SingleObjectUploadTiming {
            sha_verified: false,
            upload_elapsed,
            verify_elapsed: verify_started.elapsed(),
        });
    }

    let part_name = build_attempt_part_file_name(file_name);
    let part_rel = join_rel(target_dir, &part_name);
    let _part_guard = ActivePartGuard::register(part_rel.clone());

    let write_started = Instant::now();
    if let Err(err) = backend
        .write_file_from_local_with_progress(local_path, &part_rel, None, on_progress.clone())
        .await
    {
        if !matches!(err, StorageError::AlreadyExists(_)) {
            let _ = backend.delete_file(&part_rel).await;
        }
        return Err(err);
    }

    let remote_size = backend.file_size(&part_rel).await?.unwrap_or(0);
    if remote_size != expected_size {
        let _ = backend.delete_file(&part_rel).await;
        return Err(StorageError::RemoteSizeMismatch {
            path: part_rel,
            expected: expected_size,
            actual: remote_size,
        });
    }

    if let Err(err) = backend.rename_no_replace(&part_rel, remote_rel).await {
        let _ = backend.delete_file(&part_rel).await;
        return Err(err);
    }
    let upload_elapsed = write_started.elapsed();

    // Verify remote SHA-256 BEFORE publishing `.manifest.json` so a bitflip or NAS write
    // corruption never commits a corrupt backup with a visible manifest on WORM storage (#61).
    if options.verify_remote_content
        && options.verify_remote_archive_sha256
        && !backend.supports_server_side_sha256()
    {
        let verify_started = Instant::now();
        match backend
            .compute_remote_sha256_with_progress(remote_rel, on_progress)
            .await
        {
            Ok((actual_sha, _)) if actual_sha.eq_ignore_ascii_case(expected_sha256) => {
                return Ok(SingleObjectUploadTiming {
                    sha_verified: true,
                    upload_elapsed,
                    verify_elapsed: verify_started.elapsed(),
                });
            }
            Ok((actual_sha, _)) => {
                let _ = backend.delete_file(remote_rel).await;
                return Err(StorageError::RemoteChecksumMismatch {
                    path: remote_rel.to_string(),
                    expected: expected_sha256.to_string(),
                    actual: actual_sha,
                });
            }
            Err(err) => {
                // Only confirmed checksum corruption should delete the renamed archive; on a
                // transient network/readback error after rename succeeded, leave the intact
                // archive in place so idempotent replay can re-verify and publish `.manifest.json`
                // without re-uploading multi-GB data or creating a WORM-locked orphan.
                return Err(err);
            }
        }
    }
    Ok(SingleObjectUploadTiming {
        sha_verified: false,
        upload_elapsed,
        verify_elapsed: Duration::ZERO,
    })
}

#[allow(clippy::too_many_arguments)]
async fn verify_published_backup(
    backend: &dyn StorageBackend,
    archive_rel: &str,
    sidecar_rel: Option<&str>,
    manifest_rel: &str,
    expected: &BackupManifest,
    archive_already_verified: bool,
    sidecar_already_verified: bool,
    verify_remote_archive_sha256: bool,
    archive_progress: Option<TransferProgressCallback>,
    sidecar_progress: Option<TransferProgressCallback>,
) -> Result<(), StorageError> {
    if backend.supports_server_side_sha256() || !verify_remote_archive_sha256 {
        // Either S3 already verified x-amz-checksum-sha256 server-side on PUT/UploadPart, or the
        // operator explicitly configured fast size+manifest verification (e.g. asymmetric WAN +
        // local NAS `db2worm-watch` SHA-256 audits). Always confirm final remote size + manifest!
        let remote_size = backend.file_size(archive_rel).await?.unwrap_or(0);
        if remote_size != expected.archive_size_bytes {
            return Err(StorageError::RemoteSizeMismatch {
                path: archive_rel.to_string(),
                expected: expected.archive_size_bytes,
                actual: remote_size,
            });
        }
    } else if !archive_already_verified {
        let (actual_sha, _) = backend
            .compute_remote_sha256_with_progress(archive_rel, archive_progress)
            .await?;
        if !actual_sha.eq_ignore_ascii_case(&expected.archive_sha256) {
            return Err(StorageError::RemoteChecksumMismatch {
                path: archive_rel.to_string(),
                expected: expected.archive_sha256.clone(),
                actual: actual_sha,
            });
        }
    }

    if let Some(sc) = expected.recovery_sidecar.as_ref() {
        let sc_rel = sidecar_rel.ok_or_else(|| {
            StorageError::NotFound(format!(
                "missing remote path for recovery sidecar '{}'",
                sc.file_name
            ))
        })?;
        if backend.supports_server_side_sha256() || !verify_remote_archive_sha256 {
            let remote_sc_size = backend.file_size(sc_rel).await?.unwrap_or(0);
            if remote_sc_size != sc.size_bytes {
                return Err(StorageError::RemoteSizeMismatch {
                    path: sc_rel.to_string(),
                    expected: sc.size_bytes,
                    actual: remote_sc_size,
                });
            }
        } else if !sidecar_already_verified {
            let (actual_sha, _) = backend
                .compute_remote_sha256_with_progress(sc_rel, sidecar_progress)
                .await?;
            if !actual_sha.eq_ignore_ascii_case(&sc.sha256) {
                return Err(StorageError::RemoteChecksumMismatch {
                    path: sc_rel.to_string(),
                    expected: sc.sha256.clone(),
                    actual: actual_sha,
                });
            }
        }
    }

    let parsed = read_remote_manifest_checked(backend, manifest_rel).await?;
    if !manifests_match_identity(&parsed, expected) {
        return Err(StorageError::RemoteManifestInvalid {
            path: manifest_rel.to_string(),
            detail: "remote manifest backup_id, archive metadata, or recovery_sidecar does not match uploaded manifest"
                .to_string(),
        });
    }
    Ok(())
}

fn is_part_fresh(
    modified_at_utc: Option<DateTime<Utc>>,
    stale_age: Duration,
    now_utc: DateTime<Utc>,
) -> bool {
    if stale_age.is_zero() {
        return false;
    }
    let Some(mtime) = modified_at_utc else {
        return false;
    };
    // Treat slightly future NAS timestamps (forward clock skew) as fresh so in-flight `.part`
    // uploads on another host are never deleted prematurely (#120).
    if mtime >= now_utc {
        return true;
    }
    (now_utc - mtime)
        .to_std()
        .is_ok_and(|elapsed| elapsed < stale_age)
}

async fn cleanup_leftover_parts(
    backend: &dyn StorageBackend,
    target_dir: &str,
    stale_age: Duration,
    now_utc: DateTime<Utc>,
) -> Result<(usize, usize, u64), StorageError> {
    let entries = backend.list_part_files(target_dir).await?;
    let mut cleaned = 0;
    let mut stuck = 0;
    let mut stuck_bytes: u64 = 0;

    for entry in entries {
        if entry.is_dir || !entry.name.ends_with(PART_FILE_SUFFIX) {
            continue;
        }
        let rel = join_rel(target_dir, &entry.name);
        // Never touch in-flight uploads owned by a concurrent task or newer than `stale_age` (#16).
        if is_active_part(&rel) || is_part_fresh(entry.modified_at_utc, stale_age, now_utc) {
            continue;
        }

        match backend.delete_file(&rel).await {
            Ok(()) => cleaned += 1,
            Err(StorageError::AccessDenied { .. }) => {
                warn!(file = %rel, size = entry.size_bytes, "Leftover .part file is WORM-locked");
                stuck += 1;
                stuck_bytes = stuck_bytes.saturating_add(entry.size_bytes);
            }
            Err(StorageError::InUse { .. }) => {
                debug!(file = %rel, "Skipping leftover .part file currently held open by another uploader");
            }
            Err(StorageError::NotFound(_)) => {}
            Err(other) => return Err(other),
        }
    }

    Ok((cleaned, stuck, stuck_bytes))
}

/// Active WORM probe: writes a probe file, waits for the NAS Auto-Lock timer,
/// and verifies that both overwriting and deleting fail with `AccessDenied`.
/// Non-`AccessDenied` transport/IO errors are propagated instead of misreported as `Standard` (#50).
pub async fn run_worm_probe(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    auto_lock_wait: Duration,
) -> Result<WormProbeResult, StorageError> {
    let clean_base = normalize_rel_path(base_subdir)?;
    let probe_dir = join_rel(&clean_base, "_worm_probes");
    backend.ensure_dir(&probe_dir).await?;

    let probe_name = format!("db2worm_probe_{}.txt", BackupId::new());
    let probe_rel = join_rel(&probe_dir, &probe_name);

    let probe_data = b"db2worm active WORM verification probe\n";
    if backend.supports_atomic_direct_put() {
        backend.write_bytes(&probe_rel, probe_data).await?;
    } else {
        // Write and rename like a real upload. Renaming needs the same permission as deleting, so
        // an account without it fails here and is not mistaken for WORM protection below.
        let part_rel = format!("{probe_rel}{PART_FILE_SUFFIX}");
        backend.write_bytes(&part_rel, probe_data).await?;
        if let Err(err) = backend.rename_no_replace(&part_rel, &probe_rel).await {
            let _ = backend.delete_file(&part_rel).await;
            return Err(match err {
                StorageError::AccessDenied { path, detail } => StorageError::AccessDenied {
                    path,
                    detail: format!(
                        "{detail}. The storage account can create files but not rename them, so uploads would fail and WORM protection cannot be tested. Next step: grant the account modify and delete permission on the backup folder; WORM still protects locked files"
                    ),
                },
                other => other,
            });
        }
    }

    if !auto_lock_wait.is_zero() {
        info!(
            probe = %probe_rel,
            wait_secs = auto_lock_wait.as_secs(),
            "Waiting for NAS WORM Auto-Lock timer before testing immutability"
        );
        tokio::time::sleep(auto_lock_wait).await;
    }

    // Confirm the probe object is readable/stat-able before testing overwrite/delete so missing
    // read permissions, expired credentials, or S3 HEAD 403 errors fail instead of counting as WORM (#61).
    match backend.file_size(&probe_rel).await? {
        Some(n) if n > 0 => {}
        _ => return Err(StorageError::NotFound(probe_rel)),
    }

    let overwrite_blocked = match backend
        .overwrite_existing(&probe_rel, b"tampered-by-probe\n")
        .await
    {
        Ok(()) => false,
        Err(StorageError::AccessDenied { .. }) => true,
        Err(other) => return Err(other),
    };

    let delete_blocked = match backend.delete_file(&probe_rel).await {
        Ok(()) => false,
        Err(StorageError::AccessDenied { .. }) => true,
        Err(other) => return Err(other),
    };

    let (detected_level, note) = if overwrite_blocked && delete_blocked {
        (
            WormProtectionLevel::Configured,
            "WORM probe passed: storage blocked both overwrite and deletion.".to_string(),
        )
    } else {
        (
            WormProtectionLevel::Standard,
            format!(
                "WARNING: storage behaved mutably (overwrite_blocked={overwrite_blocked}, delete_blocked={delete_blocked}). Check WORM Auto-Lock timer and share permissions."
            ),
        )
    };

    Ok(WormProbeResult {
        probe_rel_path: probe_rel,
        detected_level,
        overwrite_blocked,
        delete_blocked,
        note,
    })
}

/// Reconstructs all valid `BackupManifest` entries directly from a NAS directory without SQLite.
/// Fault-tolerant (#120): skips oversized, non-UTF-8, malformed, or filename-mismatched manifests
/// with a warning so a single corrupt WORM file cannot block disaster recovery of healthy backups.
pub async fn reconstruct_manifests_in_dir(
    backend: &dyn StorageBackend,
    rel_dir: &str,
) -> Result<Vec<BackupManifest>, StorageError> {
    let clean = normalize_rel_path(rel_dir)?;
    let mut manifests = Vec::new();
    let entries = backend.list_dir(&clean).await?;

    for entry in entries {
        if entry.is_dir || !entry.name.ends_with(MANIFEST_FILE_SUFFIX) {
            continue;
        }
        let rel = join_rel(&clean, &entry.name);
        if entry.size_bytes > MAX_REMOTE_MANIFEST_BYTES as u64 {
            warn!(
                path = %rel,
                size = entry.size_bytes,
                "Skipping oversized remote manifest during directory reconstruction"
            );
            continue;
        }
        let raw = match backend
            .read_bytes_capped(&rel, MAX_REMOTE_MANIFEST_BYTES)
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => {
                warn!(path = %rel, error = %err, "Skipping unreadable remote manifest during directory reconstruction");
                continue;
            }
        };
        if validate_manifest_byte_len(raw.len(), &rel).is_err() {
            warn!(path = %rel, size = raw.len(), "Skipping oversized remote manifest payload");
            continue;
        }
        let text = match String::from_utf8(raw) {
            Ok(t) => t,
            Err(err) => {
                warn!(path = %rel, error = %err, "Skipping non-UTF-8 remote manifest during directory reconstruction");
                continue;
            }
        };
        let parsed = match BackupManifest::from_json(&text) {
            Ok(m) => m,
            Err(err) => {
                warn!(path = %rel, error = %err, "Skipping malformed remote manifest during directory reconstruction");
                continue;
            }
        };
        if parsed.manifest_file_name() != entry.name {
            warn!(
                path = %rel,
                expected = %parsed.manifest_file_name(),
                "Skipping manifest whose filename does not match archive_file_name"
            );
            continue;
        }
        manifests.push(parsed);
    }

    manifests.sort_by_key(|m| m.created_at_utc);
    Ok(manifests)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod protocol_tests {
    use async_trait::async_trait;
    use chrono::TimeZone;
    use tempfile::tempdir;

    use super::*;
    use crate::backend::RemoteEntry;
    use crate::local::LocalStorageBackend;

    #[tokio::test]
    async fn part_freshness_boundary_constants_and_missing_local_file_cleanup() {
        // Kills arithmetic mutants on DEFAULT_MAX_STUCK_PART_BYTES (`10 * GIB`) and manifest size guard (#105).
        assert_eq!(DEFAULT_MAX_STUCK_PART_BYTES, 10 * 1024 * 1024 * 1024);
        assert_eq!(MAX_REMOTE_MANIFEST_BYTES, 4_194_304);
        assert!(validate_manifest_byte_len(MAX_REMOTE_MANIFEST_BYTES, "ok.manifest.json").is_ok());
        assert!(matches!(
            validate_manifest_byte_len(MAX_REMOTE_MANIFEST_BYTES + 1, "big.manifest.json"),
            Err(StorageError::RemoteManifestInvalid { .. })
        ));

        let mtime = Utc.with_ymd_and_hms(2026, 12, 17, 10, 0, 0).unwrap();
        let grace = Duration::from_secs(60);
        // 59s < 60s -> fresh; exact boundary 60s == 60s -> stale (kills `<` -> `<=` mutant!).
        assert!(is_part_fresh(
            Some(mtime),
            grace,
            mtime + chrono::Duration::seconds(59)
        ));
        assert!(!is_part_fresh(
            Some(mtime),
            grace,
            mtime + chrono::Duration::seconds(60)
        ));
        assert!(!is_part_fresh(
            Some(mtime),
            Duration::ZERO,
            mtime + chrono::Duration::seconds(1)
        ));
        assert!(!is_part_fresh(None, grace, mtime));
        // Forward NAS clock skew must be treated as fresh when grace > 0, and stale when grace == 0 (#120).
        assert!(is_part_fresh(
            Some(mtime + chrono::Duration::seconds(10)),
            grace,
            mtime
        ));
        assert!(is_part_fresh(Some(mtime), grace, mtime));
        assert!(!is_part_fresh(
            Some(mtime + chrono::Duration::seconds(10)),
            Duration::ZERO,
            mtime
        ));

        // Refcounted ActivePartGuard must stay active until ALL overlapping guards drop (#120).
        let ref_key = "DB2WORM/refcount/FULL/overlap.7z.part".to_string();
        assert!(!is_active_part(&ref_key));
        let g1 = ActivePartGuard::register(ref_key.clone());
        let g2 = ActivePartGuard::register(ref_key.clone());
        assert!(is_active_part(&ref_key));
        drop(g1);
        assert!(is_active_part(&ref_key));
        drop(g2);
        assert!(!is_active_part(&ref_key));

        // Cover upload error cleanup when local source file is missing
        let nas = tempdir().unwrap();
        let local = LocalStorageBackend::new(nas.path()).unwrap();
        let fake_src = nas.path().join("does-not-exist.7z");
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "db".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: mtime,
            created_at_epoch: mtime.timestamp(),
            archive_file_name: "db.7z".to_string(),
            archive_size_bytes: 16,
            archive_sha256: "a".repeat(64),
            original_file_name: "db.bak".to_string(),
            original_size_bytes: 32,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        assert!(
            upload_backup_atomic(&local, "DB2WORM", &fake_src, &m)
                .await
                .is_err()
        );

        // Server-side SHA-256 fast-path skips re-downloading the archive while still enforcing size & manifest checks (#105).
        struct ServerSideShaBackend {
            inner: LocalStorageBackend,
            force_wrong_size: bool,
        }
        #[async_trait::async_trait]
        impl StorageBackend for ServerSideShaBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(
                &self,
                rel_dir: &str,
            ) -> Result<Vec<crate::backend::RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn compute_remote_sha256(
                &self,
                _rel_path: &str,
            ) -> Result<(String, u64), StorageError> {
                panic!(
                    "compute_remote_sha256 must NOT be called when supports_server_side_sha256() is true"
                )
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                if self.force_wrong_size {
                    return Ok(Some(999_999));
                }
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
            fn supports_atomic_direct_put(&self) -> bool {
                true
            }
            fn supports_server_side_sha256(&self) -> bool {
                true
            }
        }

        let s3_dir = tempdir().unwrap();
        let src_file = s3_dir.path().join("src.7z");
        std::fs::write(&src_file, b"server-verified-archive-bytes").unwrap();
        let (sha, sz) = db2worm_core::sha256_file(&src_file).unwrap();
        let mut s3_m = m.clone();
        s3_m.archive_sha256 = sha;
        s3_m.archive_size_bytes = sz;
        let ok_s3 = ServerSideShaBackend {
            inner: LocalStorageBackend::new(s3_dir.path().join("bucket")).unwrap(),
            force_wrong_size: false,
        };
        let outcome = upload_backup_atomic(&ok_s3, "DB2WORM", &src_file, &s3_m)
            .await
            .unwrap();
        verify_published_backup(
            &ok_s3,
            &outcome.archive_rel_path,
            None,
            &outcome.manifest_rel_path,
            &s3_m,
            false,
            false,
            true,
            None,
            None,
        )
        .await
        .unwrap();

        let bad_size_s3 = ServerSideShaBackend {
            inner: LocalStorageBackend::new(s3_dir.path().join("bucket")).unwrap(),
            force_wrong_size: true,
        };
        assert!(matches!(
            verify_published_backup(
                &bad_size_s3,
                &outcome.archive_rel_path,
                None,
                &outcome.manifest_rel_path,
                &s3_m,
                false,
                false,
                true,
                None,
                None,
            )
            .await,
            Err(StorageError::RemoteSizeMismatch { .. })
        ));

        // Flat layout (`subfolder_per_database = false`) publishes directly under `<subdir>/<TIER>/` (#115).
        let flat_opts = UploadOptions {
            subfolder_per_database: false,
            ..Default::default()
        };
        let flat_outcome =
            upload_backup_atomic_with_options(&ok_s3, "DB2WORM", &src_file, &s3_m, &flat_opts)
                .await
                .unwrap();
        assert_eq!(
            flat_outcome.archive_rel_path,
            format!("DB2WORM/FULL/{}", s3_m.archive_file_name)
        );
    }

    #[tokio::test]
    async fn part_cleanup_on_write_error_and_reconstruct_filters_kill_mutants() {
        use std::sync::Mutex;

        use crate::RemoteEntry;

        // Direct test of `temp_download_path` with nested dir vs bare filename (kills backend.rs mutants)
        let nested_tmp = crate::backend::temp_download_path(Path::new("nested/dir/dump.7z"));
        assert_eq!(nested_tmp.parent(), Some(Path::new("nested/dir")));
        let bare_tmp = crate::backend::temp_download_path(Path::new("dump.7z"));
        assert_eq!(bare_tmp.parent(), Some(Path::new("")));
        let bare_fname = bare_tmp.file_name().unwrap().to_string_lossy();
        assert!(bare_fname.starts_with(".db2worm_dl_"));
        assert!(bare_fname.ends_with(".tmp"));
        assert!(bare_fname.len() <= 64);

        #[derive(Clone, Copy)]
        enum FailMode {
            ArchiveAlreadyExists,
            ArchiveIo,
            ManifestAlreadyExists,
            ManifestIo,
        }

        struct FaultBackend {
            inner: LocalStorageBackend,
            mode: FailMode,
            deleted: Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for FaultBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
                self.inner.file_size(rel_path).await
            }
            async fn write_bytes(&self, rel_path: &str, data: &[u8]) -> Result<(), StorageError> {
                match self.mode {
                    FailMode::ManifestAlreadyExists => {
                        return Err(StorageError::AlreadyExists(rel_path.to_string()));
                    }
                    FailMode::ManifestIo => {
                        return Err(StorageError::Io(std::io::Error::other("manifest io fail")));
                    }
                    _ => {}
                }
                self.inner.write_bytes(rel_path, data).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_path: &str,
            ) -> Result<u64, StorageError> {
                match self.mode {
                    FailMode::ArchiveAlreadyExists => {
                        return Err(StorageError::AlreadyExists(rel_path.to_string()));
                    }
                    FailMode::ArchiveIo => {
                        return Err(StorageError::Io(std::io::Error::other("archive io fail")));
                    }
                    _ => {}
                }
                self.inner.write_file_from_local(local_path, rel_path).await
            }
            async fn overwrite_existing(
                &self,
                rel_path: &str,
                data: &[u8],
            ) -> Result<(), StorageError> {
                self.inner.overwrite_existing(rel_path, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn rename_no_replace(
                &self,
                from_rel: &str,
                to_rel: &str,
            ) -> Result<(), StorageError> {
                self.inner.rename_no_replace(from_rel, to_rel).await
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.deleted.lock().unwrap().push(rel_path.to_string());
                let _ = self.inner.delete_file(rel_path).await;
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let src = dir.path().join("db.7z");
        std::fs::write(&src, b"payload-bytes").unwrap();
        let (sha, sz) = db2worm_core::sha256_file(&src).unwrap();
        let now = Utc::now();
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "sales".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "sales_full.7z".to_string(),
            archive_size_bytes: sz,
            archive_sha256: sha,
            original_file_name: "sales.bak".to_string(),
            original_size_bytes: sz,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 1024,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };

        for (i, mode) in [
            FailMode::ArchiveAlreadyExists,
            FailMode::ArchiveIo,
            FailMode::ManifestAlreadyExists,
            FailMode::ManifestIo,
        ]
        .into_iter()
        .enumerate()
        {
            let fb = FaultBackend {
                inner: LocalStorageBackend::new(dir.path().join(format!("b_{i}"))).unwrap(),
                mode,
                deleted: Mutex::new(Vec::new()),
            };
            let res = upload_backup_atomic(&fb, "DB2WORM", &src, &m).await;
            assert!(res.is_err());
            let dels = fb.deleted.lock().unwrap().clone();
            match mode {
                FailMode::ArchiveAlreadyExists | FailMode::ManifestAlreadyExists => {
                    assert!(
                        dels.is_empty(),
                        "AlreadyExists must NEVER delete pre-existing .part file: {dels:?}"
                    );
                }
                FailMode::ArchiveIo | FailMode::ManifestIo => {
                    assert_eq!(
                        dels.len(),
                        1,
                        "non-AlreadyExists write error MUST clean up partial .part file"
                    );
                }
            }
        }

        // Recording mock backend for `reconstruct_manifests_in_dir` (kills `|| -> &&`, `> -> ==`, `> -> >=`)
        let valid_json = m.to_pretty_json().unwrap();
        let exact_pad_len = MAX_REMOTE_MANIFEST_BYTES - valid_json.len();
        let exact_boundary_bytes =
            format!("{valid_json}{}", " ".repeat(exact_pad_len)).into_bytes();
        assert_eq!(exact_boundary_bytes.len(), MAX_REMOTE_MANIFEST_BYTES);

        let mut wrong_name_m = m.clone();
        wrong_name_m.archive_file_name = "other_name.7z".to_string();
        let wrong_name_bytes = wrong_name_m.to_pretty_json().unwrap().into_bytes();

        struct ReconstructMock {
            exact_name: String,
            exact_bytes: Vec<u8>,
            wrong_name_bytes: Vec<u8>,
            read_paths: Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl StorageBackend for ReconstructMock {
            async fn ensure_dir(&self, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn write_file_from_local(&self, _: &Path, _: &str) -> Result<u64, StorageError> {
                Ok(0)
            }
            async fn list_dir(&self, _: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                Ok(vec![
                    RemoteEntry {
                        name: "dir_trick.manifest.json".to_string(),
                        is_dir: true,
                        size_bytes: 0,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "sales_full.7z".to_string(),
                        is_dir: false,
                        size_bytes: 128,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "too_big.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: (MAX_REMOTE_MANIFEST_BYTES + 2) as u64,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "unreadable.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: 100,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "bad_utf8.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: 4,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "bad_json.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: 4,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "mismatch.manifest.json".to_string(),
                        is_dir: false,
                        size_bytes: self.wrong_name_bytes.len() as u64,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: self.exact_name.clone(),
                        is_dir: false,
                        size_bytes: MAX_REMOTE_MANIFEST_BYTES as u64,
                        modified_at_utc: None,
                    },
                ])
            }
            async fn file_size(&self, _: &str) -> Result<Option<u64>, StorageError> {
                Ok(None)
            }
            async fn write_bytes(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
                Ok(())
            }
            async fn overwrite_existing(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
                Ok(())
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.read_paths.lock().unwrap().push(rel_path.to_string());
                if rel_path.ends_with("unreadable.manifest.json") {
                    Err(StorageError::Io(std::io::Error::other("read failed")))
                } else if rel_path.ends_with("bad_utf8.manifest.json") {
                    Ok(vec![0xFF, 0xFE, 0xFD, 0xFC])
                } else if rel_path.ends_with("bad_json.manifest.json") {
                    Ok(b"{bad".to_vec())
                } else if rel_path.ends_with("mismatch.manifest.json") {
                    Ok(self.wrong_name_bytes.clone())
                } else if rel_path.ends_with(&self.exact_name) {
                    Ok(self.exact_bytes.clone())
                } else {
                    panic!("unexpected read_bytes call for filtered entry: {rel_path}");
                }
            }
            async fn rename_no_replace(&self, _: &str, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn delete_file(&self, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
        }

        let rm = ReconstructMock {
            exact_name: m.manifest_file_name(),
            exact_bytes: exact_boundary_bytes,
            wrong_name_bytes,
            read_paths: Mutex::new(Vec::new()),
        };
        let found = reconstruct_manifests_in_dir(&rm, "DB2WORM/sales/FULL")
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], m);
        let reads = rm.read_paths.lock().unwrap().clone();
        assert!(
            !reads.iter().any(|p| p.ends_with("dir_trick.manifest.json")
                || p.ends_with("sales_full.7z")
                || p.ends_with("too_big.manifest.json")),
            "filtered dir/non-manifest/oversized entries must never be read: {reads:?}"
        );
    }

    #[tokio::test]
    async fn default_and_local_list_part_files_filter_dirs_and_non_parts() {
        use crate::RemoteEntry;
        // Defense-in-depth inside `cleanup_leftover_parts` even if a custom `list_part_files`
        // implementation returns directories or non-`.part` files (kills `|| -> &&` mutant).
        struct LeakyPartListBackend {
            deleted: std::sync::Mutex<Vec<String>>,
        }
        #[async_trait::async_trait]
        impl StorageBackend for LeakyPartListBackend {
            async fn ensure_dir(&self, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn list_dir(&self, _: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                Ok(Vec::new())
            }
            async fn list_part_files(&self, _: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                Ok(vec![
                    RemoteEntry {
                        name: "dir_trick.part".to_string(),
                        is_dir: true,
                        size_bytes: 0,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "healthy.7z".to_string(),
                        is_dir: false,
                        size_bytes: 1024,
                        modified_at_utc: None,
                    },
                    RemoteEntry {
                        name: "stale.7z.part".to_string(),
                        is_dir: false,
                        size_bytes: 512,
                        modified_at_utc: None,
                    },
                ])
            }
            async fn write_file_from_local(
                &self,
                _: &std::path::Path,
                _: &str,
            ) -> Result<u64, StorageError> {
                Ok(0)
            }
            async fn write_bytes(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
                Ok(())
            }
            async fn read_bytes(&self, _: &str) -> Result<Vec<u8>, StorageError> {
                Ok(Vec::new())
            }
            async fn file_size(&self, _: &str) -> Result<Option<u64>, StorageError> {
                Ok(None)
            }
            async fn rename_no_replace(&self, _: &str, _: &str) -> Result<(), StorageError> {
                Ok(())
            }
            async fn overwrite_existing(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
                Ok(())
            }
            async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
                self.deleted.lock().unwrap().push(rel_path.to_string());
                Ok(())
            }
        }
        let leaky = LeakyPartListBackend {
            deleted: std::sync::Mutex::new(Vec::new()),
        };
        leaky.ensure_dir("d").await.unwrap();
        assert!(leaky.list_dir("d").await.unwrap().is_empty());
        assert_eq!(
            leaky
                .write_file_from_local(std::path::Path::new("x"), "x")
                .await
                .unwrap(),
            0
        );
        leaky.write_bytes("x", b"").await.unwrap();
        assert!(leaky.read_bytes("x").await.unwrap().is_empty());
        assert!(leaky.file_size("x").await.unwrap().is_none());
        leaky.rename_no_replace("a", "b").await.unwrap();
        leaky.overwrite_existing("a", b"").await.unwrap();
        let (cleaned, stuck, _) =
            cleanup_leftover_parts(&leaky, "DB2WORM/db/LOG", Duration::from_secs(0), Utc::now())
                .await
                .unwrap();
        assert_eq!((cleaned, stuck), (1, 0));
        assert_eq!(
            *leaky.deleted.lock().unwrap(),
            vec!["DB2WORM/db/LOG/stale.7z.part".to_string()]
        );

        // Also test LocalStorageBackend::list_part_files override directly.
        let dir = tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path()).unwrap();
        backend
            .ensure_dir("DB2WORM/db/LOG/dir_trick.part")
            .await
            .unwrap();
        backend
            .write_bytes("DB2WORM/db/LOG/healthy.7z", b"ok")
            .await
            .unwrap();
        backend
            .write_bytes("DB2WORM/db/LOG/aborted.7z.part", b"partial")
            .await
            .unwrap();
        let local_parts = backend.list_part_files("DB2WORM/db/LOG").await.unwrap();
        assert_eq!(local_parts.len(), 1);
        assert_eq!(local_parts[0].name, "aborted.7z.part");
        assert_eq!(local_parts[0].size_bytes, 7);
        assert!(
            backend
                .list_part_files("DB2WORM/db/MISSING")
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn attempt_part_file_name_uses_unique_nonce_and_respects_255_byte_limit() {
        let short_a = build_attempt_part_file_name("erp_FULL.7z");
        let short_b = build_attempt_part_file_name("erp_FULL.7z");
        assert!(short_a.starts_with("erp_FULL.7z.") && short_a.ends_with(".part"));
        assert_ne!(short_a, short_b);

        let long_name = format!("{}.7z", "a".repeat(250));
        let long_part = build_attempt_part_file_name(&long_name);
        assert!(long_part.len() <= 255);
        assert!(long_part.starts_with(".db2worm_") && long_part.ends_with(".part"));
    }

    #[tokio::test]
    async fn worm_locked_leftover_part_does_not_block_same_manifest_retry() {
        let dir = tempdir().unwrap();
        let nas = dir.path().join("nas");
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&nas).unwrap();
        std::fs::create_dir_all(&staging).unwrap();

        let archive = staging.join("log_retry.7z");
        std::fs::write(&archive, b"log-segment-bytes").unwrap();
        let (sha, len) = db2worm_core::sha256_file(&archive).unwrap();
        let now = Utc::now();
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "log_retry.7z".to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: "log_retry.trn".to_string(),
            original_size_bytes: len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 1_000_000,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };

        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        backend.ensure_dir("DB2WORM/erp/LOG").await.unwrap();
        // Pre-plant a WORM-locked deterministic `.part` leftover from a prior interrupted attempt (#53).
        backend
            .write_bytes("DB2WORM/erp/LOG/log_retry.7z.part", b"locked-partial")
            .await
            .unwrap();
        let outcome = upload_backup_atomic(&backend, "DB2WORM", &archive, &m)
            .await
            .unwrap();
        assert_eq!(
            backend.file_size(&outcome.archive_rel_path).await.unwrap(),
            Some(len)
        );
    }

    #[tokio::test]
    async fn verify_published_backup_respects_archive_already_verified_flag() {
        let dir = tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path()).unwrap();
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let archive = staging.join("check.7z");
        std::fs::write(&archive, b"expected-archive-bytes").unwrap();
        let (sha, len) = db2worm_core::sha256_file(&archive).unwrap();
        let now = Utc::now();
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "check.7z".to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: "check.bak".to_string(),
            original_size_bytes: len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 1_000_000,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        let archive_rel = "DB2WORM/erp/FULL/check.7z";
        let manifest_rel = "DB2WORM/erp/FULL/check.7z.manifest.json";
        backend.ensure_dir("DB2WORM/erp/FULL").await.unwrap();
        backend
            .write_bytes(archive_rel, b"corrupted-same-len-xxy")
            .await
            .unwrap();
        backend
            .write_bytes(manifest_rel, m.to_pretty_json().unwrap().as_bytes())
            .await
            .unwrap();

        assert!(matches!(
            verify_published_backup(
                &backend,
                archive_rel,
                None,
                manifest_rel,
                &m,
                false,
                false,
                true,
                None,
                None,
            )
            .await,
            Err(StorageError::RemoteChecksumMismatch { .. })
        ));
        verify_published_backup(
            &backend,
            archive_rel,
            None,
            manifest_rel,
            &m,
            true,
            false,
            true,
            None,
            None,
        )
        .await
        .unwrap();
        // Fast size+manifest mode (`verify_remote_archive_sha256 = false`) skips archive SHA-256
        // readback while still enforcing remote size + manifest validity.
        verify_published_backup(
            &backend,
            archive_rel,
            None,
            manifest_rel,
            &m,
            false,
            false,
            false,
            None,
            None,
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn fast_size_and_manifest_mode_skips_sha256_readback_but_enforces_size_and_manifest() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingBackend {
            inner: LocalStorageBackend,
            sha_calls: AtomicUsize,
            corrupt_manifest: bool,
            wrong_final_size: bool,
        }

        #[async_trait]
        impl StorageBackend for CountingBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(&self, l: &Path, r: &str) -> Result<u64, StorageError> {
                self.inner.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                if self.corrupt_manifest && r.contains(".manifest.json") {
                    self.inner.write_bytes(r, b"{corrupt-manifest").await
                } else {
                    self.inner.write_bytes(r, d).await
                }
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn compute_remote_sha256(&self, r: &str) -> Result<(String, u64), StorageError> {
                self.sha_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.compute_remote_sha256(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                if self.wrong_final_size && r.ends_with(".7z") {
                    return Ok(Some(999_999));
                }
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

        let dir = tempdir().unwrap();
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let archive = staging.join("fast.7z");
        std::fs::write(&archive, b"fast-verify-archive-bytes").unwrap();
        let (sha, len) = db2worm_core::sha256_file(&archive).unwrap();
        let now = Utc::now();
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "fast.7z".to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: "fast.bak".to_string(),
            original_size_bytes: len,
            encrypted: true,
            header_encrypted: true,
            compression_level: 1,
            server_free_bytes: 1_000_000,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.17".to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };

        let fast_opts = UploadOptions {
            verify_remote_content: true,
            verify_remote_archive_sha256: false,
            ..UploadOptions::default()
        };

        // 1. Healthy upload skips `compute_remote_sha256` completely while verifying size + manifest.
        let ok_backend = CountingBackend {
            inner: LocalStorageBackend::new(dir.path().join("nas_ok")).unwrap(),
            sha_calls: AtomicUsize::new(0),
            corrupt_manifest: false,
            wrong_final_size: false,
        };
        upload_backup_atomic_with_options(&ok_backend, "DB2WORM", &archive, &m, &fast_opts)
            .await
            .unwrap();
        assert_eq!(ok_backend.sha_calls.load(Ordering::SeqCst), 0);

        // 2. Final remote archive size mismatch STILL fails with RemoteSizeMismatch!
        let bad_size_backend = CountingBackend {
            inner: LocalStorageBackend::new(dir.path().join("nas_bad_size")).unwrap(),
            sha_calls: AtomicUsize::new(0),
            corrupt_manifest: false,
            wrong_final_size: true,
        };
        assert!(matches!(
            upload_backup_atomic_with_options(
                &bad_size_backend,
                "DB2WORM",
                &archive,
                &m,
                &fast_opts
            )
            .await,
            Err(StorageError::RemoteSizeMismatch { .. })
        ));
        assert_eq!(bad_size_backend.sha_calls.load(Ordering::SeqCst), 0);

        // 3. Corrupt remote manifest STILL fails with RemoteManifestInvalid!
        let bad_manifest_backend = CountingBackend {
            inner: LocalStorageBackend::new(dir.path().join("nas_bad_manifest")).unwrap(),
            sha_calls: AtomicUsize::new(0),
            corrupt_manifest: true,
            wrong_final_size: false,
        };
        assert!(matches!(
            upload_backup_atomic_with_options(
                &bad_manifest_backend,
                "DB2WORM",
                &archive,
                &m,
                &fast_opts
            )
            .await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));
        assert_eq!(bad_manifest_backend.sha_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn cleanup_skips_in_use_parts_and_temp_download_path_is_fixed_length() {
        struct InUseDeleteBackend {
            inner: LocalStorageBackend,
        }

        #[async_trait]
        impl StorageBackend for InUseDeleteBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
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
            async fn read_file_to_local(&self, r: &str, l: &Path) -> Result<u64, StorageError> {
                self.inner.read_file_to_local(r, l).await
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
                Err(StorageError::InUse {
                    path: r.to_string(),
                    detail: "STATUS_SHARING_VIOLATION".to_string(),
                })
            }
            async fn close(&self) -> Result<(), StorageError> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let inner = LocalStorageBackend::new(dir.path()).unwrap();
        inner.ensure_dir("DB2WORM/db/FULL").await.unwrap();
        inner
            .write_bytes("DB2WORM/db/FULL/a.7z.part", b"active")
            .await
            .unwrap();
        let backend = InUseDeleteBackend { inner };
        let res = cleanup_leftover_parts(
            &backend,
            "DB2WORM/db/FULL",
            Duration::from_secs(0),
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .expect("InUse part must be skipped, not fail cleanup");
        assert_eq!(res, (0, 0, 0));

        let long_name = format!("{}.7z", "a".repeat(230));
        let tmp = crate::backend::temp_download_path(&dir.path().join(long_name));
        let tmp_fname = tmp.file_name().unwrap().to_string_lossy();
        assert!(tmp_fname.starts_with(".db2worm_dl_"));
        assert!(tmp_fname.ends_with(".tmp"));
        assert!(tmp_fname.len() <= 64);
    }

    #[tokio::test]
    async fn v2_recovery_sidecar_upload_pair_ordering_corruption_and_idempotent_retry() {
        use db2worm_core::{
            ArchiveCodec, MANIFEST_SCHEMA_VERSION_V2, RecoveryProtectionStatus,
            RecoverySidecarFormat, RecoverySidecarMetadata,
        };
        use std::sync::Mutex as StdMutex;

        struct RecordingDirectPutBackend {
            inner: LocalStorageBackend,
            writes: StdMutex<Vec<String>>,
            corrupt_sidecar_sha: bool,
        }

        #[async_trait]
        impl StorageBackend for RecordingDirectPutBackend {
            fn supports_atomic_direct_put(&self) -> bool {
                true
            }
            fn supports_server_side_sha256(&self) -> bool {
                !self.corrupt_sidecar_sha
            }
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                self.inner.list_dir(d).await
            }
            async fn write_file_from_local(&self, l: &Path, r: &str) -> Result<u64, StorageError> {
                self.writes.lock().unwrap().push(r.to_string());
                self.inner.write_file_from_local(l, r).await
            }
            async fn write_file_from_local_checked(
                &self,
                l: &Path,
                r: &str,
                _expected_sha256: Option<&str>,
            ) -> Result<u64, StorageError> {
                self.writes.lock().unwrap().push(r.to_string());
                self.inner.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.writes.lock().unwrap().push(r.to_string());
                self.inner.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(r).await
            }
            async fn compute_remote_sha256(&self, r: &str) -> Result<(String, u64), StorageError> {
                if self.corrupt_sidecar_sha && r.ends_with(".lzf") {
                    return Ok(("0".repeat(64), 16));
                }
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

        let dir = tempdir().unwrap();
        let staging = dir.path().join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        let archive = staging.join("orders.7z");
        let sidecar = staging.join("orders.7z.lzf");
        std::fs::write(&archive, b"encrypted-7z-archive-bytes").unwrap();
        std::fs::write(&sidecar, b"LZRF01-parity-bytes-1234").unwrap();
        let (arch_sha, arch_len) = db2worm_core::sha256_file(&archive).unwrap();
        let (sc_sha, sc_len) = db2worm_core::sha256_file(&sidecar).unwrap();
        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            backup_id: BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "orders.7z".to_string(),
            archive_size_bytes: arch_len,
            archive_sha256: arch_sha.clone(),
            original_file_name: "orders.bak".to_string(),
            original_size_bytes: 1024,
            encrypted: true,
            header_encrypted: true,
            compression_level: 1,
            server_free_bytes: 1_000_000,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.17".to_string(),
            source_id: None,
            archive_codec: Some(ArchiveCodec::SevenZip),
            original_sha256: Some("b".repeat(64)),
            recovery_sidecar: Some(RecoverySidecarMetadata {
                file_name: "orders.7z.lzf".to_string(),
                size_bytes: sc_len,
                sha256: sc_sha.clone(),
                format: RecoverySidecarFormat::Lzrf01,
                parity_k: 32,
                tool_version: "0.5.0".to_string(),
                tool_sha256: None,
                status: RecoveryProtectionStatus::Verified,
            }),
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };

        // 1. Missing local_recovery_sidecar_path fails fast BEFORE uploading archive.
        let nas1 = LocalStorageBackend::new(dir.path().join("nas1")).unwrap();
        assert!(matches!(
            upload_backup_atomic_with_options(
                &nas1,
                "DB2WORM",
                &archive,
                &manifest,
                &UploadOptions::default(),
            )
            .await,
            Err(StorageError::NotFound(_))
        ));
        assert!(
            nas1.file_size("DB2WORM/erp/FULL/orders.7z")
                .await
                .unwrap()
                .is_none()
        );

        // 2. Full SMB/local pair upload publishes archive, sidecar, and manifest atomically.
        let opts = UploadOptions {
            local_recovery_sidecar_path: Some(sidecar.clone()),
            ..UploadOptions::default()
        };
        let outcome =
            upload_backup_atomic_with_options(&nas1, "DB2WORM", &archive, &manifest, &opts)
                .await
                .unwrap();
        assert_eq!(
            outcome.recovery_sidecar_rel_path.as_deref(),
            Some("DB2WORM/erp/FULL/orders.7z.lzf")
        );
        assert_eq!(
            nas1.file_size("DB2WORM/erp/FULL/orders.7z.lzf")
                .await
                .unwrap(),
            Some(sc_len)
        );

        // 3. Direct-put (S3) uploads strictly in order: archive -> sidecar -> manifest!
        let direct = RecordingDirectPutBackend {
            inner: LocalStorageBackend::new(dir.path().join("nas_s3")).unwrap(),
            writes: StdMutex::new(Vec::new()),
            corrupt_sidecar_sha: false,
        };
        let direct_out =
            upload_backup_atomic_with_options(&direct, "DB2WORM", &archive, &manifest, &opts)
                .await
                .unwrap();
        assert_eq!(
            direct_out.recovery_sidecar_rel_path.as_deref(),
            Some("DB2WORM/erp/FULL/orders.7z.lzf")
        );
        let order = direct.writes.lock().unwrap().clone();
        assert_eq!(
            order,
            vec![
                "DB2WORM/erp/FULL/orders.7z",
                "DB2WORM/erp/FULL/orders.7z.lzf",
                "DB2WORM/erp/FULL/orders.7z.manifest.json",
            ]
        );

        // 4. Corrupted remote sidecar SHA-256 fails verify_published_backup cleanly.
        let corrupt_direct = RecordingDirectPutBackend {
            inner: LocalStorageBackend::new(dir.path().join("nas_corrupt")).unwrap(),
            writes: StdMutex::new(Vec::new()),
            corrupt_sidecar_sha: true,
        };
        assert!(matches!(
            upload_backup_atomic_with_options(
                &corrupt_direct,
                "DB2WORM",
                &archive,
                &manifest,
                &opts
            )
            .await,
            Err(StorageError::RemoteChecksumMismatch { .. })
        ));

        // 5. WORM idempotent pair retry (`allow_idempotent_retry = true`): archive already exists
        //    without manifest -> retry verifies existing archive SHA-256 and finishes pair + manifest!
        let retry_opts = UploadOptions {
            allow_idempotent_retry: true,
            ..opts.clone()
        };
        let nas_retry = LocalStorageBackend::new(dir.path().join("nas_retry")).unwrap();
        nas_retry.ensure_dir("DB2WORM/erp/FULL").await.unwrap();
        nas_retry
            .write_file_from_local(&archive, "DB2WORM/erp/FULL/orders.7z")
            .await
            .unwrap();
        // Fresh non-retry upload (`allow_idempotent_retry = false`) must fail closed on pre-existing archive.
        assert!(matches!(
            upload_backup_atomic_with_options(&nas_retry, "DB2WORM", &archive, &manifest, &opts)
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        let retry_out = upload_backup_atomic_with_options(
            &nas_retry,
            "DB2WORM",
            &archive,
            &manifest,
            &retry_opts,
        )
        .await
        .unwrap();
        assert_eq!(
            retry_out.recovery_sidecar_rel_path.as_deref(),
            Some("DB2WORM/erp/FULL/orders.7z.lzf")
        );
        assert!(
            nas_retry
                .file_size("DB2WORM/erp/FULL/orders.7z.manifest.json")
                .await
                .unwrap()
                .is_some()
        );

        // 6. Full post-manifest idempotent retry succeeds when archive+sidecar+manifest already exist
        //    and match, rejects non-retry duplicates, and rejects conflicting BackupId or corrupt sidecar!
        assert!(matches!(
            upload_backup_atomic_with_options(&nas_retry, "DB2WORM", &archive, &manifest, &opts)
                .await,
            Err(StorageError::AlreadyExists(_))
        ));
        let post_manifest_out = upload_backup_atomic_with_options(
            &nas_retry,
            "DB2WORM",
            &archive,
            &manifest,
            &retry_opts,
        )
        .await
        .unwrap();
        assert_eq!(
            post_manifest_out.manifest_rel_path,
            "DB2WORM/erp/FULL/orders.7z.manifest.json"
        );
        assert_eq!(
            post_manifest_out.recovery_sidecar_rel_path.as_deref(),
            Some("DB2WORM/erp/FULL/orders.7z.lzf")
        );

        let mut conflicting = manifest.clone();
        conflicting.backup_id = BackupId::new();
        assert!(matches!(
            upload_backup_atomic_with_options(
                &nas_retry,
                "DB2WORM",
                &archive,
                &conflicting,
                &retry_opts
            )
            .await,
            Err(StorageError::AlreadyExists(_))
        ));

        // Corrupt existing remote sidecar on post-manifest retry -> MUST fail checksum check!
        let bad_sc_file = dir.path().join("bad_sc.lzf");
        std::fs::write(&bad_sc_file, vec![0xEEu8; sc_len as usize]).unwrap();
        let nas_post_bad = LocalStorageBackend::new(dir.path().join("nas_post_bad")).unwrap();
        upload_backup_atomic_with_options(&nas_post_bad, "DB2WORM", &archive, &manifest, &opts)
            .await
            .unwrap();
        std::fs::copy(
            &bad_sc_file,
            dir.path()
                .join("nas_post_bad/DB2WORM/erp/FULL/orders.7z.lzf"),
        )
        .unwrap();
        assert!(matches!(
            upload_backup_atomic_with_options(
                &nas_post_bad,
                "DB2WORM",
                &archive,
                &manifest,
                &retry_opts
            )
            .await,
            Err(StorageError::RemoteChecksumMismatch { .. })
        ));

        // 7. S3-style server-side-SHA backend MUST still hash pre-existing objects on pair retry!
        let s3_retry_dir = dir.path().join("nas_s3_stale");
        let s3_retry = RecordingDirectPutBackend {
            inner: LocalStorageBackend::new(&s3_retry_dir).unwrap(),
            writes: StdMutex::new(Vec::new()),
            corrupt_sidecar_sha: false,
        };
        s3_retry.ensure_dir("DB2WORM/erp/FULL").await.unwrap();
        // Pre-populate same-size CORRUPTED archive on S3 without manifest -> MUST reject!
        std::fs::write(
            s3_retry_dir.join("DB2WORM/erp/FULL/orders.7z"),
            vec![0xABu8; arch_len as usize],
        )
        .unwrap();
        assert!(matches!(
            upload_backup_atomic_with_options(
                &s3_retry,
                "DB2WORM",
                &archive,
                &manifest,
                &retry_opts
            )
            .await,
            Err(StorageError::RemoteChecksumMismatch { .. })
        ));
        // Wrong-size pre-existing archive on pair retry -> RemoteSizeMismatch!
        std::fs::write(s3_retry_dir.join("DB2WORM/erp/FULL/orders.7z"), b"short").unwrap();
        assert!(matches!(
            upload_backup_atomic_with_options(
                &s3_retry,
                "DB2WORM",
                &archive,
                &manifest,
                &retry_opts
            )
            .await,
            Err(StorageError::RemoteSizeMismatch { .. })
        ));

        // 8. Non-S3 fast-verify mode (`verify_remote_archive_sha256 = false`) verifies remote
        //    sidecar size without full SHA-256 readback, while `true` rejects corrupted sidecar.
        assert!(
            verify_published_backup(
                &nas_post_bad,
                "DB2WORM/erp/FULL/orders.7z",
                Some("DB2WORM/erp/FULL/orders.7z.lzf"),
                "DB2WORM/erp/FULL/orders.7z.manifest.json",
                &manifest,
                true,
                false,
                false,
                None,
                None,
            )
            .await
            .is_ok()
        );
        assert!(matches!(
            verify_published_backup(
                &nas_post_bad,
                "DB2WORM/erp/FULL/orders.7z",
                Some("DB2WORM/erp/FULL/orders.7z.lzf"),
                "DB2WORM/erp/FULL/orders.7z.manifest.json",
                &manifest,
                true,
                false,
                true,
                None,
                None,
            )
            .await,
            Err(StorageError::RemoteChecksumMismatch { .. })
        ));

        // 9. Edge-case error paths in read_remote_manifest_checked, verify_existing_remote_object,
        //    verify_published_backup (missing sidecar path, size mismatch, manifest identity mismatch),
        //    and post-manifest retry with corrupt remote manifest or no sidecar.
        let edge_dir = dir.path().join("nas_edges");
        let nas_edge = LocalStorageBackend::new(&edge_dir).unwrap();
        nas_edge.ensure_dir("DB2WORM/erp/FULL").await.unwrap();
        std::fs::write(
            edge_dir.join("DB2WORM/erp/FULL/non_utf8.manifest.json"),
            [0xFFu8, 0xFE, 0x00, 0x80],
        )
        .unwrap();
        assert!(matches!(
            read_remote_manifest_checked(&nas_edge, "DB2WORM/erp/FULL/non_utf8.manifest.json")
                .await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));
        std::fs::write(
            edge_dir.join("DB2WORM/erp/FULL/bad_json.manifest.json"),
            b"{not-json",
        )
        .unwrap();
        assert!(matches!(
            read_remote_manifest_checked(&nas_edge, "DB2WORM/erp/FULL/bad_json.manifest.json")
                .await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));
        assert!(matches!(
            verify_existing_remote_object(&nas_edge, "DB2WORM/erp/FULL/missing.7z", 10, &arch_sha)
                .await,
            Err(StorageError::NotFound(_))
        ));

        assert!(matches!(
            verify_published_backup(
                &nas_post_bad,
                "DB2WORM/erp/FULL/orders.7z",
                None,
                "DB2WORM/erp/FULL/orders.7z.manifest.json",
                &manifest,
                true,
                false,
                false,
                None,
                None,
            )
            .await,
            Err(StorageError::NotFound(_))
        ));
        std::fs::write(
            dir.path()
                .join("nas_post_bad/DB2WORM/erp/FULL/orders.7z.lzf"),
            b"short",
        )
        .unwrap();
        assert!(matches!(
            verify_published_backup(
                &nas_post_bad,
                "DB2WORM/erp/FULL/orders.7z",
                Some("DB2WORM/erp/FULL/orders.7z.lzf"),
                "DB2WORM/erp/FULL/orders.7z.manifest.json",
                &manifest,
                true,
                false,
                false,
                None,
                None,
            )
            .await,
            Err(StorageError::RemoteSizeMismatch { .. })
        ));
        assert!(matches!(
            verify_published_backup(
                &nas_retry,
                "DB2WORM/erp/FULL/orders.7z",
                Some("DB2WORM/erp/FULL/orders.7z.lzf"),
                "DB2WORM/erp/FULL/orders.7z.manifest.json",
                &conflicting,
                true,
                true,
                false,
                None,
                None,
            )
            .await,
            Err(StorageError::RemoteManifestInvalid { .. })
        ));

        // Corrupt remote manifest on post-manifest retry -> AlreadyExists
        std::fs::write(
            edge_dir.join("DB2WORM/erp/FULL/orders.7z.manifest.json"),
            b"{corrupt",
        )
        .unwrap();
        assert!(matches!(
            upload_backup_atomic_with_options(
                &nas_edge,
                "DB2WORM",
                &archive,
                &manifest,
                &retry_opts,
            )
            .await,
            Err(StorageError::AlreadyExists(_))
        ));

        // Post-manifest idempotent retry without recovery_sidecar succeeds cleanly
        let mut m_plain = manifest.clone();
        m_plain.schema_version = db2worm_core::MANIFEST_SCHEMA_VERSION;
        m_plain.archive_codec = None;
        m_plain.original_sha256 = None;
        m_plain.recovery_sidecar = None;
        let nas_plain = LocalStorageBackend::new(dir.path().join("nas_plain_retry")).unwrap();
        let plain_opts = UploadOptions::default();
        upload_backup_atomic_with_options(&nas_plain, "DB2WORM", &archive, &m_plain, &plain_opts)
            .await
            .unwrap();
        let plain_retry = upload_backup_atomic_with_options(
            &nas_plain,
            "DB2WORM",
            &archive,
            &m_plain,
            &UploadOptions {
                allow_idempotent_retry: true,
                ..UploadOptions::default()
            },
        )
        .await
        .unwrap();
        assert!(plain_retry.recovery_sidecar_rel_path.is_none());
    }

    #[tokio::test]
    async fn upload_outcome_separates_upload_and_remote_verify_durations() {
        struct DelayedTimingBackend {
            inner: LocalStorageBackend,
            write_delay: Duration,
            verify_delay: Duration,
        }

        #[async_trait::async_trait]
        impl StorageBackend for DelayedTimingBackend {
            async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
                self.inner.ensure_dir(rel_dir).await
            }
            async fn list_dir(
                &self,
                rel_dir: &str,
            ) -> Result<Vec<crate::backend::RemoteEntry>, StorageError> {
                self.inner.list_dir(rel_dir).await
            }
            async fn write_file_from_local(
                &self,
                local_path: &Path,
                rel_dest: &str,
            ) -> Result<u64, StorageError> {
                tokio::time::sleep(self.write_delay).await;
                self.inner.write_file_from_local(local_path, rel_dest).await
            }
            async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
                self.inner.write_bytes(rel_dest, data).await
            }
            async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
                self.inner.read_bytes(rel_path).await
            }
            async fn compute_remote_sha256(
                &self,
                rel_path: &str,
            ) -> Result<(String, u64), StorageError> {
                tokio::time::sleep(self.verify_delay).await;
                self.inner.compute_remote_sha256(rel_path).await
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

        let dir = tempdir().unwrap();
        let archive = dir.path().join("timing.7z");
        std::fs::write(&archive, b"archive-timing-payload").unwrap();
        let (sha, size) = db2worm_core::sha256_file(&archive).unwrap();

        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "timing.7z".to_string(),
            archive_size_bytes: size,
            archive_sha256: sha,
            original_file_name: "timing.bak".to_string(),
            original_size_bytes: size,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.25".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };

        let backend_full = DelayedTimingBackend {
            inner: LocalStorageBackend::new(dir.path().join("nas_full")).unwrap(),
            write_delay: Duration::from_millis(20),
            verify_delay: Duration::from_millis(25),
        };
        let out_full = upload_backup_atomic_with_options(
            &backend_full,
            "DB2WORM",
            &archive,
            &manifest,
            &UploadOptions::default(),
        )
        .await
        .unwrap();
        assert!(
            out_full.upload_elapsed_ms >= 10,
            "expected upload_elapsed_ms >= 10, got {}",
            out_full.upload_elapsed_ms
        );
        assert!(
            out_full.verify_elapsed_ms >= 15,
            "expected verify_elapsed_ms >= 15, got {}",
            out_full.verify_elapsed_ms
        );

        let backend_fast = DelayedTimingBackend {
            inner: LocalStorageBackend::new(dir.path().join("nas_fast")).unwrap(),
            write_delay: Duration::from_millis(20),
            verify_delay: Duration::from_millis(25),
        };
        let fast_opts = UploadOptions {
            verify_remote_archive_sha256: false,
            ..UploadOptions::default()
        };
        let out_fast = upload_backup_atomic_with_options(
            &backend_fast,
            "DB2WORM",
            &archive,
            &manifest,
            &fast_opts,
        )
        .await
        .unwrap();
        assert!(out_fast.upload_elapsed_ms >= 10);
        assert!(
            out_fast.verify_elapsed_ms < 20,
            "size-only verification must not pay SHA-256 readback delay, got {}ms",
            out_fast.verify_elapsed_ms
        );
    }
}
