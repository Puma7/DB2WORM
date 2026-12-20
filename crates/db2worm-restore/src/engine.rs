use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Utc};
use db2worm_archiver::{ArchiveProgressHooks, ArchiverError, SevenZipArchiver};
use db2worm_core::{
    BackupId, BackupKind, BackupManifest, DatabaseEngine, MANIFEST_FILE_SUFFIX, MsSqlLogicalFile,
    PgGlobalsStatus, SecretString, check_available_space, is_internal_storage_dir,
    sanitize_identifier, sha256_file_with_cancel,
};
use db2worm_db_mssql::{
    BackupHeaderInfo, BestReachablePlan, RestorePlan, build_relocate_dest_path, quote_ident,
    quote_literal, resolve_best_reachable_chain, resolve_restore_chain,
};
use db2worm_storage::{StorageBackend, join_rel, normalize_rel_path};
use thiserror::Error;
use tokio::sync::Notify;
use tracing::{info, warn};

/// Maximum allowed `.manifest.json` size (4 MiB) to guard against OOM on corrupt/rogue files (#105).
const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum RestoreError {
    #[error(
        "Target restore database name '{0}' must end with '_RestoreTest' unless --allow-overwrite is passed"
    )]
    UnsafeTargetName(String),

    #[error("Invalid target database name or unsafe path '{0}'")]
    InvalidTargetName(String),

    #[error("No manifests found for database '{0}'")]
    NoManifestsFound(String),

    #[error("Archive SHA-256 verification failed for '{0}'")]
    ChecksumMismatch(String),

    #[error("Extracted native file '{file}' size mismatch: expected {expected} B, got {actual} B")]
    ExtractedSizeMismatch {
        file: String,
        expected: u64,
        actual: u64,
    },

    #[error("MS SQL chain error: {0}")]
    MsSql(#[from] db2worm_db_mssql::MsSqlError),

    #[error("Storage error: {0}")]
    Storage(#[from] db2worm_storage::StorageError),

    #[error("Archiver error: {0}")]
    Archiver(#[from] db2worm_archiver::ArchiverError),

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("Restore operation cancelled by operator before database commit")]
    Cancelled,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Callback reporting active child process PID (`Some(pid)` while running, `None` when stopped).
pub type RestorePidCallback<'a> = &'a (dyn Fn(Option<u32>) + Send + Sync);

/// Callback reporting live restore stage phase (`downloading`, `verifying`, `extracting`) and detail.
pub type RestorePhaseCallback<'a> = &'a (dyn Fn(&str, Option<String>) + Send + Sync);

/// Optional live observability & pre-commit cancellation hooks for restore download, hashing,
/// and 7-Zip extraction stages (before any SQL `RESTORE DATABASE` / `pg_restore` begins).
#[derive(Default)]
pub struct RestoreStageHooks<'a> {
    pub cancel_flag: Option<Arc<AtomicBool>>,
    pub cancel_notify: Option<Arc<Notify>>,
    pub on_pid: Option<RestorePidCallback<'a>>,
    pub on_phase: Option<RestorePhaseCallback<'a>>,
}

impl RestoreStageHooks<'_> {
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    pub async fn wait_cancelled(&self) {
        if let (Some(flag), Some(notify)) = (&self.cancel_flag, &self.cancel_notify) {
            loop {
                let notified = notify.notified();
                if flag.load(Ordering::Acquire) {
                    return;
                }
                notified.await;
                if flag.load(Ordering::Acquire) {
                    return;
                }
            }
        } else if let Some(flag) = &self.cancel_flag {
            loop {
                if flag.load(Ordering::Acquire) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        } else {
            std::future::pending::<()>().await;
        }
    }

    fn report_phase(&self, phase: &str, detail: Option<String>) {
        if let Some(cb) = self.on_phase {
            cb(phase, detail);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestDiagnostic {
    pub rel_path: String,
    pub reason: String,
    /// `true` when the diagnostic represents a transient/fatal storage I/O error (`list_dir` or
    /// `read_bytes_capped` failure) rather than a malformed, ghost, or duplicate manifest file (#63).
    pub is_storage_error: bool,
}

#[derive(Debug, Clone)]
pub struct ReconstructedDbTimeline {
    pub database_name: String,
    pub engine: DatabaseEngine,
    pub source_id: Option<String>,
    pub manifests: Vec<BackupManifest>,
    /// Exact remote directory (relative to storage root) where each manifest & archive was found,
    /// supporting flat `<root>/FULL|DIFF|LOG` (`subfolder_per_database = false`) and custom folders (#115).
    pub manifest_dirs: HashMap<BackupId, String>,
    /// Latest manifest upload timestamp (distinct from actual recoverable point, #9).
    pub latest_uploaded_utc: Option<DateTime<Utc>>,
    /// Latest actually recoverable timestamp validated via chain/base anchor (`None` for LOG-only, #9, #66).
    pub recoverable_until_utc: Option<DateTime<Utc>>,
    /// Non-`None` when an LSN gap limits recovery before the newest uploaded backup (#66).
    pub chain_limitation: Option<String>,
    /// PostgreSQL cluster globals status from the newest dump manifest (#72).
    pub latest_pg_globals_status: Option<PgGlobalsStatus>,
}

/// Returns `true` when `manifest` represents an unarchived, unencrypted raw native backup file
/// (`ArchiveFormat::None` -> `.bak`/`.trn`/`.dump`, #115).
#[must_use]
pub fn is_raw_unarchived_manifest(manifest: &BackupManifest) -> bool {
    if manifest.encrypted || manifest.header_encrypted || manifest.compression_level != 0 {
        return false;
    }
    let ext = Path::new(&manifest.archive_file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("bak" | "trn" | "dump"))
}

#[derive(Debug, Clone)]
pub struct ReconstructionReport {
    pub timelines: Vec<ReconstructedDbTimeline>,
    pub diagnostics: Vec<ManifestDiagnostic>,
}

/// Final SQL Server recovery state for generated restore scripts (#96).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MsSqlRecoveryClause {
    #[default]
    Recovery,
    NoRecovery,
    Standby {
        undo_file_path: String,
    },
}

#[derive(Debug, Clone)]
pub struct MsSqlRestoreScriptOptions<'a> {
    pub allow_overwrite: bool,
    pub stop_at_utc: Option<DateTime<Utc>>,
    /// Source SQL Server local timezone offset in minutes from UTC (`DATEPART(TZOFFSET, SYSDATETIMEOFFSET())`, #41).
    pub server_utc_offset_minutes: Option<i32>,
    /// Logical files captured via `RESTORE FILELISTONLY` for emitting `WITH MOVE` clauses (#41).
    pub logical_files: &'a [MsSqlLogicalFile],
    /// Optional per-step logical file lists (parallel to `steps`). When provided, `MOVE` clauses
    /// are emitted on each file's introducing step (FULL, DIFF, or LOG) rather than placing
    /// post-FULL files on the first FULL statement.
    pub per_step_logical_files: &'a [Vec<MsSqlLogicalFile>],
    /// Target directory on SQL Server host for relocated `.mdf`/`.ldf` files (defaults to `C:\SQLRestore`).
    pub relocate_data_dir: Option<&'a str>,
    /// Final recovery state (`RECOVERY`, `NORECOVERY`, or `STANDBY = N'...'`, #96).
    pub recovery_clause: MsSqlRecoveryClause,
    /// Emit `CHECKSUM` on `RESTORE` statements (`true` by default; set `false` for backups taken
    /// with `checksum = false` to avoid SQL Server Msg 3187, #122).
    pub use_checksum: bool,
    /// When `true` (used for dedicated standby preview scripts where `overwrite_existing = false`
    /// means "restore only if target DB does not exist yet"), allow non-`_RestoreTest` names without
    /// emitting `WITH REPLACE` (#113).
    pub skip_restore_test_suffix_guard: bool,
}

impl Default for MsSqlRestoreScriptOptions<'_> {
    fn default() -> Self {
        Self {
            allow_overwrite: false,
            stop_at_utc: None,
            server_utc_offset_minutes: None,
            logical_files: &[],
            per_step_logical_files: &[],
            relocate_data_dir: None,
            recovery_clause: MsSqlRecoveryClause::Recovery,
            use_checksum: true,
            skip_restore_test_suffix_guard: false,
        }
    }
}

/// Scans a NAS backup root without SQLite and rebuilds all database timelines fault-tolerantly,
/// supporting BOTH `<root>/<db>/FULL|DIFF|LOG` AND flat `<root>/FULL|DIFF|LOG` layouts (#115),
/// returning per-manifest diagnostics alongside healthy timelines (#9, #11, #14, #15, #66, #72).
pub async fn reconstruct_all_timelines_with_diagnostics(
    backend: &dyn StorageBackend,
    base_subdir: &str,
) -> Result<ReconstructionReport, RestoreError> {
    let root = normalize_rel_path(base_subdir)?;
    let entries = backend.list_dir(&root).await?;
    let mut diagnostics = Vec::new();
    // Group strictly by `(engine, source_id || database_name)` so normalized folder collisions
    // such as `Sales.EU` and `Sales EU` never collapse into one timeline (#14)!
    type GroupedTimelineBucket = (Vec<BackupManifest>, HashMap<BackupId, String>);
    let mut grouped: BTreeMap<(&'static str, String), GroupedTimelineBucket> = BTreeMap::new();

    // Collect candidate tier directories: scan BOTH flat `<root>/FULL|DIFF|LOG` AND nested
    // `<root>/<db>/FULL|DIFF|LOG` so databases literally named `FULL`, `DIFF`, or `LOG` are found (#63).
    let mut tier_dirs: Vec<String> = Vec::new();
    for entry in entries {
        if !entry.is_dir || is_internal_storage_dir(&entry.name) {
            continue;
        }
        if matches!(entry.name.as_str(), "FULL" | "DIFF" | "LOG") {
            tier_dirs.push(join_rel(&root, &entry.name));
        }
        let db_dir = join_rel(&root, &entry.name);
        for tier in ["FULL", "DIFF", "LOG"] {
            tier_dirs.push(join_rel(&db_dir, tier));
        }
    }

    let mut seen_backup_ids: std::collections::HashSet<BackupId> = std::collections::HashSet::new();
    for tier_dir in tier_dirs {
        let tier_entries = match backend.list_dir(&tier_dir).await {
            Ok(e) => e,
            Err(db2worm_storage::StorageError::NotFound(_)) => continue,
            Err(err) => {
                diagnostics.push(ManifestDiagnostic {
                    rel_path: tier_dir,
                    reason: err.to_string(),
                    is_storage_error: true,
                });
                continue;
            }
        };
        let existing_archives: HashMap<&str, u64> = tier_entries
            .iter()
            .filter(|e| !e.is_dir && !e.name.ends_with(MANIFEST_FILE_SUFFIX))
            .map(|e| (e.name.as_str(), e.size_bytes))
            .collect();
        for file in &tier_entries {
            if file.is_dir || !file.name.ends_with(MANIFEST_FILE_SUFFIX) {
                continue;
            }
            let rel = join_rel(&tier_dir, &file.name);
            if file.size_bytes > MAX_MANIFEST_BYTES as u64 {
                warn!(path = %rel, bytes = file.size_bytes, "Skipping oversized backup manifest during reconstruction (#105)");
                diagnostics.push(ManifestDiagnostic {
                    rel_path: rel,
                    reason: format!(
                        "manifest exceeds {} MiB safety limit ({} B)",
                        MAX_MANIFEST_BYTES / (1024 * 1024),
                        file.size_bytes
                    ),
                    is_storage_error: false,
                });
                continue;
            }
            match backend.read_bytes_capped(&rel, MAX_MANIFEST_BYTES).await {
                Ok(raw) => match String::from_utf8(raw) {
                    Ok(text) => match BackupManifest::from_json(&text) {
                        Ok(parsed) => {
                            if file.name != parsed.manifest_file_name() {
                                diagnostics.push(ManifestDiagnostic {
                                    rel_path: rel,
                                    reason: format!(
                                        "manifest filename mismatch: expected '{}', found '{}'",
                                        parsed.manifest_file_name(),
                                        file.name
                                    ),
                                    is_storage_error: false,
                                });
                                continue;
                            }
                            if existing_archives
                                .get(parsed.archive_file_name.as_str())
                                .copied()
                                != Some(parsed.archive_size_bytes)
                            {
                                diagnostics.push(ManifestDiagnostic {
                                    rel_path: rel,
                                    reason: format!(
                                        "missing or size-mismatched sibling archive '{}'",
                                        parsed.archive_file_name
                                    ),
                                    is_storage_error: false,
                                });
                                continue;
                            }
                            if !seen_backup_ids.insert(parsed.backup_id) {
                                diagnostics.push(ManifestDiagnostic {
                                    rel_path: rel,
                                    reason: format!("duplicate backup_id '{}'", parsed.backup_id),
                                    is_storage_error: false,
                                });
                                continue;
                            }
                            let engine_key = match parsed.engine {
                                DatabaseEngine::MsSql => "MsSql",
                                DatabaseEngine::PostgreSql => "PostgreSql",
                            };
                            let raw_identity = parsed
                                .source_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(&parsed.database_name);
                            let identity = match parsed.engine {
                                DatabaseEngine::MsSql => raw_identity.to_ascii_lowercase(),
                                DatabaseEngine::PostgreSql => raw_identity.to_string(),
                            };
                            let entry = grouped.entry((engine_key, identity)).or_default();
                            entry.1.insert(parsed.backup_id, tier_dir.clone());
                            entry.0.push(parsed);
                        }
                        Err(err) => {
                            warn!(path = %rel, error = %err, "Skipping malformed backup manifest during reconstruction");
                            diagnostics.push(ManifestDiagnostic {
                                rel_path: rel,
                                reason: err.to_string(),
                                is_storage_error: false,
                            });
                        }
                    },
                    Err(err) => {
                        warn!(path = %rel, error = %err, "Skipping non-UTF-8 backup manifest during reconstruction");
                        diagnostics.push(ManifestDiagnostic {
                            rel_path: rel,
                            reason: format!("non-UTF-8 manifest content: {err}"),
                            is_storage_error: false,
                        });
                    }
                },
                Err(err) => {
                    warn!(path = %rel, error = %err, "Failed reading backup manifest during reconstruction");
                    diagnostics.push(ManifestDiagnostic {
                        rel_path: rel,
                        reason: err.to_string(),
                        is_storage_error: true,
                    });
                }
            }
        }
    }

    let mut timelines = Vec::new();
    for (_, (mut manifests, manifest_dirs)) in grouped {
        if manifests.is_empty() {
            continue;
        }
        manifests.sort_by_key(|m| m.created_at_utc);
        let db_name = manifests[0].database_name.clone();
        let engine = manifests[0].engine;
        let source_id = manifests.iter().find_map(|m| m.source_id.clone());
        let latest_uploaded_utc = manifests.iter().map(|m| m.created_at_utc).max();

        // Compute honest recoverable point using chain/anchor rules (never raw max timestamp, #9)!
        let (recoverable_until_utc, chain_limitation, latest_pg_globals_status) = match engine {
            DatabaseEngine::MsSql => {
                match build_mssql_best_reachable_from_manifests(&manifests, None) {
                    Ok(best) => (Some(best.plan.covered_until_utc), best.limitation, None),
                    Err(_) => (
                        None,
                        Some("No intact FULL backup anchor found".to_string()),
                        None,
                    ),
                }
            }
            DatabaseEngine::PostgreSql => match select_latest_postgres_manifest(&manifests, None) {
                Ok(m) => (Some(m.created_at_utc), None, m.pg_globals_status.clone()),
                Err(_) => (
                    None,
                    Some("No PostgreSQL FULL dump found".to_string()),
                    None,
                ),
            },
        };

        timelines.push(ReconstructedDbTimeline {
            database_name: db_name,
            engine,
            source_id,
            manifests,
            manifest_dirs,
            latest_uploaded_utc,
            recoverable_until_utc,
            chain_limitation,
            latest_pg_globals_status,
        });
    }

    timelines.sort_by(|a, b| {
        a.database_name
            .cmp(&b.database_name)
            .then_with(|| a.source_id.cmp(&b.source_id))
    });

    Ok(ReconstructionReport {
        timelines,
        diagnostics,
    })
}

/// Fault-tolerant convenience wrapper returning all valid reconstructed database timelines (#15).
pub async fn reconstruct_all_timelines(
    backend: &dyn StorageBackend,
    base_subdir: &str,
) -> Result<Vec<ReconstructedDbTimeline>, RestoreError> {
    Ok(
        reconstruct_all_timelines_with_diagnostics(backend, base_subdir)
            .await?
            .timelines,
    )
}

/// Decodes SQL Server LSN headers strictly with fallible parsing (never silently converts `"bad"` to `0`, #12)
/// and uses native `backup_start_utc`/`backup_finish_utc` boundaries when present (#22).
pub fn manifests_to_mssql_headers(
    manifests: &[BackupManifest],
) -> Result<Vec<BackupHeaderInfo>, RestoreError> {
    let mut headers = Vec::new();
    for m in manifests {
        if m.engine != DatabaseEngine::MsSql {
            continue;
        }
        let Some(lsn) = &m.mssql_lsn else {
            continue;
        };
        let (Ok(first_lsn), Ok(last_lsn), Ok(checkpoint_lsn), Ok(database_backup_lsn)) = (
            lsn.first_lsn.parse::<u128>(),
            lsn.last_lsn.parse::<u128>(),
            lsn.checkpoint_lsn.parse::<u128>(),
            lsn.database_backup_lsn.parse::<u128>(),
        ) else {
            warn!(
                archive = %m.archive_file_name,
                "Skipping manifest with malformed non-numeric MS SQL LSN metadata"
            );
            continue;
        };
        headers.push(BackupHeaderInfo {
            file_path: m.archive_file_name.clone(),
            database_name: m.database_name.clone(),
            backup_kind: m.backup_kind,
            is_copy_only: m.is_copy_only,
            is_damaged: lsn.is_damaged,
            first_lsn,
            last_lsn,
            checkpoint_lsn,
            database_backup_lsn,
            backup_set_guid: lsn.backup_set_guid.clone(),
            differential_base_guid: lsn.differential_base_guid.clone(),
            recovery_fork_id: lsn.recovery_fork_id.clone(),
            backup_start_utc: lsn.backup_start_utc.unwrap_or(m.created_at_utc),
            backup_finish_utc: lsn.backup_finish_utc.unwrap_or(m.created_at_utc),
            server_utc_offset_minutes: lsn.server_utc_offset_minutes,
            logical_files: lsn.logical_files.clone(),
            has_backup_checksums: lsn.has_backup_checksums,
        });
    }
    Ok(headers)
}

/// Builds a strict SQL Server restore plan directly from NAS manifests.
pub fn build_mssql_plan_from_manifests(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<RestorePlan, RestoreError> {
    let headers = manifests_to_mssql_headers(manifests)?;
    Ok(resolve_restore_chain(&headers, target_utc)?)
}

/// Builds the best reachable SQL Server restore plan (even if a later LSN gap exists, #66).
pub fn build_mssql_best_reachable_from_manifests(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<BestReachablePlan, RestoreError> {
    let headers = manifests_to_mssql_headers(manifests)?;
    Ok(resolve_best_reachable_chain(&headers, target_utc)?)
}

/// Estimates required free disk bytes for extracting `selected` archives when each archive is
/// deleted immediately after extraction: `sum(original_size_bytes) + max(archive_size_bytes)` (#65).
#[must_use]
pub fn estimate_required_extract_bytes(selected: &[&BackupManifest]) -> u64 {
    let total_extracted: u64 = selected.iter().fold(0u64, |acc, m| {
        acc.saturating_add(m.original_size_bytes.max(m.archive_size_bytes))
    });
    let max_archive = selected
        .iter()
        .map(|m| m.archive_size_bytes)
        .max()
        .unwrap_or(0);
    total_extracted.saturating_add(max_archive)
}

/// Downloads required `.7z`/`.zip`/raw archives via bounded streaming, verifies SHA-256, checks disk space up front (#65),
/// extracts each step into its own isolated per-backup directory (`step_000_<id>` — never clobbering
/// identical inner `<db>_LOG.trn` filenames, #6), bypasses 7-Zip for `ArchiveFormat::None` raw native files (#115),
/// verifies extracted file size (#54), and deletes each temporary archive immediately after extraction (#54, #65).
pub async fn stage_and_decrypt_chain(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifests: &[BackupManifest],
    plan: &RestorePlan,
    archiver: &SevenZipArchiver,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<Vec<(BackupKind, String)>, RestoreError> {
    stage_and_decrypt_chain_with_options(
        backend,
        base_subdir,
        manifests,
        None,
        plan,
        Some(archiver),
        password,
        extract_dir,
    )
    .await
}

/// Extended variant supporting optional 7-Zip (for `ArchiveFormat::None` raw `.bak`/`.trn` chains)
/// and discovered `manifest_dirs` (for flat `<root>/FULL|DIFF|LOG` layouts, #115).
#[allow(clippy::too_many_arguments)]
pub async fn stage_and_decrypt_chain_with_options(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifests: &[BackupManifest],
    manifest_dirs: Option<&HashMap<BackupId, String>>,
    plan: &RestorePlan,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<Vec<(BackupKind, String)>, RestoreError> {
    stage_and_decrypt_chain_with_hooks(
        backend,
        base_subdir,
        manifests,
        manifest_dirs,
        plan,
        archiver,
        password,
        extract_dir,
        &RestoreStageHooks::default(),
    )
    .await
}

/// Same as [`stage_and_decrypt_chain_with_options`], supporting pre-commit cooperative
/// cancellation, live download/verify/extract phase updates, and child PID tracking with
/// guaranteed RAII cleanup of partial downloads and extracted files.
#[allow(clippy::too_many_arguments)]
pub async fn stage_and_decrypt_chain_with_hooks(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifests: &[BackupManifest],
    manifest_dirs: Option<&HashMap<BackupId, String>>,
    plan: &RestorePlan,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    extract_dir: &Path,
    hooks: &RestoreStageHooks<'_>,
) -> Result<Vec<(BackupKind, String)>, RestoreError> {
    if hooks.is_cancelled() {
        return Err(RestoreError::Cancelled);
    }
    if plan.steps.is_empty() {
        return Err(RestoreError::NoManifestsFound(plan.database_name.clone()));
    }

    let by_archive: HashMap<&str, &BackupManifest> = manifests
        .iter()
        .map(|m| (m.archive_file_name.as_str(), m))
        .collect();
    let mut ordered_manifests = Vec::with_capacity(plan.steps.len());
    for step in &plan.steps {
        let manifest = by_archive
            .get(step.file_path.as_str())
            .copied()
            .ok_or_else(|| RestoreError::NoManifestsFound(step.file_path.clone()))?;
        ordered_manifests.push(manifest);
    }

    // Check disk space BEFORE downloading the first archive (#65).
    std::fs::create_dir_all(extract_dir)?;
    restrict_dir_permissions(extract_dir);
    let required_bytes = estimate_required_extract_bytes(&ordered_manifests);
    check_available_space(extract_dir, required_bytes)?;

    let mut cleanup_guard = RestoreCleanupGuard::default();
    let archive_tmp = extract_dir.join("_archives");
    create_dir_tracked(&archive_tmp, &mut cleanup_guard)?;
    restrict_dir_permissions(&archive_tmp);

    let root = normalize_rel_path(base_subdir)?;
    let db_dir = join_rel(&root, &sanitize_identifier(&plan.database_name));
    let total_steps = ordered_manifests.len();
    let mut extracted_files = Vec::with_capacity(total_steps);

    for (idx, manifest) in ordered_manifests.iter().enumerate() {
        if hooks.is_cancelled() {
            return Err(RestoreError::Cancelled);
        }
        let tier_dir = manifest_dirs
            .and_then(|map| map.get(&manifest.backup_id))
            .cloned()
            .unwrap_or_else(|| join_rel(&db_dir, manifest.backup_kind.as_str()));
        let rel = join_rel(&tier_dir, &manifest.archive_file_name);
        let local_archive = archive_tmp.join(&manifest.archive_file_name);
        hooks.report_phase(
            "downloading",
            Some(format!(
                "{} ({}/{})",
                manifest.archive_file_name,
                idx + 1,
                total_steps
            )),
        );
        let dl_res = tokio::select! {
            biased;
            () = hooks.wait_cancelled() => {
                let _ = std::fs::remove_file(&local_archive);
                return Err(RestoreError::Cancelled);
            }
            res = backend.read_file_to_local(&rel, &local_archive) => res,
        };
        dl_res?;
        if hooks.is_cancelled() {
            let _ = std::fs::remove_file(&local_archive);
            return Err(RestoreError::Cancelled);
        }

        hooks.report_phase(
            "verifying",
            Some(format!(
                "{} ({}/{})",
                manifest.archive_file_name,
                idx + 1,
                total_steps
            )),
        );
        let hash_path = local_archive.clone();
        let expected_sha = manifest.archive_sha256.clone();
        let cancel_flag = hooks.cancel_flag.clone();
        let hash_opt = tokio::task::spawn_blocking(move || {
            sha256_file_with_cancel(&hash_path, cancel_flag.as_deref())
        })
        .await
        .map_err(|e| RestoreError::Io(std::io::Error::other(e.to_string())))??;
        let Some((actual_sha, _)) = hash_opt else {
            let _ = std::fs::remove_file(&local_archive);
            return Err(RestoreError::Cancelled);
        };
        if !actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
            let _ = std::fs::remove_file(&local_archive);
            return Err(RestoreError::ChecksumMismatch(
                manifest.archive_file_name.clone(),
            ));
        }

        // Dedicated directory per backup ID so sequential `<db>_LOG.trn` files never overwrite each other (#6)!
        let step_dir = extract_dir.join(format!("step_{idx:03}_{}", manifest.backup_id));
        create_dir_tracked(&step_dir, &mut cleanup_guard)?;
        restrict_dir_permissions(&step_dir);

        let native_file = step_dir.join(&manifest.original_file_name);
        if is_raw_unarchived_manifest(manifest) {
            // Raw unarchived native backup (`ArchiveFormat::None`): move verified file directly (#115).
            std::fs::rename(&local_archive, &native_file)?;
        } else {
            let arch = archiver.ok_or_else(|| {
                let _ = std::fs::remove_file(&local_archive);
                RestoreError::Archiver(ArchiverError::BinaryNotFound)
            })?;
            let step_archiver = scoped_archiver_for_manifest(arch, manifest, 0)?;
            hooks.report_phase(
                "extracting",
                Some(format!(
                    "{} ({}/{})",
                    manifest.original_file_name,
                    idx + 1,
                    total_steps
                )),
            );
            let arch_hooks = ArchiveProgressHooks {
                cancel_flag: hooks.cancel_flag.clone(),
                cancel_notify: hooks.cancel_notify.clone(),
                on_pid: hooks.on_pid,
                on_phase: None,
                disk_floor: None,
            };
            let extract_res = step_archiver
                .extract_archive_with_hooks(&local_archive, &step_dir, password, &arch_hooks)
                .await;
            // Always delete temporary downloaded archive immediately to bound disk usage (#54, #65).
            let _ = std::fs::remove_file(&local_archive);
            match extract_res {
                Ok(_) => {}
                Err(ArchiverError::Cancelled) => return Err(RestoreError::Cancelled),
                Err(err) => return Err(RestoreError::Archiver(err)),
            }
        }
        if hooks.is_cancelled() {
            return Err(RestoreError::Cancelled);
        }

        let actual_size = std::fs::metadata(&native_file)?.len();
        if actual_size != manifest.original_size_bytes {
            return Err(RestoreError::ExtractedSizeMismatch {
                file: native_file.display().to_string(),
                expected: manifest.original_size_bytes,
                actual: actual_size,
            });
        }

        let native_path = native_file.to_string_lossy().into_owned();
        info!(file = %native_path, kind = manifest.backup_kind.as_str(), "Verified and staged backup step");
        extracted_files.push((manifest.backup_kind, native_path));
    }

    if hooks.is_cancelled() {
        return Err(RestoreError::Cancelled);
    }
    cleanup_guard.disarm();
    let _ = std::fs::remove_dir(&archive_tmp);
    Ok(extracted_files)
}

#[derive(Default)]
struct RestoreCleanupGuard {
    paths: Vec<std::path::PathBuf>,
    armed: bool,
}

impl RestoreCleanupGuard {
    fn track(&mut self, path: std::path::PathBuf) {
        self.armed = true;
        self.paths.push(path);
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

/// Atomically creates `dir` and registers it with `guard` ONLY if this invocation created it,
/// so a failed retry into an existing output directory never deletes a previously verified restore kit.
fn create_dir_tracked(dir: &Path, guard: &mut RestoreCleanupGuard) -> Result<(), RestoreError> {
    match std::fs::create_dir(dir) {
        Ok(()) => {
            guard.track(dir.to_path_buf());
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(err) => Err(RestoreError::Io(err)),
    }
}

impl Drop for RestoreCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            for p in &self.paths {
                if std::fs::remove_dir_all(p).is_err() {
                    #[cfg(windows)]
                    for _ in 0..4 {
                        std::thread::sleep(Duration::from_millis(150));
                        if std::fs::remove_dir_all(p).is_ok() {
                            break;
                        }
                    }
                }
            }
        }
    }
}

/// Bounds 7-Zip's per-archive extraction limit to `manifest.original_size_bytes + slack_bytes`
/// (never exceeding the caller's configured cap) so a rogue small LOG archive cannot expand to
/// the entire chain's disk budget before failing post-extract size checks.
fn scoped_archiver_for_manifest(
    arch: &SevenZipArchiver,
    manifest: &BackupManifest,
    slack_bytes: u64,
) -> Result<SevenZipArchiver, RestoreError> {
    if manifest.original_size_bytes == 0 {
        return Err(RestoreError::Core(
            db2worm_core::CoreError::InvalidManifest(
                "original_size_bytes must be greater than zero".to_string(),
            ),
        ));
    }
    let per_archive_cap = manifest.original_size_bytes.saturating_add(slack_bytes);
    let mut cfg = arch.config().clone();
    cfg.max_extract_bytes = Some(
        cfg.max_extract_bytes
            .map_or(per_archive_cap, |existing| existing.min(per_archive_cap)),
    );
    Ok(SevenZipArchiver::new(cfg)?)
}

/// Generates a clean, ready-to-run T-SQL Point-in-Time restore & verification script (`CHECKSUM`, `NORECOVERY`, `STOPAT`, `DBCC CHECKDB`).
pub fn generate_mssql_restore_script(
    target_db_name: &str,
    allow_overwrite: bool,
    steps: &[(BackupKind, String)],
    stop_at_utc: Option<DateTime<Utc>>,
) -> Result<String, RestoreError> {
    generate_mssql_restore_script_with_options(
        target_db_name,
        steps,
        &MsSqlRestoreScriptOptions {
            allow_overwrite,
            stop_at_utc,
            ..Default::default()
        },
    )
}

/// Generates a production-grade T-SQL restore script with `WITH MOVE` relocation, optional `REPLACE`,
/// SQL Server local-timezone `STOPAT` conversion, and `sqlcmd`-safe quoting (#21, #41, #48).
pub fn generate_mssql_restore_script_with_options(
    target_db_name: &str,
    steps: &[(BackupKind, String)],
    opts: &MsSqlRestoreScriptOptions<'_>,
) -> Result<String, RestoreError> {
    if steps.is_empty() {
        return Err(RestoreError::NoManifestsFound(target_db_name.to_string()));
    }
    if !opts.allow_overwrite
        && !opts.skip_restore_test_suffix_guard
        && !target_db_name.ends_with("_RestoreTest")
    {
        return Err(RestoreError::UnsafeTargetName(target_db_name.to_string()));
    }

    let q_target = quote_ident(target_db_name)?;
    let mut sql = String::new();
    sql.push_str("-- Generated by DB2WORM portable disaster-recovery tool\n");
    sql.push_str("USE [master];\n");
    sql.push_str("SET NOCOUNT ON;\n");
    sql.push_str("SET XACT_ABORT ON;\n\n");

    let emit_move_clauses = !opts.allow_overwrite || opts.relocate_data_dir.is_some();
    let relocate_root = match opts.relocate_data_dir {
        Some(raw) if raw.starts_with('/') && raw.trim_end_matches('/').is_empty() => "/",
        Some(raw) => raw.trim_end_matches(['\\', '/']),
        None => r"C:\SQLRestore",
    };

    // Convert UTC target into source SQL Server's local timezone for `STOPAT` (#41).
    let stop_at_local_str: Option<String> = opts.stop_at_utc.map(|utc_ts| {
        let offset_mins = opts.server_utc_offset_minutes.unwrap_or(0);
        let local_iso = FixedOffset::east_opt(offset_mins.saturating_mul(60))
            .map(|off| {
                utc_ts
                    .with_timezone(&off)
                    .format("%Y-%m-%dT%H:%M:%S")
                    .to_string()
            })
            .unwrap_or_else(|| utc_ts.format("%Y-%m-%dT%H:%M:%S").to_string());
        sql.push_str(&format!(
            "-- Target PITR: {} UTC -> SQL Server local STOPAT '{}' (offset {:+} min)\n",
            utc_ts.to_rfc3339(),
            local_iso,
            offset_mins
        ));
        local_iso
    });

    let use_per_step_files = opts.per_step_logical_files.len() == steps.len();
    let full_has_logical = if use_per_step_files {
        !opts.per_step_logical_files[0].is_empty()
    } else {
        !opts.logical_files.is_empty()
    };
    let effective_emit_move_clauses = emit_move_clauses && full_has_logical;
    if !full_has_logical && !opts.allow_overwrite {
        sql.push_str("-- NOTE: Legacy manifest lacks RESTORE FILELISTONLY metadata; run `RESTORE FILELISTONLY` and add WITH MOVE if restoring side-by-side.\n");
    }

    let mut known_logical: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut saw_primary_data = false;
    let mut next_file_idx: usize = 0;

    let checksum_clause = if opts.use_checksum { ", CHECKSUM" } else { "" };
    for (idx, (kind, path)) in steps.iter().enumerate() {
        let q_path = quote_literal(path)?;
        let step_files: &[MsSqlLogicalFile] = if use_per_step_files {
            &opts.per_step_logical_files[idx]
        } else if idx == 0 {
            opts.logical_files
        } else {
            &[]
        };
        let mut step_move_clauses: Vec<String> = Vec::new();
        if effective_emit_move_clauses {
            for lf in step_files {
                if known_logical.insert(lf.logical_name.to_ascii_lowercase()) {
                    let dest_phys = build_relocate_dest_path(
                        target_db_name,
                        next_file_idx,
                        lf,
                        relocate_root,
                        relocate_root,
                        &mut saw_primary_data,
                    );
                    next_file_idx += 1;
                    step_move_clauses.push(format!(
                        "MOVE {} TO {}",
                        quote_literal(&lf.logical_name)?,
                        quote_literal(&dest_phys)?
                    ));
                }
            }
        }
        let move_suffix = if step_move_clauses.is_empty() {
            String::new()
        } else {
            format!(", {}", step_move_clauses.join(", "))
        };
        match kind {
            BackupKind::Full => {
                let mut clauses = vec!["NORECOVERY".to_string()];
                if opts.use_checksum {
                    clauses.push("CHECKSUM".to_string());
                }
                clauses.push("STATS = 10".to_string());
                if opts.allow_overwrite {
                    clauses.push("REPLACE".to_string());
                }
                clauses.extend(step_move_clauses);
                sql.push_str(&format!(
                    "RESTORE DATABASE {q_target} FROM DISK = {q_path} WITH {};\n",
                    clauses.join(", ")
                ));
            }
            BackupKind::Diff => {
                sql.push_str(&format!(
                    "RESTORE DATABASE {q_target} FROM DISK = {q_path} WITH NORECOVERY{checksum_clause}, STATS = 10{move_suffix};\n"
                ));
            }
            BackupKind::Log => {
                if let Some(ref iso) = stop_at_local_str {
                    sql.push_str(&format!(
                        "RESTORE LOG {q_target} FROM DISK = {q_path} WITH NORECOVERY{checksum_clause}{move_suffix}, STOPAT = '{iso}';\n"
                    ));
                } else {
                    sql.push_str(&format!(
                        "RESTORE LOG {q_target} FROM DISK = {q_path} WITH NORECOVERY{checksum_clause}{move_suffix};\n"
                    ));
                }
            }
        }
    }

    match &opts.recovery_clause {
        MsSqlRecoveryClause::Recovery => {
            sql.push_str(&format!("\nRESTORE DATABASE {q_target} WITH RECOVERY;\n"));
            sql.push_str(&format!(
                "DBCC CHECKDB ({}) WITH NO_INFOMSGS, ALL_ERRORMSGS;\n",
                quote_literal(target_db_name)?
            ));
        }
        MsSqlRecoveryClause::NoRecovery => {
            // Do NOT emit a redundant `WITH NORECOVERY` or `DBCC CHECKDB` (Msg 927 on RESTORING DBs, #96).
            sql.push_str(
                "\n-- Database intentionally left in RESTORING (NORECOVERY) state for continuous DIFF/LOG log shipping (#96).\n",
            );
        }
        MsSqlRecoveryClause::Standby { undo_file_path } => {
            let q_undo = quote_literal(undo_file_path)?;
            sql.push_str(&format!(
                "\nRESTORE DATABASE {q_target} WITH STANDBY = {q_undo};\n"
            ));
            sql.push_str(&format!(
                "DBCC CHECKDB ({}) WITH NO_INFOMSGS, ALL_ERRORMSGS;\n",
                quote_literal(target_db_name)?
            ));
        }
    }

    Ok(sql)
}

/// Selects the latest PostgreSQL FULL backup snapshot manifest on or before `target_utc` (if specified).
pub fn select_latest_postgres_manifest(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<&BackupManifest, RestoreError> {
    manifests
        .iter()
        .filter(|m| {
            m.engine == DatabaseEngine::PostgreSql
                && m.backup_kind == BackupKind::Full
                && target_utc.is_none_or(|t| m.created_at_utc <= t)
        })
        .max_by_key(|m| m.created_at_utc)
        .ok_or_else(|| RestoreError::NoManifestsFound("postgresql".to_string()))
}

/// Downloads a PostgreSQL `.7z`/`.zip`/raw dump via streaming, checks disk space up front (#65), verifies SHA-256,
/// extracts into a clean per-backup directory (or stages directly for `ArchiveFormat::None`, #115), removes the
/// temporary archive, and returns `(dump_file_path, optional_globals_sql_path)`.
pub async fn stage_and_decrypt_postgres_dump(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifest: &BackupManifest,
    archiver: &SevenZipArchiver,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<(String, Option<String>), RestoreError> {
    stage_and_decrypt_postgres_dump_with_options(
        backend,
        base_subdir,
        manifest,
        None,
        Some(archiver),
        password,
        extract_dir,
    )
    .await
}

/// Extended PostgreSQL staging helper supporting optional 7-Zip (`ArchiveFormat::None` raw `.dump`)
/// and discovered `manifest_dirs` (flat `<root>/FULL` layout, #115).
#[allow(clippy::too_many_arguments)]
pub async fn stage_and_decrypt_postgres_dump_with_options(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifest: &BackupManifest,
    manifest_dirs: Option<&HashMap<BackupId, String>>,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    extract_dir: &Path,
) -> Result<(String, Option<String>), RestoreError> {
    stage_and_decrypt_postgres_dump_with_hooks(
        backend,
        base_subdir,
        manifest,
        manifest_dirs,
        archiver,
        password,
        extract_dir,
        &RestoreStageHooks::default(),
    )
    .await
}

/// Same as [`stage_and_decrypt_postgres_dump_with_options`], supporting pre-commit cooperative
/// cancellation, live download/verify/extract phase updates, and child PID tracking with
/// guaranteed RAII cleanup of partial downloads and extracted files.
#[allow(clippy::too_many_arguments)]
pub async fn stage_and_decrypt_postgres_dump_with_hooks(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifest: &BackupManifest,
    manifest_dirs: Option<&HashMap<BackupId, String>>,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    extract_dir: &Path,
    hooks: &RestoreStageHooks<'_>,
) -> Result<(String, Option<String>), RestoreError> {
    if hooks.is_cancelled() {
        return Err(RestoreError::Cancelled);
    }
    std::fs::create_dir_all(extract_dir)?;
    restrict_dir_permissions(extract_dir);
    let required_bytes = estimate_required_extract_bytes(&[manifest]);
    check_available_space(extract_dir, required_bytes)?;

    let mut cleanup_guard = RestoreCleanupGuard::default();
    let archive_tmp = extract_dir.join("_archives");
    create_dir_tracked(&archive_tmp, &mut cleanup_guard)?;
    restrict_dir_permissions(&archive_tmp);

    let root = normalize_rel_path(base_subdir)?;
    let safe_db = sanitize_identifier(&manifest.database_name);
    let tier_dir = manifest_dirs
        .and_then(|map| map.get(&manifest.backup_id))
        .cloned()
        .unwrap_or_else(|| join_rel(&join_rel(&root, &safe_db), manifest.backup_kind.as_str()));
    let rel = join_rel(&tier_dir, &manifest.archive_file_name);

    let local_archive = archive_tmp.join(&manifest.archive_file_name);
    hooks.report_phase("downloading", Some(manifest.archive_file_name.clone()));
    let dl_res = tokio::select! {
        biased;
        () = hooks.wait_cancelled() => {
            let _ = std::fs::remove_file(&local_archive);
            return Err(RestoreError::Cancelled);
        }
        res = backend.read_file_to_local(&rel, &local_archive) => res,
    };
    dl_res?;
    if hooks.is_cancelled() {
        let _ = std::fs::remove_file(&local_archive);
        return Err(RestoreError::Cancelled);
    }

    hooks.report_phase("verifying", Some(manifest.archive_file_name.clone()));
    let hash_path = local_archive.clone();
    let expected_sha = manifest.archive_sha256.clone();
    let cancel_flag = hooks.cancel_flag.clone();
    let hash_opt = tokio::task::spawn_blocking(move || {
        sha256_file_with_cancel(&hash_path, cancel_flag.as_deref())
    })
    .await
    .map_err(|e| RestoreError::Io(std::io::Error::other(e.to_string())))??;
    let Some((actual_sha, _)) = hash_opt else {
        let _ = std::fs::remove_file(&local_archive);
        return Err(RestoreError::Cancelled);
    };
    if !actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
        let _ = std::fs::remove_file(&local_archive);
        return Err(RestoreError::ChecksumMismatch(
            manifest.archive_file_name.clone(),
        ));
    }

    // Isolated per-backup extraction dir prevents picking up a stale `globals.sql` from an earlier run (#54).
    let step_dir = extract_dir.join(format!("pg_{}", manifest.backup_id));
    create_dir_tracked(&step_dir, &mut cleanup_guard)?;
    restrict_dir_permissions(&step_dir);

    let dump_file = step_dir.join(&manifest.original_file_name);
    if is_raw_unarchived_manifest(manifest) {
        std::fs::rename(&local_archive, &dump_file)?;
        let _ = std::fs::remove_dir(&archive_tmp);
    } else {
        let arch = archiver.ok_or_else(|| {
            let _ = std::fs::remove_file(&local_archive);
            RestoreError::Archiver(ArchiverError::BinaryNotFound)
        })?;
        // Allow up to 64 MiB slack for optional sibling `<db>_globals.sql` inside PG archives.
        let step_archiver = scoped_archiver_for_manifest(arch, manifest, 64 * 1024 * 1024)?;
        hooks.report_phase("extracting", Some(manifest.original_file_name.clone()));
        let arch_hooks = ArchiveProgressHooks {
            cancel_flag: hooks.cancel_flag.clone(),
            cancel_notify: hooks.cancel_notify.clone(),
            on_pid: hooks.on_pid,
            on_phase: None,
            disk_floor: None,
        };
        let extract_res = step_archiver
            .extract_archive_with_hooks(&local_archive, &step_dir, password, &arch_hooks)
            .await;
        let _ = std::fs::remove_file(&local_archive);
        let _ = std::fs::remove_dir(&archive_tmp);
        match extract_res {
            Ok(_) => {}
            Err(ArchiverError::Cancelled) => return Err(RestoreError::Cancelled),
            Err(err) => return Err(RestoreError::Archiver(err)),
        }
    }
    if hooks.is_cancelled() {
        return Err(RestoreError::Cancelled);
    }

    let actual_size = std::fs::metadata(&dump_file)?.len();
    if actual_size != manifest.original_size_bytes {
        return Err(RestoreError::ExtractedSizeMismatch {
            file: dump_file.display().to_string(),
            expected: manifest.original_size_bytes,
            actual: actual_size,
        });
    }

    cleanup_guard.disarm();
    let dump_path = dump_file.to_string_lossy().into_owned();
    let globals_candidate = step_dir.join(format!("{safe_db}_globals.sql"));
    let globals_path = globals_candidate
        .is_file()
        .then(|| globals_candidate.to_string_lossy().into_owned());

    info!(file = %dump_path, has_globals = globals_path.is_some(), "Verified and staged PostgreSQL backup");
    Ok((dump_path, globals_path))
}

/// Validates a PostgreSQL restore target DB name (rejects leading `-`, control chars, unsafe chars, #48).
fn validate_pg_target_db(
    target_db_name: &str,
    allow_overwrite: bool,
    skip_restore_test_suffix_guard: bool,
) -> Result<(), RestoreError> {
    if target_db_name.is_empty()
        || target_db_name.starts_with('-')
        || !target_db_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(RestoreError::InvalidTargetName(target_db_name.to_string()));
    }
    if !allow_overwrite
        && !skip_restore_test_suffix_guard
        && !target_db_name.ends_with("_RestoreTest")
    {
        return Err(RestoreError::UnsafeTargetName(target_db_name.to_string()));
    }
    Ok(())
}

/// Generates a safe, POSIX-quoted PostgreSQL restore script (`pg_restore --file /dev/null` data-block
/// verification, fail-fast `createdb` without `|| true`, `--exit-on-error`, and `--` terminators, #38, #48, #54).
pub fn generate_postgres_restore_script(
    target_db_name: &str,
    allow_overwrite: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    generate_postgres_restore_script_with_options(
        target_db_name,
        allow_overwrite,
        false,
        dump_path,
        globals_path,
    )
}

/// Extended PostgreSQL restore script generator allowing non-`_RestoreTest` standby target previews
/// without emitting `dropdb` when `allow_overwrite = false` (#113).
pub fn generate_postgres_restore_script_with_options(
    target_db_name: &str,
    allow_overwrite: bool,
    skip_restore_test_suffix_guard: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    validate_pg_target_db(
        target_db_name,
        allow_overwrite,
        skip_restore_test_suffix_guard,
    )?;
    let q_db = shell_quote_safe(target_db_name)?;
    let q_dump = shell_quote_safe(dump_path)?;

    let mut script = String::new();
    script.push_str("#!/usr/bin/env bash\n");
    script.push_str(
        "# Generated by DB2WORM portable disaster-recovery tool (PostgreSQL logical snapshot)\n",
    );
    script.push_str("set -euo pipefail\n\n");
    script.push_str(&format!("pg_restore --file /dev/null -- {q_dump}\n"));
    if let Some(globals) = globals_path {
        let q_globals = shell_quote_safe(globals)?;
        script.push_str(&format!(
            "# Restore cluster roles & tablespaces (optional on existing cluster):\n# psql -v ON_ERROR_STOP=1 --file {q_globals}\n"
        ));
    }
    if allow_overwrite {
        script.push_str(
            "# Note: on PostgreSQL 13+, add --force if active client sessions block dropdb.\n",
        );
        script.push_str(&format!("dropdb --if-exists -- {q_db}\n"));
    }
    // Fail fast if target DB already exists or `createdb` fails (never `|| true`, #38).
    script.push_str(&format!("createdb -- {q_db}\n"));
    script.push_str(&format!(
        "pg_restore --exit-on-error --no-owner --no-privileges --dbname {q_db} -- {q_dump}\n"
    ));
    Ok(script)
}

/// Generates a Windows PowerShell (`.ps1`) PostgreSQL restore script matching the POSIX script's safety guarantees (#38).
pub fn generate_postgres_restore_powershell_script(
    target_db_name: &str,
    allow_overwrite: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    generate_postgres_restore_powershell_script_with_options(
        target_db_name,
        allow_overwrite,
        false,
        dump_path,
        globals_path,
    )
}

/// Extended PowerShell PostgreSQL restore script generator allowing non-`_RestoreTest` renamed targets
/// (such as `<db>_Recovered`) without emitting `dropdb.exe` when `allow_overwrite = false`.
pub fn generate_postgres_restore_powershell_script_with_options(
    target_db_name: &str,
    allow_overwrite: bool,
    skip_restore_test_suffix_guard: bool,
    dump_path: &str,
    globals_path: Option<&str>,
) -> Result<String, RestoreError> {
    validate_pg_target_db(
        target_db_name,
        allow_overwrite,
        skip_restore_test_suffix_guard,
    )?;
    let q_db = ps_quote_safe(target_db_name)?;
    let q_dump = ps_quote_safe(dump_path)?;

    let mut script = String::new();
    script.push_str(
        "# Generated by DB2WORM portable disaster-recovery tool (PostgreSQL logical snapshot)\n",
    );
    script.push_str("$ErrorActionPreference = 'Stop'\n\n");
    script.push_str(&format!(
        "pg_restore.exe --file NUL -- {q_dump}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    if let Some(globals) = globals_path {
        let q_globals = ps_quote_safe(globals)?;
        script.push_str(&format!(
            "# Optional cluster roles & tablespaces:\n# psql.exe -v ON_ERROR_STOP=1 --file {q_globals}\n"
        ));
    }
    if allow_overwrite {
        script.push_str(
            "# Note: on PostgreSQL 13+, add --force if active client sessions block dropdb.exe.\n",
        );
        script.push_str(&format!(
            "dropdb.exe --if-exists -- {q_db}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
        ));
    }
    script.push_str(&format!(
        "createdb.exe -- {q_db}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    script.push_str(&format!(
        "pg_restore.exe --exit-on-error --no-owner --no-privileges --dbname {q_db} -- {q_dump}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    Ok(script)
}

fn shell_quote_safe(raw: &str) -> Result<String, RestoreError> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(RestoreError::InvalidTargetName(raw.to_string()));
    }
    Ok(format!("'{}'", raw.replace('\'', "'\"'\"'")))
}

fn ps_quote_safe(raw: &str) -> Result<String, RestoreError> {
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(RestoreError::InvalidTargetName(raw.to_string()));
    }
    // PowerShell treats U+2018..=U+201B as closing single-quote delimiters equivalent to ASCII `'`;
    // double all five quote characters so crafted filenames cannot break out of single-quoted args (#58).
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('\'');
    for ch in raw.chars() {
        if matches!(ch, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            escaped.push(ch);
        }
        escaped.push(ch);
    }
    escaped.push('\'');
    Ok(escaped)
}

fn restrict_dir_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ps_quote_safe_doubles_all_powershell_single_quote_delimiters() {
        for ch in ['\'', '\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
            let input = format!("a{ch};whoami;#.dump");
            let quoted = ps_quote_safe(&input).unwrap();
            let expected = format!("'a{ch}{ch};whoami;#.dump'");
            assert_eq!(quoted, expected);
        }
        assert!(ps_quote_safe("").is_err());
        assert!(ps_quote_safe("bad\nname").is_err());
    }

    #[test]
    fn scoped_archiver_rejects_zero_original_size() {
        let now = Utc::now();
        let fake_bin = tempfile::NamedTempFile::new().unwrap();
        let arch = SevenZipArchiver::new(db2worm_archiver::SevenZipConfig {
            binary_path: fake_bin.path().to_path_buf(),
            expected_sha256: None,
            expected_dll_sha256: None,
            format: db2worm_archiver::ArchiveFormatKind::SevenZip,
            compression_level: 3,
            max_threads: Some(2),
            encrypt_headers: false,
            low_priority: true,
            split_volume_mb: None,
            extra_switches: Vec::new(),
            max_extract_bytes: None,
            command_timeout: std::time::Duration::from_secs(60),
        })
        .unwrap();
        let m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "db".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "db.7z".to_string(),
            archive_size_bytes: 100,
            archive_sha256: "a".repeat(64),
            original_file_name: "db.bak".to_string(),
            original_size_bytes: 0,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 1000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
        };
        assert!(scoped_archiver_for_manifest(&arch, &m, 1024).is_err());
    }

    #[tokio::test]
    async fn reconstruct_scans_db_named_full_skips_ghost_mismatch_dup_and_legacy_per_step() {
        use db2worm_storage::{LocalStorageBackend, StorageBackend};

        let dir = tempfile::tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path()).unwrap();
        let now = Utc::now();

        let make_m = |db: &str, arch_name: &str, size: u64| BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: arch_name.to_string(),
            archive_size_bytes: size,
            archive_sha256: "a".repeat(64),
            original_file_name: "db.bak".to_string(),
            original_size_bytes: size.max(1),
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 1000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
        };

        // 1. Database literally named `FULL` under `<root>/FULL/FULL/`.
        backend.ensure_dir("root/FULL/FULL").await.unwrap();
        let payload = b"db-named-full";
        backend
            .write_bytes("root/FULL/FULL/full_db.7z", payload)
            .await
            .unwrap();
        let m_full_db = make_m("FULL", "full_db.7z", payload.len() as u64);
        backend
            .write_bytes(
                &format!("root/FULL/FULL/{}", m_full_db.manifest_file_name()),
                m_full_db.to_pretty_json().unwrap().as_bytes(),
            )
            .await
            .unwrap();

        // 2. Ghost manifest (missing sibling archive) + filename mismatch + duplicate backup_id.
        let m_ghost = make_m("FULL", "missing.7z", 42);
        backend
            .write_bytes(
                &format!("root/FULL/FULL/{}", m_ghost.manifest_file_name()),
                m_ghost.to_pretty_json().unwrap().as_bytes(),
            )
            .await
            .unwrap();
        backend
            .write_bytes(
                "root/FULL/FULL/renamed.7z.manifest.json",
                m_full_db.to_pretty_json().unwrap().as_bytes(),
            )
            .await
            .unwrap();
        backend.ensure_dir("root/DUP/FULL").await.unwrap();
        backend
            .write_bytes("root/DUP/FULL/full_db.7z", payload)
            .await
            .unwrap();
        backend
            .write_bytes(
                &format!("root/DUP/FULL/{}", m_full_db.manifest_file_name()),
                m_full_db.to_pretty_json().unwrap().as_bytes(),
            )
            .await
            .unwrap();

        let report = reconstruct_all_timelines_with_diagnostics(&backend, "root")
            .await
            .unwrap();
        assert_eq!(report.timelines.len(), 1);
        assert_eq!(report.timelines[0].database_name, "FULL");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| !d.is_storage_error && d.reason.contains("missing"))
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| !d.is_storage_error && d.reason.contains("filename mismatch"))
        );
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| !d.is_storage_error && d.reason.contains("duplicate backup_id"))
        );

        // 3. Legacy FULL with empty per_step_logical_files[0] warns and omits broken Step 1 MOVE (#70).
        let legacy_steps = vec![
            (BackupKind::Full, r"C:\f.bak".to_string()),
            (BackupKind::Log, r"C:\l.trn".to_string()),
        ];
        let step1_lf = vec![MsSqlLogicalFile {
            logical_name: "PrimaryData".to_string(),
            physical_name: r"D:\p.mdf".to_string(),
            file_type: "D".to_string(),
            size_bytes: None,
        }];
        let script = generate_mssql_restore_script_with_options(
            "App_RestoreTest",
            &legacy_steps,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: false,
                per_step_logical_files: &[vec![], step1_lf],
                ..Default::default()
            },
        )
        .unwrap();
        assert!(script.contains("Legacy manifest lacks RESTORE FILELISTONLY"));
        assert!(!script.contains("MOVE N'PrimaryData'"));
    }

    #[tokio::test]
    async fn stage_and_decrypt_precommit_cancel_aborts_and_cleans_all_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let extract_dir = dir.path().join("extract");
        std::fs::create_dir_all(&worm_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();

        let full_payload = b"RAW-MSSQL-FULL-PAYLOAD-FOR-CANCEL-TEST";
        let log_payload = b"RAW-MSSQL-LOG-PAYLOAD-FOR-CANCEL-TEST";
        let t0 = Utc::now() - chrono::Duration::minutes(10);
        let t1 = Utc::now();

        let full_id = BackupId::new();
        let log_id = BackupId::new();
        let full_name = format!("CancelDb_FULL_{full_id}.bak");
        let log_name = format!("CancelDb_LOG_{log_id}.trn");

        backend.ensure_dir("DB2WORM/CancelDb/FULL").await.unwrap();
        backend.ensure_dir("DB2WORM/CancelDb/LOG").await.unwrap();
        backend
            .write_bytes(&format!("DB2WORM/CancelDb/FULL/{full_name}"), full_payload)
            .await
            .unwrap();
        backend
            .write_bytes(&format!("DB2WORM/CancelDb/LOG/{log_name}"), log_payload)
            .await
            .unwrap();
        let (full_sha, _) =
            db2worm_core::sha256_file(&worm_dir.join("DB2WORM/CancelDb/FULL").join(&full_name))
                .unwrap();
        let (log_sha, _) =
            db2worm_core::sha256_file(&worm_dir.join("DB2WORM/CancelDb/LOG").join(&log_name))
                .unwrap();

        let m_full = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: full_id,
            engine: DatabaseEngine::MsSql,
            database_name: "CancelDb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: t0,
            created_at_epoch: t0.timestamp(),
            archive_file_name: full_name.clone(),
            archive_size_bytes: full_payload.len() as u64,
            archive_sha256: full_sha,
            original_file_name: "CancelDb_FULL.bak".to_string(),
            original_size_bytes: full_payload.len() as u64,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 0,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-cancel-full".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-cancel".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        let m_log = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: log_id,
            engine: DatabaseEngine::MsSql,
            database_name: "CancelDb".to_string(),
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            created_at_utc: t1,
            created_at_epoch: t1.timestamp(),
            archive_file_name: log_name.clone(),
            archive_size_bytes: log_payload.len() as u64,
            archive_sha256: log_sha,
            original_file_name: "CancelDb_LOG.trn".to_string(),
            original_size_bytes: log_payload.len() as u64,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 0,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                first_lsn: "200".to_string(),
                last_lsn: "300".to_string(),
                checkpoint_lsn: "250".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-cancel-log".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-cancel".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
        };
        let manifests = vec![m_full.clone(), m_log.clone()];
        let plan = build_mssql_plan_from_manifests(&manifests, None).unwrap();

        // Trigger cancel via on_phase as soon as step 2/2 starts downloading: step 1/2 was already
        // staged to disk, so RestoreCleanupGuard MUST delete both `_archives` AND `step_000_*`!
        let flag = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let flag_cb = Arc::clone(&flag);
        let notify_cb = Arc::clone(&notify);
        let on_phase = move |phase: &str, detail: Option<String>| {
            if phase == "downloading" && detail.as_deref().is_some_and(|d| d.contains("(2/2)")) {
                flag_cb.store(true, Ordering::Release);
                notify_cb.notify_waiters();
            }
        };
        let hooks = RestoreStageHooks {
            cancel_flag: Some(Arc::clone(&flag)),
            cancel_notify: Some(Arc::clone(&notify)),
            on_pid: None,
            on_phase: Some(&on_phase),
        };
        let err = stage_and_decrypt_chain_with_hooks(
            &backend,
            "DB2WORM",
            &manifests,
            None,
            &plan,
            None,
            None,
            &extract_dir,
            &hooks,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RestoreError::Cancelled));
        let leftover_entries: usize = std::fs::read_dir(&extract_dir)
            .map(|rd| rd.count())
            .unwrap_or(0);
        assert_eq!(
            leftover_entries, 0,
            "all temporary download & extracted step directories must be cleaned on cancel"
        );

        // PostgreSQL dump staging also aborts cleanly when cancelled before start
        let pg_extract = dir.path().join("pg_extract");
        let pg_err = stage_and_decrypt_postgres_dump_with_hooks(
            &backend,
            "DB2WORM",
            &m_full,
            None,
            None,
            None,
            &pg_extract,
            &hooks,
        )
        .await
        .unwrap_err();
        assert!(matches!(pg_err, RestoreError::Cancelled));
        assert!(!pg_extract.exists());
    }

    #[tokio::test]
    async fn restore_stage_hooks_wait_pg_mid_cancel_and_7z_extract_hooks() {
        use std::sync::Mutex;

        // 1) wait_cancelled wakes via flag + Notify
        let f1 = Arc::new(AtomicBool::new(false));
        let n1 = Arc::new(Notify::new());
        let h1 = RestoreStageHooks {
            cancel_flag: Some(Arc::clone(&f1)),
            cancel_notify: Some(Arc::clone(&n1)),
            on_pid: None,
            on_phase: None,
        };
        let f1_bg = Arc::clone(&f1);
        let n1_bg = Arc::clone(&n1);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            f1_bg.store(true, Ordering::Release);
            n1_bg.notify_waiters();
        });
        tokio::time::timeout(Duration::from_secs(2), h1.wait_cancelled())
            .await
            .expect("wait_cancelled (flag+notify) should wake promptly");

        // 2) wait_cancelled wakes via flag-only polling fallback
        let f2 = Arc::new(AtomicBool::new(false));
        let h2 = RestoreStageHooks {
            cancel_flag: Some(Arc::clone(&f2)),
            cancel_notify: None,
            on_pid: None,
            on_phase: None,
        };
        let f2_bg = Arc::clone(&f2);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            f2_bg.store(true, Ordering::Release);
        });
        tokio::time::timeout(Duration::from_secs(2), h2.wait_cancelled())
            .await
            .expect("wait_cancelled (flag-only) should wake on poll tick");

        // 3) PostgreSQL raw dump staging: mid-download cancel, mid-verify cancel, and happy path
        let dir = tempfile::tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&worm_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let pg_payload = b"PGDMP-RAW-HOOK-TEST-PAYLOAD-0123456789";
        let pg_id = BackupId::new();
        let pg_name = format!("HookPg_FULL_{pg_id}.dump");
        backend.ensure_dir("DB2WORM/HookPg/FULL").await.unwrap();
        backend
            .write_bytes(&format!("DB2WORM/HookPg/FULL/{pg_name}"), pg_payload)
            .await
            .unwrap();
        let (pg_sha, _) =
            db2worm_core::sha256_file(&worm_dir.join("DB2WORM/HookPg/FULL").join(&pg_name))
                .unwrap();
        let now = Utc::now();
        let pg_manifest = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: pg_id,
            engine: DatabaseEngine::PostgreSql,
            database_name: "HookPg".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: pg_name,
            archive_size_bytes: pg_payload.len() as u64,
            archive_sha256: pg_sha,
            original_file_name: "HookPg_FULL.dump".to_string(),
            original_size_bytes: pg_payload.len() as u64,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 0,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
        };

        // 3a) Cancel during PG downloading
        let dl_flag = Arc::new(AtomicBool::new(false));
        let dl_notify = Arc::new(Notify::new());
        let dl_flag_cb = Arc::clone(&dl_flag);
        let dl_notify_cb = Arc::clone(&dl_notify);
        let on_dl = move |phase: &str, _detail: Option<String>| {
            if phase == "downloading" {
                dl_flag_cb.store(true, Ordering::Release);
                dl_notify_cb.notify_waiters();
            }
        };
        let pg_cancel_dl_dir = dir.path().join("pg_cancel_dl");
        let err = stage_and_decrypt_postgres_dump_with_hooks(
            &backend,
            "DB2WORM",
            &pg_manifest,
            None,
            None,
            None,
            &pg_cancel_dl_dir,
            &RestoreStageHooks {
                cancel_flag: Some(Arc::clone(&dl_flag)),
                cancel_notify: Some(Arc::clone(&dl_notify)),
                on_pid: None,
                on_phase: Some(&on_dl),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RestoreError::Cancelled));
        assert_eq!(
            std::fs::read_dir(&pg_cancel_dl_dir)
                .map(|rd| rd.count())
                .unwrap_or(0),
            0
        );

        // 3b) Cancel during PG verifying (before sha256 finishes)
        let ver_flag = Arc::new(AtomicBool::new(false));
        let ver_flag_cb = Arc::clone(&ver_flag);
        let on_ver = move |phase: &str, _detail: Option<String>| {
            if phase == "verifying" {
                ver_flag_cb.store(true, Ordering::Release);
            }
        };
        let pg_cancel_ver_dir = dir.path().join("pg_cancel_ver");
        let err = stage_and_decrypt_postgres_dump_with_hooks(
            &backend,
            "DB2WORM",
            &pg_manifest,
            None,
            None,
            None,
            &pg_cancel_ver_dir,
            &RestoreStageHooks {
                cancel_flag: Some(Arc::clone(&ver_flag)),
                cancel_notify: None,
                on_pid: None,
                on_phase: Some(&on_ver),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, RestoreError::Cancelled));
        assert_eq!(
            std::fs::read_dir(&pg_cancel_ver_dir)
                .map(|rd| rd.count())
                .unwrap_or(0),
            0
        );

        // 3c) PG raw happy path with live phase tracking
        let seen_phases: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_cb = Arc::clone(&seen_phases);
        let on_ok = move |phase: &str, _detail: Option<String>| {
            seen_cb.lock().unwrap().push(phase.to_string());
        };
        let pg_ok_dir = dir.path().join("pg_ok");
        let (dump_path, globals) = stage_and_decrypt_postgres_dump_with_hooks(
            &backend,
            "DB2WORM",
            &pg_manifest,
            None,
            None,
            None,
            &pg_ok_dir,
            &RestoreStageHooks {
                cancel_flag: Some(Arc::new(AtomicBool::new(false))),
                cancel_notify: Some(Arc::new(Notify::new())),
                on_pid: None,
                on_phase: Some(&on_ok),
            },
        )
        .await
        .unwrap();
        assert!(Path::new(&dump_path).is_file());
        assert!(globals.is_none());
        assert_eq!(
            *seen_phases.lock().unwrap(),
            vec!["downloading".to_string(), "verifying".to_string()]
        );

        // 4) Real 7-Zip archive extraction & pre-extract cancellation (both MS SQL & PostgreSQL)
        if let Ok(cfg) = db2worm_archiver::SevenZipConfig::discover() {
            let archiver = SevenZipArchiver::new(cfg).unwrap();
            let pw = SecretString::from("HookTestPassword!2026");

            // 4a) PostgreSQL encrypted .7z happy path + cancel on "extracting"
            let pg_src = dir.path().join("HookPg7z.dump");
            std::fs::write(&pg_src, pg_payload).unwrap();
            let pg_7z_id = BackupId::new();
            let pg_7z_name = format!("HookPg7z_FULL_{pg_7z_id}.7z");
            let pg_7z_local = dir.path().join(&pg_7z_name);
            let pg_packed = archiver
                .compress_file(&pg_src, &pg_7z_local, Some(&pw))
                .await
                .unwrap();
            backend.ensure_dir("DB2WORM/HookPg7z/FULL").await.unwrap();
            backend
                .write_bytes(
                    &format!("DB2WORM/HookPg7z/FULL/{pg_7z_name}"),
                    &std::fs::read(&pg_7z_local).unwrap(),
                )
                .await
                .unwrap();
            let pg_7z_manifest = BackupManifest {
                schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
                backup_id: pg_7z_id,
                engine: DatabaseEngine::PostgreSql,
                database_name: "HookPg7z".to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                created_at_utc: now,
                created_at_epoch: now.timestamp(),
                archive_file_name: pg_7z_name,
                archive_size_bytes: pg_packed.archive_size_bytes,
                archive_sha256: pg_packed.archive_sha256,
                original_file_name: "HookPg7z.dump".to_string(),
                original_size_bytes: pg_payload.len() as u64,
                encrypted: true,
                header_encrypted: true,
                compression_level: pg_packed.compression_level,
                server_free_bytes: 0,
                worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
                mssql_lsn: None,
                tool_version: "1.0.0".to_string(),
                source_id: None,
                pg_globals_status: None,
            };

            let pids: Arc<Mutex<Vec<Option<u32>>>> = Arc::new(Mutex::new(Vec::new()));
            let pids_cb = Arc::clone(&pids);
            let on_pid = move |pid: Option<u32>| {
                pids_cb.lock().unwrap().push(pid);
            };
            let phases_7z: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let phases_7z_cb = Arc::clone(&phases_7z);
            let on_phase_7z = move |phase: &str, _detail: Option<String>| {
                phases_7z_cb.lock().unwrap().push(phase.to_string());
            };
            let pg_7z_ok_dir = dir.path().join("pg_7z_ok");
            let (staged_dump, _) = stage_and_decrypt_postgres_dump_with_hooks(
                &backend,
                "DB2WORM",
                &pg_7z_manifest,
                None,
                Some(&archiver),
                Some(&pw),
                &pg_7z_ok_dir,
                &RestoreStageHooks {
                    cancel_flag: Some(Arc::new(AtomicBool::new(false))),
                    cancel_notify: Some(Arc::new(Notify::new())),
                    on_pid: Some(&on_pid),
                    on_phase: Some(&on_phase_7z),
                },
            )
            .await
            .unwrap();
            assert!(Path::new(&staged_dump).is_file());
            assert_eq!(
                *phases_7z.lock().unwrap(),
                vec![
                    "downloading".to_string(),
                    "verifying".to_string(),
                    "extracting".to_string()
                ]
            );
            assert!(
                pids.lock().unwrap().iter().any(Option::is_some),
                "7-Zip extraction should report child PID"
            );
            assert_eq!(pids.lock().unwrap().last().copied(), Some(None));

            // Cancel right as PG 7-Zip extraction begins -> ArchiverError::Cancelled -> RestoreError::Cancelled
            let ext_flag = Arc::new(AtomicBool::new(false));
            let ext_notify = Arc::new(Notify::new());
            let ext_flag_cb = Arc::clone(&ext_flag);
            let ext_notify_cb = Arc::clone(&ext_notify);
            let on_ext_cancel = move |phase: &str, _detail: Option<String>| {
                if phase == "extracting" {
                    ext_flag_cb.store(true, Ordering::Release);
                    ext_notify_cb.notify_waiters();
                }
            };
            let pg_7z_cancel_dir = dir.path().join("pg_7z_cancel");
            let pg_cancel_err = stage_and_decrypt_postgres_dump_with_hooks(
                &backend,
                "DB2WORM",
                &pg_7z_manifest,
                None,
                Some(&archiver),
                Some(&pw),
                &pg_7z_cancel_dir,
                &RestoreStageHooks {
                    cancel_flag: Some(Arc::clone(&ext_flag)),
                    cancel_notify: Some(Arc::clone(&ext_notify)),
                    on_pid: Some(&on_pid),
                    on_phase: Some(&on_ext_cancel),
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(pg_cancel_err, RestoreError::Cancelled));
            assert_eq!(
                std::fs::read_dir(&pg_7z_cancel_dir)
                    .map(|rd| rd.count())
                    .unwrap_or(0),
                0
            );

            // 4b) MS SQL encrypted .7z happy path + cancel on "extracting"
            let ms_src = dir.path().join("HookMs7z.bak");
            std::fs::write(&ms_src, b"MSSQL-7Z-HOOK-PAYLOAD").unwrap();
            let ms_id = BackupId::new();
            let ms_name = format!("HookMs7z_FULL_{ms_id}.7z");
            let ms_local = dir.path().join(&ms_name);
            let ms_packed = archiver
                .compress_file(&ms_src, &ms_local, Some(&pw))
                .await
                .unwrap();
            backend.ensure_dir("DB2WORM/HookMs7z/FULL").await.unwrap();
            backend
                .write_bytes(
                    &format!("DB2WORM/HookMs7z/FULL/{ms_name}"),
                    &std::fs::read(&ms_local).unwrap(),
                )
                .await
                .unwrap();
            let ms_manifest = BackupManifest {
                schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
                backup_id: ms_id,
                engine: DatabaseEngine::MsSql,
                database_name: "HookMs7z".to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                created_at_utc: now,
                created_at_epoch: now.timestamp(),
                archive_file_name: ms_name,
                archive_size_bytes: ms_packed.archive_size_bytes,
                archive_sha256: ms_packed.archive_sha256,
                original_file_name: "HookMs7z.bak".to_string(),
                original_size_bytes: b"MSSQL-7Z-HOOK-PAYLOAD".len() as u64,
                encrypted: true,
                header_encrypted: true,
                compression_level: ms_packed.compression_level,
                server_free_bytes: 0,
                worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
                mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "200".to_string(),
                    checkpoint_lsn: "150".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: "guid-ms-7z-hook".to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-ms-7z".to_string(),
                    is_damaged: false,
                    ..Default::default()
                }),
                tool_version: "1.0.0".to_string(),
                source_id: None,
                pg_globals_status: None,
            };
            let ms_manifests = vec![ms_manifest];
            let ms_plan = build_mssql_plan_from_manifests(&ms_manifests, None).unwrap();
            let ms_ok_dir = dir.path().join("ms_7z_ok");
            let staged_ms = stage_and_decrypt_chain_with_hooks(
                &backend,
                "DB2WORM",
                &ms_manifests,
                None,
                &ms_plan,
                Some(&archiver),
                Some(&pw),
                &ms_ok_dir,
                &RestoreStageHooks {
                    cancel_flag: Some(Arc::new(AtomicBool::new(false))),
                    cancel_notify: Some(Arc::new(Notify::new())),
                    on_pid: Some(&on_pid),
                    on_phase: Some(&on_phase_7z),
                },
            )
            .await
            .unwrap();
            assert_eq!(staged_ms.len(), 1);
            assert!(Path::new(&staged_ms[0].1).is_file());

            // Cancel on extracting for MS SQL chain too
            let ms_flag = Arc::new(AtomicBool::new(false));
            let ms_notify = Arc::new(Notify::new());
            let ms_flag_cb = Arc::clone(&ms_flag);
            let ms_notify_cb = Arc::clone(&ms_notify);
            let on_ms_cancel = move |phase: &str, _detail: Option<String>| {
                if phase == "extracting" {
                    ms_flag_cb.store(true, Ordering::Release);
                    ms_notify_cb.notify_waiters();
                }
            };
            let ms_cancel_dir = dir.path().join("ms_7z_cancel");
            let ms_err = stage_and_decrypt_chain_with_hooks(
                &backend,
                "DB2WORM",
                &ms_manifests,
                None,
                &ms_plan,
                Some(&archiver),
                Some(&pw),
                &ms_cancel_dir,
                &RestoreStageHooks {
                    cancel_flag: Some(Arc::clone(&ms_flag)),
                    cancel_notify: Some(Arc::clone(&ms_notify)),
                    on_pid: Some(&on_pid),
                    on_phase: Some(&on_ms_cancel),
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(ms_err, RestoreError::Cancelled));
            assert_eq!(
                std::fs::read_dir(&ms_cancel_dir)
                    .map(|rd| rd.count())
                    .unwrap_or(0),
                0
            );
        }
    }
}
