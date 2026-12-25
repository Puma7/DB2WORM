use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Utc};
use db2worm_archiver::{
    ArchiveProgressHooks, ArchiverError, LzLabArchiver, LzLabError, SevenZipArchiver,
};
use db2worm_core::{
    ArchiveCodec, BackupId, BackupKind, BackupManifest, DatabaseEngine, MANIFEST_FILE_SUFFIX,
    MsSqlLogicalFile, PgGlobalsStatus, RecoverySidecarFormat, SecretString, atomic_replace_file,
    check_available_space, is_internal_storage_dir, sanitize_identifier, sha256_file_with_cancel,
};
use db2worm_db_mssql::{
    BackupHeaderInfo, BestReachablePlan, RestorePlan, build_relocate_dest_path, quote_ident,
    quote_literal, resolve_best_reachable_chain, resolve_restore_chain,
};
use db2worm_db_postgres::{
    PgBestReachablePlan, PgRestorePlan, extract_pg_pitr_chain_inputs, render_pg_pitr_auto_conf,
    resolve_pg_best_reachable_chain_with_segsize, resolve_pg_pitr_chain_with_segsize,
};
use db2worm_storage::{StorageBackend, TransferProgressCallback, join_rel, normalize_rel_path};
use futures_util::stream::{self, StreamExt};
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

    #[error(
        "Archive SHA-256 verification failed for '{archive}', but intact LZLab parity sidecar '{sidecar}' (K={parity_k}) is recorded in the manifest — no `lzlab` program was found next to this program or via --lzlab-bin to attempt automatic repair"
    )]
    RepairableChecksumMismatch {
        archive: String,
        sidecar: String,
        parity_k: u8,
    },

    #[error(
        "Archive SHA-256 verification failed for '{archive}' and automatic LZLab parity repair via '{sidecar}' failed: {detail}"
    )]
    RepairFailed {
        archive: String,
        sidecar: String,
        detail: String,
    },

    #[error("Extracted native file '{file}' size mismatch: expected {expected} B, got {actual} B")]
    ExtractedSizeMismatch {
        file: String,
        expected: u64,
        actual: u64,
    },

    #[error("MS SQL chain error: {0}")]
    MsSql(#[from] db2worm_db_mssql::MsSqlError),

    #[error("PostgreSQL PITR chain error: {0}")]
    Postgres(#[from] db2worm_db_postgres::PgError),

    #[error("Storage error: {0}")]
    Storage(#[from] db2worm_storage::StorageError),

    #[error("Archiver error: {0}")]
    Archiver(#[from] db2worm_archiver::ArchiverError),

    #[error("LZLab error: {0}")]
    LzLab(#[from] db2worm_archiver::LzLabError),

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("{0}")]
    Files(String),

    #[error(
        "'{0}' already contains files of an earlier restore. They would be mixed into this one and could lead past the chosen time. Nothing was changed. Next step: choose a new or empty output folder"
    )]
    OutputNotEmpty(String),

    #[error("Restore operation cancelled by operator before database commit")]
    Cancelled,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Callback reporting active child process PID (`Some(pid)` while running, `None` when stopped).
pub type RestorePidCallback<'a> = &'a (dyn Fn(Option<u32>) + Send + Sync);

/// Callback reporting live restore stage phase (`downloading`, `verifying`, `repairing`, `extracting`) and detail.
pub type RestorePhaseCallback<'a> = &'a (dyn Fn(&str, Option<String>) + Send + Sync);

/// Callback reporting non-fatal recovery warnings (e.g. automatic LZLab parity repair triggered).
pub type RestoreWarningCallback<'a> = &'a (dyn Fn(&str) + Send + Sync);

/// Optional live observability, LZLab auto-repair/unpacking, & pre-commit cancellation hooks for
/// restore download, hashing, repair, and extraction stages (before any SQL `RESTORE` / `pg_restore`).
#[derive(Default)]
pub struct RestoreStageHooks<'a> {
    pub cancel_flag: Option<Arc<AtomicBool>>,
    pub cancel_notify: Option<Arc<Notify>>,
    pub on_pid: Option<RestorePidCallback<'a>>,
    pub on_phase: Option<RestorePhaseCallback<'a>>,
    /// Optional LZLab adapter used to auto-repair damaged archives via
    /// `.lzf`/`.lzr` parity sidecars and to unpack V2 `.lzl` (`LZLAB01`) archives (Zstd/Fast1/LZ4).
    pub lzlab: Option<&'a LzLabArchiver>,
    /// Optional callback invoked when auto-repair succeeds or another non-fatal warning occurs.
    pub on_warning: Option<RestoreWarningCallback<'a>>,
    /// Optional byte-level storage transfer progress callback for archive/sidecar downloads.
    pub transfer_progress: Option<TransferProgressCallback>,
    /// Minimum local free-space reserve (bytes) enforced before staging and during extraction/repair.
    pub disk_floor_bytes: u64,
    /// Earlier archive passwords, tried in order when the current one does not open an archive.
    pub previous_passwords: &'a [SecretString],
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

    pub(crate) fn report_phase(&self, phase: &str, detail: Option<String>) {
        if let Some(cb) = self.on_phase {
            cb(phase, detail);
        }
    }

    fn report_warning(&self, msg: &str) {
        if let Some(cb) = self.on_warning {
            cb(msg);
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
    if manifest.archive_codec == Some(ArchiveCodec::LzLabV1) {
        return false;
    }
    if manifest.archive_codec == Some(ArchiveCodec::None) {
        return true;
    }
    if manifest.encrypted || manifest.header_encrypted || manifest.compression_level != 0 {
        return false;
    }
    let ext = Path::new(&manifest.archive_file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    matches!(
        ext.as_deref(),
        Some("bak" | "trn" | "dump" | "wal" | "history" | "backup")
    )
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
        let mut manifest_candidates: Vec<(String, String)> = Vec::new();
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
            manifest_candidates.push((rel, file.name.clone()));
        }
        // Fetch manifest files concurrently (bounded to 8 in-flight reads) while streaming &
        // parsing each payload immediately so large LOG histories never retain raw manifest bytes
        // in RAM (`buffered(8)` preserves deterministic sorted path order for diagnostics/dedup).
        manifest_candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let mut fetch_stream = stream::iter(manifest_candidates)
            .map(|(rel, file_name)| async move {
                let res = backend.read_bytes_capped(&rel, MAX_MANIFEST_BYTES).await;
                (rel, file_name, res)
            })
            .buffered(8);

        while let Some((rel, file_name, read_res)) = fetch_stream.next().await {
            match read_res {
                Ok(raw) => match String::from_utf8(raw) {
                    Ok(text) => match BackupManifest::from_json(&text) {
                        Ok(parsed) => {
                            if file_name != parsed.manifest_file_name() {
                                diagnostics.push(ManifestDiagnostic {
                                    rel_path: rel,
                                    reason: format!(
                                        "manifest filename mismatch: expected '{}', found '{}'",
                                        parsed.manifest_file_name(),
                                        file_name
                                    ),
                                    is_storage_error: false,
                                });
                                continue;
                            }
                            match existing_archives
                                .get(parsed.archive_file_name.as_str())
                                .copied()
                            {
                                Some(actual_size) if actual_size == parsed.archive_size_bytes => {}
                                Some(actual_size)
                                    if actual_size > 0
                                        && parsed.recovery_sidecar.as_ref().is_some_and(|sc| {
                                            existing_archives.get(sc.file_name.as_str()).copied()
                                                == Some(sc.size_bytes)
                                        }) =>
                                {
                                    diagnostics.push(ManifestDiagnostic {
                                        rel_path: rel.clone(),
                                        reason: format!(
                                            "size-mismatched sibling archive '{}' (expected {} B, got {} B) retained because intact LZLab recovery sidecar is present for automatic parity repair",
                                            parsed.archive_file_name,
                                            parsed.archive_size_bytes,
                                            actual_size
                                        ),
                                        is_storage_error: false,
                                    });
                                }
                                _ => {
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
                                DatabaseEngine::Files => "Files",
                            };
                            let raw_identity = parsed
                                .source_id
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or(&parsed.database_name);
                            let identity = match parsed.engine {
                                DatabaseEngine::MsSql => raw_identity.to_ascii_lowercase(),
                                DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
                                    raw_identity.to_string()
                                }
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
            DatabaseEngine::PostgreSql => {
                match select_postgres_best_reachable_strategy(&manifests, None) {
                    Ok((PgRestoreStrategy::PhysicalPitr(plan), lim)) => {
                        (Some(plan.covered_until_utc), lim, None)
                    }
                    Ok((PgRestoreStrategy::LogicalDump(logical), lim)) => (
                        Some(logical.created_at_utc),
                        lim,
                        logical.pg_globals_status.clone(),
                    ),
                    Err(err) => (
                        None,
                        Some(if has_postgres_pitr_manifests(&manifests) {
                            err.to_string()
                        } else {
                            "No PostgreSQL FULL dump found".to_string()
                        }),
                        None,
                    ),
                }
            }
            DatabaseEngine::Files => {
                let newest = crate::files::newest_restorable(&manifests);
                let limitation = newest
                    .is_none()
                    .then(|| "No full backup of these folders found".to_string());
                (newest.map(|m| m.created_at_utc), limitation, None)
            }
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
        let raw_uncompressed = m
            .pg_pitr
            .as_ref()
            .and_then(|p| p.total_uncompressed_bytes)
            .unwrap_or(m.original_size_bytes)
            .max(m.original_size_bytes);
        acc.saturating_add(raw_uncompressed.max(m.archive_size_bytes))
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

    // Check disk space BEFORE downloading the first archive (#65), preserving any caller floor.
    create_private_dir_all(extract_dir)?;
    let required_bytes =
        estimate_required_extract_bytes(&ordered_manifests).saturating_add(hooks.disk_floor_bytes);
    check_available_space(extract_dir, required_bytes)?;

    let mut cleanup_guard = RestoreCleanupGuard::default();
    let archive_tmp = extract_dir.join("_archives");
    create_dir_tracked(&archive_tmp, &mut cleanup_guard)?;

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
            res = backend.read_file_to_local_with_progress(
                &rel,
                &local_archive,
                hooks.transfer_progress.clone(),
            ) => res,
        };
        dl_res?;
        if hooks.is_cancelled() {
            let _ = std::fs::remove_file(&local_archive);
            return Err(RestoreError::Cancelled);
        }

        let step_label = format!(
            "{} ({}/{})",
            manifest.archive_file_name,
            idx + 1,
            total_steps
        );
        verify_or_repair_downloaded_archive(
            backend,
            &tier_dir,
            &archive_tmp,
            &local_archive,
            manifest,
            &step_label,
            hooks,
        )
        .await?;

        // Dedicated directory per backup ID so sequential `<db>_LOG.trn` files never overwrite each other (#6)!
        let step_dir = extract_dir.join(format!("step_{idx:03}_{}", manifest.backup_id));
        create_dir_tracked(&step_dir, &mut cleanup_guard)?;

        let native_file = step_dir.join(&manifest.original_file_name);
        let extract_label = format!(
            "{} ({}/{})",
            manifest.original_file_name,
            idx + 1,
            total_steps
        );
        extract_verified_archive_step(
            &local_archive,
            &step_dir,
            &native_file,
            manifest,
            archiver,
            password,
            0,
            &extract_label,
            hooks,
        )
        .await?;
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

/// Verifies a downloaded archive's SHA-256 against `manifest.archive_sha256`.
/// If intact, succeeds immediately (even if any `.lzf`/`.lzr` sidecar is absent or unreadable).
/// If damaged and both `manifest.recovery_sidecar` and `hooks.lzlab` are available, downloads
/// the parity sidecar, repairs the working copy, verifies independent SHA-256, and emits a warning.
#[allow(clippy::too_many_arguments)]
async fn verify_or_repair_downloaded_archive(
    backend: &dyn StorageBackend,
    tier_dir: &str,
    archive_tmp: &Path,
    local_archive: &Path,
    manifest: &BackupManifest,
    step_label: &str,
    hooks: &RestoreStageHooks<'_>,
) -> Result<(), RestoreError> {
    hooks.report_phase("verifying", Some(step_label.to_string()));
    let hash_path = local_archive.to_path_buf();
    let expected_sha = manifest.archive_sha256.clone();
    let cancel_flag = hooks.cancel_flag.clone();
    let hash_opt = tokio::task::spawn_blocking(move || {
        sha256_file_with_cancel(&hash_path, cancel_flag.as_deref())
    })
    .await
    .map_err(|e| RestoreError::Io(std::io::Error::other(e.to_string())))??;
    let Some((actual_sha, _)) = hash_opt else {
        let _ = std::fs::remove_file(local_archive);
        return Err(RestoreError::Cancelled);
    };
    if actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
        return Ok(());
    }

    let Some(sc) = manifest.recovery_sidecar.as_ref() else {
        let _ = std::fs::remove_file(local_archive);
        return Err(RestoreError::ChecksumMismatch(
            manifest.archive_file_name.clone(),
        ));
    };
    let Some(lzlab) = hooks.lzlab else {
        let _ = std::fs::remove_file(local_archive);
        return Err(RestoreError::RepairableChecksumMismatch {
            archive: manifest.archive_file_name.clone(),
            sidecar: sc.file_name.clone(),
            parity_k: sc.parity_k,
        });
    };

    warn!(
        archive = %manifest.archive_file_name,
        sidecar = %sc.file_name,
        format = sc.format.as_str(),
        parity_k = sc.parity_k,
        "Archive SHA-256 mismatch detected; attempting automatic LZLab parity repair"
    );
    hooks.report_phase("repairing", Some(step_label.to_string()));
    let needed_repair_bytes = sc
        .size_bytes
        .saturating_add(manifest.archive_size_bytes)
        .saturating_add(hooks.disk_floor_bytes);
    check_available_space(archive_tmp, needed_repair_bytes)?;

    let sidecar_rel = join_rel(tier_dir, &sc.file_name);
    let local_sidecar = archive_tmp.join(&sc.file_name);
    let dl_sc = tokio::select! {
        biased;
        () = hooks.wait_cancelled() => {
            let _ = std::fs::remove_file(local_archive);
            let _ = std::fs::remove_file(&local_sidecar);
            return Err(RestoreError::Cancelled);
        }
        res = backend.read_file_to_local_with_progress(
            &sidecar_rel,
            &local_sidecar,
            hooks.transfer_progress.clone(),
        ) => res,
    };
    if let Err(err) = dl_sc {
        let _ = std::fs::remove_file(local_archive);
        let _ = std::fs::remove_file(&local_sidecar);
        warn!(
            archive = %manifest.archive_file_name,
            sidecar = %sidecar_rel,
            error = %err,
            "Failed to download recovery sidecar for damaged archive"
        );
        return Err(RestoreError::RepairFailed {
            archive: manifest.archive_file_name.clone(),
            sidecar: sc.file_name.clone(),
            detail: format!("failed to download recovery sidecar: {err}"),
        });
    }

    let repaired_tmp = archive_tmp.join(format!(".repaired_{}", manifest.archive_file_name));
    let _ = std::fs::remove_file(&repaired_tmp);
    let arch_hooks = ArchiveProgressHooks {
        cancel_flag: hooks.cancel_flag.clone(),
        cancel_notify: hooks.cancel_notify.clone(),
        on_pid: hooks.on_pid,
        on_phase: None,
        disk_floor: (hooks.disk_floor_bytes > 0).then_some((archive_tmp, hooks.disk_floor_bytes)),
    };
    let repair_res = match sc.format {
        RecoverySidecarFormat::Lzrf01 => {
            lzlab
                .repair_file(
                    local_archive,
                    &local_sidecar,
                    &repaired_tmp,
                    &manifest.archive_sha256,
                    &arch_hooks,
                )
                .await
        }
        RecoverySidecarFormat::Lzlr01 | RecoverySidecarFormat::Lzlr02 => {
            lzlab
                .repair_archive(
                    local_archive,
                    &local_sidecar,
                    &repaired_tmp,
                    &manifest.archive_sha256,
                    &arch_hooks,
                )
                .await
        }
    };
    let _ = std::fs::remove_file(&local_sidecar);
    match repair_res {
        Ok(outcome) => {
            atomic_replace_file(&repaired_tmp, local_archive)?;
            let warning = format!(
                "Archive '{}' failed SHA-256 verification and was automatically repaired via LZLab {} sidecar '{}' (K={}, {} ms)",
                manifest.archive_file_name,
                sc.format.as_str(),
                sc.file_name,
                sc.parity_k,
                outcome.duration_ms
            );
            warn!("{warning}");
            hooks.report_warning(&warning);
            Ok(())
        }
        Err(LzLabError::Cancelled) => {
            let _ = std::fs::remove_file(&repaired_tmp);
            let _ = std::fs::remove_file(local_archive);
            Err(RestoreError::Cancelled)
        }
        Err(err) => {
            let _ = std::fs::remove_file(&repaired_tmp);
            let _ = std::fs::remove_file(local_archive);
            warn!(
                archive = %manifest.archive_file_name,
                error = %err,
                "LZLab automatic repair could not recover damaged archive"
            );
            Err(RestoreError::RepairFailed {
                archive: manifest.archive_file_name.clone(),
                sidecar: sc.file_name.clone(),
                detail: err.to_string(),
            })
        }
    }
}

/// Extracts or moves a SHA-256-verified backup step according to its explicit V2 codec or V1 extension,
/// always deleting the temporary downloaded archive file immediately after extraction.
#[allow(clippy::too_many_arguments)]
async fn extract_verified_archive_step(
    local_archive: &Path,
    step_dir: &Path,
    native_file: &Path,
    manifest: &BackupManifest,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    slack_bytes: u64,
    extract_label: &str,
    hooks: &RestoreStageHooks<'_>,
) -> Result<(), RestoreError> {
    if manifest.effective_codec() == ArchiveCodec::LzLabV1 {
        let Some(lzlab) = hooks.lzlab else {
            let _ = std::fs::remove_file(local_archive);
            return Err(RestoreError::LzLab(LzLabError::InvalidConfig(
                "This backup is an LZLab archive (.lzl), but no `lzlab` program was found. It ships with DB2WORM next to the other programs; otherwise pass --lzlab-bin".to_string(),
            )));
        };
        let Some(orig_sha) = manifest.original_sha256.as_deref() else {
            let _ = std::fs::remove_file(local_archive);
            return Err(RestoreError::Core(
                db2worm_core::CoreError::InvalidManifest(
                    "LZLab (.lzl) manifest is missing required original_sha256".to_string(),
                ),
            ));
        };
        hooks.report_phase("extracting", Some(extract_label.to_string()));
        let arch_hooks = ArchiveProgressHooks {
            cancel_flag: hooks.cancel_flag.clone(),
            cancel_notify: hooks.cancel_notify.clone(),
            on_pid: hooks.on_pid,
            on_phase: None,
            disk_floor: (hooks.disk_floor_bytes > 0).then_some((step_dir, hooks.disk_floor_bytes)),
        };
        if manifest.encrypted && password.is_none() {
            let _ = std::fs::remove_file(local_archive);
            return Err(RestoreError::LzLab(LzLabError::InvalidConfig(format!(
                "'{}' is encrypted and needs the archive password (DB2WORM_7Z_PASSWORD)",
                manifest.archive_file_name
            ))));
        }
        let unpack = |password| {
            lzlab.unpack_verified_for_variant(
                local_archive,
                native_file,
                manifest.original_size_bytes,
                orig_sha,
                manifest.effective_lzlab_variant(),
                password,
                &arch_hooks,
            )
        };
        let mut unpack_res = unpack(password.filter(|_| manifest.encrypted)).await;
        // The SHA-256 of the archive is already verified here, so a failed decryption means a
        // different password.
        for previous in hooks.previous_passwords {
            if !matches!(unpack_res, Err(LzLabError::DecryptionFailed)) {
                break;
            }
            unpack_res = unpack(Some(previous)).await;
            if unpack_res.is_ok() {
                hooks.report_warning(&previous_password_warning(manifest));
            }
        }
        let _ = std::fs::remove_file(local_archive);
        match unpack_res {
            Ok(_) => Ok(()),
            Err(LzLabError::Cancelled) => Err(RestoreError::Cancelled),
            Err(err) => Err(RestoreError::LzLab(err)),
        }
    } else if is_raw_unarchived_manifest(manifest) {
        // Raw unarchived native backup (`ArchiveFormat::None`): move verified file directly (#115).
        std::fs::rename(local_archive, native_file)?;
        Ok(())
    } else {
        let arch = archiver.ok_or_else(|| {
            let _ = std::fs::remove_file(local_archive);
            RestoreError::Archiver(ArchiverError::BinaryNotFound)
        })?;
        let step_archiver = scoped_archiver_for_manifest(arch, manifest, slack_bytes)?;
        hooks.report_phase("extracting", Some(extract_label.to_string()));
        let arch_hooks = ArchiveProgressHooks {
            cancel_flag: hooks.cancel_flag.clone(),
            cancel_notify: hooks.cancel_notify.clone(),
            on_pid: hooks.on_pid,
            on_phase: None,
            disk_floor: (hooks.disk_floor_bytes > 0).then_some((step_dir, hooks.disk_floor_bytes)),
        };
        let mut extract_res = step_archiver
            .extract_archive_with_hooks(local_archive, step_dir, password, &arch_hooks)
            .await;
        for previous in hooks.previous_passwords {
            if !extract_res.as_ref().is_err_and(is_wrong_password) {
                break;
            }
            let retry = step_archiver
                .extract_archive_with_hooks(local_archive, step_dir, Some(previous), &arch_hooks)
                .await;
            if retry.is_ok() {
                hooks.report_warning(&previous_password_warning(manifest));
            }
            extract_res = retry;
        }
        // Always delete temporary downloaded archive immediately to bound disk usage (#54, #65).
        let _ = std::fs::remove_file(local_archive);
        match extract_res {
            Ok(_) => Ok(()),
            Err(ArchiverError::Cancelled) => Err(RestoreError::Cancelled),
            Err(err) => Err(RestoreError::Archiver(err)),
        }
    }
}

fn previous_password_warning(manifest: &BackupManifest) -> String {
    format!(
        "Archive '{}' was opened with a previous archive password. Keep that password until the archive expires.",
        manifest.archive_file_name
    )
}

/// 7-Zip has no exit code of its own for a wrong password, but always names it in the message.
fn is_wrong_password(err: &ArchiverError) -> bool {
    matches!(err, ArchiverError::CommandFailed { stderr, .. } if stderr.contains("Wrong password"))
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
            restrict_dir_permissions(dir);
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

    // The time can lie inside a log that is followed by another one, because backups overlap. SQL
    // Server then refuses the next log (error 4305 or 4338). So each log may already finish the restore,
    // and what follows only runs while the database still waits for more.
    let q_literal = quote_literal(target_db_name)?;
    let finishes_at_time =
        stop_at_local_str.is_some() && opts.recovery_clause == MsSqlRecoveryClause::Recovery;
    let (while_restoring, log_recovery) = if finishes_at_time {
        (
            format!("IF DATABASEPROPERTYEX({q_literal}, 'Status') = 'RESTORING'\n    "),
            "RECOVERY",
        )
    } else {
        (String::new(), "NORECOVERY")
    };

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
                        "{while_restoring}RESTORE LOG {q_target} FROM DISK = {q_path} WITH {log_recovery}{checksum_clause}{move_suffix}, STOPAT = '{iso}';\n"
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
            sql.push_str(&format!(
                "\n{while_restoring}RESTORE DATABASE {q_target} WITH RECOVERY;\n"
            ));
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

/// Selects the latest logical PostgreSQL FULL `pg_dump` snapshot manifest on or before
/// `target_utc` (if specified), ignoring physical `pg_basebackup` / WAL PITR manifests.
pub fn select_latest_postgres_manifest(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<&BackupManifest, RestoreError> {
    manifests
        .iter()
        .filter(|m| {
            m.engine == DatabaseEngine::PostgreSql
                && m.backup_kind == BackupKind::Full
                && m.pg_pitr.is_none()
                && target_utc.is_none_or(|t| m.created_at_utc <= t)
        })
        .max_by_key(|m| m.created_at_utc)
        .ok_or_else(|| RestoreError::NoManifestsFound("postgresql".to_string()))
}

/// Returns `true` when `manifests` contains physical PostgreSQL `pg_basebackup` / WAL PITR entries.
#[must_use]
pub fn has_postgres_pitr_manifests(manifests: &[BackupManifest]) -> bool {
    manifests
        .iter()
        .any(|m| m.engine == DatabaseEngine::PostgreSql && m.pg_pitr.is_some())
}

/// Resolves a verified, gap-free PostgreSQL physical PITR chain (`pg_basebackup` + contiguous WAL
/// segments) directly from WORM manifests without any SQLite catalog.
pub fn build_postgres_pitr_plan_from_manifests(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<PgRestorePlan, RestoreError> {
    let (bases, wals, segsize) = extract_pg_pitr_chain_inputs(manifests);
    Ok(resolve_pg_pitr_chain_with_segsize(
        &bases, &wals, target_utc, segsize,
    )?)
}

/// Resolves the best reachable consistent PostgreSQL physical PITR prefix directly from WORM
/// manifests, stopping honestly before any post-base WAL gap or falling back to an older intact
/// base backup and returning the exact `limitation` diagnostic.
pub fn build_postgres_pitr_best_reachable_from_manifests(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<PgBestReachablePlan, RestoreError> {
    let (bases, wals, segsize) = extract_pg_pitr_chain_inputs(manifests);
    Ok(resolve_pg_best_reachable_chain_with_segsize(
        &bases, &wals, target_utc, segsize,
    )?)
}

/// Resolved PostgreSQL restore strategy for a timeline and optional point-in-time target.
#[derive(Debug, Clone)]
pub enum PgRestoreStrategy<'a> {
    /// Physical `pg_basebackup` + contiguous WAL PITR chain.
    PhysicalPitr(PgRestorePlan),
    /// Logical `pg_dump` FULL snapshot.
    LogicalDump(&'a BackupManifest),
}

/// Chooses between strict physical `pg_basebackup` + WAL PITR and logical `pg_dump` FULL snapshots
/// on pure or mixed PostgreSQL timelines based on `target_utc` and intact coverage.
pub fn select_postgres_restore_strategy(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<PgRestoreStrategy<'_>, RestoreError> {
    let physical = has_postgres_pitr_manifests(manifests)
        .then(|| build_postgres_pitr_plan_from_manifests(manifests, target_utc));
    let logical = select_latest_postgres_manifest(manifests, target_utc);
    match (physical, logical) {
        (Some(Ok(plan)), Ok(logical_m)) => {
            if logical_m.created_at_utc > plan.covered_until_utc {
                Ok(PgRestoreStrategy::LogicalDump(logical_m))
            } else {
                Ok(PgRestoreStrategy::PhysicalPitr(plan))
            }
        }
        (Some(Ok(plan)), Err(_)) => Ok(PgRestoreStrategy::PhysicalPitr(plan)),
        (Some(Err(_)), Ok(logical_m)) => Ok(PgRestoreStrategy::LogicalDump(logical_m)),
        (Some(Err(pitr_err)), Err(_)) => Err(pitr_err),
        (None, Ok(logical_m)) => Ok(PgRestoreStrategy::LogicalDump(logical_m)),
        (None, Err(logical_err)) => Err(logical_err),
    }
}

/// Explains why a plan uses the logical dump `chosen` although physical PITR backups exist, so the
/// operator does not mistake an older snapshot for the requested point in time.
#[must_use]
pub fn postgres_logical_fallback_warning(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
    chosen: &BackupManifest,
) -> Option<String> {
    if !has_postgres_pitr_manifests(manifests) {
        return None;
    }
    let err = build_postgres_pitr_plan_from_manifests(manifests, target_utc).err()?;
    Some(format!(
        "PostgreSQL point-in-time recovery is not possible ({err}). This plan restores the logical dump from {} instead; later changes are not included. `db2worm-restore prepare --latest-reachable` shows the best reachable PITR point.",
        chosen.created_at_utc.to_rfc3339()
    ))
}

/// Best-reachable counterpart to [`select_postgres_restore_strategy`] shared by timeline
/// reconstruction and `db2worm-restore prepare --latest-reachable`: preserves intact physical
/// PITR prefixes before post-base WAL gaps and surfaces any gap/fallback as `Some(limitation)`.
pub fn select_postgres_best_reachable_strategy(
    manifests: &[BackupManifest],
    target_utc: Option<DateTime<Utc>>,
) -> Result<(PgRestoreStrategy<'_>, Option<String>), RestoreError> {
    let physical = has_postgres_pitr_manifests(manifests)
        .then(|| build_postgres_pitr_best_reachable_from_manifests(manifests, target_utc));
    let logical = select_latest_postgres_manifest(manifests, target_utc);
    match (physical, logical) {
        (Some(Ok(best)), Ok(logical_m)) => {
            if logical_m.created_at_utc > best.plan.covered_until_utc {
                Ok((PgRestoreStrategy::LogicalDump(logical_m), best.limitation))
            } else {
                Ok((PgRestoreStrategy::PhysicalPitr(best.plan), best.limitation))
            }
        }
        (Some(Ok(best)), Err(_)) => {
            Ok((PgRestoreStrategy::PhysicalPitr(best.plan), best.limitation))
        }
        (Some(Err(err)), Ok(logical_m)) => Ok((
            PgRestoreStrategy::LogicalDump(logical_m),
            Some(format!(
                "Physical PITR chain incomplete ({err}); logical pg_dump available"
            )),
        )),
        (Some(Err(pitr_err)), Err(_)) => Err(pitr_err),
        (None, Ok(logical_m)) => Ok((PgRestoreStrategy::LogicalDump(logical_m), None)),
        (None, Err(logical_err)) => Err(logical_err),
    }
}

/// Collects the latest archived PostgreSQL timeline-history manifests (`<8-hex>.history`) so
/// `wal_archive/` includes timeline history files needed during multi-timeline PITR recovery.
/// Clusters number their timelines independently, so files of another cluster than
/// `base_system_identifier` are left out and files of the same cluster win over unlabelled ones.
#[must_use]
pub fn select_pg_timeline_history_manifests(
    manifests: &[BackupManifest],
    base_system_identifier: Option<u64>,
) -> Vec<(String, &BackupManifest)> {
    let identifier = |m: &BackupManifest| m.pg_pitr.as_ref().and_then(|p| p.system_identifier);
    let rank = |m: &BackupManifest| (identifier(m) == base_system_identifier, m.created_at_utc);
    let mut by_name: BTreeMap<String, &BackupManifest> = BTreeMap::new();
    for m in manifests {
        if m.engine != DatabaseEngine::PostgreSql
            || m.backup_kind != BackupKind::Log
            || !db2worm_db_postgres::pg_system_identifiers_compatible(
                identifier(m),
                base_system_identifier,
            )
        {
            continue;
        }
        if let Some(aux) = m
            .pg_pitr
            .as_ref()
            .and_then(|p| p.auxiliary_file_name.as_deref())
            && let Some(stem) = aux.strip_suffix(".history")
        {
            let canonical = format!("{}.history", stem.to_ascii_uppercase());
            match by_name.get(&canonical) {
                Some(prev) if rank(prev) >= rank(m) => {}
                _ => {
                    by_name.insert(canonical, m);
                }
            }
        }
    }
    by_name.into_iter().collect()
}

fn canonicalize_clean_path(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    raw.into_owned()
}

/// Discovers PostgreSQL tablespace tarballs (`<numeric-oid>.tar`) extracted alongside `base.tar`
/// in `basebackup/`, returning deterministically sorted `(oid, canonical_tar_path)` pairs.
fn discover_pg_tablespace_tars(base_dir: &Path) -> Result<Vec<(String, String)>, RestoreError> {
    let mut found: Vec<(String, String)> = Vec::new();
    for entry in std::fs::read_dir(base_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if let Some(oid) = fname.strip_suffix(".tar")
            && !oid.is_empty()
            && oid.bytes().all(|b| b.is_ascii_digit())
        {
            found.push((oid.to_string(), canonicalize_clean_path(&path)));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(found)
}

/// Paths produced when staging a PostgreSQL physical PITR recovery kit (`basebackup` + `wal_archive`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedPgPitrKit {
    pub basebackup_dir: String,
    pub base_tar_path: String,
    pub wal_archive_dir: String,
    pub recovery_signal_path: String,
    pub auto_conf_path: String,
    pub wal_files_staged: usize,
    pub history_files_staged: usize,
    pub tablespace_tars: Vec<(String, String)>,
}

/// Minimum extra extraction budget for PostgreSQL `pg_basebackup` archives containing
/// `backup_manifest`, `pg_wal.tar`, and optional tablespace tarballs alongside `base.tar`.
const MIN_PG_BASEBACKUP_EXTRACT_SLACK_BYTES: u64 = 256 * 1024 * 1024;

/// Downloads, verifies SHA-256 (with optional LZLab parity repair), and decrypts/extracts a
/// PostgreSQL physical PITR chain (`pg_basebackup` + every required WAL segment + archived
/// timeline `.history` files) into `extract_dir/basebackup/` and `extract_dir/wal_archive/`,
/// writing `recovery.signal` and `postgresql.auto.conf.pitr` with absolute canonical paths.
#[allow(clippy::too_many_arguments)]
pub async fn stage_and_decrypt_postgres_pitr_chain_with_hooks(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    manifests: &[BackupManifest],
    manifest_dirs: Option<&HashMap<BackupId, String>>,
    plan: &PgRestorePlan,
    archiver: Option<&SevenZipArchiver>,
    password: Option<&SecretString>,
    extract_dir: &Path,
    hooks: &RestoreStageHooks<'_>,
) -> Result<StagedPgPitrKit, RestoreError> {
    if hooks.is_cancelled() {
        return Err(RestoreError::Cancelled);
    }
    let by_archive: HashMap<&str, &BackupManifest> = manifests
        .iter()
        .map(|m| (m.archive_file_name.as_str(), m))
        .collect();
    let base_manifest = by_archive
        .get(plan.base_backup.path.as_str())
        .copied()
        .ok_or_else(|| RestoreError::NoManifestsFound(plan.base_backup.path.clone()))?;
    let mut wal_pairs: Vec<(String, &BackupManifest)> = Vec::with_capacity(plan.wal_segments.len());
    for seg in &plan.wal_segments {
        let wm = by_archive
            .get(seg.path.as_str())
            .copied()
            .ok_or_else(|| RestoreError::NoManifestsFound(seg.path.clone()))?;
        wal_pairs.push((seg.file_name.clone(), wm));
    }
    let history_pairs =
        select_pg_timeline_history_manifests(manifests, plan.base_backup.system_identifier);
    let wal_files_staged = wal_pairs.len();
    let history_files_staged = history_pairs.len();
    let staged_archive_items: Vec<(String, &BackupManifest)> =
        wal_pairs.into_iter().chain(history_pairs).collect();

    let mut all_selected: Vec<&BackupManifest> = Vec::with_capacity(1 + staged_archive_items.len());
    all_selected.push(base_manifest);
    for (_, wm) in &staged_archive_items {
        all_selected.push(*wm);
    }

    create_private_dir_all(extract_dir)?;
    let required_bytes =
        estimate_required_extract_bytes(&all_selected).saturating_add(hooks.disk_floor_bytes);
    check_available_space(extract_dir, required_bytes)?;

    let mut cleanup_guard = RestoreCleanupGuard::default();
    let archive_tmp = extract_dir.join("_archives");
    let base_dir = extract_dir.join("basebackup");
    let wal_dir = extract_dir.join("wal_archive");
    // WAL or tablespaces of an earlier run would be replayed as well and lead past the chosen time.
    for dir in [&base_dir, &wal_dir] {
        if std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_some()) {
            return Err(RestoreError::OutputNotEmpty(dir.display().to_string()));
        }
    }
    create_dir_tracked(&archive_tmp, &mut cleanup_guard)?;
    create_dir_tracked(&base_dir, &mut cleanup_guard)?;
    create_dir_tracked(&wal_dir, &mut cleanup_guard)?;

    let root = normalize_rel_path(base_subdir)?;
    let safe_db = sanitize_identifier(&base_manifest.database_name);
    let db_dir = join_rel(&root, &safe_db);
    let total_steps = 1 + staged_archive_items.len();

    // 1. Download, verify, and extract physical `pg_basebackup` archive into `basebackup/`.
    let base_tier = manifest_dirs
        .and_then(|map| map.get(&base_manifest.backup_id))
        .cloned()
        .unwrap_or_else(|| join_rel(&db_dir, base_manifest.backup_kind.as_str()));
    let base_rel = join_rel(&base_tier, &base_manifest.archive_file_name);
    let local_base_archive = archive_tmp.join(&base_manifest.archive_file_name);
    let base_label = format!("{} (1/{total_steps})", base_manifest.archive_file_name);
    hooks.report_phase("downloading", Some(base_label.clone()));
    let dl_base = tokio::select! {
        biased;
        () = hooks.wait_cancelled() => {
            let _ = std::fs::remove_file(&local_base_archive);
            return Err(RestoreError::Cancelled);
        }
        res = backend.read_file_to_local_with_progress(
            &base_rel,
            &local_base_archive,
            hooks.transfer_progress.clone(),
        ) => res,
    };
    dl_base?;
    verify_or_repair_downloaded_archive(
        backend,
        &base_tier,
        &archive_tmp,
        &local_base_archive,
        base_manifest,
        &base_label,
        hooks,
    )
    .await?;

    let base_tar_file = base_dir.join(&base_manifest.original_file_name);
    let member_extra = base_manifest
        .pg_pitr
        .as_ref()
        .and_then(|p| p.total_uncompressed_bytes)
        .map(|total| total.saturating_sub(base_manifest.original_size_bytes))
        .unwrap_or(0);
    let base_slack = member_extra
        .saturating_add(MIN_PG_BASEBACKUP_EXTRACT_SLACK_BYTES)
        .max(base_manifest.archive_size_bytes);
    extract_verified_archive_step(
        &local_base_archive,
        &base_dir,
        &base_tar_file,
        base_manifest,
        archiver,
        password,
        base_slack,
        &base_manifest.original_file_name,
        hooks,
    )
    .await?;
    let actual_base_size = std::fs::metadata(&base_tar_file)?.len();
    if actual_base_size != base_manifest.original_size_bytes {
        return Err(RestoreError::ExtractedSizeMismatch {
            file: base_tar_file.display().to_string(),
            expected: base_manifest.original_size_bytes,
            actual: actual_base_size,
        });
    }
    let tablespace_tars = discover_pg_tablespace_tars(&base_dir)?;

    // 2. Download, verify, and stage every required WAL segment and `.history` file into `wal_archive/`.
    for (idx, (target_name, wm)) in staged_archive_items.iter().enumerate() {
        if hooks.is_cancelled() {
            return Err(RestoreError::Cancelled);
        }
        let step_num = idx + 2;
        let wal_tier = manifest_dirs
            .and_then(|map| map.get(&wm.backup_id))
            .cloned()
            .unwrap_or_else(|| join_rel(&db_dir, wm.backup_kind.as_str()));
        let wal_rel = join_rel(&wal_tier, &wm.archive_file_name);
        let local_wal_archive = archive_tmp.join(&wm.archive_file_name);
        let wal_label = format!("{} ({step_num}/{total_steps})", wm.archive_file_name);
        hooks.report_phase("downloading", Some(wal_label.clone()));
        let dl_wal = tokio::select! {
            biased;
            () = hooks.wait_cancelled() => {
                let _ = std::fs::remove_file(&local_wal_archive);
                return Err(RestoreError::Cancelled);
            }
            res = backend.read_file_to_local_with_progress(
                &wal_rel,
                &local_wal_archive,
                hooks.transfer_progress.clone(),
            ) => res,
        };
        dl_wal?;
        verify_or_repair_downloaded_archive(
            backend,
            &wal_tier,
            &archive_tmp,
            &local_wal_archive,
            wm,
            &wal_label,
            hooks,
        )
        .await?;

        let wal_step_dir = archive_tmp.join(format!("wal_{idx:04}_{}", wm.backup_id));
        create_dir_tracked(&wal_step_dir, &mut cleanup_guard)?;
        let extracted_wal = wal_step_dir.join(&wm.original_file_name);
        extract_verified_archive_step(
            &local_wal_archive,
            &wal_step_dir,
            &extracted_wal,
            wm,
            archiver,
            password,
            0,
            target_name,
            hooks,
        )
        .await?;
        let actual_wal_size = std::fs::metadata(&extracted_wal)?.len();
        if actual_wal_size != wm.original_size_bytes {
            return Err(RestoreError::ExtractedSizeMismatch {
                file: extracted_wal.display().to_string(),
                expected: wm.original_size_bytes,
                actual: actual_wal_size,
            });
        }
        let final_wal_path = wal_dir.join(target_name);
        atomic_replace_file(&extracted_wal, &final_wal_path)?;
        let _ = std::fs::remove_dir_all(&wal_step_dir);
    }

    // Canonicalize paths to absolute form before rendering `postgresql.auto.conf.pitr` so
    // `restore_command` resolves reliably regardless of PostgreSQL's working directory ($PGDATA).
    let wal_dir_str = canonicalize_clean_path(&wal_dir);
    let recovery_signal = extract_dir.join("recovery.signal");
    std::fs::write(&recovery_signal, b"")?;
    let auto_conf_content = render_pg_pitr_auto_conf(
        &wal_dir_str,
        plan.base_backup.timeline_id,
        plan.target_utc,
        cfg!(windows),
    )?;
    let auto_conf_path = extract_dir.join("postgresql.auto.conf.pitr");
    std::fs::write(&auto_conf_path, auto_conf_content)?;

    cleanup_guard.disarm();
    let _ = std::fs::remove_dir_all(&archive_tmp);
    Ok(StagedPgPitrKit {
        basebackup_dir: canonicalize_clean_path(&base_dir),
        base_tar_path: canonicalize_clean_path(&base_tar_file),
        wal_archive_dir: wal_dir_str,
        recovery_signal_path: canonicalize_clean_path(&recovery_signal),
        auto_conf_path: canonicalize_clean_path(&auto_conf_path),
        wal_files_staged,
        history_files_staged,
        tablespace_tars,
    })
}

/// Generates a POSIX (`windows = false`) or PowerShell (`windows = true`) operator script to
/// extract a staged PostgreSQL physical `pg_basebackup` (+ optional `<oid>.tar` tablespaces) and
/// WAL archive into a fresh `PGDATA` directory with `recovery.signal` and `postgresql.auto.conf`.
pub fn generate_postgres_pitr_restore_script(
    base_tar_path: &str,
    wal_archive_dir: &str,
    timeline_id: u32,
    stop_at_utc: Option<DateTime<Utc>>,
    tablespace_tars: &[(String, String)],
    windows: bool,
) -> Result<String, RestoreError> {
    for (oid, _) in tablespace_tars {
        if oid.is_empty() || !oid.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RestoreError::InvalidTargetName(format!(
                "Invalid PostgreSQL tablespace OID '{oid}'"
            )));
        }
    }
    let auto_conf = render_pg_pitr_auto_conf(wal_archive_dir, timeline_id, stop_at_utc, windows)?;
    if windows {
        let q_tar = ps_quote_safe(base_tar_path)?;
        let mut script = String::new();
        script.push_str("# Generated by DB2WORM portable PostgreSQL physical PITR restore kit\n");
        script.push_str("$ErrorActionPreference = 'Stop'\n");
        script.push_str(
            "$PGDATA = if ($env:PGDATA) { $env:PGDATA } else { 'C:\\PGDATA_RestoreTest' }\n",
        );
        script.push_str("if (Test-Path $PGDATA) { throw \"Target PGDATA '$PGDATA' already exists; remove or pick a fresh directory first.\" }\n");
        script.push_str("New-Item -ItemType Directory -Path $PGDATA | Out-Null\n");
        script.push_str(&format!(
            "tar.exe -xf {q_tar} -C $PGDATA; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
        ));
        if !tablespace_tars.is_empty() {
            script.push_str("$tsMap = Join-Path $PGDATA 'tablespace_map'\n");
            script.push_str("if (Test-Path $tsMap) { Remove-Item -LiteralPath $tsMap -Force }\n");
            script.push_str("$pgdataAbs = (Resolve-Path -LiteralPath $PGDATA).Path\n");
            script.push_str("$tblspcRoot = \"${pgdataAbs}_tablespaces\"\n");
            script.push_str("$pgTblspc = Join-Path $pgdataAbs 'pg_tblspc'\n");
            script.push_str("New-Item -ItemType Directory -Path $pgTblspc -Force | Out-Null\n");
            script.push_str("New-Item -ItemType Directory -Path $tblspcRoot -Force | Out-Null\n");
            for (oid, ts_tar) in tablespace_tars {
                let q_ts = ps_quote_safe(ts_tar)?;
                script.push_str(&format!(
                    "$tsDir = Join-Path $tblspcRoot '{oid}'\n\
New-Item -ItemType Directory -Path $tsDir -Force | Out-Null\n\
tar.exe -xf {q_ts} -C $tsDir; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n\
$tsLink = Join-Path $pgTblspc '{oid}'\n\
if (Test-Path $tsLink) {{ Remove-Item -LiteralPath $tsLink -Force }}\n\
New-Item -ItemType Junction -Path $tsLink -Target $tsDir | Out-Null\n"
                ));
            }
        }
        script.push_str("New-Item -ItemType File -Path (Join-Path $PGDATA 'recovery.signal') -Force | Out-Null\n");
        script.push_str("$pitrConf = @'\n");
        script.push_str(&auto_conf);
        script.push_str("'@\n");
        script.push_str("Add-Content -Path (Join-Path $PGDATA 'postgresql.auto.conf') -Value $pitrConf -Encoding UTF8\n");
        script.push_str("Write-Host \"PITR PGDATA prepared at $PGDATA. Start PostgreSQL with pg_ctl.exe -D $PGDATA start.\"\n");
        Ok(script)
    } else {
        let q_tar = shell_quote_safe(base_tar_path)?;
        let mut script = String::new();
        script.push_str("#!/usr/bin/env sh\nset -eu\n");
        script.push_str("# Generated by DB2WORM portable PostgreSQL physical PITR restore kit\n");
        script.push_str("PGDATA=\"${PGDATA:-/var/tmp/pgdata_restore_test}\"\n");
        script.push_str("if [ -e \"$PGDATA\" ]; then echo \"Target PGDATA '$PGDATA' already exists\" >&2; exit 1; fi\n");
        script.push_str("mkdir -p \"$PGDATA\"\nchmod 700 \"$PGDATA\"\n");
        script.push_str(&format!("tar -xf {q_tar} -C \"$PGDATA\"\n"));
        if !tablespace_tars.is_empty() {
            script.push_str("PGDATA_ABS=\"$(cd \"$PGDATA\" && pwd)\"\n");
            script.push_str("rm -f \"$PGDATA_ABS/tablespace_map\"\n");
            script.push_str("mkdir -p \"$PGDATA_ABS/pg_tblspc\"\n");
            script.push_str("TBLSPC_ROOT=\"${PGDATA_ABS}_tablespaces\"\n");
            script.push_str("mkdir -p \"$TBLSPC_ROOT\"\nchmod 700 \"$TBLSPC_ROOT\"\n");
            for (oid, ts_tar) in tablespace_tars {
                let q_ts = shell_quote_safe(ts_tar)?;
                script.push_str(&format!(
                    "mkdir -p \"$TBLSPC_ROOT/{oid}\"\n\
chmod 700 \"$TBLSPC_ROOT/{oid}\"\n\
tar -xf {q_ts} -C \"$TBLSPC_ROOT/{oid}\"\n\
ln -sfn \"$TBLSPC_ROOT/{oid}\" \"$PGDATA_ABS/pg_tblspc/{oid}\"\n"
                ));
            }
        }
        script.push_str(": > \"$PGDATA/recovery.signal\"\n");
        script.push_str("cat >> \"$PGDATA/postgresql.auto.conf\" <<'DB2WORM_PITR_EOF'\n");
        script.push_str(&auto_conf);
        script.push_str("DB2WORM_PITR_EOF\n");
        // Debian and Ubuntu keep the configuration in /etc/postgresql, outside the base backup.
        script.push_str("if [ ! -f \"$PGDATA/postgresql.conf\" ]; then\n");
        script.push_str("  echo \"NOTE: the base backup has no postgresql.conf (Debian/Ubuntu keep it in /etc/postgresql).\" >&2\n");
        script.push_str("  echo \"Before starting, copy postgresql.conf, pg_hba.conf and pg_ident.conf from /etc/postgresql/<version>/<cluster>/ into $PGDATA,\" >&2\n");
        script.push_str("  echo \"remove data_directory, hba_file, ident_file and external_pid_file from the copy, and call /usr/lib/postgresql/<version>/bin/pg_ctl.\" >&2\n");
        script.push_str("fi\n");
        script.push_str("echo \"PITR PGDATA prepared at $PGDATA. Start PostgreSQL with: pg_ctl -D \\\"$PGDATA\\\" start\"\n");
        Ok(script)
    }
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
    create_private_dir_all(extract_dir)?;
    let required_bytes =
        estimate_required_extract_bytes(&[manifest]).saturating_add(hooks.disk_floor_bytes);
    check_available_space(extract_dir, required_bytes)?;

    let mut cleanup_guard = RestoreCleanupGuard::default();
    let archive_tmp = extract_dir.join("_archives");
    create_dir_tracked(&archive_tmp, &mut cleanup_guard)?;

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
        res = backend.read_file_to_local_with_progress(
            &rel,
            &local_archive,
            hooks.transfer_progress.clone(),
        ) => res,
    };
    dl_res?;
    if hooks.is_cancelled() {
        let _ = std::fs::remove_file(&local_archive);
        return Err(RestoreError::Cancelled);
    }

    verify_or_repair_downloaded_archive(
        backend,
        &tier_dir,
        &archive_tmp,
        &local_archive,
        manifest,
        &manifest.archive_file_name,
        hooks,
    )
    .await?;

    // Isolated per-backup extraction dir prevents picking up a stale `globals.sql` from an earlier run (#54).
    let step_dir = extract_dir.join(format!("pg_{}", manifest.backup_id));
    create_dir_tracked(&step_dir, &mut cleanup_guard)?;

    let dump_file = step_dir.join(&manifest.original_file_name);
    let extract_res = extract_verified_archive_step(
        &local_archive,
        &step_dir,
        &dump_file,
        manifest,
        archiver,
        password,
        64 * 1024 * 1024,
        &manifest.original_file_name,
        hooks,
    )
    .await;
    let _ = std::fs::remove_dir(&archive_tmp);
    extract_res?;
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

    info!(file = %dump_path, has_globals = globals_path.is_some(), "Verified and staged backup");
    Ok((dump_path, globals_path))
}

/// Validates a PostgreSQL restore target DB name (rejects leading `-`, control chars, unsafe chars, #48).
pub fn validate_pg_target_db(
    target_db_name: &str,
    allow_overwrite: bool,
    skip_restore_test_suffix_guard: bool,
) -> Result<(), RestoreError> {
    if target_db_name.is_empty()
        || !target_db_name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | ' ' | '.'))
        || db2worm_db_postgres::validate_pg_database_name(target_db_name).is_err()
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
    script.push_str(&format!("createdb --template template0 -- {q_db}\n"));
    script.push_str(
        "# Owners and GRANTs are skipped so the restore works without the original roles. To keep them,\n\
         # create the roles first (globals.sql) and remove --no-owner --no-privileges below.\n",
    );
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
        "createdb.exe --template template0 -- {q_db}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}\n"
    ));
    script.push_str(
        "# Owners and GRANTs are skipped so the restore works without the original roles. To keep them,\n\
         # create the roles first (globals.sql) and remove --no-owner --no-privileges below.\n",
    );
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

/// Creates `dir` for the current user only. A directory that exists already keeps its permissions:
/// it may be `/tmp` or belong to someone else.
pub(crate) fn create_private_dir_all(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    std::fs::create_dir_all(dir)?;
    restrict_dir_permissions(dir);
    Ok(())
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
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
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
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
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

    #[test]
    fn only_a_restore_to_a_time_that_ends_online_may_finish_early() {
        let steps = vec![
            (BackupKind::Full, "/b/f.bak".to_string()),
            (BackupKind::Log, "/b/1.trn".to_string()),
            (BackupKind::Log, "/b/2.trn".to_string()),
        ];
        let finishes_early = |stop_at_utc, recovery_clause| {
            generate_mssql_restore_script_with_options(
                "App_RestoreTest",
                &steps,
                &MsSqlRestoreScriptOptions {
                    stop_at_utc,
                    recovery_clause,
                    ..Default::default()
                },
            )
            .unwrap()
            .contains("= 'RESTORING'")
        };
        let time = Some(Utc::now());
        assert!(finishes_early(time, MsSqlRecoveryClause::Recovery));
        assert!(!finishes_early(None, MsSqlRecoveryClause::Recovery));
        assert!(!finishes_early(time, MsSqlRecoveryClause::NoRecovery));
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
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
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
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
            let pw = SecretString::new("HookTestPassword!2026");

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
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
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
                    ..Default::default()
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

            // The archive password was changed after this backup: previous ones are tried in order.
            let new_pw = SecretString::new("New-Password-2027");
            let previous = [SecretString::new("Never-Used-1"), pw.clone()];
            let warnings = Mutex::new(Vec::new());
            let on_warn = |msg: &str| warnings.lock().unwrap().push(msg.to_string());
            for (usable, dir_name) in [
                (&previous[..], "pg_prev_ok"),
                (&previous[..1], "pg_prev_no"),
            ] {
                let res = stage_and_decrypt_postgres_dump_with_hooks(
                    &backend,
                    "DB2WORM",
                    &pg_7z_manifest,
                    None,
                    Some(&archiver),
                    Some(&new_pw),
                    &dir.path().join(dir_name),
                    &RestoreStageHooks {
                        on_warning: Some(&on_warn),
                        previous_passwords: usable,
                        ..Default::default()
                    },
                )
                .await;
                assert_eq!(res.is_ok(), usable.len() == 2, "{dir_name}: {res:?}");
            }
            let warnings = warnings.into_inner().unwrap();
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains("previous archive password"));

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
                    ..Default::default()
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
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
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
                    ..Default::default()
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
                    ..Default::default()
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

    #[tokio::test]
    async fn lzlab_auto_repair_lzf_and_lzl_unpack_restore_e2e() {
        use db2worm_archiver::{LzLabArchiver, LzLabConfig, lzlab::mock_lzlab};
        use db2worm_core::{
            ArchiveCodec, LzLabProfile, MANIFEST_SCHEMA_VERSION_V2, RecoveryProtectionStatus,
            RecoverySidecarFormat, RecoverySidecarMetadata, sha256_file,
        };
        use db2worm_storage::{
            LocalStorageBackend, UploadOptions, upload_backup_atomic_with_options,
        };
        use std::sync::Mutex as StdMutex;

        let bin = mock_lzlab::build_mock_lzlab_binary();
        let lzlab = LzLabArchiver::new(LzLabConfig::new(bin)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let nas_root = dir.path().join("nas");
        let backend = LocalStorageBackend::new(nas_root.clone()).unwrap();

        // 1. Raw `.bak` + `.lzf` sidecar: corrupt the `.bak` on NAS -> auto-repair via `.lzf` recovers exact bytes!
        let src_dir = dir.path().join("src1");
        std::fs::create_dir_all(&src_dir).unwrap();
        let raw_bak = src_dir.join("orders_full.bak");
        let orig_bytes = b"MSSQL-FULL-BACKUP-BYTES-1234567890-PAYLOAD".repeat(64);
        std::fs::write(&raw_bak, &orig_bytes).unwrap();
        let (bak_sha, bak_len) = sha256_file(&raw_bak).unwrap();
        let lzf_local = src_dir.join("orders_full.bak.lzf");
        let sc_out = lzlab
            .protect_file(
                &raw_bak,
                &lzf_local,
                32,
                &bak_sha,
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap();

        let now = Utc::now();
        let m_lzf = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "orders".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "orders_full.bak".to_string(),
            archive_size_bytes: bak_len,
            archive_sha256: bak_sha.clone(),
            original_file_name: "orders_full.bak".to_string(),
            original_size_bytes: bak_len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * db2worm_core::GIB,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "00000000-0000-0000-0000-000000000010".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "00000000-0000-0000-0000-000000000020".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "1.0.0-rc.17".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: Some(ArchiveCodec::None),
            original_sha256: Some(bak_sha.clone()),
            recovery_sidecar: Some(RecoverySidecarMetadata {
                file_name: "orders_full.bak.lzf".to_string(),
                size_bytes: sc_out.sidecar_size_bytes,
                sha256: sc_out.sidecar_sha256.clone(),
                format: RecoverySidecarFormat::Lzrf01,
                parity_k: 32,
                tool_version: "0.7.2".to_string(),
                tool_sha256: None,
                status: db2worm_core::RecoveryProtectionStatus::Verified,
            }),
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        let up = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &raw_bak,
            &m_lzf,
            &UploadOptions {
                local_recovery_sidecar_path: Some(lzf_local),
                ..UploadOptions::default()
            },
        )
        .await
        .unwrap();

        let plan = build_mssql_plan_from_manifests(std::slice::from_ref(&m_lzf), None).unwrap();

        // 1a. Missing sidecar on intact archive NEVER blocks restore even without LZLab!
        let intact_nas = nas_root.join(up.recovery_sidecar_rel_path.clone().unwrap());
        let saved_lzf_bytes = std::fs::read(&intact_nas).unwrap();
        std::fs::remove_file(&intact_nas).unwrap();
        let intact_out = dir.path().join("restore_intact_no_lzf");
        let staged_intact = stage_and_decrypt_chain_with_hooks(
            &backend,
            "DB2WORM",
            std::slice::from_ref(&m_lzf),
            None,
            &plan,
            None,
            None,
            &intact_out,
            &RestoreStageHooks::default(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&staged_intact[0].1).unwrap(), orig_bytes);

        // 1b. Put `.lzf` back and corrupt the `.bak` on NAS -> auto-repair recovers exact bytes and emits warning!
        std::fs::write(&intact_nas, &saved_lzf_bytes).unwrap();
        let remote_bak = nas_root.join(&up.archive_rel_path);
        let mut damaged_bak = std::fs::read(&remote_bak).unwrap();
        damaged_bak[42] ^= 0xFF;
        std::fs::write(&remote_bak, &damaged_bak).unwrap();

        let warnings = StdMutex::new(Vec::<String>::new());
        let on_warn = |msg: &str| warnings.lock().unwrap().push(msg.to_string());
        let repaired_out = dir.path().join("restore_repaired_lzf");
        let staged_rep = stage_and_decrypt_chain_with_hooks(
            &backend,
            "DB2WORM",
            std::slice::from_ref(&m_lzf),
            None,
            &plan,
            None,
            None,
            &repaired_out,
            &RestoreStageHooks {
                lzlab: Some(&lzlab),
                on_warning: Some(&on_warn),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&staged_rep[0].1).unwrap(), orig_bytes);
        assert_eq!(warnings.lock().unwrap().len(), 1);
        assert!(warnings.lock().unwrap()[0].contains("automatically repaired"));

        // 2. PostgreSQL `.lzl` + `.lzr` (Beta): corrupt `.lzl` on NAS -> auto-repair + unpack-verified!
        let pg_src = dir.path().join("pg_src");
        std::fs::create_dir_all(&pg_src).unwrap();
        let pg_dump = pg_src.join("shop.dump");
        let pg_bytes = b"PGDMP-POSTGRES-SNAPSHOT-CONTENT-987654321".repeat(32);
        std::fs::write(&pg_dump, &pg_bytes).unwrap();
        let pg_lzl = pg_src.join("shop_full.lzl");
        let pg_lzr = pg_src.join("shop_full.lzr");
        let packed = lzlab
            .pack_verified_with_codec(
                &pg_dump,
                &pg_lzl,
                &pg_lzr,
                LzLabProfile::Compact,
                db2worm_core::LzLabCodec::Lz4,
                2,
                32,
                None,
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap();

        let m_pg = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "shop".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "shop_full.lzl".to_string(),
            archive_size_bytes: packed.archive_size_bytes,
            archive_sha256: packed.archive_sha256.clone(),
            original_file_name: "shop.dump".to_string(),
            original_size_bytes: packed.original_size_bytes,
            encrypted: false,
            header_encrypted: false,
            compression_level: 2,
            server_free_bytes: 100 * db2worm_core::GIB,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.17".to_string(),
            source_id: None,
            pg_globals_status: Some(PgGlobalsStatus::Skipped),
            archive_codec: Some(ArchiveCodec::LzLabV1),
            original_sha256: Some(packed.original_sha256.clone()),
            recovery_sidecar: Some(RecoverySidecarMetadata {
                file_name: "shop_full.lzr".to_string(),
                size_bytes: packed.sidecar_size_bytes,
                sha256: packed.sidecar_sha256.clone(),
                format: RecoverySidecarFormat::Lzlr01,
                parity_k: 32,
                tool_version: "0.7.2".to_string(),
                tool_sha256: None,
                status: RecoveryProtectionStatus::Verified,
            }),
            lzlab_variant: Some(db2worm_core::LzLabArchiveVariant {
                profile: LzLabProfile::Compact,
                codec: db2worm_core::LzLabCodec::Lz4,
            }),
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        let pg_up = upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &pg_lzl,
            &m_pg,
            &UploadOptions {
                local_recovery_sidecar_path: Some(pg_lzr),
                ..UploadOptions::default()
            },
        )
        .await
        .unwrap();

        // Missing LZLab on `.lzl` fails cleanly with actionable error
        let pg_no_lz_err = stage_and_decrypt_postgres_dump_with_hooks(
            &backend,
            "DB2WORM",
            &m_pg,
            None,
            None,
            None,
            &dir.path().join("pg_no_lz"),
            &RestoreStageHooks::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(pg_no_lz_err, RestoreError::LzLab(_)));

        // Corrupt `.lzl` on NAS -> auto-repaired via `.lzr` + unpacked cleanly!
        let remote_lzl = nas_root.join(&pg_up.archive_rel_path);
        let mut damaged_lzl = std::fs::read(&remote_lzl).unwrap();
        damaged_lzl[90] ^= 0xAA;
        std::fs::write(&remote_lzl, &damaged_lzl).unwrap();

        let (restored_dump, _) = stage_and_decrypt_postgres_dump_with_hooks(
            &backend,
            "DB2WORM",
            &m_pg,
            None,
            None,
            None,
            &dir.path().join("pg_repaired_out"),
            &RestoreStageHooks {
                lzlab: Some(&lzlab),
                on_warning: Some(&on_warn),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&restored_dump).unwrap(), pg_bytes);
        assert_eq!(warnings.lock().unwrap().len(), 2);

        // 2b. LZLab 0.7.5 Hybrid `.lzl` backup unpacks with `--decode-threads 4` via `unpack_verified_for_variant`.
        let bin_075 = mock_lzlab::build_mock_lzlab_075_binary();
        let lzlab_075 = LzLabArchiver::new(
            LzLabConfig::new(bin_075)
                .with_audit_threads(4)
                .with_decode_threads(4),
        )
        .unwrap();
        let hyb_lzl = pg_src.join("shop_hybrid.lzl");
        let hyb_lzr = pg_src.join("shop_hybrid.lzr");
        let packed_hyb = lzlab_075
            .pack_verified_with_codec(
                &pg_dump,
                &hyb_lzl,
                &hyb_lzr,
                LzLabProfile::Hybrid,
                db2worm_core::LzLabCodec::Zstd,
                2,
                32,
                None,
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap();
        let mut m_hyb = m_pg.clone();
        m_hyb.backup_id = BackupId::new();
        m_hyb.archive_file_name = "shop_hybrid.lzl".to_string();
        m_hyb.archive_size_bytes = packed_hyb.archive_size_bytes;
        m_hyb.archive_sha256 = packed_hyb.archive_sha256.clone();
        m_hyb.recovery_sidecar = Some(RecoverySidecarMetadata {
            file_name: "shop_hybrid.lzr".to_string(),
            size_bytes: packed_hyb.sidecar_size_bytes,
            sha256: packed_hyb.sidecar_sha256.clone(),
            format: RecoverySidecarFormat::Lzlr01,
            parity_k: 32,
            tool_version: "0.7.5".to_string(),
            tool_sha256: None,
            status: RecoveryProtectionStatus::Verified,
        });
        m_hyb.lzlab_variant = Some(db2worm_core::LzLabArchiveVariant {
            profile: LzLabProfile::Hybrid,
            codec: db2worm_core::LzLabCodec::Zstd,
        });
        upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &hyb_lzl,
            &m_hyb,
            &UploadOptions {
                local_recovery_sidecar_path: Some(hyb_lzr),
                ..UploadOptions::default()
            },
        )
        .await
        .unwrap();
        let (hyb_out, _) = stage_and_decrypt_postgres_dump_with_hooks(
            &backend,
            "DB2WORM",
            &m_hyb,
            None,
            None,
            None,
            &dir.path().join("pg_hybrid_out"),
            &RestoreStageHooks {
                lzlab: Some(&lzlab_075),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&hyb_out).unwrap(), pg_bytes);

        // 3. Failure & cancellation paths for LZLab repair and unpack
        // 3a. Damaged `.bak` without configured LZLab surfaces RepairableChecksumMismatch hint.
        let no_lz_damaged = stage_and_decrypt_chain_with_hooks(
            &backend,
            "DB2WORM",
            std::slice::from_ref(&m_lzf),
            None,
            &plan,
            None,
            None,
            &dir.path().join("restore_damaged_no_lz"),
            &RestoreStageHooks::default(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            no_lz_damaged,
            RestoreError::RepairableChecksumMismatch { .. }
        ));

        // 3b. Damaged `.bak` with corrupted `.lzf` sidecar surfaces RepairFailed detail.
        std::fs::write(&intact_nas, b"corrupted-lzf-sidecar-bytes").unwrap();
        let bad_lzf_err = stage_and_decrypt_chain_with_hooks(
            &backend,
            "DB2WORM",
            std::slice::from_ref(&m_lzf),
            None,
            &plan,
            None,
            None,
            &dir.path().join("restore_corrupt_lzf"),
            &RestoreStageHooks {
                lzlab: Some(&lzlab),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(bad_lzf_err, RestoreError::RepairFailed { .. }));

        // 3c. Damaged `.bak` with missing `.lzf` sidecar surfaces RepairFailed download detail.
        std::fs::remove_file(&intact_nas).unwrap();
        let missing_lzf_err = stage_and_decrypt_chain_with_hooks(
            &backend,
            "DB2WORM",
            std::slice::from_ref(&m_lzf),
            None,
            &plan,
            None,
            None,
            &dir.path().join("restore_missing_lzf"),
            &RestoreStageHooks {
                lzlab: Some(&lzlab),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(missing_lzf_err, RestoreError::RepairFailed { .. }));

        // 3d. `.lzl` manifest missing `original_sha256` fails validation cleanly.
        let no_orig_copy = dir.path().join("no_orig_shop.lzl");
        std::fs::copy(&pg_lzl, &no_orig_copy).unwrap();
        let mut m_pg_no_orig = m_pg.clone();
        m_pg_no_orig.original_sha256 = None;
        let no_orig_err = extract_verified_archive_step(
            &no_orig_copy,
            &dir.path().join("no_orig_step"),
            &dir.path().join("no_orig_step").join("shop.dump"),
            &m_pg_no_orig,
            None,
            None,
            0,
            "shop.dump",
            &RestoreStageHooks {
                lzlab: Some(&lzlab),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            no_orig_err,
            RestoreError::Core(db2worm_core::CoreError::InvalidManifest(_))
        ));

        // 3e. `.lzl` unpack cancellation & unpack error propagation.
        let cancel_copy = dir.path().join("cancel_shop.lzl");
        std::fs::copy(&pg_lzl, &cancel_copy).unwrap();
        let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let cancel_hooks = RestoreStageHooks {
            cancel_flag: Some(cancel_flag),
            lzlab: Some(&lzlab),
            ..Default::default()
        };
        assert!(matches!(
            extract_verified_archive_step(
                &cancel_copy,
                &dir.path().join("cancel_step"),
                &dir.path().join("cancel_step").join("shop.dump"),
                &m_pg,
                None,
                None,
                0,
                "shop.dump",
                &cancel_hooks,
            )
            .await,
            Err(RestoreError::Cancelled)
        ));

        let bad_len_copy = dir.path().join("bad_len_shop.lzl");
        std::fs::copy(&pg_lzl, &bad_len_copy).unwrap();
        let mut m_pg_bad_len = m_pg.clone();
        m_pg_bad_len.original_size_bytes += 1;
        assert!(matches!(
            extract_verified_archive_step(
                &bad_len_copy,
                &dir.path().join("bad_len_step"),
                &dir.path().join("bad_len_step").join("shop.dump"),
                &m_pg_bad_len,
                None,
                None,
                0,
                "shop.dump",
                &RestoreStageHooks {
                    lzlab: Some(&lzlab),
                    ..Default::default()
                },
            )
            .await,
            Err(RestoreError::LzLab(_))
        ));

        // 3f. `.7z` step without SevenZipArchiver fails with ArchiverError::BinaryNotFound.
        let fake_7z = dir.path().join("missing_7z_bin.7z");
        std::fs::write(&fake_7z, b"7z").unwrap();
        let mut m_7z = m_lzf.clone();
        m_7z.archive_file_name = "missing_7z_bin.7z".to_string();
        m_7z.archive_codec = Some(ArchiveCodec::SevenZip);
        assert!(matches!(
            extract_verified_archive_step(
                &fake_7z,
                &dir.path().join("no_7z_step"),
                &dir.path().join("no_7z_step").join("orders.bak"),
                &m_7z,
                None,
                None,
                0,
                "orders.bak",
                &RestoreStageHooks::default(),
            )
            .await,
            Err(RestoreError::Archiver(ArchiverError::BinaryNotFound))
        ));

        // 3g. Pre-cancelled verify_or_repair_downloaded_archive returns Cancelled cleanly.
        let verify_cancel_copy = dir.path().join("verify_cancel.lzl");
        std::fs::copy(&pg_lzl, &verify_cancel_copy).unwrap();
        assert!(matches!(
            verify_or_repair_downloaded_archive(
                &backend,
                "DB2WORM/shop/FULL",
                dir.path(),
                &verify_cancel_copy,
                &m_pg,
                "shop.lzl",
                &cancel_hooks,
            )
            .await,
            Err(RestoreError::Cancelled)
        ));

        // 4. Tail-truncated archive with intact `.lzf` sidecar is retained during timeline
        //    reconstruction (with a non-fatal diagnostic) and auto-repaired on restore.
        let trunc_dir = tempfile::tempdir().unwrap();
        let trunc_backend = LocalStorageBackend::new(trunc_dir.path()).unwrap();
        let trunc_payload = b"TRUNCATED-ARCHIVE-PARITY-RECOVERY-TEST-PAYLOAD".repeat(32);
        let trunc_orig = trunc_dir.path().join("src_trunc.bak");
        std::fs::write(&trunc_orig, &trunc_payload).unwrap();
        let (trunc_sha, trunc_len) = db2worm_core::sha256_file(&trunc_orig).unwrap();
        let trunc_lzf = trunc_dir.path().join("src_trunc.bak.lzf");
        let trunc_sc = lzlab
            .protect_file(
                &trunc_orig,
                &trunc_lzf,
                32,
                &trunc_sha,
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap();
        let mut m_trunc = m_lzf.clone();
        m_trunc.backup_id = BackupId::new();
        m_trunc.archive_file_name = "trunc_full.bak".to_string();
        m_trunc.original_file_name = "trunc_full.bak".to_string();
        m_trunc.original_size_bytes = trunc_len;
        m_trunc.archive_size_bytes = trunc_len;
        m_trunc.archive_sha256 = trunc_sha;
        m_trunc.recovery_sidecar = Some(db2worm_core::RecoverySidecarMetadata {
            file_name: "trunc_full.bak.lzf".to_string(),
            size_bytes: trunc_sc.sidecar_size_bytes,
            sha256: trunc_sc.sidecar_sha256,
            format: RecoverySidecarFormat::Lzrf01,
            parity_k: 32,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: db2worm_core::RecoveryProtectionStatus::Verified,
        });
        let tier = trunc_dir.path().join("DB2WORM").join("orders").join("FULL");
        std::fs::create_dir_all(&tier).unwrap();
        // Write a tail-truncated (shorter) archive beside the intact `.lzf` sidecar & manifest
        std::fs::write(
            tier.join(&m_trunc.archive_file_name),
            &trunc_payload[..trunc_payload.len() / 2],
        )
        .unwrap();
        std::fs::copy(&trunc_lzf, tier.join("trunc_full.bak.lzf")).unwrap();
        std::fs::write(
            tier.join(m_trunc.manifest_file_name()),
            m_trunc.to_pretty_json().unwrap(),
        )
        .unwrap();

        let rec_report = reconstruct_all_timelines_with_diagnostics(&trunc_backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(rec_report.timelines.len(), 1);
        assert!(
            rec_report
                .diagnostics
                .iter()
                .any(|d| !d.is_storage_error && d.reason.contains("retained because intact LZLab"))
        );
        let trunc_plan =
            build_mssql_plan_from_manifests(&rec_report.timelines[0].manifests, None).unwrap();
        let repaired_trunc = stage_and_decrypt_chain_with_hooks(
            &trunc_backend,
            "DB2WORM",
            &rec_report.timelines[0].manifests,
            Some(&rec_report.timelines[0].manifest_dirs),
            &trunc_plan,
            None,
            None,
            &trunc_dir.path().join("repaired_trunc_out"),
            &RestoreStageHooks {
                lzlab: Some(&lzlab),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&repaired_trunc[0].1).unwrap(), trunc_payload);
    }

    #[test]
    fn mutation_hardening_covers_raw_flags_stopat_wrapper_legacy_note_and_pg_hyphen() {
        let now = Utc::now();
        // 1. Kill `is_raw_unarchived_manifest` `||` -> `&&` mutants: each flag alone MUST return false.
        let mut raw_m = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "erp_full.bak".to_string(),
            archive_size_bytes: 10,
            archive_sha256: "a".repeat(64),
            original_file_name: "erp_full.bak".to_string(),
            original_size_bytes: 10,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.22".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        assert!(is_raw_unarchived_manifest(&raw_m));
        let mut only_enc = raw_m.clone();
        only_enc.encrypted = true;
        assert!(!is_raw_unarchived_manifest(&only_enc));
        let mut only_hdr = raw_m.clone();
        only_hdr.header_encrypted = true;
        assert!(!is_raw_unarchived_manifest(&only_hdr));
        raw_m.compression_level = 1;
        assert!(!is_raw_unarchived_manifest(&raw_m));

        // 2. Kill `generate_mssql_restore_script` deleted `stop_at_utc` field mutant.
        let steps = vec![
            (BackupKind::Full, r"C:\restore\erp.bak".to_string()),
            (BackupKind::Log, r"C:\restore\erp.trn".to_string()),
        ];
        let sql_stopat =
            generate_mssql_restore_script("erp_RestoreTest", false, &steps, Some(now)).unwrap();
        assert!(sql_stopat.contains("STOPAT ="));
        // The time may already be reached by an earlier log; every later step then has to stay out.
        assert!(sql_stopat.contains(
            "IF DATABASEPROPERTYEX(N'erp_RestoreTest', 'Status') = 'RESTORING'\n    RESTORE LOG"
        ));
        assert!(sql_stopat.contains("= 'RESTORING'\n    RESTORE DATABASE"));

        // 3. Kill `generate_mssql_restore_script_with_options` `!full_has_logical && !opts.allow_overwrite` mutant.
        let sql_overwrite_legacy = generate_mssql_restore_script_with_options(
            "erp",
            &steps[..1],
            &MsSqlRestoreScriptOptions {
                allow_overwrite: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            !sql_overwrite_legacy.contains("Legacy manifest lacks RESTORE FILELISTONLY"),
            "allow_overwrite=true must not emit side-by-side legacy FILELISTONLY note"
        );
        let logical = vec![MsSqlLogicalFile {
            logical_name: "erp".to_string(),
            physical_name: r"C:\Data\erp.mdf".to_string(),
            file_type: "D".to_string(),
            size_bytes: Some(1024),
        }];
        let sql_with_logical = generate_mssql_restore_script_with_options(
            "erp_RestoreTest",
            &steps[..1],
            &MsSqlRestoreScriptOptions {
                allow_overwrite: false,
                logical_files: &logical,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            !sql_with_logical.contains("Legacy manifest lacks RESTORE FILELISTONLY"),
            "present logical_files must not emit legacy FILELISTONLY note"
        );
        let sql_side_by_side_legacy = generate_mssql_restore_script_with_options(
            "erp_RestoreTest",
            &steps[..1],
            &MsSqlRestoreScriptOptions {
                allow_overwrite: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(sql_side_by_side_legacy.contains("Legacy manifest lacks RESTORE FILELISTONLY"));

        // 4. Kill `validate_pg_target_db` `b == b'-'` -> `b != b'-'` mutant.
        assert!(validate_pg_target_db("my-app_RestoreTest", false, false).is_ok());
        for name in ["erp.prod", "büro"] {
            assert!(validate_pg_target_db(name, true, false).is_ok(), "{name}");
        }
        for name in ["-erp", " erp", "a;b", "a'b", ""] {
            assert!(validate_pg_target_db(name, true, false).is_err(), "{name}");
        }
        assert!(matches!(
            validate_pg_target_db("my$app_RestoreTest", false, false),
            Err(RestoreError::InvalidTargetName(_))
        ));
    }

    #[tokio::test]
    async fn postgres_physical_pitr_plan_reconstruction_staging_and_scripts_work_end_to_end() {
        let dir = tempfile::tempdir().unwrap();
        let nas = dir.path().join("nas");
        std::fs::create_dir_all(dir.path().join("sub")).unwrap();
        // Deliberately non-canonical path (`sub/..`) to verify canonicalization of staged PITR paths.
        let out = dir.path().join("sub").join("..").join("restore_out");
        let full_dir = nas.join("DB2WORM").join("pgcluster").join("FULL");
        let log_dir = nas.join("DB2WORM").join("pgcluster").join("LOG");
        std::fs::create_dir_all(&full_dir).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();

        let t_before = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 21, 9, 0, 0).unwrap();
        let t0 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 21, 10, 0, 0).unwrap();
        let t1 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 21, 10, 5, 0).unwrap();
        let t2 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 21, 10, 10, 0).unwrap();
        let t3 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 21, 10, 15, 0).unwrap();

        let base_bytes = b"simulated-pg-base-tar-payload";
        let wal1_bytes = b"wal-segment-000000010000000000000002";
        let wal2_bytes = b"wal-segment-000000010000000000000003";
        let hist_old_bytes = b"1\t0/2000000\told-history\n";
        let hist_new_bytes = b"1\t0/3000000\tnew-history\n";
        let bkp_hist_bytes = b"START WAL LOCATION: 0/2000028\n";
        std::fs::write(full_dir.join("base.tar"), base_bytes).unwrap();
        std::fs::write(full_dir.join("logical_before.dump"), base_bytes).unwrap();
        std::fs::write(full_dir.join("logical_newer.dump"), base_bytes).unwrap();
        std::fs::write(log_dir.join("w1.wal"), wal1_bytes).unwrap();
        std::fs::write(log_dir.join("w2.wal"), wal2_bytes).unwrap();
        std::fs::write(log_dir.join("h_old.history"), hist_old_bytes).unwrap();
        std::fs::write(log_dir.join("h_new.history"), hist_new_bytes).unwrap();
        std::fs::write(log_dir.join("b1.backup"), bkp_hist_bytes).unwrap();

        let mk_pg_m =
            |kind: BackupKind,
             created: DateTime<Utc>,
             arch_name: &str,
             orig_name: &str,
             bytes: &[u8],
             pitr: Option<db2worm_core::PgPitrMetadata>| BackupManifest {
                schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
                backup_id: BackupId::new(),
                engine: DatabaseEngine::PostgreSql,
                database_name: "pgcluster".to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: created,
                created_at_epoch: created.timestamp(),
                archive_file_name: arch_name.to_string(),
                archive_size_bytes: bytes.len() as u64,
                archive_sha256: db2worm_storage::sha256_hex(bytes),
                original_file_name: orig_name.to_string(),
                original_size_bytes: bytes.len() as u64,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 1024 * 1024,
                worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
                mssql_lsn: None,
                tool_version: "1.0.0-rc.22".to_string(),
                source_id: None,
                pg_globals_status: None,
                archive_codec: Some(ArchiveCodec::None),
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: pitr,
            };

        let m_base = mk_pg_m(
            BackupKind::Full,
            t0,
            "base.tar",
            "base.tar",
            base_bytes,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000002".to_string()),
                stop_wal: Some("000000010000000000000002".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(base_bytes.len() as u64 + 1024),
                system_identifier: None,
                wal_commits_inspected: true,
            }),
        );
        let m_wal1 = mk_pg_m(
            BackupKind::Log,
            t1,
            "w1.wal",
            "000000010000000000000002",
            wal1_bytes,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000002".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: Some(t1),
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: true,
            }),
        );
        let m_wal2 = mk_pg_m(
            BackupKind::Log,
            t2,
            "w2.wal",
            "000000010000000000000003",
            wal2_bytes,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000003".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: Some(t2),
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: true,
            }),
        );
        let m_hist_old = mk_pg_m(
            BackupKind::Log,
            t1,
            "h_old.history",
            "0000000a.history",
            hist_old_bytes,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 10,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: None,
                auxiliary_file_name: Some("0000000a.history".to_string()),
                wal_segsize_bytes: None,
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: true,
            }),
        );
        let m_hist_new = mk_pg_m(
            BackupKind::Log,
            t2,
            "h_new.history",
            "0000000A.history",
            hist_new_bytes,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 10,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: None,
                auxiliary_file_name: Some("0000000A.history".to_string()),
                wal_segsize_bytes: None,
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: true,
            }),
        );
        let m_bkp_hist = mk_pg_m(
            BackupKind::Log,
            t1,
            "b1.backup",
            "000000010000000000000002.00000028.backup",
            bkp_hist_bytes,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: None,
                auxiliary_file_name: Some("000000010000000000000002.00000028.backup".to_string()),
                wal_segsize_bytes: None,
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: true,
            }),
        );

        // Verify `estimate_required_extract_bytes` budgets aggregate physical member size (e.g. 10 GiB tablespace)
        let mut big_ts_base = m_base.clone();
        big_ts_base
            .pg_pitr
            .as_mut()
            .unwrap()
            .total_uncompressed_bytes = Some(10 * 1024 * 1024 * 1024);
        assert_eq!(
            estimate_required_extract_bytes(&[&big_ts_base]),
            10 * 1024 * 1024 * 1024 + big_ts_base.archive_size_bytes
        );
        let mut small_ts_base = m_base.clone();
        small_ts_base
            .pg_pitr
            .as_mut()
            .unwrap()
            .total_uncompressed_bytes = Some(1);
        assert_eq!(
            estimate_required_extract_bytes(&[&small_ts_base]),
            small_ts_base.original_size_bytes + small_ts_base.archive_size_bytes
        );

        // Verify `.wal`, `.history`, `.backup` raw detection on V1 manifests + separation from logical `select_latest_postgres_manifest`
        for raw_src in [&m_wal1, &m_hist_new, &m_bkp_hist] {
            let mut raw_v1 = raw_src.clone();
            raw_v1.schema_version = db2worm_core::MANIFEST_SCHEMA_VERSION;
            raw_v1.archive_codec = None;
            assert!(is_raw_unarchived_manifest(&raw_v1));
        }

        let mut logical_before = m_base.clone();
        logical_before.backup_id = BackupId::new();
        logical_before.created_at_utc = t_before;
        logical_before.created_at_epoch = t_before.timestamp();
        logical_before.pg_pitr = None;
        logical_before.pg_globals_status = Some(db2worm_core::PgGlobalsStatus::Included);
        logical_before.archive_file_name = "logical_before.dump".to_string();
        logical_before.original_file_name = "logical_before.dump".to_string();

        let mut logical_eq = logical_before.clone();
        logical_eq.backup_id = BackupId::new();
        logical_eq.created_at_utc = t2;
        logical_eq.created_at_epoch = t2.timestamp();
        logical_eq.archive_file_name = "logical_eq.dump".to_string();

        let mut logical_newer = logical_before.clone();
        logical_newer.backup_id = BackupId::new();
        logical_newer.created_at_utc = t3;
        logical_newer.created_at_epoch = t3.timestamp();
        logical_newer.archive_file_name = "logical_newer.dump".to_string();

        assert_eq!(
            select_latest_postgres_manifest(&[m_base.clone(), logical_before.clone()], None)
                .unwrap()
                .archive_file_name,
            "logical_before.dump"
        );
        assert!(select_latest_postgres_manifest(std::slice::from_ref(&m_base), None).is_err());
        assert!(has_postgres_pitr_manifests(std::slice::from_ref(&m_base)));
        assert!(!has_postgres_pitr_manifests(std::slice::from_ref(
            &logical_before
        )));
        let mut fake_mssql = logical_before.clone();
        fake_mssql.engine = DatabaseEngine::MsSql;
        assert!(!has_postgres_pitr_manifests(std::slice::from_ref(
            &fake_mssql
        )));

        // Mixed-timeline strategy selection (before physical base, inside PITR range, equal timestamp, newer logical, broken physical fallback)
        assert!(select_postgres_restore_strategy(&[], None).is_err());
        assert!(matches!(
            select_postgres_restore_strategy(std::slice::from_ref(&logical_before), None).unwrap(),
            PgRestoreStrategy::LogicalDump(m) if m.archive_file_name == "logical_before.dump"
        ));
        assert!(matches!(
            select_postgres_restore_strategy(
                &[logical_before.clone(), m_base.clone(), m_wal1.clone(), m_wal2.clone()],
                Some(t_before)
            )
            .unwrap(),
            PgRestoreStrategy::LogicalDump(m) if m.archive_file_name == "logical_before.dump"
        ));
        assert!(matches!(
            select_postgres_restore_strategy(
                &[logical_eq.clone(), m_base.clone(), m_wal1.clone(), m_wal2.clone()],
                Some(t2)
            )
            .unwrap(),
            PgRestoreStrategy::PhysicalPitr(p) if p.covered_until_utc == t2
        ));
        assert!(matches!(
            select_postgres_restore_strategy(
                &[logical_newer.clone(), m_base.clone(), m_wal1.clone(), m_wal2.clone()],
                None
            )
            .unwrap(),
            PgRestoreStrategy::LogicalDump(m) if m.archive_file_name == "logical_newer.dump"
        ));
        assert!(matches!(
            select_postgres_restore_strategy(
                &[logical_before.clone(), m_base.clone(), m_wal2.clone()],
                None
            )
            .unwrap(),
            PgRestoreStrategy::LogicalDump(m) if m.archive_file_name == "logical_before.dump"
        ));
        assert!(select_postgres_restore_strategy(&[m_base.clone(), m_wal2.clone()], None).is_err());
        // The fallback to an older dump is explained; a regular choice needs no warning.
        let gapped = [logical_before.clone(), m_base.clone(), m_wal2.clone()];
        assert!(
            postgres_logical_fallback_warning(&gapped, None, &logical_before)
                .is_some_and(|w| w.contains("point-in-time recovery is not possible"))
        );
        let intact = [
            logical_newer.clone(),
            m_base.clone(),
            m_wal1.clone(),
            m_wal2.clone(),
        ];
        assert!(postgres_logical_fallback_warning(&intact, None, &logical_newer).is_none());
        assert!(
            postgres_logical_fallback_warning(
                std::slice::from_ref(&logical_before),
                None,
                &logical_before
            )
            .is_none()
        );

        // Timeline-history manifest selection deduplicates newer-wins regardless of input order and
        // ignores non-history, non-PG, and non-LOG manifests (kills `|| -> &&` mutants).
        let mut fake_mssql_hist = m_hist_new.clone();
        fake_mssql_hist.engine = DatabaseEngine::MsSql;
        fake_mssql_hist
            .pg_pitr
            .as_mut()
            .unwrap()
            .auxiliary_file_name = Some("0000000B.history".to_string());
        let mut fake_pg_full_hist = m_hist_new.clone();
        fake_pg_full_hist.backup_kind = BackupKind::Full;
        fake_pg_full_hist
            .pg_pitr
            .as_mut()
            .unwrap()
            .auxiliary_file_name = Some("0000000C.history".to_string());
        let hist_fwd_input = [
            fake_mssql.clone(),
            fake_mssql_hist,
            fake_pg_full_hist,
            m_base.clone(),
            m_bkp_hist.clone(),
            m_hist_old.clone(),
            m_hist_new.clone(),
        ];
        let hist_rev_input = [m_hist_new.clone(), m_hist_old.clone(), m_bkp_hist.clone()];
        let hist_fwd = select_pg_timeline_history_manifests(&hist_fwd_input, None);
        let hist_rev = select_pg_timeline_history_manifests(&hist_rev_input, None);
        assert_eq!(hist_fwd.len(), 1);
        assert_eq!(hist_fwd[0].0, "0000000A.history");
        assert_eq!(hist_fwd[0].1.archive_file_name, "h_new.history");
        assert_eq!(hist_rev.len(), 1);
        assert_eq!(hist_rev[0].1.archive_file_name, "h_new.history");

        let labelled = |m: &BackupManifest, name: &str, id: u64| {
            let mut m = m.clone();
            m.archive_file_name = name.to_string();
            m.pg_pitr.as_mut().unwrap().system_identifier = Some(id);
            m
        };
        let selected = |input: &[BackupManifest], id| {
            select_pg_timeline_history_manifests(input, id)
                .into_iter()
                .map(|(_, m)| m.archive_file_name.clone())
                .collect::<Vec<_>>()
        };
        let own = labelled(&m_hist_old, "own.history", 1);
        let foreign = labelled(&m_hist_new, "foreign.history", 2);
        for input in [
            [own.clone(), m_hist_new.clone(), foreign.clone()],
            [foreign.clone(), m_hist_new.clone(), own.clone()],
        ] {
            assert_eq!(selected(&input, Some(1)), ["own.history"]);
            assert_eq!(selected(&input, Some(3)), ["h_new.history"]);
        }
        assert!(selected(std::slice::from_ref(&foreign), Some(1)).is_empty());

        // Custom 64 MiB segsize wraparound (`0x3F -> 0x00`) in `build_postgres_pitr_plan_from_manifests`
        let mut base_64m = m_base.clone();
        base_64m.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("00000001000000010000003F".to_string()),
            stop_wal: Some("000000010000000200000000".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(64 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: true,
        });
        let mut wal_3f = m_wal1.clone();
        wal_3f.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("00000001000000010000003F".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(64 * 1024 * 1024),
            last_commit_utc: Some(t1),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: true,
        });
        let mut wal_00 = m_wal2.clone();
        wal_00.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000200000000".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(64 * 1024 * 1024),
            last_commit_utc: Some(t2),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: true,
        });
        let plan_64m = build_postgres_pitr_plan_from_manifests(
            &[fake_mssql, logical_before.clone(), base_64m, wal_3f, wal_00],
            Some(t2),
        )
        .unwrap();
        assert_eq!(plan_64m.wal_segments.len(), 2);

        // Write manifests to simulated WORM backend & test BOTH broken (gap), mixed-fallback, and intact reconstruction
        std::fs::write(
            full_dir.join(m_base.manifest_file_name()),
            m_base.to_pretty_json().unwrap(),
        )
        .unwrap();
        std::fs::write(
            log_dir.join(m_wal2.manifest_file_name()),
            m_wal2.to_pretty_json().unwrap(),
        )
        .unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&nas).unwrap();
        let gap_report = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(gap_report.timelines.len(), 1);
        assert!(gap_report.timelines[0].recoverable_until_utc.is_none());
        assert!(gap_report.timelines[0].chain_limitation.is_some());

        // Mixed timeline with broken physical PITR + valid logical dump reports logical recoverability + physical limitation
        std::fs::write(
            full_dir.join(logical_before.manifest_file_name()),
            logical_before.to_pretty_json().unwrap(),
        )
        .unwrap();
        let mixed_broken = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(
            mixed_broken.timelines[0].recoverable_until_utc,
            Some(t_before)
        );
        assert!(
            mixed_broken.timelines[0]
                .chain_limitation
                .as_deref()
                .is_some_and(|s| s.contains("logical pg_dump available"))
        );
        assert_eq!(
            mixed_broken.timelines[0].latest_pg_globals_status,
            Some(db2worm_core::PgGlobalsStatus::Included)
        );

        // Restore missing WAL1 + timeline history + backup history
        std::fs::write(
            log_dir.join(m_wal1.manifest_file_name()),
            m_wal1.to_pretty_json().unwrap(),
        )
        .unwrap();
        std::fs::write(
            log_dir.join(m_hist_old.manifest_file_name()),
            m_hist_old.to_pretty_json().unwrap(),
        )
        .unwrap();
        std::fs::write(
            log_dir.join(m_hist_new.manifest_file_name()),
            m_hist_new.to_pretty_json().unwrap(),
        )
        .unwrap();
        std::fs::write(
            log_dir.join(m_bkp_hist.manifest_file_name()),
            m_bkp_hist.to_pretty_json().unwrap(),
        )
        .unwrap();

        let report = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(report.timelines.len(), 1);
        let tl = &report.timelines[0];
        assert_eq!(tl.recoverable_until_utc, Some(t2));
        assert!(tl.chain_limitation.is_none());

        // Newer logical dump on mixed timeline advances recoverable_until_utc to logical_newer
        std::fs::write(
            full_dir.join(logical_newer.manifest_file_name()),
            logical_newer.to_pretty_json().unwrap(),
        )
        .unwrap();
        let mixed_newer_logical = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(
            mixed_newer_logical.timelines[0].recoverable_until_utc,
            Some(t3)
        );
        assert!(mixed_newer_logical.timelines[0].chain_limitation.is_none());
        assert_eq!(
            mixed_newer_logical.timelines[0].latest_pg_globals_status,
            Some(db2worm_core::PgGlobalsStatus::Included)
        );
        std::fs::remove_file(full_dir.join(logical_newer.manifest_file_name())).unwrap();

        // Post-base WAL gap: mandatory WAL 02 + WAL 03 present, WAL 04 missing, WAL 05 detached ->
        // strict plan rejects with WalGapDetected, while best-reachable strategy recovers through
        // WAL 03 (t2) with an explicit limitation!
        let mut m_wal5_detached = m_wal2.clone();
        m_wal5_detached.backup_id = BackupId::new();
        m_wal5_detached.archive_file_name = "wal5.7z".to_string();
        m_wal5_detached.original_file_name = "000000010000000000000005".to_string();
        m_wal5_detached.created_at_utc = t3;
        m_wal5_detached.created_at_epoch = t3.timestamp();
        m_wal5_detached.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000000000005".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: Some(t3),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: true,
        });
        let post_gap_set = [
            m_base.clone(),
            m_wal1.clone(),
            m_wal2.clone(),
            m_wal5_detached,
        ];
        assert!(build_postgres_pitr_plan_from_manifests(&post_gap_set, None).is_err());
        let best_post_gap =
            build_postgres_pitr_best_reachable_from_manifests(&post_gap_set, None).unwrap();
        assert_eq!(best_post_gap.plan.covered_until_utc, t2);
        assert_eq!(best_post_gap.plan.wal_segments.len(), 2);
        assert!(
            best_post_gap
                .limitation
                .as_deref()
                .is_some_and(|l| l.contains("WAL gap detected"))
        );
        let (best_strat, best_lim) =
            select_postgres_best_reachable_strategy(&post_gap_set, None).unwrap();
        assert!(matches!(
            best_strat,
            PgRestoreStrategy::PhysicalPitr(p) if p.covered_until_utc == t2
        ));
        assert!(best_lim.as_deref().is_some_and(|l| l.contains("WAL gap")));

        // Plan & stage full PITR kit (including WAL gap error check when WAL1 missing)
        let broken_plan =
            build_postgres_pitr_plan_from_manifests(&[m_base.clone(), m_wal2.clone()], None);
        assert!(broken_plan.is_err());

        let plan = build_postgres_pitr_plan_from_manifests(&tl.manifests, Some(t2)).unwrap();
        assert_eq!(plan.wal_segments.len(), 2);
        assert_eq!(plan.covered_until_utc, t2);

        // Missing base/WAL manifest guards
        assert!(matches!(
            stage_and_decrypt_postgres_pitr_chain_with_hooks(
                &backend,
                "DB2WORM",
                &[],
                None,
                &plan,
                None,
                None,
                &out,
                &RestoreStageHooks::default(),
            )
            .await,
            Err(RestoreError::NoManifestsFound(_))
        ));
        assert!(matches!(
            stage_and_decrypt_postgres_pitr_chain_with_hooks(
                &backend,
                "DB2WORM",
                std::slice::from_ref(&m_base),
                None,
                &plan,
                None,
                None,
                &out,
                &RestoreStageHooks::default(),
            )
            .await,
            Err(RestoreError::NoManifestsFound(_))
        ));

        // Cancellation guard before staging
        let cancelled = Arc::new(AtomicBool::new(true));
        let cancel_hooks = RestoreStageHooks {
            cancel_flag: Some(cancelled),
            ..Default::default()
        };
        assert!(matches!(
            stage_and_decrypt_postgres_pitr_chain_with_hooks(
                &backend,
                "DB2WORM",
                &tl.manifests,
                Some(&tl.manifest_dirs),
                &plan,
                None,
                None,
                &out,
                &cancel_hooks,
            )
            .await,
            Err(RestoreError::Cancelled)
        ));

        let phases: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        let on_phase = |phase: &str, detail: Option<String>| {
            phases
                .lock()
                .unwrap()
                .push(format!("{phase}:{}", detail.unwrap_or_default()));
        };
        let stage_hooks = RestoreStageHooks {
            on_phase: Some(&on_phase),
            ..Default::default()
        };
        let kit = stage_and_decrypt_postgres_pitr_chain_with_hooks(
            &backend,
            "DB2WORM",
            &tl.manifests,
            Some(&tl.manifest_dirs),
            &plan,
            None,
            None,
            &out,
            &stage_hooks,
        )
        .await
        .unwrap();
        let again = stage_and_decrypt_postgres_pitr_chain_with_hooks(
            &backend,
            "DB2WORM",
            &tl.manifests,
            Some(&tl.manifest_dirs),
            &plan,
            None,
            None,
            &out,
            &RestoreStageHooks::default(),
        )
        .await;
        assert!(matches!(again, Err(RestoreError::OutputNotEmpty(_))));
        assert_eq!(kit.wal_files_staged, 2);
        assert_eq!(kit.history_files_staged, 1);
        assert!(kit.tablespace_tars.is_empty());
        assert!(!out.join("_archives").exists());
        // All staged paths must be canonicalized absolute paths (no `..` segments).
        for p in [
            &kit.basebackup_dir,
            &kit.base_tar_path,
            &kit.wal_archive_dir,
            &kit.recovery_signal_path,
            &kit.auto_conf_path,
        ] {
            assert!(Path::new(p).is_absolute(), "expected absolute path: {p}");
            assert!(!p.contains(".."), "expected canonical path without ..: {p}");
        }
        let recorded = phases.lock().unwrap();
        assert!(recorded.iter().any(|p| p.contains("(1/4)")));
        assert!(recorded.iter().any(|p| p.contains("(2/4)")));
        assert!(recorded.iter().any(|p| p.contains("(3/4)")));
        assert!(recorded.iter().any(|p| p.contains("(4/4)")));
        drop(recorded);
        assert_eq!(std::fs::read(&kit.base_tar_path).unwrap(), base_bytes);
        assert_eq!(
            std::fs::read(Path::new(&kit.wal_archive_dir).join("000000010000000000000002"))
                .unwrap(),
            wal1_bytes
        );
        assert_eq!(
            std::fs::read(Path::new(&kit.wal_archive_dir).join("000000010000000000000003"))
                .unwrap(),
            wal2_bytes
        );
        assert_eq!(
            std::fs::read(Path::new(&kit.wal_archive_dir).join("0000000A.history")).unwrap(),
            hist_new_bytes
        );
        assert!(Path::new(&kit.recovery_signal_path).is_file());
        let auto_conf = std::fs::read_to_string(&kit.auto_conf_path).unwrap();
        assert!(auto_conf.contains("restore_command ="));
        let expected_wal_in_conf = kit
            .wal_archive_dir
            .replace('\\', "\\\\")
            .replace('\'', "''");
        assert!(auto_conf.contains(&expected_wal_in_conf));
        // The target equals the last archived commit: PostgreSQL would never see a later commit and
        // refuse to start, so the kit replays all staged WAL instead.
        assert!(!auto_conf.contains("recovery_target_time ="));
        assert!(auto_conf.contains("archive_mode = 'off'"));
        assert!(auto_conf.contains("recovery_target_action = 'promote'"));

        // Tablespace tarball discovery ignores base.tar, pg_wal.tar, non-numeric tars, and dirs
        let ts_probe = dir.path().join("ts_probe");
        std::fs::create_dir_all(ts_probe.join("99999.tar")).unwrap();
        std::fs::write(ts_probe.join("base.tar"), b"b").unwrap();
        std::fs::write(ts_probe.join("pg_wal.tar"), b"w").unwrap();
        std::fs::write(ts_probe.join("backup_manifest"), b"{}").unwrap();
        std::fs::write(ts_probe.join(".tar"), b"x").unwrap();
        std::fs::write(ts_probe.join("1638a.tar"), b"x").unwrap();
        std::fs::write(ts_probe.join("16385.tar"), b"ts2").unwrap();
        std::fs::write(ts_probe.join("16384.tar"), b"ts1").unwrap();
        let discovered_ts = discover_pg_tablespace_tars(&ts_probe).unwrap();
        assert_eq!(discovered_ts.len(), 2);
        assert_eq!(discovered_ts[0].0, "16384");
        assert_eq!(discovered_ts[1].0, "16385");
        assert!(discovered_ts[0].1.ends_with("16384.tar"));

        // POSIX and PowerShell PITR scripts without tablespaces
        let sh = generate_postgres_pitr_restore_script(
            &kit.base_tar_path,
            "/var/tmp/wal_archive",
            1,
            Some(t2),
            &[],
            false,
        )
        .unwrap();
        assert!(sh.contains("tar -xf"));
        assert!(sh.contains("recovery.signal"));
        assert!(sh.contains("postgresql.auto.conf"));
        assert!(!sh.contains("tablespace_map"));

        let ps = generate_postgres_pitr_restore_script(
            r"C:\Restore\base.tar",
            r"C:\Restore\wal_archive",
            1,
            Some(t2),
            &[],
            true,
        )
        .unwrap();
        assert!(ps.contains("tar.exe -xf"));
        assert!(ps.contains("recovery.signal"));
        assert!(ps.contains("postgresql.auto.conf"));
        assert!(!ps.contains("tablespace_map"));

        // POSIX and PowerShell PITR scripts WITH custom tablespace tarballs
        let ts_sh = generate_postgres_pitr_restore_script(
            &kit.base_tar_path,
            "/var/tmp/wal_archive",
            1,
            Some(t2),
            &[("16384".to_string(), "/var/tmp/16384.tar".to_string())],
            false,
        )
        .unwrap();
        assert!(ts_sh.contains("rm -f \"$PGDATA_ABS/tablespace_map\""));
        assert!(ts_sh.contains("tar -xf '/var/tmp/16384.tar' -C \"$TBLSPC_ROOT/16384\""));
        assert!(ts_sh.contains("ln -sfn \"$TBLSPC_ROOT/16384\" \"$PGDATA_ABS/pg_tblspc/16384\""));

        let ts_ps = generate_postgres_pitr_restore_script(
            r"C:\Restore\base.tar",
            r"C:\Restore\wal_archive",
            1,
            Some(t2),
            &[("16384".to_string(), r"C:\Restore\16384.tar".to_string())],
            true,
        )
        .unwrap();
        assert!(ts_ps.contains("Remove-Item -LiteralPath $tsMap -Force"));
        assert!(ts_ps.contains("tar.exe -xf 'C:\\Restore\\16384.tar' -C $tsDir"));
        assert!(ts_ps.contains("New-Item -ItemType Junction -Path $tsLink -Target $tsDir"));

        // Invalid tablespace OID rejected cleanly
        for bad_oid in ["", "16384;rm -rf /", "abc"] {
            assert!(matches!(
                generate_postgres_pitr_restore_script(
                    "/tmp/base.tar",
                    "/tmp/wal",
                    1,
                    None,
                    &[(bad_oid.to_string(), "/tmp/ts.tar".to_string())],
                    false,
                ),
                Err(RestoreError::InvalidTargetName(_))
            ));
        }
    }

    /// Changed, missing and wrong passwords for an encrypted `.lzl` archive, with the bundled
    /// program.
    #[cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
    #[tokio::test]
    async fn encrypted_lzl_opens_with_the_current_or_a_previous_password() {
        use std::sync::Mutex as StdMutex;

        use db2worm_core::{
            LzLabProfile, MANIFEST_SCHEMA_VERSION_V2, RecoveryProtectionStatus,
            RecoverySidecarMetadata,
        };
        use db2worm_storage::{
            LocalStorageBackend, UploadOptions, upload_backup_atomic_with_options,
        };

        let dir = tempfile::tempdir().unwrap();
        let program = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendor/lzlab")
            .join(if cfg!(windows) {
                "windows-x64/lzlab.exe"
            } else {
                "linux-x64/lzlab"
            });
        let lzlab = LzLabArchiver::new(db2worm_archiver::LzLabConfig::new(program)).unwrap();
        let nas = dir.path().join("nas");
        std::fs::create_dir_all(&nas).unwrap();
        let backend = LocalStorageBackend::new(&nas).unwrap();
        let content = b"PGDMP-ENCRYPTED-LZL".repeat(64);
        let dump = dir.path().join("shop.dump");
        std::fs::write(&dump, &content).unwrap();
        let archive = dir.path().join("shop_full.lzl");
        let parity = dir.path().join("shop_full.lzr");
        let old = SecretString::new("Old-Password-2026");
        let packed = lzlab
            .pack_verified_with_codec(
                &dump,
                &archive,
                &parity,
                LzLabProfile::Compact,
                db2worm_core::LzLabCodec::Zstd,
                2,
                32,
                Some(&old),
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap();
        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "shop".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "shop_full.lzl".to_string(),
            archive_size_bytes: packed.archive_size_bytes,
            archive_sha256: packed.archive_sha256.clone(),
            original_file_name: "shop.dump".to_string(),
            original_size_bytes: packed.original_size_bytes,
            encrypted: true,
            header_encrypted: true,
            compression_level: 2,
            server_free_bytes: 0,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: Some(PgGlobalsStatus::Skipped),
            archive_codec: Some(ArchiveCodec::LzLabV1),
            original_sha256: Some(packed.original_sha256.clone()),
            recovery_sidecar: Some(RecoverySidecarMetadata {
                file_name: "shop_full.lzr".to_string(),
                size_bytes: packed.sidecar_size_bytes,
                sha256: packed.sidecar_sha256.clone(),
                format: RecoverySidecarFormat::Lzlr02,
                parity_k: 32,
                tool_version: packed.tool_version.clone(),
                tool_sha256: None,
                status: RecoveryProtectionStatus::Verified,
            }),
            lzlab_variant: Some(db2worm_core::LzLabArchiveVariant {
                profile: LzLabProfile::Compact,
                codec: db2worm_core::LzLabCodec::Zstd,
            }),
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &archive,
            &manifest,
            &UploadOptions {
                local_recovery_sidecar_path: Some(parity),
                ..UploadOptions::default()
            },
        )
        .await
        .unwrap();

        let new = SecretString::new("New-Password-2027");
        let previous = [SecretString::new("Never-Used-1"), old.clone()];
        let warnings = StdMutex::new(Vec::<String>::new());
        let on_warn = |msg: &str| warnings.lock().unwrap().push(msg.to_string());
        for (name, password, usable, opens) in [
            ("current", Some(&old), &previous[..0], true),
            ("rotated", Some(&new), &previous[..], true),
            ("wrong", Some(&new), &previous[..1], false),
            ("missing", None, &previous[..], false),
        ] {
            let res = stage_and_decrypt_postgres_dump_with_hooks(
                &backend,
                "DB2WORM",
                &manifest,
                None,
                None,
                password,
                &dir.path().join(name),
                &RestoreStageHooks {
                    lzlab: Some(&lzlab),
                    on_warning: Some(&on_warn),
                    previous_passwords: usable,
                    ..Default::default()
                },
            )
            .await;
            assert_eq!(res.is_ok(), opens, "{name}: {res:?}");
            if let Ok((staged, _)) = res {
                assert_eq!(std::fs::read(staged).unwrap(), content, "{name}");
            }
        }
        let warnings = warnings.into_inner().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("previous archive password"));
    }
}
