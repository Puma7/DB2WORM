use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::Utc;
use db2worm_archiver::{ArchiveFormatKind, LzLabArchiver, SevenZipArchiver, SevenZipConfig};
use db2worm_catalog::{CatalogStore, ChainBreak};
use db2worm_core::{
    AuditEvent, BackupKind, BackupManifest, DatabaseEngine, DiskGuardConfig, GIB,
    LZLAB_DEFAULT_ZSTD_LEVEL, LzLabCodec, LzLabProfile, OperationId, SecretString,
    WormProtectionLevel,
};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, ProblemKey,
    plan_partial_alert_transition, plan_scoped_alert_transition,
};
use db2worm_storage::{OutageBudget, OutageRetryPolicy, StorageBackend, StorageError};
use db2worm_tailscale::PreflightReport;
use serde::Serialize;
use tracing::{error, info, warn};

use crate::config::{DaemonConfig, LZLAB_MISSING, StorageKind, resolve_lzlab_archiver};
use crate::file_jobs::FILE_JOB_SCOPE;
use crate::jobs::{
    ArchiveFormat, BrokenChainBehavior, CompressionPriority, DbmsConnectionConfig,
    JobOptionsConfig, SqlServerCompressionMode,
};
use crate::pipeline::{
    CopyDatabase, LiveRestoreVerifier, LocalCopyTarget, NETWORK_PATH_INTERVAL, OfflineStorage,
    PendingReplayKindFilter, PipelineError, PipelineExecutionOptions, check_network_gate,
    clean_copy_folder, execute_automated_restore_test_with_timelines_and_progress,
    execute_backup_pipeline_with_options, list_pending_uploads_for_source,
    local_copy_folder_conflict, observe_network_path, open_configured_storage_with_s3_override,
    replay_pending_uploads_filtered, replay_pending_uploads_with_options, with_live_network_path,
};
use crate::producers::{
    LiveDbRestoreVerifier, LiveStandbyExecutor, ProducerExecutionOptions,
    build_producer_with_options, build_source_id, cleanup_mssql_msdb_history_with_data_dir,
};
use crate::scheduler::{ScheduledAction, validate_action_for_mode};
use crate::standby::{
    DisasterRestoreOutcome, DisasterRestoreRequest, StandbyDbRunResult, StandbyPromoteSummary,
    StandbyTaskRunSummary, execute_one_time_disaster_restore_with_executor_and_lzlab,
    execute_standby_task_with_executor_and_lzlab, promote_standby_task_with_executor,
};

/// Per-job execution overrides threaded end-to-end from `BackupJobConfig` (#88, #89).
#[derive(Debug, Clone)]
pub struct JobExecutionOptions {
    pub operation_id: Option<OperationId>,
    pub alert_scope_prefix: Option<String>,
    pub archive_format: ArchiveFormat,
    pub compression_level: u8,
    /// Optional explicit 7-Zip thread cap (`-mmt=N`). `None` uses `recommended_auto_threads()`.
    pub compression_threads: Option<u8>,
    pub compression_priority: CompressionPriority,
    pub extra_7z_switches: Vec<String>,
    pub filename_template: Option<String>,
    pub job_id_slug: Option<String>,
    pub host_label: Option<String>,
    pub archive_password_env: String,
    pub staging_root_override: Option<PathBuf>,
    pub local_copy: Option<crate::pipeline::LocalCopyTarget>,
    pub subfolder_per_database: bool,
    pub encrypt_connection: bool,
    pub mssql_checksum: bool,
    pub mssql_verify_after_backup: bool,
    pub mssql_sql_compression: Option<SqlServerCompressionMode>,
    pub force_copy_only: bool,
    pub ignore_offline_databases: bool,
    pub broken_chain_behavior: BrokenChainBehavior,
    pub before_backup_sql: Option<String>,
    pub after_backup_sql: Option<String>,
    pub notify_on_failure: bool,
    /// The run covers only these databases of the job, so it says nothing about the others.
    pub only_databases: Option<Vec<String>>,
    /// Explicit opt-in permitting automated restore tests directly on the source/production server
    /// when no dedicated standby target is configured (default `false`).
    pub allow_restore_test_on_source_server: bool,
    /// When true, suppresses the Dead-Man's-Switch ping inside `finalize_with_notify_opts` so
    /// `execute_named_backup_job_with_options` can fire it strictly AFTER `after_backup_script` (#37).
    pub defer_dms_ping: bool,
    /// Optional per-DB estimated size floor (bytes) derived from `job.estimated_db_size_gb` when
    /// `catalog.db` has no historical FULL size yet.
    pub estimated_db_bytes_fallback: Option<u64>,
    /// Optional live progress and cooperative cancellation handle from `JobCoordinator`.
    pub progress: Option<crate::JobProgressHandle>,
    /// LZLab compression profile when `archive_format = LzLab`.
    pub lzlab_profile: LzLabProfile,
    /// LZLab codec preset (`zstd`, `zstd_fast1`, `lz4`) when `archive_format = LzLab`.
    pub lzlab_codec: LzLabCodec,
    /// LZLab Zstandard compression level (`1..=19`, default `2`) when `archive_format = LzLab`.
    pub lzlab_zstd_level: u8,
    /// Optional LZLab parity group size `K` (`8`, `16`, `32`, `64`) for `.lzf` or `.lzr`.
    pub recovery_parity_k: Option<u8>,
    /// Explicit operator override bypassing the stuck-`.part` circuit breaker for one run (#59).
    pub override_stuck_part_breaker: bool,
    /// See [`PipelineExecutionOptions::full_max_age_hours`].
    pub full_max_age_hours: i64,
}

impl Default for JobExecutionOptions {
    fn default() -> Self {
        Self {
            operation_id: None,
            alert_scope_prefix: None,
            archive_format: ArchiveFormat::SevenZip,
            compression_level: db2worm_archiver::DEFAULT_COMPRESSION_LEVEL,
            compression_threads: None,
            compression_priority: CompressionPriority::BelowNormal,
            extra_7z_switches: Vec::new(),
            filename_template: None,
            job_id_slug: None,
            host_label: None,
            archive_password_env: "DB2WORM_7Z_PASSWORD".to_string(),
            staging_root_override: None,
            local_copy: None,
            subfolder_per_database: true,
            encrypt_connection: true,
            mssql_checksum: true,
            mssql_verify_after_backup: false,
            mssql_sql_compression: None,
            force_copy_only: false,
            ignore_offline_databases: false,
            broken_chain_behavior: BrokenChainBehavior::GenerateWarning,
            before_backup_sql: None,
            after_backup_sql: None,
            notify_on_failure: true,
            only_databases: None,
            allow_restore_test_on_source_server: false,
            defer_dms_ping: false,
            estimated_db_bytes_fallback: None,
            progress: None,
            lzlab_profile: LzLabProfile::Compact,
            lzlab_codec: LzLabCodec::Zstd,
            lzlab_zstd_level: LZLAB_DEFAULT_ZSTD_LEVEL,
            recovery_parity_k: None,
            override_stuck_part_breaker: false,
            full_max_age_hours: db2worm_catalog::DEFAULT_FRESH_FULL_MAX_HOURS,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionRunSummary {
    pub operation_id: OperationId,
    pub action: ScheduledAction,
    pub succeeded_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
    pub preflight_warnings: Vec<String>,
    pub alert_decision: String,
    pub dead_man_pinged: bool,
}

pub(crate) fn pipeline_error_code(err: &PipelineError) -> &'static str {
    match err {
        PipelineError::PreflightBlocked(_) | PipelineError::Tailscale(_) => "E_NETWORK_GATE",
        PipelineError::InsufficientStagingDisk { .. } => "E_STAGING_DISK",
        PipelineError::InvalidStorageConfig(_) => "E_STORAGE_CONFIG",
        PipelineError::MissingArchivePassword => "E_MISSING_7Z_PASSWORD",
        PipelineError::UnencryptedArchiveRejected => "E_UNENCRYPTED_ARCHIVE",
        PipelineError::Producer(_) => "E_PRODUCER",
        PipelineError::ChainRepairBlocked(_) => "E_BACKUP_CHAIN_BROKEN",
        PipelineError::DatabaseSkippedOffline(_) => "I_SKIPPED_OFFLINE",
        PipelineError::RemoteVerificationFailed(_) => "E_REMOTE_VERIFY",
        PipelineError::Archiver(_) => "E_ARCHIVER",
        PipelineError::LzLab(_) => "E_LZLAB",
        PipelineError::Storage(_) => "E_STORAGE_IO",
        PipelineError::Catalog(_) => "E_CATALOG",
        PipelineError::Restore(_) => "E_RESTORE",
        PipelineError::Core(_) => "E_CORE",
        PipelineError::OnlyLocalCopy { source, .. } => pipeline_error_code(source),
        PipelineError::Cancelled => "CANCELLED",
        PipelineError::Io(_) => "E_IO",
    }
}

/// Persisted WORM probe state per target so protection badges reflect actual observed probes (#29).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WormProbeState {
    pub target_id: String,
    pub observed_level: WormProtectionLevel,
    pub probed_at_utc: chrono::DateTime<Utc>,
    /// Some NAS lock a file only minutes after the upload. `false` means the probe came too early
    /// to say that the target is unprotected. Older files lack the field.
    #[serde(default)]
    pub is_conclusive: bool,
    /// When the follow-up probe after that delay is due.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recheck_at_utc: Option<chrono::DateTime<Utc>>,
}

fn load_worm_probe_map(
    path: &std::path::Path,
) -> std::collections::BTreeMap<String, WormProbeState> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return std::collections::BTreeMap::new();
    };
    if let Ok(map) =
        serde_json::from_str::<std::collections::BTreeMap<String, WormProbeState>>(&raw)
    {
        return map;
    }
    if let Ok(single) = serde_json::from_str::<WormProbeState>(&raw) {
        let mut map = std::collections::BTreeMap::new();
        map.insert(single.target_id.clone(), single);
        return map;
    }
    std::collections::BTreeMap::new()
}

pub fn load_observed_worm_level(
    data_dir: &std::path::Path,
    target_id: &str,
) -> WormProtectionLevel {
    load_worm_probe_state(data_dir, target_id)
        .map_or(WormProtectionLevel::Standard, |s| s.observed_level)
}

/// The last deletion-protection probe of a target, if there was one.
#[must_use]
pub fn load_worm_probe_state(
    data_dir: &std::path::Path,
    target_id: &str,
) -> Option<WormProbeState> {
    load_worm_probe_map(&data_dir.join("worm_probe_state.json")).remove(target_id)
}

static WORM_PROBE_STATE_LOCK: Mutex<()> = Mutex::new(());

/// Saves the final result of a probe.
pub fn save_observed_worm_level(
    data_dir: &std::path::Path,
    target_id: &str,
    level: WormProtectionLevel,
) {
    save_worm_probe_state(
        data_dir,
        WormProbeState {
            target_id: target_id.to_string(),
            observed_level: level,
            probed_at_utc: Utc::now(),
            is_conclusive: true,
            recheck_at_utc: None,
        },
    );
}

/// Saves that the NAS has not locked the test file yet but may still do so. `recheck_at_utc` is the
/// time of the scheduled follow-up probe.
pub(crate) fn save_early_worm_probe(
    data_dir: &std::path::Path,
    target_id: &str,
    recheck_at_utc: Option<chrono::DateTime<Utc>>,
) {
    save_worm_probe_state(
        data_dir,
        WormProbeState {
            target_id: target_id.to_string(),
            observed_level: WormProtectionLevel::Standard,
            probed_at_utc: Utc::now(),
            is_conclusive: false,
            recheck_at_utc,
        },
    );
}

fn save_worm_probe_state(data_dir: &std::path::Path, state: WormProbeState) {
    let _guard = WORM_PROBE_STATE_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let _ = std::fs::create_dir_all(data_dir);
    let path = data_dir.join("worm_probe_state.json");
    let mut map = load_worm_probe_map(&path);
    map.insert(state.target_id.clone(), state);
    if let Ok(json) = serde_json::to_string_pretty(&map) {
        let tmp = data_dir.join(format!(".worm_probe_state.{}.tmp", OperationId::new()));
        let write_ok = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if write_ok.is_ok() {
            let _ = db2worm_core::atomic_replace_file(&tmp, &path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

/// Estimates staging size for `database_name` from the latest active FULL backup directly in SQLite
/// (immune to the 32-row general history cap when frequent LOGs run, #31, #98).
fn estimate_db_size_from_catalog(
    catalog: &Mutex<CatalogStore>,
    engine: DatabaseEngine,
    database_name: &str,
    source_id: Option<&str>,
) -> u64 {
    let Ok(cat) = catalog.lock() else {
        return 0;
    };
    if let Ok(Some(full_size)) =
        cat.latest_full_original_size_for_engine(database_name, source_id, Some(engine))
    {
        return full_size;
    }
    let Ok(rows) = cat.list_backups(Some(database_name), 32) else {
        return 0;
    };
    rows.iter()
        .filter(|r| {
            r.manifest.engine == engine
                && match source_id {
                    Some(wanted) => r
                        .manifest
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_some_and(|src| {
                            db2worm_core::source_id_key(engine, src)
                                == db2worm_core::source_id_key(engine, wanted)
                        }),
                    None => true,
                }
        })
        .map(|r| r.manifest.original_size_bytes)
        .max()
        .unwrap_or(0)
}

/// Executes a scheduled or operator-triggered action across all enabled databases.
/// Enforces `OperatingMode` invariants (#25), Tailscale gate before storage (#70), alerts on 0 enabled DBs (#63),
/// replays pending interrupted LOG uploads (#20), estimates live staging size (#31), and commits alert state
/// only after delivery succeeds (#34).
pub async fn execute_scheduled_action(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    action: ScheduledAction,
) -> ActionRunSummary {
    execute_scheduled_action_with_options(cfg, catalog, action, false).await
}

/// Internal entrypoint allowing the guided 3-step cutover coordinator (#7) to run regular FULL & first LOG
/// while `cfg.mode` is still `OperatingMode::Test` before flipping to `Production`.
pub async fn execute_scheduled_action_with_options(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    action: ScheduledAction,
    allow_cutover_override: bool,
) -> ActionRunSummary {
    execute_scheduled_action_with_job_options(
        cfg,
        catalog,
        action,
        allow_cutover_override,
        &JobExecutionOptions::default(),
    )
    .await
}

/// Full execution entrypoint honoring all `JobExecutionOptions` (format, switches, custom password env,
/// staging override, secondary local folder, SQL hooks, per-job alert scoping, and parent `OperationId`, #88, #89).
pub async fn execute_scheduled_action_with_job_options(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    action: ScheduledAction,
    allow_cutover_override: bool,
    job_opts: &JobExecutionOptions,
) -> ActionRunSummary {
    let op_id = job_opts.operation_id.unwrap_or_default();
    let mut succeeded_dbs = Vec::new();
    let mut failed_dbs: Vec<(String, String)> = Vec::new();
    let mut problem_keys: Vec<ProblemKey> = Vec::new();
    let mut preflight_warnings: Vec<String> = Vec::new();
    if job_opts.alert_scope_prefix.is_none() {
        crate::alert_scopes::prune_orphaned_alert_scopes(cfg).await;
    }
    let action_scope = match job_opts.alert_scope_prefix.as_deref() {
        Some(prefix) if !prefix.trim().is_empty() => format!("{prefix}:{action:?}"),
        _ => format!("{action:?}"),
    };

    // Enforce Test-mode isolation in the shared execution layer BEFORE touching storage or DB (#25)!
    if !allow_cutover_override && let Err(reason) = validate_action_for_mode(cfg.mode, action) {
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "executor.mode_guard",
                "E_MODE_BLOCKED",
                reason,
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            action,
            &action_scope,
            succeeded_dbs,
            vec![("mode".to_string(), reason.to_string())],
            vec![ProblemKey::new("mode", &action_scope, "E_MODE_BLOCKED")],
            preflight_warnings,
            job_opts.alert_policy(),
            false,
        )
        .await;
    }

    let enabled_dbs: Vec<_> = cfg
        .databases
        .iter()
        .filter(|d| d.enabled)
        .cloned()
        .collect();
    if enabled_dbs.is_empty() {
        // Zero enabled databases MUST go through the normal alert path, never silent `healthy_noop` (#63)!
        let msg =
            "No enabled databases configured under `[[databases]]` in db2worm.toml.".to_string();
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "executor.config",
                "E_NO_DATABASES",
                msg.clone(),
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            action,
            &action_scope,
            succeeded_dbs,
            vec![("*".to_string(), msg)],
            vec![ProblemKey::new("*", &action_scope, "E_NO_DATABASES")],
            preflight_warnings,
            job_opts.alert_policy(),
            false,
        )
        .await;
    }

    // PostgreSQL and the system databases of SQL Server get FULL backups only. If this action applies
    // to none of the databases, skip cleanly without touching alert state or pinging the heartbeat (#17)!
    let applicable_dbs: Vec<_> = enabled_dbs
        .iter()
        .filter(|db| {
            !matches!(action, ScheduledAction::Diff | ScheduledAction::Log)
                || (db.engine == DatabaseEngine::MsSql
                    && !db2worm_core::is_system_database(db.engine, &db.name))
        })
        .cloned()
        .collect();
    if applicable_dbs.is_empty() {
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs,
            failed_dbs,
            preflight_warnings,
            alert_decision: "skipped_inapplicable".to_string(),
            dead_man_pinged: false,
        };
    }

    let smb_active = cfg.storage.kind() == StorageKind::Smb;
    let smb_pw = if smb_active {
        match crate::secrets::resolve_secret_checked(&cfg.data_dir, "DB2WORM_SMB_PASSWORD") {
            Ok(secret) => secret,
            Err(vault_err) => {
                let msg = crate::secrets::format_vault_access_hint(&cfg.data_dir, &vault_err);
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_VAULT_ACCESS",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("secret_vault".to_string(), msg)],
                    vec![ProblemKey::new(
                        "secret_vault",
                        &action_scope,
                        "E_VAULT_ACCESS",
                    )],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
        }
    } else {
        None
    };
    let pw_env_name = if job_opts.archive_password_env.trim().is_empty() {
        "DB2WORM_7Z_PASSWORD"
    } else {
        job_opts.archive_password_env.trim()
    };
    let archive_pw = if cfg.encrypt_archives {
        if job_opts.archive_format == ArchiveFormat::None {
            let msg = "encrypt_archives = true cannot be combined with archive_format = none — aborting to prevent plaintext WORM upload (#89)".to_string();
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "executor.preflight",
                    "E_UNENCRYPTED_ARCHIVE",
                    msg.clone(),
                ));
            }
            return finalize_with_notify_opts(
                cfg,
                op_id,
                action,
                &action_scope,
                succeeded_dbs,
                vec![("encryption".to_string(), msg)],
                vec![ProblemKey::new(
                    "encryption",
                    &action_scope,
                    "E_UNENCRYPTED_ARCHIVE",
                )],
                preflight_warnings,
                job_opts.alert_policy(),
                false,
            )
            .await;
        }
        match crate::secrets::resolve_secret_checked(&cfg.data_dir, pw_env_name) {
            Ok(Some(secret)) => Some(secret),
            Err(vault_err) => {
                let msg = crate::secrets::format_vault_access_hint(&cfg.data_dir, &vault_err);
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_VAULT_ACCESS",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("secret_vault".to_string(), msg)],
                    vec![ProblemKey::new(
                        "secret_vault",
                        &action_scope,
                        "E_VAULT_ACCESS",
                    )],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
            Ok(None) => {
                let msg = format!(
                    "encrypt_archives = true, but {pw_env_name} is unset or blank (set env var or save in Settings -> Secret Vault) — aborting to prevent plaintext WORM upload"
                );
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_MISSING_7Z_PASSWORD",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("encryption".to_string(), msg)],
                    vec![ProblemKey::new(
                        "encryption",
                        &action_scope,
                        "E_MISSING_7Z_PASSWORD",
                    )],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
        }
    } else if action == ScheduledAction::RestoreTest {
        // Backups from before the encryption was switched off still need it.
        crate::secrets::resolve_secret(&cfg.data_dir, pw_env_name)
    } else {
        None
    };

    // Network pre-flight gate MUST run BEFORE opening storage connections (#70).
    // Ride out transient ISP/Tailscale outages within `storage.upload_outage_tolerance_secs`
    // while failing fast on permanent misconfiguration, expired keys, DERP-guard blocks, or missing Tailscale.
    let mut network_path_label: Option<String> = None;
    // With a second copy the backup still runs when the storage is unreachable. Transaction logs
    // then do not wait for the full outage tolerance, because their schedule is tight.
    let has_offline_fallback = backup_kind_of(action)
        .zip(job_opts.local_copy.as_ref())
        .is_some_and(|(kind, target)| target.takes(kind));
    let startup_policy = if has_offline_fallback && action == ScheduledAction::Log {
        capped_outage_policy(cfg, OFFLINE_LOG_WAIT_SECS)
    } else {
        executor_outage_policy(cfg)
    };
    let mut is_storage_offline = false;
    match check_network_gate_with_outage_retry(
        cfg,
        startup_policy,
        job_opts.progress.as_ref(),
        op_id,
    )
    .await
    {
        Ok(report) => {
            if let Some(ref mode) = report.target_link_mode {
                let label = mode.summary_label();
                network_path_label = Some(label.clone());
                if let Some(ref p) = job_opts.progress {
                    p.set_network_path(Some(label), mode.is_relayed());
                }
            }
            preflight_warnings = report.warnings;
            if !preflight_warnings.is_empty()
                && let Ok(cat) = catalog.lock()
            {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "network_gate.warning",
                    preflight_warnings.join("; "),
                ));
            }
            report_tailscale_warnings(cfg, op_id, &preflight_warnings).await;
        }
        Err(PipelineError::Cancelled) => {
            preflight_warnings.push("Cancelled by operator".to_string());
            return ActionRunSummary {
                operation_id: op_id,
                action,
                succeeded_dbs,
                failed_dbs,
                preflight_warnings,
                alert_decision: "cancelled".to_string(),
                dead_man_pinged: false,
            };
        }
        Err(err) => {
            let msg = format!("Network pre-flight gate blocked backup: {err}");
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "executor.network_gate",
                    "E_NETWORK_GATE",
                    msg.clone(),
                ));
            }
            if !has_offline_fallback {
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("network_gate".to_string(), msg)],
                    vec![ProblemKey::new(
                        "network_gate",
                        &action_scope,
                        "E_NETWORK_GATE",
                    )],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
            failed_dbs.push((
                "network_gate".to_string(),
                format!("{msg}. {ONLY_LOCAL_COPY}"),
            ));
            problem_keys.push(ProblemKey::new(
                "network_gate",
                &action_scope,
                "E_NETWORK_GATE",
            ));
            is_storage_offline = true;
        }
    }

    let archiver: Option<SevenZipArchiver> = if matches!(
        job_opts.archive_format,
        ArchiveFormat::None | ArchiveFormat::LzLab
    ) && action != ScheduledAction::RestoreTest
    {
        None
    } else {
        let sz_res = SevenZipConfig::discover().and_then(|mut sz| {
            sz.format = match job_opts.archive_format {
                ArchiveFormat::Zip => ArchiveFormatKind::Zip,
                ArchiveFormat::SevenZip | ArchiveFormat::None | ArchiveFormat::LzLab => {
                    ArchiveFormatKind::SevenZip
                }
            };
            sz.compression_level = job_opts.compression_level.min(9);
            sz.max_threads = Some(
                job_opts
                    .compression_threads
                    .unwrap_or_else(db2worm_archiver::recommended_auto_threads),
            );
            sz.low_priority = matches!(
                job_opts.compression_priority,
                CompressionPriority::Low | CompressionPriority::BelowNormal
            );
            sz.extra_switches = job_opts.extra_7z_switches.clone();
            SevenZipArchiver::new(sz)
        });
        match sz_res {
            Ok(a) => Some(a),
            Err(_) if action == ScheduledAction::RestoreTest => {
                // Allow raw unarchived (`ArchiveFormat::None`) restore tests even if 7-Zip isn't installed;
                // encrypted/compressed `.7z`/`.zip` timelines will report `E_ARCHIVER` cleanly (#115).
                None
            }
            Err(err) => {
                let msg = format!("7-Zip unavailable: {err}");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_7ZIP",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("7-zip".to_string(), msg)],
                    vec![ProblemKey::new("7-zip", &action_scope, "E_7ZIP")],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
        }
    };

    // Validate LZLab prerequisites BEFORE opening SMB3/S3 storage so early config/binary errors
    // never leak an open network session.
    let lzlab_archiver: Option<LzLabArchiver> = if action != ScheduledAction::RestoreTest
        && (job_opts.archive_format == ArchiveFormat::LzLab || job_opts.recovery_parity_k.is_some())
    {
        let low_prio = matches!(
            job_opts.compression_priority,
            CompressionPriority::Low | CompressionPriority::BelowNormal
        );
        match resolve_lzlab_archiver(cfg, job_opts.compression_threads, low_prio) {
            Ok(Some(lz)) => Some(lz),
            Ok(None) => {
                let msg = LZLAB_MISSING.to_string();
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_LZLAB",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("lzlab".to_string(), msg)],
                    vec![ProblemKey::new("lzlab", &action_scope, "E_LZLAB")],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
            Err(err) => {
                let msg = format!("LZLab unavailable: {err}");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.preflight",
                        "E_LZLAB",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("lzlab".to_string(), msg)],
                    vec![ProblemKey::new("lzlab", &action_scope, "E_LZLAB")],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
        }
    } else {
        None
    };

    let mut backend: Box<dyn StorageBackend> = if is_storage_offline {
        Box::new(OfflineStorage::new(UNREACHABLE_AT_START))
    } else {
        match open_configured_storage_with_outage_retry(
            cfg,
            startup_policy,
            smb_pw.as_ref(),
            None,
            job_opts.progress.as_ref(),
            op_id,
        )
        .await
        {
            Ok(b) => b,
            Err(PipelineError::Cancelled) => {
                preflight_warnings.push("Cancelled by operator".to_string());
                return ActionRunSummary {
                    operation_id: op_id,
                    action,
                    succeeded_dbs,
                    failed_dbs,
                    preflight_warnings,
                    alert_decision: "cancelled".to_string(),
                    dead_man_pinged: false,
                };
            }
            Err(err) => {
                let msg = format!("Storage connection failed: {err}");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "executor.storage",
                        "E_STORAGE",
                        msg.clone(),
                    ));
                }
                if !has_offline_fallback {
                    return finalize_with_notify_opts(
                        cfg,
                        op_id,
                        action,
                        &action_scope,
                        succeeded_dbs,
                        vec![("storage".to_string(), msg)],
                        vec![ProblemKey::new("storage", &action_scope, "E_STORAGE")],
                        preflight_warnings,
                        job_opts.alert_policy(),
                        false,
                    )
                    .await;
                }
                failed_dbs.push(("storage".to_string(), format!("{msg}. {ONLY_LOCAL_COPY}")));
                problem_keys.push(ProblemKey::new("storage", &action_scope, "E_STORAGE"));
                is_storage_offline = true;
                Box::new(OfflineStorage::new(UNREACHABLE_AT_START))
            }
        }
    };

    let staging_multiplier = crate::disk_need::staging_multiplier_percent(
        job_opts.archive_format,
        job_opts.compression_level,
        job_opts.recovery_parity_k.is_some(),
    );
    let disk_guard =
        DiskGuardConfig::with_min_free_gb(cfg.server.min_free_disk_gb, staging_multiplier);
    let mut msdb_cleaned_instances: std::collections::HashSet<(
        String,
        Option<u16>,
        Option<String>,
    )> = std::collections::HashSet::new();
    let mut skipped_offline_count = 0usize;
    let mut deferred_dbs: Vec<String> = Vec::new();
    let mut cancelled_by_operator = false;
    let total_dbs = applicable_dbs.len();
    if let Some(ref p) = job_opts.progress {
        p.set_current_db(None, 0, total_dbs);
    }

    // Single WORM scan per RestoreTest batch instead of O(N) full scans (#126).
    let pre_scanned_timelines = if action == ScheduledAction::RestoreTest {
        if let Some(ref p) = job_opts.progress {
            if p.is_cancelled() {
                let _ = backend.close().await;
                return ActionRunSummary {
                    operation_id: op_id,
                    action,
                    succeeded_dbs,
                    failed_dbs,
                    preflight_warnings,
                    alert_decision: "cancelled".to_string(),
                    dead_man_pinged: false,
                };
            }
            p.set_phase("reconstructing", Some(cfg.storage.subdir.clone()));
        }
        let scan_res = if let Some(ref p) = job_opts.progress {
            tokio::select! {
                biased;
                () = p.wait_cancelled_while_unprotected() => {
                    let _ = backend.close().await;
                    return ActionRunSummary {
                        operation_id: op_id,
                        action,
                        succeeded_dbs,
                        failed_dbs,
                        preflight_warnings,
                        alert_decision: "cancelled".to_string(),
                        dead_man_pinged: false,
                    };
                }
                res = db2worm_restore::reconstruct_all_timelines_with_diagnostics(backend.as_ref(), &cfg.storage.subdir) => res,
            }
        } else {
            db2worm_restore::reconstruct_all_timelines_with_diagnostics(
                backend.as_ref(),
                &cfg.storage.subdir,
            )
            .await
        };
        let scan_res = scan_res.and_then(|report| {
            if let Some(storage_err) = report.diagnostics.iter().find(|d| d.is_storage_error) {
                Err(db2worm_restore::RestoreError::Storage(
                    db2worm_storage::StorageError::Io(std::io::Error::other(format!(
                        "Transient/fatal WORM read error while scanning '{}': {} ({})",
                        cfg.storage.subdir, storage_err.rel_path, storage_err.reason
                    ))),
                ))
            } else {
                Ok(report.timelines)
            }
        });
        match scan_res {
            Ok(timelines) => Some(timelines),
            Err(err) => {
                let _ = backend.close().await;
                let msg = format!("Failed scanning WORM storage for restore test: {err}");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "restore_test.scan",
                        "E_RESTORE",
                        msg.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    action,
                    &action_scope,
                    succeeded_dbs,
                    vec![("storage".to_string(), msg)],
                    vec![ProblemKey::new("storage", &action_scope, "E_RESTORE")],
                    preflight_warnings,
                    job_opts.alert_policy(),
                    false,
                )
                .await;
            }
        }
    } else {
        None
    };

    let mut missed_copies = Vec::new();
    for (db_idx, db) in applicable_dbs.iter().enumerate() {
        if job_opts
            .progress
            .as_ref()
            .is_some_and(crate::JobProgressHandle::is_cancelled)
        {
            cancelled_by_operator = true;
            break;
        }
        if let Some(ref p) = job_opts.progress {
            p.set_current_db(Some(db.name.clone()), db_idx, total_dbs);
        }
        let source_id = build_source_id(db, &db.name);
        // A LOG run in its own lane goes on beside a FULL or DIFF of the same database. It leaves the
        // database out while a restore uses it or a FULL uploads what earlier runs left behind; the
        // coordinator repeats the run for it. Everything else waits for its turn.
        let log_deferral = job_opts
            .progress
            .as_ref()
            .and_then(crate::JobProgressHandle::log_deferral)
            .filter(|_| action == ScheduledAction::Log);
        let database_locks = crate::lanes::database_locks(&cfg.data_dir, &source_id);
        let database_guard = if action == ScheduledAction::RestoreTest {
            None
        } else if let Some(deferral) = log_deferral {
            let Some(guard) = database_locks.try_lock_for_log() else {
                deferral.wait_for_log_gate(&database_locks);
                deferred_dbs.push(db.name.clone());
                continue;
            };
            Some(guard)
        } else {
            let lock = async {
                if action == ScheduledAction::Log {
                    database_locks.lock_for_log().await
                } else {
                    database_locks.lock_all().await
                }
            };
            tokio::select! {
                biased;
                () = wait_for_operator_cancel(job_opts.progress.as_ref()) => {
                    cancelled_by_operator = true;
                    break;
                }
                guard = lock => Some(guard),
            }
        };
        let is_beside_data_backup = database_guard
            .as_ref()
            .is_some_and(crate::lanes::DatabaseGuard::is_beside_data_backup);
        if let Some(deferral) = log_deferral
            && deferral.is_full_possibly_running()
            && !has_stored_full(catalog, &db.name, &source_id, &cfg.storage.target_id)
        {
            deferral.wait_for_heavy_lane();
            deferred_dbs.push(db.name.clone());
            continue;
        }
        match action {
            ScheduledAction::RestoreTest => {
                if let Some(ref p) = job_opts.progress {
                    p.set_phase("restore_test", Some(db.name.clone()));
                }
                let allow_source = job_opts.allow_restore_test_on_source_server
                    || (job_opts.job_id_slug.is_none()
                        && cfg.schedule.allow_restore_test_on_source_server);
                let live_verifier = resolve_live_restore_verifier(
                    cfg,
                    db,
                    job_opts.encrypt_connection,
                    job_opts.job_id_slug.as_deref(),
                    allow_source,
                )
                .map(|verifier| verifier.with_progress(job_opts.progress.clone()));
                match Box::pin(execute_automated_restore_test_with_timelines_and_progress(
                    cfg,
                    backend.as_ref(),
                    archiver.as_ref(),
                    catalog,
                    &db.name,
                    Some(source_id.as_str()),
                    archive_pw.as_ref(),
                    live_verifier
                        .as_ref()
                        .map(|v| v as &dyn LiveRestoreVerifier),
                    pre_scanned_timelines.as_deref(),
                    job_opts.progress.as_ref(),
                ))
                .await
                {
                    Ok(rec) if rec.passed => {
                        info!(operation_id = %op_id, db = %db.name, secs = rec.duration_secs, "Automated restore test passed");
                        succeeded_dbs.push(db.name.clone());
                    }
                    Ok(rec) => {
                        // The archive is intact, but nothing could replay it (physical PITR or no
                        // standby server). That is a limit of the setup, not an incident.
                        warn!(operation_id = %op_id, db = %db.name, detail = %rec.summary, "Restore test verified the archive only");
                        preflight_warnings.push(format!("[{}] {}", db.name, rec.summary));
                        succeeded_dbs.push(db.name.clone());
                    }
                    Err(PipelineError::Cancelled) => {
                        info!(operation_id = %op_id, db = %db.name, "Automated restore test cancelled by operator before DB commit");
                        cancelled_by_operator = true;
                        break;
                    }
                    Err(err) => {
                        error!(operation_id = %op_id, db = %db.name, error = %err, "Automated restore test failed");
                        if let Ok(cat) = catalog.lock() {
                            let _ = cat.record_audit_event(&AuditEvent::failure(
                                op_id,
                                "restore_test.failed",
                                "E_RESTORE_TEST",
                                format!("{}: {err}", db.name),
                            ));
                        }
                        let code = pipeline_error_code(&err);
                        failed_dbs.push((db.name.clone(), err.to_string()));
                        problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                    }
                }
            }
            ScheduledAction::FullCopyOnly
            | ScheduledAction::FullRegular
            | ScheduledAction::Diff
            | ScheduledAction::Log => {
                let (kind, copy_only) = match action {
                    ScheduledAction::FullCopyOnly => (BackupKind::Full, true),
                    ScheduledAction::FullRegular => (BackupKind::Full, job_opts.force_copy_only),
                    ScheduledAction::Diff => {
                        if job_opts.force_copy_only {
                            warn!(
                                operation_id = %op_id,
                                db = %db.name,
                                "Skipping DIFF backup because copy_only = true (SQL Server has no COPY_ONLY differential backups, #66)"
                            );
                            continue;
                        }
                        (BackupKind::Diff, false)
                    }
                    ScheduledAction::Log => (BackupKind::Log, job_opts.force_copy_only),
                    ScheduledAction::RestoreTest => unreachable!(),
                };

                let observed_worm = load_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id);
                let catalog_est = estimate_db_size_from_catalog(
                    catalog,
                    db.engine,
                    &db.name,
                    Some(source_id.as_str()),
                );
                let estimated_bytes = if catalog_est > 0 {
                    catalog_est
                } else {
                    job_opts.estimated_db_bytes_fallback.unwrap_or(0)
                };
                // Replay any pending interrupted uploads for this DB/source (committed LOGs and
                // regular MS SQL FULL differential bases) — including `ArchiveFormat::None` (#20, #103, #115).
                // For `BackupKind::Log`, drain pending LOG segments strictly fail-closed first; if a
                // pending regular FULL hits `CircuitBreakerTripped`, record an alert/audit error for
                // the pending FULL while STILL proceeding with the scheduled LOG backup so SQL Server's
                // `.ldf` transaction log can truncate and never fills the production disk!
                if is_storage_offline {
                    // Pending backups stay queued until the storage is back.
                } else if kind == BackupKind::Log {
                    if let Err(err) = replay_pending_uploads_filtered(
                        cfg,
                        archiver.as_ref(),
                        backend.as_ref(),
                        catalog,
                        Some(&db.name),
                        Some(source_id.as_str()),
                        archive_pw.as_ref(),
                        observed_worm,
                        Some(&disk_guard),
                        job_opts.progress.as_ref(),
                        job_opts.override_stuck_part_breaker,
                        PendingReplayKindFilter::LogOnly,
                        &mut missed_copies,
                    )
                    .await
                    {
                        let code = pipeline_error_code(&err);
                        error!(operation_id = %op_id, db = %db.name, error = %err, "Failed to replay pending LOG upload segment");
                        if has_offline_fallback && err.is_storage_failure() {
                            backend.close().await.ok();
                            backend = Box::new(OfflineStorage::new(err.to_string()));
                            is_storage_offline = true;
                        } else {
                            let detail = describe_pending_replay_failure(&cfg.data_dir, &err);
                            record_backup_failure(catalog, op_id, code, &db.name, &detail);
                            failed_dbs.push((db.name.clone(), detail));
                            problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                            continue;
                        }
                    }
                    // The journal of a FULL that is running right now is no leftover, and that run has
                    // already dealt with older ones.
                    if !is_storage_offline
                        && !is_beside_data_backup
                        && let Err(err) = replay_pending_uploads_filtered(
                            cfg,
                            archiver.as_ref(),
                            backend.as_ref(),
                            catalog,
                            Some(&db.name),
                            Some(source_id.as_str()),
                            archive_pw.as_ref(),
                            observed_worm,
                            Some(&disk_guard),
                            job_opts.progress.as_ref(),
                            job_opts.override_stuck_part_breaker,
                            PendingReplayKindFilter::NonLogOnly,
                            &mut missed_copies,
                        )
                        .await
                    {
                        let code = pipeline_error_code(&err);
                        if matches!(
                            err,
                            PipelineError::Storage(StorageError::CircuitBreakerTripped { .. })
                        ) {
                            error!(
                                operation_id = %op_id,
                                db = %db.name,
                                error = %err,
                                "Pending FULL upload blocked by stuck-.part circuit breaker; proceeding with scheduled LOG backup to avoid transaction-log starvation"
                            );
                            if let Ok(cat) = catalog.lock() {
                                let _ = cat.record_audit_event(&AuditEvent::failure(
                                    op_id,
                                    "executor.pending_full_circuit_breaker",
                                    code,
                                    format!("{}: {err}", db.name),
                                ));
                            }
                            failed_dbs.push((
                                format!("{}:pending_full", db.name),
                                format!("Pending FULL replay blocked (LOG backup still proceeding): {err}"),
                            ));
                            problem_keys.push(ProblemKey::new(
                                &db.name,
                                "pending_full_replay",
                                code,
                            ));
                        } else if has_offline_fallback && err.is_storage_failure() {
                            warn!(operation_id = %op_id, db = %db.name, error = %err, "Storage failed during the replay; this run writes only the second copy");
                            backend.close().await.ok();
                            backend = Box::new(OfflineStorage::new(err.to_string()));
                            is_storage_offline = true;
                        } else {
                            error!(operation_id = %op_id, db = %db.name, error = %err, "Failed to replay pending non-LOG upload segment");
                            let detail = describe_pending_replay_failure(&cfg.data_dir, &err);
                            record_backup_failure(catalog, op_id, code, &db.name, &detail);
                            failed_dbs.push((db.name.clone(), detail));
                            problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                            continue;
                        }
                    }
                } else if let Err(err) = replay_pending_uploads_with_options(
                    cfg,
                    archiver.as_ref(),
                    backend.as_ref(),
                    catalog,
                    Some(&db.name),
                    Some(source_id.as_str()),
                    archive_pw.as_ref(),
                    observed_worm,
                    Some(&disk_guard),
                    job_opts.progress.as_ref(),
                    job_opts.override_stuck_part_breaker,
                    &mut missed_copies,
                )
                .await
                {
                    let code = pipeline_error_code(&err);
                    error!(operation_id = %op_id, db = %db.name, error = %err, "Failed to replay pending upload segment");
                    let detail = describe_pending_replay_failure(&cfg.data_dir, &err);
                    if has_offline_fallback && err.is_storage_failure() {
                        backend.close().await.ok();
                        backend = Box::new(OfflineStorage::new(err.to_string()));
                        is_storage_offline = true;
                    } else if kind == BackupKind::Full && !pending_failure_affects_new_uploads(&err)
                    {
                        record_backup_failure(catalog, op_id, code, &db.name, &detail);
                        // A new FULL does not depend on the broken segment and is what restarts
                        // the chain, so it still runs. The broken segment keeps its own alert.
                        failed_dbs.push((
                            format!("{}:pending_upload", db.name),
                            format!("{detail} (FULL backup still proceeding)"),
                        ));
                        problem_keys.push(ProblemKey::new(&db.name, "pending_upload_replay", code));
                    } else {
                        record_backup_failure(catalog, op_id, code, &db.name, &detail);
                        failed_dbs.push((db.name.clone(), detail));
                        problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                        continue;
                    }
                }

                // One regular FULL waiting for its upload is enough: further ones during the same
                // outage would fill the working folder and move the differential base each time.
                let copy_only = copy_only
                    || (is_storage_offline
                        && kind == BackupKind::Full
                        && has_pending_full(&cfg.data_dir, &db.name, db.engine, &source_id));

                if matches!(kind, BackupKind::Diff | BackupKind::Log)
                    && let Some(detail) =
                        missing_base_full(cfg, catalog, backend.as_ref(), &db.name, &source_id)
                            .await
                {
                    if let Some(deferral) = log_deferral.filter(|d| d.is_full_possibly_running()) {
                        deferral.wait_for_heavy_lane();
                        deferred_dbs.push(db.name.clone());
                        continue;
                    }
                    // The backup itself still runs: the log must not grow without limit, and the
                    // segment is needed if the missing FULL turns up again.
                    error!(operation_id = %op_id, db = %db.name, "{detail}");
                    record_backup_failure(catalog, op_id, "E_BASE_FULL_MISSING", &db.name, &detail);
                    failed_dbs.push((format!("{}:base_full", db.name), detail));
                    problem_keys.push(ProblemKey::new(
                        &db.name,
                        "base_full",
                        "E_BASE_FULL_MISSING",
                    ));
                }

                let published_anchor_guid = if db.engine == DatabaseEngine::MsSql
                    && matches!(kind, BackupKind::Diff | BackupKind::Log)
                {
                    catalog.lock().ok().and_then(|c| {
                        c.latest_published_mssql_anchor_guid(
                            &db.name,
                            Some(source_id.as_str()),
                            kind,
                        )
                        .ok()
                        .flatten()
                    })
                } else {
                    None
                };
                let prod_opts = ProducerExecutionOptions {
                    encrypt_connection: job_opts.encrypt_connection,
                    checksum: job_opts.mssql_checksum,
                    verify_after_backup: job_opts.mssql_verify_after_backup,
                    sql_compression: job_opts
                        .mssql_sql_compression
                        .unwrap_or(if db.sql_compress {
                            SqlServerCompressionMode::Compress
                        } else {
                            SqlServerCompressionMode::DoNotCompress
                        }),
                    ignore_offline_databases: job_opts.ignore_offline_databases,
                    broken_chain_behavior: job_opts.broken_chain_behavior,
                    is_beside_data_backup,
                    before_backup_sql: job_opts.before_backup_sql.clone(),
                    after_backup_sql: job_opts.after_backup_sql.clone(),
                    secrets_data_dir: Some(cfg.data_dir.clone()),
                    estimated_db_bytes: estimated_bytes,
                    disk_guard,
                    published_anchor_guid,
                    progress: job_opts.progress.clone(),
                };
                let producer = build_producer_with_options(db, prod_opts);
                let pipe_opts = PipelineExecutionOptions {
                    operation_id: Some(op_id),
                    staging_root_override: job_opts.staging_root_override.clone(),
                    archive_format: job_opts.archive_format,
                    filename_template: job_opts.filename_template.clone(),
                    job_id_slug: job_opts.job_id_slug.clone(),
                    host_label: job_opts
                        .host_label
                        .clone()
                        .or_else(|| Some(db.host.clone())),
                    subfolder_per_database: job_opts.subfolder_per_database,
                    local_copy: job_opts.local_copy.clone(),
                    preflight_already_verified: true,
                    progress: job_opts.progress.clone(),
                    lzlab_profile: job_opts.lzlab_profile,
                    lzlab_codec: job_opts.lzlab_codec,
                    lzlab_zstd_level: job_opts.lzlab_zstd_level,
                    recovery_parity_k: job_opts.recovery_parity_k,
                    lzlab: lzlab_archiver.clone(),
                    override_stuck_part_breaker: job_opts.override_stuck_part_breaker,
                    network_path_label: network_path_label.clone(),
                    full_max_age_hours: job_opts.full_max_age_hours,
                    log_gate: database_guard
                        .as_ref()
                        .map(crate::lanes::DatabaseGuard::log_gate),
                    is_beside_data_backup,
                };
                let result = Box::pin(execute_backup_pipeline_with_options(
                    cfg,
                    producer.as_ref(),
                    archiver.as_ref(),
                    backend.as_ref(),
                    catalog,
                    &db.name,
                    kind,
                    copy_only,
                    estimated_bytes,
                    archive_pw.as_ref(),
                    observed_worm,
                    &disk_guard,
                    &pipe_opts,
                ))
                .await;

                match result {
                    Err(PipelineError::Cancelled) => {
                        info!(operation_id = %op_id, db = %db.name, "Backup cancelled by operator");
                        cancelled_by_operator = true;
                        break;
                    }
                    Err(PipelineError::DatabaseSkippedOffline(detail)) => {
                        skipped_offline_count += 1;
                        info!(operation_id = %op_id, db = %db.name, detail = %detail, "Skipped offline database");
                        if let Ok(cat) = catalog.lock() {
                            let _ = cat.record_audit_event(&AuditEvent::success(
                                op_id,
                                "backup.skipped_offline",
                                detail,
                            ));
                        }
                    }
                    Ok(outcome) => {
                        info!(
                            operation_id = %op_id,
                            db = %db.name,
                            archive = %outcome.remote_archive_path,
                            "Scheduled backup succeeded"
                        );
                        if let Some(detail) = outcome.after_backup_sql_error {
                            failed_dbs.push((
                                format!("{}:after_backup_sql", db.name),
                                format!("Backup is stored and usable, but the after-backup SQL failed: {detail}. Next step: check the script in the job settings"),
                            ));
                            problem_keys.push(ProblemKey::new(
                                &db.name,
                                "after_backup_sql",
                                "E_AFTER_BACKUP_SQL",
                            ));
                        }
                        if let Some(detail) = outcome.local_copy_error {
                            failed_dbs.push((
                                format!("{}:local_copy", db.name),
                                format!("Backup is stored and usable, but the second copy failed: {detail}. {COPY_GAP}"),
                            ));
                            problem_keys.push(ProblemKey::new(
                                &db.name,
                                "local_copy",
                                "E_LOCAL_COPY",
                            ));
                        }
                        if db.engine == DatabaseEngine::MsSql
                            && let Some(detail) =
                                broken_chain_detail(cfg, catalog, &db.name, &source_id, kind)
                        {
                            error!(operation_id = %op_id, db = %db.name, "{detail}");
                            record_backup_failure(
                                catalog,
                                op_id,
                                "E_BACKUP_CHAIN_BROKEN",
                                &db.name,
                                &detail,
                            );
                            failed_dbs.push((format!("{}:chain", db.name), detail));
                            problem_keys.push(ProblemKey::new(
                                &db.name,
                                "chain",
                                "E_BACKUP_CHAIN_BROKEN",
                            ));
                        }
                        // Instance-wide msdb cleanup is decoupled from NAS retention and requires explicit opt-in (#36).
                        if matches!(action, ScheduledAction::FullRegular)
                            && db.engine == DatabaseEngine::MsSql
                            && let Some(msdb_days) = db.msdb_cleanup_retention_days
                            && msdb_days > 0
                        {
                            let instance_key = (
                                db.host.to_ascii_lowercase(),
                                db.port,
                                db.instance_name.as_deref().map(str::to_ascii_lowercase),
                            );
                            if msdb_cleaned_instances.insert(instance_key) {
                                match cleanup_mssql_msdb_history_with_data_dir(
                                    db,
                                    msdb_days,
                                    Some(&cfg.data_dir),
                                )
                                .await
                                {
                                    Ok(slices) if slices > 0 => info!(
                                        operation_id = %op_id,
                                        db = %db.name,
                                        msdb_days,
                                        slices,
                                        "Completed explicit weekly-slice msdb history cleanup"
                                    ),
                                    Ok(_) => {}
                                    Err(err) => warn!(
                                        operation_id = %op_id,
                                        db = %db.name,
                                        error = %err,
                                        "Best-effort msdb history cleanup skipped"
                                    ),
                                }
                            }
                        }
                        succeeded_dbs.push(db.name.clone());
                    }
                    // The chain needs a FULL: the running one, or a new one after it.
                    Err(err)
                        if is_beside_data_backup
                            && needs_full_first(&err)
                            && log_deferral.is_some() =>
                    {
                        info!(operation_id = %op_id, db = %db.name, error = %err, "The LOG chain needs a FULL; the LOG backup follows the running backup");
                        if let Some(deferral) = log_deferral {
                            deferral.wait_for_data_backup(&database_locks);
                        }
                        deferred_dbs.push(db.name.clone());
                    }
                    Err(err) => {
                        error!(operation_id = %op_id, db = %db.name, error = %err, "Scheduled backup failed");
                        let code = pipeline_error_code(&err);
                        record_backup_failure(catalog, op_id, code, &db.name, &err.to_string());
                        failed_dbs.push((db.name.clone(), err.to_string()));
                        problem_keys.push(ProblemKey::new(&db.name, &action_scope, code));
                    }
                }
            }
        }
    }

    let _ = backend.close().await;

    if let Some(ref target) = job_opts.local_copy
        && matches!(
            backup_kind_of(action),
            Some(BackupKind::Full | BackupKind::Diff)
        )
    {
        let staging = job_opts.staging_root_override.as_deref();
        enforce_copy_folder_limits(cfg, catalog, target, staging, op_id).await;
    }

    if !cancelled_by_operator
        && job_opts
            .progress
            .as_ref()
            .is_some_and(crate::JobProgressHandle::is_cancelled)
    {
        cancelled_by_operator = true;
    }

    if let Some(ref p) = job_opts.progress {
        p.set_protected_phase(None);
        p.set_current_db(None, succeeded_dbs.len(), total_dbs);
    }
    // Reported even if the new backups got their copies: those would hide the gap.
    for (name, detail) in missed_copies {
        let scope = format!("{name}:local_copy");
        if failed_dbs.iter().any(|(who, _)| *who == scope) {
            continue;
        }
        failed_dbs.push((
            scope,
            format!("A backup that waited for its upload is stored now, but its second copy failed: {detail}. {COPY_GAP}"),
        ));
        problem_keys.push(ProblemKey::new(&name, "local_copy", "E_LOCAL_COPY"));
    }
    if cancelled_by_operator {
        preflight_warnings.push("Cancelled by operator".to_string());
        if failed_dbs.is_empty() {
            return ActionRunSummary {
                operation_id: op_id,
                action,
                succeeded_dbs,
                failed_dbs,
                preflight_warnings,
                alert_decision: "cancelled".to_string(),
                dead_man_pinged: false,
            };
        }
        // Databases that failed before the cancellation still need an alert.
        let mut summary = finalize_with_notify_opts(
            cfg,
            op_id,
            action,
            &action_scope,
            succeeded_dbs,
            failed_dbs,
            problem_keys,
            preflight_warnings,
            job_opts.alert_policy(),
            true,
        )
        .await;
        summary.alert_decision = "cancelled".to_string();
        return summary;
    }

    if !deferred_dbs.is_empty() {
        info!(operation_id = %op_id, dbs = %deferred_dbs.join(", "), "Postponed LOG backups until the running job is done");
        preflight_warnings.push(format!(
            "Postponed until the running job is done with them: {}",
            deferred_dbs.join(", ")
        ));
        // An open incident may belong to a postponed database, so this run cannot clear it.
        let has_open_incident = AlertState::load(&cfg.data_dir.join("daemon_alert_state.json"))
            .is_ok_and(|st| st.scoped.contains_key(&action_scope));
        if failed_dbs.is_empty() && (succeeded_dbs.is_empty() || has_open_incident) {
            return ActionRunSummary {
                operation_id: op_id,
                action,
                succeeded_dbs,
                failed_dbs,
                preflight_warnings,
                alert_decision: "postponed".to_string(),
                dead_man_pinged: false,
            };
        }
    }

    // If every applicable database was skipped offline, do NOT emit a false ALL CLEAR recovery or ping DMS (#118)!
    if succeeded_dbs.is_empty() && failed_dbs.is_empty() && skipped_offline_count > 0 {
        return ActionRunSummary {
            operation_id: op_id,
            action,
            succeeded_dbs,
            failed_dbs,
            preflight_warnings,
            alert_decision: "skipped_offline".to_string(),
            dead_man_pinged: false,
        };
    }

    finalize_with_notify_opts(
        cfg,
        op_id,
        action,
        &action_scope,
        succeeded_dbs,
        failed_dbs,
        problem_keys,
        preflight_warnings,
        job_opts.alert_policy(),
        job_opts.defer_dms_ping,
    )
    .await
}

pub(crate) fn hydrated_notify_config(cfg: &DaemonConfig) -> db2worm_notify::NotifyConfig {
    let mut notify_cfg = cfg.notify.clone();
    if let Some(ref mut smtp) = notify_cfg.smtp
        && smtp.password.is_none()
    {
        smtp.password = crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMTP_PASSWORD");
    }
    if let Some(ref mut tg) = notify_cfg.telegram
        && tg.bot_token.is_none()
    {
        let key = tg.bot_token_env.trim();
        let env_name = if key.is_empty() {
            db2worm_notify::DEFAULT_TELEGRAM_BOT_TOKEN_ENV
        } else {
            key
        };
        tg.bot_token = crate::secrets::resolve_secret(&cfg.data_dir, env_name);
    }
    notify_cfg
}

const RELAY_WARNING: &str = "routed through DERP relay";

fn warnings_with(warnings: &[String], text: &str) -> Vec<String> {
    let hits = warnings.iter().filter(|w| w.contains(text));
    hits.cloned().collect()
}

/// Handles the warnings of the check before a run: alerts about an expiring node key and closes
/// alerts that no longer apply.
///
/// A relay is no reason for an alert yet. After a pause Tailscale often starts on one and switches to
/// a direct link once data flows, see [`report_relay_during_transfer`].
pub(crate) async fn report_tailscale_warnings(
    cfg: &DaemonConfig,
    op_id: OperationId,
    warnings: &[String],
) {
    let expiring = warnings_with(warnings, "expires in");
    if expiring.is_empty() {
        clear_preflight_warning_alert(cfg, op_id).await;
    } else {
        dispatch_preflight_warning_alert(cfg, op_id, &expiring).await;
    }
    if warnings_with(warnings, RELAY_WARNING).is_empty() {
        clear_derp_relay_warning_alert(cfg, op_id).await;
    }
}

/// Alerts when a transfer that is under way still goes through a relay, and closes the alert once
/// the link is direct.
///
/// The end of the transfer cancels the caller. The alert goes on in its own task, because a message
/// that went out without a note in the alert state would be sent again with the next transfer.
pub(crate) async fn report_relay_during_transfer(
    cfg: &DaemonConfig,
    op_id: OperationId,
    warnings: &[String],
) {
    let relayed = warnings_with(warnings, RELAY_WARNING);
    let cfg = cfg.clone();
    let alert = tokio::spawn(async move {
        if relayed.is_empty() {
            clear_derp_relay_warning_alert(&cfg, op_id).await;
        } else {
            dispatch_derp_relay_warning_alert(&cfg, op_id, &relayed).await;
        }
    });
    if let Err(err) = alert.await {
        tracing::warn!(operation_id = %op_id, error = %err, "relay alert failed");
    }
}

async fn dispatch_preflight_warning_alert(
    cfg: &DaemonConfig,
    op_id: OperationId,
    warnings: &[String],
) {
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let cur = AlertState::load(&state_path).unwrap_or_default();
    let keys = vec![ProblemKey::new("tailscale", "preflight", "W_KEY_EXPIRING")];
    let (decision, mut next_state) = plan_scoped_alert_transition(
        &cur,
        "tailscale.preflight",
        &keys,
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    if matches!(
        decision,
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
    ) && let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg))
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "WARNING".to_string(),
                title: "DB2WORM Tailscale key expiry warning".to_string(),
                body: warnings.join("\n"),
            })
            .await;
        if !notifier.confirms_delivery(&disp) {
            next_state.mark_undelivered(&cur, "tailscale.preflight");
        }
    }
    if next_state != cur {
        let _ = next_state.save(&state_path);
    }
}

/// Clears any previously active `tailscale.preflight` key-expiry incident once preflight is healthy (#118).
async fn clear_preflight_warning_alert(cfg: &DaemonConfig, op_id: OperationId) {
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let cur = AlertState::load(&state_path).unwrap_or_default();
    if !cur.scoped.contains_key("tailscale.preflight") {
        return;
    }
    let (decision, next_state) = plan_scoped_alert_transition(
        &cur,
        "tailscale.preflight",
        &[],
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    let mut state_committed = true;
    if matches!(decision, AlertDecision::SendRecovery)
        && let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg))
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "RECOVERY".to_string(),
                title: "ALL CLEAR: DB2WORM Tailscale key expiry resolved".to_string(),
                body: "Tailscale pre-flight no longer reports an expiring node key.".to_string(),
            })
            .await;
        if !notifier.confirms_delivery(&disp) {
            state_committed = false;
        }
    }
    if state_committed && (next_state != cur || !state_path.is_file()) {
        let _ = next_state.save(&state_path);
    }
}

async fn dispatch_derp_relay_warning_alert(
    cfg: &DaemonConfig,
    op_id: OperationId,
    warnings: &[String],
) {
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let cur = AlertState::load(&state_path).unwrap_or_default();
    let keys = vec![ProblemKey::new("tailscale", "derp", "W_DERP_RELAY")];
    let (decision, mut next_state) = plan_scoped_alert_transition(
        &cur,
        "tailscale.derp",
        &keys,
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    if matches!(
        decision,
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
    ) && let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg))
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "WARNING".to_string(),
                title: "DB2WORM Tailscale DERP Relay Warning (Slow Transfers)".to_string(),
                body: format!(
                    "{}\n\nNext step: Open UDP port 41641 on the server/hoster firewall (e.g. Hetzner Robot) or NAS router and verify via Settings -> Diagnose Tailscale Direct Link.",
                    warnings.join("\n")
                ),
            })
            .await;
        if !notifier.confirms_delivery(&disp) {
            next_state.mark_undelivered(&cur, "tailscale.derp");
        }
    }
    if next_state != cur {
        let _ = next_state.save(&state_path);
    }
}

async fn clear_derp_relay_warning_alert(cfg: &DaemonConfig, op_id: OperationId) {
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let cur = AlertState::load(&state_path).unwrap_or_default();
    if !cur.scoped.contains_key("tailscale.derp") {
        return;
    }
    let (decision, next_state) = plan_scoped_alert_transition(
        &cur,
        "tailscale.derp",
        &[],
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    let mut state_committed = true;
    if matches!(decision, AlertDecision::SendRecovery)
        && let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg))
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "RECOVERY".to_string(),
                title: "ALL CLEAR: DB2WORM Tailscale Direct UDP link restored".to_string(),
                body:
                    "Tailscale backup traffic is no longer routed through a throttled DERP relay."
                        .to_string(),
            })
            .await;
        if !notifier.confirms_delivery(&disp) {
            state_committed = false;
        }
    }
    if state_committed && (next_state != cur || !state_path.is_file()) {
        let _ = next_state.save(&state_path);
    }
}

#[allow(clippy::too_many_arguments)]
async fn finalize_with_notify(
    cfg: &DaemonConfig,
    op_id: OperationId,
    action: ScheduledAction,
    action_scope: &str,
    succeeded_dbs: Vec<String>,
    failed_dbs: Vec<(String, String)>,
    problem_keys: Vec<ProblemKey>,
    preflight_warnings: Vec<String>,
) -> ActionRunSummary {
    finalize_with_notify_opts(
        cfg,
        op_id,
        action,
        action_scope,
        succeeded_dbs,
        failed_dbs,
        problem_keys,
        preflight_warnings,
        true,
        false,
    )
    .await
}

/// Whom a result concerns: the operator's choice for alerts, and the databases of a partial run.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AlertPolicy<'a> {
    notify_on_failure: bool,
    only_databases: Option<&'a [String]>,
}

impl From<bool> for AlertPolicy<'_> {
    fn from(notify_on_failure: bool) -> Self {
        Self {
            notify_on_failure,
            only_databases: None,
        }
    }
}

impl JobExecutionOptions {
    fn alert_policy(&self) -> AlertPolicy<'_> {
        AlertPolicy {
            notify_on_failure: self.notify_on_failure,
            only_databases: self.only_databases.as_deref(),
        }
    }
}

/// A problem that stopped a partial run as a whole, such as an unreachable storage, is a problem of
/// each of its databases. That way repeating the run settles it.
fn problems_per_database(keys: &[ProblemKey], databases: &[String]) -> Vec<ProblemKey> {
    keys.iter()
        .flat_map(|key| {
            if databases.contains(&key.source) {
                return vec![key.clone()];
            }
            databases
                .iter()
                .map(|db| ProblemKey::new(db, &key.action, &key.error_code))
                .collect()
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn finalize_with_notify_opts(
    cfg: &DaemonConfig,
    op_id: OperationId,
    action: ScheduledAction,
    action_scope: &str,
    succeeded_dbs: Vec<String>,
    failed_dbs: Vec<(String, String)>,
    problem_keys: Vec<ProblemKey>,
    preflight_warnings: Vec<String>,
    policy: impl Into<AlertPolicy<'_>>,
    defer_dms_ping: bool,
) -> ActionRunSummary {
    let AlertPolicy {
        notify_on_failure,
        only_databases,
    } = policy.into();
    let problems: Vec<String> = failed_dbs
        .iter()
        .map(|(db, err)| format!("[{db}] {err}"))
        .collect();

    let (what, kind_of_item) = if action_scope.starts_with(FILE_JOB_SCOPE) {
        ("file backup".to_string(), "file backup job")
    } else {
        (format!("{action:?}"), "database")
    };
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let current_state = AlertState::load(&state_path).unwrap_or_default();
    // Scope incidents per action using structured `ProblemKey`s (#17, #69).
    let (decision, mut next_state) = match only_databases {
        Some(databases) => plan_partial_alert_transition(
            &current_state,
            action_scope,
            &succeeded_dbs,
            &problems_per_database(&problem_keys, databases),
            cfg.notify.reminder_hours,
            Utc::now(),
        ),
        None => plan_scoped_alert_transition(
            &current_state,
            action_scope,
            &problem_keys,
            cfg.notify.reminder_hours,
            Utc::now(),
        ),
    };

    let decision_label = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    let mut dead_man_pinged = false;

    // After the cutover no COPY_ONLY FULL runs any more that could settle its own failure.
    if action == ScheduledAction::FullRegular
        && only_databases.is_none()
        && problems.is_empty()
        && !succeeded_dbs.is_empty()
        && let Some(prefix) = action_scope.strip_suffix("FullRegular")
    {
        next_state.scoped.remove(&format!("{prefix}FullCopyOnly"));
    }
    if !problems.is_empty() && !notify_on_failure {
        // The light shows the failure, but the operator wants no messages about it (#37).
        next_state.mark_silent(action_scope);
    }
    if let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg)) {
        if problems.is_empty() {
            // Only ping Dead-Man's-Switch when at least one DB succeeded, caller did not defer
            // until after `after_backup_script` (#37), AND no other scope has an unresolved incident (#17)!
            if !defer_dms_ping && !succeeded_dbs.is_empty() && !next_state.blocks_heartbeat() {
                match notifier.ping_dead_man_switch(op_id).await {
                    Ok(pinged) => dead_man_pinged = pinged,
                    Err(err) => {
                        warn!(operation_id = %op_id, error = %err, "Dead-man's-switch ping failed")
                    }
                }
            }
            if notify_on_failure && matches!(decision, AlertDecision::SendRecovery) {
                let disp = notifier
                    .dispatch_report(&NotificationMessage {
                        operation_id: op_id,
                        severity: "RECOVERY".to_string(),
                        title: format!("ALL CLEAR: DB2WORM {what} succeeded"),
                        body: format!(
                            "All {} {kind_of_item}(s) succeeded: {}",
                            succeeded_dbs.len(),
                            succeeded_dbs.join(", ")
                        ),
                    })
                    .await;
                if !notifier.confirms_delivery(&disp) {
                    warn!(operation_id = %op_id, errors = ?disp.errors, "Recovery delivery failed; the next run tries again (#34)");
                    next_state.mark_undelivered(&current_state, action_scope);
                }
            }
        } else if notify_on_failure
            && matches!(
                decision,
                AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
            )
        {
            let disp = notifier
                .dispatch_report(&NotificationMessage {
                    operation_id: op_id,
                    severity: "CRITICAL".to_string(),
                    title: format!("DB2WORM {what} failed ({} error(s))", problems.len()),
                    body: problems.join("\n"),
                })
                .await;
            if !notifier.confirms_delivery(&disp) {
                warn!(operation_id = %op_id, errors = ?disp.errors, "Alert delivery failed; the next run tries again (#34)");
                next_state.mark_undelivered(&current_state, action_scope);
            }
        }
    } else if !problems.is_empty() {
        next_state.mark_undelivered(&current_state, action_scope);
    }

    if next_state != current_state || !state_path.is_file() {
        let _ = next_state.save(&state_path);
    }

    ActionRunSummary {
        operation_id: op_id,
        action,
        succeeded_dbs,
        failed_dbs,
        preflight_warnings,
        alert_decision: decision_label,
        dead_man_pinged,
    }
}

/// Executes a named `BackupJobConfig` end-to-end: resolves its DBMS connection, optional dynamic
/// `AllNonSystem` database discovery, custom Before/After OS/SQL scripts, job-specific options
/// (staging dir, encryption, archive format, switches, COPY_ONLY, SQL compression, notifications),
/// and optional success alerts (#88, #89).
pub async fn execute_named_backup_job(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
) -> ActionRunSummary {
    execute_named_backup_job_with_op_id(cfg, catalog, job_id, action, OperationId::new()).await
}

/// Same as `execute_named_backup_job`, using an explicit coordinator-issued `OperationId` (#88).
pub async fn execute_named_backup_job_with_op_id(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
    op_id: OperationId,
) -> ActionRunSummary {
    execute_named_backup_job_with_options(cfg, catalog, job_id, action, op_id, false).await
}

/// Full named-job entrypoint supporting Guided Cutover (`allow_cutover_override = true` for `[[jobs]]`, #126)
/// and consistent `effective_action` alert scoping across early-exit & post-script recovery paths (#118).
pub async fn execute_named_backup_job_with_options(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
    op_id: OperationId,
    allow_cutover_override: bool,
) -> ActionRunSummary {
    execute_named_backup_job_with_progress(
        cfg,
        catalog,
        job_id,
        action,
        op_id,
        allow_cutover_override,
        None,
    )
    .await
}

/// Named-job entrypoint with live coordinator progress & cooperative cancellation support.
pub async fn execute_named_backup_job_with_progress(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
    op_id: OperationId,
    allow_cutover_override: bool,
    progress: Option<crate::JobProgressHandle>,
) -> ActionRunSummary {
    execute_named_backup_job_with_override(
        cfg,
        catalog,
        job_id,
        action,
        op_id,
        allow_cutover_override,
        false,
        None,
        progress,
    )
    .await
}

/// Named-job entrypoint supporting explicit stuck-`.part` circuit-breaker override (CLI `run-once`)
/// and runs for only some databases of the job (`only_databases`).
#[allow(clippy::too_many_arguments)]
pub async fn execute_named_backup_job_with_override(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    job_id: &str,
    action: ScheduledAction,
    op_id: OperationId,
    allow_cutover_override: bool,
    override_stuck_part_breaker: bool,
    only_databases: Option<&[String]>,
    progress: Option<crate::JobProgressHandle>,
) -> ActionRunSummary {
    crate::alert_scopes::prune_orphaned_alert_scopes(cfg).await;
    let scope_prefix = format!("job:{}", job_id.trim().to_ascii_lowercase());
    let fallback_scope = format!("{scope_prefix}:{action:?}");

    let Some(job) = cfg
        .jobs
        .iter()
        .find(|j| j.id.eq_ignore_ascii_case(job_id.trim()))
        .cloned()
    else {
        let msg = format!("Backup job '{job_id}' not found in configuration.");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "job.run",
                "E_JOB_NOT_FOUND",
                msg.clone(),
            ));
        }
        return finalize_with_notify(
            cfg,
            op_id,
            action,
            &fallback_scope,
            Vec::new(),
            vec![(job_id.to_string(), msg)],
            vec![ProblemKey::new(job_id, &fallback_scope, "E_JOB_NOT_FOUND")],
            Vec::new(),
        )
        .await;
    };

    // The override of the Guided Cutover only lifts the block of Test mode. A job that is set to
    // COPY_ONLY stays that way: another tool owns the backup chain of its databases.
    // Compute `effective_action` BEFORE any early-exit alert scope so `copy_only` jobs never leave
    // stale `FullRegular` incidents stuck alongside `FullCopyOnly` (#118)!
    let effective_action = if job.options.copy_only && action == ScheduledAction::FullRegular {
        ScheduledAction::FullCopyOnly
    } else {
        action
    };
    let action_scope = format!("{scope_prefix}:{effective_action:?}");

    let notify_on_failure = job.notifications.notify_on_failure;
    let policy = AlertPolicy {
        notify_on_failure,
        only_databases,
    };
    // Enforce Test-mode isolation BEFORE running `before_backup_script` or DB discovery (#37).
    if !allow_cutover_override
        && let Err(reason) = validate_action_for_mode(cfg.mode, effective_action)
    {
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "executor.mode_guard",
                "E_MODE_BLOCKED",
                reason,
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            effective_action,
            &action_scope,
            Vec::new(),
            vec![("mode".to_string(), reason.to_string())],
            vec![ProblemKey::new("mode", &action_scope, "E_MODE_BLOCKED")],
            Vec::new(),
            policy,
            false,
        )
        .await;
    }

    let Some(conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))
        .cloned()
    else {
        let msg = format!(
            "Backup job '{}' references missing DBMS connection '{}'.",
            job.name, job.connection_id
        );
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "job.run",
                "E_CONN_NOT_FOUND",
                msg.clone(),
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            effective_action,
            &action_scope,
            Vec::new(),
            vec![(job.name.clone(), msg)],
            vec![ProblemKey::new(&job.id, &action_scope, "E_CONN_NOT_FOUND")],
            Vec::new(),
            policy,
            false,
        )
        .await;
    };

    // PostgreSQL uses full pg_dump + WAL/basebackup, and SQL Server system databases take only FULL
    // backups; skip inapplicable MS SQL Diff/Log ticks
    // BEFORE running pre-backup scripts, discovery, or touching AlertState (#67).
    // Self-heal any previously stuck `job:<id>:Diff`/`Log` scope left by older daemons.
    if !job.takes_diff_and_log(cfg)
        && matches!(
            effective_action,
            ScheduledAction::Diff | ScheduledAction::Log
        )
    {
        let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
        let state_path = cfg.data_dir.join("daemon_alert_state.json");
        if state_path.exists()
            && let Ok(mut st) = AlertState::load(&state_path)
            && st.scoped.remove(&action_scope).is_some()
        {
            let _ = st.save(&state_path);
        }
        return ActionRunSummary {
            operation_id: op_id,
            action: effective_action,
            succeeded_dbs: Vec::new(),
            failed_dbs: Vec::new(),
            preflight_warnings: Vec::new(),
            alert_decision: "skipped_inapplicable".to_string(),
            dead_man_pinged: false,
        };
    }

    // Optional opted-in Before-Backup OS script (never run on RestoreTest, #67).
    if effective_action != ScheduledAction::RestoreTest
        && job.scripts.enabled
        && let Some(pre_script) = job
            .scripts
            .before_backup_script
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        && let Err(err) =
            crate::standby::run_custom_os_script(pre_script, job.scripts.timeout_secs).await
    {
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "job.pre_script",
                "E_PRE_SCRIPT",
                err.clone(),
            ));
        }
        return finalize_with_notify_opts(
            cfg,
            op_id,
            effective_action,
            &action_scope,
            Vec::new(),
            vec![(job.name.clone(), err)],
            vec![ProblemKey::new(&job.id, &action_scope, "E_PRE_SCRIPT")],
            Vec::new(),
            policy,
            false,
        )
        .await;
    }

    // Resolve target database list (`AllNonSystem` dynamic discovery OR explicit `Selected` checklist).
    // Propagate discovery errors explicitly instead of silently falling back to stale lists (#89).
    if let Some(ref p) = progress
        && job.selection_mode == crate::jobs::DatabaseSelectionMode::AllNonSystem
    {
        p.set_phase("discovering", Some(job.name.clone()));
    }
    let mut discovered_all_offline = false;
    let db_names = if job.selection_mode == crate::jobs::DatabaseSelectionMode::AllNonSystem {
        let discovered: Result<(Vec<String>, bool), String> =
            crate::coverage::list_server_databases(&conn, &cfg.data_dir)
                .await
                .map(|found| {
                    let user_dbs: Vec<_> = found
                        .into_iter()
                        .filter(|d| !db2worm_core::is_system_database(conn.engine, &d.name))
                        .collect();
                    let online: Vec<String> = user_dbs
                        .iter()
                        .filter(|d| !job.options.ignore_offline_databases || d.is_online)
                        .map(|d| d.name.clone())
                        .collect();
                    let all_offline = !user_dbs.is_empty() && online.is_empty();
                    (online, all_offline)
                });
        match discovered {
            Ok((list, all_off)) => {
                discovered_all_offline = all_off;
                list
            }
            Err(err) => {
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "job.discover",
                        "E_DISCOVER",
                        err.clone(),
                    ));
                }
                return finalize_with_notify_opts(
                    cfg,
                    op_id,
                    effective_action,
                    &action_scope,
                    Vec::new(),
                    vec![(job.name.clone(), err)],
                    vec![ProblemKey::new(&job.id, &action_scope, "E_DISCOVER")],
                    Vec::new(),
                    policy,
                    false,
                )
                .await;
            }
        }
    } else {
        job.selected_databases.clone()
    };
    if discovered_all_offline {
        return ActionRunSummary {
            operation_id: op_id,
            action: effective_action,
            succeeded_dbs: Vec::new(),
            failed_dbs: Vec::new(),
            preflight_warnings: Vec::new(),
            alert_decision: "skipped_offline".to_string(),
            dead_man_pinged: false,
        };
    }

    if conn.engine == DatabaseEngine::PostgreSql
        && job.scripts.enabled
        && (job
            .scripts
            .before_backup_sql
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || job
                .scripts
                .after_backup_sql
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()))
    {
        warn!(
            operation_id = %op_id,
            job = %job.name,
            "before_backup_sql / after_backup_sql hooks are only supported on MS SQL Server and are ignored for PostgreSQL jobs (#37)"
        );
    }

    let mut effective_cfg = cfg.clone();
    effective_cfg.encrypt_archives = job.compression.encrypt;
    if let Some(ref dms) = job.notifications.dead_man_switch_url
        && !dms.trim().is_empty()
    {
        effective_cfg.notify.dead_man_switch_url = Some(dms.clone());
    }
    effective_cfg.databases = db_names
        .iter()
        .map(|name| conn.to_database_target(name, &job.options))
        .collect();

    // The size in the job settings is the total of all its databases.
    let db_count_u64 = (effective_cfg.databases.len() as u64).max(1);
    if let Some(wanted) = only_databases {
        let is_wanted = |name: &str| {
            wanted
                .iter()
                .any(|w| db2worm_core::db_names_match(conn.engine, w, name))
        };
        let missing: Vec<&str> = wanted
            .iter()
            .filter(|w| {
                !db_names
                    .iter()
                    .any(|name| db2worm_core::db_names_match(conn.engine, w, name))
            })
            .map(String::as_str)
            .collect();
        if !missing.is_empty() || wanted.is_empty() {
            let msg = format!(
                "Backup job '{}' does not contain an online database named: {}. Nothing was backed up. Next step: open the backup jobs, choose the databases again and check that they are online",
                job.name,
                missing.join(", ")
            );
            if let Ok(cat) = catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "job.run",
                    "E_DB_NOT_IN_JOB",
                    msg.clone(),
                ));
            }
            return finalize_with_notify_opts(
                cfg,
                op_id,
                effective_action,
                &action_scope,
                Vec::new(),
                vec![(job.name.clone(), msg)],
                vec![ProblemKey::new(&job.id, &action_scope, "E_DB_NOT_IN_JOB")],
                Vec::new(),
                policy,
                false,
            )
            .await;
        }
        effective_cfg.databases.retain(|db| is_wanted(&db.name));
    }
    let estimated_db_bytes_fallback = job
        .estimated_db_size_gb
        .filter(|&gb| gb > 0)
        .map(|gb| gb.saturating_mul(GIB) / db_count_u64);

    let job_opts = JobExecutionOptions {
        operation_id: Some(op_id),
        alert_scope_prefix: Some(scope_prefix),
        archive_format: job.compression.format,
        compression_level: job.compression.level,
        compression_threads: job.compression.threads,
        compression_priority: job.compression.priority,
        extra_7z_switches: job.compression.custom_7z_switches.clone(),
        filename_template: Some(job.compression.filename_template.clone()),
        job_id_slug: Some(job.id.clone()),
        host_label: Some(conn.host.clone()),
        archive_password_env: job.compression.password_env.clone(),
        staging_root_override: job.options.temp_staging_dir.clone(),
        local_copy: job.local_copy_target(),
        full_max_age_hours: job.schedule.full_max_age_hours(),
        subfolder_per_database: job.options.subfolder_per_database,
        encrypt_connection: conn.encrypt_connection,
        mssql_checksum: job.options.checksum,
        mssql_verify_after_backup: job.options.verify_after_backup,
        mssql_sql_compression: Some(job.options.sql_compression),
        force_copy_only: job.options.copy_only,
        ignore_offline_databases: job.options.ignore_offline_databases,
        broken_chain_behavior: job.options.broken_chain_behavior,
        before_backup_sql: if job.scripts.enabled {
            job.scripts.before_backup_sql.clone()
        } else {
            None
        },
        after_backup_sql: if job.scripts.enabled {
            job.scripts.after_backup_sql.clone()
        } else {
            None
        },
        notify_on_failure,
        only_databases: only_databases.map(|_| {
            effective_cfg
                .databases
                .iter()
                .map(|db| db.name.clone())
                .collect()
        }),
        allow_restore_test_on_source_server: job.schedule.allow_restore_test_on_source_server,
        defer_dms_ping: true,
        estimated_db_bytes_fallback,
        progress,
        lzlab_profile: job.compression.lzlab_profile,
        lzlab_codec: job.compression.lzlab_codec,
        lzlab_zstd_level: job.compression.lzlab_zstd_level,
        recovery_parity_k: job.compression.recovery_parity_k,
        override_stuck_part_breaker,
    };

    let mut summary = Box::pin(execute_scheduled_action_with_job_options(
        &effective_cfg,
        catalog,
        effective_action,
        allow_cutover_override,
        &job_opts,
    ))
    .await;

    if summary.alert_decision == "cancelled" {
        return summary;
    }

    // Optional opted-in After-Backup OS script (runs ONLY when at least one DB succeeded and
    // never on RestoreTest, #67, #89). Skip the entire block on RestoreTest so an existing
    // `post_script` incident is preserved until the script actually runs and succeeds (#118).
    let post_scope = format!("job:{}:post_script", job.id.to_ascii_lowercase());
    if effective_action != ScheduledAction::RestoreTest && !summary.succeeded_dbs.is_empty() {
        let post_script_opt = if job.scripts.enabled {
            job.scripts
                .after_backup_script
                .as_deref()
                .filter(|s| !s.trim().is_empty())
        } else {
            None
        };
        if let Some(post_script) = post_script_opt {
            if let Err(err) =
                crate::standby::run_custom_os_script(post_script, job.scripts.timeout_secs).await
            {
                warn!(job = %job.name, error = %err, "Post-backup script failed");
                if let Ok(cat) = catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        summary.operation_id,
                        "job.post_script",
                        "E_POST_SCRIPT",
                        err.clone(),
                    ));
                }
                summary
                    .failed_dbs
                    .push((format!("{} (post-script)", job.name), err));
                let post_summary = finalize_with_notify_opts(
                    &effective_cfg,
                    summary.operation_id,
                    effective_action,
                    &post_scope,
                    summary.succeeded_dbs.clone(),
                    summary.failed_dbs.clone(),
                    vec![ProblemKey::new(&job.id, &post_scope, "E_POST_SCRIPT")],
                    summary.preflight_warnings.clone(),
                    notify_on_failure,
                    true,
                )
                .await;
                summary.alert_decision = post_summary.alert_decision;
                summary.dead_man_pinged = false;
            } else {
                // Post-backup script succeeded: clear any prior `post_script` incident (#118).
                let state_path = effective_cfg.data_dir.join("daemon_alert_state.json");
                let had_post_inc = AlertState::load(&state_path)
                    .ok()
                    .is_some_and(|st| st.scoped.contains_key(&post_scope));
                if had_post_inc {
                    let _ = finalize_with_notify_opts(
                        &effective_cfg,
                        summary.operation_id,
                        effective_action,
                        &post_scope,
                        summary.succeeded_dbs.clone(),
                        Vec::new(),
                        Vec::new(),
                        summary.preflight_warnings.clone(),
                        notify_on_failure,
                        true,
                    )
                    .await;
                }
            }
        } else {
            let state_path = effective_cfg.data_dir.join("daemon_alert_state.json");
            let had_post_inc = AlertState::load(&state_path)
                .ok()
                .is_some_and(|st| st.scoped.contains_key(&post_scope));
            if had_post_inc {
                let _ = finalize_with_notify_opts(
                    &effective_cfg,
                    summary.operation_id,
                    effective_action,
                    &post_scope,
                    summary.succeeded_dbs.clone(),
                    Vec::new(),
                    Vec::new(),
                    summary.preflight_warnings.clone(),
                    notify_on_failure,
                    true,
                )
                .await;
            }
        }
        // Ping Dead-Man's-Switch strictly AFTER `after_backup_script` completed cleanly and only
        // when no failures and no unresolved scoped incidents remain (#17, #37). A run for some
        // databases does not prove that the job as a whole works.
        if only_databases.is_none()
            && summary.failed_dbs.is_empty()
            && !summary.succeeded_dbs.is_empty()
        {
            let state_path = effective_cfg.data_dir.join("daemon_alert_state.json");
            let no_open_incidents = AlertState::load(&state_path).is_err()
                || AlertState::load(&state_path).is_ok_and(|st| !st.blocks_heartbeat());
            if no_open_incidents
                && let Ok(notifier) = Notifier::new(hydrated_notify_config(&effective_cfg))
                && let Ok(pinged) = notifier.ping_dead_man_switch(summary.operation_id).await
            {
                summary.dead_man_pinged = pinged;
            }
        }
    }

    // Optional success confirmation notification (when explicitly opted in per job, #89)
    if summary.failed_dbs.is_empty()
        && !summary.succeeded_dbs.is_empty()
        && (job.notifications.notify_on_success || job.notifications.send_email_confirmation)
    {
        let mut notify_cfg = hydrated_notify_config(&effective_cfg);
        filter_notify_config_for_success_confirmation(
            &mut notify_cfg,
            job.notifications.notify_on_success,
            job.notifications.send_email_confirmation,
        );
        if let Ok(notifier) = Notifier::new(notify_cfg) {
            let _ = notifier
                .dispatch_report(&NotificationMessage {
                    operation_id: summary.operation_id,
                    severity: "INFO".to_string(),
                    title: format!(
                        "DB2WORM job '{}' ({effective_action:?}) succeeded",
                        job.name
                    ),
                    body: if effective_action == ScheduledAction::RestoreTest {
                        // The warnings name every database that was verified at archive level only.
                        let mut lines = vec![format!(
                            "Restore test verified {} database(s): {}",
                            summary.succeeded_dbs.len(),
                            summary.succeeded_dbs.join(", ")
                        )];
                        lines.extend(summary.preflight_warnings.iter().cloned());
                        lines.join("\n")
                    } else {
                        format!(
                            "Backed up {} database(s): {}",
                            summary.succeeded_dbs.len(),
                            summary.succeeded_dbs.join(", ")
                        )
                    },
                })
                .await;
        }
    }

    summary
}

/// Filters `NotifyConfig` for job success confirmations: when `send_email_confirmation = true`
/// and `notify_on_success = false`, clears both webhooks and Telegram push channels so only SMTP
/// email confirmations are sent.
pub(crate) fn filter_notify_config_for_success_confirmation(
    notify_cfg: &mut db2worm_notify::NotifyConfig,
    notify_on_success: bool,
    send_email_confirmation: bool,
) {
    if !notify_on_success && send_email_confirmation {
        notify_cfg.webhook_urls.clear();
        notify_cfg.telegram = None;
    }
}

fn normalize_endpoint_host(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| raw.trim())
        .to_ascii_lowercase();
    if trimmed == "localhost"
        || trimmed == "::1"
        || trimmed.starts_with("127.")
        || trimmed == "::ffff:127.0.0.1"
    {
        "127.0.0.1".to_string()
    } else {
        trimmed
    }
}

/// Compares two DB endpoints using actual driver connection semantics (`MsSqlClient::connect`
/// ignores `instance_name` whenever an explicit `port` is set, and fails closed as same-endpoint
/// if one side uses SQL Browser while the other specifies a port on the same host).
#[allow(clippy::too_many_arguments)]
fn same_endpoint(
    engine_a: DatabaseEngine,
    host_a: &str,
    port_a: Option<u16>,
    inst_a: Option<&str>,
    engine_b: DatabaseEngine,
    host_b: &str,
    port_b: Option<u16>,
    inst_b: Option<&str>,
) -> bool {
    if engine_a != engine_b {
        return false;
    }
    if normalize_endpoint_host(host_a) != normalize_endpoint_host(host_b) {
        return false;
    }
    let default_port = match engine_a {
        DatabaseEngine::MsSql => 1433,
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => 5432,
    };
    if engine_a == DatabaseEngine::PostgreSql {
        return port_a.unwrap_or(default_port) == port_b.unwrap_or(default_port);
    }
    let clean_inst_a = inst_a
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let clean_inst_b = inst_b
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let browser_a = port_a.is_none() && clean_inst_a.is_some();
    let browser_b = port_b.is_none() && clean_inst_b.is_some();
    match (browser_a, browser_b) {
        // Explicit TCP ports (or default 1433 with no named instance): `instance_name` is ignored by `connect_tcp`.
        (false, false) => port_a.unwrap_or(default_port) == port_b.unwrap_or(default_port),
        // Both rely on SQL Browser on the same host: compare named instances.
        (true, true) => clean_inst_a == clean_inst_b,
        // One uses SQL Browser and the other dials an explicit/default port on the same host:
        // fail closed as same endpoint since SQL Browser could resolve to that exact port.
        (true, false) | (false, true) => true,
    }
}

fn same_db_endpoint(conn: &DbmsConnectionConfig, db: &crate::config::DatabaseTargetConfig) -> bool {
    same_endpoint(
        conn.engine,
        &conn.host,
        conn.port,
        conn.instance_name.as_deref(),
        db.engine,
        &db.host,
        db.port,
        db.instance_name.as_deref(),
    )
}

fn standby_task_matches_job_and_db(
    task: &crate::jobs::RestoreMirrorTaskConfig,
    engine: DatabaseEngine,
    job_id_slug: Option<&str>,
    db_name: Option<&str>,
) -> bool {
    let matches_job = match (
        task.source_job_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        job_id_slug.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(tj), Some(jj)) => tj.eq_ignore_ascii_case(jj),
        (Some(_), None) => false,
        (None, _) => true,
    };
    if !matches_job {
        return false;
    }
    let src_db = task.source_database.trim();
    match db_name {
        Some(name) => {
            src_db == "*" || src_db.is_empty() || db2worm_core::db_names_match(engine, src_db, name)
        }
        // When checking whole-job coverage (e.g. `AllNonSystem`), only a wildcard task covers every DB.
        None => src_db == "*" || src_db.is_empty(),
    }
}

type StandbyTargetMatch<'a> = (&'a DbmsConnectionConfig, Option<PathBuf>);

struct StandbyTargetMatches<'a> {
    dedicated: Option<StandbyTargetMatch<'a>>,
    same_host: Option<StandbyTargetMatch<'a>>,
}

/// Single Source of Truth matching an eligible dedicated off-host standby connection (same engine,
/// matching job/DB scope, and distinct endpoint from the source database server).
#[allow(clippy::too_many_arguments)]
fn find_standby_target_matches<'a>(
    cfg: &'a DaemonConfig,
    source_engine: DatabaseEngine,
    source_host: &str,
    source_port: Option<u16>,
    source_instance: Option<&str>,
    job_id_slug: Option<&str>,
    db_name: Option<&str>,
) -> StandbyTargetMatches<'a> {
    let mut dedicated: Option<StandbyTargetMatch<'a>> = None;
    let mut same_host: Option<StandbyTargetMatch<'a>> = None;
    for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
        if !standby_task_matches_job_and_db(task, source_engine, job_id_slug, db_name) {
            continue;
        }
        let Some(conn) = cfg.connections.iter().find(|c| {
            c.enabled
                && c.engine == source_engine
                && c.id.eq_ignore_ascii_case(&task.target_connection_id)
        }) else {
            continue;
        };
        if !same_endpoint(
            conn.engine,
            &conn.host,
            conn.port,
            conn.instance_name.as_deref(),
            source_engine,
            source_host,
            source_port,
            source_instance,
        ) {
            if dedicated.is_none() {
                dedicated = Some((conn, task.relocate_data_dir.clone()));
            }
        } else if same_host.is_none() {
            same_host = Some((conn, task.relocate_data_dir.clone()));
        }
    }
    StandbyTargetMatches {
        dedicated,
        same_host,
    }
}

/// Classification of where automated restore tests will execute (Single Source of Truth for
/// Dashboard, Backup Jobs, Settings, and `doctor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreTestTargetKind {
    Disabled,
    ArchiveOnly,
    DedicatedStandby(String),
    SourceServerExplicit(String),
}

/// Resolves the human-readable target classification for automated restore tests using the
/// exact same engine/job/endpoint eligibility rules as `resolve_live_restore_verifier`.
#[must_use]
pub fn describe_restore_test_target(
    cfg: &DaemonConfig,
    job: Option<&crate::jobs::BackupJobConfig>,
) -> RestoreTestTargetKind {
    match job {
        Some(j) => {
            if !j.schedule.restore_test_enabled {
                return RestoreTestTargetKind::Disabled;
            }
            let Some(src) = cfg
                .connections
                .iter()
                .find(|c| c.enabled && c.id.eq_ignore_ascii_case(&j.connection_id))
            else {
                return RestoreTestTargetKind::ArchiveOnly;
            };
            let dedicated = if j.selection_mode == crate::jobs::DatabaseSelectionMode::Selected {
                let dbs: Vec<&str> = j
                    .selected_databases
                    .iter()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .collect();
                if dbs.is_empty() {
                    find_standby_target_matches(
                        cfg,
                        src.engine,
                        &src.host,
                        src.port,
                        src.instance_name.as_deref(),
                        Some(j.id.as_str()),
                        None,
                    )
                    .dedicated
                } else {
                    let mut first_conn = None;
                    let mut all_covered = true;
                    for db_name in dbs {
                        match find_standby_target_matches(
                            cfg,
                            src.engine,
                            &src.host,
                            src.port,
                            src.instance_name.as_deref(),
                            Some(j.id.as_str()),
                            Some(db_name),
                        )
                        .dedicated
                        {
                            Some(found) => {
                                if first_conn.is_none() {
                                    first_conn = Some(found);
                                }
                            }
                            None => {
                                all_covered = false;
                                break;
                            }
                        }
                    }
                    if all_covered { first_conn } else { None }
                }
            } else {
                find_standby_target_matches(
                    cfg,
                    src.engine,
                    &src.host,
                    src.port,
                    src.instance_name.as_deref(),
                    Some(j.id.as_str()),
                    None,
                )
                .dedicated
            };
            if let Some((target_conn, _)) = dedicated {
                return RestoreTestTargetKind::DedicatedStandby(format!(
                    "{} ({})",
                    target_conn.name, target_conn.host
                ));
            }
            if j.schedule.allow_restore_test_on_source_server {
                RestoreTestTargetKind::SourceServerExplicit(format!("{} ({})", src.name, src.host))
            } else {
                RestoreTestTargetKind::ArchiveOnly
            }
        }
        None => {
            if !cfg.schedule.restore_test_enabled {
                return RestoreTestTargetKind::Disabled;
            }
            let enabled_dbs: Vec<_> = cfg.databases.iter().filter(|d| d.enabled).collect();
            if !enabled_dbs.is_empty() {
                let mut first_conn = None;
                let mut all_covered = true;
                for db in &enabled_dbs {
                    let matches = find_standby_target_matches(
                        cfg,
                        db.engine,
                        &db.host,
                        db.port,
                        db.instance_name.as_deref(),
                        None,
                        Some(db.name.as_str()),
                    );
                    match matches.dedicated {
                        Some(found) => {
                            if first_conn.is_none() {
                                first_conn = Some(found);
                            }
                        }
                        None => {
                            all_covered = false;
                            break;
                        }
                    }
                }
                if all_covered && let Some((target_conn, _)) = first_conn {
                    return RestoreTestTargetKind::DedicatedStandby(format!(
                        "{} ({})",
                        target_conn.name, target_conn.host
                    ));
                }
            }
            if cfg.schedule.allow_restore_test_on_source_server {
                let label = cfg
                    .databases
                    .iter()
                    .find(|d| d.enabled)
                    .map(|d| d.host.clone())
                    .unwrap_or_else(|| "source host".to_string());
                RestoreTestTargetKind::SourceServerExplicit(label)
            } else {
                RestoreTestTargetKind::ArchiveOnly
            }
        }
    }
}

/// Formats `RestoreTestTargetKind` in English or German for Dashboard, UI hints, and `doctor`.
#[must_use]
pub fn format_restore_test_target_label(
    kind: &RestoreTestTargetKind,
    locale: db2worm_core::Locale,
) -> String {
    match (kind, locale) {
        (RestoreTestTargetKind::Disabled, db2worm_core::Locale::De) => {
            "deaktiviert (Opt-in — nur Archivprüfung bei manuellem Start)".to_string()
        }
        (RestoreTestTargetKind::Disabled, db2worm_core::Locale::En) => {
            "disabled (opt-in — archive verification only until enabled)".to_string()
        }
        (RestoreTestTargetKind::ArchiveOnly, db2worm_core::Locale::De) => {
            "nur Archivprüfung (kein dedizierter Standby-Server; Quellserver geschützt)".to_string()
        }
        (RestoreTestTargetKind::ArchiveOnly, db2worm_core::Locale::En) => {
            "archive verification only (no dedicated standby target; source server protected)"
                .to_string()
        }
        (RestoreTestTargetKind::DedicatedStandby(name), db2worm_core::Locale::De) => {
            format!("dedizierter Standby-Server '{name}'")
        }
        (RestoreTestTargetKind::DedicatedStandby(name), db2worm_core::Locale::En) => {
            format!("dedicated standby '{name}'")
        }
        (RestoreTestTargetKind::SourceServerExplicit(name), db2worm_core::Locale::De) => {
            format!("Quellserver '{name}' (ausdrücklich erlaubt)")
        }
        (RestoreTestTargetKind::SourceServerExplicit(name), db2worm_core::Locale::En) => {
            format!("source server '{name}' (explicitly enabled)")
        }
    }
}

/// Resolves a live database verifier for automated restore tests (`RestoreTest`):
/// 1) Dedicated enabled Warm-Standby target on a DIFFERENT host/port/instance (offloads production server),
/// 2) ONLY when `allow_on_source_server = true` (explicit operator opt-in), allow targeting the
///    source database host itself (`<db>_RestoreTest` with volume space + ownership guards),
/// 3) Otherwise returns `None` (archive verification only — NEVER silently restores onto production!).
fn resolve_live_restore_verifier(
    cfg: &DaemonConfig,
    db: &crate::config::DatabaseTargetConfig,
    encrypt_connection: bool,
    job_id_slug: Option<&str>,
    allow_on_source_server: bool,
) -> Option<LiveDbRestoreVerifier> {
    // DBCC CHECKDB always reports errors in a copy of `master` that is not the server's own one.
    if db.engine == DatabaseEngine::MsSql && db.name.trim().eq_ignore_ascii_case("master") {
        return None;
    }
    let reserve_bytes = cfg
        .server
        .min_free_disk_gb
        .saturating_mul(db2worm_core::GIB);
    let matches = find_standby_target_matches(
        cfg,
        db.engine,
        &db.host,
        db.port,
        db.instance_name.as_deref(),
        job_id_slug,
        Some(db.name.as_str()),
    );

    // 1) Prefer an explicitly configured standby/mirror task targeting a DEDICATED off-host server.
    if let Some((conn, relocate_dir)) = matches.dedicated {
        return Some(LiveDbRestoreVerifier::new_with_reserve(
            conn.clone(),
            cfg.data_dir.clone(),
            relocate_dir,
            reserve_bytes,
        ));
    }

    // 2) NEVER silently fall back to the production source database server!
    if !allow_on_source_server {
        return None;
    }

    if let Some((conn, relocate_dir)) = matches.same_host {
        return Some(LiveDbRestoreVerifier::new_with_reserve(
            conn.clone(),
            cfg.data_dir.clone(),
            relocate_dir,
            reserve_bytes,
        ));
    }

    if let Some(conn) = cfg
        .connections
        .iter()
        .find(|c| c.enabled && same_db_endpoint(c, db))
    {
        return Some(LiveDbRestoreVerifier::new_with_reserve(
            conn.clone(),
            cfg.data_dir.clone(),
            None,
            reserve_bytes,
        ));
    }

    let synthetic = DbmsConnectionConfig {
        id: format!("target-{}", db.name),
        name: db.name.clone(),
        engine: db.engine,
        host: db.host.clone(),
        port: db.port,
        instance_name: db.instance_name.clone(),
        windows_auth: db.windows_auth,
        username: db.username.clone(),
        password_env: db.password_env.clone(),
        encrypt_connection,
        trust_server_certificate: db.trust_server_certificate,
        ca_cert_path: db.ca_cert_path.clone(),
        sql_server_staging_dir: db.sql_server_staging_dir.clone(),
        enabled: db.enabled,
    };
    Some(LiveDbRestoreVerifier::new_with_reserve(
        synthetic,
        cfg.data_dir.clone(),
        None,
        reserve_bytes,
    ))
}

async fn finalize_standby_alerts(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    mut summary: StandbyTaskRunSummary,
) -> StandbyTaskRunSummary {
    let base_scope = format!("standby:{}", summary.task_id.trim().to_ascii_lowercase());
    let sync_scope = format!("{base_scope}:sync");
    let standby_state = crate::standby::StandbyStateStore::load_checked(&cfg.data_dir).ok();
    let promoted_entries: Vec<&crate::standby::StandbyDbState> = standby_state
        .iter()
        .flat_map(|store| store.entries_for_task(&summary.task_id))
        .filter(|e| e.promoted_at_utc.is_some())
        .collect();
    skip_promoted_mirrors(&mut summary, &promoted_entries);
    let promoted: Vec<String> = promoted_entries
        .iter()
        .map(|e| e.target_database.trim().to_string())
        .collect();

    // Split sync vs per-database CHECKDB scopes so skipped cooldown polls — including mixed
    // wildcard runs where DB B runs CHECKDB while DB A is in cooldown — never emit a false
    // ALL CLEAR for an unresolved DBCC CHECKDB corruption incident (#55).
    let mut sync_keys: Vec<ProblemKey> = Vec::new();
    let mut checkdb_failed_count = 0usize;
    let mut checkdb_failed_bodies: Vec<String> = Vec::new();
    if summary.results.is_empty() {
        for (db, err) in &summary.failed_dbs {
            let code = if err.contains("CHECKDB") || err.contains("CORRUPTION") {
                "E_CHECKDB_CORRUPTION"
            } else if err.contains("Broken MS SQL") || err.contains("LSN") {
                "E_STANDBY_CHAIN"
            } else {
                "E_STANDBY_SYNC"
            };
            sync_keys.push(ProblemKey::new(db, &sync_scope, code));
        }
    } else {
        for r in &summary.results {
            if r.checkdb_ran && r.checkdb_passed == Some(false) {
                checkdb_failed_count += 1;
                checkdb_failed_bodies.push(format!(
                    "[{}] {}",
                    r.source_database,
                    r.checkdb_summary
                        .as_deref()
                        .or(r.error.as_deref())
                        .unwrap_or("CHECKDB failed")
                ));
            } else if let Some(ref err) = r.error {
                let code = if err.contains("Broken MS SQL") || err.contains("LSN") {
                    "E_STANDBY_CHAIN"
                } else {
                    "E_STANDBY_SYNC"
                };
                sync_keys.push(ProblemKey::new(&r.source_database, &sync_scope, code));
            }
        }
    }

    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let state_path = cfg.data_dir.join("daemon_alert_state.json");
    let loaded_state = AlertState::load(&state_path).unwrap_or_default();
    let mut current_state = loaded_state.clone();
    // Migrate/retire legacy unsplit `standby:<id>` scope so upgrades never strand an open incident
    // or permanently suppress dead-man's-switch pings (#55).
    if let Some(legacy_inc) = current_state.scoped.remove(&base_scope) {
        current_state
            .scoped
            .entry(sync_scope.clone())
            .or_insert(legacy_inc);
    }
    let now = Utc::now();
    let (sync_decision, mut next_state) = plan_scoped_alert_transition(
        &current_state,
        &sync_scope,
        &sync_keys,
        cfg.notify.reminder_hours,
        now,
    );
    let decision_rank = |d: &AlertDecision| match d {
        AlertDecision::SendNewAlert { .. } => 4,
        AlertDecision::SendReminder { .. } => 3,
        AlertDecision::SendRecovery => 2,
        AlertDecision::SuppressDuplicate => 1,
        AlertDecision::HealthyNoOp => 0,
    };
    // Without results the storage was not read, so an open incident stays as it is.
    let silent_scope = format!("{base_scope}:silent");
    let mut silent_decision = AlertDecision::HealthyNoOp;
    let mut silent_body = String::new();
    if !summary.results.is_empty()
        && let Some(task) = cfg
            .restore_tasks
            .iter()
            .find(|t| t.id.eq_ignore_ascii_case(summary.task_id.trim()))
        && let Some(store) = standby_state.as_ref()
    {
        let clock = cfg.display_clock(db2worm_core::Locale::En);
        let silent = store.silent_sources(task);
        let keys: Vec<ProblemKey> = silent
            .iter()
            .map(|e| {
                ProblemKey::new(
                    &e.source_database,
                    &silent_scope,
                    "E_STANDBY_NO_NEW_BACKUPS",
                )
            })
            .collect();
        silent_body = silent
            .iter()
            .map(|e| {
                let reached = e.covered_until_utc.map_or_else(
                    || "unknown".to_string(),
                    |t| clock.format(t, "%Y-%m-%d %H:%M"),
                );
                format!("[{}] last backup: {reached}", e.source_database)
            })
            .collect::<Vec<_>>()
            .join("\n");
        if silent.is_empty() {
            silent_body = silence_ended_body(store, task);
        }
        (silent_decision, next_state) = plan_scoped_alert_transition(
            &next_state,
            &silent_scope,
            &keys,
            cfg.notify.reminder_hours,
            now,
        );
    }
    // A database that took over is no mirror any more, so no later check could close its incident.
    for target in &promoted {
        next_state
            .scoped
            .remove(&format!("{base_scope}:checkdb:{target}"));
    }
    let mut checkdb_decision = AlertDecision::HealthyNoOp;
    let mut checkdb_alert_scopes: Vec<String> = Vec::new();
    let mut checkdb_recovered_scopes: Vec<String> = Vec::new();
    let mut checkdb_recovered_dbs: Vec<String> = Vec::new();
    for r in summary.results.iter().filter(|r| r.checkdb_ran) {
        let db_scope = format!("{base_scope}:checkdb:{}", r.target_database.trim());
        let db_keys = if r.checkdb_passed == Some(false) {
            vec![ProblemKey::new(
                &r.target_database,
                &db_scope,
                r.failed_check_code(),
            )]
        } else {
            Vec::new()
        };
        let (db_dec, updated_state) = plan_scoped_alert_transition(
            &next_state,
            &db_scope,
            &db_keys,
            cfg.notify.reminder_hours,
            now,
        );
        next_state = updated_state;
        match db_dec {
            AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. } => {
                checkdb_alert_scopes.push(db_scope);
            }
            AlertDecision::SendRecovery => {
                checkdb_recovered_dbs.push(r.source_database.clone());
                checkdb_recovered_scopes.push(db_scope);
            }
            AlertDecision::SuppressDuplicate | AlertDecision::HealthyNoOp => {}
        }
        if decision_rank(&db_dec) > decision_rank(&checkdb_decision) {
            checkdb_decision = db_dec;
        }
    }
    let mut primary_decision = &sync_decision;
    for other in [&silent_decision, &checkdb_decision] {
        if decision_rank(other) >= decision_rank(primary_decision) {
            primary_decision = other;
        }
    }
    summary.alert_decision = match primary_decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    if let Ok(cat) = catalog.lock() {
        let ev = if summary.failed_dbs.is_empty() {
            AuditEvent::success(
                summary.operation_id,
                "standby.sync.complete",
                format!(
                    "Task '{}' synced {} DB(s): {}",
                    summary.task_name,
                    summary.succeeded_dbs.len(),
                    summary.succeeded_dbs.join(", ")
                ),
            )
        } else {
            let detail = summary
                .failed_dbs
                .iter()
                .map(|(db, e)| format!("[{db}] {e}"))
                .collect::<Vec<_>>()
                .join("; ");
            AuditEvent::failure(
                summary.operation_id,
                "standby.sync.failed",
                failed_check_code(&summary).unwrap_or("E_STANDBY_SYNC"),
                format!("Task '{}': {detail}", summary.task_name),
            )
        };
        let _ = cat.record_audit_event(&ev);
    }

    if let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg)) {
        let sync_body = summary
            .results
            .iter()
            .filter(|r| r.checkdb_passed != Some(false) && r.error.is_some())
            .map(|r| {
                format!(
                    "[{}] {}",
                    r.source_database,
                    r.error.as_deref().unwrap_or("")
                )
            })
            .collect::<Vec<_>>();
        let sync_body = if sync_body.is_empty() {
            summary
                .failed_dbs
                .iter()
                .map(|(db, err)| format!("[{db}] {err}"))
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            sync_body.join("\n")
        };
        let mut messages: Vec<(Vec<String>, NotificationMessage)> = Vec::new();
        match &sync_decision {
            AlertDecision::SendRecovery => messages.push((
                vec![sync_scope.clone()],
                NotificationMessage {
                    operation_id: summary.operation_id,
                    severity: "RECOVERY".to_string(),
                    title: format!(
                        "ALL CLEAR: DB2WORM Standby Sync '{}' healthy",
                        summary.task_name
                    ),
                    body: format!(
                        "Standby Sync checks passed for '{}' ({} DB(s)).",
                        summary.task_name,
                        summary.succeeded_dbs.len()
                    ),
                },
            )),
            AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. } => {
                messages.push((
                    vec![sync_scope.clone()],
                    NotificationMessage {
                        operation_id: summary.operation_id,
                        severity: "CRITICAL".to_string(),
                        title: format!(
                            "DB2WORM Standby Sync FAILED: '{}' ({} error(s))",
                            summary.task_name,
                            sync_keys.len()
                        ),
                        body: sync_body,
                    },
                ));
            }
            AlertDecision::SuppressDuplicate | AlertDecision::HealthyNoOp => {}
        }
        match silent_decision {
            AlertDecision::SendRecovery => messages.push((
                vec![silent_scope.clone()],
                NotificationMessage {
                    operation_id: summary.operation_id,
                    severity: "RECOVERY".to_string(),
                    title: format!(
                        "ALL CLEAR: no mirror of '{}' misses new backups any more",
                        summary.task_name
                    ),
                    body: silent_body,
                },
            )),
            AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. } => {
                messages.push((
                    vec![silent_scope.clone()],
                    NotificationMessage {
                        operation_id: summary.operation_id,
                        severity: "CRITICAL".to_string(),
                        title: format!(
                            "DB2WORM: no new backups from the main server for '{}'",
                            summary.task_name
                        ),
                        body: format!(
                            "{silent_body}\nNext step: check on the main server whether DB2WORM is running and its backups succeed."
                        ),
                    },
                ));
            }
            AlertDecision::SuppressDuplicate | AlertDecision::HealthyNoOp => {}
        }
        if !checkdb_alert_scopes.is_empty() {
            messages.push((
                checkdb_alert_scopes,
                NotificationMessage {
                    operation_id: summary.operation_id,
                    severity: "CRITICAL".to_string(),
                    title: if failed_check_code(&summary) == Some("E_CHECKDB_INCOMPLETE") {
                        format!(
                            "DB2WORM Standby CHECKDB did not finish: '{}' ({checkdb_failed_count} database(s))",
                            summary.task_name
                        )
                    } else {
                        format!(
                            "DB2WORM Standby CHECKDB FAILED: '{}' ({checkdb_failed_count} error(s))",
                            summary.task_name
                        )
                    },
                    body: format!(
                        "{}\n{}",
                        checkdb_failed_bodies.join("\n"),
                        failed_check_next_step(cfg, &summary)
                    ),
                },
            ));
        }
        if !checkdb_recovered_dbs.is_empty() {
            messages.push((
                checkdb_recovered_scopes,
                NotificationMessage {
                    operation_id: summary.operation_id,
                    severity: "RECOVERY".to_string(),
                    title: format!(
                        "ALL CLEAR: DB2WORM Standby CHECKDB '{}' healthy",
                        summary.task_name
                    ),
                    body: format!(
                        "Standby CHECKDB checks passed for '{}' ({}).",
                        summary.task_name,
                        checkdb_recovered_dbs.join(", ")
                    ),
                },
            ));
        }

        for (scopes, m) in messages {
            let disp = notifier.dispatch_report(&m).await;
            if !notifier.confirms_delivery(&disp) {
                warn!(
                    operation_id = %summary.operation_id,
                    scope = %scopes.join(", "),
                    errors = ?disp.errors,
                    "Standby alert delivery failed; the next run tries again"
                );
                for scope in &scopes {
                    next_state.mark_undelivered(&current_state, scope);
                }
            }
        }
    }

    if next_state != loaded_state || !state_path.is_file() {
        let _ = next_state.save(&state_path);
    }
    // Nobody else notices when the standby server itself fails, because it only reads. A server
    // that makes backups pings after those, and a good sync must not cover up a missing backup.
    if cfg.server.role == crate::jobs::ServerRole::Hotspare
        && !summary.cancelled
        && !summary.results.is_empty()
        && summary.failed_dbs.is_empty()
        && !next_state.blocks_heartbeat()
        && let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg))
        && let Err(err) = notifier.ping_dead_man_switch(summary.operation_id).await
    {
        warn!(operation_id = %summary.operation_id, error = %err, "Dead-man's-switch ping failed");
    }
    summary
}

/// A database that took over after a failover is refused on purpose, so it is no failed sync. The
/// other databases of a `*` task keep their mirrors and their alerts.
fn skip_promoted_mirrors(
    summary: &mut StandbyTaskRunSummary,
    promoted: &[&crate::standby::StandbyDbState],
) {
    for r in &mut summary.results {
        if r.sync_action != "refused_promoted"
            || !promoted.iter().any(|e| {
                db2worm_core::db_names_match(e.engine, &e.target_database, &r.target_database)
            })
        {
            continue;
        }
        if let Some(refusal) = r.error.take()
            && let Some(at) = summary
                .failed_dbs
                .iter()
                .position(|(db, err)| *db == r.source_database && *err == refusal)
        {
            summary.failed_dbs.remove(at);
        }
    }
}

/// The most serious code of all failed checks of a run.
fn failed_check_code(summary: &StandbyTaskRunSummary) -> Option<&'static str> {
    let mut codes = summary
        .results
        .iter()
        .filter(|r| r.checkdb_ran && r.checkdb_passed == Some(false))
        .map(StandbyDbRunResult::failed_check_code);
    let first = codes.next()?;
    Some(codes.fold(first, |worst, code| {
        if code == "E_CHECKDB_CORRUPTION" {
            code
        } else {
            worst
        }
    }))
}

/// Tells the operator what the mirror does after a failed check and where to act.
fn failed_check_next_step(cfg: &DaemonConfig, summary: &StandbyTaskRunSummary) -> &'static str {
    if failed_check_code(summary) == Some("E_CHECKDB_INCOMPLETE") {
        return "The check did not run to the end, so it says nothing about damage. The mirror keeps applying new backups. Next step: fix the cause above, then press Verify now under Standby Server. DB2WORM also tries again later.";
    }
    let pauses = cfg
        .restore_tasks
        .iter()
        .any(|t| t.id.eq_ignore_ascii_case(summary.task_id.trim()) && t.pause_on_corruption)
        && summary
            .results
            .iter()
            .any(StandbyDbRunResult::found_corruption);
    if pauses {
        "The mirror is paused and applies no more backups. Next step: run DBCC CHECKDB on the main server, then open Standby Server > Emergency to resume or to go back to an earlier point."
    } else {
        "The mirror keeps applying new backups. Next step: run DBCC CHECKDB on the main server. To stop the mirror or to go back to an earlier point, open Standby Server > Emergency."
    }
}

/// Says why no mirror misses backups any more. A promotion also ends the alert, without new backups.
fn silence_ended_body(
    store: &crate::standby::StandbyStateStore,
    task: &crate::jobs::RestoreMirrorTaskConfig,
) -> String {
    let (delivering, unwatched) = store.mirrors_by_delivery(task);
    [
        ("New backups arrive for", delivering),
        (
            "No longer watched (promoted, or without backups for weeks)",
            unwatched,
        ),
    ]
    .into_iter()
    .filter(|(_, mirrors)| !mirrors.is_empty())
    .map(|(label, mirrors)| {
        let names: Vec<_> = mirrors.iter().map(|e| e.source_database.as_str()).collect();
        format!("{label}: {}", names.join(", "))
    })
    .collect::<Vec<_>>()
    .join("\n")
}

/// Executes a configured Warm-Standby Mirror & isolated `DBCC CHECKDB` task end-to-end
/// directly from WORM storage (zero SQLite dependency on Server B) and dispatches deduplicated
/// CRITICAL / ALL CLEAR alerts on sync or corruption failures.
pub async fn execute_standby_mirror_task(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_id: &str,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    execute_standby_mirror_task_with_progress(cfg, catalog, task_id, force_verify, op_id, None)
        .await
}

/// Same as [`execute_standby_mirror_task`], with live phase/PID/staging reporting and race-free
/// Point-of-No-Return cooperative cancellation (skips failure alerts when cancelled cleanly).
pub async fn execute_standby_mirror_task_with_progress(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_id: &str,
    force_verify: bool,
    op_id: OperationId,
    progress: Option<crate::JobProgressHandle>,
) -> StandbyTaskRunSummary {
    let make_cancelled = |name: String| StandbyTaskRunSummary {
        operation_id: op_id,
        task_id: task_id.to_string(),
        task_name: name,
        results: Vec::new(),
        succeeded_dbs: Vec::new(),
        failed_dbs: Vec::new(),
        alert_decision: "cancelled".to_string(),
        cancelled: true,
    };
    let make_err = |name: String, db: String, msg: String| StandbyTaskRunSummary {
        operation_id: op_id,
        task_id: task_id.to_string(),
        task_name: name,
        results: Vec::new(),
        succeeded_dbs: Vec::new(),
        failed_dbs: vec![(db, msg)],
        alert_decision: "none".to_string(),
        cancelled: false,
    };

    crate::alert_scopes::prune_orphaned_alert_scopes(cfg).await;

    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
        .cloned()
    else {
        let msg = format!("Standby restore task '{task_id}' not found in configuration.");
        return finalize_standby_alerts(
            cfg,
            catalog,
            make_err(task_id.to_string(), task_id.to_string(), msg),
        )
        .await;
    };

    if progress
        .as_ref()
        .is_some_and(crate::JobProgressHandle::is_cancelled)
    {
        return make_cancelled(task.name);
    }

    let _standby_guard = tokio::select! {
        biased;
        () = wait_for_operator_cancel(progress.as_ref()) => return make_cancelled(task.name),
        guard = crate::standby::STANDBY_LOCK.lock() => guard,
    };
    if let Err(err) =
        crate::standby::StandbyStateStore::apply_seed_retry_request(&cfg.data_dir, &task.id)
    {
        // The sync itself refuses to run with an unreadable state and reports it.
        warn!(error = %err, "Could not end the pause after failed standby rebuilds");
    }

    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        .cloned()
    else {
        let msg = format!(
            "Target DBMS connection '{}' for standby task '{}' not found.",
            task.target_connection_id, task.name
        );
        return finalize_standby_alerts(
            cfg,
            catalog,
            make_err(task.name.clone(), task.target_connection_id.clone(), msg),
        )
        .await;
    };

    // Unconditionally enforce same-instance production overwrite guard even for paused tasks (#54).
    if let Some(reason) = crate::jobs::check_hotspare_source_collision(
        &cfg.databases,
        &cfg.connections,
        &cfg.jobs,
        &target_conn,
        &task.source_database,
        task.target_database_name.as_deref(),
    ) {
        return finalize_standby_alerts(
            cfg,
            catalog,
            make_err(
                task.name.clone(),
                task.source_database.clone(),
                format!("Safety guard refused standby execution: {reason}"),
            ),
        )
        .await;
    }

    // A failover does not wait until an outage is over.
    let gate = crate::standby::unless_failover_waits(
        &cfg.data_dir,
        crate::standby::OUTAGE_GRACE,
        check_network_gate_with_outage_retry(
            cfg,
            executor_outage_policy(cfg),
            progress.as_ref(),
            op_id,
        ),
    )
    .await
    .unwrap_or(Err(PipelineError::Cancelled));
    match gate {
        Ok(report) => {
            if let (Some(p), Some(mode)) = (&progress, &report.target_link_mode) {
                p.set_network_path(Some(mode.summary_label()), mode.is_relayed());
            }
            report_tailscale_warnings(cfg, op_id, &report.warnings).await;
        }
        Err(PipelineError::Cancelled) => return make_cancelled(task.name),
        Err(err) => {
            return finalize_standby_alerts(
                cfg,
                catalog,
                make_err(
                    task.name.clone(),
                    "network_gate".to_string(),
                    format!("Network pre-flight gate blocked standby sync: {err}"),
                ),
            )
            .await;
        }
    }
    if progress
        .as_ref()
        .is_some_and(crate::JobProgressHandle::is_cancelled)
    {
        return make_cancelled(task.name);
    }

    // Discover 7-Zip lazily so `ArchiveFormat::None` raw native timelines sync even without 7-Zip (#115).
    let archiver = SevenZipConfig::discover()
        .and_then(SevenZipArchiver::new)
        .ok();

    let smb_pw = crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD");
    let archive_pw = standby_archive_password(cfg, &task);

    let opened = crate::standby::unless_failover_waits(
        &cfg.data_dir,
        crate::standby::OUTAGE_GRACE,
        open_configured_storage_with_outage_retry(
            cfg,
            executor_outage_policy(cfg),
            smb_pw.as_ref(),
            None,
            progress.as_ref(),
            op_id,
        ),
    )
    .await
    .unwrap_or(Err(PipelineError::Cancelled));
    let backend = match opened {
        Ok(b) => b,
        Err(PipelineError::Cancelled) => return make_cancelled(task.name),
        Err(err) => {
            return finalize_standby_alerts(
                cfg,
                catalog,
                make_err(
                    task.name.clone(),
                    "storage".to_string(),
                    format!("WORM storage connection failed for standby sync: {err}"),
                ),
            )
            .await;
        }
    };

    let restore_lzlab = match crate::config::resolve_verified_lzlab_for_restore(cfg).await {
        Ok(lz) => lz,
        Err(err) => {
            let _ = backend.close().await;
            return finalize_standby_alerts(
                cfg,
                catalog,
                make_err(
                    task.name.clone(),
                    "lzlab".to_string(),
                    format!("LZLab verification failed before standby sync: {err}"),
                ),
            )
            .await;
        }
    };
    let executor = LiveStandbyExecutor::new(target_conn.clone(), cfg.data_dir.clone())
        .with_min_free_disk_gb(cfg.server.min_free_disk_gb)
        .with_progress(progress.clone());
    let run = Box::pin(execute_standby_task_with_executor_and_lzlab(
        &task,
        &target_conn,
        backend.as_ref(),
        archiver.as_ref(),
        restore_lzlab.as_ref(),
        catalog,
        &cfg.data_dir,
        archive_pw.as_ref(),
        &executor,
        force_verify,
        cfg.schedule_clock(),
        op_id,
        progress.as_ref(),
    ));
    // Unpacking, the restore and CHECKDB take far longer than the download. An idle link says
    // nothing about the transfer, so the path only counts while bytes move.
    let observe = || async {
        if !progress.as_ref()?.is_transferring() {
            return None;
        }
        observe_network_path(cfg, op_id).await
    };
    let (summary, _) =
        with_live_network_path(progress.as_ref(), NETWORK_PATH_INTERVAL, observe, run).await;
    let _ = backend.close().await;

    if summary.cancelled && summary.failed_dbs.is_empty() {
        return summary;
    }

    finalize_standby_alerts(cfg, catalog, summary).await
}

fn standby_archive_password(
    cfg: &DaemonConfig,
    task: &crate::jobs::RestoreMirrorTaskConfig,
) -> Option<db2worm_core::SecretString> {
    let pw_env_key = task
        .source_job_id
        .as_deref()
        .and_then(|jid| {
            cfg.jobs
                .iter()
                .find(|j| j.id.eq_ignore_ascii_case(jid))
                .map(|j| j.compression.password_env.as_str())
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_7Z_PASSWORD");
    crate::secrets::resolve_secret(&cfg.data_dir, pw_env_key)
        .or_else(|| crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_7Z_PASSWORD"))
}

/// Applies the backups that arrived since the last sync, right before a failover.
///
/// Never rebuilds the mirror and never starts a check. On `Err` the mirror is still usable, but it
/// may lack the newest backups, so the operator has to decide whether to go on without them.
pub async fn catch_up_before_failover(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_id: &str,
    target_db: Option<&str>,
    op_id: OperationId,
    progress: Option<crate::JobProgressHandle>,
) -> Result<(), String> {
    let _request =
        crate::standby::PromotionRequest::announce(op_id, &cfg.data_dir, task_id, target_db);
    // Backups of this server must not delete the archives that are about to be applied.
    let _archives_stay = crate::lanes::RETENTION_GATE.read().await;
    let summary =
        execute_standby_mirror_task_with_progress(cfg, catalog, task_id, false, op_id, progress)
            .await;
    catch_up_result(&summary, target_db)
}

fn catch_up_result(summary: &StandbyTaskRunSummary, target_db: Option<&str>) -> Result<(), String> {
    let target = target_db.map(str::trim).filter(|t| !t.is_empty());
    let mut wanted = summary
        .results
        .iter()
        .filter(|r| target.is_none_or(|t| r.target_database.trim().eq_ignore_ascii_case(t)))
        .peekable();
    if wanted.peek().is_none() {
        return Err(summary.failed_dbs.first().map_or_else(
            || "the backup storage did not answer in time".to_string(),
            |(_, err)| err.clone(),
        ));
    }
    let problems: Vec<String> = wanted
        // An online database takes no more backups, so there is nothing to catch up on.
        .filter(|r| r.sync_action != "refused_promoted")
        .filter_map(|r| {
            let reason = match &r.error {
                Some(err) => err.clone(),
                None if r.sync_action == "cancelled" => "the transfer was cut off".to_string(),
                None => return None,
            };
            Some(format!("[{}] {reason}", r.target_database))
        })
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// Goes back to an earlier point on the standby server and makes the result the main database.
pub async fn take_over_from_point(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_id: &str,
    request: &crate::standby::TakeoverRequest,
    op_id: OperationId,
    progress: Option<crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    let failed = |msg: String| DisasterRestoreOutcome {
        operation_id: op_id,
        source_database: request.target_database.clone(),
        target_database: request.target_database.clone(),
        passed: false,
        cancelled: false,
        files_restored: 0,
        duration_secs: 0,
        covered_until_utc: None,
        checkdb_passed: None,
        summary: msg.clone(),
        error: Some(msg),
        target_touched: false,
    };
    let cancelled = || DisasterRestoreOutcome {
        cancelled: true,
        error: None,
        ..failed("Cancelled before the database was changed.".to_string())
    };
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
    else {
        return failed(format!("Standby task '{task_id}' not found."));
    };
    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
    else {
        return failed(format!(
            "Target DBMS connection '{}' not found.",
            task.target_connection_id
        ));
    };

    // The connection may point to another server by now, and saving skips this check for stopped
    // mirrors.
    if let Some(reason) = crate::jobs::check_hotspare_source_collision(
        &cfg.databases,
        &cfg.connections,
        &cfg.jobs,
        target_conn,
        &request.target_database,
        Some(&request.target_database),
    ) {
        return failed(format!(
            "'{}' is backed up on this very server, so it may hold live data and is not overwritten. Next step: check the connection of the mirror on the Standby Server page. {reason}",
            request.target_database
        ));
    }

    // A sync that still runs stops its check and all work on other databases.
    let _request = crate::standby::PromotionRequest::announce(
        op_id,
        &cfg.data_dir,
        &task.id,
        Some(&request.target_database),
    );
    let _standby_guard = tokio::select! {
        biased;
        () = wait_for_operator_cancel(progress.as_ref()) => return cancelled(),
        guard = crate::standby::STANDBY_LOCK.lock() => guard,
    };
    let target_locks = {
        let target =
            target_conn.to_database_target(&request.target_database, &JobOptionsConfig::default());
        let source_id = build_source_id(&target, &request.target_database);
        crate::lanes::database_locks(&cfg.data_dir, &source_id)
    };
    let _isolation = tokio::select! {
        biased;
        () = wait_for_operator_cancel(progress.as_ref()) => return cancelled(),
        guards = async { (crate::lanes::RETENTION_GATE.read().await, target_locks.lock_all().await) } => guards,
    };
    match check_network_gate_with_outage_retry(
        cfg,
        executor_outage_policy(cfg),
        progress.as_ref(),
        op_id,
    )
    .await
    {
        Ok(_) => {}
        Err(PipelineError::Cancelled) => return cancelled(),
        Err(err) => return failed(format!("The backup storage cannot be reached: {err}")),
    }
    let archiver = SevenZipConfig::discover()
        .and_then(SevenZipArchiver::new)
        .ok();
    let smb_pw = crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD");
    let archive_pw = standby_archive_password(cfg, task);
    let backend = match open_configured_storage_with_outage_retry(
        cfg,
        executor_outage_policy(cfg),
        smb_pw.as_ref(),
        None,
        progress.as_ref(),
        op_id,
    )
    .await
    {
        Ok(b) => b,
        Err(PipelineError::Cancelled) => return cancelled(),
        Err(err) => return failed(format!("The backup storage cannot be opened: {err}")),
    };
    let lzlab = match crate::config::resolve_verified_lzlab_for_restore(cfg).await {
        Ok(lz) => lz,
        Err(err) => {
            let _ = backend.close().await;
            return failed(format!("LZLab verification failed: {err}"));
        }
    };
    let executor = LiveStandbyExecutor::new(target_conn.clone(), cfg.data_dir.clone())
        .with_min_free_disk_gb(cfg.server.min_free_disk_gb)
        .with_progress(progress.clone());
    let outcome = Box::pin(crate::standby::restore_point_and_take_over(
        task,
        target_conn,
        backend.as_ref(),
        archiver.as_ref(),
        lzlab.as_ref(),
        catalog,
        &cfg.data_dir,
        archive_pw.as_ref(),
        &executor,
        request,
        op_id,
        progress.as_ref(),
    ))
    .await;
    let _ = backend.close().await;
    if outcome.cancelled {
        return outcome;
    }
    let promoted = if outcome.passed {
        vec![outcome.target_database.clone()]
    } else {
        Vec::new()
    };
    let failed_dbs = outcome
        .error
        .iter()
        .map(|err| (outcome.target_database.clone(), err.clone()))
        .collect();
    report_promotion(
        cfg,
        catalog,
        &task.name,
        &target_conn.name,
        &StandbyPromoteSummary {
            operation_id: op_id,
            task_id: task.id.clone(),
            promoted_dbs: promoted,
            failed_dbs,
        },
    )
    .await;
    outcome
}

/// Executes Emergency Disaster-Recovery Failover (`RESTORE DATABASE [db] WITH RECOVERY`)
/// for a configured warm-standby task (PostgreSQL mirrors only get the fence against further syncs), writes an audit event, and notifies operators.
pub async fn promote_standby_mirror_task(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_id: &str,
    target_db_override: Option<&str>,
    op_id: OperationId,
) -> StandbyPromoteSummary {
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
        .cloned()
    else {
        return StandbyPromoteSummary {
            operation_id: op_id,
            task_id: task_id.to_string(),
            promoted_dbs: Vec::new(),
            failed_dbs: vec![(
                task_id.to_string(),
                format!("Standby task '{task_id}' not found."),
            )],
        };
    };
    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        .cloned()
    else {
        return StandbyPromoteSummary {
            operation_id: op_id,
            task_id: task.id.clone(),
            promoted_dbs: Vec::new(),
            failed_dbs: vec![(
                task.target_connection_id.clone(),
                format!(
                    "Target DBMS connection '{}' not found.",
                    task.target_connection_id
                ),
            )],
        };
    };

    // A sync that runs now stops its check and all work on other databases.
    let _request = crate::standby::PromotionRequest::announce(
        op_id,
        &cfg.data_dir,
        &task.id,
        target_db_override,
    );
    let _standby_guard = crate::standby::STANDBY_LOCK.lock().await;
    let executor = LiveStandbyExecutor::new(target_conn.clone(), cfg.data_dir.clone());
    let summary = promote_standby_task_with_executor(
        &task,
        &target_conn,
        &cfg.data_dir,
        target_db_override,
        &executor,
        op_id,
    )
    .await;

    report_promotion(cfg, catalog, &task.name, &target_conn.name, &summary).await;

    summary
}

/// Writes the result of a takeover to the history and sends it to the operators.
async fn report_promotion(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    task_name: &str,
    target_name: &str,
    summary: &StandbyPromoteSummary,
) {
    if let Ok(cat) = catalog.lock() {
        let ev = if summary.failed_dbs.is_empty() {
            AuditEvent::success(
                summary.operation_id,
                "standby.promote.complete",
                format!(
                    "Promoted warm-standby DB(s) ONLINE on '{}': {}",
                    target_name,
                    summary.promoted_dbs.join(", ")
                ),
            )
        } else {
            let detail = summary
                .failed_dbs
                .iter()
                .map(|(db, e)| format!("[{db}] {e}"))
                .collect::<Vec<_>>()
                .join("; ");
            AuditEvent::failure(
                summary.operation_id,
                "standby.promote.failed",
                "E_STANDBY_PROMOTE",
                detail,
            )
        };
        let _ = cat.record_audit_event(&ev);
    }

    if let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg)) {
        let (severity, title, body) = if summary.failed_dbs.is_empty() {
            (
                "WARNING",
                format!(
                    "DB2WORM FAILOVER PROMOTED ONLINE: '{}' ({})",
                    task_name, target_name
                ),
                format!(
                    "Hotspare database(s) promoted to read-write ONLINE, syncs into them have stopped: {}",
                    summary.promoted_dbs.join(", ")
                ),
            )
        } else {
            (
                "CRITICAL",
                format!("DB2WORM FAILOVER PROMOTE FAILED: '{}'", task_name),
                summary
                    .failed_dbs
                    .iter()
                    .map(|(db, e)| format!("[{db}] {e}"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        };
        let _ = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: summary.operation_id,
                severity: severity.to_string(),
                title,
                body,
            })
            .await;
    }
}

/// Executes a guided one-time Disaster Recovery restore (Wizard 3) onto a saved DBMS connection
/// directly from WORM storage, returning the measured RTO & `DBCC CHECKDB` result.
pub async fn execute_one_time_disaster_restore(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    target_connection_id: &str,
    req: &DisasterRestoreRequest,
    smb_password_override: Option<&db2worm_core::SecretString>,
    archive_password_override: Option<&db2worm_core::SecretString>,
    op_id: OperationId,
) -> DisasterRestoreOutcome {
    execute_one_time_disaster_restore_with_progress(
        cfg,
        catalog,
        target_connection_id,
        req,
        smb_password_override,
        archive_password_override,
        op_id,
        None,
    )
    .await
}

/// Same as [`execute_one_time_disaster_restore`], with live phase/PID/staging reporting and
/// race-free Point-of-No-Return cooperative cancellation.
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_progress(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    target_connection_id: &str,
    req: &DisasterRestoreRequest,
    smb_password_override: Option<&db2worm_core::SecretString>,
    archive_password_override: Option<&db2worm_core::SecretString>,
    op_id: OperationId,
    progress: Option<crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    execute_one_time_disaster_restore_with_storage_and_progress(
        cfg,
        catalog,
        target_connection_id,
        req,
        smb_password_override,
        None,
        true,
        archive_password_override,
        op_id,
        progress,
    )
    .await
}

/// Same as [`execute_one_time_disaster_restore_with_progress`], supporting per-run one-time S3
/// credentials and strict `#92` anti-exfiltration isolation (`allow_stored_storage_secrets = false`
/// prevents falling back to stored Vault/env SMB or S3 credentials for unsaved recovery targets).
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_storage_and_progress(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    target_connection_id: &str,
    req: &DisasterRestoreRequest,
    smb_password_override: Option<&db2worm_core::SecretString>,
    s3_keys_override: Option<(&db2worm_core::SecretString, &db2worm_core::SecretString)>,
    allow_stored_storage_secrets: bool,
    archive_password_override: Option<&db2worm_core::SecretString>,
    op_id: OperationId,
    progress: Option<crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    let make_cancelled = || DisasterRestoreOutcome {
        operation_id: op_id,
        source_database: req.source_database.clone(),
        target_database: req.target_database.clone(),
        passed: false,
        cancelled: true,
        files_restored: 0,
        duration_secs: 0,
        covered_until_utc: None,
        checkdb_passed: None,
        summary: "Disaster restore cancelled by operator before database commit (staging cleaned)."
            .to_string(),
        error: None,
        target_touched: false,
    };
    let make_err = |msg: String| DisasterRestoreOutcome {
        operation_id: op_id,
        source_database: req.source_database.clone(),
        target_database: req.target_database.clone(),
        passed: false,
        cancelled: false,
        files_restored: 0,
        duration_secs: 0,
        covered_until_utc: None,
        checkdb_passed: None,
        summary: msg.clone(),
        error: Some(msg),
        target_touched: false,
    };

    if progress
        .as_ref()
        .is_some_and(crate::JobProgressHandle::is_cancelled)
    {
        return make_cancelled();
    }

    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(target_connection_id.trim()))
        .cloned()
    else {
        return make_err(format!(
            "Target DBMS connection '{target_connection_id}' not found in configuration."
        ));
    };

    // Runs beside backups: wait for a backup of the target database, and keep retention away from
    // the archives that this restore reads.
    let target_locks = {
        let target =
            target_conn.to_database_target(&req.target_database, &JobOptionsConfig::default());
        let source_id = build_source_id(&target, &req.target_database);
        crate::lanes::database_locks(&cfg.data_dir, &source_id)
    };
    let _isolation = tokio::select! {
        biased;
        () = wait_for_operator_cancel(progress.as_ref()) => return make_cancelled(),
        guards = async { (crate::lanes::RETENTION_GATE.read().await, target_locks.lock_all().await) } => guards,
    };

    match check_network_gate_with_outage_retry(
        cfg,
        executor_outage_policy(cfg),
        progress.as_ref(),
        op_id,
    )
    .await
    {
        Ok(_) => {}
        Err(PipelineError::Cancelled) => return make_cancelled(),
        Err(err) => {
            return make_err(format!(
                "Network pre-flight gate blocked disaster restore: {err}"
            ));
        }
    }
    if progress
        .as_ref()
        .is_some_and(crate::JobProgressHandle::is_cancelled)
    {
        return make_cancelled();
    }

    let archiver = SevenZipConfig::discover()
        .and_then(SevenZipArchiver::new)
        .ok();
    if !allow_stored_storage_secrets
        && cfg.storage.local_path.is_none()
        && cfg
            .storage
            .s3_endpoint
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
        && s3_keys_override.is_none()
    {
        return make_err(
            "One-time S3 Access & Secret Keys are required for an unsaved S3 recovery target (#92)."
                .to_string(),
        );
    }
    if !allow_stored_storage_secrets
        && cfg.storage.kind() == StorageKind::Sftp
        && cfg
            .storage
            .sftp_login_once
            .as_ref()
            .is_none_or(crate::config::SftpLogin::is_empty)
    {
        return make_err(
            "A one-time SFTP password or private key is required for an unsaved SFTP recovery target (#92)."
                .to_string(),
        );
    }
    let smb_pw = if allow_stored_storage_secrets {
        smb_password_override
            .cloned()
            .or_else(|| crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD"))
    } else {
        smb_password_override.cloned()
    };
    let archive_pw = archive_password_override
        .cloned()
        .or_else(|| crate::secrets::resolve_secret(&cfg.data_dir, "DB2WORM_7Z_PASSWORD"));

    let backend = match open_configured_storage_with_outage_retry(
        cfg,
        executor_outage_policy(cfg),
        smb_pw.as_ref(),
        s3_keys_override,
        progress.as_ref(),
        op_id,
    )
    .await
    {
        Ok(b) => b,
        Err(PipelineError::Cancelled) => return make_cancelled(),
        Err(err) => {
            let mut safe = err.to_string();
            let sftp_once = cfg.storage.sftp_login_once.as_ref();
            let secrets = [
                smb_pw.as_ref(),
                s3_keys_override.map(|(access_key, _)| access_key),
                s3_keys_override.map(|(_, secret_key)| secret_key),
                sftp_once.and_then(|login| login.password.as_ref()),
                sftp_once.and_then(|login| login.private_key.as_ref()),
            ];
            for secret in secrets.into_iter().flatten().filter(|s| !s.is_empty()) {
                safe = safe.replace(secret.expose(), "***");
            }
            return make_err(format!(
                "WORM storage connection failed for disaster restore: {safe}"
            ));
        }
    };

    let restore_lzlab = match crate::config::resolve_verified_lzlab_for_restore(cfg).await {
        Ok(lz) => lz,
        Err(err) => {
            let _ = backend.close().await;
            return make_err(format!(
                "LZLab verification failed before disaster restore: {err}"
            ));
        }
    };
    let executor = LiveStandbyExecutor::new(target_conn.clone(), cfg.data_dir.clone())
        .with_min_free_disk_gb(cfg.server.min_free_disk_gb)
        .with_progress(progress.clone());
    let outcome = Box::pin(execute_one_time_disaster_restore_with_executor_and_lzlab(
        req,
        &target_conn,
        backend.as_ref(),
        archiver.as_ref(),
        restore_lzlab.as_ref(),
        catalog,
        &cfg.data_dir,
        archive_pw.as_ref(),
        &executor,
        op_id,
        progress.as_ref(),
    ))
    .await;
    let _ = backend.close().await;
    outcome
}

/// How long a LOG backup with a second copy waits for an unreachable storage.
const OFFLINE_LOG_WAIT_SECS: u64 = 60;

/// Cause in the alert of each database; the alert of the storage itself has the details.
const UNREACHABLE_AT_START: &str = "the storage was unreachable when the run started";

const fn backup_kind_of(action: ScheduledAction) -> Option<BackupKind> {
    match action {
        ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular => Some(BackupKind::Full),
        ScheduledAction::Diff => Some(BackupKind::Diff),
        ScheduledAction::Log => Some(BackupKind::Log),
        ScheduledAction::RestoreTest => None,
    }
}

/// Backups of `databases` that are in the backup storage, for the cleanup of an emergency folder.
pub(crate) fn stored_backups(
    cfg: &DaemonConfig,
    catalog: &CatalogStore,
    databases: &[CopyDatabase],
) -> Vec<BackupManifest> {
    databases
        .iter()
        .flat_map(|db| {
            catalog
                .list_backups_for_retention(&db.name, &cfg.storage.target_id)
                .unwrap_or_default()
                .into_iter()
                .map(|row| row.manifest)
                .filter(|manifest| db.owns(manifest))
        })
        .collect()
}

/// Applies the rules of a copy folder that need all databases of the job or the catalog.
#[allow(clippy::cast_precision_loss)]
async fn enforce_copy_folder_limits(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    target: &LocalCopyTarget,
    staging_override: Option<&Path>,
    op_id: OperationId,
) {
    if target.max_gb.is_none() && !target.only_on_failure {
        return;
    }
    // A folder set by hand in the TOML may lie in the backup storage, where the originals are.
    if let Some(conflict) = local_copy_folder_conflict(cfg, staging_override, &target.root) {
        warn!(operation_id = %op_id, folder = %target.root.display(), "Copy folder not cleaned: {conflict}");
        return;
    }
    let databases: Vec<CopyDatabase> = cfg
        .databases
        .iter()
        .map(|db| CopyDatabase {
            engine: db.engine,
            name: db.name.clone(),
            source_id: Some(build_source_id(db, &db.name)),
        })
        .collect();
    let stored = match catalog.lock() {
        Ok(cat) if target.only_on_failure => stored_backups(cfg, &cat, &databases),
        _ => Vec::new(),
    };
    let folder = target.clone();
    let Ok(cleanup) =
        tokio::task::spawn_blocking(move || clean_copy_folder(&folder, &databases, &stored, op_id))
            .await
    else {
        return;
    };
    if let Some(max_gb) = target.max_gb
        && cleanup.is_over_limit
    {
        let reason = match cleanup.not_removed {
            0 => "nothing more can be removed safely. Next step: raise the limit or copy fewer backups".to_string(),
            count => format!("{count} old copies could not be deleted. Next step: close programs that use these files and check the permissions of the service in the folder; the next backup tries again"),
        };
        let detail = format!(
            "The copies in '{}' need {:.1} GB, more than the limit of {max_gb} GB, and {reason}",
            target.root.display(),
            cleanup.kept_bytes as f64 / GIB as f64
        );
        warn!(operation_id = %op_id, "{detail}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "copy_folder.over_limit",
                "E_COPY_FOLDER_LIMIT",
                detail,
            ));
        }
    }
}

/// Added to the alert about a missing second copy.
const COPY_GAP: &str = "The copy folder alone is incomplete until the next FULL backup. Next step: check the copy folder in the job settings and its drive";
/// Added to the alert when the storage is unreachable and the job has a copy folder.
const ONLY_LOCAL_COPY: &str = "The backup still runs, but only into the copy folder of this server. Next step: make the storage reachable again; backups that wait for their upload follow automatically";

pub(crate) fn executor_outage_policy(cfg: &DaemonConfig) -> OutageRetryPolicy {
    capped_outage_policy(cfg, u64::MAX)
}

fn capped_outage_policy(cfg: &DaemonConfig, max_secs: u64) -> OutageRetryPolicy {
    let tolerance_secs = cfg.storage.upload_outage_tolerance_secs.min(max_secs);
    if tolerance_secs == 0 {
        return OutageRetryPolicy::disabled();
    }
    #[cfg(not(test))]
    {
        OutageRetryPolicy::from_tolerance_secs(tolerance_secs)
    }
    #[cfg(test)]
    {
        const TEST_STARTUP_SCHEDULE: &[std::time::Duration] = &[
            std::time::Duration::from_millis(2),
            std::time::Duration::from_millis(5),
        ];
        OutageRetryPolicy::with_schedule(
            std::time::Duration::from_millis(25),
            TEST_STARTUP_SCHEDULE,
        )
    }
}

/// Returns `true` ONLY for transient ISP/Tailscale outages where waiting and retrying within
/// `storage.upload_outage_tolerance_secs` can recover; permanent security, key-expiry, binary,
/// and IP-mismatch errors always fail fast.
pub(crate) fn is_transient_network_gate_error(err: &PipelineError) -> bool {
    match err {
        PipelineError::Tailscale(db2worm_tailscale::TailscaleError::Timeout(_)) => true,
        PipelineError::PreflightBlocked(msg) => {
            let lower = msg.to_ascii_lowercase();
            // Fail fast on ANY permanent security/config/auth block even if combined with offline text.
            if lower.contains("has expired")
                || lower.contains("key expired")
                || lower.contains("unparseable tailscale keyexpiry")
                || lower.contains("outside the tailscale address range")
                || lower.contains("invalid tailscale_target_ip")
                || lower.contains("does not match configured remote storage host")
                || lower.contains("tailscale_target_ip is required")
                || lower.contains("binary not found")
                || lower.contains("needslogin")
                || lower.contains("needsmachineauth")
                || lower.contains("current: stopped")
                || lower.contains("no tailscale peer with target ip")
                || lower.contains("direct udp link is required")
                || lower.contains("tailscale_require_direct")
            {
                return false;
            }
            lower.contains("is offline.")
                || lower.contains("is offline ")
                || lower.contains("timed out")
                || lower.contains("timeout")
                || lower.contains("current: starting")
                || lower.contains("current: nostate")
                || lower.contains("failed to connect to local tailscaled")
                || lower.contains("connection refused")
                || lower.contains("temporarily unavailable")
                || lower.contains("network is unreachable")
        }
        _ => false,
    }
}

/// Returns `true` ONLY for transient transport/connect outages when opening SMB3 or S3 storage;
/// missing credentials, bad shares, invalid configs, TLS/cert errors, and access denials fail fast.
pub(crate) fn is_transient_storage_connect_error(err: &PipelineError) -> bool {
    let PipelineError::Storage(storage_err) = err else {
        return false;
    };
    match storage_err {
        StorageError::Io(io_err) => matches!(
            io_err.kind(),
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::ConnectionRefused
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::Interrupted
                | std::io::ErrorKind::NetworkUnreachable
                | std::io::ErrorKind::HostUnreachable
                | std::io::ErrorKind::NetworkDown
                | std::io::ErrorKind::AddrNotAvailable
        ),
        StorageError::Smb(msg) | StorageError::S3(msg) => {
            // Driver messages quote the endpoint URL, whose host or bucket may contain any keyword.
            let lower = msg
                .to_ascii_lowercase()
                .split_whitespace()
                .filter(|word| !word.contains("://"))
                .collect::<Vec<_>>()
                .join(" ");
            let has_status = |codes: &[&str]| {
                lower
                    .split(|c: char| !c.is_ascii_alphanumeric())
                    .any(|word| codes.contains(&word))
            };
            if lower.contains("logon")
                || lower.contains("access denied")
                || lower.contains("access_denied")
                || lower.contains("bad network name")
                || lower.contains("invalid")
                || lower.contains("unsupported")
                || lower.contains("signaturedoesnotmatch")
                || lower.contains("invalidaccesskeyid")
                || lower.contains("nosuchbucket")
                || lower.contains("certificate")
            {
                return false;
            }
            lower.contains("timed out")
                || lower.contains("timeout")
                || lower.contains("connection reset")
                || lower.contains("connection refused")
                || lower.contains("connection aborted")
                || lower.contains("broken pipe")
                || lower.contains("unreachable")
                || lower.contains("network down")
                || lower.contains("dns")
                || lower.contains("connect")
                || lower.contains("eof")
                || has_status(&["502", "503", "504"])
                || lower.contains("service unavailable")
                || lower.contains("temporarily")
        }
        _ => false,
    }
}

/// Puts a failed step of a backup run into the history, where the operator looks for the cause.
fn record_backup_failure(
    catalog: &Mutex<CatalogStore>,
    op_id: OperationId,
    code: &str,
    database_name: &str,
    detail: &str,
) {
    if let Ok(cat) = catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "backup.failed",
            code,
            format!("{database_name}: {detail}"),
        ));
    }
}

/// `true` when a failed replay of a pending upload points at the storage, the encryption setup or
/// the operator, so a new backup would fail the same way. Otherwise only the pending item is broken.
fn pending_failure_affects_new_uploads(err: &PipelineError) -> bool {
    // These concern one object on the storage, not the storage itself.
    if matches!(
        err,
        PipelineError::RemoteVerificationFailed(_)
            | PipelineError::Storage(
                StorageError::AlreadyExists(_)
                    | StorageError::RemoteSizeMismatch { .. }
                    | StorageError::RemoteChecksumMismatch { .. }
                    | StorageError::RemoteManifestInvalid { .. }
            )
    ) {
        return false;
    }
    matches!(
        err,
        PipelineError::Storage(_)
            | PipelineError::PreflightBlocked(_)
            | PipelineError::Tailscale(_)
            | PipelineError::InvalidStorageConfig(_)
            | PipelineError::MissingArchivePassword
            | PipelineError::InsufficientStagingDisk { .. }
            | PipelineError::Cancelled
    )
}

/// A LOG backup makes no sense before the next FULL. Another program broke the chain, or `BACKUP LOG`
/// has no FULL to build on, for example after the database was restored or its recovery model was
/// changed. The check before the backup says so or SQL Server itself (error 4214).
fn needs_full_first(err: &PipelineError) -> bool {
    match err {
        PipelineError::ChainRepairBlocked(_) => true,
        PipelineError::Producer(detail) => {
            detail.contains("pseudo-simple state") || detail.contains("(code: 4214,")
        }
        _ => false,
    }
}

/// Whether a regular FULL of exactly this database, not of a namesake, waits for its upload.
pub(crate) fn has_pending_full(
    data_dir: &std::path::Path,
    database_name: &str,
    engine: DatabaseEngine,
    source_id: &str,
) -> bool {
    list_pending_uploads_for_source(data_dir, Some(database_name), Some(source_id))
        .iter()
        .any(|rec| rec.engine == engine && rec.backup_kind == BackupKind::Full)
}

pub(crate) async fn wait_for_operator_cancel(progress: Option<&crate::JobProgressHandle>) {
    match progress {
        Some(p) => p.wait_cancelled().await,
        None => std::future::pending().await,
    }
}

pub(crate) fn has_stored_full(
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: &str,
    target_id: &str,
) -> bool {
    catalog.lock().is_ok_and(|cat| {
        cat.latest_full_rel_path(database_name, source_id, target_id)
            .is_ok_and(|path| path.is_some())
    })
}

/// Checks that the FULL which the next DIFF or LOG builds on exists on the storage target. It is
/// missing when the storage settings were pointed at another NAS, share or bucket, or when someone
/// removed the file. Storage errors are left to the upload, which reports them itself.
async fn missing_base_full(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    backend: &dyn StorageBackend,
    database_name: &str,
    source_id: &str,
) -> Option<String> {
    let rel_path = catalog
        .lock()
        .ok()?
        .latest_full_rel_path(database_name, source_id, &cfg.storage.target_id)
        .ok()??;
    match backend.file_size(&rel_path).await {
        Ok(None) => Some(format!(
            "The last FULL backup of '{database_name}' is not on the storage target (expected '{rel_path}'), so new DIFF and LOG backups cannot be restored there. Next step: run a FULL backup now. If the storage settings were changed, check that they point to the right target"
        )),
        _ => None,
    }
}

/// Says so when the backup that was just stored cannot be restored, because something before it is
/// missing. Every later run finds the gap again, so the incident stays open until a DIFF or FULL
/// closes it.
pub(crate) fn broken_chain_detail(
    cfg: &DaemonConfig,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    source_id: &str,
    kind: BackupKind,
) -> Option<String> {
    let chain_break = catalog
        .lock()
        .ok()?
        .mssql_chain_break(database_name, source_id, &cfg.storage.target_id)
        .map_err(|err| warn!(db = database_name, error = %err, "Could not check the backup chain"))
        .ok()??;
    match (chain_break, kind) {
        (ChainBreak::LogGap, BackupKind::Log) => {
            // A DIFF needs a regular FULL. A test FULL (copy-only) is none.
            let next_step = if has_stored_full(
                catalog,
                database_name,
                source_id,
                &cfg.storage.target_id,
            ) {
                "run a DIFF or FULL backup of this database now"
            } else {
                "run a FULL backup of this database now (a DIFF does not help, because DB2WORM has no regular FULL backup of it yet)"
            };
            Some(format!(
                "The LOG backup of '{database_name}' is stored, but the one before it is missing, so everything since that gap cannot be restored. Next step: {next_step}; it closes the gap for all later backups. If another program backs up the log of this database, switch that off"
            ))
        }
        (ChainBreak::DiffWithoutBase, BackupKind::Diff) => Some(format!(
            "The DIFF backup of '{database_name}' is stored, but DB2WORM does not have the FULL backup it builds on, so it cannot be restored. Next step: run a FULL backup now. If another program makes FULL backups of this database, set it to copy-only"
        )),
        _ => None,
    }
}

fn describe_pending_replay_failure(data_dir: &std::path::Path, err: &PipelineError) -> String {
    if pending_failure_affects_new_uploads(err) {
        return err.to_string();
    }
    format!(
        "An earlier backup is waiting for its upload and cannot be finished: {err}. LOG and DIFF backups of this database stay paused so that no gap goes unnoticed. Next step: fix the cause; if the staged file is lost, run a FULL backup and then move its journal out of '{}'",
        data_dir.join("pending_uploads").display()
    )
}

async fn retry_startup_with_outage_budget<T, F, Fut, P>(
    policy: OutageRetryPolicy,
    progress: Option<&crate::JobProgressHandle>,
    stage_label: &str,
    op_id: OperationId,
    is_transient: P,
    mut op: F,
) -> Result<T, PipelineError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, PipelineError>>,
    P: Fn(&PipelineError) -> bool,
{
    let mut budget = OutageBudget::new(policy);
    loop {
        if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
            return Err(PipelineError::Cancelled);
        }
        let res = if let Some(p) = progress {
            tokio::select! {
                biased;
                () = p.wait_cancelled_while_unprotected() => return Err(PipelineError::Cancelled),
                res = op() => res,
            }
        } else {
            op().await
        };
        match res {
            Ok(val) => {
                if budget.consecutive_attempts() > 0 {
                    info!(
                        operation_id = %op_id,
                        stage = stage_label,
                        attempts = budget.consecutive_attempts() + 1,
                        "Startup stage recovered after transient outage"
                    );
                }
                return Ok(val);
            }
            Err(err) => {
                if !is_transient(&err) {
                    return Err(err);
                }
                let Some(delay) = budget.next_delay() else {
                    warn!(
                        operation_id = %op_id,
                        stage = stage_label,
                        attempts = budget.consecutive_attempts(),
                        max_outage_secs = budget.max_outage().as_secs(),
                        error = %err,
                        "Startup outage tolerance exhausted"
                    );
                    return Err(err);
                };
                warn!(
                    operation_id = %op_id,
                    stage = stage_label,
                    attempt = budget.consecutive_attempts(),
                    retry_in_secs = delay.as_secs(),
                    max_outage_secs = budget.max_outage().as_secs(),
                    error = %err,
                    "Transient startup outage detected; waiting before retry"
                );
                if let Some(p) = progress {
                    p.set_phase(
                        "waiting_network",
                        Some(format!(
                            "Retrying {stage_label} in {}s (attempt {})",
                            delay.as_secs().max(1),
                            budget.consecutive_attempts()
                        )),
                    );
                    tokio::select! {
                        biased;
                        () = p.wait_cancelled_while_unprotected() => return Err(PipelineError::Cancelled),
                        () = tokio::time::sleep(delay) => {}
                    }
                } else {
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }
}

pub(crate) async fn check_network_gate_with_outage_retry(
    cfg: &DaemonConfig,
    policy: OutageRetryPolicy,
    progress: Option<&crate::JobProgressHandle>,
    op_id: OperationId,
) -> Result<PreflightReport, PipelineError> {
    retry_startup_with_outage_budget(
        policy,
        progress,
        "network_gate",
        op_id,
        is_transient_network_gate_error,
        || check_network_gate(cfg),
    )
    .await
}

pub(crate) async fn open_configured_storage_with_outage_retry(
    cfg: &DaemonConfig,
    policy: OutageRetryPolicy,
    smb_pw: Option<&SecretString>,
    s3_keys_override: Option<(&SecretString, &SecretString)>,
    progress: Option<&crate::JobProgressHandle>,
    op_id: OperationId,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    retry_startup_with_outage_budget(
        policy,
        progress,
        "storage_connect",
        op_id,
        is_transient_storage_connect_error,
        || open_configured_storage_with_s3_override(cfg, smb_pw, s3_keys_override),
    )
    .await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_notify::{NotifyConfig, SmtpConfig, SmtpTlsMode, TelegramConfig};

    use super::*;

    fn sample_notify_config() -> NotifyConfig {
        NotifyConfig {
            webhook_urls: vec!["https://hooks.example.com/alert".to_string()],
            smtp: Some(SmtpConfig {
                host: "mail.example.com".to_string(),
                port: 587,
                username: "ops@example.com".to_string(),
                password: None,
                from: "db2worm@example.com".to_string(),
                to: vec!["admin@example.com".to_string()],
                tls_mode: SmtpTlsMode::StartTls,
            }),
            telegram: Some(TelegramConfig {
                chat_id: "-1001234567890".to_string(),
                bot_token_env: "DB2WORM_TELEGRAM_BOT_TOKEN".to_string(),
                bot_token: None,
                api_base_url: None,
            }),
            ..Default::default()
        }
    }

    /// The storage folder is blocked by a file and the database is unreachable, so the run shows
    /// how far a job gets without its storage.
    #[allow(clippy::expect_used)]
    async fn run_without_storage(
        action: super::ScheduledAction,
        has_copy_folder: bool,
    ) -> Vec<String> {
        use super::{DaemonConfig, JobExecutionOptions, Mutex};
        use crate::config::OperatingMode;
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("nas");
        std::fs::write(&blocked, b"file").expect("blocking file");
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            mode: OperatingMode::Production,
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..DaemonConfig::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).expect("data dir");
        cfg.server.min_free_disk_gb = 0;
        cfg.storage.local_path = Some(blocked.join("sub"));
        cfg.databases = vec![crate::config::DatabaseTargetConfig {
            name: "shop".to_string(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1),
            instance_name: None,
            username: Some("backup".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: crate::config::PostgreSqlBackupMode::LogicalDump,
            sql_compress: false,
            enabled: true,
        }];
        let catalog = Mutex::new(db2worm_catalog::CatalogStore::open_in_memory().expect("catalog"));
        let options = JobExecutionOptions {
            archive_format: crate::jobs::ArchiveFormat::None,
            local_copy: has_copy_folder.then(|| crate::pipeline::LocalCopyTarget {
                root: dir.path().join("copies"),
                subfolder_per_database: true,
                retention_days: None,
                ..Default::default()
            }),
            ..JobExecutionOptions::default()
        };
        let summary = super::execute_scheduled_action_with_job_options(
            &cfg, &catalog, action, true, &options,
        )
        .await;
        assert!(summary.succeeded_dbs.is_empty());
        let storage = &summary.failed_dbs[0].1;
        assert_eq!(
            storage.contains("copy folder"),
            has_copy_folder && action != super::ScheduledAction::RestoreTest,
            "{storage}"
        );
        summary.failed_dbs.into_iter().map(|(who, _)| who).collect()
    }

    #[tokio::test]
    async fn a_relay_only_raises_an_alert_while_data_flows() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let op_id = OperationId::new();
        let has_alert = || {
            AlertState::load(&dir.path().join("daemon_alert_state.json"))
                .unwrap_or_default()
                .scoped
                .contains_key("tailscale.derp")
        };
        let relayed = [format!("Peer is currently {RELAY_WARNING} 'fra'")];
        report_tailscale_warnings(&cfg, op_id, &relayed).await;
        assert!(!has_alert());
        report_relay_during_transfer(&cfg, op_id, &relayed).await;
        assert!(has_alert());
        // The next run starts on the relay again; that says nothing new.
        report_tailscale_warnings(&cfg, op_id, &relayed).await;
        assert!(has_alert());
        report_relay_during_transfer(&cfg, op_id, &[]).await;
        assert!(!has_alert());

        report_relay_during_transfer(&cfg, op_id, &relayed).await;
        report_tailscale_warnings(&cfg, op_id, &[]).await;
        assert!(!has_alert());
    }

    #[tokio::test]
    async fn a_relay_alert_is_finished_although_the_transfer_ends() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.notify.allow_insecure_local_urls = true;
        cfg.notify.webhook_urls = vec![format!("http://{}/", listener.local_addr().unwrap())];
        let op_id = OperationId::new();
        let relayed = [format!("Peer is currently {RELAY_WARNING} 'fra'")];
        let mut receiver = tokio::select! {
            () = report_relay_during_transfer(&cfg, op_id, &relayed) => panic!("nobody answered"),
            receiver = listener.accept() => receiver.unwrap().0,
        };
        let mut request = [0_u8; 4096];
        assert!(receiver.read(&mut request).await.unwrap() > 0);
        receiver
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        // The next alert waits for the one that is still under way.
        let _guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
        let state = AlertState::load(&dir.path().join("daemon_alert_state.json")).unwrap();
        assert!(state.scoped.contains_key("tailscale.derp"));
    }

    #[tokio::test]
    async fn jobs_with_a_copy_folder_go_on_without_their_storage() {
        use super::ScheduledAction::{FullRegular, Log, RestoreTest};
        assert_eq!(run_without_storage(FullRegular, false).await, ["storage"]);
        assert_eq!(run_without_storage(RestoreTest, true).await, ["storage"]);
        for action in [FullRegular, Log] {
            assert_eq!(run_without_storage(action, true).await, ["storage", "shop"]);
        }
    }

    #[test]
    fn a_log_that_needs_a_full_first_is_told_from_other_errors() {
        for (detail, is_missing) in [
            (
                "Database 'shop' is in pseudo-simple state (no initial regular FULL backup yet)",
                true,
            ),
            ("Token error: '...' (code: 4214, state: 1, class: 16)", true),
            ("cannot write 'shop_4214.trn' (code: 3201, state: 1)", false),
        ] {
            let err = PipelineError::Producer(detail.to_string());
            assert_eq!(needs_full_first(&err), is_missing, "{detail}");
        }
        let foreign_log = PipelineError::ChainRepairBlocked("shop".to_string());
        assert!(needs_full_first(&foreign_log));
        assert!(!needs_full_first(&PipelineError::Cancelled));
    }

    #[tokio::test]
    async fn a_log_only_waits_for_a_full_that_has_to_come_first() {
        let dir = tempfile::tempdir().unwrap();
        let storage = dir.path().join("nas");
        std::fs::create_dir_all(&storage).unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            mode: crate::config::OperatingMode::Production,
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..DaemonConfig::default()
        };
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        cfg.server.min_free_disk_gb = 0;
        cfg.storage.local_path = Some(storage.clone());
        // Nothing listens there, so a LOG that starts fails at once.
        let db: crate::config::DatabaseTargetConfig = serde_json::from_value(serde_json::json!({
            "name": "shop", "engine": "mssql", "host": "127.0.0.1", "port": 1,
            "username": "backup", "trust_server_certificate": true
        }))
        .unwrap();
        cfg.databases = vec![db.clone()];
        let source_id = build_source_id(&db, "shop");
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let lanes = crate::lanes::ExecutionLanes::default();
        let run_log = async || {
            let progress = crate::JobCoordinator::new()
                .make_progress_handle(OperationId::new(), crate::JobCancelHandle::new())
                .with_log_deferral(Some(crate::lanes::LogDeferral::new(lanes.clone())));
            let options = JobExecutionOptions {
                archive_format: ArchiveFormat::None,
                progress: Some(progress),
                ..JobExecutionOptions::default()
            };
            let action = ScheduledAction::Log;
            let run =
                execute_scheduled_action_with_job_options(&cfg, &catalog, action, true, &options)
                    .await;
            assert!(run.succeeded_dbs.is_empty());
            let failed: Vec<String> = run.failed_dbs.into_iter().map(|(who, _)| who).collect();
            (failed, run.alert_decision == "postponed")
        };
        let postponed = (Vec::new(), true);
        let started = (vec!["shop".to_string()], false);

        let _heavy = lanes.enter(crate::lanes::Lane::Heavy).await;
        let full = crate::lanes::database_locks(&cfg.data_dir, &source_id)
            .lock_all()
            .await;
        assert_eq!(run_log().await, postponed, "the FULL has not started yet");
        full.log_gate().open();
        assert_eq!(run_log().await, postponed, "it is the very first FULL");

        let now = chrono::Utc::now();
        let manifest: db2worm_core::BackupManifest = serde_json::from_value(serde_json::json!({
            "schema_version": db2worm_core::MANIFEST_SCHEMA_VERSION,
            "backup_id": db2worm_core::BackupId::new(),
            "engine": "mssql",
            "database_name": "shop",
            "backup_kind": BackupKind::Full,
            "is_copy_only": false,
            "created_at_utc": now,
            "created_at_epoch": now.timestamp(),
            "archive_file_name": "shop.bak",
            "archive_size_bytes": 1,
            "archive_sha256": "0".repeat(64),
            "original_file_name": "shop.bak",
            "original_size_bytes": 1,
            "encrypted": false,
            "header_encrypted": false,
            "compression_level": 0,
            "server_free_bytes": 1,
            "worm_level_at_upload": db2worm_core::WormProtectionLevel::Standard,
            "tool_version": "1.0.0",
            "source_id": source_id,
        }))
        .unwrap();
        std::fs::write(storage.join("shop.bak"), b"x").unwrap();
        catalog
            .lock()
            .unwrap()
            .record_backup(&cfg.storage.target_id, "shop.bak", &manifest)
            .unwrap();
        assert_eq!(run_log().await, started, "beside the FULL");
        drop(full);
        assert_eq!(run_log().await, started);
    }

    #[tokio::test]
    async fn size_limit_and_emergency_folder_are_cleaned_after_a_run() {
        use crate::pipeline::LocalCopyTarget;
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            ..DaemonConfig::default()
        };
        let db: crate::config::DatabaseTargetConfig = serde_json::from_value(serde_json::json!({
            "name": "shop", "engine": "mssql", "host": "db1"
        }))
        .unwrap();
        cfg.databases = vec![db.clone()];
        let now = chrono::Utc::now();
        let manifest = |age_days: i64| -> db2worm_core::BackupManifest {
            let created = now - chrono::Duration::days(age_days);
            let backup_id = db2worm_core::BackupId::new();
            let kind = db2worm_core::BackupKind::Full;
            let base =
                db2worm_core::BackupManifest::build_base_name("shop", kind, created, backup_id);
            serde_json::from_value(serde_json::json!({
                "schema_version": db2worm_core::MANIFEST_SCHEMA_VERSION,
                "backup_id": backup_id,
                "engine": "mssql",
                "database_name": "shop",
                "backup_kind": kind,
                "is_copy_only": false,
                "created_at_utc": created,
                "created_at_epoch": created.timestamp(),
                "archive_file_name": format!("{base}.7z"),
                "archive_size_bytes": 2 * db2worm_core::GIB,
                "archive_sha256": "0".repeat(64),
                "original_file_name": "shop.bak",
                "original_size_bytes": 1,
                "encrypted": false,
                "header_encrypted": false,
                "compression_level": 1,
                "server_free_bytes": 1,
                "worm_level_at_upload": db2worm_core::WormProtectionLevel::Standard,
                "tool_version": "1.0.0",
                "source_id": super::build_source_id(&db, "shop"),
            }))
            .unwrap()
        };
        let folder = dir.path().join("copies");
        let full_dir = folder.join("shop").join("FULL");
        std::fs::create_dir_all(&full_dir).unwrap();
        let add = |m: &db2worm_core::BackupManifest| {
            std::fs::write(full_dir.join(&m.archive_file_name), b"x").unwrap();
            let json = m.to_pretty_json().unwrap();
            std::fs::write(full_dir.join(m.manifest_file_name()), json).unwrap();
        };
        let files = || std::fs::read_dir(&full_dir).unwrap().count();
        let catalog = Mutex::new(db2worm_catalog::CatalogStore::open_in_memory().unwrap());
        let op_id = OperationId::new();
        let mut target = LocalCopyTarget {
            root: folder.clone(),
            subfolder_per_database: true,
            ..Default::default()
        };

        for age in [9, 0] {
            add(&manifest(age));
        }
        super::enforce_copy_folder_limits(&cfg, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 4, "no limit");
        target.max_gb = Some(3);
        let mut same_folder = cfg.clone();
        same_folder.storage.local_path = Some(folder.clone());
        same_folder.storage.subdir = String::new();
        super::enforce_copy_folder_limits(&same_folder, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 4, "the folder is the backup storage itself");
        super::enforce_copy_folder_limits(&cfg, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 2);
        let events = || catalog.lock().unwrap().list_audit_events(None, 9).unwrap();
        assert!(events().is_empty());

        // A folder in place of the archive cannot be deleted as a file, like one that is in use.
        let locked = manifest(9);
        add(&locked);
        let locked_archive = full_dir.join(&locked.archive_file_name);
        std::fs::remove_file(&locked_archive).unwrap();
        std::fs::create_dir(&locked_archive).unwrap();
        super::enforce_copy_folder_limits(&cfg, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 4);
        let detail = &events()[0].detail;
        assert!(detail.contains("need 4.0 GB"), "{detail}");
        assert!(detail.contains("1 old copies could not"), "{detail}");
        std::fs::remove_dir(&locked_archive).unwrap();
        super::enforce_copy_folder_limits(&cfg, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 2);
        assert_eq!(events().len(), 1, "within the limit again");

        target.max_gb = Some(1);
        super::enforce_copy_folder_limits(&cfg, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 2);
        let events = events();
        assert_eq!(events.len(), 2);
        for event in &events {
            assert_eq!(event.action, "copy_folder.over_limit");
        }

        std::fs::remove_dir_all(&full_dir).unwrap();
        std::fs::create_dir_all(&full_dir).unwrap();
        add(&manifest(9));
        target.max_gb = None;
        target.retention_days = Some(5);
        target.only_on_failure = true;
        super::enforce_copy_folder_limits(&cfg, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 2, "the storage has nothing newer");
        catalog
            .lock()
            .unwrap()
            .record_backup(&cfg.storage.target_id, "shop/FULL/x.7z", &manifest(0))
            .unwrap();
        super::enforce_copy_folder_limits(&cfg, &catalog, &target, None, op_id).await;
        assert_eq!(files(), 0);
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn a_waiting_full_of_a_namesake_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let pending = dir.path().join("pending_uploads");
        std::fs::create_dir_all(&pending).expect("journal dir");
        let record = serde_json::json!({
            "backup_id": db2worm_core::BackupId::new(),
            "database_name": "shop",
            "engine": db2worm_core::DatabaseEngine::MsSql,
            "backup_kind": db2worm_core::BackupKind::Full,
            "is_copy_only": false,
            "staging_dir": "s",
            "local_native_path": "s/shop.bak",
            "original_file_name": "shop.bak",
            "original_size_bytes": 1,
            "mssql_lsn": null,
            "source_id": "server-a",
            "server_free_bytes": 1,
            "created_at_utc": chrono::Utc::now(),
        });
        std::fs::write(pending.join("a.json"), record.to_string()).expect("journal");
        let has = |engine, source| super::has_pending_full(dir.path(), "shop", engine, source);
        assert!(has(db2worm_core::DatabaseEngine::MsSql, "server-a"));
        assert!(!has(db2worm_core::DatabaseEngine::MsSql, "server-b"));
        assert!(!has(db2worm_core::DatabaseEngine::PostgreSql, "server-a"));
    }

    #[test]
    fn storage_failures_and_local_copies_keep_their_cause() {
        use super::{PipelineError, StorageError};
        let storage = || PipelineError::Storage(StorageError::Smb("gone".to_string()));
        assert!(storage().is_storage_failure());
        let breaker = PipelineError::Storage(StorageError::CircuitBreakerTripped {
            dir: "d".to_string(),
            stuck_count: 3,
            stuck_bytes: 1,
            max_allowed: 2,
        });
        assert!(!breaker.is_storage_failure());
        let only_copy = PipelineError::OnlyLocalCopy {
            path: "copy.7z".into(),
            source: Box::new(storage()),
        };
        assert_eq!(super::pipeline_error_code(&only_copy), "E_STORAGE_IO");
    }

    #[test]
    fn email_only_success_confirmation_excludes_webhooks_and_telegram() {
        let mut email_only = sample_notify_config();
        filter_notify_config_for_success_confirmation(&mut email_only, false, true);
        assert!(email_only.webhook_urls.is_empty());
        assert!(email_only.telegram.is_none());
        assert!(email_only.smtp.is_some());

        let mut full_success = sample_notify_config();
        filter_notify_config_for_success_confirmation(&mut full_success, true, true);
        assert_eq!(full_success.webhook_urls.len(), 1);
        assert!(full_success.telegram.is_some());
        assert!(full_success.smtp.is_some());

        let mut push_only = sample_notify_config();
        filter_notify_config_for_success_confirmation(&mut push_only, true, false);
        assert_eq!(push_only.webhook_urls.len(), 1);
        assert!(push_only.telegram.is_some());
    }

    /// Runs a job result through the alert path and returns the saved state.
    #[allow(clippy::unwrap_used)]
    async fn finish_run(
        cfg: &super::DaemonConfig,
        action: super::ScheduledAction,
        is_ok: bool,
        notify_on_failure: bool,
    ) -> (super::ActionRunSummary, db2worm_notify::AlertState) {
        let scope = format!("job:shop:{action:?}");
        let (failed, keys) = if is_ok {
            (Vec::new(), Vec::new())
        } else {
            (
                vec![("erp".to_string(), "disk".to_string())],
                vec![super::ProblemKey::new("erp", &scope, "E_X")],
            )
        };
        let summary = super::finalize_with_notify_opts(
            cfg,
            super::OperationId::new(),
            action,
            &scope,
            vec!["crm".to_string()],
            failed,
            keys,
            Vec::new(),
            notify_on_failure,
            false,
        )
        .await;
        let path = cfg.data_dir.join("daemon_alert_state.json");
        (summary, db2worm_notify::AlertState::load(&path).unwrap())
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_failure_that_reached_nobody_stays_open() {
        use super::ScheduledAction::{FullCopyOnly, FullRegular, Log};
        let dir = tempfile::tempdir().unwrap();
        // Nothing listens on this port.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut cfg = super::DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.notify.webhook_urls = vec![format!("http://127.0.0.1:{port}/")];
        let (first, state) = finish_run(&cfg, Log, false, true).await;
        assert_eq!(first.alert_decision, "send_new_alert");
        assert_eq!(state.scoped["job:shop:Log"].last_notified_utc, None);
        assert!(state.blocks_heartbeat());
        let (again, _) = finish_run(&cfg, Log, false, true).await;
        assert_eq!(again.alert_decision, "send_reminder");
        // Nobody was told, so a broken channel cannot keep the incident open.
        assert!(finish_run(&cfg, Log, true, true).await.1.scoped.is_empty());

        // Alerts switched off for the job: the light knows, the heartbeat goes on.
        let (_, state) = finish_run(&cfg, Log, false, false).await;
        assert!(state.scoped.contains_key("job:shop:Log") && !state.blocks_heartbeat());

        // The FULL of the cutover settles the last failure of the test mode.
        cfg.notify.webhook_urls.clear();
        let (_, state) = finish_run(&cfg, FullCopyOnly, false, true).await;
        assert!(state.scoped.contains_key("job:shop:FullCopyOnly"));
        let (_, state) = finish_run(&cfg, FullRegular, true, true).await;
        assert!(!state.scoped.contains_key("job:shop:FullCopyOnly"));
        assert!(state.scoped.contains_key("job:shop:Log"));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_promoted_mirror_is_no_failed_sync() {
        use crate::standby::{StandbyDbRunResult, StandbyDbState, StandbyStateStore};
        let dir = tempfile::tempdir().unwrap();
        let cfg = super::DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let cat =
            super::Mutex::new(super::CatalogStore::open(&dir.path().join("catalog.db")).unwrap());
        let refused = |db: &str| StandbyDbRunResult {
            source_database: db.to_string(),
            target_database: db.to_string(),
            sync_action: "refused_promoted".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(format!("{db} refused")),
        };
        let summary = |dbs: &[&str]| super::StandbyTaskRunSummary {
            operation_id: super::OperationId::new(),
            task_id: "mirror".to_string(),
            task_name: "Mirror".to_string(),
            results: dbs.iter().map(|db| refused(db)).collect(),
            succeeded_dbs: Vec::new(),
            failed_dbs: dbs
                .iter()
                .map(|db| ((*db).to_string(), format!("{db} refused")))
                .collect(),
            alert_decision: String::new(),
            cancelled: false,
        };
        let engine = db2worm_core::DatabaseEngine::MsSql;
        let mut store = StandbyStateStore::default();
        let mut promoted = StandbyDbState::empty("mirror", "erp", "erp", "erp", engine);
        promoted.promoted_at_utc = Some(chrono::Utc::now());
        store.upsert(promoted);
        store.save(&cfg.data_dir).unwrap();
        let path = dir.path().join("daemon_alert_state.json");
        let mut alerts = db2worm_notify::AlertState::default();
        alerts.scoped.insert(
            "standby:mirror:checkdb:erp".to_string(),
            db2worm_notify::ScopedIncident::default(),
        );
        alerts.save(&path).unwrap();

        let done = super::finalize_standby_alerts(&cfg, &cat, summary(&["erp"])).await;
        assert_eq!(done.alert_decision, "healthy_noop");
        assert!(done.failed_dbs.is_empty() && done.results[0].error.is_none());
        let state = db2worm_notify::AlertState::load(&path).unwrap();
        assert!(state.scoped.is_empty(), "{:?}", state.scoped);

        // A database that is online without a failover stays an error.
        let failed = super::finalize_standby_alerts(&cfg, &cat, summary(&["erp", "crm"])).await;
        assert_eq!(failed.alert_decision, "send_new_alert");
        assert_eq!(
            failed.failed_dbs,
            [("crm".to_string(), "crm refused".to_string())]
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn a_silent_main_server_raises_and_clears_its_own_alert() {
        use super::{
            CatalogStore, DaemonConfig, Mutex, OperationId, StandbyTaskRunSummary,
            finalize_standby_alerts,
        };
        use crate::standby::{StandbyDbRunResult, StandbyDbState, StandbyStateStore};
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            restore_tasks: vec![crate::jobs::RestoreMirrorTaskConfig {
                id: "Mirror".to_string(),
                source_database: "*".to_string(),
                enabled: true,
                ..Default::default()
            }],
            ..DaemonConfig::default()
        };
        let cat = Mutex::new(CatalogStore::open(&dir.path().join("catalog.db")).unwrap());
        let summary = |scanned: bool| StandbyTaskRunSummary {
            operation_id: OperationId::new(),
            task_id: "Mirror".to_string(),
            task_name: "Mirror".to_string(),
            results: scanned
                .then(|| StandbyDbRunResult {
                    source_database: "erp".to_string(),
                    target_database: "erp".to_string(),
                    sync_action: "up_to_date".to_string(),
                    applied_steps: 0,
                    covered_until_utc: None,
                    checkdb_ran: false,
                    checkdb_passed: None,
                    checkdb_summary: None,
                    error: None,
                })
                .into_iter()
                .collect(),
            succeeded_dbs: Vec::new(),
            failed_dbs: Vec::new(),
            alert_decision: String::new(),
            cancelled: false,
        };
        let next_backup_due = |in_hours: i64| {
            let now = chrono::Utc::now();
            let engine = db2worm_core::DatabaseEngine::MsSql;
            let mut entry = StandbyDbState::empty("Mirror", "erp", "erp", "erp", engine);
            entry.last_sync_utc = Some(now);
            entry.newer_backup_expected_by_utc = Some(now + chrono::Duration::hours(in_hours));
            let mut store = StandbyStateStore::default();
            store.upsert(entry);
            store.save(dir.path()).unwrap();
        };
        let is_open = || {
            db2worm_notify::AlertState::load(&dir.path().join("daemon_alert_state.json"))
                .unwrap()
                .scoped
                .contains_key("standby:mirror:silent")
        };
        next_backup_due(-1);
        let first = finalize_standby_alerts(&cfg, &cat, summary(true)).await;
        assert_eq!(first.alert_decision, "send_new_alert");
        assert!(is_open());
        let again = finalize_standby_alerts(&cfg, &cat, summary(true)).await;
        assert_eq!(again.alert_decision, "suppress_duplicate");
        // A run that never read the storage says nothing about the main server.
        next_backup_due(1);
        finalize_standby_alerts(&cfg, &cat, summary(false)).await;
        assert!(is_open());
        let recovered = finalize_standby_alerts(&cfg, &cat, summary(true)).await;
        assert_eq!(recovered.alert_decision, "send_recovery");
        assert!(!is_open());

        let mut store = StandbyStateStore::load(dir.path());
        let body =
            |store: &StandbyStateStore| super::silence_ended_body(store, &cfg.restore_tasks[0]);
        assert_eq!(body(&store), "New backups arrive for: erp");
        let mut promoted = store.entries_for_task("mirror")[0].clone();
        promoted.promoted_at_utc = Some(chrono::Utc::now());
        store.upsert(promoted);
        assert_eq!(
            body(&store),
            "No longer watched (promoted, or without backups for weeks): erp"
        );
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn only_a_healthy_standby_server_sends_a_sign_of_life() {
        use super::{
            CatalogStore, DaemonConfig, Mutex, OperationId, StandbyTaskRunSummary,
            finalize_standby_alerts,
        };
        use crate::jobs::ServerRole;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pings = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&pings);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let _ = socket.read(&mut [0u8; 2048]).await;
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        // Whether a look at the storage with this outcome was followed by a ping.
        let pinged = async |role: ServerRole, error: Option<&str>, has_looked: bool| {
            let dir = tempfile::tempdir().unwrap();
            let mut cfg = DaemonConfig {
                data_dir: dir.path().to_path_buf(),
                ..Default::default()
            };
            cfg.server.role = role;
            cfg.notify.dead_man_switch_url = Some(format!("http://{addr}/ping"));
            cfg.notify.allow_insecure_local_urls = true;
            let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
            let result = crate::standby::StandbyDbRunResult {
                source_database: "erp".to_string(),
                target_database: "erp".to_string(),
                sync_action: "up_to_date".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: error.map(str::to_string),
            };
            let summary = StandbyTaskRunSummary {
                operation_id: OperationId::new(),
                task_id: "mirror".to_string(),
                task_name: "Mirror".to_string(),
                results: if has_looked { vec![result] } else { Vec::new() },
                succeeded_dbs: Vec::new(),
                failed_dbs: error
                    .map(|e| vec![("erp".to_string(), e.to_string())])
                    .unwrap_or_default(),
                alert_decision: String::new(),
                cancelled: false,
            };
            let before = pings.load(std::sync::atomic::Ordering::SeqCst);
            finalize_standby_alerts(&cfg, &catalog, summary).await;
            pings.load(std::sync::atomic::Ordering::SeqCst) > before
        };
        assert!(pinged(ServerRole::Hotspare, None, true).await);
        assert!(!pinged(ServerRole::Hotspare, Some("sync down"), true).await);
        assert!(!pinged(ServerRole::Hotspare, None, false).await);
        // It would cover up that this server's own backups are missing.
        assert!(!pinged(ServerRole::Combined, None, true).await);
    }

    #[test]
    fn an_unfinished_check_is_not_reported_as_damage() {
        let result = |text: &str| crate::standby::StandbyDbRunResult {
            source_database: "erp".to_string(),
            target_database: "erp".to_string(),
            sync_action: "up_to_date".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: true,
            checkdb_passed: Some(false),
            checkdb_summary: Some(text.to_string()),
            error: Some(text.to_string()),
        };
        let mut summary = super::StandbyTaskRunSummary {
            operation_id: super::OperationId::new(),
            task_id: "t".to_string(),
            task_name: "Nightly".to_string(),
            results: Vec::new(),
            succeeded_dbs: Vec::new(),
            failed_dbs: Vec::new(),
            alert_decision: String::new(),
            cancelled: false,
        };
        let cfg = super::DaemonConfig::default();
        assert_eq!(super::failed_check_code(&summary), None);
        summary.results.push(result("connection closed"));
        assert_eq!(
            super::failed_check_code(&summary),
            Some("E_CHECKDB_INCOMPLETE")
        );
        assert!(super::failed_check_next_step(&cfg, &summary).contains("Verify now"));
        // Damage in one database outweighs an unfinished check of another, in any order.
        summary
            .results
            .push(result("DBCC CHECKDB CORRUPTION DETECTED on 'crm'"));
        summary.results.push(result("connection closed"));
        assert_eq!(
            super::failed_check_code(&summary),
            Some("E_CHECKDB_CORRUPTION")
        );
        assert!(super::failed_check_next_step(&cfg, &summary).contains("on the main server"));
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn finalize_standby_alerts_preserves_checkdb_incident_across_cooldown_polls() {
        use super::{
            CatalogStore, DaemonConfig, Mutex, OperationId, StandbyTaskRunSummary,
            finalize_standby_alerts,
        };
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        let cat = Mutex::new(CatalogStore::open(&dir.path().join("cat.db")).unwrap());
        let mk_summary =
            |checkdb_ran: bool, passed: Option<bool>, err: Option<&str>| StandbyTaskRunSummary {
                operation_id: OperationId::new(),
                task_id: "t-corrupt".to_string(),
                task_name: "Nightly".to_string(),
                results: vec![crate::standby::StandbyDbRunResult {
                    source_database: "ERP".to_string(),
                    target_database: "ERP_SB".to_string(),
                    sync_action: if checkdb_ran {
                        "full_reseed"
                    } else {
                        "up_to_date"
                    }
                    .to_string(),
                    applied_steps: usize::from(checkdb_ran),
                    covered_until_utc: None,
                    checkdb_ran,
                    checkdb_passed: passed,
                    checkdb_summary: err.map(str::to_string),
                    error: err.map(str::to_string),
                }],
                succeeded_dbs: if err.is_none() {
                    vec!["ERP".to_string()]
                } else {
                    Vec::new()
                },
                failed_dbs: err
                    .map(|e| vec![("ERP".to_string(), e.to_string())])
                    .unwrap_or_default(),
                alert_decision: String::new(),
                cancelled: false,
            };

        // Run 1: CHECKDB corruption -> send_new_alert on standby:t-corrupt:checkdb.
        let r1 = finalize_standby_alerts(
            &cfg,
            &cat,
            mk_summary(true, Some(false), Some("DBCC CHECKDB corruption")),
        )
        .await;
        assert_eq!(r1.alert_decision, "send_new_alert");

        // Run 2: Cooldown poll (`checkdb_ran = false`, sync ok) -> MUST NOT emit send_recovery!
        let r2 = finalize_standby_alerts(&cfg, &cat, mk_summary(false, None, None)).await;
        assert_eq!(r2.alert_decision, "healthy_noop");

        // Run 3: Next clean CHECKDB run -> emits send_recovery!
        let r3 = finalize_standby_alerts(&cfg, &cat, mk_summary(true, Some(true), None)).await;
        assert_eq!(r3.alert_decision, "send_recovery");

        // Run 4: Legacy unsplit `standby:t-corrupt` incident is migrated/retired cleanly (#55).
        let state_path = dir.path().join("daemon_alert_state.json");
        let mut legacy = db2worm_notify::AlertState::default();
        legacy.scoped.insert(
            "standby:t-corrupt".to_string(),
            db2worm_notify::ScopedIncident {
                active_fingerprint: Some("legacy-fp".to_string()),
                last_notified_utc: Some(chrono::Utc::now()),
                ..Default::default()
            },
        );
        legacy.save(&state_path).unwrap();
        let r4 = finalize_standby_alerts(&cfg, &cat, mk_summary(false, None, None)).await;
        assert_eq!(r4.alert_decision, "send_recovery");
        let after = db2worm_notify::AlertState::load(&state_path).unwrap();
        assert!(
            after.scoped.is_empty(),
            "expected legacy standby scope to be cleared, got {:?}",
            after.scoped
        );

        // Run 5: Legacy scope coexisting with an active sync incident is retired even on suppress_duplicate.
        let r5 =
            finalize_standby_alerts(&cfg, &cat, mk_summary(false, None, Some("sync down"))).await;
        assert_eq!(r5.alert_decision, "send_new_alert");
        let mut both = db2worm_notify::AlertState::load(&state_path).unwrap();
        both.scoped.insert(
            "standby:t-corrupt".to_string(),
            db2worm_notify::ScopedIncident {
                active_fingerprint: Some("legacy-fp".to_string()),
                last_notified_utc: Some(chrono::Utc::now()),
                ..Default::default()
            },
        );
        both.save(&state_path).unwrap();
        let r6 =
            finalize_standby_alerts(&cfg, &cat, mk_summary(false, None, Some("sync down"))).await;
        assert_eq!(r6.alert_decision, "suppress_duplicate");
        let after_both = db2worm_notify::AlertState::load(&state_path).unwrap();
        assert!(!after_both.scoped.contains_key("standby:t-corrupt"));
        assert!(after_both.scoped.contains_key("standby:t-corrupt:sync"));

        // Run 7: Mixed wildcard run where DB B passes CHECKDB while DB A (previously corrupt) is in
        // cooldown (`checkdb_ran = false`) MUST preserve DB A's unresolved CHECKDB incident (#55).
        let mixed_state_path = dir.path().join("daemon_alert_state.json");
        db2worm_notify::AlertState::default()
            .save(&mixed_state_path)
            .unwrap();
        let mk_res = |db: &str, checkdb_ran: bool, passed: Option<bool>, err: Option<&str>| {
            crate::standby::StandbyDbRunResult {
                source_database: db.to_string(),
                target_database: format!("{db}_SB"),
                sync_action: if checkdb_ran {
                    "full_reseed"
                } else {
                    "up_to_date"
                }
                .to_string(),
                applied_steps: usize::from(checkdb_ran),
                covered_until_utc: None,
                checkdb_ran,
                checkdb_passed: passed,
                checkdb_summary: err.map(str::to_string),
                error: err.map(str::to_string),
            }
        };
        let fail_a = finalize_standby_alerts(
            &cfg,
            &cat,
            StandbyTaskRunSummary {
                operation_id: OperationId::new(),
                task_id: "t-mixed".to_string(),
                task_name: "Wildcard".to_string(),
                results: vec![
                    mk_res("ERP", true, Some(false), Some("DBCC CHECKDB corruption")),
                    mk_res("CRM", true, Some(true), None),
                ],
                succeeded_dbs: vec!["CRM".to_string()],
                failed_dbs: vec![("ERP".to_string(), "DBCC CHECKDB corruption".to_string())],
                alert_decision: String::new(),
                cancelled: false,
            },
        )
        .await;
        assert_eq!(fail_a.alert_decision, "send_new_alert");

        let mixed_cooldown = finalize_standby_alerts(
            &cfg,
            &cat,
            StandbyTaskRunSummary {
                operation_id: OperationId::new(),
                task_id: "t-mixed".to_string(),
                task_name: "Wildcard".to_string(),
                results: vec![
                    mk_res("ERP", false, None, None),
                    mk_res("CRM", true, Some(true), None),
                ],
                succeeded_dbs: vec!["ERP".to_string(), "CRM".to_string()],
                failed_dbs: Vec::new(),
                alert_decision: String::new(),
                cancelled: false,
            },
        )
        .await;
        assert_eq!(mixed_cooldown.alert_decision, "healthy_noop");
        let after_mixed = db2worm_notify::AlertState::load(&mixed_state_path).unwrap();
        assert!(
            after_mixed
                .scoped
                .contains_key("standby:t-mixed:checkdb:ERP_SB"),
            "expected ERP_SB CHECKDB incident preserved across mixed run, got {:?}",
            after_mixed.scoped
        );

        let recover_a = finalize_standby_alerts(
            &cfg,
            &cat,
            StandbyTaskRunSummary {
                operation_id: OperationId::new(),
                task_id: "t-mixed".to_string(),
                task_name: "Wildcard".to_string(),
                results: vec![
                    mk_res("ERP", true, Some(true), None),
                    mk_res("CRM", false, None, None),
                ],
                succeeded_dbs: vec!["ERP".to_string(), "CRM".to_string()],
                failed_dbs: Vec::new(),
                alert_decision: String::new(),
                cancelled: false,
            },
        )
        .await;
        assert_eq!(recover_a.alert_decision, "send_recovery");
        let after_recover = db2worm_notify::AlertState::load(&mixed_state_path).unwrap();
        assert!(after_recover.scoped.is_empty());
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    async fn block5_pg_diff_log_skips_prescript_and_size_estimate_is_engine_source_scoped() {
        use std::sync::Mutex;

        use chrono::Utc;
        use db2worm_catalog::CatalogStore;
        use db2worm_core::{
            BackupId, BackupKind, BackupManifest, DatabaseEngine, MANIFEST_SCHEMA_VERSION,
            MsSqlLsnMetadata, OperationId, WormProtectionLevel,
        };

        use super::{
            ActionRunSummary, ScheduledAction, estimate_db_size_from_catalog,
            execute_named_backup_job_with_options,
        };
        use crate::config::{DaemonConfig, OperatingMode};

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            mode: OperatingMode::Production,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("worm"));
        let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let now = Utc::now();

        // Insert a 500 GiB MS SQL FULL on srv-a; estimating PG `erp` or MS SQL `erp` on srv-b must return 0 (#74).
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "b-srv-a.7z".to_string(),
            archive_size_bytes: 100 * 1024 * 1024,
            archive_sha256: "a".repeat(64),
            original_file_name: "b-srv-a.bak".to_string(),
            original_size_bytes: 500 * 1024 * 1024 * 1024,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 1024 * 1024 * 1024,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "0".to_string(),
                backup_set_guid: "11111111-1111-1111-1111-111111111111".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "22222222-2222-2222-2222-222222222222".to_string(),
                is_damaged: false,
                backup_start_utc: Some(now),
                backup_finish_utc: Some(now),
                server_utc_offset_minutes: Some(0),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            }),
            tool_version: "1.0.0-test".to_string(),
            source_id: Some("mssql://srv-a:1433".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        cat.record_backup(&cfg.storage.target_id, "erp/FULL/b-srv-a.7z", &manifest)
            .unwrap();
        let cat_mutex = Mutex::new(cat);

        // A DIFF or LOG on this storage target has no base unless the FULL exists there.
        let storage = db2worm_storage::LocalStorageBackend::new(dir.path().join("worm")).unwrap();
        let missing =
            super::missing_base_full(&cfg, &cat_mutex, &storage, "erp", "mssql://srv-a:1433").await;
        assert!(missing.is_some_and(|m| m.contains("run a FULL backup now")));
        assert_eq!(
            super::missing_base_full(&cfg, &cat_mutex, &storage, "erp", "mssql://srv-b:1433").await,
            None,
            "a database without any FULL is not reported here"
        );
        db2worm_storage::StorageBackend::write_bytes(&storage, "erp/FULL/b-srv-a.7z", b"x")
            .await
            .unwrap();
        assert_eq!(
            super::missing_base_full(&cfg, &cat_mutex, &storage, "erp", "mssql://srv-a:1433").await,
            None
        );
        assert_eq!(
            estimate_db_size_from_catalog(
                &cat_mutex,
                DatabaseEngine::MsSql,
                "erp",
                Some("mssql://srv-a:1433")
            ),
            500 * 1024 * 1024 * 1024
        );
        assert_eq!(
            estimate_db_size_from_catalog(
                &cat_mutex,
                DatabaseEngine::MsSql,
                "erp",
                Some("mssql://srv-b:1433")
            ),
            0
        );
        assert_eq!(
            estimate_db_size_from_catalog(
                &cat_mutex,
                DatabaseEngine::PostgreSql,
                "erp",
                Some("mssql://srv-a:1433")
            ),
            0
        );

        // Seed a stuck `job:pg-job:Log` alert scope and verify skipped_inapplicable self-heals it.
        let alert_state_path = data_dir.join("daemon_alert_state.json");
        let mut stale = db2worm_notify::AlertState::default();
        stale.scoped.insert(
            "job:pg-job:Log".to_string(),
            db2worm_notify::ScopedIncident {
                active_fingerprint: Some("stale".to_string()),
                last_notified_utc: Some(now),
                ..Default::default()
            },
        );
        stale.save(&alert_state_path).unwrap();

        // PG Diff & Log must return skipped_inapplicable BEFORE invoking pre-backup script (#67).
        let marker = dir.path().join("prescript_ran");
        let conn = crate::jobs::DbmsConnectionConfig {
            id: "pg1".to_string(),
            name: "PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            windows_auth: false,
            username: Some("postgres".to_string()),
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let job = crate::jobs::BackupJobConfig {
            id: "pg-job".to_string(),
            name: "PG Job".to_string(),
            connection_id: "pg1".to_string(),
            selection_mode: crate::jobs::DatabaseSelectionMode::AllNonSystem,
            scripts: crate::jobs::CustomScriptsConfig {
                enabled: true,
                before_backup_script: Some(marker.display().to_string()),
                ..Default::default()
            },
            enabled: true,
            ..Default::default()
        };
        cfg.connections.push(conn);
        cfg.jobs.push(job);
        for action in [ScheduledAction::Diff, ScheduledAction::Log] {
            let res: ActionRunSummary = execute_named_backup_job_with_options(
                &cfg,
                &cat_mutex,
                "pg-job",
                action,
                OperationId::new(),
                false,
            )
            .await;
            assert_eq!(res.alert_decision, "skipped_inapplicable");
        }
        assert!(!marker.exists());
        let healed = db2worm_notify::AlertState::load(&alert_state_path).unwrap();
        assert!(
            !healed.scoped.contains_key("job:pg-job:Log"),
            "skipped_inapplicable must clear stale job:pg-job:Log scope (#67)"
        );
    }

    #[test]
    fn resolve_live_restore_verifier_never_silently_falls_back_to_source_server() {
        use super::{
            DaemonConfig, DatabaseEngine, RestoreTestTargetKind, describe_restore_test_target,
            resolve_live_restore_verifier,
        };
        let mut cfg = DaemonConfig::default();
        let prod_conn = crate::jobs::DbmsConnectionConfig {
            id: "prod-sql".to_string(),
            name: "Prod SQL 2019".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: false,
            username: Some("db2worm".to_string()),
            password_env: Some("DB2WORM_MSSQL_PW".to_string()),
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let db = prod_conn.to_database_target("ERP", &crate::jobs::JobOptionsConfig::default());
        cfg.connections.push(prod_conn.clone());

        // 1) Without a dedicated standby target and without explicit opt-in -> MUST return None!
        assert!(resolve_live_restore_verifier(&cfg, &db, true, Some("job-erp"), false).is_none());

        // 2) Same-host standby alias (`localhost:1433` vs `127.0.0.1:1433`) AND same explicit port
        //    with differing `instance_name` MUST both be classified as the same endpoint!
        let mut alias_conn = prod_conn.clone();
        alias_conn.id = "alias-sql".to_string();
        alias_conn.host = "localhost".to_string();
        alias_conn.instance_name = Some("SQLEXPRESS".to_string());
        cfg.connections.push(alias_conn);
        cfg.restore_tasks
            .push(crate::jobs::RestoreMirrorTaskConfig {
                id: "rt-alias".to_string(),
                name: "Alias Task".to_string(),
                enabled: true,
                source_job_id: Some("job-erp".to_string()),
                source_database: "*".to_string(),
                target_connection_id: "alias-sql".to_string(),
                ..Default::default()
            });
        assert!(resolve_live_restore_verifier(&cfg, &db, true, Some("job-erp"), false).is_none());

        // 3) Explicit opt-in (`allow_on_source_server = true`) -> returns Some(...)
        assert!(resolve_live_restore_verifier(&cfg, &db, true, Some("job-erp"), true).is_some());

        let system = |name| {
            let db = prod_conn.to_database_target(name, &crate::jobs::JobOptionsConfig::default());
            resolve_live_restore_verifier(&cfg, &db, true, Some("job-erp"), true).is_some()
        };
        assert!(!system("master") && system("msdb"));

        // 4) Dedicated off-host standby server -> returns Some(...) even with `allow_on_source_server = false`!
        let mut hotspare = prod_conn.clone();
        hotspare.id = "hotspare-sql".to_string();
        hotspare.name = "Hotspare B".to_string();
        hotspare.host = "100.64.0.25".to_string();
        cfg.connections.push(hotspare);
        cfg.restore_tasks
            .push(crate::jobs::RestoreMirrorTaskConfig {
                id: "rt-hotspare".to_string(),
                name: "Hotspare Task".to_string(),
                enabled: true,
                source_job_id: Some("job-erp".to_string()),
                source_database: "*".to_string(),
                target_connection_id: "hotspare-sql".to_string(),
                ..Default::default()
            });
        assert!(resolve_live_restore_verifier(&cfg, &db, true, Some("job-erp"), false).is_some());

        // 4b) Mixed-engine check: an enabled MS SQL restore task (even with source_job_id = None)
        //     MUST NOT describe a PostgreSQL job as using a dedicated standby!
        let pg_conn = crate::jobs::DbmsConnectionConfig {
            id: "prod-pg".to_string(),
            name: "Prod PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            windows_auth: false,
            username: Some("postgres".to_string()),
            password_env: None,
            encrypt_connection: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        cfg.connections.push(pg_conn);
        cfg.restore_tasks
            .push(crate::jobs::RestoreMirrorTaskConfig {
                id: "rt-global-mssql".to_string(),
                name: "Global MSSQL Task".to_string(),
                enabled: true,
                source_job_id: None,
                source_database: "*".to_string(),
                target_connection_id: "hotspare-sql".to_string(),
                ..Default::default()
            });
        let mut pg_job = crate::jobs::BackupJobConfig {
            id: "job-pg".to_string(),
            name: "PG Job".to_string(),
            connection_id: "prod-pg".to_string(),
            enabled: true,
            ..Default::default()
        };
        pg_job.schedule.restore_test_enabled = true;
        assert_eq!(
            describe_restore_test_target(&cfg, Some(&pg_job)),
            RestoreTestTargetKind::ArchiveOnly
        );

        // Target descriptor reflects Disabled / DedicatedStandby / ArchiveOnly / SourceServerExplicit cleanly
        let mut job = crate::jobs::BackupJobConfig {
            id: "job-erp".to_string(),
            name: "ERP Job".to_string(),
            connection_id: "prod-sql".to_string(),
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            describe_restore_test_target(&cfg, Some(&job)),
            RestoreTestTargetKind::Disabled
        );
        job.schedule.restore_test_enabled = true;
        assert_eq!(
            describe_restore_test_target(&cfg, Some(&job)),
            RestoreTestTargetKind::DedicatedStandby("Hotspare B (100.64.0.25)".to_string())
        );
        // 4c) AllNonSystem job with a single-DB standby task MUST NOT claim full DedicatedStandby offload!
        cfg.restore_tasks.clear();
        cfg.restore_tasks
            .push(crate::jobs::RestoreMirrorTaskConfig {
                id: "rt-erp-only".to_string(),
                name: "ERP Only Task".to_string(),
                enabled: true,
                source_job_id: Some("job-erp".to_string()),
                source_database: "ERP".to_string(),
                target_connection_id: "hotspare-sql".to_string(),
                ..Default::default()
            });
        job.selection_mode = crate::jobs::DatabaseSelectionMode::AllNonSystem;
        assert_eq!(
            describe_restore_test_target(&cfg, Some(&job)),
            RestoreTestTargetKind::ArchiveOnly
        );
        job.schedule.allow_restore_test_on_source_server = true;
        assert_eq!(
            describe_restore_test_target(&cfg, Some(&job)),
            RestoreTestTargetKind::SourceServerExplicit("Prod SQL 2019 (127.0.0.1)".to_string())
        );
        job.schedule.allow_restore_test_on_source_server = false;
        cfg.restore_tasks.clear();
        assert_eq!(
            describe_restore_test_target(&cfg, Some(&job)),
            RestoreTestTargetKind::ArchiveOnly
        );
        job.schedule.allow_restore_test_on_source_server = true;
        assert_eq!(
            describe_restore_test_target(&cfg, Some(&job)),
            RestoreTestTargetKind::SourceServerExplicit("Prod SQL 2019 (127.0.0.1)".to_string())
        );
    }

    #[test]
    fn startup_outage_classifiers_distinguish_transient_outages_from_permanent_blocks() {
        use super::{
            PipelineError, StorageError, describe_pending_replay_failure,
            is_transient_network_gate_error, is_transient_storage_connect_error,
            pending_failure_affects_new_uploads,
        };
        // The quoted endpoint must not decide, and a request id is not an HTTP status.
        for (msg, transient) in [
            (
                "dispatch failure: https://invalid-certificate.example.com timed out",
                true,
            ),
            (
                "bucket policy rejected for https://connect.example.com/dns",
                false,
            ),
            ("HTTP 503", true),
            ("request 15034 rejected", false),
        ] {
            let err = PipelineError::Storage(StorageError::S3(msg.to_string()));
            assert_eq!(is_transient_storage_connect_error(&err), transient, "{msg}");
        }
        // Only a problem of the pending item itself lets a new FULL run.
        let broken = PipelineError::Producer("staged file missing".to_string());
        assert!(!pending_failure_affects_new_uploads(&broken));
        let text = describe_pending_replay_failure(std::path::Path::new("/data"), &broken);
        assert!(text.contains("staged file missing") && text.contains("Next step"));
        let offline = PipelineError::Storage(StorageError::S3("offline".to_string()));
        assert!(pending_failure_affects_new_uploads(&offline));
        assert_eq!(
            describe_pending_replay_failure(std::path::Path::new("/data"), &offline),
            offline.to_string()
        );
        // Network gate: transient ISP/Tailscale outages retry; permanent config/security errors fail fast
        assert!(is_transient_network_gate_error(
            &PipelineError::PreflightBlocked(
                "Local Tailscale node ('Self') is offline.".to_string()
            )
        ));
        assert!(is_transient_network_gate_error(
            &PipelineError::PreflightBlocked(
                "Tailscale target peer 'nas-worm' (100.64.0.10) is offline.".to_string()
            )
        ));
        assert!(is_transient_network_gate_error(
            &PipelineError::PreflightBlocked(
                "Tailscale backend is not in 'Running' state (current: Starting).".to_string()
            )
        ));
        assert!(is_transient_network_gate_error(
            &PipelineError::PreflightBlocked("Tailscale CLI timed out after 15s".to_string())
        ));
        assert!(is_transient_network_gate_error(&PipelineError::Tailscale(
            db2worm_tailscale::TailscaleError::Timeout(15)
        )));

        // Permanent errors MUST NEVER retry (including combined multi-error strings!)
        assert!(!is_transient_network_gate_error(
            &PipelineError::PreflightBlocked("Tailscale binary not found".to_string())
        ));
        assert!(!is_transient_network_gate_error(
            &PipelineError::PreflightBlocked(
                "Target IP 192.168.1.10 is outside the Tailscale address range".to_string()
            )
        ));
        assert!(!is_transient_network_gate_error(&PipelineError::PreflightBlocked(
            "tailscale_target_ip (100.64.0.10) does not match configured remote storage host IP (100.64.0.11)".to_string()
        )));
        assert!(!is_transient_network_gate_error(&PipelineError::PreflightBlocked(
            "Local Tailscale node ('Self') key has expired.; Tailscale target peer 'nas' (100.64.0.10) is offline.".to_string()
        )));
        assert!(!is_transient_network_gate_error(
            &PipelineError::PreflightBlocked(
                "Tailscale backend is not in 'Running' state (current: NeedsLogin).".to_string()
            )
        ));
        assert!(!is_transient_network_gate_error(
            &PipelineError::PreflightBlocked(
                "No Tailscale peer with target IP 100.64.0.99 found in the active tailnet."
                    .to_string()
            )
        ));
        assert!(!is_transient_network_gate_error(
            &PipelineError::PreflightBlocked(
                "Tailscale direct UDP link is required (`tailscale_require_direct = true`), but target peer 'nas' (100.64.0.10) is routed through DERP relay 'fra'."
                    .to_string()
            )
        ));
        assert!(!is_transient_network_gate_error(&PipelineError::Tailscale(
            db2worm_tailscale::TailscaleError::BinaryNotFound
        )));
        assert!(!is_transient_network_gate_error(&PipelineError::Cancelled));

        // Storage connect: transient transport/socket errors retry; auth/config/bucket errors fail fast
        assert!(is_transient_storage_connect_error(&PipelineError::Storage(
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "connect timed out"
            ))
        )));
        assert!(is_transient_storage_connect_error(&PipelineError::Storage(
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "peer reset"
            ))
        )));
        assert!(!is_transient_storage_connect_error(
            &PipelineError::Storage(StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "permission denied"
            )))
        ));
        assert!(is_transient_storage_connect_error(&PipelineError::Storage(
            StorageError::Smb("SMB3 connect to 100.64.0.10 timed out".to_string())
        )));
        assert!(is_transient_storage_connect_error(&PipelineError::Storage(
            StorageError::S3("HTTP 503 Service Unavailable".to_string())
        )));
        assert!(!is_transient_storage_connect_error(
            &PipelineError::Storage(StorageError::Smb(
                "SMB3 logon failure (STATUS_LOGON_FAILURE)".to_string()
            ))
        ));
        assert!(!is_transient_storage_connect_error(
            &PipelineError::Storage(StorageError::Smb("SMB3 bad network name".to_string()))
        ));
        assert!(!is_transient_storage_connect_error(
            &PipelineError::Storage(StorageError::S3("NoSuchBucket: missing".to_string()))
        ));
        assert!(!is_transient_storage_connect_error(
            &PipelineError::Storage(StorageError::AccessDenied {
                path: "share".to_string(),
                detail: "denied".to_string(),
            })
        ));
        assert!(!is_transient_storage_connect_error(
            &PipelineError::InvalidStorageConfig("missing password".to_string())
        ));
    }

    #[tokio::test]
    async fn startup_outage_retry_recovers_fails_fast_on_permanent_and_honors_cancel() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use super::{
            DaemonConfig, OperationId, OutageRetryPolicy, PipelineError, StorageError,
            executor_outage_policy, is_transient_network_gate_error,
            is_transient_storage_connect_error, retry_startup_with_outage_budget,
        };

        const FAST_SCHED: &[Duration] = &[Duration::from_millis(1), Duration::from_millis(2)];
        let policy = OutageRetryPolicy::with_schedule(Duration::from_millis(200), FAST_SCHED);
        let op_id = OperationId::new();

        // 1. Transient errors recover cleanly on attempt 3
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let ok = retry_startup_with_outage_budget(
            policy,
            None,
            "network_gate",
            op_id,
            is_transient_network_gate_error,
            move || {
                let n = calls_ref.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        Err(PipelineError::PreflightBlocked(
                            "Local Tailscale node ('Self') is offline.".to_string(),
                        ))
                    } else {
                        Ok(42usize)
                    }
                }
            },
        )
        .await;
        assert!(matches!(ok, Ok(42)));
        assert_eq!(calls.load(Ordering::SeqCst), 3);

        // 2. Permanent error fails immediately without sleeping or retrying
        let perm_calls = Arc::new(AtomicUsize::new(0));
        let perm_ref = Arc::clone(&perm_calls);
        let perm_err = retry_startup_with_outage_budget::<usize, _, _, _>(
            policy,
            None,
            "network_gate",
            op_id,
            is_transient_network_gate_error,
            move || {
                perm_ref.fetch_add(1, Ordering::SeqCst);
                async {
                    Err(PipelineError::PreflightBlocked(
                        "Tailscale binary not found".to_string(),
                    ))
                }
            },
        )
        .await;
        assert!(matches!(perm_err, Err(PipelineError::PreflightBlocked(_))));
        assert_eq!(perm_calls.load(Ordering::SeqCst), 1);

        // 3. Disabled policy (`upload_outage_tolerance_secs = 0`) never retries transient errors
        let mut cfg = DaemonConfig::default();
        cfg.storage.upload_outage_tolerance_secs = 0;
        assert_eq!(executor_outage_policy(&cfg), OutageRetryPolicy::disabled());
        cfg.storage.upload_outage_tolerance_secs = 600;
        assert!(!executor_outage_policy(&cfg).max_outage.is_zero());

        // 4. Operator cancellation aborts wait immediately
        const CANCEL_SCHED: &[Duration] = &[Duration::from_secs(5)];
        let coord = crate::JobCoordinator::new();
        let cancel = crate::JobCancelHandle::new();
        let handle = coord.make_progress_handle(op_id, cancel.clone());
        let cancel_err = retry_startup_with_outage_budget::<usize, _, _, _>(
            OutageRetryPolicy::with_schedule(Duration::from_secs(10), CANCEL_SCHED),
            Some(&handle),
            "storage_connect",
            op_id,
            is_transient_storage_connect_error,
            move || {
                let c = cancel.clone();
                async move {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        c.request_cancel();
                    });
                    Err(PipelineError::Storage(StorageError::Smb(
                        "SMB3 connect timed out".to_string(),
                    )))
                }
            },
        )
        .await;
        assert!(matches!(cancel_err, Err(PipelineError::Cancelled)));
    }
}
