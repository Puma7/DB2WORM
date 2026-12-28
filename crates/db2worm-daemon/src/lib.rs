mod alert_scopes;
pub mod benchmark;
pub mod benchmark_matrix;
pub mod config;
pub mod config_history;
pub mod coverage;
pub mod discovery;
pub mod disk_need;
pub mod doctor;
pub mod executor;
pub mod file_backup;
pub mod file_jobs;
pub mod fleet;
pub mod health_verdict;
pub mod jobs;
pub mod lanes;
pub mod local_time;
pub mod lzl_health;
pub mod metrics;
pub mod pipeline;
pub mod producers;
pub mod real_benchmark;
pub mod recovery_sheet;
mod run_lock;
pub mod run_profile;
pub mod schedule_clock;
mod scheduled_runs;
pub mod scheduler;
pub mod secrets;
pub mod service;
pub mod staging_acl;
pub mod standby;
pub mod status;
pub mod support;
pub mod updater;
pub mod web;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use db2worm_catalog::{CatalogStore, RunProfileRow};
use db2worm_core::{AuditEvent, OperationId};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tracing::{info, warn};

pub use benchmark::{
    BenchmarkControl, BenchmarkProfileResult, BenchmarkProfileSpec, BenchmarkRecommendation,
    BenchmarkSampleSource, COMPRESSION_BENCHMARKS_FILE, ChosenBenchmarkSetting,
    CompressionBenchmarkRecord, CompressionBenchmarkRequest, CompressionBenchmarkStore,
    DEFAULT_FULL_SAMPLE_MIB, DEFAULT_PROJECTED_DB_GB, DEFAULT_SAMPLE_MIB, FastestBenchmarkProfile,
    MAX_BENCHMARK_HISTORY_ENTRIES, MAX_BENCHMARK_PROFILE_TIMEOUT_SECS, MAX_PROJECTED_DB_GB,
    MAX_SAMPLE_MIB, MAX_WEB_BENCHMARK_THREADS, MIN_PROJECTED_DB_GB, MIN_SAMPLE_MIB,
    RECOMMENDATION_MAX_MINUTES, TIMEOUT_WARNING_MINUTES, add_time_estimates,
    compute_profile_metrics, copy_sample_slice, default_benchmark_profiles, default_lzlab_profiles,
    format_profile_label, format_spec_label, generate_realistic_db_sample, lzlab_profiles_for_caps,
    render_benchmark_text, run_compression_benchmark, run_compression_benchmark_with_control,
    select_recommendation, validate_benchmark_request,
};
pub use config::{
    ConfigError, DEFAULT_UPDATE_REPO, DaemonConfig, DatabaseTargetConfig,
    LZLAB_SELFTEST_CACHE_FILE, LzLabDaemonConfig, OperatingMode, PostgreSqlBackupMode,
    RemoteVerifyMode, ScheduleConfig, SmbTransportEncryption, StorageKind, StorageTargetConfig,
    Theme, UpdateChannel, UpdateConfig, ensure_lzlab_self_tested,
    extract_tailscale_ip_from_storage, is_loopback_bind, resolve_lzlab_archiver,
};
pub use config_history::{
    CONFIG_HISTORY_DIR_NAME, ConfigDiffKind, ConfigDiffLine, ConfigHistoryError,
    ConfigRollbackOutcome, ConfigSnapshotMeta, MAX_CONFIG_HISTORY, build_redacted_rollback_diff,
    capture_config_snapshot, capture_config_snapshot_if_changed, config_history_dir,
    diff_toml_texts, list_config_snapshots, load_config_snapshot, redact_config_for_display,
    rollback_config_to_snapshot, validate_snapshot_id,
};
pub use discovery::{
    DetectedDbServer, DetectedEngineKind, LocalDiscoveryReport, SqlBrowserInstance, SupportLevel,
    discover_local_db_servers, discover_local_db_servers_with_probes, from_sql_browser_instance,
    make_detected, merge_detected_servers, mssql_major_version_label, parse_sql_browser_response,
    parse_systemd_services, parse_windows_sc_services, probe_local_tcp_port,
    probe_sql_browser_addr,
};
pub use doctor::{
    CheckStatus, DoctorCheck, DoctorReport, DoctorRunOptions, run_doctor, run_doctor_with_options,
};
pub use executor::{
    ActionRunSummary, JobExecutionOptions, RestoreTestTargetKind, describe_restore_test_target,
    execute_named_backup_job, execute_named_backup_job_with_op_id,
    execute_named_backup_job_with_options, execute_named_backup_job_with_override,
    execute_named_backup_job_with_progress, execute_one_time_disaster_restore,
    execute_one_time_disaster_restore_with_progress,
    execute_one_time_disaster_restore_with_storage_and_progress, execute_scheduled_action,
    execute_scheduled_action_with_job_options, execute_scheduled_action_with_options,
    execute_standby_mirror_task, execute_standby_mirror_task_with_progress,
    format_restore_test_target_label, load_observed_worm_level, load_worm_probe_state,
    promote_standby_mirror_task, save_observed_worm_level, take_over_from_point,
};
pub use jobs::{
    ArchiveFormat, BackupJobConfig, BrokenChainBehavior, CompressionOptions, CompressionPriority,
    ConfigWormLockProjection, CustomScriptsConfig, DatabaseSelectionMode, DbmsConnectionConfig,
    JobNotificationConfig, JobOptionsConfig, JobScheduleConfig, RestoreMirrorMode,
    RestoreMirrorTaskConfig, ServerIdentityConfig, ServerRole, SqlServerCompressionMode,
    WormEstimateBasis, benchmark_compression_ratio_pct, default_compression_ratio_pct,
    due_job_actions_at, due_job_actions_in_range, estimate_daemon_worm_locked_space,
    estimate_daemon_worm_locked_space_excluding_job, estimate_job_worm_locked_space,
    format_worm_locked_space_summary, next_job_action_after, parse_and_validate_7z_switches,
    render_backup_filename, slugify_id, validate_db_password_env_name,
    validate_multi_server_config, validate_multi_server_config_with_legacy,
};
pub use lanes::{ExclusiveGuard, ExecutionLanes, Lane, LaneGuard, LogDeferral};
pub use local_time::{DisplayClock, LocalTimeError, parse_time_zone, system_time_zone_name};
pub use metrics::{PROMETHEUS_CONTENT_TYPE, escape_prometheus_label, render_prometheus_metrics};
pub use pipeline::{
    BackupJobOutcome, BackupProducer, MAX_TEST_UPLOAD_BYTES, MAX_UPLOAD_BENCHMARK_HISTORY,
    ObservedTailscaleLinkState, PendingUploadRecord, PgWalArchiveOutcome, PipelineError,
    PipelineExecutionOptions, ProducedBackup, STAGING_MARKER_FILE, StorageTestUploadReport,
    TAILSCALE_LINK_STATE_FILE, UPLOAD_AB_BENCHMARK_AUTO_MIB, UPLOAD_AB_BENCHMARK_MAX_MIB,
    UPLOAD_BENCHMARKS_FILE, UPLOAD_SPEED_FILE, UploadAbBenchmarkReport, UploadBenchmarkDiagnosis,
    UploadBenchmarkRunResult, UploadBenchmarkStore, UploadSpeedEstimate, UploadSpeedSource,
    archive_postgres_wal_segment, archive_postgres_wal_segment_with_backend, check_network_gate,
    cleanup_expired_worm_probes, cleanup_stale_restore_test_dirs, cleanup_stale_staging_dirs,
    diagnose_configured_tailscale, diagnose_upload_bottleneck, effective_smb_require_encryption,
    estimate_restore_test_local_work_bytes, execute_automated_restore_test,
    execute_automated_restore_test_with_timelines, execute_backup_pipeline,
    execute_backup_pipeline_with_options, format_transfer_throughput, latest_upload_speed,
    list_pending_uploads, load_observed_tailscale_link_state,
    load_observed_tailscale_link_state_for_config, open_configured_storage,
    parse_smb_transport_encryption_strict, render_upload_benchmark_text, replay_pending_uploads,
    run_storage_ab_upload_benchmark, run_storage_ab_upload_benchmark_with_options,
    save_observed_tailscale_link_state, upload_target_key, upload_worm_test_file,
    upload_worm_test_file_to_backend,
};
pub use producers::{
    MsSqlBackupProducer, PostgresBackupProducer, ProducerExecutionOptions, build_producer,
    build_producer_with_options,
};
pub use recovery_sheet::{
    KeyCheckEntry, RecoverySheetDatabase, RecoverySheetDocument, RecoverySheetFormat,
    build_restore_prepare_cli_command, compute_key_check_fingerprint,
    default_recovery_sheet_filename, generate_recovery_sheet, generate_recovery_sheet_with_env,
    render_recovery_sheet_html, render_recovery_sheet_markdown,
};
pub use run_lock::ExclusiveRunLock;
use run_profile::{RunKind, RunProfile, RunRecorder, StepProgress};
pub use schedule_clock::{ScheduleClock, ScheduleTimeBasis, switch_schedules_to_local_time};
use schedule_clock::{due_job_runs, due_schedule_runs};
use scheduled_runs::{ScheduledRun, ScheduledRuns};
pub use scheduler::{
    CutoverError, CutoverPhase, CutoverPreconditions, CutoverStateMachine,
    MIN_FOREIGN_QUIET_MINUTES, ScheduledAction, due_actions_at, due_actions_in_range,
    next_due_action_after, validate_action_for_mode,
};
pub use secrets::{
    ADMIN_TOKEN_VAULT_KEY, SecretSource, SecretVault, VAULT_FILE_NAME, VAULT_KEY_FILE_NAME,
    VaultError, clear_admin_token_in_vault, delete_secret, format_vault_access_hint,
    generate_secure_admin_token, list_vault_keys, resolve_admin_token, resolve_secret,
    resolve_secret_checked, save_admin_token_in_vault, save_secret, secret_source,
    validate_secret_key,
};
pub use service::{
    MAX_RING_LOG_BYTES, MAX_RING_LOG_LINES, MAX_SERVICE_LOG_BYTES, ServiceLogMakeWriter,
    TeeStderrLogMakeWriter, WINDOWS_SERVICE_NAME, append_service_log, classify_service_error_win32,
    push_ring_log_bytes, read_service_log_tail, render_systemd_unit,
    render_windows_service_commands, rotate_service_log_if_needed, service_log_path_for_config,
    snapshot_ring_log_lines,
};
pub use staging_acl::{
    StagingAclStatus, detect_local_mssql_service_account, ensure_mssql_staging_acl,
    format_staging_acl_fix_command, inspect_mssql_staging_acl, is_local_host,
    is_safe_staging_grant_target, mssql_windows_service_name,
};
pub use standby::{
    DisasterRestoreOutcome, DisasterRestoreRequest, HostHealthSnapshot,
    OWNED_RESTORE_TEST_DBS_FILE, RestoreTestOwnershipStore, SCRIPTS_DIR_ENV, STANDBY_STATE_FILE,
    StandbyDbRunResult, StandbyDbState, StandbyPromoteSummary, StandbyRestorePlan,
    StandbyStateStore, StandbySyncDecision, StandbyTargetExecutor, StandbyTaskRunSummary,
    build_safe_verification_db_name, build_standby_restore_plan, build_standby_undo_path,
    collect_host_health_snapshot, configured_scripts_dir,
    execute_one_time_disaster_restore_with_executor, execute_standby_task_with_executor,
    execute_standby_task_with_executor_opt, is_sensitive_env_key, plan_incremental_standby_sync,
    promote_standby_task_with_executor, resolve_script_invocation, run_custom_os_script,
    run_custom_os_script_in_dir, should_run_checkdb, standby_task_is_due,
    validate_mssql_restore_volume_space, validate_script_path_in_root,
};
pub use status::{
    ChainGenerationSummary, DaemonStatusReport, StatusCompressionBenchmarkSummary, StatusDbRow,
    StatusNextRun, StatusSmbStreaming, StatusUploadBenchmarkSummary, WatcherStatusSnapshot,
    build_database_chain_overview, collect_daemon_status, collect_daemon_status_from_store,
    compute_next_runs, format_bytes_human, load_watcher_status_snapshot, render_status_text,
};
pub use support::{
    DEFAULT_SUPPORT_WINDOW_DAYS, MAX_SUPPORT_BUNDLE_JSON_BYTES, MAX_SUPPORT_WINDOW_DAYS,
    MIN_SUPPORT_WINDOW_DAYS, RedactionSummary, SUPPORT_BUNDLE_SCHEMA_VERSION, SupportBundle,
    SupportBundleOptions, SupportRedactor, default_support_bundle_filename,
    generate_support_bundle, write_support_bundle_file,
};
pub use updater::{
    GitHubAsset, GitHubRelease, MAX_UPDATE_ASSET_BYTES, SelectedRelease, SemVer, TargetPlatform,
    UpdateApplyResult, UpdateCheckResult, UpdateError, apply_verified_update, check_for_updates,
    detect_platform_install_mode, parse_semver, select_latest_release, validate_download_url,
    validate_github_repo, verify_sha256sums_entry,
};
pub use web::{AppState, build_router, csv_escape_field};

/// Threshold (seconds without byte advance) after which an active storage transfer is flagged stalled.
pub const TRANSFER_STALL_THRESHOLD_SECS: u64 = 30;
/// Rolling window (seconds) used to calculate responsive live upload/verify throughput.
const TRANSFER_RATE_WINDOW_SECS: i64 = 15;

/// Live byte-level transfer telemetry for active WORM uploads and remote SHA-256 verification.
#[derive(Debug, Clone, Serialize)]
pub struct TransferProgressSnapshot {
    /// `"upload"` or `"verify_read"`.
    pub direction: String,
    /// 1-based number of the current file of a backup upload (archive, then repair data).
    /// `bytes_done` and `total_bytes` count all `file_count` files.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_index: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_count: Option<u8>,
    /// Size of the current file when it will be read back completely after its upload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_back_bytes: Option<u64>,
    pub bytes_done: u64,
    pub total_bytes: u64,
    pub percent: f64,
    /// Rolling throughput in MB/s (10^6 B/s).
    pub throughput_mb_s: f64,
    /// Rolling throughput in Mbit/s (`throughput_mb_s * 8.0`).
    pub throughput_mbit_s: f64,
    /// Estimated remaining seconds (`None` while stalled or throughput < 0.01 MB/s).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta_secs: Option<u64>,
    /// Timestamp of the most recent byte increase.
    pub last_progress_utc: DateTime<Utc>,
    /// True when no byte advance occurred for >= [`TRANSFER_STALL_THRESHOLD_SECS`] while incomplete.
    pub stalled: bool,
    /// Seconds elapsed since `last_progress_utc`.
    pub stall_secs: u64,
    /// Observed network path (e.g. `"Direct (192.168.1.50:41641)"`, `"DERP Relay (fra)"`, `"Offline LAN"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_path: Option<String>,
    /// True when Tailscale traffic is routed through a DERP relay.
    pub network_relayed: bool,
    /// The current file is transferred, even if more files of the backup follow.
    #[serde(skip)]
    file_done: bool,
    /// Internal rolling `(timestamp, bytes)` samples; never serialized.
    #[serde(skip)]
    samples: VecDeque<(DateTime<Utc>, u64)>,
    #[serde(skip)]
    started_at_utc: DateTime<Utc>,
}

impl TransferProgressSnapshot {
    fn new(
        direction: &str,
        bytes_done: u64,
        total_bytes: u64,
        now: DateTime<Utc>,
        network_path: Option<String>,
        network_relayed: bool,
    ) -> Self {
        let mut samples = VecDeque::with_capacity(64);
        samples.push_back((now, bytes_done));
        let eff_total = total_bytes.max(bytes_done);
        let percent = if eff_total > 0 {
            ((bytes_done as f64 / eff_total as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        Self {
            direction: direction.to_string(),
            file_index: None,
            file_count: None,
            read_back_bytes: None,
            bytes_done,
            total_bytes: eff_total,
            percent,
            throughput_mb_s: 0.0,
            throughput_mbit_s: 0.0,
            eta_secs: None,
            last_progress_utc: now,
            stalled: false,
            stall_secs: 0,
            network_path,
            network_relayed,
            file_done: false,
            samples,
            started_at_utc: now,
        }
    }

    fn record_sample(&mut self, bytes_done: u64, total_bytes: u64, now: DateTime<Utc>) {
        if bytes_done > self.bytes_done {
            self.last_progress_utc = now;
        }
        self.bytes_done = bytes_done;
        self.total_bytes = total_bytes.max(bytes_done);
        self.percent = if self.total_bytes > 0 {
            ((self.bytes_done as f64 / self.total_bytes as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        self.samples.push_back((now, bytes_done));
        let cutoff = now - chrono::Duration::seconds(TRANSFER_RATE_WINDOW_SECS);
        while self.samples.len() > 2 && self.samples.get(1).is_some_and(|(ts, _)| *ts <= cutoff) {
            self.samples.pop_front();
        }
        let (anchor_ts, anchor_bytes) = self
            .samples
            .front()
            .copied()
            .unwrap_or((self.started_at_utc, 0));
        let dt_ms = (now - anchor_ts).num_milliseconds().max(0) as f64;
        let delta_bytes = bytes_done.saturating_sub(anchor_bytes) as f64;
        if dt_ms >= 100.0 && delta_bytes > 0.0 {
            let secs = dt_ms / 1000.0;
            let mb_s = (delta_bytes / 1_000_000.0) / secs;
            self.throughput_mb_s = (mb_s * 100.0).round() / 100.0;
            self.throughput_mbit_s = (mb_s * 8.0 * 10.0).round() / 10.0;
            let remaining = self.total_bytes.saturating_sub(bytes_done) as f64;
            if remaining == 0.0 {
                self.eta_secs = Some(0);
            } else if mb_s >= 0.01 {
                self.eta_secs = Some((remaining / (mb_s * 1_000_000.0)).ceil() as u64);
            } else {
                self.eta_secs = None;
            }
        } else if bytes_done >= self.total_bytes && self.total_bytes > 0 {
            self.eta_secs = Some(0);
        }
        self.refresh_stall(now, true);
    }

    fn refresh_stall(&mut self, now: DateTime<Utc>, is_active: bool) {
        let elapsed = (now - self.last_progress_utc).num_seconds().max(0) as u64;
        self.stall_secs = elapsed;
        let incomplete = self.total_bytes == 0 || self.bytes_done < self.total_bytes;
        self.stalled =
            is_active && incomplete && !self.file_done && elapsed >= TRANSFER_STALL_THRESHOLD_SECS;
        if self.stalled {
            self.eta_secs = None;
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BackgroundJobStatus {
    pub operation_id: OperationId,
    pub action: ScheduledAction,
    pub state: String,
    pub started_at_utc: DateTime<Utc>,
    pub finished_at_utc: Option<DateTime<Utc>>,
    pub summary: Option<ActionRunSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase_detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_db: Option<String>,
    #[serde(default)]
    pub completed_dbs_count: usize,
    #[serde(default)]
    pub total_dbs_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_bytes_written: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_file_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging_last_modified_utc: Option<DateTime<Utc>>,
    /// Host-local active staging directory inspected on demand for byte progress; never serialized
    /// over HTTP JSON so server filesystem paths are not disclosed.
    #[serde(skip_serializing)]
    pub active_staging_dir: Option<PathBuf>,
    #[serde(default)]
    pub cancellable: bool,
    /// Inherent cancellability of the job type (preserved across temporary protected phases).
    #[serde(skip)]
    base_cancellable: bool,
    /// Non-null when an active job has temporarily crossed a non-interruptible Point of No Return
    /// (`active_log`, `committed_regular_full`, `uploading`, `restore_committing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_reason: Option<String>,
    #[serde(default)]
    pub cancel_requested: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_utc: Option<DateTime<Utc>>,
    /// Live byte-level upload / remote SHA-256 verification telemetry when transferring to WORM storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer: Option<TransferProgressSnapshot>,
    /// What the run was started for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<RunKind>,
    /// A finished standby sync without news. It leaves the list with the next sync of its mirror.
    #[serde(skip)]
    is_quiet_sync: bool,
    /// What the database server does during a restore or a check, and how far it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_progress: Option<DbProgress>,
    /// Observed network path from Tailscale / Offline-LAN preflight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_path: Option<String>,
    /// True when Tailscale is routing via a DERP relay.
    #[serde(default)]
    pub network_relayed: bool,
    /// Negotiated storage transport summary (e.g. `SMB3.1.1 · Aes128Gcm · 1024 KiB × 2 streams`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_detail: Option<String>,
    /// The page `/history/run/{operation_id}` shows the steps and the server load of this run.
    pub has_run_profile: bool,
    #[serde(skip)]
    recorder: Option<Arc<RunRecorder>>,
}

/// Step of a restore or check inside the database server.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DbProgress {
    /// Name of the step in the run profile, e.g. `restore_full`.
    pub step: String,
    /// Position among the backups of the same kind, from 1.
    pub part: usize,
    pub parts: usize,
    /// Whether SQL Server completes the restore after this backup, which can take long.
    #[serde(skip)]
    is_last: bool,
    #[serde(flatten)]
    pub progress: StepProgress,
}

impl BackgroundJobStatus {
    fn new_queued(
        operation_id: OperationId,
        action: ScheduledAction,
        job_id: Option<String>,
        job_name: Option<String>,
        cancellable: bool,
    ) -> Self {
        let now = Utc::now();
        Self {
            operation_id,
            action,
            state: "queued".to_string(),
            started_at_utc: now,
            finished_at_utc: None,
            summary: None,
            job_id,
            job_name,
            phase: Some("queued".to_string()),
            phase_detail: None,
            current_db: None,
            completed_dbs_count: 0,
            total_dbs_count: 0,
            active_pid: None,
            staging_bytes_written: None,
            staging_file_count: None,
            staging_last_modified_utc: None,
            active_staging_dir: None,
            cancellable,
            base_cancellable: cancellable,
            protected_reason: None,
            cancel_requested: false,
            updated_at_utc: Some(now),
            transfer: None,
            kind: None,
            is_quiet_sync: false,
            db_progress: None,
            network_path: None,
            network_relayed: false,
            transport_detail: None,
            has_run_profile: false,
            recorder: None,
        }
    }

    #[must_use]
    pub fn is_active(&self) -> bool {
        self.finished_at_utc.is_none()
            && matches!(self.state.as_str(), "queued" | "running" | "cancelling")
    }

    #[must_use]
    fn activity_sort_rank(&self) -> u8 {
        if self.finished_at_utc.is_some() {
            0
        } else if matches!(self.state.as_str(), "running" | "cancelling") {
            2
        } else {
            1
        }
    }
}

/// Non-interruptible commit/finalization phases where operator cancellation is refused cleanly
/// so database LSN/differential chains, WORM artifacts, and target databases stay intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProtectedCancelPhase {
    /// Non-copy-only `BACKUP LOG` is in flight or finalizing — aborting risks an LSN gap.
    ActiveLog = 1,
    /// Regular (non-copy-only) MS SQL `BACKUP DATABASE` already updated SQL Server's differential
    /// base and must finish publishing so subsequent DIFF backups remain restorable.
    CommittedRegularFull = 2,
    /// Atomic WORM `.part` upload/rename or dual-check cleanup is in flight.
    Uploading = 3,
    /// Database restore (`RESTORE DATABASE` / `pg_restore` / `DBCC CHECKDB` / session disconnect)
    /// has crossed the Point of No Return — interrupting mid-restore could leave a DB `RESTORING`.
    RestoreCommitting = 4,
}

impl ProtectedCancelPhase {
    fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::ActiveLog),
            2 => Some(Self::CommittedRegularFull),
            3 => Some(Self::Uploading),
            4 => Some(Self::RestoreCommitting),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveLog => "active_log",
            Self::CommittedRegularFull => "committed_regular_full",
            Self::Uploading => "uploading",
            Self::RestoreCommitting => "restore_committing",
        }
    }
}

/// Start of the names of all jobs that sync or check a mirror.
const STANDBY_JOB_PREFIX: &str = "Hotspare: ";
/// Applies the newest backups before a failover, followed by the mirror id.
pub(crate) const CATCH_UP_JOB_PREFIX: &str = "Catch up and take over: ";
/// Name of a failover job up to the ID of its mirror.
pub(crate) const FAILOVER_JOB_PREFIX: &str = "Hotspare Failover Promote: ";
/// Name of the job that switches from test to production.
pub(crate) const CUTOVER_JOB_NAME: &str = "Guided Cutover";

/// Bit flag inside `JobCancelHandle::state` indicating operator cancellation was requested.
const CANCEL_REQUESTED_BIT: u8 = 0x80;
/// Mask for the encoded `ProtectedCancelPhase` (`0` = cancellable, `1..=4` = protected phase).
const PROTECTED_PHASE_MASK: u8 = 0x0F;

/// Snapshot returned by [`JobCoordinator::list_jobs_snapshot`] with full-set aggregate counters
/// computed BEFORE display truncation so running jobs never vanish behind long queues.
#[derive(Debug, Clone)]
pub struct LiveJobsSnapshot {
    pub jobs: Vec<BackgroundJobStatus>,
    pub running_count: usize,
    pub queued_count: usize,
}

/// Cooperative cancellation signal shared between `JobCoordinator`, `executor`, `pipeline`,
/// `standby`, `restore`, and `archiver`.
///
/// Uses a single atomic CAS state word (`CANCEL_REQUESTED_BIT | PROTECTED_PHASE_MASK`) so crossing
/// a Point of No Return (`try_enter_protected_phase`) and requesting cancellation
/// (`try_request_cancel`) are mutually exclusive and completely free of TOCTOU races.
#[derive(Debug, Clone)]
pub struct JobCancelHandle {
    /// Mirror boolean passed to lower-level crates (`db2worm-archiver`, `db2worm-restore`,
    /// `sha256_file_with_cancel`); set atomically whenever `CANCEL_REQUESTED_BIT` transitions to 1.
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
    /// Combined atomic state: bit `0x80` = cancelled, bits `0x0F` = `Option<ProtectedCancelPhase>`.
    state: Arc<AtomicU8>,
    /// Becomes a cancellation as soon as the protected phase ends.
    stop_after_step: Arc<AtomicBool>,
}

impl Default for JobCancelHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl JobCancelHandle {
    #[must_use]
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            state: Arc::new(AtomicU8::new(0)),
            stop_after_step: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Unconditionally sets cancellation (primarily for tests); production handlers should prefer
    /// [`Self::try_request_cancel`] so Point-of-No-Return transitions remain atomic.
    pub fn request_cancel(&self) {
        let _ = self.state.fetch_or(CANCEL_REQUESTED_BIT, Ordering::AcqRel);
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Atomically requests cancellation ONLY IF no `ProtectedCancelPhase` is currently active.
    pub fn try_request_cancel(&self) -> Result<(), ProtectedCancelPhase> {
        loop {
            let cur = self.state.load(Ordering::Acquire);
            let phase_bits = cur & PROTECTED_PHASE_MASK;
            if phase_bits != 0 {
                return Err(ProtectedCancelPhase::from_u8(phase_bits)
                    .unwrap_or(ProtectedCancelPhase::RestoreCommitting));
            }
            if cur & CANCEL_REQUESTED_BIT != 0 {
                return Ok(());
            }
            let next = cur | CANCEL_REQUESTED_BIT;
            if self
                .state
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.cancelled.store(true, Ordering::Release);
                self.notify.notify_waiters();
                return Ok(());
            }
        }
    }

    /// Cancels as soon as no step is protected any more. Work that may be cut off inside a protected
    /// phase ends earlier through [`Self::wait_stop_requested`].
    pub(crate) fn request_stop_after_step(&self) {
        self.stop_after_step.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
        // The phase may have ended before the flag was set.
        let _ = self.try_request_cancel();
    }

    pub(crate) async fn wait_stop_requested(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() || self.stop_after_step.load(Ordering::SeqCst) {
                return;
            }
            notified.await;
        }
    }

    /// Atomically enters a Point-of-No-Return phase ONLY IF operator cancellation has NOT been
    /// requested yet. Returns `false` if already cancelled (caller MUST abort before DB commit).
    #[must_use]
    pub fn try_enter_protected_phase(&self, phase: ProtectedCancelPhase) -> bool {
        let target = phase as u8;
        loop {
            let cur = self.state.load(Ordering::Acquire);
            if cur & CANCEL_REQUESTED_BIT != 0 {
                return false;
            }
            if self
                .state
                .compare_exchange(cur, target, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        (self.state.load(Ordering::Acquire) & CANCEL_REQUESTED_BIT) != 0
    }

    #[must_use]
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancelled)
    }

    #[must_use]
    pub fn cancel_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    pub fn set_protected_phase(&self, phase: Option<ProtectedCancelPhase>) {
        let phase_bits = phase.map_or(0, |p| p as u8);
        loop {
            let cur = self.state.load(Ordering::Acquire);
            let next = (cur & CANCEL_REQUESTED_BIT) | phase_bits;
            if self
                .state
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if phase.is_none() && self.stop_after_step.load(Ordering::SeqCst) {
                    let _ = self.try_request_cancel();
                }
                return;
            }
        }
    }

    #[must_use]
    pub fn protected_phase(&self) -> Option<ProtectedCancelPhase> {
        ProtectedCancelPhase::from_u8(self.state.load(Ordering::Acquire) & PROTECTED_PHASE_MASK)
    }

    pub fn set_irreplaceable_log_active(&self, active: bool) {
        if active {
            self.set_protected_phase(Some(ProtectedCancelPhase::ActiveLog));
        } else if self.protected_phase() == Some(ProtectedCancelPhase::ActiveLog) {
            self.set_protected_phase(None);
        }
    }

    #[must_use]
    pub fn is_irreplaceable_log_active(&self) -> bool {
        self.protected_phase() == Some(ProtectedCancelPhase::ActiveLog)
    }

    pub async fn wait_cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
            if self.is_cancelled() {
                return;
            }
        }
    }
}

/// Lightweight cloneable handle passed into running backup & restore pipelines for live phase, DB,
/// PID, staging-byte observability, and race-free Point-of-No-Return cooperative cancellation.
#[derive(Debug, Clone)]
pub struct JobProgressHandle {
    op_id: OperationId,
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    cancel: JobCancelHandle,
    log_deferral: Option<LogDeferral>,
    real_sample: Option<Arc<real_benchmark::RealSampleSlot>>,
}

impl JobProgressHandle {
    fn with_real_sample(mut self, slot: Option<Arc<real_benchmark::RealSampleSlot>>) -> Self {
        self.real_sample = slot;
        self
    }

    /// Set while a benchmark with real data waits for a sample from this backup.
    pub(crate) fn real_sample(&self) -> Option<&Arc<real_benchmark::RealSampleSlot>> {
        self.real_sample.as_ref()
    }

    pub(crate) fn with_log_deferral(mut self, deferral: Option<LogDeferral>) -> Self {
        self.log_deferral = deferral;
        self
    }

    /// Set for LOG backups in their own lane: busy databases are left out and repeated later.
    pub(crate) fn log_deferral(&self) -> Option<&LogDeferral> {
        self.log_deferral.as_ref()
    }

    #[must_use]
    pub(crate) fn operation_id(&self) -> OperationId {
        self.op_id
    }

    #[must_use]
    pub fn cancel_handle(&self) -> &JobCancelHandle {
        &self.cancel
    }

    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub async fn wait_cancelled(&self) {
        self.cancel.wait_cancelled().await;
    }

    /// Waits for operator cancellation ONLY while no protected commit phase is active.
    pub async fn wait_cancelled_while_unprotected(&self) {
        loop {
            self.cancel.wait_cancelled().await;
            if self.cancel.protected_phase().is_none() {
                return;
            }
            std::future::pending::<()>().await;
        }
    }

    /// Atomically enters a Point-of-No-Return phase (e.g. `RestoreCommitting`) iff not already
    /// cancelled, immediately updating `cancellable = false` and `protected_reason` for the UI.
    #[must_use]
    pub fn try_enter_protected_phase(&self, phase: ProtectedCancelPhase) -> bool {
        if !self.cancel.try_enter_protected_phase(phase) {
            return false;
        }
        self.sync_protected_ui(Some(phase));
        true
    }

    pub fn set_protected_phase(&self, phase: Option<ProtectedCancelPhase>) {
        self.cancel.set_protected_phase(phase);
        self.sync_protected_ui(phase);
    }

    fn sync_protected_ui(&self, phase: Option<ProtectedCancelPhase>) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            entry.protected_reason = phase.map(|p| p.as_str().to_string());
            entry.cancellable = entry.base_cancellable && phase.is_none();
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    #[must_use]
    pub fn protected_phase(&self) -> Option<ProtectedCancelPhase> {
        self.cancel.protected_phase()
    }

    pub fn set_irreplaceable_log_active(&self, active: bool) {
        self.cancel.set_irreplaceable_log_active(active);
        self.sync_protected_ui(self.cancel.protected_phase());
    }

    pub fn set_phase(&self, phase: &str, detail: Option<String>) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            if let Some(ref recorder) = entry.recorder {
                recorder.enter(phase);
            }
            entry.db_progress = (phase == run_profile::PHASE_CHECKDB).then(|| DbProgress {
                step: phase.to_string(),
                part: 1,
                parts: 1,
                is_last: true,
                progress: StepProgress::default(),
            });
            entry.phase = Some(phase.to_string());
            if detail.is_some() {
                entry.phase_detail = detail;
            }
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    pub fn set_current_db(&self, db: Option<String>, completed: usize, total: usize) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            if let Some(ref recorder) = entry.recorder {
                recorder.set_database(db.clone());
            }
            entry.current_db = db;
            entry.completed_dbs_count = completed;
            entry.total_dbs_count = total;
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    /// Changes the database of the next steps and keeps the count of finished databases.
    pub(crate) fn switch_database(&self, db: &str) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            if let Some(ref recorder) = entry.recorder {
                recorder.set_database(Some(db.to_string()));
            }
            entry.current_db = Some(db.to_string());
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    /// Whether a statement runs that [`Self::update_statement_progress`] has a use for.
    pub(crate) fn wants_statement_progress(&self) -> bool {
        self.jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&self.op_id.to_string())
            .is_some_and(|entry| entry.db_progress.is_some())
    }

    /// Starts the restore of `files[index]` as a step of its own.
    pub(crate) fn begin_restore_step(
        &self,
        files: &[(db2worm_core::BackupKind, String)],
        index: usize,
    ) {
        use db2worm_core::BackupKind;
        let Some((kind, path)) = files.get(index) else {
            return;
        };
        let step = match kind {
            BackupKind::Full => run_profile::PHASE_RESTORE_FULL,
            BackupKind::Diff => run_profile::PHASE_RESTORE_DIFF,
            BackupKind::Log => run_profile::PHASE_RESTORE_LOG,
        };
        let of_kind =
            |files: &[(BackupKind, String)]| files.iter().filter(|f| f.0 == *kind).count();
        let size = std::fs::metadata(path).map_or(0, |file| file.len());
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            let (part, parts) = (of_kind(&files[..=index]), of_kind(files));
            let progress = StepProgress {
                percent: (parts > 1).then(|| (part - 1) as f64 * 100.0 / parts as f64),
                remaining_secs: None,
            };
            if let Some(ref recorder) = entry.recorder {
                recorder.enter(step);
                recorder.set_progress(progress);
                if size > 0 {
                    recorder.add_bytes(&[step], size);
                }
            }
            entry.phase = Some("restoring_db".to_string());
            entry.db_progress = Some(DbProgress {
                step: step.to_string(),
                part,
                parts,
                is_last: index + 1 == files.len(),
                progress,
            });
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    /// Notes how far the database server is with the current restore or check.
    pub(crate) fn update_statement_progress(&self, state: &db2worm_db_mssql::StatementProgress) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = g.get_mut(&self.op_id.to_string()) else {
            return;
        };
        let Some(ref mut db) = entry.db_progress else {
            return;
        };
        let percent = state.percent.clamp(0.0, 100.0);
        let remaining_secs = state.remaining_ms.map(|ms| ms / 1000).filter(|s| *s > 0);
        let is_log_or_diff = [
            run_profile::PHASE_RESTORE_DIFF,
            run_profile::PHASE_RESTORE_LOG,
        ]
        .contains(&db.step.as_str());
        if db.step == run_profile::PHASE_CHECKDB {
            // CHECKDB counts from 0 again in each of its parts. The tables take nearly all the time.
            if state.command == "DBCC TABLE CHECK" {
                db.progress = StepProgress {
                    percent: Some(percent),
                    remaining_secs,
                };
            } else {
                db.progress.remaining_secs = None;
            }
        } else if !state.command.starts_with("RESTORE") {
            return;
        } else if is_log_or_diff && db.is_last && percent >= 100.0 {
            // Everything is read. SQL Server now rolls back what was open at the end of the backup.
            if let Some(ref recorder) = entry.recorder {
                recorder.enter(run_profile::PHASE_RESTORE_FINISH);
            }
            db.step = run_profile::PHASE_RESTORE_FINISH.to_string();
            (db.part, db.parts) = (1, 1);
            db.progress = StepProgress::default();
        } else if db.parts > 1 {
            let done = (db.part - 1) as f64 + percent / 100.0;
            db.progress.percent = Some(done * 100.0 / db.parts as f64);
        } else {
            if !is_log_or_diff && let Some(ref recorder) = entry.recorder {
                db.step = recorder.on_full_restore(percent);
            }
            let is_copying = db.step != run_profile::PHASE_RESTORE_FILES
                && db.step != run_profile::PHASE_RESTORE_FINISH;
            db.progress = StepProgress {
                percent: is_copying.then_some(percent),
                remaining_secs: remaining_secs.filter(|_| is_copying),
            };
        }
        if let Some(ref recorder) = entry.recorder {
            recorder.set_progress(db.progress);
        }
        entry.updated_at_utc = Some(Utc::now());
    }

    fn with_recorder(&self, record: impl FnOnce(&RunRecorder)) {
        let recorder = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&self.op_id.to_string())
            .and_then(|entry| entry.recorder.clone());
        if let Some(recorder) = recorder {
            record(&recorder);
        }
    }

    /// Notes how much data the latest step with one of `phases` worked on.
    pub(crate) fn add_step_bytes(&self, phases: &[&str], bytes: u64) {
        self.with_recorder(|recorder| recorder.add_bytes(phases, bytes));
    }

    pub(crate) fn fail_step(&self, phases: &[&str], error: &str) {
        self.with_recorder(|recorder| recorder.fail_step(phases, error));
    }

    pub(crate) fn set_encrypted(&self, encrypted: bool) {
        self.with_recorder(|recorder| recorder.set_encrypted(encrypted));
    }

    /// Times work that runs beside the current phase.
    pub(crate) fn begin_side_step(&self, phase: &str) {
        self.with_recorder(|recorder| recorder.begin_side_step(phase));
    }

    /// Ends a step that is over before the next phase begins.
    pub(crate) fn end_step(&self, phase: &str) {
        self.with_recorder(|recorder| recorder.end_step(phase));
    }

    pub fn set_staging_dir(&self, dir: Option<PathBuf>) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            entry.active_staging_dir = dir;
            if entry.active_staging_dir.is_none() {
                entry.staging_bytes_written = None;
                entry.staging_file_count = None;
                entry.staging_last_modified_utc = None;
            }
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    pub fn set_active_pid(&self, pid: Option<u32>) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            entry.active_pid = pid;
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    pub fn set_network_path(&self, path: Option<String>, relayed: bool) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            entry.network_path = path.clone();
            entry.network_relayed = relayed;
            if let Some(ref mut tr) = entry.transfer {
                tr.network_path = path;
                tr.network_relayed = relayed;
            }
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    /// Whether bytes moved to or from the storage within the last seconds.
    pub(crate) fn is_transferring(&self) -> bool {
        let g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        g.get(&self.op_id.to_string())
            .and_then(|entry| entry.transfer.as_ref())
            .is_some_and(|tr| {
                tr.bytes_done < tr.total_bytes
                    && Utc::now() - tr.last_progress_utc < chrono::Duration::seconds(10)
            })
    }

    pub fn set_transport_detail(&self, detail: Option<String>) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            entry.transport_detail = detail;
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    /// Records a storage progress event. Within a backup upload the bytes count over all its files.
    pub fn record_transfer(&self, event: db2worm_storage::TransferProgress) {
        let Some(plan) = event.plan else {
            self.update_transfer_progress(event.direction, event.bytes_done, event.total_bytes);
            return;
        };
        self.update_transfer_progress(
            event.direction,
            plan.bytes_before.saturating_add(event.bytes_done),
            plan.bytes_all,
        );
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(tr) = g
            .get_mut(&self.op_id.to_string())
            .and_then(|entry| entry.transfer.as_mut())
        {
            tr.file_done = event.bytes_done >= event.total_bytes;
            tr.file_index = Some(plan.file_index);
            tr.file_count = Some(plan.file_count);
            tr.read_back_bytes = (plan.read_back
                && event.direction == db2worm_storage::TransferDirection::Upload)
                .then_some(event.total_bytes);
        }
    }

    pub fn update_transfer_progress(
        &self,
        direction: db2worm_storage::TransferDirection,
        bytes_done: u64,
        total_bytes: u64,
    ) {
        let dir_str = match direction {
            db2worm_storage::TransferDirection::Upload => "upload",
            db2worm_storage::TransferDirection::VerifyRead => "verify_read",
            db2worm_storage::TransferDirection::Download => "download",
        };
        let now = Utc::now();
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            if let Some(ref recorder) = entry.recorder {
                recorder.on_transfer(direction, bytes_done);
            }
            let need_reset = entry
                .transfer
                .as_ref()
                .is_none_or(|tr| tr.direction != dir_str || bytes_done < tr.bytes_done);
            if need_reset {
                entry.transfer = Some(TransferProgressSnapshot::new(
                    dir_str,
                    bytes_done,
                    total_bytes,
                    now,
                    entry.network_path.clone(),
                    entry.network_relayed,
                ));
            } else if let Some(ref mut tr) = entry.transfer {
                tr.network_path = entry.network_path.clone();
                tr.network_relayed = entry.network_relayed;
                tr.record_sample(bytes_done, total_bytes, now);
            }
            if let (Some(recorder), Some(tr)) = (&entry.recorder, &entry.transfer) {
                recorder.set_progress(StepProgress {
                    percent: Some(tr.percent),
                    remaining_secs: tr.eta_secs,
                });
            }
            entry.updated_at_utc = Some(now);
        }
    }

    pub fn clear_transfer_progress(&self) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            entry.transfer = None;
            entry.updated_at_utc = Some(Utc::now());
        }
    }

    /// Backdates the active transfer's `last_progress_utc` by `age_secs` and immediately refreshes
    /// stall detection (used by `db2worm-lab` and unit tests to exercise stalled-transfer UI states).
    pub fn set_transfer_last_progress_age(&self, age_secs: u64) {
        let now = Utc::now();
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&self.op_id.to_string()) {
            let active = entry.is_active();
            if let Some(ref mut tr) = entry.transfer {
                tr.last_progress_utc = now - chrono::Duration::seconds(age_secs.min(86_400) as i64);
                tr.refresh_stall(now, active);
                entry.updated_at_utc = Some(now);
            }
        }
    }
}

/// Records steps and server load of a run that a command starts outside the service.
///
/// Dropped without [`Self::finish`], the run leaves no record.
pub struct CommandRun {
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    op_id: OperationId,
    recorder: Arc<RunRecorder>,
}

impl CommandRun {
    #[must_use]
    pub fn start(
        op_id: OperationId,
        action: ScheduledAction,
        kind: run_profile::RunKind,
        name: Option<String>,
    ) -> Self {
        Self::start_job(op_id, action, kind, None, name)
    }

    /// Like [`Self::start`], for a backup job: its pages find the run by the ID.
    #[must_use]
    pub fn start_job(
        op_id: OperationId,
        action: ScheduledAction,
        kind: run_profile::RunKind,
        id: Option<String>,
        name: Option<String>,
    ) -> Self {
        let recorder = RunRecorder::start(action, kind, id.clone(), name.clone());
        let mut status = BackgroundJobStatus::new_queued(op_id, action, id, name, false);
        status.recorder = Some(Arc::clone(&recorder));
        Self {
            jobs: Arc::new(Mutex::new(HashMap::from([(op_id.to_string(), status)]))),
            op_id,
            recorder,
        }
    }

    #[must_use]
    pub fn progress(&self) -> JobProgressHandle {
        JobProgressHandle {
            op_id: self.op_id,
            jobs: Arc::clone(&self.jobs),
            cancel: JobCancelHandle::new(),
            log_deferral: None,
            real_sample: None,
        }
    }

    /// For work that only gets its operation ID on the way. Handles from [`Self::progress`] stay
    /// valid only if they are taken afterwards.
    #[must_use]
    pub(crate) fn renamed(mut self, op_id: OperationId) -> Self {
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(mut status) = jobs.remove(&self.op_id.to_string()) {
            status.operation_id = op_id;
            jobs.insert(op_id.to_string(), status);
        }
        drop(jobs);
        self.op_id = op_id;
        self
    }

    pub fn finish(self, catalog: &Mutex<CatalogStore>, succeeded: bool) {
        self.store(catalog, if succeeded { "completed" } else { "failed" });
    }

    /// For a run that was stopped before it was done.
    pub fn finish_cancelled(self, catalog: &Mutex<CatalogStore>) {
        self.store(catalog, "cancelled");
    }

    fn store(self, catalog: &Mutex<CatalogStore>, state: &str) {
        store_run_profile(catalog, self.op_id, &self.recorder.finish(state));
    }

    /// Like [`Self::finish`], but only for a run that took at least `min`.
    pub fn finish_if_slower(self, catalog: &Mutex<CatalogStore>, min: Duration, succeeded: bool) {
        if self.recorder.snapshot().duration_ms >= min.as_millis() as u64 {
            self.finish(catalog, succeeded);
        }
    }
}

/// Outcome returned by [`JobCoordinator::cancel_job`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelJobOutcome {
    /// Job was still queued (had not started executing) and was cancelled immediately.
    CancelledImmediately,
    /// Job is actively executing and has been signalled to abort cleanly & clean staging.
    CancellationRequested,
    /// Job is currently inside an irreplaceable non-copy-only `BACKUP LOG` commit window and cannot be aborted.
    ProtectedActiveLog,
    /// Regular (non-copy-only) MS SQL `FULL` has already updated the differential base and must finish publishing.
    ProtectedRegularFull,
    /// Atomic WORM upload/cleanup is in flight and cannot be interrupted without risking a locked `.part` file.
    ProtectedUploading,
    /// Database restore (`RESTORE DATABASE` / `pg_restore` / `DBCC CHECKDB`) has already crossed
    /// the Point of No Return and must finish cleanly so the target database stays consistent.
    ProtectedRestoreCommitting,
    /// Job already finished with the given terminal state.
    AlreadyFinished(String),
    /// Job is not cancellable (e.g., an internal atomic cutover or failover promote).
    NotCancellable,
    /// No tracked job matches the provided operation ID.
    NotFound,
}

/// Inspects an active per-operation staging/restore work directory (bounded to depth 3 and 128
/// entries, never following symlinks) to compute live bytes written, file count, and latest write
/// timestamp without exposing host filesystem paths.
#[must_use]
pub fn inspect_staging_dir_progress(dir: &Path) -> Option<(u64, usize, Option<DateTime<Utc>>)> {
    let mut total_bytes: u64 = 0;
    let mut file_count: usize = 0;
    let mut latest_mod: Option<DateTime<Utc>> = None;
    let mut visited: usize = 0;
    let mut stack: Vec<(PathBuf, u8)> = vec![(dir.to_path_buf(), 0)];
    let mut read_any_root = false;

    while let Some((cur, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&cur) else {
            continue;
        };
        if depth == 0 {
            read_any_root = true;
        }
        for entry in entries.flatten() {
            if visited >= 128 {
                break;
            }
            visited += 1;
            let name = entry.file_name();
            if name.to_string_lossy() == STAGING_MARKER_FILE {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if depth < 3 {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            file_count += 1;
            if let Ok(mod_time) = meta.modified() {
                let dt: DateTime<Utc> = mod_time.into();
                if latest_mod.is_none_or(|prev| dt > prev) {
                    latest_mod = Some(dt);
                }
            }
        }
    }
    read_any_root.then_some((total_bytes, file_count, latest_mod))
}

fn non_overlap_key_for_action(
    scope: &str,
    action: ScheduledAction,
    allow_cutover_override: bool,
) -> Option<String> {
    if allow_cutover_override {
        return None;
    }
    match action {
        ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular => {
            Some(format!("{scope}:full"))
        }
        ScheduledAction::Diff => Some(format!("{scope}:diff")),
        ScheduledAction::RestoreTest => Some(format!("{scope}:restore_test")),
        // LOGs only deduplicate while queued so an ongoing FULL never drops a scheduled LOG window.
        ScheduledAction::Log => None,
    }
}

fn infer_serialized_task_label(dedup_key: &str) -> String {
    let lower = dedup_key.trim().to_ascii_lowercase();
    if lower.starts_with("benchmark:") {
        "Compression Benchmark".to_string()
    } else if lower.starts_with("cutover:") {
        CUTOVER_JOB_NAME.to_string()
    } else if lower.starts_with("catalog:") {
        "WORM Catalog Reconstruction".to_string()
    } else if let Some(target) = lower.strip_prefix("promote:") {
        format!("{FAILOVER_JOB_PREFIX}{target}")
    } else {
        dedup_key.to_string()
    }
}

const MAX_RETAINED_COORDINATOR_JOBS: usize = 256;

struct RunningCountGuard {
    counter: Arc<AtomicUsize>,
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    queued_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    active_non_overlap_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    cancel_handles: Arc<Mutex<HashMap<String, JobCancelHandle>>>,
    /// A sync and a manual check of the same mirror can wait or run at the same time.
    active_standby_tasks: Arc<Mutex<HashSet<(String, OperationId)>>>,
    op_id: OperationId,
    dedup_key: String,
    non_overlap_key: Option<String>,
    standby_task_key: Option<String>,
    completed: bool,
}

impl RunningCountGuard {
    fn mark_completed(&mut self) {
        self.completed = true;
    }
}

impl Drop for RunningCountGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
        {
            let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
            if q.get(&self.dedup_key).copied() == Some(self.op_id) {
                q.remove(&self.dedup_key);
            }
        }
        if let Some(ref no_key) = self.non_overlap_key {
            let mut active = self
                .active_non_overlap_keys
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if active.get(no_key).copied() == Some(self.op_id) {
                active.remove(no_key);
            }
        }
        self.cancel_handles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.op_id.to_string());
        if let Some(ref sb_key) = self.standby_task_key {
            self.active_standby_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&(sb_key.clone(), self.op_id));
        }
        if !self.completed {
            let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = g.get_mut(&self.op_id.to_string())
                && entry.finished_at_utc.is_none()
            {
                entry.state = "panicked".to_string();
                entry.phase = Some("failed".to_string());
                entry.active_pid = None;
                entry.active_staging_dir = None;
                entry.finished_at_utc = Some(Utc::now());
                entry.updated_at_utc = entry.finished_at_utc;
                entry.has_run_profile = false;
                entry.recorder = None;
            }
        }
    }
}

fn store_run_profile(
    catalog: &Mutex<CatalogStore>,
    op_id: OperationId,
    profile: &RunProfile,
) -> bool {
    let stored = (|| -> Result<(), String> {
        let summary = serde_json::to_string(profile).map_err(|e| e.to_string())?;
        let samples = serde_json::to_string(&profile.samples).map_err(|e| e.to_string())?;
        catalog
            .lock()
            .map_err(|_| "catalog mutex poisoned".to_string())?
            .record_run_profile(&RunProfileRow {
                operation_id: op_id.to_string(),
                started_at_utc: profile.started_at_utc,
                is_log: profile.is_minor(),
                is_backup: profile.is_backup(),
                summary_json: summary,
                samples_json: samples,
            })
            .map_err(|e| e.to_string())
    })();
    if let Err(ref error) = stored {
        warn!(operation_id = %op_id, error, "Cannot store the step times of this run; the run itself is not affected");
    }
    stored.is_ok()
}

/// Optional per-run storage target and one-time credential override for Wizard 3 one-time
/// Disaster Recovery restores when recovering from a different WORM target than saved in
/// `db2worm.toml`.
#[derive(Debug)]
pub struct DisasterStorageOverride {
    pub network_profile: db2worm_core::NetworkProfile,
    pub tailscale_target_ip: Option<String>,
    pub storage: StorageTargetConfig,
    /// When `false` (unsaved remote target, #92), never fall back to stored Vault/env SMB or S3 secrets.
    pub allow_stored_storage_secrets: bool,
    pub s3_keys_override: Option<(db2worm_core::SecretString, db2worm_core::SecretString)>,
}

/// Daemon-owned background job coordinator (#13, #60, #61, #62, #88, #104, #124):
/// - Owns manual & scheduled backup jobs (legacy & named `[[jobs]]`), standby syncs, and operator
///   tasks so closing a browser tab never aborts an active run.
/// - Runs jobs in the [`ExecutionLanes`] (heavy work one by one, LOG backups beside it), atomically coalesces duplicate queued `(scope, action)`
///   dispatches, and prevents overlapping FULL/DIFF/RestoreTest jobs from stacking behind an active run.
/// - Tracks live phases, active DBs, subprocess PIDs, staging byte progress, and safe operator cancellation.
/// - Caps retained job statuses (256) with O(1) lookup, panic-safe RAII `running_count`/key release,
///   and non-wedging eviction of finished entries.
/// - Exposes last scheduler tick timestamp and running job count to `/health`.
/// - Drains in-flight jobs cleanly on `SIGINT`/`SIGTERM` shutdown.
pub struct JobCoordinator {
    lanes: ExecutionLanes,
    /// LOG runs that already have a repetition waiting for a busy database.
    pending_log_repeats: Arc<Mutex<HashSet<String>>>,
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    job_order: Mutex<VecDeque<String>>,
    queued_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    active_non_overlap_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    cancel_handles: Arc<Mutex<HashMap<String, JobCancelHandle>>>,
    /// A sync and a manual check of the same mirror can wait or run at the same time.
    active_standby_tasks: Arc<Mutex<HashSet<(String, OperationId)>>>,
    last_standby_dispatched: Arc<Mutex<HashMap<String, DateTime<Utc>>>>,
    last_tick_utc: Mutex<Option<DateTime<Utc>>>,
    running_count: Arc<AtomicUsize>,
    shutting_down: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
}

async fn wait_for_shutdown_flag(flag: &AtomicBool, notify: &Notify) {
    loop {
        let notified = notify.notified();
        if flag.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
        if flag.load(Ordering::SeqCst) {
            return;
        }
    }
}

impl Default for JobCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl JobCoordinator {
    #[must_use]
    pub fn new() -> Self {
        Self {
            lanes: ExecutionLanes::default(),
            pending_log_repeats: Arc::new(Mutex::new(HashSet::new())),
            jobs: Arc::new(Mutex::new(HashMap::new())),
            job_order: Mutex::new(VecDeque::new()),
            queued_keys: Arc::new(Mutex::new(HashMap::new())),
            active_non_overlap_keys: Arc::new(Mutex::new(HashMap::new())),
            cancel_handles: Arc::new(Mutex::new(HashMap::new())),
            active_standby_tasks: Arc::new(Mutex::new(HashSet::new())),
            last_standby_dispatched: Arc::new(Mutex::new(HashMap::new())),
            last_tick_utc: Mutex::new(None),
            running_count: Arc::new(AtomicUsize::new(0)),
            shutting_down: Arc::new(AtomicBool::new(false)),
            shutdown_notify: Arc::new(Notify::new()),
        }
    }

    #[must_use]
    pub fn lanes(&self) -> &ExecutionLanes {
        &self.lanes
    }

    pub fn mark_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
    }

    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn record_tick(&self, now: DateTime<Utc>) {
        let mut g = self.last_tick_utc.lock().unwrap_or_else(|p| p.into_inner());
        *g = Some(now);
    }

    #[must_use]
    pub fn last_tick_utc(&self) -> Option<DateTime<Utc>> {
        *self.last_tick_utc.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[must_use]
    pub fn running_jobs_count(&self) -> usize {
        self.running_count.load(Ordering::SeqCst)
    }

    #[must_use]
    pub fn is_standby_task_active(&self, task_id: &str) -> bool {
        let key = task_id.trim().to_ascii_lowercase();
        self.active_standby_tasks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|(active, _)| *active == key)
    }

    pub fn record_standby_dispatch(&self, task_id: &str, now: DateTime<Utc>) {
        let key = task_id.trim().to_ascii_lowercase();
        self.last_standby_dispatched
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key, now);
    }

    #[must_use]
    pub fn last_standby_dispatched(&self, task_id: &str) -> Option<DateTime<Utc>> {
        let key = task_id.trim().to_ascii_lowercase();
        self.last_standby_dispatched
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            .copied()
    }

    #[must_use]
    pub fn job_status(&self, id: OperationId) -> Option<BackgroundJobStatus> {
        self.job_status_by_str(&id.to_string())
    }

    #[must_use]
    pub fn job_status_by_str(&self, id: &str) -> Option<BackgroundJobStatus> {
        self.jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id.trim())
            .cloned()
    }

    /// Returns a job status enriched with live staging-folder byte progress (blocking filesystem
    /// stat — call via `spawn_blocking` from HTTP handlers).
    #[must_use]
    pub fn job_status_with_live_stats(&self, id: &str) -> Option<BackgroundJobStatus> {
        let mut status = self.job_status_by_str(id)?;
        Self::hydrate_live_staging_stats(&mut status);
        Some(status)
    }

    /// Lists up to `limit` tracked coordinator jobs, pinning running/cancelling entries strictly
    /// above queued entries and newest finished entries, while returning accurate `running_count`
    /// and `queued_count` across the full tracked set before truncation.
    #[must_use]
    pub fn list_jobs_snapshot(&self, limit: usize) -> LiveJobsSnapshot {
        let mut list: Vec<BackgroundJobStatus> = {
            let jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            let order = self.job_order.lock().unwrap_or_else(|p| p.into_inner());
            order
                .iter()
                .rev()
                .filter_map(|k| jobs.get(k).cloned())
                .collect()
        };
        let running_count = list
            .iter()
            .filter(|j| {
                j.finished_at_utc.is_none() && matches!(j.state.as_str(), "running" | "cancelling")
            })
            .count();
        let queued_count = list
            .iter()
            .filter(|j| j.finished_at_utc.is_none() && j.state == "queued")
            .count();
        list.sort_by(|a, b| {
            b.activity_sort_rank()
                .cmp(&a.activity_sort_rank())
                .then_with(|| b.started_at_utc.cmp(&a.started_at_utc))
        });
        list.truncate(limit);
        for item in &mut list {
            Self::hydrate_live_staging_stats(item);
        }
        LiveJobsSnapshot {
            jobs: list,
            running_count,
            queued_count,
        }
    }

    /// Lists up to `limit` tracked coordinator jobs enriched with live staging-folder progress.
    #[must_use]
    pub fn list_jobs_with_live_stats(&self, limit: usize) -> Vec<BackgroundJobStatus> {
        self.list_jobs_snapshot(limit).jobs
    }

    fn hydrate_live_staging_stats(status: &mut BackgroundJobStatus) {
        let active = status.is_active();
        if active
            && let Some(ref dir) = status.active_staging_dir
            && let Some((bytes, count, last_mod)) = inspect_staging_dir_progress(dir)
        {
            status.staging_bytes_written = Some(bytes);
            status.staging_file_count = Some(count);
            status.staging_last_modified_utc = last_mod;
        }
        if let Some(ref mut tr) = status.transfer {
            tr.refresh_stall(Utc::now(), active);
        }
    }

    /// Requests safe cancellation of a queued or running job.
    ///
    /// Refuses cancellation when an irreplaceable non-copy-only `BACKUP LOG` is in flight so LSN
    /// chains are never broken. Queued jobs cancel immediately without entering a lane.
    pub fn cancel_job(&self, id: &str, catalog: &Mutex<CatalogStore>) -> CancelJobOutcome {
        let key = id.trim();
        let cancel_opt = self
            .cancel_handles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(key)
            .cloned();

        let (op_id, label, action, outcome) = {
            let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = jobs.get_mut(key) else {
                return CancelJobOutcome::NotFound;
            };
            if entry.finished_at_utc.is_some() {
                return CancelJobOutcome::AlreadyFinished(entry.state.clone());
            }
            if !entry.base_cancellable {
                return CancelJobOutcome::NotCancellable;
            }
            let Some(handle) = cancel_opt else {
                return CancelJobOutcome::AlreadyFinished(entry.state.clone());
            };
            if let Err(protected) = handle.try_request_cancel() {
                return match protected {
                    ProtectedCancelPhase::ActiveLog => CancelJobOutcome::ProtectedActiveLog,
                    ProtectedCancelPhase::CommittedRegularFull => {
                        CancelJobOutcome::ProtectedRegularFull
                    }
                    ProtectedCancelPhase::Uploading => CancelJobOutcome::ProtectedUploading,
                    ProtectedCancelPhase::RestoreCommitting => {
                        CancelJobOutcome::ProtectedRestoreCommitting
                    }
                };
            }
            entry.cancel_requested = true;
            let now = Utc::now();
            entry.updated_at_utc = Some(now);
            let lbl = entry
                .job_name
                .clone()
                .or_else(|| entry.job_id.clone())
                .unwrap_or_else(|| format!("{:?}", entry.action));
            let act = entry.action;
            let oid = entry.operation_id;
            let out = if entry.state == "queued" {
                entry.state = "cancelled".to_string();
                entry.phase = Some("cancelled".to_string());
                entry.cancellable = false;
                entry.protected_reason = None;
                entry.finished_at_utc = Some(now);
                entry.summary = Some(ActionRunSummary {
                    operation_id: oid,
                    action: act,
                    succeeded_dbs: Vec::new(),
                    failed_dbs: Vec::new(),
                    preflight_warnings: vec!["Cancelled by operator while queued".to_string()],
                    alert_decision: "cancelled".to_string(),
                    dead_man_pinged: false,
                });
                CancelJobOutcome::CancelledImmediately
            } else {
                entry.state = "cancelling".to_string();
                CancelJobOutcome::CancellationRequested
            };
            (oid, lbl, act, out)
        };

        if outcome == CancelJobOutcome::CancelledImmediately {
            self.queued_keys
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain(|_, v| *v != op_id);
            self.active_non_overlap_keys
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .retain(|_, v| *v != op_id);
        }

        if let Ok(cat) = catalog.lock() {
            let msg = match outcome {
                CancelJobOutcome::CancelledImmediately => {
                    format!("{label} ({action:?}) cancelled by operator while queued")
                }
                _ => format!("{label} ({action:?}) cancellation requested by operator"),
            };
            let _ = cat.record_audit_event(&AuditEvent::warning(
                op_id,
                "job.cancelled",
                "CANCELLED",
                msg,
            ));
        }
        outcome
    }

    /// Stops the syncs and checks of one mirror. A step that would leave the mirror unusable when cut
    /// off still ends; nothing follows it. Returns whether there may be such a step.
    pub fn cancel_standby_task_jobs(&self, task_id: &str, catalog: &Mutex<CatalogStore>) -> bool {
        // Both must stop, so no short-circuit.
        self.stop_mirror_jobs(task_id, STANDBY_JOB_PREFIX, None, catalog)
            | self.cancel_catch_up(task_id, catalog)
    }

    /// Ends failovers of one mirror that still fetch the newest backups. Nothing takes over then.
    pub(crate) fn cancel_catch_up(&self, task_id: &str, catalog: &Mutex<CatalogStore>) -> bool {
        self.stop_mirror_jobs(task_id, CATCH_UP_JOB_PREFIX, None, catalog)
    }

    /// Ends the syncs of one mirror that wait behind the job `current`, which goes on.
    pub(crate) fn cancel_syncs_behind(
        &self,
        current: OperationId,
        task_id: &str,
        catalog: &Mutex<CatalogStore>,
    ) {
        self.stop_mirror_jobs(task_id, STANDBY_JOB_PREFIX, Some(current), catalog);
    }

    fn stop_mirror_jobs(
        &self,
        task_id: &str,
        name_prefix: &str,
        except: Option<OperationId>,
        catalog: &Mutex<CatalogStore>,
    ) -> bool {
        let ids: Vec<String> = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, job)| {
                job.is_active()
                    && Some(job.operation_id) != except
                    && job
                        .job_id
                        .as_deref()
                        .is_some_and(|id| id.trim().eq_ignore_ascii_case(task_id.trim()))
                    && job
                        .job_name
                        .as_deref()
                        .is_some_and(|name| name.starts_with(name_prefix))
            })
            .map(|(id, _)| id.clone())
            .collect();
        let mut has_protected_step = false;
        for id in ids {
            if self.cancel_job(&id, catalog) == CancelJobOutcome::ProtectedRestoreCommitting {
                has_protected_step = true;
                let handle = self
                    .cancel_handles
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(&id)
                    .cloned();
                if let Some(handle) = handle {
                    handle.request_stop_after_step();
                }
            }
        }
        has_protected_step
    }

    /// The queued or running operation with this key, if it was started with `until_done`.
    pub(crate) fn active_operation(&self, dedup_key: &str) -> Option<OperationId> {
        self.active_non_overlap_keys
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(dedup_key)
            .copied()
    }

    fn reserve_job_slot(
        &self,
        dedup_key: &str,
        non_overlap_key: Option<&str>,
    ) -> Result<OperationId, OperationId> {
        let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
        let mut active = self
            .active_non_overlap_keys
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(&existing) = q.get(dedup_key) {
            return Err(existing);
        }
        if let Some(no_key) = non_overlap_key
            && let Some(&existing) = active.get(no_key)
        {
            return Err(existing);
        }
        let op_id = OperationId::new();
        q.insert(dedup_key.to_string(), op_id);
        if let Some(no_key) = non_overlap_key {
            active.insert(no_key.to_string(), op_id);
        }
        Ok(op_id)
    }

    fn make_run_guard(
        &self,
        op_id: OperationId,
        dedup_key: String,
        non_overlap_key: Option<String>,
        standby_task_key: Option<String>,
        cancel_handle: JobCancelHandle,
    ) -> RunningCountGuard {
        self.running_count.fetch_add(1, Ordering::SeqCst);
        self.cancel_handles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(op_id.to_string(), cancel_handle);
        if let Some(ref sb_key) = standby_task_key {
            self.active_standby_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert((sb_key.clone(), op_id));
        }
        RunningCountGuard {
            counter: Arc::clone(&self.running_count),
            jobs: Arc::clone(&self.jobs),
            queued_keys: Arc::clone(&self.queued_keys),
            active_non_overlap_keys: Arc::clone(&self.active_non_overlap_keys),
            cancel_handles: Arc::clone(&self.cancel_handles),
            active_standby_tasks: Arc::clone(&self.active_standby_tasks),
            op_id,
            dedup_key,
            non_overlap_key,
            standby_task_key,
            completed: false,
        }
    }

    pub(crate) fn make_progress_handle(
        &self,
        op_id: OperationId,
        cancel: JobCancelHandle,
    ) -> JobProgressHandle {
        JobProgressHandle {
            op_id,
            jobs: Arc::clone(&self.jobs),
            cancel,
            log_deferral: None,
            real_sample: None,
        }
    }

    /// Reports the steps of a job that nobody can cancel.
    pub(crate) fn uncancellable_progress(&self, op_id: OperationId) -> JobProgressHandle {
        self.make_progress_handle(op_id, JobCancelHandle::new())
    }

    #[cfg(test)]
    pub(crate) fn enter_test_protected_phase(
        &self,
        op_id: OperationId,
        phase: ProtectedCancelPhase,
    ) -> bool {
        let Some(handle) = self
            .cancel_handles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&op_id.to_string())
            .cloned()
        else {
            return false;
        };
        let progress = self.make_progress_handle(op_id, handle);
        progress.try_enter_protected_phase(phase)
    }

    #[cfg(test)]
    pub(crate) fn clear_test_protected_phase(&self, op_id: OperationId) {
        if let Some(handle) = self
            .cancel_handles
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&op_id.to_string())
            .cloned()
        {
            let progress = self.make_progress_handle(op_id, handle);
            progress.set_protected_phase(None);
        }
    }

    fn record_job_entry(&self, op_id: OperationId, status: BackgroundJobStatus) {
        let key = op_id.to_string();
        let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        let mut order = self.job_order.lock().unwrap_or_else(|p| p.into_inner());
        jobs.insert(key.clone(), status);
        order.push_back(key);
        while order.len() > MAX_RETAINED_COORDINATOR_JOBS {
            let Some(evict_idx) = order.iter().position(|entry_key| {
                jobs.get(entry_key)
                    .is_none_or(|entry| entry.finished_at_utc.is_some())
            }) else {
                break;
            };
            if let Some(evicted) = order.remove(evict_idx) {
                jobs.remove(&evicted);
            }
        }
    }

    /// Returns `false` when the job was cancelled while it left the queue. It must not run then: its
    /// overlap protection is already released.
    #[must_use]
    fn mark_running(
        &self,
        op_id: OperationId,
        dedup_key: &str,
        catalog: &Mutex<CatalogStore>,
    ) -> bool {
        {
            let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
            if q.get(dedup_key).copied() == Some(op_id) {
                q.remove(dedup_key);
            }
        }
        let started_detail = {
            let mut jobs = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = jobs.get_mut(&op_id.to_string()) {
                if entry.finished_at_utc.is_some() {
                    return false;
                }
                let now = Utc::now();
                entry.state = "running".to_string();
                // Until here it was the time at which the job began to wait.
                entry.started_at_utc = now;
                entry.phase = Some("preflight".to_string());
                entry.updated_at_utc = Some(now);
                let label = entry
                    .job_name
                    .clone()
                    .or_else(|| entry.job_id.clone())
                    .unwrap_or_else(|| format!("{:?}", entry.action));
                let kind = RunKind::of(entry.action, dedup_key);
                entry.kind = Some(kind);
                entry.recorder = Some(RunRecorder::start(
                    entry.action,
                    kind,
                    entry.job_id.clone().or_else(|| {
                        dedup_key
                            .starts_with(file_jobs::FILE_JOB_SCOPE)
                            .then(|| dedup_key.to_string())
                    }),
                    entry.job_name.clone(),
                ));
                entry.has_run_profile = true;
                Some((label, entry.action))
            } else {
                None
            }
        };
        if let Some((label, action)) = started_detail
            && let Ok(cat) = catalog.lock()
        {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "job.started",
                format!("{label} ({action:?}) started"),
            ));
        }
        true
    }

    fn mark_cancelled_before_start(&self, op_id: OperationId, action: ScheduledAction) {
        self.mark_aborted_before_start(op_id, action, "Cancelled by operator before start");
    }

    fn mark_aborted_on_shutdown(&self, op_id: OperationId, action: ScheduledAction) {
        self.mark_aborted_before_start(op_id, action, ABORTED_ON_SHUTDOWN);
    }

    /// `true` once a run needs no repetition after a restart: it ended by itself or an operator
    /// cancelled it. A queued run that the shutdown removed is not settled.
    fn is_run_settled(&self, op_id: OperationId) -> bool {
        self.job_status(op_id).is_none_or(|status| {
            status.finished_at_utc.is_some()
                && !status.summary.is_some_and(|s| {
                    s.preflight_warnings
                        .iter()
                        .any(|w| w == ABORTED_ON_SHUTDOWN)
                })
        })
    }

    fn mark_aborted_before_start(&self, op_id: OperationId, action: ScheduledAction, reason: &str) {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&op_id.to_string())
            && entry.finished_at_utc.is_none()
        {
            let now = Utc::now();
            entry.state = "cancelled".to_string();
            entry.phase = Some("cancelled".to_string());
            entry.cancel_requested = true;
            entry.cancellable = false;
            entry.protected_reason = None;
            entry.active_pid = None;
            entry.active_staging_dir = None;
            entry.transfer = None;
            entry.finished_at_utc = Some(now);
            entry.updated_at_utc = Some(now);
            entry.summary = Some(ActionRunSummary {
                operation_id: op_id,
                action,
                succeeded_dbs: Vec::new(),
                failed_dbs: Vec::new(),
                preflight_warnings: vec![reason.to_string()],
                alert_decision: "cancelled".to_string(),
                dead_man_pinged: false,
            });
        }
    }

    /// `(operation_id, profile)` of all runs that have not ended yet, newest first.
    #[must_use]
    pub fn live_run_profiles(&self) -> Vec<(String, RunProfile)> {
        let mut live: Vec<_> = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter_map(|(id, entry)| Some((id.clone(), entry.recorder.clone()?)))
            .map(|(id, recorder)| (id, recorder.snapshot()))
            .collect();
        live.sort_by_key(|(_, profile)| std::cmp::Reverse(profile.started_at_utc));
        live
    }

    /// Steps and server load of a run that has not ended yet.
    #[must_use]
    pub fn live_run_profile(&self, id: &str) -> Option<RunProfile> {
        let recorder = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(id.trim())
            .and_then(|entry| entry.recorder.clone())?;
        Some(recorder.snapshot())
    }

    fn finish_job_entry(
        &self,
        op_id: OperationId,
        summary: ActionRunSummary,
        catalog: &Mutex<CatalogStore>,
    ) {
        let is_cancelled = summary.alert_decision == "cancelled";
        let final_state = if is_cancelled {
            "cancelled"
        } else if summary.failed_dbs.is_empty() {
            "completed"
        } else {
            "failed"
        };
        // Stored before the live copy goes away, so that the page of the run never disappears.
        let recorder = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&op_id.to_string())
            .and_then(|entry| entry.recorder.clone());
        let profile = recorder.map(|recorder| recorder.finish(final_state));
        let is_profile_stored = profile
            .as_ref()
            .is_some_and(|profile| store_run_profile(catalog, op_id, profile));
        let is_sync = profile
            .as_ref()
            .is_some_and(|profile| profile.kind() == RunKind::Standby);
        let now = Utc::now();
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if is_sync {
            // A mirror looks for new backups every few minutes. Without this, those runs push
            // everything else out of the list.
            let mirror = g
                .get(&op_id.to_string())
                .and_then(|entry| entry.job_id.clone());
            g.retain(|_, entry| !(entry.is_quiet_sync && entry.job_id == mirror));
            let mut order = self.job_order.lock().unwrap_or_else(|p| p.into_inner());
            order.retain(|key| g.contains_key(key));
        }
        if let Some(entry) = g.get_mut(&op_id.to_string()) {
            entry.is_quiet_sync = is_sync && profile.is_some_and(|profile| profile.is_minor());
            entry.recorder = None;
            entry.has_run_profile = is_profile_stored;
            entry.state = final_state.to_string();
            entry.phase = Some(final_state.to_string());
            entry.active_pid = None;
            entry.active_staging_dir = None;
            entry.staging_bytes_written = None;
            entry.staging_file_count = None;
            entry.staging_last_modified_utc = None;
            entry.transfer = None;
            entry.db_progress = None;
            entry.cancellable = false;
            entry.protected_reason = None;
            entry.finished_at_utc = Some(now);
            entry.updated_at_utc = Some(now);
            entry.summary = Some(summary);
        }
    }

    /// Spawns a daemon-owned legacy scheduled action that survives HTTP client disconnects (#61, #88).
    pub fn spawn_action(&self, state: Arc<AppState>, action: ScheduledAction) -> OperationId {
        self.spawn_action_with_options(state, action, false)
    }

    /// Spawns a daemon-owned legacy scheduled action with optional Guided Cutover override (#124, #126).
    pub fn spawn_action_with_options(
        &self,
        state: Arc<AppState>,
        action: ScheduledAction,
        allow_cutover_override: bool,
    ) -> OperationId {
        let dedup_key = format!("legacy:{action:?}:{allow_cutover_override}");
        let non_overlap_key = non_overlap_key_for_action("legacy", action, allow_cutover_override);
        let op_id = match self.reserve_job_slot(&dedup_key, non_overlap_key.as_deref()) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        let cancel_handle = JobCancelHandle::new();
        self.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(
                op_id,
                action,
                None,
                Some(format!("Legacy {action:?}")),
                true,
            ),
        );
        let progress = self.make_progress_handle(op_id, cancel_handle.clone());
        let mut run_guard = self.make_run_guard(
            op_id,
            dedup_key.clone(),
            non_overlap_key,
            None,
            cancel_handle.clone(),
        );
        let lanes = self.lanes.clone();
        let lane = backup_lane(action, false);
        let deferral = (lane == Lane::Log).then(|| LogDeferral::new(lanes.clone()));
        let progress = progress.with_log_deferral(deferral.clone());
        let shutdown_flag = Arc::clone(&self.shutting_down);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);
        tokio::spawn(async move {
            let _guard = tokio::select! {
                biased;
                () = cancel_handle.wait_cancelled() => {
                    state.coordinator.mark_cancelled_before_start(op_id, action);
                    run_guard.mark_completed();
                    return;
                }
                () = wait_for_shutdown_flag(&shutdown_flag, &shutdown_notify) => {
                    state.coordinator.mark_aborted_on_shutdown(op_id, action);
                    run_guard.mark_completed();
                    return;
                }
                g = lanes.enter(lane) => g,
            };
            if cancel_handle.is_cancelled() {
                state.coordinator.mark_cancelled_before_start(op_id, action);
                run_guard.mark_completed();
                return;
            }
            if state.coordinator.is_shutting_down() {
                state.coordinator.mark_aborted_on_shutdown(op_id, action);
                run_guard.mark_completed();
                return;
            }
            if !state
                .coordinator
                .mark_running(op_id, &dedup_key, &state.catalog)
            {
                run_guard.mark_completed();
                return;
            }
            let cfg_snap = state.config_snapshot();
            let opts = JobExecutionOptions {
                operation_id: Some(op_id),
                progress: Some(progress),
                ..JobExecutionOptions::default()
            };
            let summary = execute_scheduled_action_with_job_options(
                &cfg_snap,
                &state.catalog,
                action,
                allow_cutover_override,
                &opts,
            )
            .await;
            let trigger_standby = !summary.succeeded_dbs.is_empty()
                && summary.alert_decision != "cancelled"
                && !matches!(action, ScheduledAction::RestoreTest);
            state
                .coordinator
                .finish_job_entry(op_id, summary, &state.catalog);
            run_guard.mark_completed();
            drop(_guard);
            drop(run_guard);
            if let Some(deferral) = deferral {
                repeat_log_when_free(Arc::clone(&state), None, None, deferral);
            }
            if trigger_standby && !state.coordinator.is_shutting_down() {
                let fresh_cfg = state.config_snapshot();
                for rt in fresh_cfg.restore_tasks.iter().filter(|t| {
                    t.enabled
                        && t.run_after_backup
                        && t.source_job_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none()
                }) {
                    info!(task_id = %rt.id, "Triggering post-backup warm-standby sync");
                    let _ = state.coordinator.spawn_standby_task(
                        Arc::clone(&state),
                        rt.id.clone(),
                        false,
                    );
                }
            }
        });
        op_id
    }

    /// Spawns a daemon-owned named `[[jobs]]` execution in its [`Lane`], tracked in
    /// `/jobs/{id}`, `/api/jobs`, & `/health`, and drained cleanly on shutdown (#88).
    pub fn spawn_named_job(
        &self,
        state: Arc<AppState>,
        job_id: String,
        action: ScheduledAction,
    ) -> OperationId {
        self.spawn_named_job_with_options(state, job_id, action, false)
    }

    /// Spawns a daemon-owned named `[[jobs]]` execution with optional Guided Cutover override (#124, #126).
    pub fn spawn_named_job_with_options(
        &self,
        state: Arc<AppState>,
        job_id: String,
        action: ScheduledAction,
        allow_cutover_override: bool,
    ) -> OperationId {
        self.spawn_job_run(state, job_id, action, allow_cutover_override, None)
    }

    /// Runs a named job for some of its databases only.
    pub fn spawn_partial_job(
        &self,
        state: Arc<AppState>,
        job_id: String,
        action: ScheduledAction,
        databases: Vec<String>,
    ) -> OperationId {
        self.spawn_job_run(state, job_id, action, false, Some(databases))
    }

    fn spawn_job_run(
        &self,
        state: Arc<AppState>,
        job_id: String,
        action: ScheduledAction,
        allow_cutover_override: bool,
        only_databases: Option<Vec<String>>,
    ) -> OperationId {
        let scope = job_run_scope(&job_id, only_databases.as_deref());
        let dedup_key = format!("{scope}:{action:?}:{allow_cutover_override}");
        let non_overlap_key = non_overlap_key_for_action(&scope, action, allow_cutover_override);
        let op_id = match self.reserve_job_slot(&dedup_key, non_overlap_key.as_deref()) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        let mut resolved_job_name = state
            .config_snapshot()
            .jobs
            .iter()
            .find(|j| j.id.eq_ignore_ascii_case(job_id.trim()))
            .map(|j| j.name.clone())
            .unwrap_or_else(|| job_id.clone());
        if let Some(databases) = &only_databases {
            resolved_job_name = format!("{resolved_job_name} ({})", databases.join(", "));
        }
        let cancel_handle = JobCancelHandle::new();
        self.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(
                op_id,
                action,
                Some(job_id.clone()),
                Some(resolved_job_name),
                true,
            ),
        );
        let progress = self.make_progress_handle(op_id, cancel_handle.clone());
        let mut run_guard = self.make_run_guard(
            op_id,
            dedup_key.clone(),
            non_overlap_key,
            None,
            cancel_handle.clone(),
        );
        let lanes = self.lanes.clone();
        let lane = named_job_lane(&state.config_snapshot(), &job_id, action);
        let deferral = (lane == Lane::Log).then(|| LogDeferral::new(lanes.clone()));
        let progress = progress.with_log_deferral(deferral.clone());
        let shutdown_flag = Arc::clone(&self.shutting_down);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);
        tokio::spawn(async move {
            let _guard = tokio::select! {
                biased;
                () = cancel_handle.wait_cancelled() => {
                    state.coordinator.mark_cancelled_before_start(op_id, action);
                    run_guard.mark_completed();
                    return;
                }
                () = wait_for_shutdown_flag(&shutdown_flag, &shutdown_notify) => {
                    state.coordinator.mark_aborted_on_shutdown(op_id, action);
                    run_guard.mark_completed();
                    return;
                }
                g = lanes.enter(lane) => g,
            };
            if cancel_handle.is_cancelled() {
                state.coordinator.mark_cancelled_before_start(op_id, action);
                run_guard.mark_completed();
                return;
            }
            if state.coordinator.is_shutting_down() {
                state.coordinator.mark_aborted_on_shutdown(op_id, action);
                run_guard.mark_completed();
                return;
            }
            if !state
                .coordinator
                .mark_running(op_id, &dedup_key, &state.catalog)
            {
                run_guard.mark_completed();
                return;
            }
            let cfg_snap = state.config_snapshot();
            let real_sample = matches!(
                action,
                ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular
            )
            .then(|| real_benchmark::RealSampleSlot::for_job(&cfg_snap.data_dir, &job_id))
            .flatten()
            .map(Arc::new);
            let progress = progress.with_real_sample(real_sample.clone());
            let summary = execute_named_backup_job_with_override(
                &cfg_snap,
                &state.catalog,
                &job_id,
                action,
                op_id,
                allow_cutover_override,
                false,
                only_databases.as_deref(),
                Some(progress),
            )
            .await;
            let trigger_standby = !summary.succeeded_dbs.is_empty()
                && summary.alert_decision != "cancelled"
                && !matches!(action, ScheduledAction::RestoreTest);
            // A cancelled backup or a stop of the service keeps the request; the sample is deleted with the slot.
            let real_sample = real_sample
                .filter(|_| {
                    summary.alert_decision != "cancelled" && !state.coordinator.is_shutting_down()
                })
                .and_then(|slot| slot.finish());
            state
                .coordinator
                .finish_job_entry(op_id, summary, &state.catalog);
            run_guard.mark_completed();
            drop(_guard);
            drop(run_guard);
            if let Some(deferral) = deferral {
                repeat_log_when_free(
                    Arc::clone(&state),
                    Some(job_id.clone()),
                    only_databases.clone(),
                    deferral,
                );
            }
            if let Some((request, sample)) = real_sample {
                web::spawn_real_benchmark(&state, &request, sample);
            }
            if trigger_standby && !state.coordinator.is_shutting_down() {
                let fresh_cfg = state.config_snapshot();
                for rt in fresh_cfg.restore_tasks.iter().filter(|t| {
                    t.enabled
                        && t.run_after_backup
                        && t.source_job_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .is_none_or(|jid| jid.eq_ignore_ascii_case(&job_id))
                }) {
                    info!(
                        job_id = %job_id,
                        task_id = %rt.id,
                        "Triggering post-backup warm-standby sync & CHECKDB"
                    );
                    let _ = state.coordinator.spawn_standby_task(
                        Arc::clone(&state),
                        rt.id.clone(),
                        false,
                    );
                }
            }
        });
        op_id
    }

    /// Spawns a daemon-owned one-time Disaster Recovery restore (Wizard 3) in the
    /// emergency lane, tracked in `/jobs/{id}` & `/health`, and drained cleanly on shutdown.
    pub fn spawn_disaster_restore(
        &self,
        state: Arc<AppState>,
        target_connection_id: String,
        req: DisasterRestoreRequest,
        smb_password_override: Option<db2worm_core::SecretString>,
        archive_password_override: Option<db2worm_core::SecretString>,
    ) -> OperationId {
        self.spawn_disaster_restore_with_storage(
            state,
            target_connection_id,
            req,
            smb_password_override,
            archive_password_override,
            None,
        )
    }

    /// Same as [`Self::spawn_disaster_restore`], applying an explicit Wizard 3 WORM storage target
    /// & one-time S3 credential override without mutating saved `db2worm.toml`.
    pub fn spawn_disaster_restore_with_storage(
        &self,
        state: Arc<AppState>,
        target_connection_id: String,
        req: DisasterRestoreRequest,
        smb_password_override: Option<db2worm_core::SecretString>,
        archive_password_override: Option<db2worm_core::SecretString>,
        storage_override: Option<DisasterStorageOverride>,
    ) -> OperationId {
        let dedup_key = format!(
            "disaster:{}:{}",
            target_connection_id.trim().to_ascii_lowercase(),
            req.target_database.trim().to_ascii_lowercase()
        );
        let op_id = match self.reserve_job_slot(&dedup_key, None) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        let cancel_handle = JobCancelHandle::new();
        let label = format!("Disaster Restore ({})", req.target_database);
        self.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(
                op_id,
                ScheduledAction::RestoreTest,
                Some(target_connection_id.clone()),
                Some(label),
                true,
            ),
        );
        let progress = self.make_progress_handle(op_id, cancel_handle.clone());
        let mut run_guard =
            self.make_run_guard(op_id, dedup_key.clone(), None, None, cancel_handle.clone());
        let lanes = self.lanes.clone();
        let lane = Lane::Emergency;
        let shutdown_flag = Arc::clone(&self.shutting_down);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);
        tokio::spawn(async move {
            let _guard = tokio::select! {
                biased;
                () = cancel_handle.wait_cancelled() => {
                    state
                        .coordinator
                        .mark_cancelled_before_start(op_id, ScheduledAction::RestoreTest);
                    run_guard.mark_completed();
                    return;
                }
                () = wait_for_shutdown_flag(&shutdown_flag, &shutdown_notify) => {
                    state
                        .coordinator
                        .mark_aborted_on_shutdown(op_id, ScheduledAction::RestoreTest);
                    run_guard.mark_completed();
                    return;
                }
                g = lanes.enter(lane) => g,
            };
            if cancel_handle.is_cancelled() {
                state
                    .coordinator
                    .mark_cancelled_before_start(op_id, ScheduledAction::RestoreTest);
                run_guard.mark_completed();
                return;
            }
            if state.coordinator.is_shutting_down() {
                state
                    .coordinator
                    .mark_aborted_on_shutdown(op_id, ScheduledAction::RestoreTest);
                run_guard.mark_completed();
                return;
            }
            if !state
                .coordinator
                .mark_running(op_id, &dedup_key, &state.catalog)
            {
                run_guard.mark_completed();
                return;
            }
            progress.set_phase("reconstructing", Some(req.target_database.clone()));
            progress.set_current_db(Some(req.target_database.clone()), 0, 1);
            let mut cfg_snap = state.config_snapshot();
            let (allow_stored_storage_secrets, s3_keys_override) =
                if let Some(ov) = storage_override {
                    let still_matches_saved = if ov.storage.kind() != cfg_snap.storage.kind()
                        || ov.storage.kind() == StorageKind::Local
                    {
                        false
                    } else if ov.storage.kind() == StorageKind::Sftp {
                        ov.storage.same_sftp_server(&cfg_snap.storage)
                    } else if ov.storage.kind() == StorageKind::S3 {
                        ov.storage
                            .s3_endpoint
                            .as_deref()
                            .map(str::trim)
                            .zip(cfg_snap.storage.s3_endpoint.as_deref().map(str::trim))
                            .is_some_and(|(a, b)| !a.is_empty() && a.eq_ignore_ascii_case(b))
                            && ov
                                .storage
                                .s3_bucket
                                .as_deref()
                                .map(str::trim)
                                .zip(cfg_snap.storage.s3_bucket.as_deref().map(str::trim))
                                .is_some_and(|(a, b)| !a.is_empty() && a == b)
                            && ov.storage.s3_ca_cert_path == cfg_snap.storage.s3_ca_cert_path
                    } else {
                        ov.storage
                            .smb_unc
                            .as_deref()
                            .map(str::trim)
                            .zip(cfg_snap.storage.smb_unc.as_deref().map(str::trim))
                            .is_some_and(|(a, b)| !a.is_empty() && a.eq_ignore_ascii_case(b))
                    };
                    cfg_snap.network_profile = ov.network_profile;
                    cfg_snap.tailscale_target_ip = ov.tailscale_target_ip;
                    cfg_snap.storage = ov.storage;
                    (
                        ov.allow_stored_storage_secrets && still_matches_saved,
                        ov.s3_keys_override,
                    )
                } else {
                    (true, None)
                };
            let s3_refs = s3_keys_override.as_ref().map(|(ak, sk)| (ak, sk));
            let outcome = execute_one_time_disaster_restore_with_storage_and_progress(
                &cfg_snap,
                &state.catalog,
                &target_connection_id,
                &req,
                smb_password_override.as_ref(),
                s3_refs,
                allow_stored_storage_secrets,
                archive_password_override.as_ref(),
                op_id,
                Some(progress),
            )
            .await;
            let summary = ActionRunSummary {
                operation_id: outcome.operation_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: if outcome.passed {
                    vec![format!(
                        "{} -> {} (RTO {}s, {} file(s))",
                        outcome.source_database,
                        outcome.target_database,
                        outcome.duration_secs,
                        outcome.files_restored
                    )]
                } else {
                    Vec::new()
                },
                failed_dbs: if outcome.passed || outcome.cancelled {
                    Vec::new()
                } else {
                    vec![(
                        outcome.target_database.clone(),
                        outcome.error.unwrap_or_else(|| outcome.summary.clone()),
                    )]
                },
                alert_decision: if outcome.cancelled {
                    "cancelled".to_string()
                } else if outcome.passed {
                    "disaster_restore_ok".to_string()
                } else {
                    "disaster_restore_failed".to_string()
                },
                dead_man_pinged: false,
                preflight_warnings: vec![outcome.summary],
            };
            state
                .coordinator
                .finish_job_entry(op_id, summary, &state.catalog);
            run_guard.mark_completed();
        });
        op_id
    }

    /// Spawns a daemon-owned Warm-Standby incremental sync & isolated `DBCC CHECKDB` task
    /// serialized in the heavy lane, tracked in `/jobs/{id}` & `/health`, and drained on shutdown.
    pub fn spawn_standby_task(
        &self,
        state: Arc<AppState>,
        task_id: String,
        force_verify: bool,
    ) -> OperationId {
        let task_norm = task_id.trim().to_ascii_lowercase();
        let dedup_key = format!("standby:{task_norm}:{force_verify}");
        let op_id = match self.reserve_job_slot(&dedup_key, None) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        let resolved_name = state
            .config_snapshot()
            .restore_tasks
            .iter()
            .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
            .map(|t| format!("{STANDBY_JOB_PREFIX}{}", t.name))
            .unwrap_or_else(|| format!("{STANDBY_JOB_PREFIX}{task_id}"));
        self.record_standby_dispatch(&task_id, Utc::now());
        let cancel_handle = JobCancelHandle::new();
        self.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(
                op_id,
                ScheduledAction::RestoreTest,
                Some(task_id.clone()),
                Some(resolved_name),
                true,
            ),
        );
        let progress = self.make_progress_handle(op_id, cancel_handle.clone());
        let mut run_guard = self.make_run_guard(
            op_id,
            dedup_key.clone(),
            None,
            Some(task_norm),
            cancel_handle.clone(),
        );
        let lanes = self.lanes.clone();
        let lane = Lane::Heavy;
        let shutdown_flag = Arc::clone(&self.shutting_down);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);
        tokio::spawn(async move {
            let _guard = tokio::select! {
                biased;
                () = cancel_handle.wait_cancelled() => {
                    state
                        .coordinator
                        .mark_cancelled_before_start(op_id, ScheduledAction::RestoreTest);
                    run_guard.mark_completed();
                    return;
                }
                () = wait_for_shutdown_flag(&shutdown_flag, &shutdown_notify) => {
                    state
                        .coordinator
                        .mark_aborted_on_shutdown(op_id, ScheduledAction::RestoreTest);
                    run_guard.mark_completed();
                    return;
                }
                g = lanes.enter(lane) => g,
            };
            if cancel_handle.is_cancelled() {
                state
                    .coordinator
                    .mark_cancelled_before_start(op_id, ScheduledAction::RestoreTest);
                run_guard.mark_completed();
                return;
            }
            if state.coordinator.is_shutting_down() {
                state
                    .coordinator
                    .mark_aborted_on_shutdown(op_id, ScheduledAction::RestoreTest);
                run_guard.mark_completed();
                return;
            }
            if !state
                .coordinator
                .mark_running(op_id, &dedup_key, &state.catalog)
            {
                run_guard.mark_completed();
                return;
            }
            progress.set_phase("reconstructing", None);
            let cfg_snap = state.config_snapshot();
            let sb_summary = execute_standby_mirror_task_with_progress(
                &cfg_snap,
                &state.catalog,
                &task_id,
                force_verify,
                op_id,
                Some(progress),
            )
            .await;
            if sb_summary
                .results
                .iter()
                .any(StandbyDbRunResult::found_corruption)
            {
                web::pause_mirror_after_corruption(&state, &task_id, op_id).await;
            }
            let action_summary = ActionRunSummary {
                operation_id: sb_summary.operation_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: sb_summary.succeeded_dbs,
                failed_dbs: sb_summary.failed_dbs,
                preflight_warnings: if sb_summary.cancelled {
                    vec!["Cancelled by operator before database restore commit".to_string()]
                } else {
                    Vec::new()
                },
                alert_decision: if sb_summary.cancelled {
                    "cancelled".to_string()
                } else {
                    sb_summary.alert_decision
                },
                dead_man_pinged: false,
            };
            state
                .coordinator
                .finish_job_entry(op_id, action_summary, &state.catalog);
            run_guard.mark_completed();
        });
        op_id
    }

    /// Spawns a custom daemon-owned operation (e.g., emergency failover promote, WORM catalog
    /// reconstruction, or Guided Cutover) that needs all lanes, tracked in `/jobs/{id}`
    /// & `/health`, and drained cleanly on shutdown (#124, #126).
    pub fn spawn_serialized_task<F, Fut>(
        &self,
        state: Arc<AppState>,
        action: ScheduledAction,
        dedup_key: String,
        task_fn: F,
    ) -> OperationId
    where
        F: FnOnce(Arc<AppState>, OperationId) -> Fut + Send + 'static,
        Fut: Future<Output = ActionRunSummary> + Send + 'static,
    {
        let lanes = Some(self.lanes.clone());
        self.spawn_control_task(state, action, dedup_key, lanes, task_fn)
    }

    /// Like [`Self::spawn_serialized_task`], but starts at once instead of queueing behind running
    /// backups. For emergencies that bring their own locking, such as failover promotion.
    pub fn spawn_urgent_task<F, Fut>(
        &self,
        state: Arc<AppState>,
        action: ScheduledAction,
        dedup_key: String,
        task_fn: F,
    ) -> OperationId
    where
        F: FnOnce(Arc<AppState>, OperationId) -> Fut + Send + 'static,
        Fut: Future<Output = ActionRunSummary> + Send + 'static,
    {
        self.spawn_control_task(state, action, dedup_key, None, task_fn)
    }

    /// A failover that first applies the newest backups. It waits for no lane either, but the
    /// operator can cancel it until this server takes over.
    pub(crate) fn spawn_catch_up_failover<F, Fut>(
        &self,
        state: Arc<AppState>,
        task_id: &str,
        task_fn: F,
    ) -> OperationId
    where
        F: FnOnce(Arc<AppState>, OperationId, JobProgressHandle) -> Fut + Send + 'static,
        Fut: Future<Output = ActionRunSummary> + Send + 'static,
    {
        let action = ScheduledAction::RestoreTest;
        let dedup_key = format!("catch-up:{}", task_id.trim().to_ascii_lowercase());
        let op_id = match self.reserve_job_slot(&dedup_key, None) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        let cancel_handle = JobCancelHandle::new();
        self.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(
                op_id,
                action,
                Some(task_id.trim().to_string()),
                Some(format!("{CATCH_UP_JOB_PREFIX}{}", task_id.trim())),
                true,
            ),
        );
        let progress = self.make_progress_handle(op_id, cancel_handle.clone());
        let mut run_guard =
            self.make_run_guard(op_id, dedup_key.clone(), None, None, cancel_handle.clone());
        tokio::spawn(async move {
            if state.coordinator.is_shutting_down() {
                state.coordinator.mark_aborted_on_shutdown(op_id, action);
            } else if cancel_handle.is_cancelled() {
                state.coordinator.mark_cancelled_before_start(op_id, action);
            } else if state
                .coordinator
                .mark_running(op_id, &dedup_key, &state.catalog)
            {
                let summary = task_fn(Arc::clone(&state), op_id, progress).await;
                state
                    .coordinator
                    .finish_job_entry(op_id, summary, &state.catalog);
            }
            run_guard.mark_completed();
        });
        op_id
    }

    fn spawn_control_task<F, Fut>(
        &self,
        state: Arc<AppState>,
        action: ScheduledAction,
        dedup_key: String,
        exclusive_lanes: Option<ExecutionLanes>,
        task_fn: F,
    ) -> OperationId
    where
        F: FnOnce(Arc<AppState>, OperationId) -> Fut + Send + 'static,
        Fut: Future<Output = ActionRunSummary> + Send + 'static,
    {
        let op_id = match self.reserve_job_slot(&dedup_key, None) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        let label = infer_serialized_task_label(&dedup_key);
        let cancel_handle = JobCancelHandle::new();
        self.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(op_id, action, None, Some(label), false),
        );
        let progress = self.make_progress_handle(op_id, cancel_handle.clone());
        let mut run_guard =
            self.make_run_guard(op_id, dedup_key.clone(), None, None, cancel_handle);
        let shutdown_flag = Arc::clone(&self.shutting_down);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);
        tokio::spawn(async move {
            let _guard = tokio::select! {
                biased;
                () = wait_for_shutdown_flag(&shutdown_flag, &shutdown_notify) => {
                    state.coordinator.mark_aborted_on_shutdown(op_id, action);
                    run_guard.mark_completed();
                    return;
                }
                g = async {
                    match exclusive_lanes {
                        Some(lanes) => Some(lanes.exclusive().await),
                        None => None,
                    }
                } => g,
            };
            if state.coordinator.is_shutting_down() {
                state.coordinator.mark_aborted_on_shutdown(op_id, action);
                run_guard.mark_completed();
                return;
            }
            if !state
                .coordinator
                .mark_running(op_id, &dedup_key, &state.catalog)
            {
                run_guard.mark_completed();
                return;
            }
            match RunKind::of(action, &dedup_key) {
                RunKind::Benchmark => progress.set_phase(run_profile::PHASE_BENCHMARK, None),
                RunKind::Catalog => progress.set_phase("reconstructing", None),
                _ => {}
            }
            let summary = task_fn(Arc::clone(&state), op_id).await;
            state
                .coordinator
                .finish_job_entry(op_id, summary, &state.catalog);
            run_guard.mark_completed();
        });
        op_id
    }

    /// Spawns a custom daemon-owned operation with full [`JobProgressHandle`] telemetry and optional
    /// cooperative cancellation (used by `db2worm-lab` live-transfer simulators and tests).
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_progress_task<F, Fut>(
        &self,
        state: Arc<AppState>,
        action: ScheduledAction,
        dedup_key: String,
        job_name: String,
        cancellable: bool,
        task_fn: F,
    ) -> OperationId
    where
        F: FnOnce(Arc<AppState>, OperationId, JobProgressHandle) -> Fut + Send + 'static,
        Fut: Future<Output = ActionRunSummary> + Send + 'static,
    {
        self.spawn_progress_task_in(
            Lane::Heavy,
            state,
            action,
            dedup_key,
            false,
            job_name,
            cancellable,
            task_fn,
        )
    }

    /// Like [`Self::spawn_progress_task`], in the given lane. With `until_done` a second start with
    /// the same key returns the first operation until that has finished, not only while it waits.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn_progress_task_in<F, Fut>(
        &self,
        lane: Lane,
        state: Arc<AppState>,
        action: ScheduledAction,
        dedup_key: String,
        until_done: bool,
        job_name: String,
        cancellable: bool,
        task_fn: F,
    ) -> OperationId
    where
        F: FnOnce(Arc<AppState>, OperationId, JobProgressHandle) -> Fut + Send + 'static,
        Fut: Future<Output = ActionRunSummary> + Send + 'static,
    {
        let non_overlap_key = until_done.then(|| dedup_key.clone());
        let op_id = match self.reserve_job_slot(&dedup_key, non_overlap_key.as_deref()) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        let cancel_handle = JobCancelHandle::new();
        self.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(op_id, action, None, Some(job_name), cancellable),
        );
        let progress = self.make_progress_handle(op_id, cancel_handle.clone());
        let mut run_guard = self.make_run_guard(
            op_id,
            dedup_key.clone(),
            non_overlap_key,
            None,
            cancel_handle.clone(),
        );
        let lanes = self.lanes.clone();
        let shutdown_flag = Arc::clone(&self.shutting_down);
        let shutdown_notify = Arc::clone(&self.shutdown_notify);
        tokio::spawn(async move {
            let _guard = tokio::select! {
                biased;
                () = wait_for_shutdown_flag(&shutdown_flag, &shutdown_notify) => {
                    state.coordinator.mark_aborted_on_shutdown(op_id, action);
                    run_guard.mark_completed();
                    return;
                }
                () = cancel_handle.wait_cancelled(), if cancellable => {
                    state.coordinator.mark_cancelled_before_start(op_id, action);
                    run_guard.mark_completed();
                    return;
                }
                g = lanes.enter(lane) => g,
            };
            if cancellable && cancel_handle.is_cancelled() {
                state.coordinator.mark_cancelled_before_start(op_id, action);
                run_guard.mark_completed();
                return;
            }
            if state.coordinator.is_shutting_down() {
                state.coordinator.mark_aborted_on_shutdown(op_id, action);
                run_guard.mark_completed();
                return;
            }
            if !state
                .coordinator
                .mark_running(op_id, &dedup_key, &state.catalog)
            {
                run_guard.mark_completed();
                return;
            }
            let summary = task_fn(Arc::clone(&state), op_id, progress).await;
            state
                .coordinator
                .finish_job_entry(op_id, summary, &state.catalog);
            run_guard.mark_completed();
        });
        op_id
    }

    /// Waits up to `max_wait` for active background jobs to finish during graceful shutdown (#62).
    pub async fn drain(&self, max_wait: Duration) {
        let deadline = tokio::time::Instant::now() + max_wait;
        while self.running_jobs_count() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// How long a stop waits for running jobs. On Linux it has to fit into `TimeoutStopSec=120` of the
/// systemd unit, on Windows into the 35 s announced to the service manager.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(if cfg!(unix) { 100 } else { 30 });

/// Builds a bounded multi-thread Tokio runtime tailored for the DB2WORM daemon.
///
/// Caps worker threads (`2..=4`) and blocking pool size (`16`) so `db2wormd` stays
/// lightweight on 16–64 core database hosts instead of spawning dozens of idle threads.
pub fn build_daemon_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(16)
        // Reserve 4 MiB per Tokio worker (committed lazily) so Windows backup/standby TLS/TDS/SMB3
        // tasks never risk stack overflow under deep async chains.
        .thread_stack_size(4 * 1024 * 1024)
        .thread_keep_alive(Duration::from_secs(30))
        .enable_all()
        .build()
}

/// Runs the background scheduler loop and the embedded local Web UI until `shutdown_rx` signals `true`.
/// Fails closed if `cfg_path` does not exist (#63) or if binding non-loopback without `DB2WORM_ADMIN_TOKEN` (#47).
pub async fn run_daemon_server(
    cfg_path: PathBuf,
    op_id: OperationId,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    run_daemon_server_with_ready(cfg_path, op_id, shutdown_rx, None).await
}

/// Anchors a relative `cfg.data_dir` against the parent directory of `cfg_path` so CLI subcommands
/// (`run-once`, `doctor`, `test-storage`) and Windows Services never read/write relative to `System32`
/// or an arbitrary process working directory (#102).
pub fn anchor_relative_data_dir(cfg: &mut DaemonConfig, cfg_path: &std::path::Path) {
    if cfg.data_dir.is_relative()
        && let Some(parent) = config::non_empty_parent(cfg_path)
    {
        cfg.data_dir = parent.join(&cfg.data_dir);
    }
}

/// Returns `true` ONLY when `bind_addr` listens on a literal Tailscale CGNAT (`100.64.0.0/10`)
/// or Tailscale ULA (`fd7a:115c:a1e0::/48`) address.
#[must_use]
pub fn is_tailscale_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return db2worm_tailscale::is_tailscale_ip(sock.ip());
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    host.parse::<std::net::IpAddr>()
        .is_ok_and(db2worm_tailscale::is_tailscale_ip)
}

/// Enforces network-profile bind restrictions before opening the embedded Web UI socket.
///
/// Under `NetworkProfile::TailscaleStrict`, `db2wormd` refuses wildcard (`0.0.0.0`, `[::]`) and
/// non-Tailscale LAN/public binds so an operator cannot accidentally expose the Web UI outside
/// loopback (SSH tunnel / `tailscale serve`) or the Tailnet.
pub fn validate_bind_addr_for_profile(
    bind_addr: &str,
    profile: db2worm_core::NetworkProfile,
) -> Result<(), String> {
    if is_loopback_bind(bind_addr) {
        return Ok(());
    }
    if profile == db2worm_core::NetworkProfile::TailscaleStrict && !is_tailscale_bind(bind_addr) {
        return Err(format!(
            "Refusing to bind Web UI on non-Tailscale address '{bind_addr}' while network_profile = \"tailscale_strict\". Bind to 127.0.0.1:8742 (recommended with SSH tunnel or `tailscale serve --bg 8742`), bind to your node's Tailscale IP (100.64.0.0/10), or explicitly set network_profile = \"offline_lan\"."
        ));
    }
    Ok(())
}

const SCHEDULER_WATERMARK_FILE: &str = "scheduler_watermark.json";
/// The schedule itself decides how far back each kind of backup is made up.
const SCHEDULER_CATCHUP_MAX_DAYS: i64 = jobs::MISSED_FULL_DAYS;

/// A smaller backward clock step pauses the scheduler until the clock has caught up, which avoids
/// duplicate runs. After a larger one, a few repeated backups are better than hours without any.
const MAX_HELD_CLOCK_STEP_MINUTES: i64 = 15;
const ABORTED_ON_SHUTDOWN: &str = "Aborted before start due to daemon shutdown";

/// Drops finished runs from the journal and writes it if it changed.
async fn persist_scheduled_runs(state: &Arc<AppState>, runs: &Arc<Mutex<ScheduledRuns>>) {
    let state = Arc::clone(state);
    let runs = Arc::clone(runs);
    let _ = tokio::task::spawn_blocking(move || {
        let data_dir = state.config_snapshot().data_dir;
        let mut runs = runs.lock().unwrap_or_else(|p| p.into_inner());
        runs.settle(|op_id| state.coordinator.is_run_settled(op_id));
        runs.save_if_changed(&data_dir);
    })
    .await;
}

/// Dispatches one scheduled backup and notes it in the journal of unfinished runs.
/// LOG backups run beside heavy work. A job with OS scripts keeps the old order, because its scripts
/// may mount or stop something that a running FULL of the same job needs.
fn backup_lane(action: ScheduledAction, has_os_scripts: bool) -> Lane {
    if action == ScheduledAction::Log && !has_os_scripts {
        Lane::Log
    } else {
        Lane::Heavy
    }
}

fn named_job_lane(cfg: &DaemonConfig, job_id: &str, action: ScheduledAction) -> Lane {
    let is_set = |script: &Option<String>| script.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_os_scripts = cfg
        .jobs
        .iter()
        .find(|j| j.id.eq_ignore_ascii_case(job_id.trim()))
        .is_some_and(|j| {
            j.scripts.enabled
                && (is_set(&j.scripts.before_backup_script)
                    || is_set(&j.scripts.after_backup_script))
        });
    backup_lane(action, has_os_scripts)
}

/// A partial run has its own keys: a scheduled run of the whole job must not be dropped because of
/// it, nor the other way round. The lanes still keep them one after the other.
fn job_run_scope(job_id: &str, only_databases: Option<&[String]>) -> String {
    let scope = format!("job:{}", job_id.trim().to_ascii_lowercase());
    let Some(databases) = only_databases else {
        return scope;
    };
    let mut names = databases.to_vec();
    names.sort();
    format!("{scope}:only:{}", names.join("\n"))
}

/// Repeats a LOG run for the databases that a longer job was using, as soon as they are free.
/// A partial run is repeated for its own databases only.
fn repeat_log_when_free(
    state: Arc<AppState>,
    job_id: Option<String>,
    only_databases: Option<Vec<String>>,
    deferral: LogDeferral,
) {
    if deferral.is_empty() {
        return;
    }
    let key = job_id
        .as_deref()
        .map(|id| job_run_scope(id, only_databases.as_deref()))
        .unwrap_or_default();
    if !state
        .coordinator
        .pending_log_repeats
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(key.clone())
    {
        return;
    }
    tokio::spawn(async move {
        let coordinator = &state.coordinator;
        tokio::select! {
            () = deferral.wait_until_free() => {}
            () = wait_for_shutdown_flag(&coordinator.shutting_down, &coordinator.shutdown_notify) => {}
        }
        coordinator
            .pending_log_repeats
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&key);
        if coordinator.is_shutting_down()
            || validate_action_for_mode(state.config_snapshot().mode, ScheduledAction::Log).is_err()
        {
            return;
        }
        match job_id {
            // A job that was deleted or paused meanwhile stays quiet. A partial run was asked for by
            // hand, which also works for a paused job.
            Some(id) => {
                if state.config_snapshot().jobs.iter().any(|j| {
                    (j.enabled || only_databases.is_some()) && j.id.eq_ignore_ascii_case(id.trim())
                }) {
                    coordinator.spawn_job_run(
                        Arc::clone(&state),
                        id,
                        ScheduledAction::Log,
                        false,
                        only_databases,
                    );
                }
            }
            None => {
                coordinator.spawn_action(Arc::clone(&state), ScheduledAction::Log);
            }
        }
    });
}

fn dispatch_scheduled_run(
    state: &Arc<AppState>,
    runs: &Mutex<ScheduledRuns>,
    job_id: Option<String>,
    action: ScheduledAction,
    dispatched_utc: DateTime<Utc>,
    retried: bool,
) {
    let operation_id = match &job_id {
        Some(id) => state
            .coordinator
            .spawn_named_job(Arc::clone(state), id.clone(), action),
        None => state.coordinator.spawn_action(Arc::clone(state), action),
    };
    runs.lock()
        .unwrap_or_else(|p| p.into_inner())
        .record(ScheduledRun {
            operation_id,
            job_id,
            action,
            dispatched_utc,
            retried,
            is_file_job: false,
        });
}

/// Like [`dispatch_scheduled_run`], for a `[[file_jobs]]` entry.
fn dispatch_scheduled_file_run(
    state: &Arc<AppState>,
    runs: &Mutex<ScheduledRuns>,
    job_id: &str,
    dispatched_utc: DateTime<Utc>,
    retried: bool,
) {
    let operation_id = file_backup::spawn_file_backup(state, job_id);
    runs.lock()
        .unwrap_or_else(|p| p.into_inner())
        .record(ScheduledRun {
            operation_id,
            job_id: Some(job_id.to_string()),
            action: ScheduledAction::FullRegular,
            dispatched_utc,
            retried,
            is_file_job: true,
        });
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct SchedulerWatermark {
    last_evaluated_utc: DateTime<Utc>,
}

/// Loads the persisted scheduler watermark from `<data_dir>/scheduler_watermark.json` so
/// `run_missed_backups = true` catches up windows missed across daemon restarts (#67).
pub(crate) fn load_scheduler_watermark(
    data_dir: &std::path::Path,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let path = data_dir.join(SCHEDULER_WATERMARK_FILE);
    let raw = match std::fs::read_to_string(&path) {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "Failed to read scheduler watermark; starting fresh");
            return None;
        }
    };
    let parsed: SchedulerWatermark = match serde_json::from_str(&raw) {
        Ok(w) => w,
        Err(err) => {
            warn!(path = %path.display(), error = %err, "Corrupt scheduler watermark; starting fresh");
            return None;
        }
    };
    let min_allowed = now - chrono::Duration::days(SCHEDULER_CATCHUP_MAX_DAYS);
    if parsed.last_evaluated_utc <= now {
        Some(parsed.last_evaluated_utc.max(min_allowed))
    } else {
        Some(parsed.last_evaluated_utc)
    }
}

/// Atomically persists the scheduler UTC watermark under `<data_dir>/scheduler_watermark.json`.
pub(crate) fn save_scheduler_watermark(
    data_dir: &std::path::Path,
    ts: DateTime<Utc>,
) -> std::io::Result<()> {
    write_json_atomic(
        data_dir,
        SCHEDULER_WATERMARK_FILE,
        &SchedulerWatermark {
            last_evaluated_utc: ts,
        },
    )
}

/// Writes `<data_dir>/<file_name>` through a synced temporary file, so a crash never leaves a
/// half-written state file.
pub(crate) fn write_json_atomic<T: serde::Serialize>(
    data_dir: &std::path::Path,
    file_name: &str,
    value: &T,
) -> std::io::Result<()> {
    use std::io::Write as _;
    std::fs::create_dir_all(data_dir)?;
    let target = data_dir.join(file_name);
    let tmp = data_dir.join(format!(".{file_name}.{}.tmp", OperationId::new()));
    let payload = serde_json::to_vec(value).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    if let Err(err) = file.write_all(&payload).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    if let Err(err) = db2worm_core::atomic_replace_file(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(std::io::Error::other(err.to_string()));
    }
    Ok(())
}

/// Records and sends that `catalog.db` was unreadable and is being rebuilt.
fn report_damaged_catalog(
    state: &Arc<AppState>,
    op_id: OperationId,
    damaged: &std::path::Path,
    rebuild_op_id: OperationId,
) {
    let detail = format!(
        "The backup catalog was damaged and could not be opened. The file was moved to '{}', and DB2WORM is rebuilding the catalog from the backups on the storage target (operation {rebuild_op_id}). The backups themselves are not affected; the history before now is only in the moved file. Next step: check in the web interface that all databases are listed again. If not, start the rebuild once more in the settings, and check the local drive for errors",
        damaged.display()
    );
    tracing::error!(operation_id = %op_id, "{detail}");
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "catalog.damaged",
            "E_CATALOG_DAMAGED",
            detail.clone(),
        ));
    }
    let notify_cfg = executor::hydrated_notify_config(&state.config_snapshot());
    tokio::spawn(async move {
        let Ok(notifier) = db2worm_notify::Notifier::new(notify_cfg) else {
            return;
        };
        let sent = notifier
            .dispatch_report(&db2worm_notify::NotificationMessage {
                operation_id: op_id,
                severity: "CRITICAL".to_string(),
                title: "DB2WORM backup catalog was damaged".to_string(),
                body: detail,
            })
            .await;
        if !notifier.confirms_delivery(&sent) {
            warn!(operation_id = %op_id, errors = ?sent.errors, "Could not send the alert about the damaged catalog");
        }
    });
}

/// Loads the configuration for the service. A new installation gets the time zone of this machine.
fn load_service_config(cfg_path: &std::path::Path) -> Result<DaemonConfig, config::ConfigError> {
    let mut cfg = DaemonConfig::load(cfg_path)?;
    if cfg.fill_empty_time_zone()
        && let Err(err) = cfg.save(cfg_path)
    {
        warn!(error = %err, "Could not save the time zone of this machine; it applies until the next restart");
    }
    // Only after saving: the file keeps the path as it was written.
    anchor_relative_data_dir(&mut cfg, cfg_path);
    Ok(cfg)
}

/// Same as `run_daemon_server`, invoking `on_ready` only AFTER config validation, SQLite catalog
/// open, and `TcpListener::bind` succeed (used by the Windows SCM `StartPending -> Running` transition).
pub async fn run_daemon_server_with_ready(
    cfg_path: PathBuf,
    op_id: OperationId,
    mut shutdown_rx: watch::Receiver<bool>,
    on_ready: Option<Box<dyn FnOnce() + Send>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !cfg_path.is_file() {
        return Err(format!(
            "Configuration file '{}' not found. Run `db2wormd init-config --output {}` first (#63).",
            cfg_path.display(),
            cfg_path.display()
        )
        .into());
    }
    let cfg = load_service_config(&cfg_path)?;

    // Block accidental LAN/wildcard exposure under `tailscale_strict` BEFORE binding the listener.
    validate_bind_addr_for_profile(&cfg.bind_addr, cfg.network_profile)?;

    // Resolve admin token from `DB2WORM_ADMIN_TOKEN` env var OR encrypted local Vault (`db2wormd auth set`).
    // Fail closed if an existing vault cannot be decrypted/read so login protection is never silently bypassed.
    // Require an explicit admin token before exposing the Web UI on any non-loopback address (#47).
    let admin_token = secrets::resolve_admin_token(&cfg.data_dir)
        .map_err(|err| {
            format!(
                "Failed to load encrypted Secret Vault while checking Web UI admin authentication ({err}). Fix or restore the vault before starting db2wormd."
            )
        })?
        .map(|(secret, _)| secret.expose().to_string());
    if !is_loopback_bind(&cfg.bind_addr) && admin_token.is_none() {
        return Err(format!(
            "Refusing to bind Web UI on non-loopback address '{}' without DB2WORM_ADMIN_TOKEN set (set env DB2WORM_ADMIN_TOKEN or run `db2wormd auth set --config {} --generate`, #47).",
            cfg.bind_addr,
            cfg_path.display()
        )
        .into());
    }

    let cleanup_data_dir = cfg.data_dir.clone();
    let db_path = cfg.data_dir.join("catalog.db");
    let (store, damaged_catalog) = CatalogStore::open_or_replace_damaged(&db_path)?;
    let _ = store.record_audit_event(&AuditEvent::success(
        op_id,
        "daemon.start",
        format!(
            "Started db2wormd on {} (mode={:?})",
            cfg.bind_addr, cfg.mode
        ),
    ));

    let bind_addr = cfg.bind_addr.clone();
    let state = Arc::new(AppState::new_with_token(cfg, store, cfg_path, admin_token));
    state
        .coordinator
        .lanes()
        .exclude_run_once(&cleanup_data_dir);

    // Bind Web UI listener BEFORE spawning any scheduler or cleanup tasks so port collisions
    // fail cleanly with zero side effects (#124).
    let router = build_router(Arc::clone(&state));
    let listener = TcpListener::bind(&bind_addr).await.map_err(|err| {
        format!(
            "Failed to bind Web UI on '{bind_addr}' (is another db2wormd instance already running on this port?): {err}"
        )
    })?;
    if let Some(ready_cb) = on_ready {
        ready_cb();
    }
    if let Some(damaged) = damaged_catalog {
        // Queued before the scheduler starts, so that it runs before the first FULL or DIFF.
        let rebuild_op_id = web::spawn_catalog_reconstruction(&state);
        report_damaged_catalog(&state, op_id, &damaged, rebuild_op_id);
    }

    // Run stale restore-test/standby_work & orphaned FULL/DIFF staging cleanup & old catalog pruning
    // off the startup path, holding all lanes so cleanup NEVER races with an active job (#102, #104, #124).
    let custom_staging_roots: Vec<PathBuf> = state
        .config_snapshot()
        .jobs
        .iter()
        .filter_map(|j| j.options.temp_staging_dir.clone())
        .collect();
    let prune_state = Arc::clone(&state);
    tokio::spawn(async move {
        let _exec_guard = prune_state.coordinator.lanes().exclusive().await;
        // A failover catches up outside the lanes and keeps its files in the same folders.
        let _standby_guard = standby::STANDBY_LOCK.lock().await;
        let prune_state_blocking = Arc::clone(&prune_state);
        let _ = tokio::task::spawn_blocking(move || {
            let cleaned = cleanup_stale_staging_dirs(&cleanup_data_dir, &custom_staging_roots);
            let leftovers = pipeline::report_leftovers(&cleanup_data_dir, &custom_staging_roots);
            for detail in leftovers {
                warn!(operation_id = %op_id, "{detail}");
                if let Ok(cat) = prune_state_blocking.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "staging.leftover_found",
                        "W_STAGING_LEFTOVER",
                        detail,
                    ));
                }
            }
            if cleaned > 0
                && let Ok(cat) = prune_state_blocking.catalog.lock()
            {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "staging.orphan_cleaned",
                    format!("Cleaned {cleaned} orphaned staging/transient directory(s) on startup"),
                ));
            }
            let _ = std::fs::remove_dir_all(cleanup_data_dir.join("standby_work"));
            if let Ok(cat) = prune_state_blocking.catalog.lock() {
                let _ = cat.prune_old_records(90, 90, Utc::now());
            }
        })
        .await;
    });

    // Background minute-tick scheduler (deterministic UTC, coalesced catch-up for `[[jobs]]`,
    // legacy `schedule`, and autonomous Warm-Standby tasks, #13, #60, #67, #88, #124).
    let sched_state = Arc::clone(&state);
    let scheduled_runs = {
        let dir = state.config_snapshot().data_dir;
        let runs = tokio::task::spawn_blocking(move || ScheduledRuns::load(&dir))
            .await
            .unwrap_or_default();
        Arc::new(Mutex::new(runs))
    };
    let sched_runs = Arc::clone(&scheduled_runs);
    let mut sched_shutdown = shutdown_rx.clone();
    let sched_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(30));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let init_dir = sched_state.config_snapshot().data_dir;
        let init_now = Utc::now();
        let mut last_evaluated: Option<DateTime<Utc>> =
            tokio::task::spawn_blocking(move || load_scheduler_watermark(&init_dir, init_now))
                .await
                .ok()
                .flatten();
        let mut last_persisted_minute: Option<i64> =
            last_evaluated.map(|ts| ts.timestamp().div_euclid(60));
        let mut last_daily_maintenance = Utc::now();
        let interrupted = sched_runs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take_retryable(&sched_state.config_snapshot(), init_now);
        for run in interrupted {
            warn!(
                job_id = run.job_id.as_deref().unwrap_or("legacy"),
                action = ?run.action,
                interrupted_operation_id = %run.operation_id,
                "Repeating a scheduled backup that the last daemon stop interrupted"
            );
            // The dispatch time stays, so the age limit counts from the original run.
            if let Some(job_id) = run.file_job_id() {
                dispatch_scheduled_file_run(
                    &sched_state,
                    &sched_runs,
                    job_id,
                    run.dispatched_utc,
                    true,
                );
                continue;
            }
            dispatch_scheduled_run(
                &sched_state,
                &sched_runs,
                run.job_id,
                run.action,
                run.dispatched_utc,
                true,
            );
        }
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = Utc::now();
                    sched_state.coordinator.record_tick(now);
                    if let Some(prev) = last_evaluated
                        && now < prev
                    {
                        let backwards = prev.signed_duration_since(now);
                        if backwards <= chrono::Duration::minutes(MAX_HELD_CLOCK_STEP_MINUTES) {
                            warn!(
                                backwards_secs = backwards.num_seconds(),
                                "Detected backward wall-clock jump; holding scheduler watermark monotonic to prevent duplicate dispatches (#124)"
                            );
                            continue;
                        }
                        warn!(
                            backwards_secs = backwards.num_seconds(),
                            "Detected large backward clock reset; resetting the scheduler watermark so backups go on"
                        );
                        last_evaluated = Some(now);
                        let wm_dir = sched_state.config_snapshot().data_dir;
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Err(err) = save_scheduler_watermark(&wm_dir, now) {
                                warn!(error = %err, "Failed to persist reset scheduler watermark");
                            }
                        })
                        .await;
                        last_persisted_minute = Some(now.timestamp().div_euclid(60));
                        continue;
                    }
                    let cfg_snap = sched_state.config_snapshot();
                    let clock = cfg_snap.schedule_clock();

                    // Dedicated Hotspare Server B pauses all backup-source schedules (`[[jobs]]` &
                    // legacy `schedule`) and runs exclusively Warm-Standby sync + nightly CHECKDB.
                    if cfg_snap.server.role != ServerRole::Hotspare {
                        // Evaluate every enabled named backup job (`[[jobs]]`, #88).
                        for job in cfg_snap.jobs.iter().filter(|j| j.enabled) {
                            let job_actions = due_job_runs(&job.schedule, cfg_snap.mode, clock, last_evaluated, now);
                            for action in job_actions {
                                if matches!(action, ScheduledAction::Diff | ScheduledAction::Log)
                                    && !job.takes_diff_and_log(&cfg_snap)
                                {
                                    continue;
                                }
                                info!(job_id = %job.id, job_name = %job.name, ?action, "Dispatching scheduled named backup job via JobCoordinator");
                                dispatch_scheduled_run(
                                    &sched_state,
                                    &sched_runs,
                                    Some(job.id.clone()),
                                    action,
                                    now,
                                    false,
                                );
                            }
                        }

                        // Evaluate legacy top-level `schedule` only when enabled legacy `[[databases]]`
                        // exist OR neither `[[jobs]]` nor `[[restore_tasks]]` exist (#67, #88, #124).
                        if cfg_snap.runs_legacy_schedule() {
                            let actions = due_schedule_runs(&cfg_snap.schedule, cfg_snap.mode, clock, last_evaluated, now);
                            for action in actions {
                                info!(?action, "Dispatching scheduled legacy backup action via JobCoordinator");
                                dispatch_scheduled_run(
                                    &sched_state,
                                    &sched_runs,
                                    None,
                                    action,
                                    now,
                                    false,
                                );
                            }
                        }
                    }

                    if cfg_snap.server.role != ServerRole::Hotspare {
                        for job in cfg_snap.file_jobs.iter().filter(|j| j.enabled) {
                            if file_jobs::is_due(job, &cfg_snap, last_evaluated, now) {
                                info!(job_id = %job.id, "Dispatching scheduled file backup");
                                dispatch_scheduled_file_run(
                                    &sched_state,
                                    &sched_runs,
                                    &job.id,
                                    now,
                                    false,
                                );
                            }
                        }
                    }

                    // Evaluate autonomous Warm-Standby polling & nightly DBCC CHECKDB tasks (`[[restore_tasks]]`).
                    if cfg_snap.restore_tasks.iter().any(|t| t.enabled) {
                        let sb_data_dir = cfg_snap.data_dir.clone();
                        let sb_state_res = tokio::task::spawn_blocking(move || {
                            StandbyStateStore::load_checked(&sb_data_dir)
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("standby state load task failed: {e}")));
                        match sb_state_res {
                            Ok(sb_state) => {
                                for rt in cfg_snap.restore_tasks.iter().filter(|t| t.enabled) {
                                    if sched_state.coordinator.is_standby_task_active(&rt.id) {
                                        continue;
                                    }
                                    let prev_disp =
                                        sched_state.coordinator.last_standby_dispatched(&rt.id);
                                    if standby_task_is_due(rt, &sb_state, prev_disp, clock, now) {
                                        info!(task_id = %rt.id, task_name = %rt.name, "Dispatching scheduled warm-standby sync / CHECKDB via JobCoordinator");
                                        let _ = sched_state.coordinator.spawn_standby_task(
                                            Arc::clone(&sched_state),
                                            rt.id.clone(),
                                            false,
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::error!(error = %err, "standby_state.json unreadable/corrupt; failing closed and skipping scheduled standby dispatch (#14)");
                            }
                        }
                    }

                    // Periodic daily catalog pruning + WAL truncation + stale update sweep so
                    // long-running daemons keep `catalog.db` bounded without restarting.
                    if now.signed_duration_since(last_daily_maintenance)
                        >= chrono::Duration::hours(24)
                    {
                        last_daily_maintenance = now;
                        let maint_state = Arc::clone(&sched_state);
                        let maint_dir = cfg_snap.data_dir.clone();
                        tokio::spawn(async move {
                            // Waits for an idle moment instead of queueing in front of backups.
                            let _exec_guard = loop {
                                if let Some(guard) = maint_state.coordinator.lanes().try_exclusive()
                                {
                                    break guard;
                                }
                                tokio::time::sleep(Duration::from_secs(20)).await;
                            };
                            let maint_blocking = Arc::clone(&maint_state);
                            let _ = tokio::task::spawn_blocking(move || {
                                crate::updater::cleanup_stale_update_downloads(&maint_dir);
                                if let Ok(cat) = maint_blocking.catalog.lock() {
                                    let _ = cat.prune_old_records(90, 90, Utc::now());
                                }
                            })
                            .await;
                        });
                    }
                    persist_scheduled_runs(&sched_state, &sched_runs).await;
                    last_evaluated = Some(now);
                    let now_min = now.timestamp().div_euclid(60);
                    if last_persisted_minute != Some(now_min) {
                        let wm_dir = cfg_snap.data_dir.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Err(err) = save_scheduler_watermark(&wm_dir, now) {
                                warn!(error = %err, "Failed to persist scheduler watermark");
                            }
                        })
                        .await;
                        last_persisted_minute = Some(now_min);
                    }
                }
                _ = sched_shutdown.changed() => {
                    if *sched_shutdown.borrow() {
                        if let Some(ts) = last_evaluated
                            && last_persisted_minute != Some(ts.timestamp().div_euclid(60))
                        {
                            let wm_dir = sched_state.config_snapshot().data_dir;
                            let _ = tokio::task::spawn_blocking(move || {
                                let _ = save_scheduler_watermark(&wm_dir, ts);
                            })
                            .await;
                        }
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(coverage::watch_server_databases(
        Arc::clone(&state),
        shutdown_rx.clone(),
    ));
    tokio::spawn(lzl_health::watch(Arc::clone(&state), shutdown_rx.clone()));
    tokio::spawn(fleet::watch(Arc::clone(&state), shutdown_rx.clone()));

    info!(operation_id = %op_id, addr = %bind_addr, "DB2WORM local Web UI listening");
    println!("DB2WORM Web UI listening at http://{bind_addr}");

    let mut http_shutdown_rx = shutdown_rx.clone();
    let http_coord = Arc::clone(&state);
    let server_fut = std::future::IntoFuture::into_future(
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            while !*http_shutdown_rx.borrow() {
                if http_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            http_coord.coordinator.mark_shutting_down();
            info!("Shutdown signal received, stopping db2wormd cleanly");
        }),
    );
    tokio::pin!(server_fut);
    let server_res = tokio::select! {
        res = &mut server_fut => Some(res),
        _ = async {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
            state.coordinator.mark_shutting_down();
            tokio::time::sleep(Duration::from_secs(5)).await;
        } => {
            warn!("Timed out waiting for idle HTTP connections to close; continuing daemon shutdown");
            None
        }
    };
    state.coordinator.mark_shutting_down();

    sched_handle.abort();
    let _ = sched_handle.await;

    // Drain any in-flight backup/restore jobs cleanly before exiting (#62).
    if state.coordinator.running_jobs_count() > 0 {
        warn!(
            running = state.coordinator.running_jobs_count(),
            "Waiting for in-flight backup jobs to finish before exit"
        );
        state.coordinator.drain(SHUTDOWN_DRAIN).await;
    }
    persist_scheduled_runs(&state, &scheduled_runs).await;
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "daemon.stop",
            "Stopped db2wormd cleanly",
        ));
    }
    if let Some(res) = server_res {
        res?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod watermark_tests {
    use super::*;

    #[test]
    fn scheduler_watermark_persists_caps_catchup_and_recovers_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let now = Utc::now();
        assert!(load_scheduler_watermark(dir.path(), now).is_none());

        let two_hours_ago = now - chrono::Duration::hours(2);
        save_scheduler_watermark(dir.path(), two_hours_ago).unwrap();
        let loaded = load_scheduler_watermark(dir.path(), now).unwrap();
        assert_eq!(loaded, two_hours_ago);

        // A long pause counts for a month at most (#67).
        save_scheduler_watermark(dir.path(), now - chrono::Duration::days(90)).unwrap();
        let capped = load_scheduler_watermark(dir.path(), now).unwrap();
        assert_eq!(capped, now - chrono::Duration::days(31));

        // Corrupt JSON recovers safely to None.
        std::fs::write(dir.path().join(SCHEDULER_WATERMARK_FILE), b"{corrupt").unwrap();
        assert!(load_scheduler_watermark(dir.path(), now).is_none());
    }

    #[test]
    fn a_restore_reports_each_backup_and_its_progress() {
        use db2worm_core::BackupKind;
        let dir = tempfile::tempdir().unwrap();
        let full = dir.path().join("full.bak");
        std::fs::write(&full, [0u8; 64]).unwrap();
        let files = [
            (BackupKind::Full, full.to_string_lossy().into_owned()),
            (BackupKind::Log, "missing_1.trn".to_string()),
            (BackupKind::Log, "missing_2.trn".to_string()),
        ];
        let op_id = OperationId::new();
        let run = CommandRun::start(
            op_id,
            ScheduledAction::RestoreTest,
            RunKind::Restore,
            Some("shop".to_string()),
        );
        let progress = run.progress();
        let now = || {
            let jobs = progress.jobs.lock().unwrap();
            let db = jobs[&op_id.to_string()].db_progress.clone().unwrap();
            (
                db.step,
                db.part,
                db.parts,
                db.progress.percent,
                db.progress.remaining_secs,
            )
        };
        let report = |command: &str, percent, remaining_ms| {
            progress.update_statement_progress(&db2worm_db_mssql::StatementProgress {
                command: command.to_string(),
                percent,
                remaining_ms: Some(remaining_ms),
            });
        };
        // Nothing runs in the database server yet.
        report("RESTORE DATABASE", 50.0, 1_000);

        progress.begin_restore_step(&files, 0);
        report("RESTORE DATABASE", 0.0, 0);
        assert_eq!(now(), ("restore_files".to_string(), 1, 1, None, None));
        report("RESTORE DATABASE", 40.0, 90_000);
        assert_eq!(
            now(),
            ("restore_full".to_string(), 1, 1, Some(40.0), Some(90))
        );
        report("ALTER DATABASE", 1.0, 0);
        assert_eq!(now().3, Some(40.0));
        report("RESTORE DATABASE", 100.0, 0);
        assert_eq!(now(), ("restore_finish".to_string(), 1, 1, None, None));

        progress.begin_restore_step(&files, 2);
        assert_eq!(now(), ("restore_log".to_string(), 2, 2, Some(50.0), None));
        report("RESTORE LOG", 50.0, 4_000);
        assert_eq!(now().3, Some(75.0));
        // The last backup is read, but the database is not ready yet.
        report("RESTORE LOG", 100.0, 0);
        assert_eq!(now(), ("restore_finish".to_string(), 1, 1, None, None));
        report("RESTORE LOG", 100.0, 0);
        assert_eq!(now().0, "restore_finish");
        progress.begin_restore_step(&files, 1);
        report("RESTORE LOG", 100.0, 0);
        assert_eq!(now(), ("restore_log".to_string(), 1, 2, Some(50.0), None));
        assert!(progress.wants_statement_progress());

        progress.set_phase(run_profile::PHASE_CHECKDB, None);
        report("DBCC TABLE CHECK", 30.0, 8_000);
        assert_eq!(now(), ("checkdb".to_string(), 1, 1, Some(30.0), Some(8)));
        report("DBCC CHECKCATALOG", 0.0, 0);
        assert_eq!(now(), ("checkdb".to_string(), 1, 1, Some(30.0), None));
        progress.set_phase("cleanup", None);
        assert!(!progress.wants_statement_progress());

        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        run.finish(&catalog, true);
        let (summary, _) = catalog
            .lock()
            .unwrap()
            .run_profile(&op_id.to_string())
            .unwrap()
            .unwrap();
        let stored: RunProfile = serde_json::from_str(&summary).unwrap();
        assert_eq!(
            (stored.kind(), stored.state.as_str()),
            (RunKind::Restore, "completed")
        );
        let full = stored.steps.iter().find(|s| s.phase == "restore_full");
        assert_eq!(full.unwrap().bytes, Some(64));

        let stopped =
            CommandRun::start(op_id, ScheduledAction::RestoreTest, RunKind::Standby, None);
        let new_id = OperationId::new();
        let stopped = stopped.renamed(new_id);
        stopped.progress().set_phase("downloading", None);
        stopped.finish_cancelled(&catalog);
        let catalog = catalog.into_inner().unwrap();
        // Cancelled runs are listed, unlike syncs that found nothing.
        let listed = catalog.list_run_profiles(false, false, 1).unwrap();
        assert_eq!(listed[0].0, new_id.to_string());
        let stored: RunProfile = serde_json::from_str(&listed[0].1).unwrap();
        assert_eq!(stored.state, "cancelled");
        assert!(stored.steps.iter().any(|s| s.phase == "downloading"));

        let quick = CommandRun::start(op_id, ScheduledAction::Log, RunKind::Backup, None);
        let empty = Mutex::new(CatalogStore::open_in_memory().unwrap());
        quick.finish_if_slower(&empty, Duration::from_secs(60), true);
        assert!(
            !empty
                .lock()
                .unwrap()
                .has_run_profile(&op_id.to_string())
                .unwrap()
        );
    }

    #[test]
    fn a_job_cancelled_while_it_leaves_the_queue_does_not_start() {
        let coord = JobCoordinator::new();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let op_id = OperationId::new();
        let action = ScheduledAction::FullRegular;
        coord.record_job_entry(
            op_id,
            BackgroundJobStatus::new_queued(op_id, action, None, None, true),
        );
        let _guard =
            coord.make_run_guard(op_id, "x".to_string(), None, None, JobCancelHandle::new());
        let outcome = coord.cancel_job(&op_id.to_string(), &catalog);
        assert_eq!(outcome, CancelJobOutcome::CancelledImmediately);
        assert!(!coord.mark_running(op_id, "x", &catalog));
        assert_eq!(coord.list_jobs_snapshot(1).jobs[0].state, "cancelled");
    }

    #[test]
    fn a_mirror_stays_active_until_its_last_run_ends() {
        let coord = JobCoordinator::new();
        let start = |key: &str| {
            let task = Some("mirror".to_string());
            let handle = JobCancelHandle::new();
            coord.make_run_guard(OperationId::new(), key.to_string(), None, task, handle)
        };
        let (sync, check) = (start("sync"), start("check"));
        drop(sync);
        assert!(coord.is_standby_task_active("Mirror"));
        drop(check);
        assert!(!coord.is_standby_task_active("Mirror"));
    }

    #[test]
    fn only_the_newest_sync_without_news_stays_in_the_list() {
        let coord = JobCoordinator::new();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let run = |mirror: &str, dedup_key: &str, phase: &str, failed: bool| {
            let op_id = OperationId::new();
            let action = ScheduledAction::RestoreTest;
            let entry = BackgroundJobStatus::new_queued(
                op_id,
                action,
                Some(mirror.to_string()),
                None,
                true,
            );
            coord.record_job_entry(op_id, entry);
            assert!(coord.mark_running(op_id, dedup_key, &catalog));
            let progress = coord.make_progress_handle(op_id, JobCancelHandle::new());
            progress.set_phase(phase, None);
            let summary = ActionRunSummary {
                operation_id: op_id,
                action,
                succeeded_dbs: Vec::new(),
                failed_dbs: if failed {
                    vec![("shop".to_string(), "no space".to_string())]
                } else {
                    Vec::new()
                },
                preflight_warnings: Vec::new(),
                alert_decision: "none".to_string(),
                dead_man_pinged: false,
            };
            coord.finish_job_entry(op_id, summary, &catalog);
            op_id
        };
        let sync = |mirror: &str, phase: &str, failed: bool| {
            run(mirror, &format!("standby:{mirror}:false"), phase, failed)
        };
        let checked = sync("a", run_profile::PHASE_CHECKDB, false);
        let test = run("a", "job:a:restore_test", "reconstructing", false);
        let replaced = sync("a", "reconstructing", false);
        let other_mirror = sync("b", "reconstructing", false);
        let failed = sync("a", "reconstructing", true);
        sync("a", "reconstructing", false);
        let newest = sync("a", "reconstructing", false);

        let snapshot = coord.list_jobs_snapshot(30);
        let mut listed: Vec<_> = snapshot.jobs.iter().map(|j| j.operation_id).collect();
        let mut expected = vec![checked, test, other_mirror, failed, newest];
        listed.sort_by_key(ToString::to_string);
        expected.sort_by_key(ToString::to_string);
        assert_eq!(listed, expected);
        assert!(
            !coord
                .job_order
                .lock()
                .unwrap()
                .contains(&replaced.to_string())
        );
        // The history keeps every run.
        assert!(
            catalog
                .lock()
                .unwrap()
                .has_run_profile(&replaced.to_string())
                .unwrap()
        );
        assert_eq!(
            coord.job_status(newest).unwrap().kind,
            Some(RunKind::Standby)
        );
    }

    #[tokio::test]
    async fn a_second_start_joins_the_running_operation_until_it_is_done() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            ..Default::default()
        };
        let state = Arc::new(AppState::new_with_token(
            cfg,
            CatalogStore::open_in_memory().unwrap(),
            dir.path().join("db2worm.toml"),
            None,
        ));
        let release = Arc::new(tokio::sync::Notify::new());
        let start = |until_done| {
            let release = Arc::clone(&release);
            state.coordinator.spawn_progress_task_in(
                Lane::Heavy,
                Arc::clone(&state),
                ScheduledAction::FullRegular,
                format!("test:{until_done}"),
                until_done,
                "Images".to_string(),
                false,
                move |_, op_id, _| async move {
                    release.notified().await;
                    ActionRunSummary {
                        operation_id: op_id,
                        action: ScheduledAction::FullRegular,
                        succeeded_dbs: Vec::new(),
                        failed_dbs: Vec::new(),
                        preflight_warnings: Vec::new(),
                        alert_decision: String::new(),
                        dead_man_pinged: false,
                    }
                },
            )
        };
        let wait_for = |op: OperationId, wanted: &'static str| {
            let state = Arc::clone(&state);
            async move {
                while state.coordinator.job_status(op).unwrap().state != wanted {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        };
        for until_done in [true, false] {
            let first = start(until_done);
            wait_for(first, "running").await;
            let second = start(until_done);
            assert_eq!(second == first, until_done);
            let key = format!("test:{until_done}");
            let shown = state.coordinator.active_operation(&key);
            assert_eq!(shown, until_done.then_some(first));
            release.notify_one();
            while state.coordinator.active_operation(&key).is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    }

    #[tokio::test]
    async fn a_finished_run_leaves_its_steps_in_the_catalog() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            ..Default::default()
        };
        let state = Arc::new(AppState::new_with_token(
            cfg,
            CatalogStore::open_in_memory().unwrap(),
            dir.path().join("db2worm.toml"),
            None,
        ));
        let op_id = state.coordinator.spawn_progress_task(
            Arc::clone(&state),
            ScheduledAction::FullCopyOnly,
            "test:profile".to_string(),
            "Nightly".to_string(),
            false,
            |state, op_id, progress| async move {
                progress.set_encrypted(true);
                progress.set_current_db(Some("shop".to_string()), 0, 1);
                progress.set_phase("sql_backup", None);
                progress.add_step_bytes(&["sql_backup"], 4096);
                progress.set_phase("uploading", None);
                progress.begin_side_step(run_profile::PHASE_LOCAL_COPY);
                progress.update_transfer_progress(
                    db2worm_storage::TransferDirection::VerifyRead,
                    1,
                    2,
                );
                progress.end_step(run_profile::PHASE_LOCAL_COPY);
                tokio::time::sleep(Duration::from_millis(700)).await;
                let live_profile = || {
                    state
                        .coordinator
                        .live_run_profile(&op_id.to_string())
                        .unwrap()
                };
                // The first load sample can take longer than that on a busy Windows server.
                for _ in 0..100 {
                    if live_profile().memory_total > 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                let live = live_profile();
                assert_eq!(live.state, "running");
                assert_eq!(state.coordinator.live_run_profiles().len(), 1);
                assert!(live.duration_ms >= 700);
                ActionRunSummary {
                    operation_id: op_id,
                    action: ScheduledAction::FullCopyOnly,
                    succeeded_dbs: vec!["shop".to_string()],
                    failed_dbs: Vec::new(),
                    preflight_warnings: Vec::new(),
                    alert_decision: "none".to_string(),
                    dead_man_pinged: false,
                }
            },
        );
        let id = op_id.to_string();
        for _ in 0..200 {
            if state.coordinator.job_status(op_id).unwrap().state == "completed" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(state.coordinator.job_status(op_id).unwrap().has_run_profile);
        assert!(state.coordinator.live_run_profile(&id).is_none());
        assert!(state.coordinator.live_run_profiles().is_empty());

        let (summary, samples) = state
            .catalog
            .lock()
            .unwrap()
            .run_profile(&id)
            .unwrap()
            .unwrap();
        let profile: RunProfile = serde_json::from_str(&summary).unwrap();
        let samples: Vec<run_profile::LoadSample> = serde_json::from_str(&samples).unwrap();
        assert_eq!(profile.state, "completed");
        assert!(profile.encrypted);
        let phases: Vec<_> = profile.steps.iter().map(|s| s.phase.as_str()).collect();
        assert_eq!(
            phases,
            [
                "preflight",
                "preflight",
                "sql_backup",
                "uploading",
                "local_copy",
                "verifying_remote"
            ]
        );
        assert_eq!(profile.steps[2].bytes, Some(4096));
        assert_eq!(profile.steps[2].database.as_deref(), Some("shop"));
        assert!(profile.steps.iter().all(|s| s.end_ms.is_some()));
        assert!(!samples.is_empty());
        assert!(profile.memory_total >= profile.load.mem_max);
        assert!(samples[0].mem > 0 && samples[0].own.mem > 0);
    }

    #[tokio::test]
    async fn run_removed_from_the_queue_by_a_shutdown_stays_in_the_journal() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            file_jobs: vec![file_jobs::FileJobConfig {
                id: "images".to_string(),
                enabled: true,
                ..Default::default()
            }],
            ..DaemonConfig::default()
        };
        let state = Arc::new(AppState::new(
            cfg,
            CatalogStore::open_in_memory().unwrap(),
            dir.path().join("db2worm.toml"),
        ));
        let busy = state.coordinator.lanes().exclusive().await;
        let runs = Arc::new(Mutex::new(ScheduledRuns::default()));
        let now = Utc::now();
        dispatch_scheduled_run(
            &state,
            &runs,
            None,
            ScheduledAction::FullCopyOnly,
            now,
            false,
        );
        dispatch_scheduled_file_run(&state, &runs, "images", now, false);
        let cancelled = state
            .coordinator
            .spawn_action(Arc::clone(&state), ScheduledAction::RestoreTest);
        state
            .coordinator
            .cancel_job(&cancelled.to_string(), &state.catalog);
        state.coordinator.drain(Duration::from_millis(200)).await;
        assert!(state.coordinator.is_run_settled(cancelled));

        state.coordinator.mark_shutting_down();
        state.coordinator.drain(Duration::from_secs(5)).await;
        persist_scheduled_runs(&state, &runs).await;
        drop(busy);

        let mut cfg = state.config_snapshot();
        let files = ScheduledRuns::load(dir.path()).take_retryable(&cfg, Utc::now());
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].file_job_id(), Some("images"));
        // Without other jobs the legacy schedule is active.
        cfg.file_jobs.clear();
        let left = ScheduledRuns::load(dir.path()).take_retryable(&cfg, Utc::now());
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].action, ScheduledAction::FullCopyOnly);
        assert_eq!(left[0].dispatched_utc, now);
        assert!(!state.coordinator.is_run_settled(left[0].operation_id));
        assert!(state.coordinator.is_run_settled(OperationId::new()));
    }

    #[test]
    fn coordinator_cancel_protects_active_log_and_labels_tasks() {
        assert_eq!(
            infer_serialized_task_label("benchmark:123"),
            "Compression Benchmark"
        );
        assert_eq!(infer_serialized_task_label("cutover:all"), "Guided Cutover");
        assert_eq!(
            infer_serialized_task_label("catalog:reconstruct"),
            "WORM Catalog Reconstruction"
        );
        assert_eq!(
            infer_serialized_task_label("promote:t1"),
            "Hotspare Failover Promote: t1"
        );
        assert_eq!(infer_serialized_task_label("custom:op"), "custom:op");

        assert_eq!(
            non_overlap_key_for_action("job:erp", ScheduledAction::FullCopyOnly, false).as_deref(),
            Some("job:erp:full")
        );
        assert_eq!(
            non_overlap_key_for_action("job:erp", ScheduledAction::FullRegular, false).as_deref(),
            Some("job:erp:full")
        );
        assert!(
            non_overlap_key_for_action("job:erp", ScheduledAction::FullRegular, true).is_none()
        );
        assert!(non_overlap_key_for_action("job:erp", ScheduledAction::Log, false).is_none());

        let coord = JobCoordinator::new();
        let cat = Mutex::new(CatalogStore::open_in_memory().unwrap());
        assert_eq!(
            coord.cancel_job("01MISSING00000000000000000", &cat),
            CancelJobOutcome::NotFound
        );

        let log_op = OperationId::new();
        let cancel_handle = JobCancelHandle::new();
        cancel_handle.set_irreplaceable_log_active(true);
        let mut status = BackgroundJobStatus::new_queued(
            log_op,
            ScheduledAction::Log,
            Some("erp".to_string()),
            Some("ERP Nightly".to_string()),
            true,
        );
        status.state = "running".to_string();
        coord.record_job_entry(log_op, status);
        let _guard = coord.make_run_guard(
            log_op,
            "job:erp:Log:false".to_string(),
            None,
            None,
            cancel_handle.clone(),
        );
        assert_eq!(
            coord.cancel_job(&log_op.to_string(), &cat),
            CancelJobOutcome::ProtectedActiveLog
        );
        assert!(!cancel_handle.is_cancelled());

        // Committed regular FULL, active upload, and RestoreCommitting phases refuse cancellation cleanly
        cancel_handle.set_protected_phase(Some(ProtectedCancelPhase::CommittedRegularFull));
        assert_eq!(
            coord.cancel_job(&log_op.to_string(), &cat),
            CancelJobOutcome::ProtectedRegularFull
        );
        cancel_handle.set_protected_phase(Some(ProtectedCancelPhase::Uploading));
        assert_eq!(
            coord.cancel_job(&log_op.to_string(), &cat),
            CancelJobOutcome::ProtectedUploading
        );
        cancel_handle.set_protected_phase(Some(ProtectedCancelPhase::RestoreCommitting));
        assert_eq!(
            coord.cancel_job(&log_op.to_string(), &cat),
            CancelJobOutcome::ProtectedRestoreCommitting
        );
        assert!(!cancel_handle.is_cancelled());

        // Atomic CAS mutual exclusion: once cancelled, try_enter_protected_phase MUST fail!
        let cas_handle = JobCancelHandle::new();
        assert!(cas_handle.try_request_cancel().is_ok());
        assert!(!cas_handle.try_enter_protected_phase(ProtectedCancelPhase::RestoreCommitting));

        // Conversely, once entered into RestoreCommitting, try_request_cancel MUST fail with exact phase!
        let ponr_handle = JobCancelHandle::new();
        assert!(ponr_handle.try_enter_protected_phase(ProtectedCancelPhase::RestoreCommitting));
        assert_eq!(
            ponr_handle.try_request_cancel(),
            Err(ProtectedCancelPhase::RestoreCommitting)
        );
        assert!(!ponr_handle.is_cancelled());
        // Clearing protected phase restores cancellability (e.g. between DBs in multi-DB restore)
        ponr_handle.set_protected_phase(None);
        assert!(ponr_handle.try_request_cancel().is_ok());
        assert!(ponr_handle.is_cancelled());

        // Nested restore work directory byte progress inspection (depth <= 3, skips marker file)
        let nested_root = tempfile::tempdir().unwrap();
        std::fs::write(nested_root.path().join(STAGING_MARKER_FILE), b"{}").unwrap();
        let archives_sub = nested_root.path().join("sync").join("_archives");
        let step_sub = nested_root.path().join("sync").join("step_000_test");
        std::fs::create_dir_all(&archives_sub).unwrap();
        std::fs::create_dir_all(&step_sub).unwrap();
        std::fs::write(archives_sub.join("part.7z"), vec![1u8; 400]).unwrap();
        std::fs::write(step_sub.join("db_FULL.bak"), vec![2u8; 600]).unwrap();
        let (bytes, files, mod_ts) = inspect_staging_dir_progress(nested_root.path()).unwrap();
        assert_eq!(bytes, 1000);
        assert_eq!(files, 2);
        assert!(mod_ts.is_some());

        // Pin running job above >30 newer queued jobs and preserve full aggregate counts
        let mut queue_guards = Vec::new();
        for idx in 0..35usize {
            let q_op = OperationId::new();
            let q_handle = JobCancelHandle::new();
            let mut q_status = BackgroundJobStatus::new_queued(
                q_op,
                ScheduledAction::Log,
                Some(format!("q-{idx}")),
                Some(format!("Queued {idx}")),
                true,
            );
            q_status.started_at_utc = Utc::now() + chrono::Duration::seconds(idx as i64 + 1);
            coord.record_job_entry(q_op, q_status);
            queue_guards.push(coord.make_run_guard(q_op, format!("q:{idx}"), None, None, q_handle));
        }
        let snap = coord.list_jobs_snapshot(30);
        assert_eq!(snap.running_count, 1);
        assert_eq!(snap.queued_count, 35);
        assert_eq!(snap.jobs.len(), 30);
        assert_eq!(snap.jobs[0].operation_id, log_op);
        drop(queue_guards);

        // Non-cancellable task refuses cancellation cleanly
        let nc_op = OperationId::new();
        let nc_handle = JobCancelHandle::new();
        coord.record_job_entry(
            nc_op,
            BackgroundJobStatus::new_queued(
                nc_op,
                ScheduledAction::RestoreTest,
                None,
                Some("Guided Cutover".to_string()),
                false,
            ),
        );
        let _nc_guard = coord.make_run_guard(nc_op, "cutover:1".to_string(), None, None, nc_handle);
        assert_eq!(
            coord.cancel_job(&nc_op.to_string(), &cat),
            CancelJobOutcome::NotCancellable
        );
    }

    #[test]
    fn transfer_progress_tracks_throughput_eta_stall_and_direction_reset() {
        let base = Utc::now();
        let mut tr = TransferProgressSnapshot::new(
            "upload",
            0,
            100_000_000,
            base,
            Some("DERP Relay (fra)".to_string()),
            true,
        );
        assert_eq!(tr.percent, 0.0);
        assert!(tr.network_relayed);
        assert!(!tr.stalled);

        // 20 MB transferred in 2.0s => 10.0 MB/s (80.0 Mbit/s), 80 MB remaining => ETA 8s
        tr.record_sample(20_000_000, 100_000_000, base + chrono::Duration::seconds(2));
        assert!((tr.percent - 20.0).abs() < 0.01);
        assert!((tr.throughput_mb_s - 10.0).abs() < 0.05);
        assert!((tr.throughput_mbit_s - 80.0).abs() < 0.2);
        assert_eq!(tr.eta_secs, Some(8));
        assert!(!tr.stalled);

        // 35 seconds with no progress => stalled = true, eta_secs cleared!
        tr.refresh_stall(base + chrono::Duration::seconds(37), true);
        assert!(tr.stalled);
        assert_eq!(tr.stall_secs, 35);
        assert_eq!(tr.eta_secs, None);

        // Completed transfer is never marked stalled
        tr.record_sample(
            100_000_000,
            100_000_000,
            base + chrono::Duration::seconds(40),
        );
        tr.refresh_stall(base + chrono::Duration::seconds(100), true);
        assert!(!tr.stalled);
        assert_eq!(tr.eta_secs, Some(0));

        // JobProgressHandle roundtrip + direction transition + clear
        let coord = JobCoordinator::new();
        let op = OperationId::new();
        let cancel = JobCancelHandle::new();
        coord.record_job_entry(
            op,
            BackgroundJobStatus::new_queued(op, ScheduledAction::FullRegular, None, None, true),
        );
        let progress = coord.make_progress_handle(op, cancel);
        progress.set_network_path(Some("Direct (192.168.1.50:41641)".to_string()), false);
        progress.update_transfer_progress(db2worm_storage::TransferDirection::Upload, 50, 100);
        let st1 = coord.job_status_with_live_stats(&op.to_string()).unwrap();
        let t1 = st1.transfer.unwrap();
        assert_eq!(t1.direction, "upload");
        assert_eq!(t1.bytes_done, 50);
        assert!(progress.is_transferring());
        progress.update_transfer_progress(db2worm_storage::TransferDirection::Upload, 100, 100);
        assert!(!progress.is_transferring());
        assert_eq!(
            t1.network_path.as_deref(),
            Some("Direct (192.168.1.50:41641)")
        );
        assert!(!t1.network_relayed);

        // Switching to VerifyRead resets transfer snapshot cleanly
        progress.update_transfer_progress(db2worm_storage::TransferDirection::VerifyRead, 10, 100);
        let st2 = coord.job_status_with_live_stats(&op.to_string()).unwrap();
        let t2 = st2.transfer.unwrap();
        assert_eq!(t2.direction, "verify_read");
        assert_eq!(t2.bytes_done, 10);

        progress.clear_transfer_progress();
        let st3 = coord.job_status_with_live_stats(&op.to_string()).unwrap();
        assert!(st3.transfer.is_none());
    }

    #[test]
    fn a_backup_upload_counts_all_files_and_names_the_read_back() {
        use db2worm_storage::{TransferDirection, TransferPlan, TransferProgress};
        let coord = JobCoordinator::new();
        let op = OperationId::new();
        coord.record_job_entry(
            op,
            BackgroundJobStatus::new_queued(op, ScheduledAction::FullRegular, None, None, true),
        );
        let progress = coord.make_progress_handle(op, JobCancelHandle::new());
        let transfer = || {
            coord
                .job_status_with_live_stats(&op.to_string())
                .unwrap()
                .transfer
                .unwrap()
        };
        let first = TransferPlan {
            file_index: 1,
            file_count: 2,
            bytes_before: 0,
            bytes_all: 1000,
            read_back: true,
        };
        let event = |direction, bytes_done, total_bytes, plan| TransferProgress {
            direction,
            bytes_done,
            total_bytes,
            plan,
        };

        progress.record_transfer(event(TransferDirection::Upload, 450, 900, Some(first)));
        let tr = transfer();
        assert_eq!((tr.bytes_done, tr.total_bytes), (450, 1000));
        assert_eq!((tr.file_index, tr.file_count), (Some(1), Some(2)));
        assert_eq!(tr.read_back_bytes, Some(900));
        assert!(!tr.file_done);

        // A NAS that takes long to finish a completely sent file is not a stalled transfer.
        progress.record_transfer(event(TransferDirection::Upload, 900, 900, Some(first)));
        let mut tr = transfer();
        tr.refresh_stall(Utc::now() + chrono::Duration::seconds(600), true);
        assert!(!tr.stalled);

        progress.record_transfer(event(TransferDirection::VerifyRead, 900, 900, Some(first)));
        assert_eq!(transfer().read_back_bytes, None);

        let second = TransferPlan {
            file_index: 2,
            bytes_before: 900,
            ..first
        };
        progress.record_transfer(event(TransferDirection::Upload, 50, 100, Some(second)));
        let tr = transfer();
        assert_eq!((tr.bytes_done, tr.total_bytes), (950, 1000));
        assert_eq!(tr.file_index, Some(2));
        assert_eq!(tr.read_back_bytes, Some(100));

        // Transfers outside a backup upload have no position.
        progress.record_transfer(event(TransferDirection::Download, 5, 10, None));
        let tr = transfer();
        assert_eq!((tr.bytes_done, tr.total_bytes), (5, 10));
        assert_eq!((tr.file_index, tr.read_back_bytes), (None, None));
    }
}
