pub mod benchmark;
pub mod config;
pub mod discovery;
pub mod doctor;
pub mod executor;
pub mod jobs;
pub mod pipeline;
pub mod producers;
pub mod scheduler;
pub mod secrets;
pub mod service;
pub mod staging_acl;
pub mod standby;
pub mod status;
pub mod updater;
pub mod web;

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use db2worm_catalog::CatalogStore;
use db2worm_core::{AuditEvent, OperationId};
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};

pub use benchmark::{
    BenchmarkProfileResult, BenchmarkProfileSpec, BenchmarkRecommendation, BenchmarkSampleSource,
    COMPRESSION_BENCHMARKS_FILE, ChosenBenchmarkSetting, CompressionBenchmarkRecord,
    CompressionBenchmarkRequest, CompressionBenchmarkStore, DEFAULT_PROJECTED_DB_GB,
    DEFAULT_SAMPLE_MIB, MAX_BENCHMARK_HISTORY_ENTRIES, MAX_BENCHMARK_PROFILE_TIMEOUT_SECS,
    MAX_PROJECTED_DB_GB, MAX_SAMPLE_MIB, MAX_WEB_BENCHMARK_THREADS, MAX_WEB_SAMPLE_MIB,
    MIN_PROJECTED_DB_GB, MIN_SAMPLE_MIB, RECOMMENDATION_MAX_MINUTES, TIMEOUT_WARNING_MINUTES,
    compute_profile_metrics, copy_sample_slice, default_benchmark_profiles, format_profile_label,
    generate_realistic_db_sample, render_benchmark_text, run_compression_benchmark,
    select_recommendation, validate_benchmark_request,
};
pub use config::{
    ConfigError, DEFAULT_UPDATE_REPO, DaemonConfig, DatabaseTargetConfig, OperatingMode,
    ScheduleConfig, StorageTargetConfig, Theme, UpdateChannel, UpdateConfig,
    extract_tailscale_ip_from_storage, is_loopback_bind,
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
    execute_named_backup_job_with_options, execute_one_time_disaster_restore,
    execute_scheduled_action, execute_scheduled_action_with_job_options,
    execute_scheduled_action_with_options, execute_standby_mirror_task,
    format_restore_test_target_label, load_observed_worm_level, promote_standby_mirror_task,
    save_observed_worm_level,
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
    validate_multi_server_config,
};
pub use pipeline::{
    BackupJobOutcome, BackupProducer, MAX_TEST_UPLOAD_BYTES, PendingUploadRecord, PipelineError,
    PipelineExecutionOptions, ProducedBackup, StorageTestUploadReport, check_network_gate,
    cleanup_expired_worm_probes, cleanup_stale_restore_test_dirs,
    estimate_restore_test_local_work_bytes, execute_automated_restore_test,
    execute_automated_restore_test_with_timelines, execute_backup_pipeline,
    execute_backup_pipeline_with_options, list_pending_uploads, open_configured_storage,
    replay_pending_uploads, upload_worm_test_file, upload_worm_test_file_to_backend,
};
pub use producers::{
    MsSqlBackupProducer, PostgresBackupProducer, ProducerExecutionOptions, build_producer,
    build_producer_with_options,
};
pub use scheduler::{
    CutoverError, CutoverPhase, CutoverPreconditions, CutoverStateMachine,
    MIN_FOREIGN_QUIET_MINUTES, ScheduledAction, due_actions_at, due_actions_in_range,
    next_due_action_after, validate_action_for_mode,
};
pub use secrets::{
    ADMIN_TOKEN_VAULT_KEY, SecretSource, SecretVault, VAULT_FILE_NAME, VAULT_KEY_FILE_NAME,
    VaultError, clear_admin_token_in_vault, delete_secret, generate_secure_admin_token,
    list_vault_keys, resolve_admin_token, resolve_secret, save_admin_token_in_vault, save_secret,
    secret_source, validate_secret_key,
};
pub use service::{
    MAX_SERVICE_LOG_BYTES, ServiceLogMakeWriter, WINDOWS_SERVICE_NAME, append_service_log,
    classify_service_error_win32, render_systemd_unit, render_windows_service_commands,
    rotate_service_log_if_needed, service_log_path_for_config,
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
    DaemonStatusReport, StatusDbRow, StatusNextRun, collect_daemon_status, render_status_text,
};
pub use updater::{
    GitHubAsset, GitHubRelease, MAX_UPDATE_ASSET_BYTES, SelectedRelease, SemVer, TargetPlatform,
    UpdateApplyResult, UpdateCheckResult, UpdateError, apply_verified_update, check_for_updates,
    detect_platform_install_mode, parse_semver, select_latest_release, validate_download_url,
    validate_github_repo, verify_sha256sums_entry,
};
pub use web::{AppState, build_router, csv_escape_field};

#[derive(Debug, Clone, Serialize)]
pub struct BackgroundJobStatus {
    pub operation_id: OperationId,
    pub action: ScheduledAction,
    pub state: String,
    pub started_at_utc: DateTime<Utc>,
    pub finished_at_utc: Option<DateTime<Utc>>,
    pub summary: Option<ActionRunSummary>,
}

const MAX_RETAINED_COORDINATOR_JOBS: usize = 256;

struct RunningCountGuard {
    counter: Arc<AtomicUsize>,
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    queued_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    active_standby_tasks: Arc<Mutex<HashSet<String>>>,
    op_id: OperationId,
    dedup_key: String,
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
        if let Some(ref sb_key) = self.standby_task_key {
            self.active_standby_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(sb_key);
        }
        if !self.completed {
            let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = g.get_mut(&self.op_id.to_string())
                && entry.finished_at_utc.is_none()
            {
                entry.state = "panicked".to_string();
                entry.finished_at_utc = Some(Utc::now());
            }
        }
    }
}

/// Daemon-owned background job coordinator (#13, #60, #61, #62, #88, #104, #124):
/// - Owns manual & scheduled backup jobs (legacy & named `[[jobs]]`), standby syncs, and operator
///   tasks so closing a browser tab never aborts an active run.
/// - Serializes execution per job lock and atomically coalesces duplicate queued `(scope, action)` dispatches.
/// - Caps retained job statuses (256) with O(1) lookup, panic-safe RAII `running_count`/key release,
///   and non-wedging eviction of finished entries.
/// - Exposes last scheduler tick timestamp and running job count to `/health`.
/// - Drains in-flight jobs cleanly on `SIGINT`/`SIGTERM` shutdown.
pub struct JobCoordinator {
    execution_lock: Arc<tokio::sync::Mutex<()>>,
    jobs: Arc<Mutex<HashMap<String, BackgroundJobStatus>>>,
    job_order: Mutex<VecDeque<String>>,
    queued_keys: Arc<Mutex<HashMap<String, OperationId>>>,
    active_standby_tasks: Arc<Mutex<HashSet<String>>>,
    last_standby_dispatched: Arc<Mutex<HashMap<String, DateTime<Utc>>>>,
    last_tick_utc: Mutex<Option<DateTime<Utc>>>,
    running_count: Arc<AtomicUsize>,
    shutting_down: Arc<AtomicBool>,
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
            execution_lock: Arc::new(tokio::sync::Mutex::new(())),
            jobs: Arc::new(Mutex::new(HashMap::new())),
            job_order: Mutex::new(VecDeque::new()),
            queued_keys: Arc::new(Mutex::new(HashMap::new())),
            active_standby_tasks: Arc::new(Mutex::new(HashSet::new())),
            last_standby_dispatched: Arc::new(Mutex::new(HashMap::new())),
            last_tick_utc: Mutex::new(None),
            running_count: Arc::new(AtomicUsize::new(0)),
            shutting_down: Arc::new(AtomicBool::new(false)),
        }
    }

    #[must_use]
    pub fn execution_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.execution_lock)
    }

    pub fn mark_shutting_down(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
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
            .contains(&key)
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

    fn reserve_dedup_key(&self, dedup_key: &str) -> Result<OperationId, OperationId> {
        let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
        match q.entry(dedup_key.to_string()) {
            Entry::Occupied(occ) => Err(*occ.get()),
            Entry::Vacant(vac) => {
                let op_id = OperationId::new();
                vac.insert(op_id);
                Ok(op_id)
            }
        }
    }

    fn make_run_guard(
        &self,
        op_id: OperationId,
        dedup_key: String,
        standby_task_key: Option<String>,
    ) -> RunningCountGuard {
        self.running_count.fetch_add(1, Ordering::SeqCst);
        if let Some(ref sb_key) = standby_task_key {
            self.active_standby_tasks
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(sb_key.clone());
        }
        RunningCountGuard {
            counter: Arc::clone(&self.running_count),
            jobs: Arc::clone(&self.jobs),
            queued_keys: Arc::clone(&self.queued_keys),
            active_standby_tasks: Arc::clone(&self.active_standby_tasks),
            op_id,
            dedup_key,
            standby_task_key,
            completed: false,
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

    fn mark_running(&self, op_id: OperationId, dedup_key: &str) {
        {
            let mut q = self.queued_keys.lock().unwrap_or_else(|p| p.into_inner());
            if q.get(dedup_key).copied() == Some(op_id) {
                q.remove(dedup_key);
            }
        }
        if let Some(entry) = self
            .jobs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&op_id.to_string())
        {
            entry.state = "running".to_string();
        }
    }

    fn finish_job_entry(&self, op_id: OperationId, summary: ActionRunSummary) {
        let final_state = if summary.failed_dbs.is_empty() {
            "completed"
        } else {
            "failed"
        };
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = g.get_mut(&op_id.to_string()) {
            entry.state = final_state.to_string();
            entry.finished_at_utc = Some(Utc::now());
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
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), None);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let cfg_snap = state.config_snapshot();
            let opts = JobExecutionOptions {
                operation_id: Some(op_id),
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
                && !matches!(action, ScheduledAction::RestoreTest);
            state.coordinator.finish_job_entry(op_id, summary);
            run_guard.mark_completed();
            drop(_guard);
            drop(run_guard);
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

    /// Spawns a daemon-owned named `[[jobs]]` execution serialized on `execution_lock`, tracked in
    /// `/jobs/{id}` & `/health`, and drained cleanly on shutdown (#88).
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
        let dedup_key = format!(
            "job:{}:{action:?}:{allow_cutover_override}",
            job_id.trim().to_ascii_lowercase()
        );
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), None);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let cfg_snap = state.config_snapshot();
            let summary = execute_named_backup_job_with_options(
                &cfg_snap,
                &state.catalog,
                &job_id,
                action,
                op_id,
                allow_cutover_override,
            )
            .await;
            let trigger_standby = !summary.succeeded_dbs.is_empty()
                && !matches!(action, ScheduledAction::RestoreTest);
            state.coordinator.finish_job_entry(op_id, summary);
            run_guard.mark_completed();
            drop(_guard);
            drop(run_guard);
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

    /// Spawns a daemon-owned one-time Disaster Recovery restore (Wizard 3) serialized on
    /// `execution_lock`, tracked in `/jobs/{id}` & `/health`, and drained cleanly on shutdown.
    pub fn spawn_disaster_restore(
        &self,
        state: Arc<AppState>,
        target_connection_id: String,
        req: DisasterRestoreRequest,
        smb_password_override: Option<db2worm_core::SecretString>,
        archive_password_override: Option<db2worm_core::SecretString>,
    ) -> OperationId {
        let dedup_key = format!(
            "disaster:{}:{}",
            target_connection_id.trim().to_ascii_lowercase(),
            req.target_database.trim().to_ascii_lowercase()
        );
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action: ScheduledAction::RestoreTest,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), None);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let cfg_snap = state.config_snapshot();
            let outcome = execute_one_time_disaster_restore(
                &cfg_snap,
                &state.catalog,
                &target_connection_id,
                &req,
                smb_password_override.as_ref(),
                archive_password_override.as_ref(),
                op_id,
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
                failed_dbs: if outcome.passed {
                    Vec::new()
                } else {
                    vec![(
                        outcome.target_database.clone(),
                        outcome.error.unwrap_or_else(|| outcome.summary.clone()),
                    )]
                },
                alert_decision: if outcome.passed {
                    "disaster_restore_ok".to_string()
                } else {
                    "disaster_restore_failed".to_string()
                },
                dead_man_pinged: false,
                preflight_warnings: vec![outcome.summary],
            };
            state.coordinator.finish_job_entry(op_id, summary);
            run_guard.mark_completed();
        });
        op_id
    }

    /// Spawns a daemon-owned Warm-Standby incremental sync & isolated `DBCC CHECKDB` task
    /// serialized on `execution_lock`, tracked in `/jobs/{id}` & `/health`, and drained on shutdown.
    pub fn spawn_standby_task(
        &self,
        state: Arc<AppState>,
        task_id: String,
        force_verify: bool,
    ) -> OperationId {
        let task_norm = task_id.trim().to_ascii_lowercase();
        let dedup_key = format!("standby:{task_norm}:{force_verify}");
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_standby_dispatch(&task_id, Utc::now());
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action: ScheduledAction::RestoreTest,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), Some(task_norm));
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let cfg_snap = state.config_snapshot();
            let sb_summary = execute_standby_mirror_task(
                &cfg_snap,
                &state.catalog,
                &task_id,
                force_verify,
                op_id,
            )
            .await;
            let action_summary = ActionRunSummary {
                operation_id: sb_summary.operation_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: sb_summary.succeeded_dbs,
                failed_dbs: sb_summary.failed_dbs,
                preflight_warnings: Vec::new(),
                alert_decision: sb_summary.alert_decision,
                dead_man_pinged: false,
            };
            state.coordinator.finish_job_entry(op_id, action_summary);
            run_guard.mark_completed();
        });
        op_id
    }

    /// Spawns a custom daemon-owned operation (e.g., emergency failover promote, WORM catalog
    /// reconstruction, or Guided Cutover) serialized on `execution_lock`, tracked in `/jobs/{id}`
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
        let op_id = match self.reserve_dedup_key(&dedup_key) {
            Ok(id) => id,
            Err(existing) => return existing,
        };
        self.record_job_entry(
            op_id,
            BackgroundJobStatus {
                operation_id: op_id,
                action,
                state: "queued".to_string(),
                started_at_utc: Utc::now(),
                finished_at_utc: None,
                summary: None,
            },
        );
        let mut run_guard = self.make_run_guard(op_id, dedup_key.clone(), None);
        let exec_lock = Arc::clone(&self.execution_lock);
        tokio::spawn(async move {
            let _guard = exec_lock.lock().await;
            state.coordinator.mark_running(op_id, &dedup_key);
            let summary = task_fn(Arc::clone(&state), op_id).await;
            state.coordinator.finish_job_entry(op_id, summary);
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
const SCHEDULER_CATCHUP_MAX_HOURS: i64 = 24;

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
    let min_allowed = now - chrono::Duration::hours(SCHEDULER_CATCHUP_MAX_HOURS);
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
    use std::io::Write as _;
    std::fs::create_dir_all(data_dir)?;
    let target = data_dir.join(SCHEDULER_WATERMARK_FILE);
    let tmp = data_dir.join(format!(
        ".{SCHEDULER_WATERMARK_FILE}.{}.tmp",
        OperationId::new()
    ));
    let payload = serde_json::to_vec(&SchedulerWatermark {
        last_evaluated_utc: ts,
    })
    .map_err(|e| std::io::Error::other(e.to_string()))?;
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
    #[cfg(windows)]
    if target.exists() {
        let _ = std::fs::remove_file(&target);
    }
    if let Err(err) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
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
    let mut cfg = DaemonConfig::load(&cfg_path)?;
    anchor_relative_data_dir(&mut cfg, &cfg_path);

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
    let store = CatalogStore::open(&db_path)?;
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

    // Run stale restore-test/standby_work cleanup & old catalog pruning off the startup path,
    // serialized under `execution_lock` so cleanup NEVER races with an active job (#102, #104, #124).
    let prune_state = Arc::clone(&state);
    tokio::spawn(async move {
        let _exec_guard = prune_state.coordinator.execution_lock().lock_owned().await;
        let prune_state_blocking = Arc::clone(&prune_state);
        let _ = tokio::task::spawn_blocking(move || {
            cleanup_stale_restore_test_dirs(&cleanup_data_dir);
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
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = Utc::now();
                    sched_state.coordinator.record_tick(now);
                    if let Some(prev) = last_evaluated
                        && now < prev
                    {
                        let backwards = prev.signed_duration_since(now);
                        if backwards <= chrono::Duration::hours(6) {
                            warn!(
                                backwards_secs = backwards.num_seconds(),
                                "Detected backward wall-clock jump; holding scheduler watermark monotonic to prevent duplicate dispatches (#124)"
                            );
                            continue;
                        }
                        warn!(
                            backwards_secs = backwards.num_seconds(),
                            "Detected large backward clock reset (>6h); resetting scheduler watermark"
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

                    // Dedicated Hotspare Server B pauses all backup-source schedules (`[[jobs]]` &
                    // legacy `schedule`) and runs exclusively Warm-Standby sync + nightly CHECKDB.
                    if cfg_snap.server.role != ServerRole::Hotspare {
                        // Evaluate every enabled named backup job (`[[jobs]]`, #88).
                        for job in cfg_snap.jobs.iter().filter(|j| j.enabled) {
                            let job_actions = match last_evaluated {
                                Some(prev) => {
                                    due_job_actions_in_range(&job.schedule, cfg_snap.mode, prev, now)
                                }
                                None => due_job_actions_at(&job.schedule, cfg_snap.mode, now),
                            };
                            for action in job_actions {
                                info!(job_id = %job.id, job_name = %job.name, ?action, "Dispatching scheduled named backup job via JobCoordinator");
                                let _ = sched_state.coordinator.spawn_named_job(
                                    Arc::clone(&sched_state),
                                    job.id.clone(),
                                    action,
                                );
                            }
                        }

                        // Evaluate legacy top-level `schedule` only when enabled legacy `[[databases]]`
                        // exist OR neither `[[jobs]]` nor `[[restore_tasks]]` exist (#67, #88, #124).
                        let run_legacy = cfg_snap.databases.iter().any(|d| d.enabled)
                            || (cfg_snap.jobs.is_empty() && cfg_snap.restore_tasks.is_empty());
                        if run_legacy {
                            let actions = match last_evaluated {
                                Some(prev) => {
                                    due_actions_in_range(&cfg_snap.schedule, cfg_snap.mode, prev, now)
                                }
                                None => due_actions_at(&cfg_snap.schedule, cfg_snap.mode, now),
                            };
                            for action in actions {
                                info!(?action, "Dispatching scheduled legacy backup action via JobCoordinator");
                                let _ = sched_state
                                    .coordinator
                                    .spawn_action(Arc::clone(&sched_state), action);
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
                                    if standby_task_is_due(rt, &sb_state, prev_disp, now) {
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
                            let _exec_guard =
                                maint_state.coordinator.execution_lock().lock_owned().await;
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
        state.coordinator.drain(Duration::from_secs(30)).await;
    }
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

        // Downtime longer than 24h must cap catch-up lookback to now - 24h (#67).
        let five_days_ago = now - chrono::Duration::days(5);
        save_scheduler_watermark(dir.path(), five_days_ago).unwrap();
        let capped = load_scheduler_watermark(dir.path(), now).unwrap();
        assert_eq!(capped, now - chrono::Duration::hours(24));

        // Corrupt JSON recovers safely to None.
        std::fs::write(dir.path().join(SCHEDULER_WATERMARK_FILE), b"{corrupt").unwrap();
        assert!(load_scheduler_watermark(dir.path(), now).is_none());
    }
}
