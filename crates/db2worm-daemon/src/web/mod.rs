/// Formats a message for the web UI in the reader's language: German text first, then English.
macro_rules! say {
    ($locale:expr, $de:literal, $en:literal $(, $arg:expr)* $(,)?) => {
        match $locale {
            Locale::De => format!($de $(, $arg)*),
            Locale::En => format!($en $(, $arg)*),
        }
    };
}

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use askama::Template;
use axum::extract::{DefaultBodyLimit, Form, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use db2worm_catalog::{
    AuditEventQuery, AuditSortField, CatalogStore, DatabaseSummary, FORECAST_WINDOW_DAYS,
    SortDirection, WORM_LOCK_WARN_FREE_QUOTA_PERCENT, audit_outcome_as_str,
    compute_storage_forecast_from_samples, parse_audit_outcome_filter,
};
use db2worm_core::{
    ActionableError, AuditEvent, BackupKind, DatabaseEngine, GIB, LZLAB_DEFAULT_ZSTD_LEVEL,
    LZLAB_MAX_ZSTD_LEVEL, LZLAB_MIN_ZSTD_LEVEL, Locale, LzLabCodec, LzLabProfile, NetworkProfile,
    OperationId, PgGlobalsStatus, SecretString, WormProtectionLevel, is_valid_lzlab_parity_k,
    is_valid_sha256_hex, sanitize_identifier,
};
use db2worm_db_mssql::{MsSqlAuth, MsSqlClient, MsSqlConfig, evaluate_database_readiness};
use db2worm_db_postgres::{
    DEFAULT_POSTGRES_PORT, PgConfig, check_pg_tool_version, discover_postgres_databases,
};
use db2worm_notify::{
    AlertState, DEFAULT_TELEGRAM_BOT_TOKEN_ENV, NotificationMessage, Notifier, NotifyConfig,
    NotifyError, SmtpConfig, SmtpTlsMode, TelegramConfig, WebhookTarget, validate_telegram_chat_id,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, PgRestoreStrategy, build_mssql_best_reachable_from_manifests,
    build_mssql_plan_from_manifests, generate_mssql_restore_script_with_options,
    generate_postgres_restore_script, generate_postgres_restore_script_with_options,
    has_postgres_pitr_manifests, postgres_logical_fallback_warning, reconstruct_all_timelines,
    reconstruct_all_timelines_with_diagnostics, select_pg_timeline_history_manifests,
    select_postgres_restore_strategy,
};
use db2worm_storage::{
    NasVendorProfile, StorageError, join_rel, normalize_rel_path, run_worm_probe,
};
use serde::{Deserialize, Serialize};

use crate::benchmark::{
    BenchmarkProfileSpec, BenchmarkSampleSource, CompressionBenchmarkRecord,
    CompressionBenchmarkRequest, CompressionBenchmarkStore, DEFAULT_PROJECTED_DB_GB,
    MAX_WEB_BENCHMARK_THREADS, default_benchmark_profiles, format_spec_label,
    validate_benchmark_request,
};
use crate::config::{
    DaemonConfig, DatabaseTargetConfig, LZLAB_MISSING, LZLAB_SELFTEST_CACHE_FILE, OperatingMode,
    RemoteVerifyMode, SmbTransportEncryption, StorageKind, Theme, UpdateChannel,
    extract_tailscale_ip_from_storage, is_loopback_bind, resolve_lzlab_archiver,
};
use crate::config_history::{
    ConfigDiffLine, build_redacted_rollback_diff, capture_config_snapshot_if_changed,
    list_config_snapshots, redact_config_for_display, rollback_config_to_snapshot,
};
use crate::coverage::KnownDatabases;
use crate::discovery::{DetectedDbServer, LocalDiscoveryReport, discover_local_db_servers};
use crate::disk_need::{
    copied_databases, copy_folder_need, staging_need, staging_shortages, unencrypted_cloud_copy,
};
use crate::doctor::{
    CheckStatus, DoctorCheck, DoctorRunOptions, run_doctor, run_doctor_with_options,
};
use crate::executor::{
    ActionRunSummary, JobExecutionOptions, RestoreTestTargetKind, describe_restore_test_target,
    execute_named_backup_job_with_progress, execute_scheduled_action_with_job_options,
    format_restore_test_target_label, load_observed_worm_level, load_worm_probe_state,
    promote_standby_mirror_task, save_early_worm_probe, save_observed_worm_level, stored_backups,
};
use crate::health_verdict::{
    HealthFacts, HealthLevel, HealthVerdict, RestoreTestHistory, WORM_TEST_PAGE, WormCheck,
    judge_health, nas_link_relayed, worm_check,
};
use crate::jobs::{
    ArchiveFormat, BackupJobConfig, BrokenChainBehavior, CompressionOptions, CompressionPriority,
    ConfigWormLockProjection, CustomScriptsConfig, DatabaseSelectionMode, DbmsConnectionConfig,
    JobNotificationConfig, JobOptionsConfig, JobScheduleConfig, RestoreMirrorMode,
    RestoreMirrorTaskConfig, ServerRole, SqlServerCompressionMode,
    estimate_daemon_worm_locked_space, format_worm_locked_space_summary,
    parse_and_validate_7z_switches, slugify_id, validate_db_password_env_name,
};
use crate::local_time::{DisplayClock, parse_time_zone};
use crate::lzl_health::LzlHealth;
use crate::metrics::{PROMETHEUS_CONTENT_TYPE, render_prometheus_metrics};
use crate::pipeline::{
    LocalCopyContent, PipelineError, UPLOAD_AB_BENCHMARK_AUTO_MIB, UploadAbBenchmarkReport,
    UploadBenchmarkStore, check_copy_folder_writable, check_network_gate,
    diagnose_configured_tailscale, list_pending_uploads,
    load_observed_tailscale_link_state_for_config, local_copy_folder_conflict,
    open_configured_storage, open_configured_storage_interactive,
    parse_smb_transport_encryption_strict, preview_copy_cleanup,
    run_storage_ab_upload_benchmark_with_options, upload_worm_test_file,
};
use crate::recovery_sheet::{
    RecoverySheetFormat, build_restore_prepare_cli_command, compute_key_check_fingerprint,
    default_recovery_sheet_filename, generate_recovery_sheet, render_recovery_sheet_html,
    render_recovery_sheet_markdown,
};
use crate::schedule_clock::{ScheduleTimeBasis, next_run, switch_schedules_to_local_time};
use crate::scheduler::{CutoverPreconditions, CutoverStateMachine, ScheduledAction};
use crate::secrets::{
    SecretVault, delete_secret, replace_archive_password, resolve_secret, save_secret,
    validate_secret_key, vault_file_path,
};
use crate::service::{render_systemd_unit, render_windows_service_commands};
use crate::standby::{
    DisasterRestoreRequest, HostHealthSnapshot, SCRIPTS_DIR_ENV, StandbyRestorePlan,
    StandbyStateStore, build_standby_restore_plan, collect_host_health_snapshot,
    configured_scripts_dir, render_pg_pitr_prepare_runbook, validate_script_path_in_root,
};
use crate::status::{
    WatcherStatusSnapshot, build_database_chain_overview, collect_daemon_status_from_store,
    compute_next_runs, format_bytes_human, load_watcher_status_snapshot,
};
use crate::updater::{apply_verified_update, check_for_updates, detect_platform_install_mode};
use crate::{CancelJobOutcome, JobCoordinator};

mod auth;
mod benchmarks;
mod dashboard;
mod files;
mod fleet;
mod jobs;
mod restore;
mod restore_points;
mod run_choice;
mod runs;
mod settings;
mod sftp;
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod sftp_tests;
mod takeover;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
mod wizards;
mod worm_guard;

pub(crate) use self::benchmarks::spawn_real_benchmark;
pub(crate) use self::restore::spawn_catalog_reconstruction;
pub(crate) use self::takeover::pause_mirror_after_corruption;
use self::{
    auth::*, benchmarks::*, dashboard::*, jobs::*, restore::*, settings::*, takeover::*,
    wizards::*, worm_guard::*,
};

const SESSION_COOKIE_NAME: &str = "db2worm_session";
const THEME_COOKIE_NAME: &str = "db2worm_theme";
const LANG_COOKIE_NAME: &str = "db2worm_lang";
const MAX_ACTIVE_SESSIONS: usize = 64;
const SESSION_TOKEN_TTL: Duration = Duration::from_secs(24 * 3600);
const LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(300);
const LOGIN_RATE_LIMIT_MAX_FAILURES: usize = 10;
const KEY_VERIFY_RATE_LIMIT_MAX_FAILURES: usize = 20;
const LOGIN_RATE_LIMIT_MAX_BUCKETS: usize = 1024;
const LOGIN_RATE_LIMIT_OVERFLOW_KEY: &str = "__overflow__";
const RATE_LIMIT_AUDIT_COOLDOWN: Duration = Duration::from_secs(60);
const HOST_HEALTH_CACHE_TTL: Duration = Duration::from_secs(20);
const SUMMARIES_CACHE_TTL: Duration = Duration::from_secs(30);
const SEVEN_ZIP_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_FLASH_MESSAGES: usize = 64;
const FLASH_MESSAGE_TTL: Duration = Duration::from_secs(60);
const MAX_WEB_BODY_BYTES: usize = 64 * 1024;
const MAX_AUTH_BODY_BYTES: usize = 4 * 1024;
const APP_CSS: &str = include_str!("../../templates/app.css");
const APP_JS: &str = include_str!("../../templates/app.js");
const PRESET_TIMEZONES: &[&str] = &[
    "UTC",
    "Europe/Berlin",
    "Europe/Vienna",
    "Europe/Zurich",
    "Europe/London",
    "Europe/Paris",
    "Europe/Amsterdam",
    "Europe/Warsaw",
    "Europe/Madrid",
    "Europe/Rome",
    "America/New_York",
    "America/Chicago",
    "America/Denver",
    "America/Los_Angeles",
    "Asia/Tokyo",
    "Asia/Singapore",
    "Australia/Sydney",
];

fn app_css_version() -> &'static str {
    static VER: OnceLock<String> = OnceLock::new();
    VER.get_or_init(|| {
        let mut combined = Vec::with_capacity(APP_CSS.len() + APP_JS.len());
        combined.extend_from_slice(APP_CSS.as_bytes());
        combined.extend_from_slice(APP_JS.as_bytes());
        let digest = db2worm_storage::sha256_hex(&combined);
        digest[..16].to_string()
    })
}

fn app_css_etag() -> &'static str {
    static ETAG: OnceLock<String> = OnceLock::new();
    ETAG.get_or_init(|| format!("\"{}\"", app_css_version()))
}

#[derive(Debug, Default, Deserialize)]
struct AssetQuery {
    v: Option<String>,
}

fn serve_static_asset(
    headers: &HeaderMap,
    query: &AssetQuery,
    content_type: &'static str,
    body: &'static str,
) -> Response {
    let etag = app_css_etag();
    let cache_control = if query.v.as_deref() == Some(app_css_version()) {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| raw.split(',').any(|t| t.trim() == etag));
    if matches {
        return (
            StatusCode::NOT_MODIFIED,
            [(header::ETAG, etag), (header::CACHE_CONTROL, cache_control)],
        )
            .into_response();
    }
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::ETAG, etag),
            (header::CACHE_CONTROL, cache_control),
        ],
        body,
    )
        .into_response()
}

async fn app_css_handler(headers: HeaderMap, Query(query): Query<AssetQuery>) -> Response {
    serve_static_asset(&headers, &query, "text/css; charset=utf-8", APP_CSS)
}

async fn app_js_handler(headers: HeaderMap, Query(query): Query<AssetQuery>) -> Response {
    serve_static_asset(
        &headers,
        &query,
        "application/javascript; charset=utf-8",
        APP_JS,
    )
}

/// Offloads blocking `DaemonConfig::save` (`sync_all()`) off Tokio async worker threads (#104),
/// automatically capturing a rotated snapshot of the prior on-disk `db2worm.toml` whenever valid
/// changes are about to be persisted.
async fn save_config_async(
    cfg: DaemonConfig,
    path: PathBuf,
) -> Result<(), crate::config::ConfigError> {
    tokio::task::spawn_blocking(move || {
        cfg.validate()?;
        if let Ok(next_toml) = cfg.to_pretty_toml()
            && let Err(err) =
                capture_config_snapshot_if_changed(&cfg.data_dir, &path, &next_toml, "web-save")
        {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "Failed capturing automatic db2worm.toml snapshot before save"
            );
        }
        cfg.save(&path)
    })
    .await
    .map_err(|e| crate::config::ConfigError::Io(std::io::Error::other(e.to_string())))?
}

fn host_health_cache_key(cfg: &DaemonConfig) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        cfg.server.server_name,
        cfg.server.timezone,
        cfg.server.health_check_enabled,
        cfg.server.min_free_disk_gb,
        cfg.data_dir.display(),
        cfg.databases.len(),
        cfg.connections.len(),
        cfg.jobs.len(),
        cfg.restore_tasks.len()
    )
}

fn generate_random_hex_token() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0u8; 32];
    if SystemRandom::new().fill(&mut bytes).is_ok() {
        return hex::encode(bytes);
    }
    format!(
        "{}{}{}{}",
        OperationId::new(),
        OperationId::new(),
        OperationId::new(),
        OperationId::new()
    )
}

type SummariesCacheSlot = (Instant, (u64, i64, u64, u64), Vec<DatabaseSummary>);

pub struct AppState {
    pub config: Mutex<Arc<DaemonConfig>>,
    /// Serializes concurrent config read-modify-save handlers to prevent lost updates (#99).
    pub config_write_lock: tokio::sync::Mutex<()>,
    /// Serializes manual software updates against concurrent update requests (#117, #126).
    pub update_lock: tokio::sync::Mutex<()>,
    pub catalog: Mutex<CatalogStore>,
    pub config_path: PathBuf,
    pub coordinator: Arc<JobCoordinator>,
    pub csrf_token: String,
    pub admin_token: Option<String>,
    pub session_tokens: Mutex<VecDeque<(String, Instant)>>,
    /// Bounded per-client-IP sliding-window timestamps of failed `/login` or API token attempts (#57, #119).
    login_failures: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Sliding-window timestamps of failed Recovery-Key-Check verification attempts (anti-brute-force).
    key_verify_failures: Mutex<VecDeque<Instant>>,
    /// Per-client-IP cooldown timestamps throttling `auth.rate_limited` audit inserts (#57).
    rate_limit_audit_last: Mutex<HashMap<String, Instant>>,
    /// Cooldown timestamp so repeated brute-force login failures emit at most one external alert per window.
    last_auth_alert_at: Mutex<Option<Instant>>,
    /// Active delayed WORM probe target keys to prevent duplicate grace-period tasks (#126).
    active_worm_probes: Arc<Mutex<HashSet<String>>>,
    /// Short-lived (20s) cache for `collect_host_health_snapshot` (`sysinfo::Disks` + IP probe, #104).
    host_health_cache: Mutex<Option<(Instant, String, HostHealthSnapshot)>>,
    /// Stamp-validated cache for `CatalogStore::database_summaries()` so `/` and `/restore` do not
    /// re-deserialize every active `manifest_json` on every page load. One slot per storage target
    /// asked for; `None` counts all targets.
    summaries_cache: Mutex<HashMap<Option<String>, SummariesCacheSlot>>,
    /// Short-lived (60s) cache for `7z` binary discovery + version banner on `/setup`.
    seven_zip_cache: Mutex<Option<(Instant, (bool, String))>>,
    /// Short-lived (15s) cache for loopback-only local database server auto-discovery.
    local_discovery_cache: Mutex<Option<(Instant, LocalDiscoveryReport)>>,
    /// Optional override used exclusively by `db2worm-lab` and unit tests to simulate detected local DB servers.
    simulated_local_servers: Option<Vec<DetectedDbServer>>,
    /// Bounded server-side one-time flash store for Post/Redirect/Get (`303 See Other`) handlers.
    /// Keeps status text out of URL query parameters so untrusted links cannot spoof alerts.
    flash_messages: Mutex<HashMap<String, (String, bool, Instant)>>,
}

impl AppState {
    #[must_use]
    pub fn new(config: DaemonConfig, catalog: CatalogStore, config_path: PathBuf) -> Self {
        Self::new_with_token(config, catalog, config_path, None)
    }

    #[must_use]
    pub fn new_with_token(
        config: DaemonConfig,
        catalog: CatalogStore,
        config_path: PathBuf,
        admin_token: Option<String>,
    ) -> Self {
        let csrf_token = generate_random_hex_token();
        Self {
            config: Mutex::new(Arc::new(config)),
            config_write_lock: tokio::sync::Mutex::new(()),
            update_lock: tokio::sync::Mutex::new(()),
            catalog: Mutex::new(catalog),
            config_path,
            coordinator: Arc::new(JobCoordinator::new()),
            csrf_token,
            admin_token,
            session_tokens: Mutex::new(VecDeque::new()),
            login_failures: Mutex::new(HashMap::new()),
            key_verify_failures: Mutex::new(VecDeque::new()),
            rate_limit_audit_last: Mutex::new(HashMap::new()),
            last_auth_alert_at: Mutex::new(None),
            active_worm_probes: Arc::new(Mutex::new(HashSet::new())),
            host_health_cache: Mutex::new(None),
            summaries_cache: Mutex::new(HashMap::new()),
            seven_zip_cache: Mutex::new(None),
            local_discovery_cache: Mutex::new(None),
            simulated_local_servers: None,
            flash_messages: Mutex::new(HashMap::new()),
        }
    }

    fn push_flash(&self, message: String, is_error: bool) -> String {
        let id = OperationId::new().to_string();
        let now = Instant::now();
        if let Ok(mut guard) = self.flash_messages.lock() {
            guard.retain(|_, (_, _, created)| created.elapsed() < FLASH_MESSAGE_TTL);
            while guard.len() >= MAX_FLASH_MESSAGES {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, (_, _, created))| *created)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                } else {
                    break;
                }
            }
            guard.insert(id.clone(), (message, is_error, now));
        }
        id
    }

    fn take_flash(&self, flash_id: Option<&str>) -> (String, bool) {
        let Some(raw) = flash_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return (String::new(), false);
        };
        let Ok(mut guard) = self.flash_messages.lock() else {
            return (String::new(), false);
        };
        guard.retain(|_, (_, _, created)| created.elapsed() < FLASH_MESSAGE_TTL);
        guard
            .remove(raw)
            .map_or_else(|| (String::new(), false), |(msg, is_err, _)| (msg, is_err))
    }

    /// Configures deterministic local DB server detection results (used by `db2worm-lab` and tests).
    #[must_use]
    pub fn with_simulated_local_servers(mut self, servers: Vec<DetectedDbServer>) -> Self {
        self.simulated_local_servers = Some(servers);
        self
    }

    fn cached_database_summaries(
        &self,
        cat: &CatalogStore,
        target_id: Option<&str>,
    ) -> Vec<DatabaseSummary> {
        let key = target_id.map(str::to_string);
        let stamp = cat.active_catalog_stamp_with_worm().unwrap_or((0, 0, 0, 0));
        if let Ok(guard) = self.summaries_cache.lock()
            && let Some((captured_at, cached_stamp, summaries)) = guard.get(&key)
            && *cached_stamp == stamp
            && captured_at.elapsed() < SUMMARIES_CACHE_TTL
        {
            return summaries.clone();
        }
        let fresh = cat
            .database_summaries_for_target(target_id)
            .unwrap_or_default();
        if let Ok(mut guard) = self.summaries_cache.lock() {
            guard.retain(|_, (captured_at, ..)| captured_at.elapsed() < SUMMARIES_CACHE_TTL);
            guard.insert(key, (Instant::now(), stamp, fresh.clone()));
        }
        fresh
    }

    async fn cached_seven_zip_status(&self) -> (bool, String) {
        if let Ok(guard) = self.seven_zip_cache.lock()
            && let Some((captured_at, status)) = guard.as_ref()
            && captured_at.elapsed() < SEVEN_ZIP_CACHE_TTL
        {
            return status.clone();
        }
        let sz_archiver = db2worm_archiver::SevenZipConfig::discover()
            .and_then(db2worm_archiver::SevenZipArchiver::new);
        let fresh = match sz_archiver {
            Ok(a) => match a.detect_version().await.ok().flatten() {
                Some((maj, min)) => (true, format!("7-Zip v{maj}.{min:02} · SHA-256 ✓")),
                None => (true, "7-Zip · SHA-256 ✓".to_string()),
            },
            Err(err) => (false, err.to_string()),
        };
        if let Ok(mut guard) = self.seven_zip_cache.lock() {
            *guard = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }

    fn cached_host_health_snapshot(&self, cfg: &DaemonConfig) -> HostHealthSnapshot {
        let key = host_health_cache_key(cfg);
        if let Ok(guard) = self.host_health_cache.lock()
            && let Some((captured_at, cached_key, snap)) = guard.as_ref()
            && *cached_key == key
            && captured_at.elapsed() < HOST_HEALTH_CACHE_TTL
        {
            return snap.clone();
        }
        let fresh = collect_host_health_snapshot(cfg);
        if let Ok(mut guard) = self.host_health_cache.lock() {
            *guard = Some((Instant::now(), key, fresh.clone()));
        }
        fresh
    }

    fn issue_session_token(&self) -> String {
        let tok = generate_random_hex_token();
        let now = Instant::now();
        let mut sessions = self
            .session_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        sessions.retain(|(_, issued)| now.saturating_duration_since(*issued) < SESSION_TOKEN_TTL);
        while sessions.len() >= MAX_ACTIVE_SESSIONS {
            sessions.pop_front();
        }
        sessions.push_back((tok.clone(), now));
        tok
    }

    fn is_valid_session_token(&self, candidate: &str) -> bool {
        let now = Instant::now();
        let mut sessions = self
            .session_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        sessions.retain(|(_, issued)| now.saturating_duration_since(*issued) < SESSION_TOKEN_TTL);
        sessions
            .iter()
            .any(|(s, _)| constant_time_eq(s.as_bytes(), candidate.as_bytes()))
    }

    fn revoke_session_token(&self, candidate: &str) {
        let mut sessions = self
            .session_tokens
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        sessions.retain(|(s, _)| !constant_time_eq(s.as_bytes(), candidate.as_bytes()));
    }

    fn resolve_rate_limit_bucket_key(
        buckets: &mut HashMap<String, VecDeque<Instant>>,
        client_key: &str,
        now: Instant,
    ) -> String {
        buckets.retain(|_, q| {
            q.retain(|ts| now.saturating_duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
            !q.is_empty()
        });
        if buckets.contains_key(client_key) || buckets.len() < LOGIN_RATE_LIMIT_MAX_BUCKETS {
            client_key.to_string()
        } else {
            LOGIN_RATE_LIMIT_OVERFLOW_KEY.to_string()
        }
    }

    fn is_login_rate_limited(&self, client_key: &str) -> bool {
        let now = Instant::now();
        let mut buckets = self
            .login_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        buckets.retain(|_, q| {
            q.retain(|ts| now.saturating_duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
            !q.is_empty()
        });
        if let Some(failures) = buckets.get(client_key) {
            return failures.len() >= LOGIN_RATE_LIMIT_MAX_FAILURES;
        }
        buckets.len() >= LOGIN_RATE_LIMIT_MAX_BUCKETS
            && buckets
                .get(LOGIN_RATE_LIMIT_OVERFLOW_KEY)
                .is_some_and(|q| q.len() >= LOGIN_RATE_LIMIT_MAX_FAILURES)
    }

    fn record_login_failure(&self, client_key: &str) -> usize {
        let now = Instant::now();
        let mut buckets = self
            .login_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let key = Self::resolve_rate_limit_bucket_key(&mut buckets, client_key, now);
        let failures = buckets.entry(key).or_default();
        failures.push_back(now);
        failures.len()
    }

    fn should_record_rate_limit_audit(&self, client_key: &str) -> bool {
        let now = Instant::now();
        let mut last_map = self
            .rate_limit_audit_last
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        last_map.retain(|_, ts| now.saturating_duration_since(*ts) < RATE_LIMIT_AUDIT_COOLDOWN);
        let key =
            if last_map.contains_key(client_key) || last_map.len() < LOGIN_RATE_LIMIT_MAX_BUCKETS {
                client_key.to_string()
            } else {
                LOGIN_RATE_LIMIT_OVERFLOW_KEY.to_string()
            };
        if last_map.contains_key(&key) {
            return false;
        }
        last_map.insert(key, now);
        true
    }

    fn try_claim_auth_alert_slot(&self) -> bool {
        let now = Instant::now();
        let mut last = self
            .last_auth_alert_at
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if last.is_some_and(|ts| now.saturating_duration_since(ts) < LOGIN_RATE_LIMIT_WINDOW) {
            return false;
        }
        *last = Some(now);
        true
    }

    fn clear_login_failures(&self, client_key: &str) {
        self.login_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(client_key);
    }

    fn is_key_verify_rate_limited(&self) -> bool {
        let now = Instant::now();
        let mut q = self
            .key_verify_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        q.retain(|ts| now.saturating_duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
        q.len() >= KEY_VERIFY_RATE_LIMIT_MAX_FAILURES
    }

    fn record_key_verify_failure(&self) {
        let now = Instant::now();
        let mut q = self
            .key_verify_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        q.retain(|ts| now.saturating_duration_since(*ts) < LOGIN_RATE_LIMIT_WINDOW);
        q.push_back(now);
    }

    fn clear_key_verify_failures(&self) {
        self.key_verify_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    /// Returns a zero-copy shared reference (`Arc<DaemonConfig>`) to the active configuration,
    /// avoiding deep cloning of targets/jobs/webhooks on read-only HTTP paths.
    #[must_use]
    pub fn config_arc(&self) -> Arc<DaemonConfig> {
        Arc::clone(&self.config.lock().unwrap_or_else(|p| p.into_inner()))
    }

    /// Atomically swaps the in-memory active configuration snapshot.
    pub fn replace_config(&self, next: DaemonConfig) {
        *self.config.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(next);
    }

    /// Returns a cloned snapshot of the active configuration, recovering from poisoned locks
    /// instead of silently falling back to an empty default config (#63).
    #[must_use]
    pub fn config_snapshot(&self) -> DaemonConfig {
        (*self.config_arc()).clone()
    }
}

/// Escapes a CSV field according to RFC 4180 and neutralizes spreadsheet formula injection (#33).
#[must_use]
pub fn csv_escape_field(val: &str) -> String {
    let formula_safe = if val.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{val}")
    } else {
        val.to_string()
    };
    if formula_safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", formula_safe.replace('"', "\"\""))
    } else {
        formula_safe
    }
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Validates a post-login deep-link target (`?next=...`) against open-redirect and header injection.
/// Only strictly relative Web UI paths (single leading `/`, no `//` or `\`, no control bytes, not
/// auth/API/export endpoints) are preserved; everything else falls back safely to `/`.
fn sanitize_login_next_path(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return "/".to_string();
    };
    if candidate.len() > 512
        || !candidate.starts_with('/')
        || candidate.starts_with("//")
        || candidate.starts_with("/\\")
        || candidate.contains('\\')
        || candidate.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return "/".to_string();
    }
    let path_only = candidate.split(['?', '#']).next().unwrap_or(candidate);
    if path_only == "/login"
        || path_only == "/logout"
        || path_only.starts_with("/api/")
        || path_only.starts_with("/assets/")
        || path_only.starts_with("/export/")
        || path_only.starts_with("/jobs/")
    {
        return "/".to_string();
    }
    candidate.to_string()
}

fn build_prg_redirect(
    path: &str,
    locale: Locale,
    theme: Theme,
    flash_id: &str,
    hash: Option<&str>,
) -> Response {
    let mut url = format!(
        "{path}?lang={}&theme={}&flash_id={}",
        locale.code(),
        theme.as_str(),
        percent_encode_query_value(flash_id)
    );
    if let Some(h) = hash.filter(|s| !s.is_empty()) {
        url.push('#');
        url.push_str(h);
    }
    Redirect::to(&url).into_response()
}

/// Formats upcoming scheduled runs for both Dashboard and Settings, respecting `server.role`
/// (`Hotspare`) and enabled `[[jobs]]` instead of showing legacy schedules when modern jobs rule.
fn format_next_runs_summary(cfg: &DaemonConfig, now_utc: DateTime<Utc>, locale: Locale) -> String {
    let clock = cfg.display_clock(locale);
    if cfg.server.role == ServerRole::Hotspare {
        return match locale {
            Locale::De => {
                "Quell-Backup-Zeitpläne pausiert (Hotspare-Rolle — Warm-Standby-Sync aktiv)"
                    .to_string()
            }
            Locale::En => {
                "Source backup schedules paused (Hotspare role — Warm-Standby sync active)"
                    .to_string()
            }
        };
    }
    if !cfg.runs_legacy_schedule() {
        let upcoming = compute_next_runs(cfg, now_utc);
        if upcoming.is_empty() {
            return match locale {
                Locale::De => "Nächste Läufe — keine aktiven Zeitpläne".to_string(),
                Locale::En => "Next runs — no enabled schedules".to_string(),
            };
        }
        let prefix = if locale == Locale::De {
            "Nächste Läufe — "
        } else {
            "Next runs — "
        };
        let shown: Vec<String> = upcoming
            .iter()
            .take(3)
            .map(|r| {
                let name = ["job:", "files:"]
                    .iter()
                    .find_map(|prefix| r.label.strip_prefix(prefix))
                    .unwrap_or(&r.label);
                format!("{name}: {}", clock.minute(r.next_run_utc))
            })
            .collect();
        let extra = if upcoming.len() > 3 {
            format!(" (+{})", upcoming.len() - 3)
        } else {
            String::new()
        };
        return format!("{prefix}{}{extra}", shown.join(" | "));
    }
    let full_action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let fmt_next = |act: ScheduledAction| {
        next_run(&cfg.schedule, cfg.mode, act, cfg.schedule_clock(), now_utc).map_or_else(
            || if locale == Locale::De { "aus" } else { "off" }.to_string(),
            |t| clock.minute(t),
        )
    };
    match (cfg.mode, locale) {
        (OperatingMode::Test, Locale::De) => format!(
            "Nächste Läufe — FULL (COPY_ONLY): {} | Restore-Test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::RestoreTest)
        ),
        (OperatingMode::Test, Locale::En) => format!(
            "Next runs — FULL (COPY_ONLY): {} | Restore test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::RestoreTest)
        ),
        (OperatingMode::Production, Locale::De) => format!(
            "Nächste Läufe — FULL: {} | DIFF: {} | LOG: {} | Restore-Test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::Diff),
            fmt_next(ScheduledAction::Log),
            fmt_next(ScheduledAction::RestoreTest)
        ),
        (OperatingMode::Production, Locale::En) => format!(
            "Next runs — FULL: {} | DIFF: {} | LOG: {} | Restore test: {}",
            fmt_next(full_action),
            fmt_next(ScheduledAction::Diff),
            fmt_next(ScheduledAction::Log),
            fmt_next(ScheduledAction::RestoreTest)
        ),
    }
}

/// Percent-encodes a URL query parameter value per RFC 3986 unreserved characters (#97).
fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn parse_required_u64(raw: &str, field: &str) -> Result<u64, String> {
    raw.trim()
        .parse::<u64>()
        .map_err(|_| format!("Invalid number for '{field}': '{}'", raw.trim()))
}

fn parse_required_u32(raw: &str, field: &str) -> Result<u32, String> {
    raw.trim()
        .parse::<u32>()
        .map_err(|_| format!("Invalid number for '{field}': '{}'", raw.trim()))
}

fn parse_optional_u32(raw: Option<&str>, field: &str) -> Result<Option<u32>, String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("Invalid number for '{field}': '{s}'")),
        None => Ok(None),
    }
}

fn percent_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn extract_urlencoded_field(body: &str, key: &str) -> Option<String> {
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_form(v));
        }
    }
    None
}

fn extract_all_urlencoded_fields(body: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            let decoded = percent_decode_form(v);
            if !decoded.trim().is_empty() {
                out.push(decoded);
            }
        }
    }
    out
}

#[derive(Debug, Default, Deserialize)]
pub struct UiParams {
    pub lang: Option<String>,
    pub theme: Option<String>,
    pub q: Option<String>,
    pub outcome: Option<String>,
    pub sort: Option<String>,
    pub dir: Option<String>,
    pub db: Option<String>,
    pub engine: Option<String>,
    /// Server of `db`, as the source ID of its backups.
    pub source: Option<String>,
    pub stop_at: Option<String>,
    pub edit: Option<String>,
    pub new: Option<String>,
    /// Backup job whose databases and kind of backup the page offers for a run.
    pub run: Option<String>,
    pub flash_id: Option<String>,
    pub next: Option<String>,
    /// `all` lists LOG runs in the history too.
    pub runs: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SettingsForm {
    pub csrf_token: Option<String>,
    pub locale: String,
    pub theme: String,
    pub mode: String,
    /// Mode that the page showed when it was loaded.
    pub mode_shown: Option<String>,
    pub confirm_leave_production: Option<String>,
    pub quota_gb: String,
    pub retention_days: String,
    pub worm_lock_days: String,
    pub full_hour_utc: String,
    pub full_minute_utc: String,
    pub diff_start_hour_utc: Option<String>,
    pub diff_end_hour_utc: Option<String>,
    pub diff_interval_hours: Option<String>,
    pub diff_minute_utc: Option<String>,
    pub log_interval_minutes: String,
    pub log_offset_minute: Option<String>,
    pub restore_test_enabled_present: Option<String>,
    pub restore_test_enabled: Option<String>,
    pub allow_restore_test_on_source_server_present: Option<String>,
    pub allow_restore_test_on_source_server: Option<String>,
    pub restore_test_weekday: Option<String>,
    pub restore_test_hour_utc: Option<String>,
    pub restore_test_minute_utc: Option<String>,
    pub encrypt_archives_present: Option<String>,
    pub encrypt_archives: Option<String>,
    pub recovery_key_confirmed_present: Option<String>,
    pub recovery_key_confirmed: Option<String>,
    pub lzlab_binary_path: Option<String>,
    pub lzlab_expected_sha256: Option<String>,
    pub lzlab_max_memory_mib: Option<String>,
    pub lzlab_audit_threads: Option<String>,
    pub lzlab_decode_threads: Option<String>,
    pub network_profile: Option<String>,
    pub tailscale_target_ip: Option<String>,
    pub tailscale_require_direct_present: Option<String>,
    pub tailscale_require_direct: Option<String>,
    pub vendor_profile: Option<String>,
    pub storage_type: Option<String>,
    pub smb_unc: Option<String>,
    pub smb_username: Option<String>,
    pub smb_transport_encryption: Option<String>,
    pub smb_adaptive_large_mtu_present: Option<String>,
    pub smb_adaptive_large_mtu: Option<String>,
    pub smb_parallel_streams: Option<String>,
    pub remote_verify_mode: Option<String>,
    pub upload_outage_tolerance_secs: Option<String>,
    pub override_stuck_part_breaker_present: Option<String>,
    pub override_stuck_part_breaker: Option<String>,
    pub local_path: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_object_lock_mode: Option<String>,
    pub s3_ca_cert_path: Option<String>,
    #[serde(flatten)]
    pub sftp: sftp::SftpInput,
    pub subdir: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_urls: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub dead_man_switch_url: Option<String>,
    pub update_channel: Option<String>,
    pub confirm_worm_locked_space: Option<String>,
    pub confirm_worm_lock_weakened: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AddDatabaseForm {
    pub csrf_token: Option<String>,
    pub name: String,
    pub engine: String,
    pub host: String,
    pub port: Option<String>,
    pub instance_name: Option<String>,
    pub username: Option<String>,
    pub password_env: Option<String>,
    pub vault_password: Option<String>,
    pub windows_auth: Option<String>,
    pub trust_server_certificate: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RemoveDatabaseForm {
    pub csrf_token: Option<String>,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct StorageTestRequest {
    pub csrf_token: Option<String>,
    pub network_profile: Option<String>,
    pub tailscale_target_ip: Option<String>,
    pub tailscale_require_direct: Option<bool>,
    pub vendor_profile: Option<String>,
    pub storage_type: Option<String>,
    pub smb_unc: Option<String>,
    pub smb_username: Option<String>,
    pub smb_transport_encryption: Option<String>,
    pub smb_password_once: Option<String>,
    pub local_path: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_ca_cert_path: Option<String>,
    pub s3_access_key_once: Option<String>,
    pub s3_secret_key_once: Option<String>,
    #[serde(flatten)]
    pub sftp: sftp::SftpInput,
    pub subdir: Option<String>,
}

#[derive(Debug, Serialize)]
struct StorageTestResponse {
    ok: bool,
    summary: String,
    warnings: Vec<String>,
    elapsed_ms: u64,
    operation_id: String,
    /// Key of the SFTP server, waiting for the user to compare and accept it.
    #[serde(skip_serializing_if = "Option::is_none")]
    sftp_host_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct StorageBenchmarkRequest {
    pub csrf_token: Option<String>,
    pub payload_mib: Option<u32>,
    pub profile_b_adaptive_large_mtu: Option<bool>,
    pub profile_b_parallel_streams: Option<u8>,
    pub profile_b_smb_transport_encryption: Option<String>,
    pub smb_password_once: Option<String>,
}

#[derive(Debug, Serialize)]
struct StorageBenchmarkResponse {
    ok: bool,
    summary: String,
    next_step: Option<String>,
    operation_id: String,
    report: Option<UploadAbBenchmarkReport>,
}

#[derive(Debug, Deserialize)]
pub struct DbConnectionRequest {
    pub csrf_token: Option<String>,
    /// If set, test the already-configured database by name (optionally using `password_once`).
    pub configured_name: Option<String>,
    /// If set, test or discover databases using a saved `DbmsConnectionConfig` by ID.
    pub connection_id: Option<String>,
    pub engine: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub instance_name: Option<String>,
    pub username: Option<String>,
    pub password_env: Option<String>,
    pub password_once: Option<String>,
    pub windows_auth: Option<bool>,
    pub encrypt_connection: Option<bool>,
    pub trust_server_certificate: Option<bool>,
    pub database_name: Option<String>,
    /// The connection is the target of a standby server, so its login must be able to restore.
    pub for_restore: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct CreateStandbyLoginRequest {
    /// SQL Server and administrator login. Its password is used once and never stored.
    #[serde(flatten)]
    pub admin: DbConnectionRequest,
    pub new_login: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct SmtpTestRequest {
    pub csrf_token: Option<String>,
    pub host: Option<String>,
    pub port: Option<String>,
    pub username: Option<String>,
    pub password_once: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub tls_mode: Option<String>,
}

#[derive(Debug, Serialize)]
struct SmtpTestResponse {
    ok: bool,
    summary: String,
    operation_id: String,
}

#[derive(Debug, Serialize)]
struct DbTestResponse {
    ok: bool,
    summary: String,
    details: Vec<String>,
    operation_id: String,
}

#[derive(Debug, Serialize)]
struct DiscoveredDbItem {
    name: String,
    engine: String,
    recovery_model: String,
    state: String,
    size_mib: u64,
    is_system: bool,
    already_configured: bool,
}

#[derive(Debug, Serialize)]
struct DbDiscoverResponse {
    ok: bool,
    server_banner: String,
    databases: Vec<DiscoveredDbItem>,
    error: Option<String>,
    operation_id: String,
}

struct ConfiguredDbView {
    name: String,
    engine: String,
    endpoint: String,
    auth: String,
    secret_ready: bool,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct CutoverForm {
    pub csrf_token: Option<String>,
    pub nas_restore_verified: Option<String>,
    pub foreign_tool_disabled: Option<String>,
    pub minutes_since_foreign: Option<String>,
    pub direct_fresh_server: Option<String>,
    pub fresh_server_confirmed: Option<String>,
    pub switch_to_test: Option<String>,
    pub confirm_worm_locked_space: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SecretSaveRequest {
    pub csrf_token: Option<String>,
    pub key: String,
    pub value: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretDeleteRequest {
    pub csrf_token: Option<String>,
    pub key: String,
}

#[derive(Debug, Serialize)]
struct SecretActionResponse {
    ok: bool,
    key: String,
    source: String,
    vault_keys: Vec<String>,
    summary: String,
    operation_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fingerprint: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateCheckRequest {
    pub csrf_token: Option<String>,
    pub channel: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateApplyRequest {
    pub csrf_token: Option<String>,
    pub channel: Option<String>,
    pub expected_tag: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TestUploadForm {
    pub csrf_token: Option<String>,
    pub note: Option<String>,
    pub smb_password_once: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PreviewRestoreTaskRequest {
    pub csrf_token: Option<String>,
    pub task_id: String,
}

#[derive(Debug, Serialize)]
struct PreviewRestoreTaskResponse {
    ok: bool,
    plan: Option<StandbyRestorePlan>,
    error: Option<String>,
    operation_id: String,
}

struct DbmsConnectionView {
    id: String,
    name: String,
    engine: String,
    engine_slug: String,
    host: String,
    port_input: String,
    instance_name: String,
    username: String,
    password_env: String,
    windows_auth: bool,
    endpoint: String,
    encrypt_connection: bool,
    trust_server_certificate: bool,
    auth: String,
    secret_ready: bool,
}

struct BackupJobSummaryView {
    id: String,
    id_url: String,
    name: String,
    enabled: bool,
    connection_name: String,
    databases_label: String,
    destination_label: String,
    schedule_label: String,
    next_run_label: String,
    /// The next run when it is not the full backup, such as `LOG, 2026-12-24 15:25`.
    next_any_label: String,
    last_run: Option<runs::LastRunView>,
    compression_label: String,
    options_label: String,
}

struct JobEditorView {
    id: String,
    name: String,
    enabled: bool,
    connection_id: String,
    selection_mode: String,
    selected_databases_csv: String,
    show_system_databases: bool,
    destination_label: String,
    estimated_db_size_gb: String,
    local_backup_copy_dir: String,
    local_copy_retention_days: String,
    local_copy_diff_log_retention_days: String,
    local_copy_max_gb: String,
    local_copy_content: &'static str,
    local_copy_only_on_failure: bool,
    local_copy_verify: bool,
    /// Opens the further settings when one of them differs from the default.
    has_local_copy_rules: bool,
    full_interval_hours: u32,
    full_hour_utc: u32,
    full_minute_utc: u32,
    diff_enabled: bool,
    diff_interval_hours: u32,
    diff_start_hour_utc: u32,
    diff_end_hour_utc: u32,
    diff_minute_utc: u32,
    log_enabled: bool,
    log_interval_minutes: u32,
    log_offset_minute: u32,
    wd_1: bool,
    wd_2: bool,
    wd_3: bool,
    wd_4: bool,
    wd_5: bool,
    wd_6: bool,
    wd_7: bool,
    days_of_month_csv: String,
    first_full_start_iso: String,
    run_missed_backups: bool,
    restore_test_enabled: bool,
    allow_restore_test_on_source_server: bool,
    restore_tested_elsewhere: bool,
    restore_test_weekday: u32,
    restore_test_hour_utc: u32,
    restore_test_minute_utc: u32,
    notify_on_failure: bool,
    notify_on_success: bool,
    send_email_confirmation: bool,
    dead_man_switch_url: String,
    archive_format: String,
    compression_level: u8,
    lzlab_profile: String,
    lzlab_codec: String,
    lzlab_zstd_level: u8,
    recovery_parity_k: String,
    compression_threads: String,
    compression_priority: String,
    filename_template: String,
    custom_7z_switches: String,
    encrypt: bool,
    password_env: String,
    scripts_enabled: bool,
    before_backup_sql: String,
    after_backup_sql: String,
    before_backup_script: String,
    after_backup_script: String,
    script_timeout_secs: u64,
    temp_staging_dir: String,
    subfolder_per_database: bool,
    one_db_at_a_time: bool,
    checksum: bool,
    verify_after_backup: bool,
    copy_only: bool,
    ignore_offline_databases: bool,
    sql_compression: String,
    broken_chain_behavior: String,
    pg_backup_mode: String,
}

struct RestoreTaskView {
    id: String,
    name: String,
    enabled: bool,
    source_job_id: String,
    source_database: String,
    source_worm_subdir: String,
    target_connection_id: String,
    target_connection_name: String,
    target_database_name: String,
    restore_mode: String,
    relocate_data_dir: String,
    overwrite_existing: bool,
    run_after_backup: bool,
    poll_interval_minutes: u32,
    verify_checkdb: bool,
    pause_on_corruption: bool,
    checkdb_hour_input: String,
    checkdb_hour_label: String,
    last_sync_label: String,
    covered_until_label: String,
    last_checkdb_badge_class: String,
    last_checkdb_label: String,
    last_error: String,
    /// Databases behind the failover fence. They are not mirrored until "Mirror again".
    promoted_databases: Vec<String>,
    can_take_over: bool,
}

/// Shown in the header of every page.
pub(crate) const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

struct UiChrome {
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    /// Name of the clock that schedule fields use: `UTC` or the local time.
    schedule_clock: &'static str,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
}

/// Name of the clock that schedule hours refer to, as shown next to schedule fields.
fn schedule_clock_label(cfg: &DaemonConfig, locale: Locale) -> &'static str {
    match (cfg.server.schedule_time_basis, locale) {
        (ScheduleTimeBasis::Utc, _) => "UTC",
        (ScheduleTimeBasis::Local, Locale::De) => "Ortszeit",
        (ScheduleTimeBasis::Local, Locale::En) => "local time",
    }
}

impl UiChrome {
    fn build(cfg: &DaemonConfig, locale: Locale, theme: Theme) -> Self {
        let alt_theme = match theme {
            Theme::Light => "dark",
            Theme::Dark => "light",
        };
        let (
            theme_toggle,
            nav_overview,
            nav_jobs,
            nav_restore,
            nav_standby,
            nav_history,
            nav_settings,
        ) = match locale {
            Locale::En => (
                if theme == Theme::Light {
                    "Dark Mode"
                } else {
                    "Light Mode"
                },
                "Overview",
                "Backup Jobs",
                "Restore",
                "Standby Server",
                "History",
                "Settings",
            ),
            Locale::De => (
                if theme == Theme::Light {
                    "Dunkel"
                } else {
                    "Hell"
                },
                "Übersicht",
                "Backup-Jobs",
                "Wiederherstellen",
                "Ersatzserver",
                "Verlauf",
                "Einstellungen",
            ),
        };
        // The mode only controls own backups, and a standby server makes none.
        let mode_label = match cfg.mode {
            _ if cfg.server.role == ServerRole::Hotspare => "STANDBY",
            OperatingMode::Test => "TEST",
            OperatingMode::Production => "PRODUCTION",
        };
        Self {
            lang: locale.code().to_string(),
            theme: theme.as_str().to_string(),
            alt_theme: alt_theme.to_string(),
            theme_toggle_label: theme_toggle.to_string(),
            mode_label: mode_label.to_string(),
            time_zone: cfg.time_zone().name().to_string(),
            schedule_clock: schedule_clock_label(cfg, locale),
            nav_overview: nav_overview.to_string(),
            nav_jobs: nav_jobs.to_string(),
            nav_restore: nav_restore.to_string(),
            nav_standby: nav_standby.to_string(),
            nav_history: nav_history.to_string(),
            nav_settings: nav_settings.to_string(),
            css_version: app_css_version(),
        }
    }
}

struct DbRowView {
    name: String,
    name_url: String,
    engine_url: String,
    source_url: String,
    latest_full: TimeCell,
    latest_diff: TimeCell,
    latest_log: TimeCell,
    recoverable_until: TimeCell,
    worm_label: String,
    worm_detail: String,
    worm_badge_class: String,
}

/// The status light on top of the overview.
struct HealthView {
    /// `ok`, `warn` or `err`.
    tone: &'static str,
    headline: String,
    detail: String,
    /// The button that leads to the solution of the most urgent finding.
    solve: Option<HealthFindingView>,
    /// The findings that the headline does not mention.
    others: Vec<HealthFindingView>,
}

struct HealthFindingView {
    is_hint: bool,
    /// The button checks the deletion protection right away instead of only opening the settings.
    runs_worm_test: bool,
    text: String,
    action: String,
    href: String,
}

impl HealthView {
    fn new(verdict: HealthVerdict, is_worm_check_running: bool, lang: &str, theme: &str) -> Self {
        let mut others: Vec<HealthFindingView> = verdict
            .findings
            .into_iter()
            .map(|f| HealthFindingView {
                is_hint: f.level == HealthLevel::Hint,
                runs_worm_test: f.path == WORM_TEST_PAGE && !is_worm_check_running,
                text: f.text,
                action: f.action,
                href: page_link(&f.path, lang, theme),
            })
            .collect();
        let needs_action = verdict.level >= HealthLevel::Warning && !others.is_empty();
        Self {
            tone: match verdict.level {
                HealthLevel::Ok | HealthLevel::Hint => "ok",
                HealthLevel::Warning => "warn",
                HealthLevel::Problem => "err",
            },
            headline: verdict.headline,
            detail: verdict.detail,
            solve: needs_action.then(|| others.remove(0)),
            others,
        }
    }
}

/// Adds the language and theme to a page path such as `/settings#section-storage`.
fn page_link(path: &str, lang: &str, theme: &str) -> String {
    let (page, anchor) = path.split_once('#').unwrap_or((path, ""));
    if page.is_empty() {
        return format!("#{anchor}");
    }
    let join = if page.contains('?') { '&' } else { '?' };
    let hash = if anchor.is_empty() { "" } else { "#" };
    format!("{page}{join}lang={lang}&theme={theme}{hash}{anchor}")
}

struct StartStepView {
    done: bool,
    label: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    kpi_recoverable: String,
    kpi_databases: String,
    kpi_storage: String,
    kpi_restore_test: String,
    storage_usage_pct: u8,
    days_remaining: String,
    worm_lock_summary: String,
    last_restore_test: String,
    last_restore_test_day: String,
    last_restore_test_duration: String,
    lzl_tile: Option<LzlTileView>,
    heading_databases: String,
    empty_databases: String,
    heading_nas_guidance: String,
    nas_guidance: String,
    next_runs_summary: String,
    next_restore_test_summary: String,
    databases: Vec<DbRowView>,
    host: HostHealthSnapshot,
    connections: Vec<DbmsConnectionView>,
    jobs: Vec<BackupJobSummaryView>,
    server_role: String,
    is_hotspare: bool,
    health: HealthView,
    start_steps: Vec<StartStepView>,
    is_unused: bool,
    hotspare_task_count: usize,
    hotspare_synced_count: usize,
    hotspare_last_sync: String,
    hotspare_last_checkdb: String,
    hotspare_checkdb_state: String,
    watcher_present: bool,
    watcher_healthy: bool,
    watcher_silent: bool,
    watcher_checked_at: String,
    /// When the contents of the archives were last checked, or empty.
    watcher_contents: String,
    watcher_manifests_total: usize,
    watcher_problems_count: usize,
    watcher_degraded_sidecars: usize,
    watcher_summary_detail: String,
    csrf_token: String,
    auth_active: bool,
}

struct LzlTileView {
    value: String,
    counts: String,
    checked: String,
}

struct BenchmarkResultRowView {
    format_value: String,
    level: u8,
    threads: u8,
    lzlab_profile: String,
    lzlab_codec: String,
    parity_k: String,
    sidecar_mib: String,
    label: String,
    ratio_pct: String,
    savings_pct: String,
    throughput: String,
    projected_archive_gb: String,
    projected_minutes: String,
    is_recommended: bool,
    is_fastest: bool,
    exceeds_timeout: bool,
    is_chosen: bool,
}

struct BenchmarkRecordView {
    id: String,
    is_matrix: bool,
    created_utc: String,
    server_name: String,
    seven_zip_version: String,
    seven_zip_sha256_prefix: String,
    lzlab_version: String,
    lzlab_sha256_prefix: String,
    lzlab_simd_path: String,
    sample_label: String,
    sample_mib: String,
    projected_db_gb: u64,
    threads: u8,
    encrypted: bool,
    recommended_label: String,
    recommended_reason: String,
    fastest_label: String,
    fastest_can_encrypt: bool,
    fastest_reason: String,
    chosen_label: String,
    results: Vec<BenchmarkResultRowView>,
}

#[derive(Template)]
#[template(path = "jobs.html")]
struct BackupJobsTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    /// Name of the clock that schedule fields use: `UTC` or the local time.
    schedule_clock: &'static str,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    csrf_token: String,
    auth_active: bool,
    status_message: String,
    status_is_error: bool,
    jobs: Vec<BackupJobSummaryView>,
    run_choice: Option<run_choice::RunChoiceView>,
    connections: Vec<DbmsConnectionView>,
    editing: JobEditorView,
    show_editor: bool,
    smtp_configured: bool,
    archive_pw_set: bool,
    benchmark_history: Vec<BenchmarkRecordView>,
    default_projected_db_gb: u64,
    /// Empty while no upload speed is known.
    measured_upload_mbit: String,
    auto_threads: u8,
    cfg_mode: String,
    cfg_quota_gb: u64,
    cfg_free_quota_gb: u64,
    cfg_worm_lock_days: u32,
    worm_lock_summary: String,
    worm_lock_warn: bool,
    worm_lock_over_quota: bool,
    worm_confirm_required: bool,
    pg_archive_config_path: String,
}

struct PlanStepView {
    kind: String,
    /// `—` when the database server did not report it.
    started: String,
    finished: TimeCell,
    archive: String,
    codec_badge: String,
}

struct RestoreDbOption {
    name: String,
    /// `name`, with the server if several have a database of this name.
    label: String,
    engine: String,
    source_id: String,
    latest_full: Option<DateTime<Utc>>,
    backup_count: usize,
    recoverable_until: String,
    selected: bool,
}

struct JobOptionView {
    id: String,
    name: String,
}

struct ChainGenerationView {
    full_started: String,
    full_finished: TimeCell,
    source_id: String,
    is_copy_only: bool,
    diff_count: usize,
    log_count: usize,
    covered_until: TimeCell,
    size_label: String,
    storage_share_pct: u8,
    worm_lock_expires_utc: String,
    worm_lock_badge_class: &'static str,
    worm_lock_label: String,
    status_badge_class: &'static str,
    status_label: String,
    codec_summary: String,
}

#[derive(Template)]
#[template(path = "restore.html")]
struct RestoreTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    selected_db: String,
    selected_db_url: String,
    selected_engine: String,
    selected_source: String,
    selected_source_url: String,
    stop_at: String,
    /// `stop_at` for the date and time picker; empty when the picker cannot show it.
    stop_at_input: String,
    stop_at_label: String,
    /// The plan ends before the requested time, because only an older PostgreSQL dump is left.
    is_older_state: bool,
    covered_until: String,
    plan_problem: Option<restore_points::RestoreProblemView>,
    /// What the restore puts together, e.g. `full backup + 7 LOG`.
    plan_contents: String,
    plan_steps: Vec<PlanStepView>,
    sql_preview: String,
    available_databases: Vec<RestoreDbOption>,
    /// Newest full backups with everything that builds on them, then the older ones.
    chains: Vec<restore_points::RestoreChainView>,
    older_chains: Vec<restore_points::RestoreChainView>,
    /// LOG backups exist, so every moment between two backups can be restored.
    has_logs: bool,
    earliest_utc: String,
    latest_utc: String,
    is_postgres: bool,
    has_pg_pitr: bool,
    has_backups: bool,
    worm_lock_days: u32,
    chain_generations: Vec<ChainGenerationView>,
    csrf_token: String,
    auth_active: bool,
}

#[derive(Template)]
#[template(path = "standby.html")]
struct StandbyTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    /// Name of the clock that schedule fields use: `UTC` or the local time.
    schedule_clock: &'static str,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    default_worm_subdir: String,
    /// Values to enter on the second server. Empty unless this is a backup server without mirrors.
    setup_facts: Vec<(&'static str, String)>,
    restore_tasks: Vec<RestoreTaskView>,
    connections: Vec<DbmsConnectionView>,
    jobs: Vec<JobOptionView>,
    csrf_token: String,
    auth_active: bool,
    status_message: String,
    status_is_error: bool,
}

/// Maximum rows rendered inline in the `/history` HTML view.
const MAX_HISTORY_VIEW_EVENTS: usize = 200;
/// Maximum rows exported in a single `/export/events.csv` download.
const MAX_EXPORT_AUDIT_EVENTS: usize = 10_000;

struct EventRowView {
    time_utc: String,
    operation_id: String,
    has_run_profile: bool,
    action: String,
    outcome: String,
    outcome_badge_class: String,
    detail: String,
}

#[derive(Template)]
#[template(path = "history.html")]
struct HistoryTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    heading_history: String,
    btn_search: String,
    search_query: String,
    outcome_filter: String,
    sort_field: String,
    sort_dir: String,
    has_active_filters: bool,
    export_events_csv_url: String,
    sort_url_time: String,
    sort_url_op_id: String,
    sort_url_action: String,
    sort_url_outcome: String,
    sort_indicator_time: &'static str,
    sort_indicator_op_id: &'static str,
    sort_indicator_action: &'static str,
    sort_indicator_outcome: &'static str,
    event_count: usize,
    max_history_view_events: usize,
    empty_events: String,
    events: Vec<EventRowView>,
    runs: Vec<runs::RunRowView>,
    /// Restores, hotspare syncs and everything else that is not a backup.
    other_runs: Vec<runs::RunRowView>,
    shows_log_runs: bool,
    /// Whether `other_runs` leaves out small hotspare runs.
    hides_other_runs: bool,
    /// The same view with the small runs shown or hidden.
    toggle_runs_url: String,
    csrf_token: String,
    auth_active: bool,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    unsaved_databases: Vec<crate::coverage::UnsavedDatabase>,
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    /// Name of the clock that schedule fields use: `UTC` or the local time.
    schedule_clock: &'static str,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    heading_settings: String,
    heading_databases: String,
    heading_actions: String,
    heading_test_upload: String,
    hint_test_upload: String,
    heading_cutover: String,
    btn_save: String,
    btn_add_db: String,
    btn_remove: String,
    btn_backup_now: String,
    btn_restore_test: String,
    btn_reconstruct: String,
    btn_worm_probe: String,
    btn_test_upload: String,
    btn_cutover: String,
    configured_databases: Vec<ConfiguredDbView>,
    connections: Vec<DbmsConnectionView>,
    status_message: String,
    status_is_error: bool,
    active_storage_type: String,
    smb_password_env_set: bool,
    smb_secret_source: String,
    s3_keys_env_set: bool,
    s3_ak_env: String,
    s3_sk_env: String,
    s3_ak_source: String,
    s3_sk_source: String,
    seven_zip_password_env_set: bool,
    seven_zip_secret_source: String,
    smtp_password_env_set: bool,
    smtp_secret_source: String,
    telegram_token_env: String,
    telegram_token_env_set: bool,
    telegram_secret_source: String,
    vault_keys: Vec<String>,
    vault_file_display: String,
    current_version: String,
    cfg_update_channel: String,
    cfg_update_repo: String,
    install_mode_label: String,
    cfg_encrypt_archives: bool,
    cutover_encryption_enabled: bool,
    cutover_archive_passwords_ready: bool,
    has_enabled_targets: bool,
    storage_secret_ready: bool,
    next_runs_summary: String,
    cfg_server_name: String,
    cfg_server_role: String,
    time_zone_options: Vec<&'static str>,
    backup_now_tier_label: String,
    cfg_health_check_enabled: bool,
    cfg_min_free_disk_gb: u64,
    cfg_alert_on_server_down: bool,
    cfg_alert_on_db_health_error: bool,
    cfg_smtp_host: String,
    cfg_smtp_port: u16,
    cfg_smtp_username: String,
    cfg_smtp_from: String,
    cfg_smtp_to: String,
    cfg_smtp_tls_mode: String,
    cfg_mode: String,
    cfg_quota_gb: u64,
    cfg_retention_days: u32,
    cfg_worm_lock_days: u32,
    worm_lock_summary_current: String,
    worm_lock_warn_current: bool,
    worm_lock_summary_prod: String,
    worm_lock_warn_prod: bool,
    worm_lock_over_quota_prod: bool,
    cfg_full_hour_utc: u32,
    cfg_full_minute_utc: u32,
    cfg_diff_start_hour_utc: u32,
    cfg_diff_end_hour_utc: u32,
    cfg_diff_interval_hours: u32,
    cfg_diff_minute_utc: u32,
    cfg_log_interval_minutes: u32,
    cfg_log_offset_minute: u32,
    cfg_restore_test_enabled: bool,
    cfg_allow_restore_test_on_source_server: bool,
    cfg_restore_test_weekday: u32,
    cfg_restore_test_hour_utc: u32,
    cfg_restore_test_minute_utc: u32,
    cfg_recovery_key_confirmed: bool,
    cfg_lzlab_binary_path: String,
    cfg_lzlab_expected_sha256: String,
    cfg_lzlab_max_memory_mib: String,
    cfg_lzlab_audit_threads: String,
    lzlab_auto_threads: u8,
    cfg_lzlab_decode_threads: String,
    lzlab_selftest_ok: bool,
    lzlab_selftest_summary: String,
    cfg_network_profile: String,
    cfg_tailscale_target_ip: String,
    cfg_tailscale_require_direct: bool,
    tailscale_observed_label: String,
    tailscale_observed_relayed: bool,
    tailscale_observed_direct: bool,
    worm_probe_unconfirmed: bool,
    cfg_vendor_profile: String,
    cfg_smb_unc: String,
    cfg_smb_username: String,
    cfg_smb_transport_encryption: String,
    cfg_smb_adaptive_large_mtu: bool,
    cfg_smb_parallel_streams: u8,
    cfg_remote_verify_mode: String,
    cfg_upload_outage_tolerance_secs: u64,
    cfg_override_stuck_part_breaker: bool,
    cfg_local_path: String,
    cfg_s3_endpoint: String,
    cfg_s3_region: String,
    cfg_s3_bucket: String,
    cfg_s3_object_lock_mode: String,
    cfg_s3_ca_cert_path: String,
    sftp: sftp::SftpView,
    is_windows: bool,
    archive_key_fingerprint: String,
    config_snapshots: Vec<ConfigSnapshotView>,
    cfg_subdir: String,
    cfg_webhook_urls: String,
    cfg_telegram_chat_id: String,
    cfg_dead_man_switch_url: String,
    csrf_token: String,
    auth_active: bool,
    config_toml: String,
    systemd_unit: String,
    windows_cmds: String,
}

struct ConfigSnapshotView {
    id: String,
    created_utc: String,
    reason: String,
    size_bytes: u64,
    sha256_prefix: String,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let auth_routes = Router::new()
        .route("/login", get(login_page_handler).post(login_submit_handler))
        .route("/logout", post(logout_handler))
        .layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES));

    Router::new()
        .route("/assets/app.css", get(app_css_handler))
        .route("/assets/app.js", get(app_js_handler))
        .merge(auth_routes)
        .route("/", get(dashboard_handler))
        .route("/setup", get(setup_wizards_handler))
        .route("/api/wizard/doctor", post(wizard_doctor_handler))
        .route("/api/wizard/reconstruct", post(wizard_reconstruct_handler))
        .route(
            "/api/wizard/backup/apply",
            post(wizard_apply_backup_handler),
        )
        .route(
            "/api/wizard/hotspare/apply",
            post(wizard_apply_hotspare_handler),
        )
        .route(
            "/api/wizard/disaster/plan",
            post(wizard_disaster_plan_handler),
        )
        .route(
            "/api/wizard/disaster/execute",
            post(wizard_disaster_execute_handler),
        )
        .route("/backup-jobs", get(backup_jobs_handler))
        .route("/backup-jobs/save", post(save_backup_job_handler))
        .route("/backup-jobs/delete", post(delete_backup_job_handler))
        .route("/backup-jobs/run", post(run_backup_job_handler))
        .route(
            "/api/benchmark/compression/history",
            get(benchmark_history_handler),
        )
        .route(
            "/api/benchmark/compression/run",
            post(benchmark_run_handler),
        )
        .route(
            "/api/benchmark/compression/real/cancel",
            post(real_benchmark_cancel_handler),
        )
        .route(
            "/api/benchmark/compression/matrix",
            get(benchmark_matrix_handler),
        )
        .route(
            "/api/benchmark/compression/choose",
            post(benchmark_choose_handler),
        )
        .route("/files", get(files::files_page_handler))
        .route("/files/save", post(files::save_file_job_handler))
        .route("/files/delete", post(files::delete_file_job_handler))
        .route("/files/run", post(files::run_file_job_handler))
        .route("/files/restore", post(files::restore_files_handler))
        .route(
            "/files/read-storage",
            post(files::read_file_catalog_handler),
        )
        .route("/restore", get(restore_handler))
        .route("/standby", get(standby_handler))
        .route("/standby/takeover", get(takeover_page_handler))
        .route("/standby/takeover/stop", post(stop_mirror_handler))
        .route("/standby/takeover/resume", post(resume_mirror_handler))
        .route("/standby/takeover/point", post(takeover_from_point_handler))
        .route(
            "/standby/takeover/enable-backups",
            post(enable_backups_after_takeover_handler),
        )
        .route(
            "/api/standby/takeover/points",
            post(takeover_points_handler),
        )
        .route("/restore/tasks/save", post(save_restore_task_handler))
        .route("/restore/tasks/toggle", post(toggle_restore_task_handler))
        .route("/restore/tasks/delete", post(delete_restore_task_handler))
        .route("/restore/tasks/run", post(run_restore_task_handler))
        .route("/restore/tasks/verify", post(verify_restore_task_handler))
        .route("/restore/tasks/promote", post(promote_restore_task_handler))
        .route("/restore/tasks/mirror-again", post(mirror_again_handler))
        .route(
            "/api/restore/tasks/preview",
            post(preview_restore_task_handler),
        )
        .route("/servers", get(fleet::servers_handler))
        .route("/history", get(history_handler))
        .route("/history/run/{id}", get(runs::run_handler))
        .route("/settings", get(settings_handler))
        .route("/settings/save", post(save_settings_handler))
        .route("/settings/updates/save", post(save_update_settings_handler))
        .route("/settings/server/save", post(save_server_and_smtp_handler))
        .route(
            "/settings/schedules/local-time",
            post(switch_to_local_time_handler),
        )
        .route("/settings/connections/save", post(save_connection_handler))
        .route(
            "/settings/connections/remove",
            post(remove_connection_handler),
        )
        .route("/settings/databases/add", post(add_database_handler))
        .route(
            "/settings/databases/bulk-add",
            post(bulk_add_databases_handler),
        )
        .route("/settings/databases/remove", post(remove_database_handler))
        .route("/api/secrets/save", post(save_secret_handler))
        .route("/api/secrets/delete", post(delete_secret_handler))
        .route(
            "/api/secrets/verify-fingerprint",
            post(verify_secret_fingerprint_handler),
        )
        .route(
            "/api/config/history/{id}/diff",
            get(config_history_diff_handler),
        )
        .route("/api/config/rollback", post(config_rollback_handler))
        .route("/api/updates/check", post(check_updates_handler))
        .route("/api/updates/apply", post(apply_update_handler))
        .route("/api/lzlab/test", post(test_lzlab_handler))
        .route("/api/lzlab/recommend", post(recommend_lzlab_handler))
        .route("/api/storage/test", post(test_storage_connection_handler))
        .route(
            "/api/network/tailscale-diagnose",
            post(diagnose_tailscale_handler),
        )
        .route(
            "/api/storage/benchmark-upload",
            post(benchmark_storage_upload_handler),
        )
        .route(
            "/api/storage/benchmark-upload/apply",
            post(apply_upload_benchmark_recommendation_handler),
        )
        .route(
            "/api/storage/benchmark-upload/history",
            get(benchmark_storage_upload_history_handler),
        )
        .route("/api/smtp/test", post(test_smtp_handler))
        .route("/api/telegram/test", post(test_telegram_handler))
        .route("/api/webhooks/test", post(test_webhooks_handler))
        .route(
            "/api/databases/local-servers",
            get(local_db_servers_handler),
        )
        .route(
            "/api/connections/quick-save",
            post(quick_save_connection_handler),
        )
        .route(
            "/api/databases/test",
            post(test_database_connection_handler),
        )
        .route(
            "/api/databases/create-standby-login",
            post(create_standby_login_handler),
        )
        .route("/api/databases/discover", post(discover_databases_handler))
        .route("/api/worm/estimate", post(worm_estimate_api_handler))
        .route("/api/copy-folder/check", post(check_copy_folder_handler))
        .route("/actions/backup-now", post(backup_now_action_handler))
        .route(
            "/actions/ignored-databases",
            post(save_ignored_databases_handler),
        )
        .route("/actions/restore-test", post(restore_test_action_handler))
        .route("/actions/reconstruct", post(reconstruct_action_handler))
        .route("/actions/worm-probe", post(worm_probe_action_handler))
        .route("/actions/test-upload", post(test_upload_action_handler))
        .route("/actions/cutover", post(cutover_action_handler))
        .route("/jobs/{id}", get(job_status_handler))
        .route("/api/jobs", get(list_jobs_handler))
        .route("/api/jobs/{id}/cancel", post(cancel_job_handler))
        .route("/export/backups.csv", get(export_backups_csv))
        .route("/export/events.csv", get(export_events_csv))
        .route("/export/config.toml", get(export_config_toml))
        .route("/export/restore-tests.json", get(export_restore_tests_json))
        .route(
            "/export/support-bundle.json",
            get(export_support_bundle_handler),
        )
        .route(
            "/api/diagnostics/support-bundle",
            get(export_support_bundle_handler),
        )
        .route(
            "/export/recovery-sheet.md",
            get(export_recovery_sheet_md_handler),
        )
        .route(
            "/export/recovery-sheet.html",
            get(export_recovery_sheet_html_handler),
        )
        .route("/metrics", get(metrics_handler))
        .route("/health", get(health_handler))
        .layer(DefaultBodyLimit::max(MAX_WEB_BODY_BYTES))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_and_auth_middleware,
        ))
        .with_state(state)
}

fn resolve_ui_prefs(
    cfg: &DaemonConfig,
    headers: &HeaderMap,
    params: Option<&UiParams>,
) -> (Locale, Theme) {
    let locale = params
        .and_then(|p| p.lang.as_deref())
        .map(Locale::parse_or_default)
        .or_else(|| {
            extract_cookie_value(headers, LANG_COOKIE_NAME).map(|v| Locale::parse_or_default(&v))
        })
        .unwrap_or(cfg.locale);
    let theme = params
        .and_then(|p| p.theme.as_deref())
        .map(Theme::parse_or_default)
        .or_else(|| {
            extract_cookie_value(headers, THEME_COOKIE_NAME).map(|v| Theme::parse_or_default(&v))
        })
        .unwrap_or(cfg.theme);
    (locale, theme)
}

fn open_catalog_if_exists(data_dir: &std::path::Path) -> Option<CatalogStore> {
    let path = data_dir.join("catalog.db");
    if path.exists() {
        CatalogStore::open(&path).ok()
    } else {
        None
    }
}

fn compute_worm_projection_sync(
    cfg: &DaemonConfig,
    mode_override: Option<OperatingMode>,
    catalog: Option<&CatalogStore>,
) -> ConfigWormLockProjection {
    let benchmarks = CompressionBenchmarkStore::load(&cfg.data_dir).unwrap_or_default();
    estimate_daemon_worm_locked_space(cfg, mode_override, catalog, &benchmarks)
}

fn format_worm_confirm_required_error(
    proj: &ConfigWormLockProjection,
    locale: Locale,
    op_id: OperationId,
) -> String {
    let summary = format_worm_locked_space_summary(proj, locale);
    match locale {
        Locale::De => format!(
            "WORM-Sperrspeicher-Bestätigung erforderlich (>={WORM_LOCK_WARN_FREE_QUOTA_PERCENT} % des freien NAS-Kontingents): {summary}. Bitte das Bestätigungskästchen unter der WORM-Prognose anhaken oder erst mit einem separaten 7-Tage-Testordner / angepasstem Zeitplan starten (op={op_id})."
        ),
        Locale::En => format!(
            "WORM locked-space confirmation required (>={WORM_LOCK_WARN_FREE_QUOTA_PERCENT}% of free NAS quota): {summary}. Tick the confirmation checkbox under the WORM estimate, or start in a separate 7-day trial folder / adjust the schedule (op={op_id})."
        ),
    }
}

/// The rules for the copy folder as the job form sends them.
#[derive(Debug, Default, Deserialize)]
struct LocalCopyFields {
    local_copy_retention_days: Option<u32>,
    local_copy_diff_log_retention_days: Option<u32>,
    local_copy_max_gb: Option<u32>,
    local_copy_content: Option<String>,
    #[serde(default)]
    local_copy_only_on_failure: bool,
    #[serde(default)]
    local_copy_verify: bool,
}

impl LocalCopyFields {
    fn apply_to(self, options: &mut JobOptionsConfig) {
        let limit = |value: Option<u32>| value.filter(|v| *v > 0);
        options.local_copy_retention_days = limit(self.local_copy_retention_days);
        options.local_copy_diff_log_retention_days = limit(self.local_copy_diff_log_retention_days);
        options.local_copy_max_gb = limit(self.local_copy_max_gb);
        options.local_copy_content =
            LocalCopyContent::parse_or_default(self.local_copy_content.as_deref());
        options.local_copy_only_on_failure = self.local_copy_only_on_failure;
        options.local_copy_verify = self.local_copy_verify;
    }
}

#[derive(Debug, Deserialize)]
struct CopyFolderCheckRequest {
    csrf_token: Option<String>,
    /// Chosen by the page, so that it can show the ID even when no answer arrives.
    operation_id: Option<OperationId>,
    lang: Option<String>,
    connection_id: Option<String>,
    selection_mode: Option<String>,
    #[serde(default)]
    selected_databases: Vec<String>,
    temp_staging_dir: Option<String>,
    #[serde(default)]
    subfolder_per_database: bool,
    local_backup_copy_dir: String,
    #[serde(flatten)]
    local_copy: LocalCopyFields,
}

#[derive(Debug, Deserialize)]
struct WormEstimateRequest {
    csrf_token: Option<String>,
    /// `"job"` (Backup Job editor) or `"wizard"` (Setup Wizard 1).
    source: Option<String>,
    editing_id: Option<String>,
    enabled: Option<bool>,
    connection_id: Option<String>,
    engine: Option<String>,
    host: Option<String>,
    port: Option<String>,
    instance_name: Option<String>,
    selection_mode: Option<String>,
    selected_databases: Option<Vec<String>>,
    estimated_db_size_gb: Option<u64>,
    full_interval_hours: Option<u32>,
    full_hour_utc: Option<u32>,
    full_minute_utc: Option<u32>,
    first_full_start_iso: Option<String>,
    diff_enabled: Option<bool>,
    diff_interval_hours: Option<u32>,
    diff_start_hour_utc: Option<u32>,
    diff_end_hour_utc: Option<u32>,
    diff_minute_utc: Option<u32>,
    log_enabled: Option<bool>,
    log_interval_minutes: Option<u32>,
    log_offset_minute: Option<u32>,
    run_weekdays: Option<Vec<u32>>,
    days_of_month: Option<Vec<u32>>,
    archive_format: Option<String>,
    compression_level: Option<u8>,
    lzlab_codec: Option<String>,
    lzlab_zstd_level: Option<u8>,
    recovery_parity_k: Option<u8>,
    /// Size of the largest selected database as just read from the server.
    largest_db_mb: Option<u64>,
    encrypt: Option<bool>,
    temp_staging_dir: Option<String>,
    local_backup_copy_dir: Option<String>,
    #[serde(flatten)]
    local_copy: LocalCopyFields,
    schedule_preset: Option<String>,
    mode: Option<String>,
    subdir: Option<String>,
    quota_gb: Option<u64>,
    worm_lock_days: Option<u32>,
    lang: Option<String>,
}

#[derive(Debug, Serialize)]
struct WormEstimateResponse {
    ok: bool,
    summary: String,
    pct_of_free_quota: u16,
    exceeds_warn_threshold: bool,
    exceeds_free_quota: bool,
    estimated_locked_gb: u64,
    free_quota_gb: u64,
    quota_gb: u64,
    /// Space on this server for the job in the editor, one sentence per line.
    server_space: Vec<ServerSpaceNote>,
}

#[derive(Debug, Serialize)]
struct ServerSpaceNote {
    text: String,
    is_warning: bool,
}

fn apply_wizard_schedule_preset(
    legacy_sched: &mut crate::config::ScheduleConfig,
    engine: DatabaseEngine,
    preset: &str,
) -> JobScheduleConfig {
    let mut job_sched = JobScheduleConfig::default();
    match preset {
        "tight" => {
            legacy_sched.full_hour_utc = 1;
            legacy_sched.full_minute_utc = 5;
            legacy_sched.diff_start_hour_utc = 3;
            legacy_sched.diff_end_hour_utc = 23;
            legacy_sched.diff_interval_hours = 2;
            legacy_sched.diff_minute_utc = 5;
            legacy_sched.log_interval_minutes = 5;
            legacy_sched.log_offset_minute = 2;
            job_sched.full_hour_utc = 1;
            job_sched.full_minute_utc = 5;
            job_sched.diff_enabled = engine == DatabaseEngine::MsSql;
            job_sched.diff_interval_hours = 2;
            job_sched.diff_start_hour_utc = 3;
            job_sched.diff_end_hour_utc = 23;
            job_sched.diff_minute_utc = 5;
            job_sched.log_enabled = engine == DatabaseEngine::MsSql;
            job_sched.log_interval_minutes = 5;
            job_sched.log_offset_minute = 2;
        }
        "daily" => {
            legacy_sched.full_hour_utc = 1;
            legacy_sched.full_minute_utc = 5;
            job_sched.full_hour_utc = 1;
            job_sched.full_minute_utc = 5;
            job_sched.diff_enabled = false;
            job_sched.log_enabled = false;
        }
        _ => {
            legacy_sched.full_hour_utc = 1;
            legacy_sched.full_minute_utc = 5;
            legacy_sched.diff_start_hour_utc = 5;
            legacy_sched.diff_end_hour_utc = 21;
            legacy_sched.diff_interval_hours = 4;
            legacy_sched.diff_minute_utc = 5;
            legacy_sched.log_interval_minutes = 10;
            legacy_sched.log_offset_minute = 5;
            job_sched.diff_enabled = engine == DatabaseEngine::MsSql;
            job_sched.log_enabled = engine == DatabaseEngine::MsSql;
        }
    }
    job_sched
}

fn render_template<T: Template>(tmpl: T) -> Html<String> {
    match tmpl.render() {
        Ok(html) => Html(html),
        Err(err) => {
            let escaped = err
                .to_string()
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&#39;");
            Html(format!(
                "<h1>Template render error</h1><pre>{escaped}</pre>"
            ))
        }
    }
}

/// Common zones for the picker, led by the current one if it is not among them.
fn time_zone_options(cfg: &DaemonConfig) -> Vec<&'static str> {
    let current = cfg.time_zone().name();
    let extra = (!PRESET_TIMEZONES.contains(&current)).then_some(current);
    extra
        .into_iter()
        .chain(PRESET_TIMEZONES.iter().copied())
        .collect()
}

/// Applies a time zone chosen in a form. A server without backups also starts planning in local time.
fn apply_time_zone(cfg: &mut DaemonConfig, raw: &str, locale: Locale) -> Result<(), String> {
    let Some(tz) = parse_time_zone(raw) else {
        return Err(match locale {
            Locale::De => format!(
                "Zeitzone '{raw}' ist unbekannt. Bitte einen Namen wie Europe/Berlin aus der Liste wählen."
            ),
            Locale::En => format!(
                "Unknown time zone '{raw}'. Choose a name such as Europe/Berlin from the list."
            ),
        });
    };
    cfg.server.timezone = tz.name().to_string();
    cfg.use_local_schedules_if_unused();
    Ok(())
}

fn fmt_opt_time(clock: &DisplayClock, t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(|| "—".to_string(), |dt| clock.format(dt, "%Y-%m-%d %H:%M"))
}

/// How long ago something happened, rounded down: `3 h ago`.
fn age_label(at: DateTime<Utc>, now: DateTime<Utc>, locale: Locale) -> String {
    let minutes = (now - at).num_minutes();
    let (hours, days) = (minutes / 60, minutes / (60 * 24));
    match minutes {
        ..1 => say!(locale, "gerade eben", "just now"),
        1..60 => say!(locale, "vor {minutes} Min.", "{minutes} min ago"),
        60..2880 => say!(locale, "vor {hours} Std.", "{hours} h ago"),
        _ => say!(locale, "vor {days} Tagen", "{days} days ago"),
    }
}

/// A time in a table with its age below it.
struct TimeCell {
    at: String,
    /// Empty when the time is not known.
    age: String,
}

impl TimeCell {
    fn new(
        clock: &DisplayClock,
        at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
        locale: Locale,
    ) -> Self {
        Self {
            at: fmt_opt_time(clock, at),
            age: at.map_or_else(String::new, |at| age_label(at, now, locale)),
        }
    }
}

/// When the database server started and finished writing a backup. Only SQL Server reports the
/// start. Without its report the end is when DB2WORM took over the finished file.
fn backup_times(m: &db2worm_core::BackupManifest) -> (Option<DateTime<Utc>>, DateTime<Utc>) {
    let lsn = m.mssql_lsn.as_ref();
    (
        lsn.and_then(|l| l.backup_start_utc),
        lsn.and_then(|l| l.backup_finish_utc)
            .unwrap_or(m.created_at_utc),
    )
}

fn vendor_profile_slug(profile: NasVendorProfile) -> &'static str {
    match profile {
        NasVendorProfile::SynologyWriteOnce => "synology_write_once",
        NasVendorProfile::UbiquitiUniFiEnas => "ubiquiti_unifi_enas",
        NasVendorProfile::UbiquitiUniFiUnas => "ubiquiti_unifi_unas",
        NasVendorProfile::TrueNas => "truenas",
        NasVendorProfile::S3ObjectLock => "s3_object_lock",
        NasVendorProfile::GenericSmb => "generic_smb",
        NasVendorProfile::LocalUsbOffline => "local_usb_offline",
        NasVendorProfile::Sftp => "sftp",
    }
}

fn parse_vendor_profile(raw: &str) -> NasVendorProfile {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ubiquiti_unifi_enas" => NasVendorProfile::UbiquitiUniFiEnas,
        "ubiquiti_unifi_unas" => NasVendorProfile::UbiquitiUniFiUnas,
        "truenas" => NasVendorProfile::TrueNas,
        "s3_object_lock" => NasVendorProfile::S3ObjectLock,
        "generic_smb" => NasVendorProfile::GenericSmb,
        "local_usb_offline" => NasVendorProfile::LocalUsbOffline,
        "sftp" => NasVendorProfile::Sftp,
        _ => NasVendorProfile::SynologyWriteOnce,
    }
}

/// Resolves a daemon configuration path to an absolute display string for external invocations
/// such as PostgreSQL `archive_command` (which PostgreSQL executes from `PGDATA`, not the
/// daemon's working directory). Strips Windows `\\?\` verbatim prefixes when canonicalized so
/// rendered `postgresql.conf` snippets stay clean and copy-ready.
pub(super) fn resolve_absolute_config_path_display(path: &std::path::Path) -> String {
    let resolved = if let Ok(canon) = std::fs::canonicalize(path) {
        canon
    } else if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let s = resolved.display().to_string();
    #[cfg(windows)]
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        if let Some(unc) = stripped.strip_prefix("UNC\\") {
            return format!(r"\\{unc}");
        }
        return stripped.to_string();
    }
    s
}
