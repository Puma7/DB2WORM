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
    DEFAULT_TELEGRAM_BOT_TOKEN_ENV, NotificationMessage, Notifier, NotifyConfig, SmtpConfig,
    SmtpTlsMode, TelegramConfig, redact_url_for_log, validate_telegram_chat_id,
};
use db2worm_restore::{
    MsSqlRestoreScriptOptions, build_mssql_best_reachable_from_manifests,
    build_mssql_plan_from_manifests, generate_mssql_restore_script_with_options,
    generate_postgres_restore_script, generate_postgres_restore_script_with_options,
    reconstruct_all_timelines, reconstruct_all_timelines_with_diagnostics,
    select_latest_postgres_manifest,
};
use db2worm_storage::{NasVendorProfile, join_rel, normalize_rel_path, run_worm_probe};
use serde::{Deserialize, Serialize};

use crate::benchmark::{
    BenchmarkProfileSpec, BenchmarkSampleSource, CompressionBenchmarkRecord,
    CompressionBenchmarkRequest, CompressionBenchmarkStore, DEFAULT_PROJECTED_DB_GB,
    MAX_WEB_BENCHMARK_THREADS, MAX_WEB_SAMPLE_MIB, default_benchmark_profiles, format_spec_label,
    run_compression_benchmark, validate_benchmark_request,
};
use crate::config::{
    DaemonConfig, DatabaseTargetConfig, LZLAB_SELFTEST_CACHE_FILE, OperatingMode, RemoteVerifyMode,
    SmbTransportEncryption, Theme, UpdateChannel, extract_tailscale_ip_from_storage,
    is_loopback_bind, resolve_lzlab_archiver,
};
use crate::discovery::{DetectedDbServer, LocalDiscoveryReport, discover_local_db_servers};
use crate::doctor::{
    CheckStatus, DoctorCheck, DoctorRunOptions, run_doctor, run_doctor_with_options,
};
use crate::executor::{
    ActionRunSummary, JobExecutionOptions, RestoreTestTargetKind, describe_restore_test_target,
    execute_named_backup_job_with_options, execute_scheduled_action_with_job_options,
    format_restore_test_target_label, promote_standby_mirror_task, save_observed_worm_level,
};
use crate::jobs::{
    ArchiveFormat, BackupJobConfig, BrokenChainBehavior, CompressionOptions, CompressionPriority,
    ConfigWormLockProjection, CustomScriptsConfig, DatabaseSelectionMode, DbmsConnectionConfig,
    JobNotificationConfig, JobOptionsConfig, JobScheduleConfig, RestoreMirrorMode,
    RestoreMirrorTaskConfig, ServerRole, SqlServerCompressionMode,
    estimate_daemon_worm_locked_space, format_worm_locked_space_summary, next_job_action_after,
    parse_and_validate_7z_switches, slugify_id, validate_db_password_env_name,
};
use crate::pipeline::{
    PipelineError, UPLOAD_AB_BENCHMARK_DEFAULT_MIB, UploadAbBenchmarkReport, UploadBenchmarkStore,
    check_network_gate, open_configured_storage, open_configured_storage_with_s3_override,
    parse_smb_transport_encryption_strict, run_storage_ab_upload_benchmark_with_options,
    upload_worm_test_file,
};
use crate::scheduler::{
    CutoverPreconditions, CutoverStateMachine, ScheduledAction, next_due_action_after,
};
use crate::secrets::{
    SecretVault, delete_secret, resolve_secret, save_secret, validate_secret_key, vault_file_path,
};
use crate::service::{render_systemd_unit, render_windows_service_commands};
use crate::standby::{
    DisasterRestoreRequest, HostHealthSnapshot, SCRIPTS_DIR_ENV, StandbyRestorePlan,
    StandbyStateStore, build_standby_restore_plan, collect_host_health_snapshot,
    configured_scripts_dir, validate_script_path_in_root,
};
use crate::status::{compute_next_runs, load_watcher_status_snapshot};
use crate::updater::{apply_verified_update, check_for_updates, detect_platform_install_mode};
use crate::{CancelJobOutcome, JobCoordinator};

const SESSION_COOKIE_NAME: &str = "db2worm_session";
const THEME_COOKIE_NAME: &str = "db2worm_theme";
const LANG_COOKIE_NAME: &str = "db2worm_lang";
const MAX_ACTIVE_SESSIONS: usize = 64;
const SESSION_TOKEN_TTL: Duration = Duration::from_secs(24 * 3600);
const LOGIN_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(300);
const LOGIN_RATE_LIMIT_MAX_FAILURES: usize = 10;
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
const APP_CSS: &str = include_str!("../templates/app.css");
const APP_JS: &str = include_str!("../templates/app.js");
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

/// Offloads blocking `DaemonConfig::save` (`sync_all()`) off Tokio async worker threads (#104).
async fn save_config_async(
    cfg: DaemonConfig,
    path: PathBuf,
) -> Result<(), crate::config::ConfigError> {
    tokio::task::spawn_blocking(move || cfg.save(&path))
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
    /// Per-client-IP cooldown timestamps throttling `auth.rate_limited` audit inserts (#57).
    rate_limit_audit_last: Mutex<HashMap<String, Instant>>,
    /// Cooldown timestamp so repeated brute-force login failures emit at most one external alert per window.
    last_auth_alert_at: Mutex<Option<Instant>>,
    /// Active delayed WORM probe target keys to prevent duplicate grace-period tasks (#126).
    active_worm_probes: Arc<Mutex<HashSet<String>>>,
    /// Short-lived (20s) cache for `collect_host_health_snapshot` (`sysinfo::Disks` + IP probe, #104).
    host_health_cache: Mutex<Option<(Instant, String, HostHealthSnapshot)>>,
    /// Stamp-validated cache for `CatalogStore::database_summaries()` so `/` and `/restore` do not
    /// re-deserialize every active `manifest_json` on every page load.
    summaries_cache: Mutex<Option<SummariesCacheSlot>>,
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
            rate_limit_audit_last: Mutex::new(HashMap::new()),
            last_auth_alert_at: Mutex::new(None),
            active_worm_probes: Arc::new(Mutex::new(HashSet::new())),
            host_health_cache: Mutex::new(None),
            summaries_cache: Mutex::new(None),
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

    fn cached_database_summaries(&self, cat: &CatalogStore) -> Vec<DatabaseSummary> {
        let stamp = cat.active_catalog_stamp_with_worm().unwrap_or((0, 0, 0, 0));
        if let Ok(guard) = self.summaries_cache.lock()
            && let Some((captured_at, cached_stamp, summaries)) = guard.as_ref()
            && *cached_stamp == stamp
            && captured_at.elapsed() < SUMMARIES_CACHE_TTL
        {
            return summaries.clone();
        }
        let fresh = cat.database_summaries().unwrap_or_default();
        if let Ok(mut guard) = self.summaries_cache.lock() {
            *guard = Some((Instant::now(), stamp, fresh.clone()));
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

/// Dispatches a throttled external security alert (Webhook / Telegram / SMTP) when repeated
/// failed login or API token attempts hit the brute-force threshold (at most once per 5 minutes).
fn maybe_dispatch_auth_brute_force_alert(state: &AppState, channel: &'static str, failures: usize) {
    if failures < LOGIN_RATE_LIMIT_MAX_FAILURES || !state.try_claim_auth_alert_slot() {
        return;
    }
    let op_id = OperationId::new();
    let cfg = state.config_arc();
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "auth.brute_force_alert",
            "E_AUTH_BRUTE_FORCE",
            format!(
                "Triggered security alert after {failures} failed {channel} auth attempts within 5 minutes"
            ),
        ));
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let cfg_for_hydrate = Arc::clone(&cfg);
            let Ok(notify_cfg) = tokio::task::spawn_blocking(move || {
                crate::executor::hydrated_notify_config(&cfg_for_hydrate)
            })
            .await
            else {
                return;
            };
            let Ok(notifier) = Notifier::new(notify_cfg) else {
                return;
            };
            if !notifier.has_alert_channels() {
                return;
            }
            let _ = notifier
                .dispatch_report(&NotificationMessage {
                    operation_id: op_id,
                    severity: "CRITICAL".to_string(),
                    title: format!(
                        "DB2WORM Security Alert: repeated failed logins on '{}'",
                        cfg.server.server_name
                    ),
                    body: format!(
                        "Rate limit tripped after {failures} failed {channel} authentication attempts within 5 minutes on bind '{}'. Check audit logs (op={op_id}) and verify Tailscale ACLs / admin token.",
                        cfg.bind_addr
                    ),
                })
                .await;
        });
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = raw.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k == cookie_name
            {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    extract_cookie_value(headers, SESSION_COOKIE_NAME)
}

fn append_ui_pref_cookies(resp: &mut Response, locale: Option<Locale>, theme: Option<Theme>) {
    if let Some(t) = theme {
        let val = format!(
            "{THEME_COOKIE_NAME}={}; Path=/; SameSite=Lax; Max-Age=31536000",
            t.as_str()
        );
        if let Ok(hv) = HeaderValue::from_str(&val) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    if let Some(l) = locale {
        let val = format!(
            "{LANG_COOKIE_NAME}={}; Path=/; SameSite=Lax; Max-Age=31536000",
            l.code()
        );
        if let Ok(hv) = HeaderValue::from_str(&val) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
}

fn request_is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(',')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        })
}

fn canonical_ip_key(ip: IpAddr) -> String {
    ip.to_canonical().to_string()
}

/// Derives a bounded rate-limit bucket key per client IP (`ConnectInfo<SocketAddr>`).
/// Only trusts `X-Forwarded-For` (rightmost valid IP) or `X-Real-IP` when the immediate peer
/// (or bind address when `ConnectInfo` is absent in unit tests) is loopback behind a trusted
/// local reverse proxy such as `tailscale serve` (#57).
fn extract_client_rate_limit_key(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> String {
    let trust_forwarded = is_loopback_bind(&state.config_arc().bind_addr)
        && peer_ip.is_none_or(|ip| ip.is_loopback());
    if trust_forwarded {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(ip) = xff
                .split(',')
                .rev()
                .find_map(|part| part.trim().parse::<IpAddr>().ok())
        {
            return canonical_ip_key(ip);
        }
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return canonical_ip_key(real_ip);
        }
    }
    peer_ip
        .map(canonical_ip_key)
        .unwrap_or_else(|| "local".to_string())
}

fn verify_admin_token(state: &AppState, headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    verify_admin_token_with_peer(state, headers, None)
}

fn verify_admin_token_with_peer(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> Result<(), (StatusCode, String)> {
    let Some(expected) = state.admin_token.as_deref() else {
        return Ok(());
    };
    if extract_session_cookie(headers).is_some_and(|tok| state.is_valid_session_token(&tok)) {
        return Ok(());
    }
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer ").map(str::trim))
        .or_else(|| {
            headers
                .get("x-db2worm-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        });
    if let Some(tok) = supplied {
        let client_key = extract_client_rate_limit_key(state, headers, peer_ip);
        // Enforce per-client-IP rate limit BEFORE comparing the token so attackers cannot
        // brute-force at wire speed after tripping the lockout threshold (#57).
        if state.is_login_rate_limited(&client_key) {
            if state.should_record_rate_limit_audit(&client_key)
                && let Ok(cat) = state.catalog.lock()
            {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    OperationId::new(),
                    "auth.rate_limited",
                    "E_RATE_LIMITED",
                    format!(
                        "API token authentication blocked by brute-force rate limit (client={client_key})"
                    ),
                ));
            }
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Too many failed authentication attempts. Please wait 5 minutes.".to_string(),
            ));
        }
        if constant_time_eq(tok.as_bytes(), expected.as_bytes()) {
            state.clear_login_failures(&client_key);
            return Ok(());
        }
        let failures = state.record_login_failure(&client_key);
        if let Ok(cat) = state.catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "auth.token_rejected",
                "E_UNAUTHORIZED",
                format!("Rejected invalid API Bearer/X-DB2WORM-Token header (client={client_key})"),
            ));
        }
        maybe_dispatch_auth_brute_force_alert(state, "API token", failures);
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "Unauthorized: valid DB2WORM_ADMIN_TOKEN required (#47, #91)".to_string(),
    ))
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
    if cfg.jobs.iter().any(|j| j.enabled) {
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
                format!(
                    "{}: {}",
                    r.label,
                    r.next_run_utc.format("%Y-%m-%d %H:%M UTC")
                )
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
        next_due_action_after(&cfg.schedule, cfg.mode, act, now_utc).map_or_else(
            || if locale == Locale::De { "aus" } else { "off" }.to_string(),
            |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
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

fn render_login_html(
    error_msg: Option<&str>,
    locale: Locale,
    theme: Theme,
    next_path: &str,
) -> String {
    let is_dark = theme == Theme::Dark;
    let is_de = locale == Locale::De;
    let escaped_next = html_escape(&sanitize_login_next_path(Some(next_path)));
    let (bg, card_bg, border, text, muted, input_bg, input_border, err_bg, err_fg, err_border) =
        if is_dark {
            (
                "#0f172a", "#1e293b", "#334155", "#f1f5f9", "#94a3b8", "#0f172a", "#475569",
                "#450a0a", "#fecaca", "#7f1d1d",
            )
        } else {
            (
                "#f8fafc", "#ffffff", "#e2e8f0", "#0f172a", "#475569", "#ffffff", "#cbd5e1",
                "#fef2f2", "#b91c1c", "#fecaca",
            )
        };
    let err_block = error_msg.map_or_else(String::new, |msg| {
        let escaped = html_escape(msg);
        format!(
            r#"<div style="background:{err_bg};color:{err_fg};border:1px solid {err_border};padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13px;">{escaped}</div>"#
        )
    });
    let (title, subtitle, label, btn) = if is_de {
        (
            "DB2WORM Admin-Anmeldung",
            "Gib das konfigurierte Admin-Token ein (<code>DB2WORM_ADMIN_TOKEN</code> oder <code>db2wormd auth set</code>), um die Oberfläche freizuschalten.",
            "Admin-Token",
            "Anmelden",
        )
    } else {
        (
            "DB2WORM Admin Login",
            "Enter the configured admin token (<code>DB2WORM_ADMIN_TOKEN</code> or <code>db2wormd auth set</code>) to unlock the Web UI.",
            "Admin Token",
            "Sign In",
        )
    };
    let lang = locale.code();
    let theme_str = theme.as_str();
    format!(
        r#"<!DOCTYPE html>
<html lang="{lang}" data-theme="{theme_str}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="{theme_str}" />
  <title>DB2WORM — {title}</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:{bg};color:{text};display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px;">
  <main style="background:{card_bg};border:1px solid {border};border-radius:12px;padding:28px;max-width:420px;width:100%;box-shadow:0 4px 20px rgba(15,23,42,.12);">
    <h1 style="margin:0 0 6px;font-size:20px;">{title}</h1>
    <p style="margin:0 0 18px;font-size:13px;color:{muted};">{subtitle}</p>
    {err_block}
    <form method="post" action="/login">
      <input type="hidden" name="next" value="{escaped_next}" />
      <label for="token" style="display:block;font-size:13px;font-weight:600;margin-bottom:6px;">{label}</label>
      <input id="token" name="token" type="password" autocomplete="current-password" required style="width:100%;box-sizing:border-box;padding:10px 12px;background:{input_bg};color:{text};border:1px solid {input_border};border-radius:8px;font-size:14px;margin-bottom:14px;" />
      <button type="submit" style="width:100%;padding:10px 14px;background:#0f766e;color:#ffffff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;">{btn}</button>
    </form>
  </main>
</body>
</html>"#
    )
}

async fn login_page_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> Response {
    let next_path = sanitize_login_next_path(params.next.as_deref());
    if state.admin_token.is_none() {
        return Redirect::to(&next_path).into_response();
    }
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    Html(render_login_html(None, locale, theme, &next_path)).into_response()
}

async fn login_submit_handler(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    // Enforce same-origin headers BEFORE rate-limit tracking so cross-site POSTs cannot
    // lock out legitimate operators or trigger false brute-force alert storms.
    if let Err(err) = verify_same_origin_headers(&state, &headers) {
        return err.into_response();
    }
    let next_path = sanitize_login_next_path(extract_urlencoded_field(&body, "next").as_deref());
    let Some(expected) = state.admin_token.as_deref() else {
        return Redirect::to(&next_path).into_response();
    };
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, None);
    let peer_ip = peer.map(|axum::Extension(ci)| ci.0.ip());
    let client_key = extract_client_rate_limit_key(&state, &headers, peer_ip);
    // Enforce per-client-IP rate limit BEFORE comparing the token (#57).
    if state.is_login_rate_limited(&client_key) {
        if state.should_record_rate_limit_audit(&client_key)
            && let Ok(cat) = state.catalog.lock()
        {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "auth.rate_limited",
                "E_RATE_LIMITED",
                format!("Web UI login blocked by brute-force rate limit (client={client_key})"),
            ));
        }
        let msg = if locale == Locale::De {
            "Zu viele fehlgeschlagene Anmeldeversuche. Bitte 5 Minuten warten."
        } else {
            "Too many failed login attempts. Please wait 5 minutes and try again."
        };
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(render_login_html(Some(msg), locale, theme, &next_path)),
        )
            .into_response();
    }
    let supplied = extract_urlencoded_field(&body, "token").unwrap_or_default();
    if !constant_time_eq(supplied.trim().as_bytes(), expected.as_bytes()) {
        let failures = state.record_login_failure(&client_key);
        if let Ok(cat) = state.catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "auth.login_failed",
                "E_UNAUTHORIZED",
                format!("Rejected invalid Web UI admin login attempt (client={client_key})"),
            ));
        }
        maybe_dispatch_auth_brute_force_alert(&state, "Web UI login", failures);
        let msg = if locale == Locale::De {
            "Ungültiges Admin-Token."
        } else {
            "Invalid admin token."
        };
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_html(Some(msg), locale, theme, &next_path)),
        )
            .into_response();
    }
    state.clear_login_failures(&client_key);
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::success(
            OperationId::new(),
            "auth.login",
            "Admin Web UI session authenticated",
        ));
    }
    let session = state.issue_session_token();
    let secure_attr = if request_is_https(&headers) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure_attr}",
        SESSION_TOKEN_TTL.as_secs()
    );
    let mut resp = Redirect::to(&next_path).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn logout_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_same_origin_headers(&state, &headers) {
        return err.into_response();
    }
    let supplied_csrf = headers
        .get("x-db2worm-csrf")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            form_csrf
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if !supplied_csrf
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes()))
    {
        return (
            StatusCode::FORBIDDEN,
            "CSRF validation failed on logout: missing or invalid csrf_token (#119)".to_string(),
        )
            .into_response();
    }
    if let Some(tok) = extract_session_cookie(&headers) {
        state.revoke_session_token(&tok);
    }
    let mut resp = Redirect::to("/login").into_response();
    let clear_cookie = if request_is_https(&headers) {
        "db2worm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure"
    } else {
        "db2worm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
    };
    resp.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_static(clear_cookie));
    resp
}

async fn security_and_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let query_lang = if req.method() == axum::http::Method::GET {
        req.uri()
            .query()
            .and_then(|q| extract_urlencoded_field(q, "lang"))
            .filter(|v| v.eq_ignore_ascii_case("en") || v.eq_ignore_ascii_case("de"))
            .map(|v| Locale::parse_or_default(&v))
    } else {
        None
    };
    let query_theme = if req.method() == axum::http::Method::GET {
        req.uri()
            .query()
            .and_then(|q| extract_urlencoded_field(q, "theme"))
            .filter(|v| v.eq_ignore_ascii_case("dark") || v.eq_ignore_ascii_case("light"))
            .map(|v| Theme::parse_or_default(&v))
    } else {
        None
    };
    let is_static_asset = {
        let p = req.uri().path();
        p == "/assets/app.css" || p == "/assets/app.js"
    };
    let is_public = {
        let p = req.uri().path();
        p == "/health" || p == "/login" || p == "/logout" || is_static_asset
    };
    let mut resp = if !is_public && state.admin_token.is_some() {
        let peer_ip = req
            .extensions()
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        if let Err((status, msg)) = verify_admin_token_with_peer(&state, req.headers(), peer_ip) {
            let p = req.uri().path();
            let wants_html = req
                .headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/html"))
                && !p.starts_with("/api/")
                && !p.starts_with("/export/")
                && !p.starts_with("/jobs/");
            if wants_html && req.method() == axum::http::Method::GET {
                let cfg_snap = state.config_arc();
                let (locale, theme) = resolve_ui_prefs(&cfg_snap, req.headers(), None);
                let next_path =
                    sanitize_login_next_path(req.uri().path_and_query().map(|pq| pq.as_str()));
                (
                    status,
                    Html(render_login_html(None, locale, theme, &next_path)),
                )
                    .into_response()
            } else {
                (status, msg).into_response()
            }
        } else {
            next.run(req).await
        }
    } else {
        next.run(req).await
    };

    if query_lang.is_some() || query_theme.is_some() {
        append_ui_pref_cookies(&mut resp, query_lang, query_theme);
    }

    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    if !is_static_asset {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    resp
}

fn verify_same_origin_headers(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    let sec_fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if let Some(site) = sec_fetch_site
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Cross-site mutating request blocked (Sec-Fetch-Site: {site}, #47)"),
        ));
    }

    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && !origin.is_empty()
        && let Some(host) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    {
        // Privacy modes (e.g. Microsoft Edge Tracking Prevention) or `no-referrer` contexts can
        // send `Origin: null` on same-origin mutating requests while still attaching the browser-
        // protected forbidden header `Sec-Fetch-Site: same-origin` (sandboxed iframes and cross-
        // site pages send `Sec-Fetch-Site: cross-site`). Allow `null` ONLY with explicit
        // `Sec-Fetch-Site: same-origin`; the 256-bit CSRF token check still applies unconditionally.
        if origin.eq_ignore_ascii_case("null")
            && sec_fetch_site.is_some_and(|s| s.eq_ignore_ascii_case("same-origin"))
        {
            return Ok(());
        }
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap_or(origin)
            .trim_end_matches('/');
        let matches_host = origin_host.eq_ignore_ascii_case(host);
        // When `db2wormd` is bound to loopback behind a trusted local reverse proxy such as
        // `tailscale serve --bg 8742`, the proxy may rewrite `Host` to `127.0.0.1:8742` while
        // forwarding the public Tailnet hostname in `X-Forwarded-Host`.
        let matches_forwarded_host = !matches_host
            && is_loopback_bind(&state.config_snapshot().bind_addr)
            && headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|raw| raw.split(',').next())
                .map(str::trim)
                .is_some_and(|fwd| origin_host.eq_ignore_ascii_case(fwd));
        if !matches_host && !matches_forwarded_host {
            return Err((
                StatusCode::FORBIDDEN,
                format!("Cross-origin mutating request blocked (Origin: {origin}, #47)"),
            ));
        }
    }
    Ok(())
}

fn verify_mutating_request(
    state: &AppState,
    headers: &HeaderMap,
    form_csrf: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    verify_admin_token(state, headers)?;
    verify_same_origin_headers(state, headers)?;

    let supplied_csrf = headers
        .get("x-db2worm-csrf")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| form_csrf.map(str::trim).filter(|s| !s.is_empty()));

    if supplied_csrf
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes()))
    {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "CSRF validation failed: missing or invalid csrf_token (#47)".to_string(),
        ))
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
    pub stop_at: Option<String>,
    pub edit: Option<String>,
    pub new: Option<String>,
    pub flash_id: Option<String>,
    pub next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SettingsForm {
    pub csrf_token: Option<String>,
    pub locale: String,
    pub theme: String,
    pub mode: String,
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
    pub lzlab_enabled_beta_present: Option<String>,
    pub lzlab_enabled_beta: Option<String>,
    pub lzlab_binary_path: Option<String>,
    pub lzlab_expected_sha256: Option<String>,
    pub lzlab_max_memory_mib: Option<String>,
    pub lzlab_audit_threads: Option<String>,
    pub network_profile: Option<String>,
    pub tailscale_target_ip: Option<String>,
    pub vendor_profile: Option<String>,
    pub storage_type: Option<String>,
    pub smb_unc: Option<String>,
    pub smb_username: Option<String>,
    pub smb_transport_encryption: Option<String>,
    pub smb_adaptive_large_mtu_present: Option<String>,
    pub smb_adaptive_large_mtu: Option<String>,
    pub smb_parallel_streams: Option<String>,
    pub remote_verify_mode: Option<String>,
    pub local_path: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_object_lock_mode: Option<String>,
    pub subdir: Option<String>,
    pub webhook_url: Option<String>,
    pub webhook_urls: Option<String>,
    pub telegram_chat_id: Option<String>,
    pub dead_man_switch_url: Option<String>,
    pub update_channel: Option<String>,
    pub confirm_worm_locked_space: Option<String>,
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
    pub s3_access_key_once: Option<String>,
    pub s3_secret_key_once: Option<String>,
    pub subdir: Option<String>,
}

#[derive(Debug, Serialize)]
struct StorageTestResponse {
    ok: bool,
    summary: String,
    warnings: Vec<String>,
    elapsed_ms: u64,
    operation_id: String,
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
    checkdb_hour_input: String,
    checkdb_hour_label: String,
    last_sync_label: String,
    covered_until_label: String,
    last_checkdb_badge_class: String,
    last_checkdb_label: String,
    last_error: String,
    can_promote: bool,
}

struct UiChrome {
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
}

impl UiChrome {
    fn build(locale: Locale, theme: Theme, mode: OperatingMode) -> Self {
        let alt_theme = match theme {
            Theme::Light => "dark",
            Theme::Dark => "light",
        };
        let (theme_toggle, nav_overview, nav_jobs, nav_restore, nav_history, nav_settings) =
            match locale {
                Locale::En => (
                    if theme == Theme::Light {
                        "Dark Mode"
                    } else {
                        "Light Mode"
                    },
                    "Servers & Overview",
                    "Backup Jobs",
                    "Restore & Mirror",
                    "History",
                    "Settings",
                ),
                Locale::De => (
                    if theme == Theme::Light {
                        "Dunkel"
                    } else {
                        "Hell"
                    },
                    "Server & Übersicht",
                    "Backup-Jobs",
                    "Restore & Mirror",
                    "Verlauf",
                    "Einstellungen",
                ),
            };
        let mode_label = match mode {
            OperatingMode::Test => "TEST",
            OperatingMode::Production => "PRODUCTION",
        };
        Self {
            lang: locale.code().to_string(),
            theme: theme.as_str().to_string(),
            alt_theme: alt_theme.to_string(),
            theme_toggle_label: theme_toggle.to_string(),
            mode_label: mode_label.to_string(),
            nav_overview: nav_overview.to_string(),
            nav_jobs: nav_jobs.to_string(),
            nav_restore: nav_restore.to_string(),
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
    latest_full: String,
    latest_diff: String,
    latest_log: String,
    recoverable_until: String,
    worm_label: String,
    worm_badge_class: String,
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
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    kpi_recoverable: String,
    kpi_databases: String,
    kpi_storage: String,
    kpi_restore_test: String,
    latest_recoverable: String,
    storage_usage_pct: u8,
    days_remaining: String,
    worm_lock_summary: String,
    worm_lock_warn: bool,
    worm_lock_over_quota: bool,
    last_restore_test: String,
    heading_databases: String,
    empty_databases: String,
    heading_nas_guidance: String,
    nas_guidance: String,
    zero_db_warning: String,
    next_runs_summary: String,
    next_restore_test_summary: String,
    databases: Vec<DbRowView>,
    host: HostHealthSnapshot,
    connections: Vec<DbmsConnectionView>,
    jobs: Vec<BackupJobSummaryView>,
    server_role: String,
    is_hotspare: bool,
    is_first_run: bool,
    hotspare_task_count: usize,
    hotspare_synced_count: usize,
    hotspare_last_sync: String,
    hotspare_last_checkdb: String,
    hotspare_checkdb_state: String,
    watcher_present: bool,
    watcher_healthy: bool,
    watcher_checked_at: String,
    watcher_manifests_total: usize,
    watcher_problems_count: usize,
    watcher_degraded_sidecars: usize,
    watcher_summary_detail: String,
    csrf_token: String,
    auth_active: bool,
}

struct BenchmarkResultRowView {
    format_value: String,
    level: u8,
    lzlab_profile: String,
    lzlab_codec: String,
    parity_k: String,
    sidecar_mib: String,
    is_beta: bool,
    label: String,
    ratio_pct: String,
    savings_pct: String,
    throughput: String,
    projected_archive_gb: String,
    projected_minutes: String,
    is_recommended: bool,
    exceeds_timeout: bool,
    is_chosen: bool,
}

struct BenchmarkRecordView {
    id: String,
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
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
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
    connections: Vec<DbmsConnectionView>,
    editing: JobEditorView,
    show_editor: bool,
    smtp_configured: bool,
    archive_pw_set: bool,
    lzlab_enabled_beta: bool,
    benchmark_history: Vec<BenchmarkRecordView>,
    default_projected_db_gb: u64,
    auto_threads: u8,
    cfg_mode: String,
    cfg_quota_gb: u64,
    cfg_free_quota_gb: u64,
    cfg_worm_lock_days: u32,
    worm_lock_summary: String,
    worm_lock_warn: bool,
    worm_lock_over_quota: bool,
    worm_confirm_required: bool,
}

struct PlanStepView {
    kind: String,
    finished_utc: String,
    archive: String,
    codec_badge: String,
}

struct RestoreDbOption {
    name: String,
    engine: String,
    backup_count: usize,
    recoverable_until: String,
    selected: bool,
}

struct RecoveryPointOption {
    timestamp_rfc3339: String,
    timestamp_url_encoded: String,
    display_label: String,
    short_time: String,
    kind: String,
    kind_class: String,
    selected: bool,
}

struct JobOptionView {
    id: String,
    name: String,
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
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    heading_restore: String,
    btn_calculate: String,
    heading_chain: String,
    selected_db_url: String,
    selected_engine: String,
    stop_at: String,
    has_custom_stop_at: bool,
    default_worm_subdir: String,
    covered_until: String,
    plan_error: String,
    plan_steps: Vec<PlanStepView>,
    sql_preview: String,
    available_databases: Vec<RestoreDbOption>,
    recovery_points: Vec<RecoveryPointOption>,
    timeline_points: Vec<RecoveryPointOption>,
    earliest_utc: String,
    latest_utc: String,
    is_postgres: bool,
    has_backups: bool,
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
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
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
    csrf_token: String,
    auth_active: bool,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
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
    cfg_timezone: String,
    cfg_timezone_is_preset: bool,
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
    cfg_lzlab_enabled_beta: bool,
    cfg_lzlab_binary_path: String,
    cfg_lzlab_expected_sha256: String,
    cfg_lzlab_max_memory_mib: String,
    cfg_lzlab_audit_threads: String,
    lzlab_selftest_ok: bool,
    lzlab_selftest_summary: String,
    cfg_network_profile: String,
    cfg_tailscale_target_ip: String,
    cfg_vendor_profile: String,
    cfg_smb_unc: String,
    cfg_smb_username: String,
    cfg_smb_transport_encryption: String,
    cfg_smb_adaptive_large_mtu: bool,
    cfg_smb_parallel_streams: u8,
    cfg_remote_verify_mode: String,
    cfg_local_path: String,
    cfg_s3_endpoint: String,
    cfg_s3_region: String,
    cfg_s3_bucket: String,
    cfg_s3_object_lock_mode: String,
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
            "/api/benchmark/compression/choose",
            post(benchmark_choose_handler),
        )
        .route("/restore", get(restore_handler))
        .route("/restore/tasks/save", post(save_restore_task_handler))
        .route("/restore/tasks/toggle", post(toggle_restore_task_handler))
        .route("/restore/tasks/delete", post(delete_restore_task_handler))
        .route("/restore/tasks/run", post(run_restore_task_handler))
        .route("/restore/tasks/verify", post(verify_restore_task_handler))
        .route("/restore/tasks/promote", post(promote_restore_task_handler))
        .route(
            "/api/restore/tasks/preview",
            post(preview_restore_task_handler),
        )
        .route("/history", get(history_handler))
        .route("/settings", get(settings_handler))
        .route("/settings/save", post(save_settings_handler))
        .route("/settings/updates/save", post(save_update_settings_handler))
        .route("/settings/server/save", post(save_server_and_smtp_handler))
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
        .route("/api/updates/check", post(check_updates_handler))
        .route("/api/updates/apply", post(apply_update_handler))
        .route("/api/lzlab/test", post(test_lzlab_handler))
        .route("/api/storage/test", post(test_storage_connection_handler))
        .route(
            "/api/storage/benchmark-upload",
            post(benchmark_storage_upload_handler),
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
        .route("/api/databases/discover", post(discover_databases_handler))
        .route("/api/worm/estimate", post(worm_estimate_api_handler))
        .route("/actions/backup-now", post(backup_now_action_handler))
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

async fn health_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let now = Utc::now();
    let last_tick = state.coordinator.last_tick_utc();
    let last_tick_age_secs = last_tick.map(|t| now.signed_duration_since(t).num_seconds().max(0));
    let body = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "running_jobs": state.coordinator.running_jobs_count(),
        "last_scheduler_tick_utc": last_tick.map(|t| t.to_rfc3339()),
        "last_scheduler_tick_age_secs": last_tick_age_secs,
    })
    .to_string();
    ([(header::CONTENT_TYPE, "application/json")], body)
}

async fn job_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let st_bg = Arc::clone(&state);
    let id_bg = id.clone();
    let status =
        tokio::task::spawn_blocking(move || st_bg.coordinator.job_status_with_live_stats(&id_bg))
            .await
            .ok()
            .flatten();
    match status {
        Some(status) => {
            let body = serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string());
            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        None => (StatusCode::NOT_FOUND, format!("Unknown job id '{id}'")).into_response(),
    }
}

async fn list_jobs_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let st_bg = Arc::clone(&state);
    let snap = tokio::task::spawn_blocking(move || st_bg.coordinator.list_jobs_snapshot(30))
        .await
        .unwrap_or(crate::LiveJobsSnapshot {
            jobs: Vec::new(),
            running_count: 0,
            queued_count: 0,
        });
    let body = serde_json::json!({
        "ok": true,
        "running_count": snap.running_count,
        "queued_count": snap.queued_count,
        "server_now_utc": Utc::now().to_rfc3339(),
        "jobs": snap.jobs,
    })
    .to_string();
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct CancelJobRequest {
    csrf_token: Option<String>,
}

async fn cancel_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<CancelJobRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    match state.coordinator.cancel_job(&id, &state.catalog) {
        CancelJobOutcome::CancelledImmediately => Json(serde_json::json!({
            "ok": true,
            "state": "cancelled",
            "operation_id": op_id.to_string(),
            "message": format!("Queued job '{id}' cancelled immediately. (operation_id={op_id})")
        }))
        .into_response(),
        CancelJobOutcome::CancellationRequested => Json(serde_json::json!({
            "ok": true,
            "state": "cancelling",
            "operation_id": op_id.to_string(),
            "message": format!("Cancellation requested for '{id}'. Active process will stop and temporary FULL/DIFF staging files will be cleaned up automatically. (operation_id={op_id})")
        }))
        .into_response(),
        CancelJobOutcome::ProtectedActiveLog => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_ACTIVE_LOG",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_PROTECTED_LOG] Cannot abort job '{id}' while an irreplaceable Transaction Log backup is committing to SQL Server. Next step: Wait a few seconds for the log upload to complete so the LSN chain remains intact, then inspect /history. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::ProtectedRegularFull => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_REGULAR_FULL",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_PROTECTED_FULL] Cannot abort job '{id}' because the committed regular SQL Server FULL backup already updated the differential base and must finish publishing to WORM storage. Next step: Wait for publication to complete so subsequent DIFF backups stay restorable, or use COPY_ONLY for cancellable ad-hoc backups. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::ProtectedUploading => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_UPLOADING",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_PROTECTED_UPLOAD] Cannot abort job '{id}' while finalizing atomic WORM upload or cleanup. Next step: Wait for the transfer to finish so no partial WORM file is stranded, then inspect /history?q={id}. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::ProtectedRestoreCommitting => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_RESTORE_COMMITTING",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_POINT_OF_NO_RETURN] Cannot abort restore job '{id}' because it has crossed the Point of No Return (disconnecting target sessions or executing SQL RESTORE / pg_restore / CHECKDB). Next step: Wait for the active database step to complete cleanly so the target database does not stay in RESTORING state, then inspect /history?q={id}. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::AlreadyFinished(st) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "ALREADY_FINISHED",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_ALREADY_FINISHED] Job '{id}' already finished with state '{st}'. Next step: Refresh Live Activity or inspect /history?q={id} for the final outcome. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::NotCancellable => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "NOT_CANCELLABLE",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_NOT_SUPPORTED] Operation '{id}' is an atomic control operation (such as cutover or failover promote) and cannot be cancelled mid-flight. Next step: Wait for the operation to finish and inspect /history?q={id}. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::NotFound => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "code": "NOT_FOUND",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_NOT_FOUND] Unknown background job '{id}'. Next step: Refresh Live Activity to view active operations or search /history for completed runs. (operation_id={op_id})")
            })),
        )
            .into_response(),
    }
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

/// Single Source of Truth live WORM locked-space estimator shared by the Backup Job Editor
/// and Setup Wizard so browser previews always match backend confirmation enforcement 1:1.
async fn worm_estimate_api_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WormEstimateRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let current = state.config_snapshot();
    let locale = req
        .lang
        .as_deref()
        .map(Locale::parse_or_default)
        .unwrap_or_else(|| resolve_ui_prefs(&current, &headers, None).0);
    let mut candidate = current.clone();
    if let Some(q) = req.quota_gb.filter(|&v| v > 0) {
        candidate.storage.quota_gb = q;
    }
    if let Some(d) = req.worm_lock_days {
        candidate.storage.worm_lock_days = d;
    }
    if let Some(sub) = req.subdir {
        candidate.storage.subdir = sub.trim().to_string();
    }
    if let Some(mode_raw) = req.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        candidate.mode = if mode_raw.eq_ignore_ascii_case("production") {
            OperatingMode::Production
        } else {
            OperatingMode::Test
        };
    }

    let selected_dbs: Vec<String> = req
        .selected_databases
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let sel_mode = match req.selection_mode.as_deref() {
        Some("all_non_system") => DatabaseSelectionMode::AllNonSystem,
        _ => DatabaseSelectionMode::Selected,
    };

    if req
        .source
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("wizard"))
    {
        let engine = if req
            .engine
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case("postgresql"))
        {
            DatabaseEngine::PostgreSql
        } else {
            DatabaseEngine::MsSql
        };
        let conn_id = "wizard-primary-db".to_string();
        let port = req
            .port
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u16>().ok());
        let host = req
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1")
            .to_string();
        let instance_name = if engine == DatabaseEngine::MsSql {
            req.instance_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        } else {
            None
        };
        let wiz_conn = DbmsConnectionConfig {
            id: conn_id.clone(),
            name: "Wizard Preview".to_string(),
            engine,
            host,
            port,
            instance_name,
            windows_auth: false,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        candidate
            .connections
            .retain(|c| !c.id.eq_ignore_ascii_case(&conn_id));
        candidate.connections.push(wiz_conn);

        let job_sched = apply_wizard_schedule_preset(
            &mut candidate.schedule,
            engine,
            req.schedule_preset.as_deref().unwrap_or("standard"),
        );
        let wiz_job = BackupJobConfig {
            id: "wizard-backup-job".to_string(),
            name: "Wizard Preview".to_string(),
            enabled: true,
            connection_id: conn_id,
            selection_mode: sel_mode,
            selected_databases: selected_dbs,
            estimated_db_size_gb: req.estimated_db_size_gb.filter(|&v| v > 0),
            schedule: job_sched,
            ..Default::default()
        };
        candidate
            .jobs
            .retain(|j| !j.id.eq_ignore_ascii_case("wizard-backup-job"));
        candidate.jobs.push(wiz_job);
    } else {
        let edit_id = req
            .editing_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(ex) = edit_id {
            candidate.jobs.retain(|j| !j.id.eq_ignore_ascii_case(ex));
        }
        if req.enabled.unwrap_or(true) {
            let mut job = edit_id
                .and_then(|ex| current.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(ex)))
                .cloned()
                .unwrap_or_default();
            job.enabled = true;
            if let Some(cid) = req.connection_id {
                job.connection_id = cid.trim().to_string();
            }
            job.selection_mode = sel_mode;
            job.selected_databases = selected_dbs;
            job.estimated_db_size_gb = req.estimated_db_size_gb.filter(|&v| v > 0);
            if let Some(v) = req.full_interval_hours {
                job.schedule.full_interval_hours = v.max(1);
            }
            if let Some(v) = req.full_hour_utc {
                job.schedule.full_hour_utc = v;
            }
            if let Some(v) = req.full_minute_utc {
                job.schedule.full_minute_utc = v;
            }
            if let Some(raw) = req.first_full_start_iso {
                let trimmed = raw.trim();
                job.schedule.first_full_start_utc = if trimmed.is_empty() {
                    None
                } else {
                    DateTime::parse_from_rfc3339(trimmed)
                        .ok()
                        .map(|dt| dt.with_timezone(&Utc))
                };
            }
            if let Some(v) = req.diff_enabled {
                job.schedule.diff_enabled = v;
            }
            if let Some(v) = req.diff_interval_hours {
                job.schedule.diff_interval_hours = v;
            }
            if let Some(v) = req.diff_start_hour_utc {
                job.schedule.diff_start_hour_utc = v;
            }
            if let Some(v) = req.diff_end_hour_utc {
                job.schedule.diff_end_hour_utc = v;
            }
            if let Some(v) = req.diff_minute_utc {
                job.schedule.diff_minute_utc = v;
            }
            if let Some(v) = req.log_enabled {
                job.schedule.log_enabled = v;
            }
            if let Some(v) = req.log_interval_minutes {
                job.schedule.log_interval_minutes = v;
            }
            if let Some(v) = req.log_offset_minute {
                job.schedule.log_offset_minute = v;
            }
            if let Some(wds) = req.run_weekdays {
                job.schedule.run_weekdays = wds;
            }
            if let Some(dom) = req.days_of_month {
                job.schedule.days_of_month = dom;
            }
            if let Some(fmt) = req.archive_format.as_deref() {
                job.compression.format = match fmt {
                    "zip" => ArchiveFormat::Zip,
                    "none" => ArchiveFormat::None,
                    "lz_lab" | "lzlab" => ArchiveFormat::LzLab,
                    _ => ArchiveFormat::SevenZip,
                };
            }
            if let Some(lvl) = req.compression_level {
                job.compression.level = lvl;
            }
            if let Some(codec_raw) = req.lzlab_codec.as_deref()
                && let Some(codec) = LzLabCodec::parse(codec_raw)
            {
                job.compression.lzlab_codec = codec;
            }
            if let Some(zlvl) = req.lzlab_zstd_level {
                job.compression.lzlab_zstd_level = zlvl;
            }
            if let Some(k) = req.recovery_parity_k {
                job.compression.recovery_parity_k = if k == 0 { None } else { Some(k) };
            }
            candidate.jobs.push(job);
        }
    }

    let st_bg = Arc::clone(&state);
    let proj = tokio::task::spawn_blocking(move || {
        let cat = st_bg.catalog.lock().ok();
        compute_worm_projection_sync(&candidate, None, cat.as_deref())
    })
    .await
    .unwrap_or_else(|_| compute_worm_projection_sync(&current, None, None));

    let e = &proj.estimate;
    Json(WormEstimateResponse {
        ok: true,
        summary: format_worm_locked_space_summary(&proj, locale),
        pct_of_free_quota: e.pct_of_free_quota,
        exceeds_warn_threshold: e.exceeds_warn_threshold,
        exceeds_free_quota: e.exceeds_free_quota,
        estimated_locked_gb: e.estimated_locked_bytes.div_ceil(GIB),
        free_quota_gb: e.free_quota_bytes / GIB,
        quota_gb: e.quota_bytes / GIB,
    })
    .into_response()
}

async fn dashboard_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(locale, theme, cfg.mode);

    let now_utc = Utc::now();
    let since_epoch = (now_utc - chrono::Duration::days(FORECAST_WINDOW_DAYS)).timestamp();
    let st_bg = Arc::clone(&state);
    let cfg_bg = Arc::clone(&cfg);
    // Offload blocking SQLite reads, cached summaries, StandbyStateStore, Vault, & sysinfo off Tokio workers (#104).
    let (
        summaries,
        forecast_samples,
        (_, used_bytes),
        last_test,
        worm_proj,
        host,
        sb_state,
        connections,
        watcher_snap,
    ) = tokio::task::spawn_blocking(move || {
        let benchmarks = CompressionBenchmarkStore::load(&cfg_bg.data_dir).unwrap_or_default();
        let target_scope = (!cfg_bg.storage.target_id.trim().is_empty())
            .then_some(cfg_bg.storage.target_id.trim());
        let (summaries, samples, totals, last_test, worm_proj) =
            if let Ok(cat) = st_bg.catalog.lock() {
                (
                    st_bg.cached_database_summaries(&cat),
                    cat.list_forecast_samples_since(since_epoch)
                        .unwrap_or_default(),
                    cat.active_storage_totals_for_target(target_scope)
                        .unwrap_or((0, 0)),
                    cat.list_restore_tests(1)
                        .unwrap_or_default()
                        .into_iter()
                        .next(),
                    estimate_daemon_worm_locked_space(&cfg_bg, None, Some(&cat), &benchmarks),
                )
            } else {
                (
                    Vec::new(),
                    Vec::new(),
                    (0, 0),
                    None,
                    estimate_daemon_worm_locked_space(&cfg_bg, None, None, &benchmarks),
                )
            };
        let host = st_bg.cached_host_health_snapshot(&cfg_bg);
        let sb_state = StandbyStateStore::load(&cfg_bg.data_dir);
        let connections = build_connection_views(&cfg_bg);
        let watcher_snap = load_watcher_status_snapshot(&cfg_bg);
        (
            summaries,
            samples,
            totals,
            last_test,
            worm_proj,
            host,
            sb_state,
            connections,
            watcher_snap,
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            Vec::new(),
            Vec::new(),
            (0, 0),
            None,
            estimate_daemon_worm_locked_space(&cfg, None, None, &[]),
            state.cached_host_health_snapshot(&cfg),
            StandbyStateStore::default(),
            Vec::new(),
            None,
        )
    });

    let quota_bytes = cfg.storage.quota_gb.saturating_mul(GIB);
    let forecast = compute_storage_forecast_from_samples(
        &forecast_samples,
        used_bytes,
        quota_bytes,
        cfg.storage.retention_days,
        now_utc,
    );

    // Include enabled configured databases that have zero backups yet so dashboard never hides uncovered sources (#9, #65, #103).
    let mut name_counts: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for s in &summaries {
        let eng_key = format!("{:?}", s.engine);
        let db_key = db2worm_core::db_name_key(s.engine, &s.database_name);
        *name_counts.entry((eng_key, db_key)).or_insert(0) += 1;
    }
    let mut summary_by_key: std::collections::BTreeMap<
        (String, String, String),
        db2worm_catalog::DatabaseSummary,
    > = summaries
        .into_iter()
        .map(|s| {
            let key = (
                format!("{:?}", s.engine),
                db2worm_core::db_name_key(s.engine, &s.database_name),
                db2worm_core::source_id_key(s.engine, s.source_id.as_deref().unwrap_or_default()),
            );
            (key, s)
        })
        .collect();
    for configured in cfg.databases.iter().filter(|d| d.enabled) {
        let eng_key = format!("{:?}", configured.engine);
        let db_key = db2worm_core::db_name_key(configured.engine, &configured.name);
        if !summary_by_key
            .keys()
            .any(|(e, n, _)| e == &eng_key && n == &db_key)
        {
            summary_by_key.insert(
                (eng_key, db_key, String::new()),
                db2worm_catalog::DatabaseSummary {
                    database_name: configured.name.clone(),
                    engine: configured.engine,
                    source_id: None,
                    latest_full_utc: None,
                    latest_diff_utc: None,
                    latest_log_utc: None,
                    latest_uploaded_utc: None,
                    recoverable_until_utc: None,
                    backup_count: 0,
                    total_archive_bytes: 0,
                    worm_level: WormProtectionLevel::Standard,
                },
            );
        }
    }
    // Also surface explicitly selected databases from enabled `[[jobs]]` so uncovered job DBs
    // are never hidden from `latest_recoverable` (#40).
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        if job.selection_mode != DatabaseSelectionMode::Selected {
            continue;
        }
        let Some(conn) = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id) && c.enabled)
        else {
            continue;
        };
        let eng_key = format!("{:?}", conn.engine);
        for db_name in &job.selected_databases {
            let trimmed = db_name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let db_key = db2worm_core::db_name_key(conn.engine, trimmed);
            if !summary_by_key
                .keys()
                .any(|(e, n, _)| e == &eng_key && n == &db_key)
            {
                summary_by_key.insert(
                    (eng_key.clone(), db_key, String::new()),
                    db2worm_catalog::DatabaseSummary {
                        database_name: trimmed.to_string(),
                        engine: conn.engine,
                        source_id: None,
                        latest_full_utc: None,
                        latest_diff_utc: None,
                        latest_log_utc: None,
                        latest_uploaded_utc: None,
                        recoverable_until_utc: None,
                        backup_count: 0,
                        total_archive_bytes: 0,
                        worm_level: WormProtectionLevel::Standard,
                    },
                );
            }
        }
    }
    let all_summaries: Vec<_> = summary_by_key.into_values().collect();

    // Report conservative minimum recoverable timestamp across all tracked DBs (never hide an uncovered DB behind max, #9)!
    let latest_recoverable = if all_summaries.is_empty()
        || all_summaries
            .iter()
            .any(|s| s.recoverable_until_utc.is_none())
    {
        "—".to_string()
    } else {
        all_summaries
            .iter()
            .filter_map(|s| s.recoverable_until_utc)
            .min()
            .map_or_else(
                || "—".to_string(),
                |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
            )
    };

    let days_remaining = match (forecast.estimated_days_remaining, locale) {
        (Some(d), Locale::En) => format!("~{d} days left"),
        (Some(d), Locale::De) => format!("~{d} Tage frei"),
        (None, Locale::En) => "calculating".to_string(),
        (None, Locale::De) => "wird berechnet".to_string(),
    };

    let last_restore_test = match last_test {
        Some(t) if t.passed && t.checkdb_passed => format!("OK ({}s)", t.duration_secs),
        Some(t) if !t.checkdb_passed && t.summary.contains("Archive verified") => {
            "ARCHIVE ONLY".to_string()
        }
        Some(_) => "FAILED".to_string(),
        None => "—".to_string(),
    };

    let databases: Vec<DbRowView> = all_summaries
        .into_iter()
        .map(|s| {
            let worm_badge_class = match s.worm_level {
                WormProtectionLevel::Verified | WormProtectionLevel::Configured => "badge-ok",
                WormProtectionLevel::SnapshotProtected => "badge-warn",
                WormProtectionLevel::Standard => "badge-err",
            }
            .to_string();
            let eng_str = format!("{:?}", s.engine);
            let display_name = if name_counts
                .get(&(
                    eng_str.clone(),
                    db2worm_core::db_name_key(s.engine, &s.database_name),
                ))
                .copied()
                .unwrap_or(0)
                > 1
                && let Some(ref sid) = s.source_id
            {
                format!("{} ({sid})", s.database_name)
            } else {
                s.database_name.clone()
            };
            DbRowView {
                name_url: percent_encode_query_value(&s.database_name),
                engine_url: eng_str,
                name: display_name,
                latest_full: fmt_opt_time(s.latest_full_utc),
                latest_diff: fmt_opt_time(s.latest_diff_utc),
                latest_log: fmt_opt_time(s.latest_log_utc),
                recoverable_until: fmt_opt_time(s.recoverable_until_utc),
                worm_label: s.worm_level.label(locale).to_string(),
                worm_badge_class,
            }
        })
        .collect();

    let nas_assessment = cfg.storage.vendor_profile.assess(locale);
    let is_hotspare = cfg.server.role == ServerRole::Hotspare;
    let is_first_run =
        cfg.databases.is_empty() && cfg.jobs.is_empty() && cfg.restore_tasks.is_empty();
    let enabled_restore_tasks = cfg.restore_tasks.iter().filter(|t| t.enabled).count();
    let enabled_task_ids: HashSet<String> = cfg
        .restore_tasks
        .iter()
        .filter(|t| t.enabled)
        .map(|t| t.id.trim().to_ascii_lowercase())
        .collect();
    let hotspare_synced_count = sb_state
        .entries
        .values()
        .filter(|e| {
            enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase())
                && e.last_sync_utc.is_some()
                && e.last_error.is_none()
                && e.last_checkdb_passed != Some(false)
        })
        .count();
    let hotspare_last_sync = fmt_opt_time(
        sb_state
            .entries
            .values()
            .filter(|e| enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase()))
            .filter_map(|e| e.last_sync_utc)
            .max(),
    );
    let latest_checkdb_entry = sb_state
        .entries
        .values()
        .filter(|e| {
            enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase())
                && e.last_checkdb_passed == Some(false)
        })
        .max_by_key(|e| e.last_checkdb_utc)
        .or_else(|| {
            sb_state
                .entries
                .values()
                .filter(|e| {
                    enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase())
                        && e.last_checkdb_utc.is_some()
                })
                .max_by_key(|e| e.last_checkdb_utc)
        });
    let (hotspare_last_checkdb, hotspare_checkdb_state) = match latest_checkdb_entry {
        Some(e) if e.last_checkdb_passed == Some(true) => (
            format!("OK ({})", fmt_opt_time(e.last_checkdb_utc)),
            "ok".to_string(),
        ),
        Some(e) if e.last_checkdb_passed == Some(false) => (
            format!("FAILED ({})", fmt_opt_time(e.last_checkdb_utc)),
            "failed".to_string(),
        ),
        _ => ("—".to_string(), "unknown".to_string()),
    };

    let zero_db_warning = if is_hotspare {
        if enabled_restore_tasks == 0 {
            match locale {
                Locale::En => "Hotspare Server role active, but 0 enabled Warm-Standby tasks are configured yet. Launch the Hotspare Wizard under Setup Wizards.".to_string(),
                Locale::De => "Hotspare-Server-Rolle aktiv, aber noch kein aktiver Warm-Standby-Task konfiguriert. Starte den Hotspare-Assistenten unter Assistenten.".to_string(),
            }
        } else {
            String::new()
        }
    } else if !cfg.databases.iter().any(|d| d.enabled) && !cfg.jobs.iter().any(|j| j.enabled) {
        match locale {
            Locale::En => "WARNING: Zero enabled databases configured (and no enabled backup jobs) — no scheduled backups are running. Add a target under Setup Wizards, Settings, or Backup Jobs.".to_string(),
            Locale::De => "WARNUNG: Keine aktivierten Datenbanken konfiguriert (und keine aktiven Backup-Jobs) — es laufen keine geplanten Backups. Starte den Backup-Assistenten oder füge ein Ziel unter Einstellungen / Backup-Jobs hinzu.".to_string(),
        }
    } else {
        String::new()
    };
    let now_utc = Utc::now();
    let next_runs_summary = format_next_runs_summary(&cfg, now_utc, locale);
    let next_restore_test_summary = if cfg.server.role == ServerRole::Hotspare {
        String::new()
    } else if cfg.jobs.iter().any(|j| j.enabled) {
        let mut earliest: Option<(chrono::DateTime<Utc>, String, RestoreTestTargetKind)> = None;
        for job in cfg.jobs.iter().filter(|j| j.enabled) {
            if let Some(ts) = next_job_action_after(
                &job.schedule,
                cfg.mode,
                ScheduledAction::RestoreTest,
                now_utc,
            ) {
                let target_kind = describe_restore_test_target(&cfg, Some(job));
                if earliest.as_ref().is_none_or(|(prev, _, _)| ts < *prev) {
                    earliest = Some((ts, job.name.clone(), target_kind));
                }
            }
        }
        match earliest {
            Some((ts, job_name, kind)) => format!(
                "{} ({job_name}) → {}",
                ts.format("%Y-%m-%d %H:%M UTC"),
                format_restore_test_target_label(&kind, locale),
            ),
            None => format_restore_test_target_label(&RestoreTestTargetKind::Disabled, locale),
        }
    } else {
        let target_kind = describe_restore_test_target(&cfg, None);
        match next_due_action_after(
            &cfg.schedule,
            cfg.mode,
            ScheduledAction::RestoreTest,
            now_utc,
        ) {
            Some(ts) => format!(
                "{} → {}",
                ts.format("%Y-%m-%d %H:%M UTC"),
                format_restore_test_target_label(&target_kind, locale),
            ),
            None => format_restore_test_target_label(&target_kind, locale),
        }
    };

    let (
        kpi_recoverable,
        kpi_databases,
        kpi_storage,
        kpi_restore_test,
        heading_databases,
        empty_databases,
        heading_nas_guidance,
    ) = match locale {
        Locale::En => (
            "Recoverable Until",
            "Protected Databases",
            "NAS Quota Usage",
            "Last Restore Test",
            "Protected Databases",
            "No backups recorded yet. Run your first backup or reconstruct from NAS.",
            "Storage & WORM Guidance",
        ),
        Locale::De => (
            "Wiederherstellbar bis",
            "Geschützte Datenbanken",
            "NAS-Belegung",
            "Letzter Restore-Test",
            "Geschützte Datenbanken",
            "Noch keine Sicherungen erfasst. Erste Sicherung starten oder vom NAS rekonstruieren.",
            "Speicher- & WORM-Hinweis",
        ),
    };

    let (
        watcher_present,
        watcher_healthy,
        watcher_checked_at,
        watcher_manifests_total,
        watcher_problems_count,
        watcher_degraded_sidecars,
        watcher_summary_detail,
    ) = match watcher_snap {
        Some(ws) => {
            let detail = ws.problems.first().cloned().unwrap_or_else(|| {
                if locale == Locale::De {
                    format!(
                        "{} Manifeste geprüft ({} schreibgeschützt / {} immutable)",
                        ws.manifests_total, ws.worm_readonly_archives, ws.worm_immutable_archives
                    )
                } else {
                    format!(
                        "{} manifests audited ({} read-only / {} immutable)",
                        ws.manifests_total, ws.worm_readonly_archives, ws.worm_immutable_archives
                    )
                }
            });
            (
                true,
                ws.healthy,
                ws.checked_at_utc.format("%Y-%m-%d %H:%M UTC").to_string(),
                ws.manifests_total,
                ws.problems.len(),
                ws.degraded_sidecars,
                detail,
            )
        }
        None => (false, true, String::new(), 0, 0, 0, String::new()),
    };

    let tmpl = DashboardTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/".to_string(),
        page_title: if locale == Locale::De {
            "Übersicht"
        } else {
            "Overview"
        }
        .to_string(),
        kpi_recoverable: kpi_recoverable.to_string(),
        kpi_databases: kpi_databases.to_string(),
        kpi_storage: kpi_storage.to_string(),
        kpi_restore_test: kpi_restore_test.to_string(),
        latest_recoverable,
        storage_usage_pct: forecast.usage_percent,
        days_remaining,
        worm_lock_summary: format_worm_locked_space_summary(&worm_proj, locale),
        worm_lock_warn: worm_proj.estimate.exceeds_warn_threshold,
        worm_lock_over_quota: worm_proj.estimate.exceeds_free_quota,
        last_restore_test,
        heading_databases: heading_databases.to_string(),
        empty_databases: empty_databases.to_string(),
        heading_nas_guidance: heading_nas_guidance.to_string(),
        nas_guidance: nas_assessment.guidance,
        zero_db_warning,
        next_runs_summary,
        next_restore_test_summary,
        databases,
        host,
        connections,
        jobs: build_job_summary_views(&cfg, locale),
        server_role: cfg.server.role.as_str().to_string(),
        is_hotspare,
        is_first_run,
        hotspare_task_count: enabled_restore_tasks,
        hotspare_synced_count,
        hotspare_last_sync,
        hotspare_last_checkdb,
        hotspare_checkdb_state,
        watcher_present,
        watcher_healthy,
        watcher_checked_at,
        watcher_manifests_total,
        watcher_problems_count,
        watcher_degraded_sidecars,
        watcher_summary_detail,
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
    };

    render_template(tmpl)
}

async fn restore_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let (flash_msg, flash_err) = state.take_flash(params.flash_id.as_deref());
    let st = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        render_restore_page(&st, &cfg, &params, locale, theme, flash_msg, flash_err)
    })
    .await
    .unwrap_or_else(|e| Html(format!("Restore render error: {e}")))
}

fn render_restore_page(
    state: &AppState,
    cfg: &DaemonConfig,
    params: &UiParams,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let chrome = UiChrome::build(locale, theme, cfg.mode);

    // Gather all real databases from cached catalog summaries + configured targets.
    let summaries = state
        .catalog
        .lock()
        .map(|c| state.cached_database_summaries(&c))
        .unwrap_or_default();

    let mut db_map: std::collections::BTreeMap<(String, String), RestoreDbOption> =
        std::collections::BTreeMap::new();
    let db_id_key = |engine: DatabaseEngine, name: &str| match engine {
        DatabaseEngine::MsSql => name.to_ascii_lowercase(),
        DatabaseEngine::PostgreSql => name.to_string(),
    };
    for s in summaries {
        let eng = format!("{:?}", s.engine);
        let id_key = db_id_key(s.engine, &s.database_name);
        db_map.insert(
            (eng.clone(), id_key),
            RestoreDbOption {
                name: s.database_name,
                engine: eng,
                backup_count: s.backup_count,
                recoverable_until: fmt_opt_time(s.recoverable_until_utc),
                selected: false,
            },
        );
    }
    for d in &cfg.databases {
        let eng = format!("{:?}", d.engine);
        let id_key = db_id_key(d.engine, &d.name);
        db_map
            .entry((eng.clone(), id_key))
            .or_insert_with(|| RestoreDbOption {
                name: d.name.clone(),
                engine: eng,
                backup_count: 0,
                recoverable_until: "—".to_string(),
                selected: false,
            });
    }

    let mut selected_db = params.db.clone().unwrap_or_default().trim().to_string();
    let requested_engine = params
        .engine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // Auto-select the first database with real backups when visiting /restore without ?db=...
    let mut selected_engine = requested_engine.map(str::to_string);
    if selected_db.is_empty() {
        if let Some(first_with_backups) = db_map.values().find(|d| d.backup_count > 0) {
            selected_db = first_with_backups.name.clone();
            if selected_engine.is_none() {
                selected_engine = Some(first_with_backups.engine.clone());
            }
        } else if let Some(first_any) = db_map.values().next() {
            selected_db = first_any.name.clone();
            if selected_engine.is_none() {
                selected_engine = Some(first_any.engine.clone());
            }
        }
    }
    let opt_matches_db = |engine_str: &str, opt_name: &str, target_name: &str| {
        if engine_str.eq_ignore_ascii_case("PostgreSql") {
            db2worm_core::db_names_match(DatabaseEngine::PostgreSql, opt_name, target_name)
        } else {
            db2worm_core::db_names_match(DatabaseEngine::MsSql, opt_name, target_name)
        }
    };
    if selected_engine.is_none() {
        // When `?db=` omits engine, prefer a colliding entry that actually has backups over an empty one.
        selected_engine = db_map
            .values()
            .find(|d| opt_matches_db(&d.engine, &d.name, &selected_db) && d.backup_count > 0)
            .or_else(|| {
                db_map
                    .values()
                    .find(|d| opt_matches_db(&d.engine, &d.name, &selected_db))
            })
            .map(|d| d.engine.clone());
    }
    let available_databases: Vec<RestoreDbOption> = db_map
        .into_values()
        .map(|mut opt| {
            opt.selected = opt_matches_db(&opt.engine, &opt.name, &selected_db)
                && selected_engine
                    .as_deref()
                    .is_none_or(|e| e.eq_ignore_ascii_case(&opt.engine));
            opt
        })
        .collect();

    let stop_at = params.stop_at.clone().unwrap_or_default();

    let mut plan_error = String::new();
    let mut plan_steps = Vec::new();
    let mut covered_until = String::new();
    let mut sql_preview = String::new();
    let mut recovery_points = Vec::new();
    let mut timeline_points = Vec::new();
    let mut earliest_utc = String::new();
    let mut latest_utc = String::new();
    let mut is_postgres = false;
    let mut has_backups = false;

    if !selected_db.is_empty() {
        let mut rows = state
            .catalog
            .lock()
            .map(|c| {
                c.list_all_active_for_database(&selected_db)
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        if let Some(ref eng) = selected_engine {
            rows.retain(|r| format!("{:?}", r.manifest.engine).eq_ignore_ascii_case(eng));
        }
        has_backups = !rows.is_empty();
        is_postgres = rows
            .first()
            .is_some_and(|r| r.manifest.engine == DatabaseEngine::PostgreSql);

        // Sort in-place (avoiding 2x extra Vec<CatalogBackupRow> + Vec<BackupManifest> clones in RAM).
        rows.sort_by_key(|r| r.manifest.created_at_utc);
        if let (Some(first), Some(last)) = (rows.first(), rows.last()) {
            let first_ts = first.manifest.created_at_utc;
            let last_ts = last.manifest.created_at_utc;
            earliest_utc = first_ts.format("%Y-%m-%d %H:%M:%S UTC").to_string();
            latest_utc = last_ts.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        }
        let parsed_stop_for_match = if stop_at.trim().is_empty() {
            None
        } else {
            DateTime::parse_from_rfc3339(stop_at.trim())
                .ok()
                .map(|d| d.with_timezone(&Utc))
        };
        let make_point = |r: &db2worm_catalog::CatalogBackupRow| -> RecoveryPointOption {
            let ts = r.manifest.created_at_utc;
            // Use `Z` UTC suffix (never `+00:00`) so URL query strings stay unambiguous (#97).
            let rfc = ts.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
            let kind = r.manifest.backup_kind.as_str().to_string();
            let kind_class = match r.manifest.backup_kind {
                BackupKind::Full => "pt-full",
                BackupKind::Diff => "pt-diff",
                BackupKind::Log => "pt-log",
            }
            .to_string();
            let copy_tag = if r.manifest.is_copy_only {
                " (COPY_ONLY)"
            } else {
                ""
            };
            let is_selected = (!stop_at.trim().is_empty() && stop_at.trim() == rfc)
                || parsed_stop_for_match.is_some_and(|p| p == ts);
            RecoveryPointOption {
                display_label: format!("[{kind}{copy_tag}] {} UTC", ts.format("%Y-%m-%d %H:%M:%S")),
                short_time: ts.format("%m-%d %H:%M").to_string(),
                selected: is_selected,
                timestamp_url_encoded: percent_encode_query_value(&rfc),
                timestamp_rfc3339: rfc,
                kind,
                kind_class,
            }
        };
        let total_pts = rows.len();
        let timeline_start = total_pts.saturating_sub(36);
        timeline_points = rows[timeline_start..].iter().map(make_point).collect();
        recovery_points = rows.iter().rev().take(200).map(make_point).collect();

        let parsed_stop: Result<Option<DateTime<Utc>>, String> = if stop_at.trim().is_empty() {
            Ok(None)
        } else {
            DateTime::parse_from_rfc3339(stop_at.trim())
                .map(|d| Some(d.with_timezone(&Utc)))
                .map_err(|e| format!("Invalid RFC3339 UTC timestamp: {e}"))
        };

        let manifests: Vec<_> = rows.into_iter().map(|r| r.manifest).collect();
        match parsed_stop {
            Err(err) => plan_error = err,
            Ok(target_utc) => {
                if is_postgres {
                    match select_latest_postgres_manifest(&manifests, target_utc) {
                        Ok(manifest) => {
                            covered_until = manifest.created_at_utc.to_rfc3339();
                            plan_steps.push(PlanStepView {
                                kind: manifest.backup_kind.as_str().to_string(),
                                finished_utc: manifest
                                    .created_at_utc
                                    .format("%Y-%m-%d %H:%M:%S")
                                    .to_string(),
                                archive: manifest.archive_file_name.clone(),
                                codec_badge: format_manifest_codec_badge(Some(manifest)),
                            });
                            let test_db = format!("{}_RestoreTest", manifest.database_name);
                            let safe_db = sanitize_identifier(&manifest.database_name);
                            let dump_rel = format!(
                                "./restore-kit/pg_{}/{}",
                                manifest.backup_id, manifest.original_file_name
                            );
                            let globals = format!(
                                "./restore-kit/pg_{}/{safe_db}_globals.sql",
                                manifest.backup_id
                            );
                            let has_globals = matches!(
                                manifest.pg_globals_status,
                                Some(
                                    PgGlobalsStatus::Included
                                        | PgGlobalsStatus::IncludedNoRolePasswords
                                )
                            );
                            let uses_lzlab = manifest.archive_codec
                                == Some(db2worm_core::ArchiveCodec::LzLabV1)
                                || manifest.recovery_sidecar.is_some();
                            let prep_cmd = build_restore_prepare_cli_command(
                                cfg,
                                &cfg.storage.subdir,
                                &manifest.database_name,
                                true,
                                manifest.source_id.as_deref(),
                                &test_db,
                                false,
                                target_utc,
                                "./restore-kit",
                                uses_lzlab,
                            );
                            let rendered = generate_postgres_restore_script(
                                &test_db,
                                false,
                                &dump_rel,
                                has_globals.then_some(globals.as_str()),
                            )
                            .unwrap_or_else(|e| format!("# error: {e}"));
                            sql_preview = format!(
                                "# Step 1: Extract & verify native dump from WORM storage:\n#   {prep_cmd}\n\n{rendered}"
                            );
                        }
                        Err(err) => plan_error = err.to_string(),
                    }
                } else {
                    // Use the single shared MS SQL chain planner & script renderer (native extracted paths,
                    // local-TZ STOPAT, WITH MOVE, and db2worm-restore prepare instructions — never `.7z` paths, #21)!
                    match build_mssql_plan_from_manifests(&manifests, target_utc) {
                        Ok(plan) => {
                            covered_until = plan.covered_until_utc.to_rfc3339();
                            let test_db = format!("{}_RestoreTest", plan.database_name);
                            let mut native_steps = Vec::with_capacity(plan.steps.len());
                            let mut chain_uses_lzlab = false;
                            let mut chain_source_id: Option<&str> = None;
                            for (idx, step) in plan.steps.iter().enumerate() {
                                let matched = manifests
                                    .iter()
                                    .find(|m| m.archive_file_name == step.file_path);
                                if let Some(m) = matched {
                                    if m.archive_codec == Some(db2worm_core::ArchiveCodec::LzLabV1)
                                        || m.recovery_sidecar.is_some()
                                    {
                                        chain_uses_lzlab = true;
                                    }
                                    if chain_source_id.is_none() {
                                        chain_source_id = m.source_id.as_deref();
                                    }
                                }
                                plan_steps.push(PlanStepView {
                                    kind: step.backup_kind.as_str().to_string(),
                                    finished_utc: step
                                        .backup_finish_utc
                                        .format("%Y-%m-%d %H:%M:%S")
                                        .to_string(),
                                    archive: step.file_path.clone(),
                                    codec_badge: format_manifest_codec_badge(matched),
                                });
                                let native_path = if let Some(m) = matched {
                                    format!(
                                        r"C:\DB2WORM-Restore\step_{idx:03}_{}\{}",
                                        m.backup_id, m.original_file_name
                                    )
                                } else {
                                    format!(r"C:\DB2WORM-Restore\step_{idx:03}\{}", step.file_path)
                                };
                                native_steps.push((step.backup_kind, native_path));
                            }
                            let first_full = plan.steps.first();
                            let per_step_logical_files: Vec<Vec<_>> =
                                plan.steps.iter().map(|s| s.logical_files.clone()).collect();
                            let use_checksum = plan
                                .steps
                                .iter()
                                .all(|s| s.has_backup_checksums.unwrap_or(true));
                            let offset_windows: Vec<_> = plan
                                .steps
                                .iter()
                                .map(|s| {
                                    (
                                        s.backup_start_utc,
                                        s.backup_finish_utc,
                                        s.server_utc_offset_minutes,
                                    )
                                })
                                .collect();
                            let (stopat_offset, dst_ambiguous) =
                                db2worm_core::select_stopat_offset_minutes(
                                    &offset_windows,
                                    target_utc,
                                    None,
                                );
                            let rendered = generate_mssql_restore_script_with_options(
                                &test_db,
                                &native_steps,
                                &MsSqlRestoreScriptOptions {
                                    allow_overwrite: false,
                                    stop_at_utc: target_utc,
                                    server_utc_offset_minutes: stopat_offset,
                                    logical_files: first_full
                                        .map(|s| s.logical_files.as_slice())
                                        .unwrap_or(&[]),
                                    per_step_logical_files: &per_step_logical_files,
                                    relocate_data_dir: None,
                                    use_checksum,
                                    ..Default::default()
                                },
                            )
                            .unwrap_or_else(|e| format!("-- error: {e}"));
                            let dst_warn = if dst_ambiguous {
                                "-- WARNING: target timestamp falls between backup steps spanning a DST transition; verify local STOPAT or re-run db2worm-restore with --server-tz-offset.\n"
                            } else {
                                ""
                            };
                            let prep_cmd = build_restore_prepare_cli_command(
                                cfg,
                                &cfg.storage.subdir,
                                &plan.database_name,
                                false,
                                chain_source_id,
                                &test_db,
                                false,
                                target_utc,
                                r"C:\DB2WORM-Restore",
                                chain_uses_lzlab,
                            );
                            sql_preview = format!(
                                "{dst_warn}-- Step 1: Extract & verify native files using:\n--   {prep_cmd}\n\n{rendered}"
                            );
                        }
                        Err(err) => plan_error = err.to_string(),
                    }
                }
            }
        }
    }

    let (heading_restore, btn_calculate, heading_chain) = match locale {
        Locale::En => (
            "Point-in-Time Restore Assistant",
            "Calculate Chain",
            "Verified Chain",
        ),
        Locale::De => (
            "Zeitpunkt-Wiederherstellung",
            "Kette berechnen",
            "Geprüfte Kette",
        ),
    };

    let has_custom_stop_at =
        !stop_at.trim().is_empty() && !recovery_points.iter().any(|pt| pt.selected);
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();

    render_template(RestoreTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/restore".to_string(),
        page_title: if locale == Locale::De {
            "Wiederherstellung"
        } else {
            "Restore"
        }
        .to_string(),
        heading_restore: heading_restore.to_string(),
        btn_calculate: btn_calculate.to_string(),
        heading_chain: heading_chain.to_string(),
        selected_db_url: percent_encode_query_value(&selected_db),
        selected_engine: selected_engine.unwrap_or_default(),
        stop_at,
        has_custom_stop_at,
        default_worm_subdir: cfg.storage.subdir.clone(),
        covered_until,
        plan_error,
        plan_steps,
        sql_preview,
        available_databases,
        recovery_points,
        timeline_points,
        earliest_utc,
        latest_utc,
        is_postgres,
        has_backups,
        restore_tasks: build_restore_task_views(cfg, locale),
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        jobs: cfg
            .jobs
            .iter()
            .map(|j| JobOptionView {
                id: j.id.clone(),
                name: j.name.clone(),
            })
            .collect(),
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
        status_message,
        status_is_error,
    })
}

async fn render_restore_page_async(
    state: Arc<AppState>,
    cfg: DaemonConfig,
    params: UiParams,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    tokio::task::spawn_blocking(move || {
        render_restore_page(
            &state,
            &cfg,
            &params,
            locale,
            theme,
            status_message,
            status_is_error,
        )
    })
    .await
    .unwrap_or_else(|e| Html(format!("Restore render error: {e}")))
}

async fn render_settings_page_async(
    cfg: DaemonConfig,
    state: Arc<AppState>,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    tokio::task::spawn_blocking(move || {
        render_settings_page(&cfg, &state, locale, theme, status_message, status_is_error)
    })
    .await
    .unwrap_or_else(|e| Html(format!("Settings render error: {e}")))
}

fn build_history_url(
    base_path: &str,
    lang: Option<&str>,
    theme: Option<&str>,
    search_query: &str,
    outcome_filter: &str,
    sort_by: AuditSortField,
    sort_dir: SortDirection,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(l) = lang {
        parts.push(format!("lang={}", percent_encode_query_value(l)));
    }
    if let Some(t) = theme {
        parts.push(format!("theme={}", percent_encode_query_value(t)));
    }
    let trimmed_q = search_query.trim();
    if !trimmed_q.is_empty() {
        parts.push(format!("q={}", percent_encode_query_value(trimmed_q)));
    }
    if !outcome_filter.is_empty() {
        parts.push(format!(
            "outcome={}",
            percent_encode_query_value(outcome_filter)
        ));
    }
    if sort_by != AuditSortField::Time || sort_dir != SortDirection::Desc {
        parts.push(format!("sort={}", sort_by.as_str()));
        parts.push(format!("dir={}", sort_dir.as_str()));
    }
    if parts.is_empty() {
        base_path.to_string()
    } else {
        format!("{base_path}?{}", parts.join("&"))
    }
}

fn history_column_sort_url(
    lang: &str,
    theme: &str,
    search_query: &str,
    outcome_filter: &str,
    target_field: AuditSortField,
    active_field: AuditSortField,
    active_dir: SortDirection,
) -> String {
    let next_dir = if target_field == active_field {
        match active_dir {
            SortDirection::Desc => SortDirection::Asc,
            SortDirection::Asc => SortDirection::Desc,
        }
    } else if target_field == AuditSortField::Time {
        SortDirection::Desc
    } else {
        SortDirection::Asc
    };
    build_history_url(
        "/history",
        Some(lang),
        Some(theme),
        search_query,
        outcome_filter,
        target_field,
        next_dir,
    )
}

fn sort_indicator(
    field: AuditSortField,
    active_field: AuditSortField,
    active_dir: SortDirection,
) -> &'static str {
    if field != active_field {
        return "";
    }
    match active_dir {
        SortDirection::Desc => " ↓",
        SortDirection::Asc => " ↑",
    }
}

async fn history_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let search_query = params.q.clone().unwrap_or_default().trim().to_string();
    let parsed_outcome = parse_audit_outcome_filter(params.outcome.as_deref());
    let outcome_filter = parsed_outcome
        .map(audit_outcome_as_str)
        .unwrap_or("")
        .to_string();
    let sort_by = AuditSortField::parse_or_default(params.sort.as_deref());
    let sort_dir = SortDirection::parse_or_default(params.dir.as_deref());
    let has_active_filters = !search_query.is_empty()
        || parsed_outcome.is_some()
        || sort_by != AuditSortField::Time
        || sort_dir != SortDirection::Desc;

    let st_bg = Arc::clone(&state);
    let q_bg = (!search_query.is_empty()).then(|| search_query.clone());
    let raw_events = tokio::task::spawn_blocking(move || {
        st_bg
            .catalog
            .lock()
            .map(|c| {
                c.query_audit_events(&AuditEventQuery {
                    search_query: q_bg.as_deref(),
                    outcome: parsed_outcome,
                    sort_by,
                    sort_dir,
                    limit: MAX_HISTORY_VIEW_EVENTS,
                })
                .unwrap_or_default()
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    let events: Vec<EventRowView> = raw_events
        .into_iter()
        .map(|ev| {
            let (outcome, outcome_badge_class) = match ev.outcome {
                db2worm_core::AuditOutcome::Success => (
                    if locale == Locale::De {
                        "Erfolg"
                    } else {
                        "Success"
                    },
                    "badge-ok",
                ),
                db2worm_core::AuditOutcome::Warning => (
                    if locale == Locale::De {
                        "Warnung"
                    } else {
                        "Warning"
                    },
                    "badge-warn",
                ),
                db2worm_core::AuditOutcome::Failure => (
                    if locale == Locale::De {
                        "Fehler"
                    } else {
                        "Failure"
                    },
                    "badge-err",
                ),
            };
            EventRowView {
                time_utc: ev.timestamp_utc.format("%Y-%m-%d %H:%M:%S").to_string(),
                operation_id: ev.operation_id.to_string(),
                action: ev.action,
                outcome: outcome.to_string(),
                outcome_badge_class: outcome_badge_class.to_string(),
                detail: ev.detail,
            }
        })
        .collect();
    let event_count = events.len();

    let (heading_history, btn_search, empty_events) = match locale {
        Locale::En => (
            "Audit & Backup History",
            "Filter",
            if has_active_filters {
                "No audit events match the active filter."
            } else {
                "No audit events recorded yet."
            },
        ),
        Locale::De => (
            "Verlauf & Ereignisse",
            "Filtern",
            if has_active_filters {
                "Keine Ereignisse entsprechen dem aktiven Filter."
            } else {
                "Noch keine Ereignisse protokolliert."
            },
        ),
    };

    let export_events_csv_url = build_history_url(
        "/export/events.csv",
        None,
        None,
        &search_query,
        &outcome_filter,
        sort_by,
        sort_dir,
    );
    let sort_url_time = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::Time,
        sort_by,
        sort_dir,
    );
    let sort_url_op_id = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::OperationId,
        sort_by,
        sort_dir,
    );
    let sort_url_action = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::Action,
        sort_by,
        sort_dir,
    );
    let sort_url_outcome = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::Outcome,
        sort_by,
        sort_dir,
    );

    render_template(HistoryTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/history".to_string(),
        page_title: if locale == Locale::De {
            "Verlauf"
        } else {
            "History"
        }
        .to_string(),
        heading_history: heading_history.to_string(),
        btn_search: btn_search.to_string(),
        search_query,
        outcome_filter,
        sort_field: sort_by.as_str().to_string(),
        sort_dir: sort_dir.as_str().to_string(),
        has_active_filters,
        export_events_csv_url,
        sort_url_time,
        sort_url_op_id,
        sort_url_action,
        sort_url_outcome,
        sort_indicator_time: sort_indicator(AuditSortField::Time, sort_by, sort_dir),
        sort_indicator_op_id: sort_indicator(AuditSortField::OperationId, sort_by, sort_dir),
        sort_indicator_action: sort_indicator(AuditSortField::Action, sort_by, sort_dir),
        sort_indicator_outcome: sort_indicator(AuditSortField::Outcome, sort_by, sort_dir),
        event_count,
        max_history_view_events: MAX_HISTORY_VIEW_EVENTS,
        empty_events: empty_events.to_string(),
        events,
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
    })
}

async fn settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let (flash_msg, flash_err) = state.take_flash(params.flash_id.as_deref());
    render_settings_page_async(cfg, Arc::clone(&state), locale, theme, flash_msg, flash_err).await
}

async fn save_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<SettingsForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate.locale = Locale::parse_or_default(&form.locale);
    candidate.theme = Theme::parse_or_default(&form.theme);
    if let Some(ch) = form.update_channel.as_deref() {
        candidate.updates.channel = UpdateChannel::parse_or_default(ch);
    }
    candidate.mode = if form.mode.eq_ignore_ascii_case("production") {
        OperatingMode::Production
    } else {
        OperatingMode::Test
    };

    // Never allow bypassing the guided 3-step cutover from Test directly to Production (#7)!
    if current.mode == OperatingMode::Test && candidate.mode == OperatingMode::Production {
        let msg = format!(
            "Rejected: Direct switch from Test to Production is blocked. Use the Guided Cutover workflow below so a verified regular FULL and first LOG succeed first (op={op_id})."
        );
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "settings.save",
            "E_CUTOVER_REQUIRED",
            msg.clone(),
        ));
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let parsed_numbers: Result<(), String> = (|| {
        candidate.storage.quota_gb = parse_required_u64(&form.quota_gb, "quota_gb")?;
        candidate.storage.retention_days =
            parse_required_u32(&form.retention_days, "retention_days")?;
        candidate.storage.worm_lock_days =
            parse_required_u32(&form.worm_lock_days, "worm_lock_days")?;
        if let Some(v) =
            parse_optional_u32(form.smb_parallel_streams.as_deref(), "smb_parallel_streams")?
        {
            candidate.storage.smb_parallel_streams = u8::try_from(v).unwrap_or(u8::MAX);
        }
        candidate.schedule.full_hour_utc =
            parse_required_u32(&form.full_hour_utc, "full_hour_utc")?;
        candidate.schedule.full_minute_utc =
            parse_required_u32(&form.full_minute_utc, "full_minute_utc")?;
        if let Some(v) =
            parse_optional_u32(form.diff_start_hour_utc.as_deref(), "diff_start_hour_utc")?
        {
            candidate.schedule.diff_start_hour_utc = v;
        }
        if let Some(v) = parse_optional_u32(form.diff_end_hour_utc.as_deref(), "diff_end_hour_utc")?
        {
            candidate.schedule.diff_end_hour_utc = v;
        }
        if let Some(v) =
            parse_optional_u32(form.diff_interval_hours.as_deref(), "diff_interval_hours")?
        {
            candidate.schedule.diff_interval_hours = v;
        }
        if let Some(v) = parse_optional_u32(form.diff_minute_utc.as_deref(), "diff_minute_utc")? {
            candidate.schedule.diff_minute_utc = v;
        }
        candidate.schedule.log_interval_minutes =
            parse_required_u32(&form.log_interval_minutes, "log_interval_minutes")?;
        if let Some(v) = parse_optional_u32(form.log_offset_minute.as_deref(), "log_offset_minute")?
        {
            candidate.schedule.log_offset_minute = v;
        }
        if let Some(v) =
            parse_optional_u32(form.restore_test_weekday.as_deref(), "restore_test_weekday")?
        {
            candidate.schedule.restore_test_weekday = v;
        }
        if let Some(v) = parse_optional_u32(
            form.restore_test_hour_utc.as_deref(),
            "restore_test_hour_utc",
        )? {
            candidate.schedule.restore_test_hour_utc = v;
        }
        if let Some(v) = parse_optional_u32(
            form.restore_test_minute_utc.as_deref(),
            "restore_test_minute_utc",
        )? {
            candidate.schedule.restore_test_minute_utc = v;
        }
        if let Some(raw_mem) = form.lzlab_max_memory_mib.as_deref() {
            let trimmed = raw_mem.trim();
            candidate.lzlab.max_memory_mib = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.parse::<u64>().map_err(|_| {
                    "lzlab_max_memory_mib must be a positive integer in MiB".to_string()
                })?)
            };
        }
        if let Some(raw_at) = form.lzlab_audit_threads.as_deref() {
            let trimmed = raw_at.trim();
            candidate.lzlab.audit_threads = if trimmed.is_empty() {
                None
            } else {
                Some(
                    trimmed
                        .parse::<u8>()
                        .map_err(|_| "lzlab_audit_threads must be 1 or 2".to_string())?,
                )
            };
        }
        Ok(())
    })();
    if let Err(err) = parsed_numbers {
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("Rejected: {err} (op={op_id})"),
            true,
        )
        .into_response();
    }
    if form.restore_test_enabled_present.as_deref() == Some("1") {
        candidate.schedule.restore_test_enabled = form
            .restore_test_enabled
            .as_deref()
            .is_some_and(|v| v == "true" || v == "1" || v == "on");
    }
    if form.allow_restore_test_on_source_server_present.as_deref() == Some("1") {
        candidate.schedule.allow_restore_test_on_source_server = form
            .allow_restore_test_on_source_server
            .as_deref()
            .is_some_and(|v| v == "true" || v == "1" || v == "on");
    }
    if form.encrypt_archives_present.as_deref() == Some("1") {
        candidate.encrypt_archives = form
            .encrypt_archives
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }
    if form.recovery_key_confirmed_present.as_deref() == Some("1")
        || form.recovery_key_confirmed.is_some()
    {
        candidate.recovery_key_confirmed = form
            .recovery_key_confirmed
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }

    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if form.lzlab_enabled_beta_present.as_deref() == Some("1") {
        candidate.lzlab.enabled_beta = form
            .lzlab_enabled_beta
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }
    if form.lzlab_binary_path.is_some() {
        candidate.lzlab.binary_path = clean_opt(form.lzlab_binary_path).map(PathBuf::from);
    }
    if form.lzlab_expected_sha256.is_some() {
        candidate.lzlab.expected_sha256 =
            clean_opt(form.lzlab_expected_sha256).map(|s| s.to_ascii_lowercase());
    }
    if let Some(net) = form.network_profile.as_deref() {
        candidate.network_profile = if net.eq_ignore_ascii_case("offline_lan") {
            NetworkProfile::OfflineLan
        } else {
            NetworkProfile::TailscaleStrict
        };
    }
    if form.tailscale_target_ip.is_some() {
        candidate.tailscale_target_ip = clean_opt(form.tailscale_target_ip);
    }
    if let Some(vp) = form.vendor_profile.as_deref() {
        candidate.storage.vendor_profile = parse_vendor_profile(vp);
    }
    if form.smb_unc.is_some() {
        candidate.storage.smb_unc = clean_opt(form.smb_unc);
    }
    if form.smb_username.is_some() {
        candidate.storage.smb_username = clean_opt(form.smb_username);
    }
    if let Some(enc) = form.smb_transport_encryption.as_deref() {
        candidate.storage.smb_transport_encryption = SmbTransportEncryption::parse_or_default(enc);
    }
    if form.smb_adaptive_large_mtu_present.as_deref() == Some("1") {
        candidate.storage.smb_adaptive_large_mtu = form
            .smb_adaptive_large_mtu
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }
    if let Some(verify) = form.remote_verify_mode.as_deref() {
        candidate.storage.remote_verify_mode = RemoteVerifyMode::parse_or_default(verify);
    }
    if form.local_path.is_some() {
        candidate.storage.local_path = clean_opt(form.local_path).map(PathBuf::from);
    }
    if form.s3_endpoint.is_some() {
        candidate.storage.s3_endpoint = clean_opt(form.s3_endpoint);
    }
    if form.s3_region.is_some() {
        candidate.storage.s3_region = clean_opt(form.s3_region);
    }
    if form.s3_bucket.is_some() {
        candidate.storage.s3_bucket = clean_opt(form.s3_bucket);
    }
    if let Some(raw_lock) = form.s3_object_lock_mode.as_deref() {
        candidate.storage.s3_object_lock_mode = match raw_lock.trim().to_ascii_lowercase().as_str()
        {
            "governance" => Some(db2worm_storage::S3ObjectLockMode::Governance),
            "compliance" => Some(db2worm_storage::S3ObjectLockMode::Compliance),
            _ => None,
        };
    }
    if let Some(st) = form.storage_type.as_deref().map(str::trim) {
        match st.to_ascii_lowercase().as_str() {
            "smb" => {
                candidate.storage.local_path = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
            }
            "s3" => {
                candidate.storage.local_path = None;
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
            }
            "local" => {
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
            }
            _ => {}
        }
    }
    if let Some(raw_sub) = form.subdir {
        candidate.storage.subdir = raw_sub.trim().to_string();
    }
    // Auto-derive Tailscale Target IP from SMB UNC / S3 Endpoint when left blank under Tailscale Strict.
    if candidate.network_profile == NetworkProfile::TailscaleStrict
        && candidate.tailscale_target_ip.is_none()
    {
        candidate.tailscale_target_ip = extract_tailscale_ip_from_storage(&candidate.storage);
    }
    // Preserve multi-webhook configurations (#32): full multiline list overrides explicitly,
    // while legacy single `webhook_url` updates only index 0 without truncating entries 2..N.
    if let Some(raw_list) = form.webhook_urls {
        candidate.notify.webhook_urls = raw_list
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    } else if form.webhook_url.is_some() {
        let mut updated = Vec::new();
        if let Some(first) = clean_opt(form.webhook_url) {
            updated.push(first);
        }
        if candidate.notify.webhook_urls.len() > 1 {
            updated.extend(candidate.notify.webhook_urls.iter().skip(1).cloned());
        }
        candidate.notify.webhook_urls = updated;
    }
    if form.telegram_chat_id.is_some() {
        if let Some(chat_id) = clean_opt(form.telegram_chat_id) {
            let existing = candidate.notify.telegram.as_ref();
            candidate.notify.telegram = Some(TelegramConfig {
                chat_id,
                bot_token_env: existing
                    .map(|t| t.bot_token_env.clone())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_TELEGRAM_BOT_TOKEN_ENV.to_string()),
                bot_token: existing.and_then(|t| t.bot_token.clone()),
                api_base_url: existing.and_then(|t| t.api_base_url.clone()),
            });
        } else {
            candidate.notify.telegram = None;
        }
    }
    if form.dead_man_switch_url.is_some() {
        candidate.notify.dead_man_switch_url = clean_opt(form.dead_man_switch_url);
    }

    let worm_tightened = candidate.storage.worm_lock_days > current.storage.worm_lock_days
        || candidate.storage.quota_gb < current.storage.quota_gb;
    let confirm_worm = form
        .confirm_worm_locked_space
        .as_deref()
        .is_some_and(|v| v == "true" || v == "on" || v == "1");
    if worm_tightened && !confirm_worm {
        let proj = {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            compute_worm_projection_sync(&candidate, None, Some(&cat))
        };
        if proj.estimate.exceeds_warn_threshold {
            let msg = format_worm_confirm_required_error(&proj, ui_locale, op_id);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "settings.worm_confirm_required",
                    "E_WORM_SPACE_CONFIRM",
                    msg.clone(),
                ));
            }
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "settings.save",
                    format!(
                        "Updated settings (mode={:?}, lang={}, theme={})",
                        candidate.mode,
                        candidate.locale.code(),
                        candidate.theme.as_str()
                    ),
                ));
            }
            let msg = match candidate.locale {
                Locale::En => format!("Settings saved successfully (op={op_id})."),
                Locale::De => format!("Einstellungen gespeichert (op={op_id})."),
            };
            let mut resp = render_settings_page(
                &candidate,
                &state,
                candidate.locale,
                candidate.theme,
                msg,
                false,
            )
            .into_response();
            append_ui_pref_cookies(&mut resp, Some(candidate.locale), Some(candidate.theme));
            resp
        }
        Err(err) => {
            let current = state.config_snapshot();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "settings.save",
                    "E_SETTINGS_VALIDATION",
                    err.to_string(),
                ));
            }
            let msg = format!("Rejected: {err} (op={op_id})");
            render_settings_page(&current, &state, ui_locale, ui_theme, msg, true).into_response()
        }
    }
}

async fn save_update_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    if let Some(ch) = extract_urlencoded_field(&body, "update_channel") {
        candidate.updates.channel = UpdateChannel::parse_or_default(&ch);
    }
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.channel_saved",
                    format!(
                        "Updated release channel to '{}'",
                        candidate.updates.channel.as_str()
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!(
                    "Update-Kanal gespeichert: {} (op={op_id}).",
                    if candidate.updates.channel == UpdateChannel::Prerelease {
                        "Release Candidate"
                    } else {
                        "Stable"
                    }
                ),
                Locale::En => format!(
                    "Update channel saved: {} (op={op_id}).",
                    if candidate.updates.channel == UpdateChannel::Prerelease {
                        "Release Candidate"
                    } else {
                        "Stable"
                    }
                ),
            };
            render_settings_page(&candidate, &state, ui_locale, ui_theme, msg, false)
                .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("Failed to save update channel: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn save_secret_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SecretSaveRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let data_dir = cfg.data_dir.clone();
    let req_key = req.key.clone();
    let req_val = req.value;
    let res = tokio::task::spawn_blocking(move || {
        let save_res = save_secret(&data_dir, &req_key, &req_val);
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let keys = vault.keys();
        match save_res {
            Ok(clean_key) => {
                let src = vault.source_for(&clean_key);
                Ok((clean_key, src, keys))
            }
            Err(err) => Err((err.to_string(), keys)),
        }
    })
    .await;

    match res {
        Ok(Ok((clean_key, src, keys))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "secrets.save",
                    format!("Encrypted secret '{clean_key}' saved in local vault"),
                ));
            }
            let summary = match ui_locale {
                Locale::De => format!(
                    "Passwort '{clean_key}' sicher AES-256-GCM verschlüsselt im Tresor gespeichert."
                ),
                Locale::En => format!(
                    "Secret '{clean_key}' encrypted (AES-256-GCM) and saved in local vault."
                ),
            };
            Json(SecretActionResponse {
                ok: true,
                key: clean_key,
                source: src.as_str().to_string(),
                vault_keys: keys,
                summary,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Ok(Err((err_msg, keys))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "secrets.save",
                    "E_VAULT_SAVE",
                    err_msg.clone(),
                ));
            }
            Json(SecretActionResponse {
                ok: false,
                key: req.key,
                source: "missing".to_string(),
                vault_keys: keys,
                summary: err_msg,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(join_err) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: Vec::new(),
            summary: format!("Vault task failed: {join_err}"),
            operation_id: op_id.to_string(),
        })
        .into_response(),
    }
}

async fn delete_secret_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SecretDeleteRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let data_dir = cfg.data_dir.clone();
    let req_key = req.key.clone();
    let res = tokio::task::spawn_blocking(move || {
        let canonical = validate_secret_key(&req_key);
        let del_res = delete_secret(&data_dir, &req_key);
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let keys = vault.keys();
        match (canonical, del_res) {
            (Ok(clean_key), Ok(removed)) => {
                let src = vault.source_for(&clean_key);
                Ok((clean_key, removed, src, keys))
            }
            (_, Err(err)) | (Err(err), _) => Err((err.to_string(), keys)),
        }
    })
    .await;

    match res {
        Ok(Ok((clean_key, removed, src, keys))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "secrets.delete",
                    format!("Removed secret '{clean_key}' from local vault (existed={removed})"),
                ));
            }
            let summary = match (ui_locale, removed) {
                (Locale::De, true) => {
                    format!("Geheimnis '{clean_key}' aus dem lokalen Tresor entfernt.")
                }
                (Locale::De, false) => {
                    format!("Geheimnis '{clean_key}' war im Tresor nicht vorhanden.")
                }
                (Locale::En, true) => format!("Removed secret '{clean_key}' from local vault."),
                (Locale::En, false) => format!("Secret '{clean_key}' was not present in vault."),
            };
            Json(SecretActionResponse {
                ok: true,
                key: clean_key,
                source: src.as_str().to_string(),
                vault_keys: keys,
                summary,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Ok(Err((err_msg, keys))) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: keys,
            summary: err_msg,
            operation_id: op_id.to_string(),
        })
        .into_response(),
        Err(join_err) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: Vec::new(),
            summary: format!("Vault task failed: {join_err}"),
            operation_id: op_id.to_string(),
        })
        .into_response(),
    }
}

async fn check_updates_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateCheckRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let ch_override = req.channel.as_deref().map(UpdateChannel::parse_or_default);
    let platform = detect_platform_install_mode(&state.config_path);
    match check_for_updates(
        &cfg.updates,
        env!("CARGO_PKG_VERSION"),
        ch_override,
        platform,
    )
    .await
    {
        Ok(res) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.check",
                    format!("Checked {} channel: {}", res.channel.as_str(), res.summary),
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "result": res,
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "updates.check",
                    "E_UPDATE_CHECK",
                    err.to_string(),
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
    }
}

async fn apply_update_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateApplyRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    // Serialize manual updates against both concurrent apply requests and active backup jobs
    // (eliminates TOCTOU race where a scheduled backup starts mid-update, #117, #126).
    let Ok(_update_guard) = state.update_lock.try_lock() else {
        return Json(serde_json::json!({
            "ok": false,
            "error": "Another software update apply operation is already in progress.",
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    };
    let exec_lock = state.coordinator.execution_lock();
    let Ok(_exec_guard) = exec_lock.try_lock_owned() else {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!(
                "Cannot apply update while {} backup/restore job(s) are running",
                state.coordinator.running_jobs_count().max(1)
            ),
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    };
    let running = state.coordinator.running_jobs_count();
    if running > 0 {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!("Cannot apply update while {running} backup/restore job(s) are running"),
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    }
    let cfg = state.config_snapshot();
    let ch_override = req.channel.as_deref().map(UpdateChannel::parse_or_default);
    match apply_verified_update(
        &cfg,
        &state.config_path,
        ch_override,
        req.expected_tag.as_deref(),
        running,
    )
    .await
    {
        Ok(res) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.apply",
                    format!(
                        "Verified update {} ({}, sha256={}..., launched={})",
                        res.tag,
                        res.asset_name,
                        &res.sha256[..12.min(res.sha256.len())],
                        res.installer_launched
                    ),
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "result": res,
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "updates.apply",
                    "E_UPDATE_APPLY",
                    err.to_string(),
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
    }
}

async fn add_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<AddDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let engine = if form.engine.eq_ignore_ascii_case("postgresql")
        || form.engine.eq_ignore_ascii_case("postgres")
    {
        DatabaseEngine::PostgreSql
    } else {
        DatabaseEngine::MsSql
    };
    let port = match form
        .port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return render_settings_page_async(
                    current,
                    Arc::clone(&state),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected database target: invalid port '{raw}' (1..=65535, op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let name_trimmed = form.name.trim().to_string();
    let host_trimmed = form.host.trim().to_string();
    let inst_clean = clean_opt(form.instance_name);
    // Align lookup/replacement by unique database name matching DaemonConfig::validate() (#126).
    let prev = current
        .databases
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(&name_trimmed));
    let mut password_env = clean_opt(form.password_env);
    let vault_pw_raw = form.vault_password.filter(|s| !s.trim().is_empty());
    let windows_auth = engine == DatabaseEngine::MsSql
        && form
            .windows_auth
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    if !windows_auth && vault_pw_raw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&name_trimmed));
    }
    let target = DatabaseTargetConfig {
        name: name_trimmed,
        engine,
        host: host_trimmed,
        port,
        instance_name: inst_clean,
        username: clean_opt(form.username),
        password_env: password_env.clone(),
        windows_auth,
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && form
                .trust_server_certificate
                .as_deref()
                .is_some_and(|v| v == "true" || v == "on" || v == "1"),
        ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
        sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
        msdb_cleanup_retention_days: prev.and_then(|p| p.msdb_cleanup_retention_days),
        require_pg_globals: prev.is_some_and(|p| p.require_pg_globals),
        sql_compress: prev.is_some_and(|p| p.sql_compress),
        enabled: prev.is_none_or(|p| p.enabled),
    };

    let mut candidate = current.clone();
    candidate
        .databases
        .retain(|d| !d.name.eq_ignore_ascii_case(&target.name));
    candidate.databases.push(target.clone());

    if let Err(err) = candidate.validate() {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "databases.add",
                "E_DB_CONFIG",
                err.to_string(),
            ));
        }
        return render_settings_page_async(
            current,
            Arc::clone(&state),
            ui_locale,
            ui_theme,
            format!("Rejected database target: {err} (op={op_id})"),
            true,
        )
        .await
        .into_response();
    }
    // Validate & store the Vault secret BEFORE persisting config changes so broken targets
    // never get committed when the secret key is rejected or Vault storage fails (#73).
    if !windows_auth && let (Some(key), Some(raw_pw)) = (password_env.clone(), vault_pw_raw.clone())
    {
        if let Err(err) = validate_secret_key(&key) {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.add",
                    "E_SECRET_KEY",
                    err.to_string(),
                ));
            }
            return render_settings_page_async(
                current,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                format!("Rejected database target secret key: {err} (op={op_id})"),
                true,
            )
            .await
            .into_response();
        }
        let dd = candidate.data_dir.clone();
        let vault_res = tokio::task::spawn_blocking(move || save_secret(&dd, &key, &raw_pw)).await;
        let vault_err = match vault_res {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(e) => Some(e.to_string()),
        };
        if let Some(ve) = vault_err {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.add",
                    "E_VAULT_SAVE",
                    ve.clone(),
                ));
            }
            return render_settings_page_async(
                current,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                format!(
                    "Rejected database target '{}': storing password in Secret Vault failed: {ve} (op={op_id})",
                    target.name
                ),
                true,
            )
            .await
            .into_response();
        }
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.add",
                    format!("Configured {:?} database '{}'", target.engine, target.name),
                ));
            }
            let msg = format!("Saved database target '{}' (op={op_id}).", target.name);
            render_settings_page_async(
                candidate,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                msg,
                false,
            )
            .await
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.add",
                    "E_DB_CONFIG",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                format!("Rejected database target: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn bulk_add_databases_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let raw_names = extract_all_urlencoded_fields(&body, "names");
    let mut seen = BTreeSet::new();
    let names: Vec<String> = raw_names
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.to_ascii_lowercase()))
        .collect();

    if names.is_empty() {
        let msg = match ui_locale {
            Locale::En => format!("No databases selected (op={op_id})."),
            Locale::De => format!("Keine Datenbanken ausgewählt (op={op_id})."),
        };
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let engine_raw = extract_urlencoded_field(&body, "engine").unwrap_or_default();
    let engine = if engine_raw.eq_ignore_ascii_case("postgresql")
        || engine_raw.eq_ignore_ascii_case("postgres")
    {
        DatabaseEngine::PostgreSql
    } else {
        DatabaseEngine::MsSql
    };
    let host = extract_urlencoded_field(&body, "host")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = match extract_urlencoded_field(&body, "port")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                let msg = match ui_locale {
                    Locale::En => {
                        format!(
                            "Invalid TCP port '{raw}': expected integer 1..=65535 (op={op_id})."
                        )
                    }
                    Locale::De => {
                        format!(
                            "Ungültiger TCP-Port '{raw}': Ganzzahl 1..=65535 erwartet (op={op_id})."
                        )
                    }
                };
                return (StatusCode::BAD_REQUEST, msg).into_response();
            }
        },
    };
    let clean = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let instance_name = clean("instance_name");
    let username = clean("username");
    let password_env = clean("password_env");
    let flag = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let windows_auth = engine == DatabaseEngine::MsSql && flag("windows_auth");
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && flag("trust_server_certificate");

    let mut candidate = current.clone();
    for db_name in &names {
        let prev = current
            .databases
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(db_name));
        let target = DatabaseTargetConfig {
            name: db_name.clone(),
            engine,
            host: host.clone(),
            port,
            instance_name: instance_name.clone(),
            username: username.clone(),
            password_env: password_env.clone(),
            windows_auth,
            trust_server_certificate,
            ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
            sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
            msdb_cleanup_retention_days: prev.and_then(|p| p.msdb_cleanup_retention_days),
            require_pg_globals: prev.is_some_and(|p| p.require_pg_globals),
            sql_compress: prev.is_some_and(|p| p.sql_compress),
            enabled: prev.is_none_or(|p| p.enabled),
        };
        candidate
            .databases
            .retain(|d| !d.name.eq_ignore_ascii_case(&target.name));
        candidate.databases.push(target);
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.bulk_add",
                    format!(
                        "Configured {} {:?} database(s): {}",
                        names.len(),
                        engine,
                        names.join(", ")
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::En => format!(
                    "Saved {} database target(s): {} (op={op_id}).",
                    names.len(),
                    names.join(", ")
                ),
                Locale::De => format!(
                    "{} Datenbankziel(e) gespeichert: {} (op={op_id}).",
                    names.len(),
                    names.join(", ")
                ),
            };
            render_settings_page(&candidate, &state, ui_locale, ui_theme, msg, false)
                .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.bulk_add",
                    "E_DB_CONFIG",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                format!("Rejected database selection: {err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

fn derive_db_secret_key(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_end_matches('_');
    if trimmed.is_empty() {
        "DB2WORM_DB_PASSWORD".to_string()
    } else {
        format!("DB2WORM_DB_{trimmed}_PASSWORD")
    }
}

fn redact_secret(text: &str, secret: Option<&SecretString>) -> String {
    match secret {
        Some(s) if !s.is_empty() => text.replace(s.expose(), "[REDACTED]"),
        _ => text.to_string(),
    }
}

async fn test_storage_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StorageTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let started = Instant::now();
    let saved_cfg = state.config_snapshot();
    let mut test_cfg = saved_cfg.clone();
    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    if let Some(net) = req.network_profile.as_deref() {
        test_cfg.network_profile = if net.eq_ignore_ascii_case("offline_lan") {
            NetworkProfile::OfflineLan
        } else {
            NetworkProfile::TailscaleStrict
        };
    }
    if req.tailscale_target_ip.is_some() {
        test_cfg.tailscale_target_ip = clean_opt(req.tailscale_target_ip);
    }
    if let Some(vp) = req.vendor_profile.as_deref() {
        test_cfg.storage.vendor_profile = parse_vendor_profile(vp);
    }
    if req.smb_unc.is_some() {
        test_cfg.storage.smb_unc = clean_opt(req.smb_unc);
    }
    if req.smb_username.is_some() {
        test_cfg.storage.smb_username = clean_opt(req.smb_username);
    }
    if let Some(enc) = req.smb_transport_encryption.as_deref() {
        test_cfg.storage.smb_transport_encryption = SmbTransportEncryption::parse_or_default(enc);
    }
    if req.local_path.is_some() {
        test_cfg.storage.local_path = clean_opt(req.local_path).map(PathBuf::from);
    }
    if req.s3_endpoint.is_some() {
        test_cfg.storage.s3_endpoint = clean_opt(req.s3_endpoint);
    }
    if req.s3_region.is_some() {
        test_cfg.storage.s3_region = clean_opt(req.s3_region);
    }
    if req.s3_bucket.is_some() {
        test_cfg.storage.s3_bucket = clean_opt(req.s3_bucket);
    }
    if let Some(raw_sub) = req.subdir {
        test_cfg.storage.subdir = raw_sub.trim().to_string();
    }
    if let Some(st) = req.storage_type.as_deref().map(str::trim) {
        match st.to_ascii_lowercase().as_str() {
            "smb" => {
                test_cfg.storage.local_path = None;
                test_cfg.storage.s3_endpoint = None;
            }
            "s3" => {
                test_cfg.storage.local_path = None;
                test_cfg.storage.smb_unc = None;
            }
            "local" => {
                test_cfg.storage.smb_unc = None;
                test_cfg.storage.s3_endpoint = None;
            }
            _ => {}
        }
    }
    if test_cfg.network_profile == NetworkProfile::TailscaleStrict
        && test_cfg.tailscale_target_ip.is_none()
    {
        test_cfg.tailscale_target_ip = extract_tailscale_ip_from_storage(&test_cfg.storage);
    }

    let same_smb_target = test_cfg
        .storage
        .smb_unc
        .as_deref()
        .map(str::trim)
        .zip(saved_cfg.storage.smb_unc.as_deref().map(str::trim))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let same_s3_target = test_cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .zip(saved_cfg.storage.s3_endpoint.as_deref().map(str::trim))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && test_cfg
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.s3_bucket.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a == b);

    let smb_pw_once = req
        .smb_password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    let s3_ak_once = clean_opt(req.s3_access_key_once).map(SecretString::new);
    let s3_sk_once = clean_opt(req.s3_secret_key_once).map(SecretString::new);
    let smb_pw = if let Some(pw) = smb_pw_once.clone() {
        Some(pw)
    } else if same_smb_target {
        let dd = saved_cfg.data_dir.clone();
        tokio::task::spawn_blocking(move || resolve_secret(&dd, "DB2WORM_SMB_PASSWORD"))
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let outcome: Result<(String, Vec<String>), String> = async {
        // Prevent sending stored daemon env credentials to arbitrary unsaved hosts (#92).
        let s3_keys_once = match (s3_ak_once.as_ref(), s3_sk_once.as_ref()) {
            (Some(ak), Some(sk)) => Some((ak, sk)),
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    "Provide both one-time S3 Access Key and S3 Secret Key together to test an unsaved S3 endpoint."
                        .to_string(),
                );
            }
            (None, None) => None,
        };
        if test_cfg.storage.local_path.is_none()
            && test_cfg.storage.s3_endpoint.is_some()
            && !same_s3_target
            && s3_keys_once.is_none()
        {
            return Err(
                "S3 endpoint/bucket differs from saved configuration; enter one-time S3 Access & Secret Keys or save settings first so stored daemon S3 keys are never sent to an unsaved host (#92)."
                    .to_string(),
            );
        }
        if test_cfg.storage.local_path.is_none()
            && test_cfg.storage.s3_endpoint.is_none()
            && test_cfg.storage.smb_unc.is_some()
            && !same_smb_target
            && smb_pw_once.is_none()
        {
            return Err(
                "SMB target differs from saved configuration; enter a one-time SMB password or save settings first so DB2WORM_SMB_PASSWORD is never sent to an unsaved host (#92)."
                    .to_string(),
            );
        }

        test_cfg.validate_smb_transport_policy()?;

        let preflight = check_network_gate(&test_cfg)
            .await
            .map_err(|e| e.to_string())?;
        let clean_base =
            normalize_rel_path(&test_cfg.storage.subdir).map_err(|e| e.to_string())?;

        // Read-only local path check (never create arbitrary directories on unsaved paths, #92).
        let entry_count = if let Some(local_root) = &test_cfg.storage.local_path {
            let root_meta = tokio::fs::metadata(local_root).await.map_err(|e| {
                format!(
                    "Local storage path '{}' is not accessible: {e}",
                    local_root.display()
                )
            })?;
            if !root_meta.is_dir() {
                return Err(format!(
                    "Local storage path '{}' is not a directory.",
                    local_root.display()
                ));
            }
            let sub_path = if clean_base.is_empty() {
                local_root.clone()
            } else {
                local_root.join(&clean_base)
            };
            let mut count = 0usize;
            match tokio::fs::read_dir(&sub_path).await {
                Ok(mut rd) => {
                    while rd
                        .next_entry()
                        .await
                        .map_err(|e| {
                            format!(
                                "Local storage subdirectory '{}' is not readable: {e}",
                                sub_path.display()
                            )
                        })?
                        .is_some()
                    {
                        count += 1;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "Local storage subdirectory '{}' is not readable: {e}",
                        sub_path.display()
                    ));
                }
            }
            count
        } else {
            let is_s3 = test_cfg.storage.s3_endpoint.is_some();
            let backend = open_configured_storage_with_s3_override(
                &test_cfg,
                smb_pw.as_ref(),
                s3_keys_once,
            )
            .await
            .map_err(|e| e.to_string())?;
            let list_res = match backend.list_dir(&clean_base).await {
                Ok(entries) => Ok(entries.len()),
                Err(db2worm_storage::StorageError::NotFound(_))
                    if !is_s3 && !clean_base.is_empty() =>
                {
                    backend
                        .ensure_dir(&clean_base)
                        .await
                        .map(|()| 0)
                        .map_err(|e| e.to_string())
                }
                Err(e) => Err(e.to_string()),
            };
            let _ = backend.close().await;
            list_res?
        };
        let target_label = if let Some(p) = &test_cfg.storage.local_path {
            p.display().to_string()
        } else if let Some(ep) = &test_cfg.storage.s3_endpoint {
            format!(
                "{ep}/{}",
                test_cfg.storage.s3_bucket.as_deref().unwrap_or("")
            )
        } else {
            test_cfg
                .storage
                .smb_unc
                .clone()
                .unwrap_or_else(|| "storage".to_string())
        };
        let (ui_locale, _) = resolve_ui_prefs(&test_cfg, &headers, None);
        let summary = match ui_locale {
            Locale::En => format!(
                "Connection verified: {target_label} / {} ({entry_count} item(s) visible, network gate OK).",
                clean_base
            ),
            Locale::De => format!(
                "Verbindung erfolgreich: {target_label} / {} ({entry_count} Einträge sichtbar, Netzwerk-Gate OK).",
                clean_base
            ),
        };
        Ok((summary, preflight.warnings))
    }
    .await;

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let redact_all = |raw: &str| {
        let s1 = redact_secret(raw, smb_pw.as_ref());
        let s2 = redact_secret(&s1, s3_ak_once.as_ref());
        redact_secret(&s2, s3_sk_once.as_ref())
    };
    match outcome {
        Ok((summary, warnings)) => {
            let safe_summary = redact_all(&summary);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "storage.connection_test",
                    safe_summary.clone(),
                ));
            }
            Json(StorageTestResponse {
                ok: true,
                summary: safe_summary,
                warnings,
                elapsed_ms,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_all(&raw_err);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.connection_test",
                    "E_STORAGE_CONN",
                    safe_err.clone(),
                ));
            }
            Json(StorageTestResponse {
                ok: false,
                summary: safe_err,
                warnings: Vec::new(),
                elapsed_ms,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

/// Runs a live A/B storage upload speed benchmark (`POST /api/storage/benchmark-upload`) strictly
/// against the **saved** storage target (#92 anti-exfiltration: never sends stored Vault/env secrets
/// to arbitrary unsaved hosts), comparing Baseline (`64 KiB × 1 stream`) vs Paket A+B
/// (`Adaptive Large-MTU × 1..=4 streams`) with immediate `.part` cleanup before WORM Auto-Lock.
async fn benchmark_storage_upload_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StorageBenchmarkRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let saved_cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&saved_cfg, &headers, None);
    let mut bench_cfg = saved_cfg.clone();
    if let Some(adaptive) = req.profile_b_adaptive_large_mtu {
        bench_cfg.storage.smb_adaptive_large_mtu = adaptive;
    }
    if let Some(streams) = req.profile_b_parallel_streams {
        bench_cfg.storage.smb_parallel_streams =
            streams.clamp(1, db2worm_storage::SMB_MAX_PARALLEL_STREAMS);
    }
    let mut profile_b_enc_override = None;
    if let Some(raw_enc) = req
        .profile_b_smb_transport_encryption
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mode = match parse_smb_transport_encryption_strict(raw_enc) {
            Ok(m) => m,
            Err(err) => {
                let op_id = OperationId::new();
                return Json(StorageBenchmarkResponse {
                    ok: false,
                    summary: err,
                    next_step: Some(match ui_locale {
                        Locale::De => {
                            "Erlaubte Werte: 'required' oder 'auto_in_tailscale'.".to_string()
                        }
                        Locale::En => {
                            "Allowed values: 'required' or 'auto_in_tailscale'.".to_string()
                        }
                    }),
                    operation_id: op_id.to_string(),
                    report: None,
                })
                .into_response();
            }
        };
        let mut policy_check_cfg = bench_cfg.clone();
        policy_check_cfg.storage.smb_transport_encryption = mode;
        if let Err(err) = policy_check_cfg.validate_smb_transport_policy() {
            let op_id = OperationId::new();
            let next_step = match ui_locale {
                Locale::De => {
                    "auto_in_tailscale erfordert network_profile = 'tailscale_strict' und eine literale Tailscale-IPv4 (100.64.0.0/10) im gespeicherten SMB UNC-Pfad."
                        .to_string()
                }
                Locale::En => {
                    "auto_in_tailscale requires network_profile = 'tailscale_strict' and a literal Tailscale IPv4 (100.64.0.0/10) in the saved SMB UNC share."
                        .to_string()
                }
            };
            return Json(StorageBenchmarkResponse {
                ok: false,
                summary: err.to_string(),
                next_step: Some(next_step),
                operation_id: op_id.to_string(),
                report: None,
            })
            .into_response();
        }
        profile_b_enc_override = Some(mode);
    }
    let payload_mib = req
        .payload_mib
        .filter(|&v| v > 0)
        .unwrap_or(UPLOAD_AB_BENCHMARK_DEFAULT_MIB);

    let smb_pw = if let Some(pw) = req.smb_password_once.filter(|s| !s.is_empty()) {
        Some(SecretString::new(pw))
    } else {
        let dd = saved_cfg.data_dir.clone();
        tokio::task::spawn_blocking(move || resolve_secret(&dd, "DB2WORM_SMB_PASSWORD"))
            .await
            .ok()
            .flatten()
    };

    match run_storage_ab_upload_benchmark_with_options(
        &bench_cfg,
        smb_pw.as_ref(),
        payload_mib,
        profile_b_enc_override,
    )
    .await
    {
        Ok(report) => {
            let summary = match ui_locale {
                Locale::De => format!(
                    "A/B-Benchmark ({} MiB): Basis {:.1} MB/s ({:.1} Mbit/s) → Optimiert {:.1} MB/s ({:.1} Mbit/s) · Faktor {:.2}×",
                    report.payload_mib,
                    report.profile_a.mb_per_sec,
                    report.profile_a.mbit_per_sec,
                    report.profile_b.mb_per_sec,
                    report.profile_b.mbit_per_sec,
                    report.speedup_factor
                ),
                Locale::En => format!(
                    "A/B Benchmark ({} MiB): Baseline {:.1} MB/s ({:.1} Mbit/s) → Optimized {:.1} MB/s ({:.1} Mbit/s) · {:.2}×",
                    report.payload_mib,
                    report.profile_a.mb_per_sec,
                    report.profile_a.mbit_per_sec,
                    report.profile_b.mb_per_sec,
                    report.profile_b.mbit_per_sec,
                    report.speedup_factor
                ),
            };
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    report.operation_id,
                    "storage.ab_benchmark",
                    format!(
                        "{} ({}, chunk_b={} B, streams_b={}, smb_enc={}, diagnosis={})",
                        summary,
                        report.backend_kind,
                        report.profile_b.effective_chunk_bytes,
                        report.profile_b.active_streams,
                        report.smb_encryption_enforced.map_or("n/a", |v| if v {
                            "true"
                        } else {
                            "false"
                        }),
                        report
                            .diagnosis
                            .as_ref()
                            .map_or("none", |d| d.code.as_str())
                    ),
                ));
            }
            let op_id = report.operation_id.to_string();
            Json(StorageBenchmarkResponse {
                ok: true,
                summary,
                next_step: None,
                operation_id: op_id,
                report: Some(report),
            })
            .into_response()
        }
        Err(err) => {
            let op_id = OperationId::new();
            let safe_err = redact_secret(&err.to_string(), smb_pw.as_ref());
            let (summary, next_step) = format_storage_benchmark_error(&err, &safe_err, ui_locale);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.ab_benchmark",
                    "E_STORAGE_BENCHMARK",
                    safe_err,
                ));
            }
            Json(StorageBenchmarkResponse {
                ok: false,
                summary,
                next_step: Some(next_step),
                operation_id: op_id.to_string(),
                report: None,
            })
            .into_response()
        }
    }
}

/// Returns persisted A/B storage upload benchmark history (`GET /api/storage/benchmark-upload/history`),
/// ordered newest-first, loaded from `data_dir/upload_benchmarks.json`.
async fn benchmark_storage_upload_history_handler(State(state): State<Arc<AppState>>) -> Response {
    let data_dir = state.config_arc().data_dir.clone();
    let history_newest_first: Vec<UploadAbBenchmarkReport> =
        tokio::task::spawn_blocking(move || {
            UploadBenchmarkStore::load_newest_first(&data_dir).unwrap_or_default()
        })
        .await
        .unwrap_or_default();
    Json(serde_json::json!({
        "ok": true,
        "history": history_newest_first,
    }))
    .into_response()
}

fn format_storage_benchmark_error(
    err: &PipelineError,
    safe_cause: &str,
    locale: Locale,
) -> (String, String) {
    use db2worm_storage::StorageError;

    let next_step = match err {
        PipelineError::PreflightBlocked(_) => match locale {
            Locale::De => {
                "Nächster Schritt: Prüfe, ob Tailscale läuft und die Tailscale Ziel-IP zum NAS passt, oder wechsle das Netzwerkprofil auf ‚Air-Gapped Offline LAN‘."
            }
            Locale::En => {
                "Next step: Verify Tailscale is running and tailscale_target_ip matches your NAS, or switch Network Profile to 'Air-Gapped Offline LAN' if not using Tailscale."
            }
        },
        PipelineError::InvalidStorageConfig(_) => match locale {
            Locale::De => {
                "Nächster Schritt: Speichere zuerst die Zielspeicher-Einstellungen und hinterlege das SMB-/S3-Passwort im Tresor (oder gib oben ein Einmal-Passwort ein)."
            }
            Locale::En => {
                "Next step: Save your storage target settings first and store SMB/S3 credentials in the Secret Vault (or enter a one-time SMB password above)."
            }
        },
        PipelineError::Storage(StorageError::AccessDenied { .. }) => match locale {
            Locale::De => {
                "Nächster Schritt: Prüfe Schreib-/Löschrechte des NAS-Kontos für ‚_worm_probes/‘ (vor WORM-Auto-Lock) sowie SMB-Zugangsdaten bzw. S3-Bucket-Policy."
            }
            Locale::En => {
                "Next step: Verify NAS share write/delete permissions for '_worm_probes/' (before WORM auto-lock) and check SMB credentials or S3 bucket permissions."
            }
        },
        PipelineError::Storage(StorageError::Smb(msg))
            if msg
                .to_ascii_lowercase()
                .contains("tail verification mismatch") =>
        {
            match locale {
                Locale::De => {
                    "Nächster Schritt: Beim automatischen Resume wurde eine Abweichung am Dateiende erkannt. Prüfe NAS-Speicher/Cache und wiederhole den Benchmark mit 1 Stream oder ohne Large-MTU."
                }
                Locale::En => {
                    "Next step: Automatic resume detected a remote tail mismatch. Check NAS storage/cache health and retry with 1 stream or Adaptive Large-MTU disabled."
                }
            }
        }
        PipelineError::Storage(
            StorageError::Io(_) | StorageError::Smb(_) | StorageError::S3(_),
        ) => match locale {
            Locale::De => {
                "Nächster Schritt: Prüfe Netzwerkstabilität und Tailscale-Pfad (Direct vs. DERP), führe ‚Speicherverbindung testen‘ aus oder reduziere testweise auf 1 Stream bzw. ohne Large-MTU."
            }
            Locale::En => {
                "Next step: Check network stability and Tailscale path (Direct vs. DERP), run 'Test Storage Connection', or retry with 1 stream / Adaptive Large-MTU disabled."
            }
        },
        _ => match locale {
            Locale::De => {
                "Nächster Schritt: Führe ‚Speicherverbindung testen‘ aus und prüfe Verlauf oder Support-Paket anhand der Operation-ID."
            }
            Locale::En => {
                "Next step: Run 'Test Storage Connection' and inspect the History or Support Bundle using the operation ID."
            }
        },
    };

    let prefix = match locale {
        Locale::De => "A/B-Benchmark fehlgeschlagen",
        Locale::En => "A/B benchmark failed",
    };
    (format!("{prefix}: {safe_cause}"), next_step.to_string())
}

async fn test_smtp_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SmtpTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let clean = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let host = match clean(&req.host) {
        Some(h) => h,
        None => {
            return Json(SmtpTestResponse {
                ok: false,
                summary: "SMTP host is required.".to_string(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let port = match clean(&req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                return Json(SmtpTestResponse {
                    ok: false,
                    summary: format!("Invalid SMTP port '{raw}'."),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        },
        None => 587,
    };
    let from = clean(&req.from).unwrap_or_default();
    let to: Vec<String> = clean(&req.to)
        .map(|raw| {
            raw.split([',', ';', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if from.is_empty() || to.is_empty() {
        return Json(SmtpTestResponse {
            ok: false,
            summary: "SMTP 'From' and at least one recipient ('To') are required.".to_string(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let username = clean(&req.username).unwrap_or_default();
    let tls_mode = match clean(&req.tls_mode).as_deref() {
        Some("start_tls") => SmtpTlsMode::StartTls,
        Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
        Some("none") => SmtpTlsMode::None,
        _ => SmtpTlsMode::Auto,
    };
    let same_saved_host = cfg
        .notify
        .smtp
        .as_ref()
        .is_some_and(|s| s.host.eq_ignore_ascii_case(&host) && s.port == port);
    let pw_once = req
        .password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    if !username.is_empty() && pw_once.is_none() && !same_saved_host {
        return Json(SmtpTestResponse {
            ok: false,
            summary: "SMTP host/port differs from saved configuration; save Server & SMTP settings first so DB2WORM_SMTP_PASSWORD is never sent to an unsaved host (#92).".to_string(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let smtp_pw = pw_once.or_else(|| {
        if same_saved_host {
            resolve_secret(&cfg.data_dir, "DB2WORM_SMTP_PASSWORD")
        } else {
            None
        }
    });
    let notify_cfg = NotifyConfig {
        smtp: Some(SmtpConfig {
            host: host.clone(),
            port,
            username,
            password: smtp_pw.clone(),
            from,
            to: to.clone(),
            tls_mode,
        }),
        telegram: None,
        webhook_urls: Vec::new(),
        dead_man_switch_url: None,
        reminder_hours: cfg.notify.reminder_hours,
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
    };
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let send_res: Result<String, String> = async {
        let notifier = Notifier::new(notify_cfg).map_err(|e| e.to_string())?;
        let report = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "INFO".to_string(),
                title: format!("DB2WORM SMTP Test ({})", cfg.server.server_name),
                body: format!(
                    "This is a test email from DB2WORM on '{}' confirming SMTP delivery to {} (op={op_id}).",
                    cfg.server.server_name,
                    to.join(", ")
                ),
            })
            .await;
        if report.all_succeeded() {
            Ok(match ui_locale {
                Locale::De => format!(
                    "SMTP-Test-E-Mail erfolgreich über {host}:{port} an {} gesendet.",
                    to.join(", ")
                ),
                Locale::En => format!(
                    "SMTP test email delivered via {host}:{port} to {}.",
                    to.join(", ")
                ),
            })
        } else {
            Err(report
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "))
        }
    }
    .await;

    match send_res {
        Ok(summary) => {
            let safe = redact_secret(&summary, smtp_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "notify.smtp_test",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: true,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe = redact_secret(&raw_err, smtp_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "notify.smtp_test",
                    "E_SMTP_TEST",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: false,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct TelegramTestRequest {
    csrf_token: Option<String>,
    chat_id: Option<String>,
    bot_token_once: Option<String>,
}

async fn test_telegram_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TelegramTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let raw_chat = req.chat_id.as_deref().unwrap_or("").trim().to_string();
    let chat_id = match validate_telegram_chat_id(&raw_chat) {
        Ok(id) => id,
        Err(err) => {
            return Json(SmtpTestResponse {
                ok: false,
                summary: err,
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let bot_token_env = cfg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.bot_token_env.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_TELEGRAM_BOT_TOKEN_ENV.to_string());
    let tok_once = req
        .bot_token_once
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    let bot_token = tok_once.or_else(|| resolve_secret(&cfg.data_dir, &bot_token_env));
    let Some(token_secret) = bot_token else {
        let msg = match ui_locale {
            Locale::De => format!(
                "Telegram-Bot-Token fehlt: Bitte zuerst '{bot_token_env}' sicher im Tresor speichern oder einmalig im Feld eingeben."
            ),
            Locale::En => format!(
                "Telegram bot token missing: save '{bot_token_env}' to the Secret Vault or enter it once in the field."
            ),
        };
        return Json(SmtpTestResponse {
            ok: false,
            summary: msg,
            operation_id: op_id.to_string(),
        })
        .into_response();
    };
    let notify_cfg = NotifyConfig {
        telegram: Some(TelegramConfig {
            chat_id: chat_id.clone(),
            bot_token_env,
            bot_token: Some(token_secret.clone()),
            api_base_url: cfg
                .notify
                .telegram
                .as_ref()
                .and_then(|t| t.api_base_url.clone()),
        }),
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
        ..Default::default()
    };
    let send_res: Result<String, String> = async {
        let notifier = Notifier::new(notify_cfg).map_err(|e| e.to_string())?;
        let report = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "INFO".to_string(),
                title: format!("DB2WORM Telegram Test ({})", cfg.server.server_name),
                body: format!(
                    "Push notification test from DB2WORM on '{}' succeeded.",
                    cfg.server.server_name
                ),
            })
            .await;
        if report.all_succeeded() {
            Ok(match ui_locale {
                Locale::De => {
                    format!("Telegram-Testnachricht erfolgreich an Chat '{chat_id}' gesendet.")
                }
                Locale::En => format!("Telegram test message delivered to chat '{chat_id}'."),
            })
        } else {
            Err(report
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "))
        }
    }
    .await;

    match send_res {
        Ok(summary) => {
            let safe = redact_secret(&summary, Some(&token_secret));
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "notify.telegram_test",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: true,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe = redact_secret(&raw_err, Some(&token_secret));
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "notify.telegram_test",
                    "E_TELEGRAM_TEST",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: false,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct WebhooksTestRequest {
    csrf_token: Option<String>,
    webhook_urls: Option<String>,
}

async fn test_webhooks_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WebhooksTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let urls: Vec<String> = req
        .webhook_urls
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if urls.is_empty() {
        let msg = match ui_locale {
            Locale::De => "Bitte mindestens eine Webhook-URL (eine pro Zeile) eingeben.",
            Locale::En => "Please enter at least one webhook URL (one per line).",
        };
        return Json(SmtpTestResponse {
            ok: false,
            summary: msg.to_string(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let notify_cfg = NotifyConfig {
        webhook_urls: urls.clone(),
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
        ..Default::default()
    };
    let notifier = match Notifier::new(notify_cfg) {
        Ok(n) => n,
        Err(err) => {
            return Json(SmtpTestResponse {
                ok: false,
                summary: err.to_string(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let report = notifier
        .dispatch_report(&NotificationMessage {
            operation_id: op_id,
            severity: "INFO".to_string(),
            title: format!("DB2WORM Webhook Test ({})", cfg.server.server_name),
            body: format!(
                "Webhook push test from DB2WORM on '{}' succeeded.",
                cfg.server.server_name
            ),
        })
        .await;
    if report.all_succeeded() {
        let summary = match ui_locale {
            Locale::De => format!(
                "{} Webhook(s) erfolgreich zugestellt.",
                report.delivered_count
            ),
            Locale::En => format!(
                "Delivered test notification to {} webhook(s).",
                report.delivered_count
            ),
        };
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "notify.webhooks_test",
                summary.clone(),
            ));
        }
        Json(SmtpTestResponse {
            ok: true,
            summary,
            operation_id: op_id.to_string(),
        })
        .into_response()
    } else {
        let detail = report
            .errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "notify.webhooks_test",
                "E_WEBHOOK_TEST",
                detail.clone(),
            ));
        }
        Json(SmtpTestResponse {
            ok: false,
            summary: detail,
            operation_id: op_id.to_string(),
        })
        .into_response()
    }
}

struct ResolvedDbConn {
    engine: DatabaseEngine,
    host: String,
    port: Option<u16>,
    instance_name: Option<String>,
    username: Option<String>,
    password_env: Option<String>,
    password: Option<SecretString>,
    windows_auth: bool,
    encrypt_connection: bool,
    trust_server_certificate: bool,
    ca_cert_path: Option<PathBuf>,
    database_name: Option<String>,
}

fn resolve_db_env_password(
    data_dir: &std::path::Path,
    password_env: Option<&str>,
) -> Option<SecretString> {
    let env_key = password_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("DB2WORM_DB_PASSWORD");
    resolve_secret(data_dir, env_key)
}

fn resolve_db_connection_request(
    cfg: &DaemonConfig,
    req: &DbConnectionRequest,
) -> Result<ResolvedDbConn, String> {
    let clean_opt = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let once_pw = req
        .password_once
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    if let Some(conn_id) = clean_opt(&req.connection_id) {
        let conn = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
            .ok_or_else(|| format!("DBMS connection '{conn_id}' not found."))?;
        let pw = once_pw
            .or_else(|| resolve_db_env_password(&cfg.data_dir, conn.password_env.as_deref()));
        return Ok(ResolvedDbConn {
            engine: conn.engine,
            host: conn.host.clone(),
            port: conn.port,
            instance_name: conn.instance_name.clone(),
            username: conn.username.clone(),
            password_env: conn.password_env.clone(),
            password: pw,
            windows_auth: conn.windows_auth,
            encrypt_connection: conn.encrypt_connection,
            trust_server_certificate: conn.trust_server_certificate,
            ca_cert_path: conn.ca_cert_path.clone(),
            database_name: clean_opt(&req.database_name),
        });
    }

    if let Some(conf_name) = clean_opt(&req.configured_name) {
        let target = cfg
            .databases
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(&conf_name))
            .ok_or_else(|| format!("Configured database '{conf_name}' not found."))?;
        let pw = once_pw
            .or_else(|| resolve_db_env_password(&cfg.data_dir, target.password_env.as_deref()));
        return Ok(ResolvedDbConn {
            engine: target.engine,
            host: target.host.clone(),
            port: target.port,
            instance_name: target.instance_name.clone(),
            username: target.username.clone(),
            password_env: target.password_env.clone(),
            password: pw,
            windows_auth: target.windows_auth,
            encrypt_connection: true,
            trust_server_certificate: target.trust_server_certificate,
            ca_cert_path: target.ca_cert_path.clone(),
            database_name: Some(target.name.clone()),
        });
    }

    let engine = match req
        .engine
        .as_deref()
        .unwrap_or("mssql")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "postgresql" | "postgres" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = clean_opt(&req.host).ok_or_else(|| "Database host is required.".to_string())?;
    let port = match clean_opt(&req.port) {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Err(format!(
                    "Invalid TCP port '{raw}': expected integer 1..=65535."
                ));
            }
        },
    };
    let instance_name = clean_opt(&req.instance_name);
    let username = clean_opt(&req.username);
    let password_env = clean_opt(&req.password_env);
    if let Some(ref env_name) = password_env {
        validate_db_password_env_name(env_name)?;
    }
    let windows_auth = engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false);
    let encrypt_connection = req.encrypt_connection.unwrap_or(true);
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && req.trust_server_certificate.unwrap_or(false);
    // Only allow reusing a saved secret when endpoint, password_env ownership, AND TLS security
    // level strictly match (no cross-secret lookup or TLS downgrade, #20, #92).
    let matching_conns: Vec<_> = cfg
        .connections
        .iter()
        .filter(|c| {
            c.engine == engine
                && c.host.eq_ignore_ascii_case(&host)
                && c.port == port
                && c.instance_name.as_deref().map(str::to_ascii_lowercase)
                    == instance_name.as_deref().map(str::to_ascii_lowercase)
        })
        .collect();
    let matching_dbs: Vec<_> = cfg
        .databases
        .iter()
        .filter(|d| {
            d.engine == engine
                && d.host.eq_ignore_ascii_case(&host)
                && d.port == port
                && d.instance_name.as_deref().map(str::to_ascii_lowercase)
                    == instance_name.as_deref().map(str::to_ascii_lowercase)
        })
        .collect();
    let matches_saved_endpoint = !matching_conns.is_empty() || !matching_dbs.is_empty();
    let reusing_saved_secret = !windows_auth && once_pw.is_none();
    if reusing_saved_secret && password_env.is_some() && !matches_saved_endpoint {
        return Err(
            "Testing an unsaved database host requires a one-time password (or save the connection first) so daemon env secrets are never sent to arbitrary hosts (#92)."
                .to_string(),
        );
    }
    if reusing_saved_secret && matches_saved_endpoint {
        let req_env = password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD");
        let allowed_conn = matching_conns.iter().any(|c| {
            let saved_env = c
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DB2WORM_DB_PASSWORD");
            let env_ok = saved_env.eq_ignore_ascii_case(req_env);
            let tls_ok = !(c.encrypt_connection && !encrypt_connection);
            let trust_ok = !(engine == DatabaseEngine::MsSql
                && !c.trust_server_certificate
                && trust_server_certificate);
            !c.windows_auth && env_ok && tls_ok && trust_ok
        });
        let allowed_db = matching_dbs.iter().any(|d| {
            let saved_env = d
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DB2WORM_DB_PASSWORD");
            let env_ok = saved_env.eq_ignore_ascii_case(req_env);
            let trust_ok = !(engine == DatabaseEngine::MsSql
                && !d.trust_server_certificate
                && trust_server_certificate);
            // Legacy `[[databases]]` entries enforce TLS by default.
            !d.windows_auth && env_ok && encrypt_connection && trust_ok
        });
        if !allowed_conn && !allowed_db {
            return Err(
                "Refused reusing stored credentials: password_env, TLS encryption, or certificate trust must match the saved connection without downgrading security (#20)."
                    .to_string(),
            );
        }
    }
    let pw = once_pw.or_else(|| {
        if matches_saved_endpoint {
            resolve_db_env_password(&cfg.data_dir, password_env.as_deref())
        } else {
            None
        }
    });
    let ca_cert_path = matching_conns
        .iter()
        .find_map(|c| c.ca_cert_path.clone())
        .or_else(|| matching_dbs.iter().find_map(|d| d.ca_cert_path.clone()));
    Ok(ResolvedDbConn {
        engine,
        host,
        port,
        instance_name,
        username,
        password_env,
        password: pw,
        windows_auth,
        encrypt_connection,
        trust_server_certificate,
        ca_cert_path,
        database_name: clean_opt(&req.database_name),
    })
}

fn build_mssql_ui_config(conn: &ResolvedDbConn) -> Result<MsSqlConfig, String> {
    let auth = if conn.windows_auth {
        MsSqlAuth::WindowsIntegrated
    } else {
        let user = conn.username.clone().ok_or_else(|| {
            "SQL username is required when Windows Integrated Auth is unchecked.".to_string()
        })?;
        let pass = conn.password.clone().ok_or_else(|| {
            let env_hint = conn
                .password_env
                .as_deref()
                .unwrap_or("DB2WORM_DB_PASSWORD");
            format!(
                "Database password missing: set env var '{env_hint}' or enter a one-time test password."
            )
        })?;
        MsSqlAuth::SqlLogin {
            username: user,
            password: pass,
        }
    };
    Ok(MsSqlConfig {
        host: conn.host.clone(),
        port: conn.port,
        instance_name: conn.instance_name.clone(),
        auth,
        encrypt_connection: conn.encrypt_connection,
        trust_server_certificate: conn.trust_server_certificate,
        ca_cert_path: conn.ca_cert_path.clone(),
        hostname_in_certificate: None,
        connect_timeout_secs: 5,
        metadata_timeout_secs: 10,
        backup_timeout_secs: 30,
    })
}

async fn test_database_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let conn = match resolve_db_connection_request(&cfg, &req) {
        Ok(c) => c,
        Err(err) => {
            return Json(DbTestResponse {
                ok: false,
                summary: err,
                details: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };

    let result: Result<(String, Vec<String>), String> = match conn.engine {
        DatabaseEngine::MsSql => async {
            let ms_cfg = build_mssql_ui_config(&conn)?;
            let mut client = MsSqlClient::connect(&ms_cfg)
                .await
                .map_err(|e| e.to_string())?;
            let (ver, login, is_sysadmin) = client
                .server_banner()
                .await
                .map_err(|e| e.to_string())?;
            let first_line = ver.lines().next().unwrap_or(&ver).trim().to_string();
            let dbs = client
                .discover_databases()
                .await
                .map_err(|e| e.to_string())?;
            let mut details = vec![
                format!("Server: {first_line}"),
                format!(
                    "Login: {login} (sysadmin={})",
                    if is_sysadmin { "yes" } else { "no" }
                ),
                format!("Visible databases: {}", dbs.len()),
            ];
            if let Some(db_name) = &conn.database_name {
                let info = dbs
                    .iter()
                    .find(|d| d.name.eq_ignore_ascii_case(db_name))
                    .ok_or_else(|| {
                        format!("Database '{db_name}' not found on SQL Server '{}'.", conn.host)
                    })?;
                let planned = if cfg.mode == OperatingMode::Production {
                    BackupKind::Log
                } else {
                    BackupKind::Full
                };
                evaluate_database_readiness(info, planned).map_err(|e| e.to_string())?;
                let can_backup = client
                    .check_backup_privileges(db_name)
                    .await
                    .map_err(|e| e.to_string())?;
                if !can_backup {
                    return Err(format!(
                        "Login '{login}' lacks BACKUP DATABASE permission on '{db_name}'."
                    ));
                }
                details.push(format!(
                    "Database '{db_name}': {} | recovery={} | {} MiB | BACKUP privilege OK",
                    info.state,
                    info.recovery_model,
                    info.data_size_bytes / (1024 * 1024)
                ));
            }
            let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
            let summary = match ui_locale {
                Locale::En => format!(
                    "MS SQL connection verified ({}, {} database(s) visible).",
                    conn.host,
                    dbs.len()
                ),
                Locale::De => format!(
                    "MS SQL-Verbindung erfolgreich ({}, {} Datenbank(en) sichtbar).",
                    conn.host,
                    dbs.len()
                ),
            };
            Ok((summary, details))
        }
        .await,
        DatabaseEngine::PostgreSql => async {
            let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
            let mut pg_cfg = PgConfig::new(
                conn.host.clone(),
                port,
                conn.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                conn.password.clone(),
            )
            .with_command_timeout_secs(10);
            if !conn.encrypt_connection {
                pg_cfg.ssl_mode = "disable".to_string();
            }
            pg_cfg.ca_cert_path = conn.ca_cert_path.clone();
            let mut details = Vec::new();
            match check_pg_tool_version(&pg_cfg, "pg_dump").await {
                Ok(v) => details.push(format!("Client: {v}")),
                Err(e) => {
                    return Err(format!(
                        "PostgreSQL client `pg_dump` not found or failed: {e}"
                    ));
                }
            }
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => {
                    details.push(format!("Authenticated via psql ({} database(s) visible)", dbs.len()));
                    if let Some(db_name) = &conn.database_name {
                        let found = dbs
                            .iter()
                            .find(|d| {
                                db2worm_core::db_names_match(
                                    DatabaseEngine::PostgreSql,
                                    &d.name,
                                    db_name,
                                )
                            })
                            .ok_or_else(|| {
                                format!(
                                    "Database '{db_name}' not found on PostgreSQL server '{}:{port}'.",
                                    conn.host
                                )
                            })?;
                        details.push(format!(
                            "Database '{}': {} MiB",
                            found.name,
                            found.size_bytes / (1024 * 1024)
                        ));
                    }
                    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
                    let summary = match ui_locale {
                        Locale::En => format!(
                            "PostgreSQL connection verified ({}:{port}, {} database(s) visible).",
                            conn.host,
                            dbs.len()
                        ),
                        Locale::De => format!(
                            "PostgreSQL-Verbindung erfolgreich ({}:{port}, {} Datenbank(en) sichtbar).",
                            conn.host,
                            dbs.len()
                        ),
                    };
                    Ok((summary, details))
                }
                Err(db2worm_db_postgres::PgError::ToolNotFound(_)) => {
                    let clean_host = conn
                        .host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(&conn.host);
                    let addr = if clean_host.contains(':') {
                        format!("[{clean_host}]:{port}")
                    } else {
                        format!("{clean_host}:{port}")
                    };
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect((clean_host, port)),
                    )
                    .await
                    .map_err(|_| format!("TCP timeout connecting to {addr}"))?
                    .map_err(|e| format!("TCP connect failed to {addr}: {e}"))?;
                    details.push(
                        "TCP reachable (`psql` not installed for full auth & DB listing)."
                            .to_string(),
                    );
                    Ok((
                        format!("PostgreSQL TCP reachable at {addr} (install `psql` for full auth test)."),
                        details,
                    ))
                }
                Err(err) => Err(err.to_string()),
            }
        }
        .await,
    };

    match result {
        Ok((summary, details)) => {
            let safe_summary = redact_secret(&summary, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.test",
                    safe_summary.clone(),
                ));
            }
            Json(DbTestResponse {
                ok: true,
                summary: safe_summary,
                details,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_secret(&raw_err, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.test",
                    "E_DB_CONN",
                    safe_err.clone(),
                ));
            }
            Json(DbTestResponse {
                ok: false,
                summary: safe_err,
                details: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

async fn discover_databases_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let conn = match resolve_db_connection_request(&cfg, &req) {
        Ok(c) => c,
        Err(err) => {
            return Json(DbDiscoverResponse {
                ok: false,
                server_banner: String::new(),
                databases: Vec::new(),
                error: Some(err),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let default_port = match conn.engine {
        DatabaseEngine::MsSql => 1433,
        DatabaseEngine::PostgreSql => DEFAULT_POSTGRES_PORT,
    };
    let req_port = conn.port.unwrap_or(default_port);
    let configured_names: BTreeSet<String> = cfg
        .databases
        .iter()
        .filter(|d| {
            d.engine == conn.engine
                && d.host.eq_ignore_ascii_case(&conn.host)
                && d.port.unwrap_or(default_port) == req_port
        })
        .map(|d| db2worm_core::db_name_key(d.engine, &d.name))
        .collect();

    let result: Result<(String, Vec<DiscoveredDbItem>), String> = match conn.engine {
        DatabaseEngine::MsSql => {
            async {
                let ms_cfg = build_mssql_ui_config(&conn)?;
                let mut client = MsSqlClient::connect(&ms_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let (ver, _, _) = client.server_banner().await.map_err(|e| e.to_string())?;
                let banner = ver.lines().next().unwrap_or(&ver).trim().to_string();
                let dbs = client
                    .discover_databases()
                    .await
                    .map_err(|e| e.to_string())?;
                let items = dbs
                    .into_iter()
                    .map(|d| {
                        let lower = d.name.to_ascii_lowercase();
                        let is_system =
                            matches!(lower.as_str(), "master" | "model" | "msdb" | "tempdb");
                        DiscoveredDbItem {
                            already_configured: configured_names.contains(&lower),
                            name: d.name,
                            engine: "mssql".to_string(),
                            recovery_model: d.recovery_model,
                            state: d.state,
                            size_mib: d.data_size_bytes / (1024 * 1024),
                            is_system,
                        }
                    })
                    .collect();
                Ok((banner, items))
            }
            .await
        }
        DatabaseEngine::PostgreSql => {
            async {
                let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
                let mut pg_cfg = PgConfig::new(
                    conn.host.clone(),
                    port,
                    conn.username
                        .clone()
                        .unwrap_or_else(|| "postgres".to_string()),
                    conn.password.clone(),
                )
                .with_command_timeout_secs(10);
                if !conn.encrypt_connection {
                    pg_cfg.ssl_mode = "disable".to_string();
                }
                pg_cfg.ca_cert_path = conn.ca_cert_path.clone();
                let ver = check_pg_tool_version(&pg_cfg, "psql")
                    .await
                    .unwrap_or_else(|_| format!("PostgreSQL {}:{port}", conn.host));
                let dbs = discover_postgres_databases(&pg_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let items = dbs
                    .into_iter()
                    .map(|d| DiscoveredDbItem {
                        already_configured: configured_names.contains(&d.name),
                        is_system: d.name == "postgres",
                        name: d.name,
                        engine: "postgresql".to_string(),
                        recovery_model: "DUMP/WAL".to_string(),
                        state: "ONLINE".to_string(),
                        size_mib: d.size_bytes / (1024 * 1024),
                    })
                    .collect();
                Ok((ver, items))
            }
            .await
        }
    };

    match result {
        Ok((banner, databases)) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.discover",
                    format!(
                        "Discovered {} {:?} database(s) on {}",
                        databases.len(),
                        conn.engine,
                        conn.host
                    ),
                ));
            }
            Json(DbDiscoverResponse {
                ok: true,
                server_banner: banner,
                databases,
                error: None,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_secret(&raw_err, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.discover",
                    "E_DB_DISCOVER",
                    safe_err.clone(),
                ));
            }
            Json(DbDiscoverResponse {
                ok: false,
                server_banner: String::new(),
                databases: Vec::new(),
                error: Some(safe_err),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct LocalServersQuery {
    refresh: Option<String>,
}

const LOCAL_DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(15);

/// Non-destructive loopback-only (`127.0.0.1`) auto-discovery of local database servers
/// (SQL Server, PostgreSQL, and informational detection for MySQL/MariaDB, Oracle, MongoDB).
async fn local_db_servers_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LocalServersQuery>,
) -> Json<LocalDiscoveryReport> {
    if let Some(ref sim) = state.simulated_local_servers {
        return Json(LocalDiscoveryReport {
            scanned_at_utc: Utc::now(),
            host_os: format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
            servers: sim.clone(),
        });
    }
    let force_refresh = q
        .refresh
        .as_deref()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    const LOCAL_DISCOVERY_MIN_REFRESH: Duration = Duration::from_secs(2);
    if let Ok(guard) = state.local_discovery_cache.lock()
        && let Some((captured_at, cached)) = guard.as_ref()
        && captured_at.elapsed()
            < if force_refresh {
                LOCAL_DISCOVERY_MIN_REFRESH
            } else {
                LOCAL_DISCOVERY_CACHE_TTL
            }
    {
        return Json(cached.clone());
    }
    let report = discover_local_db_servers().await;
    if let Ok(mut guard) = state.local_discovery_cache.lock() {
        *guard = Some((Instant::now(), report.clone()));
    }
    Json(report)
}

const fn default_req_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct QuickSaveConnectionRequest {
    csrf_token: Option<String>,
    name: Option<String>,
    engine: String,
    host: String,
    port: Option<String>,
    instance_name: Option<String>,
    username: Option<String>,
    password_env: Option<String>,
    password_once: Option<String>,
    #[serde(default)]
    windows_auth: bool,
    #[serde(default = "default_req_true")]
    encrypt_connection: bool,
    #[serde(default)]
    trust_server_certificate: bool,
}

#[derive(Debug, Serialize)]
struct QuickSaveConnectionResponse {
    ok: bool,
    operation_id: String,
    connection_id: String,
    connection_name: String,
    engine: String,
    endpoint: String,
    summary: String,
}

/// Saves or updates a DBMS target connection atomically from inline recovery/setup wizards
/// (optionally storing its password encrypted in the local Secret Vault without logging secrets).
async fn quick_save_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<QuickSaveConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let engine = match req.engine.trim().to_ascii_lowercase().as_str() {
        "postgresql" | "postgres" => DatabaseEngine::PostgreSql,
        "mssql" | "sqlserver" | "ms_sql" => DatabaseEngine::MsSql,
        other => {
            return Json(QuickSaveConnectionResponse {
                ok: false,
                operation_id: op_id.to_string(),
                connection_id: String::new(),
                connection_name: String::new(),
                engine: String::new(),
                endpoint: String::new(),
                summary: format!(
                    "Unsupported database engine '{other}' (supported: mssql, postgresql)"
                ),
            })
            .into_response();
        }
    };
    let host = req.host.trim().to_string();
    if host.is_empty() {
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: "Host must not be empty.".to_string(),
        })
        .into_response();
    }
    let port = match req.port.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(QuickSaveConnectionResponse {
                    ok: false,
                    operation_id: op_id.to_string(),
                    connection_id: String::new(),
                    connection_name: String::new(),
                    engine: String::new(),
                    endpoint: String::new(),
                    summary: format!("Invalid port '{raw}' (expected 1..=65535)."),
                })
                .into_response();
            }
        },
    };
    let instance_name = if engine == DatabaseEngine::MsSql {
        req.instance_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        None
    };
    let windows_auth = engine == DatabaseEngine::MsSql && req.windows_auth;
    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let endpoint = match (&instance_name, port) {
        (Some(inst), Some(p)) => format!(r"{host}\{inst}:{p}"),
        (Some(inst), None) => format!(r"{host}\{inst}"),
        (None, Some(p)) => format!("{host}:{p}"),
        (None, None) => host.clone(),
    };
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("Recovery {:?} ({endpoint})", engine));
    let id = slugify_id(&name);
    let prev = current
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&id));
    if let Some(existing) = prev {
        let same_host = existing.host.eq_ignore_ascii_case(&host);
        let same_port = existing.port == port;
        let same_instance = existing
            .instance_name
            .as_deref()
            .unwrap_or("")
            .eq_ignore_ascii_case(instance_name.as_deref().unwrap_or(""));
        if existing.engine != engine || !same_host || !same_port || !same_instance {
            return Json(QuickSaveConnectionResponse {
                ok: false,
                operation_id: op_id.to_string(),
                connection_id: String::new(),
                connection_name: String::new(),
                engine: String::new(),
                endpoint: String::new(),
                summary: format!(
                    "A saved connection with ID '{id}' already exists for a different endpoint (engine/host/port/instance). Choose a distinct name."
                ),
            })
            .into_response();
        }
    }
    let mut password_env = req
        .password_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| prev.and_then(|p| p.password_env.clone()));
    let raw_pw = req
        .password_once
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    if !windows_auth && raw_pw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&id));
    }
    if let Some(ref key) = password_env
        && let Err(e) = validate_db_password_env_name(key)
    {
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: format!("Rejected secret key name: {e}"),
        })
        .into_response();
    }

    let conn = DbmsConnectionConfig {
        id: id.clone(),
        name: name.clone(),
        engine,
        host,
        port,
        instance_name,
        windows_auth,
        username,
        password_env: password_env.clone(),
        encrypt_connection: req.encrypt_connection,
        trust_server_certificate: engine == DatabaseEngine::MsSql && req.trust_server_certificate,
        ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
        sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
        enabled: prev.is_none_or(|p| p.enabled),
    };

    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(&id));
    candidate.connections.push(conn);

    if let Err(err) = candidate.validate() {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "connections.quick_save",
            "E_DB_CONFIG",
            err.to_string(),
        ));
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: format!("Rejected DBMS connection: {err}"),
        })
        .into_response();
    }

    // Validate & persist the Vault secret BEFORE saving config so failed secret writes never
    // leave a broken connection persisted (#73).
    let mut vault_note = String::new();
    if !windows_auth && let (Some(key), Some(pw)) = (password_env, raw_pw) {
        if let Err(err) = validate_secret_key(&key) {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "connections.quick_save",
                "E_SECRET_KEY",
                err.to_string(),
            ));
            return Json(QuickSaveConnectionResponse {
                ok: false,
                operation_id: op_id.to_string(),
                connection_id: String::new(),
                connection_name: String::new(),
                engine: String::new(),
                endpoint: String::new(),
                summary: format!("Rejected secret key name: {err}"),
            })
            .into_response();
        }
        let dd = candidate.data_dir.clone();
        match tokio::task::spawn_blocking(move || save_secret(&dd, &key, &pw)).await {
            Ok(Ok(saved_key)) => {
                vault_note = format!(" (password encrypted in Vault under {saved_key})");
            }
            Ok(Err(err)) => {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "connections.quick_save",
                    "E_VAULT_SAVE",
                    err.to_string(),
                ));
                return Json(QuickSaveConnectionResponse {
                    ok: false,
                    operation_id: op_id.to_string(),
                    connection_id: String::new(),
                    connection_name: String::new(),
                    engine: String::new(),
                    endpoint: String::new(),
                    summary: format!("Storing password in Vault failed (config unchanged): {err}"),
                })
                .into_response();
            }
            Err(join_err) => {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "connections.quick_save",
                    "E_VAULT_SAVE",
                    join_err.to_string(),
                ));
                return Json(QuickSaveConnectionResponse {
                    ok: false,
                    operation_id: op_id.to_string(),
                    connection_id: String::new(),
                    connection_name: String::new(),
                    engine: String::new(),
                    endpoint: String::new(),
                    summary: format!("Vault worker failed (config unchanged): {join_err}"),
                })
                .into_response();
            }
        }
    }

    if let Err(err) = save_config_async(candidate.clone(), state.config_path.clone()).await {
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: format!("Failed to save DBMS connection: {err}"),
        })
        .into_response();
    }

    state.replace_config(candidate.clone());
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "connections.quick_save",
            format!("Saved DBMS connection '{id}' ({engine:?} @ {endpoint})"),
        ));
    }

    Json(QuickSaveConnectionResponse {
        ok: true,
        operation_id: op_id.to_string(),
        connection_id: id,
        connection_name: name.clone(),
        engine: format!("{engine:?}"),
        endpoint,
        summary: format!("Saved target connection '{name}'{vault_note}."),
    })
    .into_response()
}

async fn remove_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<RemoveDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let name = form.name.trim().to_string();
    let before = candidate.databases.len();
    candidate
        .databases
        .retain(|d| !d.name.eq_ignore_ascii_case(&name));
    let removed = before.saturating_sub(candidate.databases.len());

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.remove",
                    format!("Removed {removed} database target(s) matching '{name}'"),
                ));
            }
            render_settings_page(
                &candidate,
                &state,
                ui_locale,
                ui_theme,
                format!("Removed database target '{name}' (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("Failed to update config: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn backup_now_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let enabled_dbs = cfg.databases.iter().any(|d| d.enabled);
    let enabled_jobs: Vec<String> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled)
        .map(|j| j.id.clone())
        .collect();
    // Dispatch enabled [[jobs]] AND/OR legacy [[databases]] via JobCoordinator so Section 6 works
    // for modern multi-server jobs and closing the browser tab never aborts an active run (#61, #126).
    let mut op_ids = Vec::new();
    for job_id in &enabled_jobs {
        op_ids.push(
            state
                .coordinator
                .spawn_named_job(Arc::clone(&state), job_id.clone(), action)
                .to_string(),
        );
    }
    if enabled_dbs || enabled_jobs.is_empty() {
        op_ids.push(
            state
                .coordinator
                .spawn_action(Arc::clone(&state), action)
                .to_string(),
        );
    }
    let has_targets = enabled_dbs || !enabled_jobs.is_empty();
    let first_op = op_ids.first().cloned().unwrap_or_default();
    let msg = if has_targets {
        if op_ids.len() == 1 {
            format!(
                "Backup started in background (op={first_op}). Track live progress at /jobs/{first_op}."
            )
        } else {
            format!(
                "{} backup job(s) started in background (ops={}). Track live progress at /jobs/{first_op}.",
                op_ids.len(),
                op_ids.join(", ")
            )
        }
    } else {
        format!(
            "Backup dispatched in background (op={first_op}, status: /jobs/{first_op}) — Warning: No enabled databases or backup jobs configured."
        )
    };
    let flash_id = state.push_flash(msg, !has_targets);
    build_prg_redirect("/settings", ui_locale, ui_theme, &flash_id, None)
}

async fn restore_test_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let enabled_dbs = cfg.databases.iter().any(|d| d.enabled);
    let enabled_jobs: Vec<String> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled)
        .map(|j| j.id.clone())
        .collect();
    let mut op_ids = Vec::new();
    for job_id in &enabled_jobs {
        op_ids.push(
            state
                .coordinator
                .spawn_named_job(
                    Arc::clone(&state),
                    job_id.clone(),
                    ScheduledAction::RestoreTest,
                )
                .to_string(),
        );
    }
    if enabled_dbs || enabled_jobs.is_empty() {
        op_ids.push(
            state
                .coordinator
                .spawn_action(Arc::clone(&state), ScheduledAction::RestoreTest)
                .to_string(),
        );
    }
    let has_targets = enabled_dbs || !enabled_jobs.is_empty();
    let first_op = op_ids.first().cloned().unwrap_or_default();
    let msg = if has_targets {
        if op_ids.len() == 1 {
            format!(
                "Restore test started in background (op={first_op}). Track live progress at /jobs/{first_op}."
            )
        } else {
            format!(
                "{} restore test(s) started in background (ops={}). Track live progress at /jobs/{first_op}.",
                op_ids.len(),
                op_ids.join(", ")
            )
        }
    } else {
        format!(
            "Restore test dispatched in background (op={first_op}, status: /jobs/{first_op}) — Warning: No enabled databases or backup jobs configured."
        )
    };
    let flash_id = state.push_flash(msg, !has_targets);
    build_prg_redirect("/settings", ui_locale, ui_theme, &flash_id, None)
}

async fn cutover_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<CutoverForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let is_flag = |opt: &Option<String>| {
        opt.as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };

    // Optional safe return to TEST mode (for maintenance or re-testing).
    if is_flag(&form.switch_to_test) {
        let _cfg_guard = state.config_write_lock.lock().await;
        let mut fresh = state.config_snapshot();
        fresh.mode = OperatingMode::Test;
        return match save_config_async(fresh.clone(), state.config_path.clone()).await {
            Ok(()) => {
                state.replace_config(fresh.clone());
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "cutover.returned_to_test",
                        "Switched operating mode back to TEST (COPY_ONLY FULL only)",
                    ));
                }
                let msg = match ui_locale {
                    Locale::De => format!(
                        "Betriebsmodus auf TEST zurückgestellt (nur noch COPY_ONLY FULL, op={op_id})."
                    ),
                    Locale::En => format!(
                        "Operating mode switched back to TEST (COPY_ONLY FULL only, op={op_id})."
                    ),
                };
                render_settings_page(&fresh, &state, ui_locale, ui_theme, msg, false)
                    .into_response()
            }
            Err(err) => render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                format!("Failed to switch mode: {err} (op={op_id})"),
                true,
            )
            .into_response(),
        };
    }

    let enabled_dbs: Vec<_> = current.databases.iter().filter(|d| d.enabled).collect();
    let enabled_jobs: Vec<_> = current.jobs.iter().filter(|j| j.enabled).collect();

    // Option B: Direct activation on a new server without any competing backup tool (still enforces
    // recovery_key_confirmed when encrypt_archives = true, valid config, and >=1 enabled DB or Job).
    if is_flag(&form.direct_fresh_server) {
        if !is_flag(&form.fresh_server_confirmed) {
            let msg = match ui_locale {
                Locale::De => format!(
                    "Umstellung blockiert: Bitte bestätige, dass kein konkurrierendes Backup-Tool (z. B. SqlBak) aktiv ist (op={op_id})."
                ),
                Locale::En => format!(
                    "Activation blocked: please confirm that no competing backup tool (e.g., SqlBak) is running on this server (op={op_id})."
                ),
            };
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
        if enabled_dbs.is_empty() && enabled_jobs.is_empty() {
            let msg = match ui_locale {
                Locale::De => format!(
                    "Umstellung blockiert: Mindestens eine aktivierte Datenbank oder ein Backup-Job ist erforderlich (op={op_id})."
                ),
                Locale::En => format!(
                    "Activation blocked: at least one enabled database target or backup job is required (op={op_id})."
                ),
            };
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
        let _cfg_guard = state.config_write_lock.lock().await;
        let mut fresh = state.config_snapshot();
        fresh.mode = OperatingMode::Production;
        if let Err(err) = fresh.validate() {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "cutover.blocked",
                    "E_CUTOVER_CONFIG",
                    err.to_string(),
                ));
            }
            return render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                format!("Activation blocked: {err} (op={op_id})"),
                true,
            )
            .into_response();
        }
        if !is_flag(&form.confirm_worm_locked_space) {
            let proj = {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                compute_worm_projection_sync(&fresh, Some(OperatingMode::Production), Some(&cat))
            };
            if proj.estimate.exceeds_warn_threshold {
                let msg = format_worm_confirm_required_error(&proj, ui_locale, op_id);
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "cutover.blocked",
                        "E_CUTOVER_WORM_SPACE",
                        msg.clone(),
                    ));
                }
                return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                    .into_response();
            }
        }
        return match save_config_async(fresh.clone(), state.config_path.clone()).await {
            Ok(()) => {
                state.replace_config(fresh.clone());
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "cutover.direct_activated",
                        "Production mode activated directly for fresh server (no competing backup tool confirmed)",
                    ));
                }
                let msg = match ui_locale {
                    Locale::De => format!(
                        "Produktionsbetrieb aktiviert! Geplante FULL-, DIFF- und LOG-Sicherungen laufen nun automatisch (op={op_id})."
                    ),
                    Locale::En => format!(
                        "Production mode activated! Scheduled FULL, DIFF, and LOG backups are now active (op={op_id})."
                    ),
                };
                render_settings_page(&fresh, &state, ui_locale, ui_theme, msg, false)
                    .into_response()
            }
            Err(err) => render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                format!("Cutover blocked: {err} (op={op_id})"),
                true,
            )
            .into_response(),
        };
    }

    let minutes_since_foreign = match form
        .minutes_since_foreign
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<i64>() {
            Ok(v) => Some(v),
            Err(_) => {
                return render_settings_page(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    format!("Cutover blocked: invalid minutes_since_foreign '{raw}' (op={op_id})"),
                    true,
                )
                .into_response();
            }
        },
        None => None,
    };
    let pre = CutoverPreconditions {
        nas_restore_verified: is_flag(&form.nas_restore_verified),
        foreign_tool_disabled_confirmed: is_flag(&form.foreign_tool_disabled),
        minutes_since_last_foreign_backup: minutes_since_foreign,
    };

    let mut sm = CutoverStateMachine::default();
    if let Err(err) = sm.begin(pre) {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER",
                err.to_string(),
            ));
        }
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("{err} (op={op_id})"),
            true,
        )
        .into_response();
    }

    if enabled_dbs.is_empty() && enabled_jobs.is_empty() {
        let msg = format!(
            "Cutover blocked: at least one enabled database target is required before activating Production mode (op={op_id})."
        );
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER_NO_DBS",
                msg.clone(),
            ));
        }
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let mut candidate = current.clone();
    candidate.mode = OperatingMode::Production;
    if let Err(err) = candidate.validate() {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER_CONFIG",
                err.to_string(),
            ));
        }
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("Cutover blocked: {err} (op={op_id})"),
            true,
        )
        .into_response();
    }
    if !is_flag(&form.confirm_worm_locked_space) {
        let proj = {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            compute_worm_projection_sync(&candidate, Some(OperatingMode::Production), Some(&cat))
        };
        if proj.estimate.exceeds_warn_threshold {
            let msg = format_worm_confirm_required_error(&proj, ui_locale, op_id);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "cutover.blocked",
                    "E_CUTOVER_WORM_SPACE",
                    msg.clone(),
                ));
            }
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
    }

    // Dispatch Guided 3-Step Cutover (Option B) onto the daemon-owned JobCoordinator so:
    // - Closing the browser tab never aborts a multi-GB FULL/LOG cutover,
    // - `running_count` and `execution_lock` protect against shutdown & concurrent updates,
    // - Named `[[jobs]]` run with `allow_cutover_override = true` in Test mode (#126).
    let cutover_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::FullRegular,
        "cutover:option_b".to_string(),
        move |bg_state, bg_op_id| async move {
            let snap = bg_state.config_snapshot();
            let bg_enabled_dbs: Vec<_> = snap.databases.iter().filter(|d| d.enabled).collect();
            let bg_enabled_jobs: Vec<_> = snap.jobs.iter().filter(|j| j.enabled).collect();
            let mut full_succeeded = Vec::new();
            let mut full_failed = Vec::new();
            let opts = JobExecutionOptions {
                operation_id: Some(bg_op_id),
                ..JobExecutionOptions::default()
            };

            if !bg_enabled_dbs.is_empty() {
                let s = execute_scheduled_action_with_job_options(
                    &snap,
                    &bg_state.catalog,
                    ScheduledAction::FullRegular,
                    true,
                    &opts,
                )
                .await;
                full_succeeded.extend(s.succeeded_dbs);
                full_failed.extend(s.failed_dbs);
            }
            for job in &bg_enabled_jobs {
                let s = execute_named_backup_job_with_options(
                    &snap,
                    &bg_state.catalog,
                    &job.id,
                    ScheduledAction::FullRegular,
                    bg_op_id,
                    true,
                )
                .await;
                full_succeeded.extend(s.succeeded_dbs);
                full_failed.extend(s.failed_dbs);
            }
            let full_ok = full_failed.is_empty() && !full_succeeded.is_empty();
            if let Err(err) = sm.on_regular_full_result(full_ok) {
                let detail = full_failed
                    .iter()
                    .map(|(db, e)| format!("{db}: {e}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = format!("{err} ({detail}, op={bg_op_id})");
                if let Ok(cat) = bg_state.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        bg_op_id,
                        "cutover.rollback",
                        "E_CUTOVER_FULL_FAILED",
                        msg,
                    ));
                }
                return ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::FullRegular,
                    succeeded_dbs: full_succeeded,
                    failed_dbs: if full_failed.is_empty() {
                        vec![("cutover".to_string(), err.to_string())]
                    } else {
                        full_failed
                    },
                    preflight_warnings: Vec::new(),
                    alert_decision: "cutover_full_rollback".to_string(),
                    dead_man_pinged: false,
                };
            }

            let has_legacy_mssql = bg_enabled_dbs
                .iter()
                .any(|d| d.engine == DatabaseEngine::MsSql);
            let mssql_jobs: Vec<_> = bg_enabled_jobs
                .iter()
                .filter(|j| {
                    j.schedule.log_enabled
                        && snap
                            .connections
                            .iter()
                            .find(|c| c.id.eq_ignore_ascii_case(&j.connection_id))
                            .is_some_and(|c| c.engine == DatabaseEngine::MsSql)
                })
                .collect();
            let mut log_failed = Vec::new();
            let log_ok = if has_legacy_mssql || !mssql_jobs.is_empty() {
                let mut log_succeeded = Vec::new();
                if has_legacy_mssql {
                    let s = execute_scheduled_action_with_job_options(
                        &snap,
                        &bg_state.catalog,
                        ScheduledAction::Log,
                        true,
                        &opts,
                    )
                    .await;
                    log_succeeded.extend(s.succeeded_dbs);
                    log_failed.extend(s.failed_dbs);
                }
                for job in &mssql_jobs {
                    let s = execute_named_backup_job_with_options(
                        &snap,
                        &bg_state.catalog,
                        &job.id,
                        ScheduledAction::Log,
                        bg_op_id,
                        true,
                    )
                    .await;
                    log_succeeded.extend(s.succeeded_dbs);
                    log_failed.extend(s.failed_dbs);
                }
                log_failed.is_empty() && !log_succeeded.is_empty()
            } else {
                true
            };
            if let Err(err) = sm.on_first_log_result(log_ok) {
                let detail = log_failed
                    .iter()
                    .map(|(db, e)| format!("{db}: {e}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = format!("{err} ({detail}, op={bg_op_id})");
                if let Ok(cat) = bg_state.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        bg_op_id,
                        "cutover.rollback",
                        "E_CUTOVER_LOG_FAILED",
                        msg,
                    ));
                }
                return ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::Log,
                    succeeded_dbs: full_succeeded,
                    failed_dbs: if log_failed.is_empty() {
                        vec![("cutover".to_string(), err.to_string())]
                    } else {
                        log_failed
                    },
                    preflight_warnings: Vec::new(),
                    alert_decision: "cutover_log_rollback".to_string(),
                    dead_man_pinged: false,
                };
            }

            let _cfg_guard = bg_state.config_write_lock.lock().await;
            let mut fresh_candidate = bg_state.config_snapshot();
            fresh_candidate.mode = sm.operating_mode();
            match save_config_async(fresh_candidate.clone(), bg_state.config_path.clone()).await {
                Ok(()) => {
                    bg_state.replace_config(fresh_candidate);
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            bg_op_id,
                            "cutover.activated",
                            "Production mode activated after verified regular FULL and first LOG cutover",
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::FullRegular,
                        succeeded_dbs: full_succeeded,
                        failed_dbs: Vec::new(),
                        preflight_warnings: Vec::new(),
                        alert_decision: "cutover_activated".to_string(),
                        dead_man_pinged: false,
                    }
                }
                Err(err) => {
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            bg_op_id,
                            "cutover.blocked",
                            "E_CUTOVER_CONFIG",
                            err.to_string(),
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::FullRegular,
                        succeeded_dbs: full_succeeded,
                        failed_dbs: vec![("config".to_string(), err.to_string())],
                        preflight_warnings: Vec::new(),
                        alert_decision: "cutover_config_failed".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    );

    let msg = match ui_locale {
        Locale::De => format!(
            "Geführte 3-Schritt-Umstellung (reguläres FULL + erstes LOG) im Hintergrund gestartet (op={cutover_op_id}). Status unter /jobs/{cutover_op_id} oder Verlauf."
        ),
        Locale::En => format!(
            "Guided 3-step cutover (regular FULL + first LOG) started in background (op={cutover_op_id}). Track live progress at /jobs/{cutover_op_id} or History."
        ),
    };
    render_settings_page_async(current, Arc::clone(&state), ui_locale, ui_theme, msg, false)
        .await
        .into_response()
}

async fn reconstruct_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));

    // Run catalog reconstruction on the daemon-owned JobCoordinator so browser disconnects never
    // abort NAS scans and errors are redacted before logging (#119, #126).
    let recon_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        "catalog:reconstruct".to_string(),
        move |bg_state, bg_op_id| async move {
            let bg_cfg = bg_state.config_snapshot();
            let smb_pw = resolve_secret(&bg_cfg.data_dir, "DB2WORM_SMB_PASSWORD");
            let result: Result<usize, String> = async {
                check_network_gate(&bg_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let backend = open_configured_storage(&bg_cfg, smb_pw.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let diag_res = reconstruct_all_timelines_with_diagnostics(
                    backend.as_ref(),
                    &bg_cfg.storage.subdir,
                )
                .await
                .map_err(|e| e.to_string());
                let _ = backend.close().await;
                let diag = diag_res?;
                let root = normalize_rel_path(&bg_cfg.storage.subdir).map_err(|e| e.to_string())?;
                let target_id = bg_cfg.storage.target_id.clone();
                let st_bg = Arc::clone(&bg_state);
                let imported = tokio::task::spawn_blocking(move || -> Result<usize, String> {
                    let mut items = Vec::new();
                    for tl in &diag.timelines {
                        let fallback_db_dir =
                            join_rel(&root, &sanitize_identifier(&tl.database_name));
                        for m in &tl.manifests {
                            let rel = if let Some(dir) = tl.manifest_dirs.get(&m.backup_id) {
                                join_rel(dir, &m.archive_file_name)
                            } else {
                                let tier_dir = join_rel(&fallback_db_dir, m.backup_kind.as_str());
                                join_rel(&tier_dir, &m.archive_file_name)
                            };
                            items.push((rel, m));
                        }
                    }
                    let batch: Vec<(&str, &str, &db2worm_core::BackupManifest)> = items
                        .iter()
                        .map(|(rel, m)| (target_id.as_str(), rel.as_str(), *m))
                        .collect();
                    let cat = st_bg.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let count = cat
                        .record_backups_batch(&batch)
                        .map_err(|e| e.to_string())?;
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        bg_op_id,
                        "catalog.reconstruct",
                        format!("Reconstructed {count} backup manifest(s) from NAS"),
                    ));
                    Ok(count)
                })
                .await
                .map_err(|e| e.to_string())??;
                Ok(imported)
            }
            .await;

            match result {
                Ok(count) => ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::RestoreTest,
                    succeeded_dbs: vec![format!("reconstructed:{count}")],
                    failed_dbs: Vec::new(),
                    preflight_warnings: Vec::new(),
                    alert_decision: "catalog_reconstructed".to_string(),
                    dead_man_pinged: false,
                },
                Err(raw_err) => {
                    let safe_err = redact_secret(&raw_err, smb_pw.as_ref());
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            bg_op_id,
                            "catalog.reconstruct",
                            "E_CATALOG_RECONSTRUCT",
                            safe_err.clone(),
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::RestoreTest,
                        succeeded_dbs: Vec::new(),
                        failed_dbs: vec![("catalog".to_string(), safe_err)],
                        preflight_warnings: Vec::new(),
                        alert_decision: "catalog_reconstruct_failed".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    );

    let msg = match ui_locale {
        Locale::De => format!(
            "Katalog-Rekonstruktion vom NAS im Hintergrund gestartet (op={recon_op_id}). Status unter /jobs/{recon_op_id} oder Verlauf."
        ),
        Locale::En => format!(
            "Catalog reconstruction from NAS started in background (op={recon_op_id}). Track progress at /jobs/{recon_op_id} or History."
        ),
    };
    render_settings_page_async(cfg, Arc::clone(&state), ui_locale, ui_theme, msg, false)
        .await
        .into_response()
}

async fn worm_probe_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    // Accept optional one-time in-memory SMB password from Quick-Test form; fallback to env or encrypted Secret Vault.
    let smb_pw = extract_urlencoded_field(&body, "smb_password_once")
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD"));

    let result: Result<(WormProtectionLevel, Option<u64>, Vec<String>), String> = async {
        let preflight = check_network_gate(&cfg).await.map_err(|e| e.to_string())?;
        let backend = open_configured_storage(&cfg, smb_pw.as_ref())
            .await
            .map_err(|e| e.to_string())?;
        let probe_res = run_worm_probe(
            backend.as_ref(),
            &cfg.storage.subdir,
            Duration::from_secs(0),
        )
        .await
        .map_err(|e| e.to_string());
        let _ = backend.close().await;
        let probe = probe_res?;
        let clamped = cfg.storage.vendor_profile.clamp_level(probe.detected_level);
        // Persist observed WORM level for this target so subsequent backups reflect real probe state (#29).
        save_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id, clamped);

        // If the vendor profile has a delayed auto-lock grace period (e.g. Synology 600s) and immediate
        // probe has not locked yet, schedule an asynchronous follow-up probe honoring the grace period (#29).
        let grace_secs = cfg
            .storage
            .vendor_profile
            .assess(cfg.locale)
            .recommended_autolock_secs
            .unwrap_or(0);
        let probe_key = format!(
            "{}::{}",
            cfg.storage.target_id.trim().to_ascii_lowercase(),
            cfg.storage.subdir.trim().to_ascii_lowercase()
        );
        let pending_grace = if grace_secs > 0
            && cfg.storage.local_path.is_none()
            && clamped == WormProtectionLevel::Standard
        {
            let inserted = state
                .active_worm_probes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(probe_key.clone());
            if inserted {
                let bg_cfg = cfg.clone();
                let bg_state = Arc::clone(&state);
                let bg_pw = smb_pw.clone();
                let probes_arc = Arc::clone(&state.active_worm_probes);
                tokio::spawn(async move {
                    struct ProbeKeyGuard(Arc<Mutex<HashSet<String>>>, String);
                    impl Drop for ProbeKeyGuard {
                        fn drop(&mut self) {
                            self.0
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&self.1);
                        }
                    }
                    let _probe_guard = ProbeKeyGuard(probes_arc, probe_key);
                    if let Ok(bg_backend) = open_configured_storage(&bg_cfg, bg_pw.as_ref()).await {
                        let delayed_res = run_worm_probe(
                            bg_backend.as_ref(),
                            &bg_cfg.storage.subdir,
                            Duration::from_secs(grace_secs),
                        )
                        .await;
                        let _ = bg_backend.close().await;
                        if let Ok(delayed) = delayed_res {
                            let delayed_level = bg_cfg
                                .storage
                                .vendor_profile
                                .clamp_level(delayed.detected_level);
                            save_observed_worm_level(
                                &bg_cfg.data_dir,
                                &bg_cfg.storage.target_id,
                                delayed_level,
                            );
                            let cat = bg_state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                            let _ = cat.record_audit_event(&AuditEvent::success(
                                OperationId::new(),
                                "storage.worm_probe_delayed",
                                format!(
                                    "Delayed WORM probe ({grace_secs}s grace) observed: {delayed_level:?}"
                                ),
                            ));
                        }
                    }
                });
            }
            Some(grace_secs)
        } else {
            None
        };
        Ok((clamped, pending_grace, preflight.warnings))
    }
    .await;

    match result {
        Ok((level, pending_grace, warnings)) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "storage.worm_probe",
                    format!("Active WORM probe completed: {level:?}"),
                ));
            }
            let suffix = pending_grace
                .map(|s| format!(" (delayed confirmation scheduled after {s}s auto-lock grace)"))
                .unwrap_or_default();
            let warn_suffix = if warnings.is_empty() {
                String::new()
            } else {
                format!(" | Warnings: {}", warnings.join("; "))
            };
            render_settings_page(
                &cfg,
                &state,
                ui_locale,
                ui_theme,
                format!(
                    "WORM Probe Result: {}{suffix}{warn_suffix} (op={op_id}).",
                    level.label(ui_locale)
                ),
                false,
            )
            .into_response()
        }
        Err(err) => {
            let safe_err = redact_secret(&err, smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.worm_probe",
                    "E_WORM_PROBE",
                    safe_err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state,
                ui_locale,
                ui_theme,
                format!("WORM probe failed: {safe_err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

async fn test_upload_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<TestUploadForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    // Prefer one-time RAM password from form if provided; otherwise fall back to env or encrypted Secret Vault.
    let smb_pw = form
        .smb_password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD"));

    match upload_worm_test_file(&cfg, smb_pw.as_ref(), None, form.note.as_deref()).await {
        Ok(report) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    report.operation_id,
                    "storage.test_upload",
                    format!(
                        "Uploaded & SHA-256 verified WORM test file '{}' ({} B in {} ms, {})",
                        report.remote_rel_path,
                        report.size_bytes,
                        report.upload_elapsed_ms,
                        report.throughput_summary
                    ),
                ));
            }
            let warn_suffix = if report.preflight_warnings.is_empty() {
                String::new()
            } else {
                format!(" | Warnings: {}", report.preflight_warnings.join("; "))
            };
            let msg = match ui_locale {
                Locale::En => format!(
                    "WORM test file uploaded & SHA-256 verified: {} ({} B in {} ms, {}, sha256={}..., op={}){warn_suffix}. Verify on your NAS that deletion is blocked once auto-lock expires.",
                    report.remote_rel_path,
                    report.size_bytes,
                    report.upload_elapsed_ms,
                    report.throughput_summary,
                    &report.sha256[..12],
                    report.operation_id
                ),
                Locale::De => format!(
                    "WORM-Testdatei hochgeladen & SHA-256 verifiziert: {} ({} B in {} ms, {}, sha256={}..., op={}){warn_suffix}. Prüfe auf dem NAS, dass Löschen nach Ablauf der Auto-Lock-Frist blockiert ist.",
                    report.remote_rel_path,
                    report.size_bytes,
                    report.upload_elapsed_ms,
                    report.throughput_summary,
                    &report.sha256[..12],
                    report.operation_id
                ),
            };
            render_settings_page(&cfg, &state, ui_locale, ui_theme, msg, false).into_response()
        }
        Err(err) => {
            let op_id = OperationId::new();
            let safe_err = redact_secret(&err.to_string(), smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.test_upload",
                    "E_TEST_UPLOAD",
                    safe_err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state,
                ui_locale,
                ui_theme,
                format!("WORM test file upload failed: {safe_err} (op={op_id})"),
                true,
            )
            .into_response()
        }
    }
}

fn redact_config_for_preview(cfg: &DaemonConfig) -> String {
    let mut redacted = cfg.clone();
    redacted.storage.s3_endpoint = redacted
        .storage
        .s3_endpoint
        .as_deref()
        .map(redact_url_for_log);
    redacted.notify.webhook_urls = redacted
        .notify
        .webhook_urls
        .iter()
        .map(|u| redact_url_for_log(u))
        .collect();
    redacted.notify.dead_man_switch_url = redacted
        .notify
        .dead_man_switch_url
        .as_deref()
        .map(redact_url_for_log);
    if let Some(ref mut smtp) = redacted.notify.smtp {
        smtp.password = None;
    }
    if let Some(ref mut tg) = redacted.notify.telegram {
        tg.bot_token = None;
        tg.api_base_url = tg.api_base_url.as_deref().map(redact_url_for_log);
    }
    for job in &mut redacted.jobs {
        job.notifications.dead_man_switch_url = job
            .notifications
            .dead_man_switch_url
            .as_deref()
            .map(redact_url_for_log);
    }
    redacted
        .to_pretty_toml()
        .unwrap_or_else(|e| format!("# error rendering config: {e}"))
}

fn render_settings_page(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let config_path = state.config_path.as_path();
    let csrf_token = state.csrf_token.as_str();
    let auth_active = state.admin_token.is_some();
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let config_toml = redact_config_for_preview(cfg);
    let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/db2wormd"));
    let systemd_unit = render_systemd_unit(&bin, config_path, &cfg.data_dir);
    let windows_cmds = render_windows_service_commands(&bin, config_path);

    let (
        heading_settings,
        heading_databases,
        heading_actions,
        heading_test_upload,
        hint_test_upload,
        heading_cutover,
        btn_save,
        btn_add_db,
        btn_remove,
        btn_backup_now,
        btn_restore_test,
        btn_reconstruct,
        btn_worm_probe,
        btn_test_upload,
        btn_cutover,
    ) = match locale {
        Locale::En => (
            "Settings & Service Setup",
            "Configured Database Targets",
            "Maintenance & Manual Actions",
            "Quick Storage & WORM Test (No Database Required)",
            "Select 'Air-Gapped Offline LAN' above if not using Tailscale, or set the matching Tailscale Target IP. For S3 Object Lock, set DB2WORM_S3_ACCESS_KEY and DB2WORM_S3_SECRET_KEY in your environment. Both buttons below share the optional one-time SMB password (kept in RAM only, never saved).",
            "Guided Test -> Production Cutover",
            "Save Settings",
            "Add / Update Database",
            "Remove",
            "Run Backup Now",
            "Run Restore Test",
            "Reconstruct Catalog from NAS",
            "Run WORM Probe",
            "Send WORM Test File",
            "Activate Production Mode",
        ),
        Locale::De => (
            "Einstellungen & Dienst-Einrichtung",
            "Konfigurierte Datenbankziele",
            "Wartung & Manuelle Aktionen",
            "Schnelltest: WORM-Testdatei & Probe (ohne Datenbank)",
            "Ohne Tailscale oben 'Air-Gapped Offline LAN' wählen, sonst passende Tailscale Target IP eintragen. Für S3 Object Lock bitte DB2WORM_S3_ACCESS_KEY und DB2WORM_S3_SECRET_KEY als Umgebungsvariablen setzen. Beide Buttons unten nutzen das optionale Einmal-SMB-Passwort (nur im RAM, nie gespeichert).",
            "Geführte Test -> Produktion-Umstellung",
            "Einstellungen speichern",
            "Datenbank hinzufügen / aktualisieren",
            "Entfernen",
            "Backup jetzt starten",
            "Restore-Test starten",
            "Katalog vom NAS rekonstruieren",
            "WORM-Probe ausführen",
            "WORM-Testdatei senden",
            "Produktionsbetrieb aktivieren",
        ),
    };

    // Single-load SecretVault snapshot per settings render (eliminates ~21x redundant AES-GCM disk decrypts, #126).
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();

    let configured_databases: Vec<ConfiguredDbView> = cfg
        .databases
        .iter()
        .map(|d| {
            let endpoint = match (&d.instance_name, d.port) {
                (Some(inst), _) => format!("{}\\{inst}", d.host),
                (None, Some(p)) => format!("{}:{p}", d.host),
                (None, None) => d.host.clone(),
            };
            let secret_ready = if d.windows_auth {
                true
            } else {
                let env_name = d
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                vault_snap.source_for(env_name).is_configured()
            };
            let auth = if d.windows_auth {
                "Windows Integrated (SSPI)".to_string()
            } else {
                format!(
                    "{} (env: {})",
                    d.username.as_deref().unwrap_or("—"),
                    d.password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD")
                )
            };
            ConfiguredDbView {
                name: d.name.clone(),
                engine: format!("{:?}", d.engine),
                endpoint,
                auth,
                secret_ready,
                enabled: d.enabled,
            }
        })
        .collect();

    let active_storage_type = if cfg.storage.local_path.is_some() {
        "local"
    } else if cfg
        .storage
        .s3_endpoint
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        "s3"
    } else {
        "smb"
    }
    .to_string();

    let smb_src = vault_snap.source_for("DB2WORM_SMB_PASSWORD");
    let smb_password_env_set = smb_src.is_configured();
    let s3_ak_env = cfg
        .storage
        .s3_access_key_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_S3_ACCESS_KEY");
    let s3_sk_env = cfg
        .storage
        .s3_secret_key_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_S3_SECRET_KEY");
    let s3_ak_src = vault_snap.source_for(s3_ak_env);
    let s3_sk_src = vault_snap.source_for(s3_sk_env);
    let s3_keys_env_set = s3_ak_src.is_configured() && s3_sk_src.is_configured();
    let seven_zip_src = vault_snap.source_for("DB2WORM_7Z_PASSWORD");
    let seven_zip_password_env_set = seven_zip_src.is_configured();
    let vault_keys = vault_snap.keys();
    let vault_file_display = vault_file_path(&cfg.data_dir).display().to_string();
    let has_enabled_targets =
        cfg.databases.iter().any(|d| d.enabled) || cfg.jobs.iter().any(|j| j.enabled);
    let enabled_enc_jobs: Vec<_> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled && j.compression.encrypt)
        .collect();
    // Match DaemonConfig::validate() (`config.rs:364-365`) so checklist readiness never disagrees with Cutover.
    let cutover_encryption_enabled = cfg.encrypt_archives || !enabled_enc_jobs.is_empty();
    let cutover_archive_passwords_ready = (!cfg.encrypt_archives || seven_zip_password_env_set)
        && enabled_enc_jobs.iter().all(|j| {
            let key = j.compression.password_env.trim();
            !key.is_empty() && vault_snap.source_for(key).is_configured()
        });
    let storage_secret_ready = match active_storage_type.as_str() {
        "local" => true,
        "s3" => s3_keys_env_set,
        _ => smb_password_env_set,
    };
    let install_mode_label = match detect_platform_install_mode(config_path) {
        crate::updater::TargetPlatform::WindowsMsi => "Windows MSI Service",
        crate::updater::TargetPlatform::WindowsPortable => "Windows Portable ZIP",
        crate::updater::TargetPlatform::LinuxTarGz => "Linux Service / Binary",
    }
    .to_string();

    let now_utc = Utc::now();
    let next_runs_summary = format_next_runs_summary(cfg, now_utc, locale);

    let cfg_mode = match cfg.mode {
        OperatingMode::Test => "test",
        OperatingMode::Production => "production",
    };

    let smtp_src = vault_snap.source_for("DB2WORM_SMTP_PASSWORD");
    let smtp_password_env_set = smtp_src.is_configured();
    let smtp = cfg.notify.smtp.as_ref();
    let tg_env_name = cfg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.bot_token_env.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_TELEGRAM_BOT_TOKEN_ENV);
    let tg_src = vault_snap.source_for(tg_env_name);
    let telegram_token_env_set = tg_src.is_configured();
    let cfg_telegram_chat_id = cfg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.chat_id.clone())
        .unwrap_or_default();
    let cfg_timezone_is_preset = PRESET_TIMEZONES
        .iter()
        .any(|z| z.eq_ignore_ascii_case(cfg.server.timezone.trim()));
    let backup_now_tier_label = match cfg.mode {
        OperatingMode::Test => "COPY_ONLY FULL",
        OperatingMode::Production => "FULL",
    }
    .to_string();
    let cfg_smtp_tls_mode = match smtp.map(|s| s.tls_mode).unwrap_or_default() {
        SmtpTlsMode::Auto => "auto",
        SmtpTlsMode::StartTls => "start_tls",
        SmtpTlsMode::ImplicitTls => "implicit_tls",
        SmtpTlsMode::None => "none",
    }
    .to_string();

    let cat_opt = open_catalog_if_exists(&cfg.data_dir);
    let worm_proj_current = compute_worm_projection_sync(cfg, None, cat_opt.as_ref());
    let worm_proj_prod =
        compute_worm_projection_sync(cfg, Some(OperatingMode::Production), cat_opt.as_ref());
    let worm_lock_summary_current = format_worm_locked_space_summary(&worm_proj_current, locale);
    let worm_lock_warn_current = worm_proj_current.estimate.exceeds_warn_threshold;
    let worm_lock_summary_prod = format_worm_locked_space_summary(&worm_proj_prod, locale);
    let worm_lock_warn_prod = worm_proj_prod.estimate.exceeds_warn_threshold;
    let worm_lock_over_quota_prod = worm_proj_prod.estimate.exceeds_free_quota;

    let (lzlab_selftest_ok, lzlab_selftest_summary) = {
        let cache_path = cfg.data_dir.join(LZLAB_SELFTEST_CACHE_FILE);
        let pin = cfg
            .lzlab
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if cache_path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&cache_path)
            && let Ok(rep) = serde_json::from_str::<db2worm_archiver::LzLabSelfTestReport>(&raw)
            && rep.capabilities.validate_contract().is_ok()
            && pin.is_none_or(|p| rep.binary_sha256.eq_ignore_ascii_case(p))
        {
            let short_sha: String = rep.binary_sha256.chars().take(12).collect();
            let simd = rep.capabilities.simd_summary();
            (
                true,
                if locale == Locale::De {
                    format!(
                        "LZLab v{} verifiziert (SHA-256 {}…, SIMD: {}, self-test {} ms)",
                        rep.capabilities.version, short_sha, simd, rep.duration_ms
                    )
                } else {
                    format!(
                        "LZLab v{} verified (SHA-256 {}…, SIMD: {}, self-test {} ms)",
                        rep.capabilities.version, short_sha, simd, rep.duration_ms
                    )
                },
            )
        } else {
            (false, String::new())
        }
    };

    render_template(SettingsTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/settings".to_string(),
        page_title: if locale == Locale::De {
            "Einstellungen"
        } else {
            "Settings"
        }
        .to_string(),
        heading_settings: heading_settings.to_string(),
        heading_databases: heading_databases.to_string(),
        heading_actions: heading_actions.to_string(),
        heading_test_upload: heading_test_upload.to_string(),
        hint_test_upload: hint_test_upload.to_string(),
        heading_cutover: heading_cutover.to_string(),
        btn_save: btn_save.to_string(),
        btn_add_db: btn_add_db.to_string(),
        btn_remove: btn_remove.to_string(),
        btn_backup_now: btn_backup_now.to_string(),
        btn_restore_test: btn_restore_test.to_string(),
        btn_reconstruct: btn_reconstruct.to_string(),
        btn_worm_probe: btn_worm_probe.to_string(),
        btn_test_upload: btn_test_upload.to_string(),
        btn_cutover: btn_cutover.to_string(),
        configured_databases,
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        status_message,
        status_is_error,
        active_storage_type,
        smb_password_env_set,
        smb_secret_source: smb_src.as_str().to_string(),
        s3_keys_env_set,
        s3_ak_env: s3_ak_env.to_string(),
        s3_sk_env: s3_sk_env.to_string(),
        s3_ak_source: s3_ak_src.as_str().to_string(),
        s3_sk_source: s3_sk_src.as_str().to_string(),
        seven_zip_password_env_set,
        seven_zip_secret_source: seven_zip_src.as_str().to_string(),
        smtp_password_env_set,
        smtp_secret_source: smtp_src.as_str().to_string(),
        telegram_token_env: tg_env_name.to_string(),
        telegram_token_env_set,
        telegram_secret_source: tg_src.as_str().to_string(),
        vault_keys,
        vault_file_display,
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        cfg_update_channel: cfg.updates.channel.as_str().to_string(),
        cfg_update_repo: cfg.updates.repo.clone(),
        install_mode_label,
        cfg_encrypt_archives: cfg.encrypt_archives,
        cutover_encryption_enabled,
        cutover_archive_passwords_ready,
        has_enabled_targets,
        storage_secret_ready,
        next_runs_summary,
        cfg_server_name: cfg.server.server_name.clone(),
        cfg_server_role: cfg.server.role.as_str().to_string(),
        cfg_timezone: cfg.server.timezone.clone(),
        cfg_timezone_is_preset,
        backup_now_tier_label,
        cfg_health_check_enabled: cfg.server.health_check_enabled,
        cfg_min_free_disk_gb: cfg.server.min_free_disk_gb,
        cfg_alert_on_server_down: cfg.server.alert_on_server_down,
        cfg_alert_on_db_health_error: cfg.server.alert_on_db_health_error,
        cfg_smtp_host: smtp.map(|s| s.host.clone()).unwrap_or_default(),
        cfg_smtp_port: smtp.map(|s| s.port).unwrap_or(587),
        cfg_smtp_username: smtp.map(|s| s.username.clone()).unwrap_or_default(),
        cfg_smtp_from: smtp.map(|s| s.from.clone()).unwrap_or_default(),
        cfg_smtp_to: smtp.map(|s| s.to.join(", ")).unwrap_or_default(),
        cfg_smtp_tls_mode,
        cfg_mode: cfg_mode.to_string(),
        cfg_quota_gb: cfg.storage.quota_gb,
        cfg_retention_days: cfg.storage.retention_days,
        cfg_worm_lock_days: cfg.storage.worm_lock_days,
        worm_lock_summary_current,
        worm_lock_warn_current,
        worm_lock_summary_prod,
        worm_lock_warn_prod,
        worm_lock_over_quota_prod,
        cfg_full_hour_utc: cfg.schedule.full_hour_utc,
        cfg_full_minute_utc: cfg.schedule.full_minute_utc,
        cfg_diff_start_hour_utc: cfg.schedule.diff_start_hour_utc,
        cfg_diff_end_hour_utc: cfg.schedule.diff_end_hour_utc,
        cfg_diff_interval_hours: cfg.schedule.diff_interval_hours,
        cfg_diff_minute_utc: cfg.schedule.diff_minute_utc,
        cfg_log_interval_minutes: cfg.schedule.log_interval_minutes,
        cfg_log_offset_minute: cfg.schedule.log_offset_minute,
        cfg_restore_test_enabled: cfg.schedule.restore_test_enabled,
        cfg_allow_restore_test_on_source_server: cfg.schedule.allow_restore_test_on_source_server,
        cfg_restore_test_weekday: cfg.schedule.restore_test_weekday,
        cfg_restore_test_hour_utc: cfg.schedule.restore_test_hour_utc,
        cfg_restore_test_minute_utc: cfg.schedule.restore_test_minute_utc,
        cfg_recovery_key_confirmed: cfg.recovery_key_confirmed,
        cfg_lzlab_enabled_beta: cfg.lzlab.enabled_beta,
        cfg_lzlab_binary_path: cfg
            .lzlab
            .binary_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        cfg_lzlab_expected_sha256: cfg.lzlab.expected_sha256.clone().unwrap_or_default(),
        cfg_lzlab_max_memory_mib: cfg
            .lzlab
            .max_memory_mib
            .map(|m| m.to_string())
            .unwrap_or_default(),
        cfg_lzlab_audit_threads: cfg
            .lzlab
            .audit_threads
            .map(|t| t.to_string())
            .unwrap_or_default(),
        lzlab_selftest_ok,
        lzlab_selftest_summary,
        cfg_network_profile: match cfg.network_profile {
            NetworkProfile::TailscaleStrict => "tailscale_strict",
            NetworkProfile::OfflineLan => "offline_lan",
        }
        .to_string(),
        cfg_tailscale_target_ip: cfg.tailscale_target_ip.clone().unwrap_or_default(),
        cfg_vendor_profile: vendor_profile_slug(cfg.storage.vendor_profile).to_string(),
        cfg_smb_unc: cfg.storage.smb_unc.clone().unwrap_or_default(),
        cfg_smb_username: cfg.storage.smb_username.clone().unwrap_or_default(),
        cfg_smb_transport_encryption: cfg.storage.smb_transport_encryption.as_str().to_string(),
        cfg_smb_adaptive_large_mtu: cfg.storage.smb_adaptive_large_mtu,
        cfg_smb_parallel_streams: cfg.storage.smb_parallel_streams,
        cfg_remote_verify_mode: cfg.storage.remote_verify_mode.as_str().to_string(),
        cfg_local_path: cfg
            .storage
            .local_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        cfg_s3_endpoint: cfg.storage.s3_endpoint.clone().unwrap_or_default(),
        cfg_s3_region: cfg.storage.s3_region.clone().unwrap_or_default(),
        cfg_s3_bucket: cfg.storage.s3_bucket.clone().unwrap_or_default(),
        cfg_s3_object_lock_mode: match cfg.storage.s3_object_lock_mode {
            Some(db2worm_storage::S3ObjectLockMode::Governance) => "governance",
            Some(db2worm_storage::S3ObjectLockMode::Compliance) => "compliance",
            None => "",
        }
        .to_string(),
        cfg_subdir: cfg.storage.subdir.clone(),
        cfg_webhook_urls: cfg.notify.webhook_urls.join("\n"),
        cfg_telegram_chat_id,
        cfg_dead_man_switch_url: cfg.notify.dead_man_switch_url.clone().unwrap_or_default(),
        csrf_token: csrf_token.to_string(),
        auth_active,
        config_toml,
        systemd_unit,
        windows_cmds,
    })
}

async fn export_backups_csv(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    // Offload full-catalog CSV serialization to Tokio's blocking pool using scalar SQL columns
    // (avoids deserializing multi-KB `manifest_json` blobs for every row, #33, #104).
    let st = Arc::clone(&state);
    let csv_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::fmt::Write as _;
        let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let rows = cat
            .list_backup_csv_rows()
            .map_err(|err| format!("Failed to export backup inventory: {err}"))?;
        let mut csv = String::with_capacity(80 + rows.len().saturating_mul(160));
        csv.push_str("backup_id,database,kind,created_utc,size_bytes,sha256,worm_level,rel_path\n");
        for row in rows {
            let ts = DateTime::<Utc>::from_timestamp(row.created_at_epoch, 0)
                .map_or_else(String::new, |d| d.to_rfc3339());
            let worm = format!("{:?}", row.verified_worm_level);
            let _ = writeln!(
                csv,
                "{},{},{},{},{},{},{},{}",
                csv_escape_field(&row.backup_id),
                csv_escape_field(&row.database_name),
                csv_escape_field(&row.backup_kind),
                csv_escape_field(&ts),
                row.archive_size_bytes,
                csv_escape_field(&row.archive_sha256),
                csv_escape_field(&worm),
                csv_escape_field(&row.rel_path),
            );
        }
        Ok(csv)
    })
    .await
    .map_err(|e| format!("Failed to export backup inventory: {e}"))
    .and_then(|r| r);

    let csv = match csv_res {
        Ok(c) => c,
        Err(msg) => return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response(),
    };

    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-backups.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

fn format_export_events_error(op_id: OperationId, detail: &str) -> String {
    ActionableError::new(
        op_id,
        "E_EXPORT_EVENTS",
        format!("Failed to export audit events: {detail}"),
        "Retry the export, inspect daemon logs with this operation_id, and run `db2wormd doctor` to verify catalog database health.",
    )
    .to_string()
}

async fn export_events_csv(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let search_query = params.q.unwrap_or_default().trim().to_string();
    let outcome = parse_audit_outcome_filter(params.outcome.as_deref());
    let sort_by = AuditSortField::parse_or_default(params.sort.as_deref());
    let sort_dir = SortDirection::parse_or_default(params.dir.as_deref());

    let st = Arc::clone(&state);
    let q_bg = (!search_query.is_empty()).then_some(search_query);
    let csv_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::fmt::Write as _;
        let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let rows = cat
            .query_audit_events(&AuditEventQuery {
                search_query: q_bg.as_deref(),
                outcome,
                sort_by,
                sort_dir,
                limit: MAX_EXPORT_AUDIT_EVENTS,
            })
            .map_err(|err| err.to_string())?;
        let mut csv = String::with_capacity(80 + rows.len().saturating_mul(160));
        csv.push_str("timestamp_utc,operation_id,action,outcome,error_code,detail\n");
        for ev in rows {
            let ts = ev.timestamp_utc.to_rfc3339();
            let op = ev.operation_id.to_string();
            let outcome_str = audit_outcome_as_str(ev.outcome);
            let err_code = ev.error_code.as_deref().unwrap_or("");
            let _ = writeln!(
                csv,
                "{},{},{},{},{},{}",
                csv_escape_field(&ts),
                csv_escape_field(&op),
                csv_escape_field(&ev.action),
                csv_escape_field(outcome_str),
                csv_escape_field(err_code),
                csv_escape_field(&ev.detail),
            );
        }
        Ok(csv)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);

    let csv = match csv_res {
        Ok(c) => c,
        Err(msg) => {
            tracing::error!(
                operation_id = %op_id,
                error = %msg,
                "Audit events CSV export failed"
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format_export_events_error(op_id, &msg),
            )
                .into_response();
        }
    };

    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-events.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

async fn export_config_toml(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let cfg = state.config_arc();
    // Always redact webhook URLs, Dead-Man's-Switch tokens, and URL userinfo on export (#119).
    let body = redact_config_for_preview(&cfg);
    (
        [
            (header::CONTENT_TYPE, "application/toml; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm.toml\"",
            ),
        ],
        body,
    )
        .into_response()
}

async fn export_restore_tests_json(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let st = Arc::clone(&state);
    let body = tokio::task::spawn_blocking(move || {
        let tests = {
            let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
            cat.list_restore_tests(1_000).unwrap_or_default()
        };
        serde_json::to_string_pretty(&tests).unwrap_or_else(|_| "[]".to_string())
    })
    .await
    .unwrap_or_else(|_| "[]".to_string());
    (
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-restore-tests.json\"",
            ),
        ],
        body,
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct SupportBundleQuery {
    days: Option<u16>,
    include_doctor: Option<String>,
    include_doctor_present: Option<String>,
}

async fn export_support_bundle_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<SupportBundleQuery>,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let include_doctor = match query
        .include_doctor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => false,
        Some(_) => true,
        None => query.include_doctor_present.as_deref() != Some("1"),
    };
    let opts = crate::support::SupportBundleOptions {
        window_days: query
            .days
            .unwrap_or(crate::support::DEFAULT_SUPPORT_WINDOW_DAYS),
        include_doctor,
        ..Default::default()
    };
    let cfg = state.config_arc();
    let live_jobs = state.coordinator.list_jobs_snapshot(50);
    let mut bundle =
        crate::support::generate_support_bundle(&cfg, &state.config_path, Some(live_jobs), &opts)
            .await;
    let filename = crate::support::default_support_bundle_filename(bundle.generated_at_utc);
    let body = match bundle.to_bounded_pretty_json(crate::support::MAX_SUPPORT_BUNDLE_JSON_BYTES) {
        Ok(json) => json,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed serializing support bundle: {err}"),
            )
                .into_response();
        }
    };
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::success(
            OperationId::new(),
            "diagnostics.support_bundle_exported",
            format!(
                "Exported sanitized support bundle (window={}d, include_doctor={}, bytes={}, redacted_secrets={}, redacted_ips={})",
                bundle.window_days,
                include_doctor,
                body.len(),
                bundle.redaction_summary.secrets_redacted,
                bundle.redaction_summary.ips_redacted
                    + bundle.redaction_summary.tailscale_ips_redacted
            ),
        ));
    }
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
    }
    resp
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

fn fmt_opt_time(t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(
        || "—".to_string(),
        |dt| dt.format("%Y-%m-%d %H:%M").to_string(),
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
        _ => NasVendorProfile::SynologyWriteOnce,
    }
}

fn build_connection_views(cfg: &DaemonConfig) -> Vec<DbmsConnectionView> {
    let vault = SecretVault::load(&cfg.data_dir).unwrap_or_default();
    build_connection_views_with_vault(cfg, &vault)
}

fn build_connection_views_with_vault(
    cfg: &DaemonConfig,
    vault: &SecretVault,
) -> Vec<DbmsConnectionView> {
    cfg.connections
        .iter()
        .map(|c| {
            let endpoint = match (&c.instance_name, c.port) {
                (Some(inst), _) => format!("{}\\{inst}", c.host),
                (None, Some(p)) => format!("{}:{p}", c.host),
                (None, None) => c.host.clone(),
            };
            let secret_ready = if c.windows_auth {
                true
            } else {
                let env_name = c
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                vault.source_for(env_name).is_configured()
            };
            let auth = if c.windows_auth {
                "Windows SSPI".to_string()
            } else {
                format!(
                    "{} (env: {})",
                    c.username.as_deref().unwrap_or("—"),
                    c.password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD")
                )
            };
            let engine_slug = match c.engine {
                DatabaseEngine::MsSql => "mssql",
                DatabaseEngine::PostgreSql => "postgresql",
            }
            .to_string();
            DbmsConnectionView {
                id: c.id.clone(),
                name: c.name.clone(),
                engine: format!("{:?}", c.engine),
                engine_slug,
                host: c.host.clone(),
                port_input: c.port.map(|p| p.to_string()).unwrap_or_default(),
                instance_name: c.instance_name.clone().unwrap_or_default(),
                username: c.username.clone().unwrap_or_default(),
                password_env: c.password_env.clone().unwrap_or_default(),
                windows_auth: c.windows_auth,
                endpoint,
                encrypt_connection: c.encrypt_connection,
                trust_server_certificate: c.trust_server_certificate,
                auth,
                secret_ready,
            }
        })
        .collect()
}

fn build_job_summary_views(cfg: &DaemonConfig, locale: Locale) -> Vec<BackupJobSummaryView> {
    let now = Utc::now();
    let full_act = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    cfg.jobs
        .iter()
        .map(|j| {
            let conn_name = cfg
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&j.connection_id))
                .map(|c| c.name.clone())
                .unwrap_or_else(|| {
                    if j.connection_id.is_empty() {
                        "—".to_string()
                    } else {
                        j.connection_id.clone()
                    }
                });
            let databases_label = match j.selection_mode {
                DatabaseSelectionMode::AllNonSystem => match locale {
                    Locale::De => "Alle Nicht-System-DBs".to_string(),
                    Locale::En => "All Non-System DBs".to_string(),
                },
                DatabaseSelectionMode::Selected => {
                    if j.selected_databases.is_empty() {
                        "—".to_string()
                    } else if j.selected_databases.len() <= 3 {
                        j.selected_databases.join(", ")
                    } else {
                        format!(
                            "{} (+{})",
                            j.selected_databases[..2].join(", "),
                            j.selected_databases.len() - 2
                        )
                    }
                }
            };
            let mut dest = j.destination_label.clone();
            if let Some(ref local_cp) = j.options.local_backup_copy_dir {
                dest.push_str(&format!(" + {}", local_cp.display()));
            }
            let schedule_label = format!(
                "FULL /{}h ({:02}:{:02} UTC) · DIFF {} · LOG {}",
                j.schedule.full_interval_hours,
                j.schedule.full_hour_utc,
                j.schedule.full_minute_utc,
                if j.schedule.diff_enabled {
                    format!("/{}h", j.schedule.diff_interval_hours)
                } else {
                    "off".to_string()
                },
                if j.schedule.log_enabled {
                    format!("/{}m", j.schedule.log_interval_minutes)
                } else {
                    "off".to_string()
                }
            );
            let next_run_label = next_job_action_after(&j.schedule, cfg.mode, full_act, now)
                .map_or_else(
                    || "—".to_string(),
                    |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
                );
            let thread_tag = match j.compression.threads {
                Some(t) => format!("{t}T"),
                None => "Auto".to_string(),
            };
            let fmt_str = match j.compression.format {
                ArchiveFormat::SevenZip => format!("7-Zip L{} ({thread_tag})", j.compression.level),
                ArchiveFormat::Zip => format!("ZIP L{} ({thread_tag})", j.compression.level),
                ArchiveFormat::None => "None".to_string(),
                ArchiveFormat::LzLab => {
                    let k = j
                        .compression
                        .recovery_parity_k
                        .unwrap_or(db2worm_core::LZLAB_DEFAULT_PARITY_K);
                    let codec_tag = match j.compression.lzlab_codec {
                        LzLabCodec::Zstd => format!("Zstd L{}", j.compression.lzlab_zstd_level),
                        LzLabCodec::ZstdFast1 => "Fast1".to_string(),
                        LzLabCodec::Lz4 => "LZ4".to_string(),
                    };
                    format!(
                        "LZLab {} {codec_tag} + .lzr K{k} ({thread_tag}) [Beta · Unencrypted]",
                        j.compression.lzlab_profile.as_str(),
                    )
                }
            };
            let mut compression_label = if j.compression.encrypt
                && !matches!(
                    j.compression.format,
                    ArchiveFormat::None | ArchiveFormat::LzLab
                ) {
                format!("{fmt_str} + AES-256")
            } else {
                fmt_str
            };
            if j.compression.format != ArchiveFormat::LzLab
                && let Some(k) = j.compression.recovery_parity_k
            {
                compression_label.push_str(&format!(" + .lzf K{k} [Beta]"));
            }
            let mut flags = Vec::new();
            if j.options.one_db_at_a_time {
                flags.push("1-by-1");
            }
            if j.options.sql_compression == SqlServerCompressionMode::Compress {
                flags.push("SQL COMPRESS");
            }
            if j.options.checksum {
                flags.push("CHECKSUM");
            }
            if j.options.verify_after_backup {
                flags.push("VERIFY");
            }
            if j.options.copy_only {
                flags.push("COPY_ONLY");
            }
            BackupJobSummaryView {
                id_url: percent_encode_query_value(&j.id),
                id: j.id.clone(),
                name: j.name.clone(),
                enabled: j.enabled,
                connection_name: conn_name,
                databases_label,
                destination_label: dest,
                schedule_label,
                next_run_label,
                compression_label,
                options_label: flags.join(" · "),
            }
        })
        .collect()
}

fn build_job_editor_view(job: &BackupJobConfig) -> JobEditorView {
    let has_wd =
        |d: u32| job.schedule.run_weekdays.is_empty() || job.schedule.run_weekdays.contains(&d);
    JobEditorView {
        id: job.id.clone(),
        name: job.name.clone(),
        enabled: job.enabled,
        connection_id: job.connection_id.clone(),
        selection_mode: match job.selection_mode {
            DatabaseSelectionMode::AllNonSystem => "all_non_system",
            DatabaseSelectionMode::Selected => "selected",
        }
        .to_string(),
        selected_databases_csv: job.selected_databases.join(", "),
        show_system_databases: job.show_system_databases,
        destination_label: job.destination_label.clone(),
        estimated_db_size_gb: job
            .estimated_db_size_gb
            .map(|v| v.to_string())
            .unwrap_or_default(),
        local_backup_copy_dir: job
            .options
            .local_backup_copy_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        full_interval_hours: job.schedule.full_interval_hours,
        full_hour_utc: job.schedule.full_hour_utc,
        full_minute_utc: job.schedule.full_minute_utc,
        diff_enabled: job.schedule.diff_enabled,
        diff_interval_hours: job.schedule.diff_interval_hours,
        diff_start_hour_utc: job.schedule.diff_start_hour_utc,
        diff_end_hour_utc: job.schedule.diff_end_hour_utc,
        diff_minute_utc: job.schedule.diff_minute_utc,
        log_enabled: job.schedule.log_enabled,
        log_interval_minutes: job.schedule.log_interval_minutes,
        log_offset_minute: job.schedule.log_offset_minute,
        wd_1: has_wd(1),
        wd_2: has_wd(2),
        wd_3: has_wd(3),
        wd_4: has_wd(4),
        wd_5: has_wd(5),
        wd_6: has_wd(6),
        wd_7: has_wd(7),
        days_of_month_csv: job
            .schedule
            .days_of_month
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        first_full_start_iso: job
            .schedule
            .first_full_start_utc
            .map(|t| t.to_rfc3339())
            .unwrap_or_default(),
        run_missed_backups: job.schedule.run_missed_backups,
        restore_test_enabled: job.schedule.restore_test_enabled,
        allow_restore_test_on_source_server: job.schedule.allow_restore_test_on_source_server,
        restore_test_weekday: job.schedule.restore_test_weekday,
        restore_test_hour_utc: job.schedule.restore_test_hour_utc,
        restore_test_minute_utc: job.schedule.restore_test_minute_utc,
        notify_on_failure: job.notifications.notify_on_failure,
        notify_on_success: job.notifications.notify_on_success,
        send_email_confirmation: job.notifications.send_email_confirmation,
        dead_man_switch_url: job
            .notifications
            .dead_man_switch_url
            .clone()
            .unwrap_or_default(),
        archive_format: match job.compression.format {
            ArchiveFormat::SevenZip => "seven_zip",
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::None => "none",
            ArchiveFormat::LzLab => "lz_lab",
        }
        .to_string(),
        compression_level: job.compression.level,
        lzlab_profile: job.compression.lzlab_profile.as_str().to_string(),
        lzlab_codec: job.compression.lzlab_codec.as_str().to_string(),
        lzlab_zstd_level: job.compression.lzlab_zstd_level,
        recovery_parity_k: job
            .compression
            .recovery_parity_k
            .map(|k| k.to_string())
            .unwrap_or_default(),
        compression_threads: job
            .compression
            .threads
            .map(|t| t.to_string())
            .unwrap_or_default(),
        compression_priority: match job.compression.priority {
            CompressionPriority::Low => "low",
            CompressionPriority::BelowNormal => "below_normal",
            CompressionPriority::Normal => "normal",
            CompressionPriority::High => "high",
        }
        .to_string(),
        filename_template: job.compression.filename_template.clone(),
        custom_7z_switches: job.compression.custom_7z_switches.join(" "),
        encrypt: job.compression.encrypt,
        password_env: job.compression.password_env.clone(),
        scripts_enabled: job.scripts.enabled,
        before_backup_sql: job.scripts.before_backup_sql.clone().unwrap_or_default(),
        after_backup_sql: job.scripts.after_backup_sql.clone().unwrap_or_default(),
        before_backup_script: job.scripts.before_backup_script.clone().unwrap_or_default(),
        after_backup_script: job.scripts.after_backup_script.clone().unwrap_or_default(),
        script_timeout_secs: job.scripts.timeout_secs,
        temp_staging_dir: job
            .options
            .temp_staging_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        subfolder_per_database: job.options.subfolder_per_database,
        one_db_at_a_time: job.options.one_db_at_a_time,
        checksum: job.options.checksum,
        verify_after_backup: job.options.verify_after_backup,
        copy_only: job.options.copy_only,
        ignore_offline_databases: job.options.ignore_offline_databases,
        sql_compression: match job.options.sql_compression {
            SqlServerCompressionMode::DoNotCompress => "do_not_compress",
            SqlServerCompressionMode::Compress => "compress",
            SqlServerCompressionMode::ServerDefault => "server_default",
        }
        .to_string(),
        broken_chain_behavior: match job.options.broken_chain_behavior {
            BrokenChainBehavior::GenerateWarning => "generate_warning",
            BrokenChainBehavior::GenerateError => "generate_error",
            BrokenChainBehavior::MakeFullBackup => "make_full_backup",
        }
        .to_string(),
    }
}

fn build_restore_task_views(cfg: &DaemonConfig, locale: Locale) -> Vec<RestoreTaskView> {
    let sb_state = StandbyStateStore::load(&cfg.data_dir);
    cfg.restore_tasks
        .iter()
        .map(|t| {
            let conn = cfg
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&t.target_connection_id));
            let conn_name = conn
                .map(|c| c.name.clone())
                .unwrap_or_else(|| t.target_connection_id.clone());
            let is_mssql = conn.is_some_and(|c| c.engine == DatabaseEngine::MsSql);
            let mode = match t.restore_mode {
                RestoreMirrorMode::Recovery => "recovery",
                RestoreMirrorMode::NoRecovery => "no_recovery",
                RestoreMirrorMode::Standby => "standby",
            }
            .to_string();
            let can_promote = is_mssql
                && matches!(
                    t.restore_mode,
                    RestoreMirrorMode::NoRecovery | RestoreMirrorMode::Standby
                );
            let checkdb_hour_label = if !t.verify_checkdb {
                match locale {
                    Locale::De => "Aus".to_string(),
                    Locale::En => "Off".to_string(),
                }
            } else if let Some(h) = t.checkdb_hour_utc {
                format!("{h:02}:00 UTC")
            } else {
                match locale {
                    Locale::De => "Nach jedem FULL".to_string(),
                    Locale::En => "After every FULL".to_string(),
                }
            };
            let entries = sb_state.entries_for_task(&t.id);
            let last_sync_label =
                fmt_opt_time(entries.iter().filter_map(|e| e.last_sync_utc).max());
            let covered_until_label =
                fmt_opt_time(entries.iter().filter_map(|e| e.covered_until_utc).min());
            let total_entries = entries.len();
            let passed_count = entries
                .iter()
                .filter(|e| e.last_checkdb_passed == Some(true))
                .count();
            let any_checkdb_failed = entries.iter().any(|e| e.last_checkdb_passed == Some(false));
            let all_checkdb_passed = total_entries > 0 && passed_count == total_entries;
            let last_checkdb_time = if any_checkdb_failed {
                entries
                    .iter()
                    .filter(|e| e.last_checkdb_passed == Some(false))
                    .filter_map(|e| e.last_checkdb_utc)
                    .max()
            } else {
                entries.iter().filter_map(|e| e.last_checkdb_utc).min()
            };
            let (last_checkdb_badge_class, last_checkdb_label) = if any_checkdb_failed {
                (
                    "badge-err".to_string(),
                    match locale {
                        Locale::De => {
                            format!("CHECKDB FEHLER ({})", fmt_opt_time(last_checkdb_time))
                        }
                        Locale::En => {
                            format!("CHECKDB FAILED ({})", fmt_opt_time(last_checkdb_time))
                        }
                    },
                )
            } else if all_checkdb_passed {
                (
                    "badge-ok".to_string(),
                    format!("CHECKDB OK ({})", fmt_opt_time(last_checkdb_time)),
                )
            } else if passed_count > 0 {
                (
                    "badge-warn".to_string(),
                    match locale {
                        Locale::De => format!("CHECKDB TEILWEISE ({passed_count}/{total_entries})"),
                        Locale::En => format!("CHECKDB PARTIAL ({passed_count}/{total_entries})"),
                    },
                )
            } else {
                (
                    "badge-info".to_string(),
                    match locale {
                        Locale::De => "Noch nicht geprüft".to_string(),
                        Locale::En => "Not verified yet".to_string(),
                    },
                )
            };
            let last_error = entries
                .iter()
                .filter_map(|e| {
                    e.last_error
                        .as_deref()
                        .map(|err| format!("[{}] {err}", e.target_database))
                })
                .take(3)
                .collect::<Vec<_>>()
                .join(" | ");

            RestoreTaskView {
                id: t.id.clone(),
                name: t.name.clone(),
                enabled: t.enabled,
                source_job_id: t.source_job_id.clone().unwrap_or_default(),
                source_database: t.source_database.clone(),
                source_worm_subdir: t.source_worm_subdir.clone(),
                target_connection_id: t.target_connection_id.clone(),
                target_connection_name: conn_name,
                target_database_name: t.target_database_name.clone().unwrap_or_default(),
                restore_mode: mode,
                relocate_data_dir: t
                    .relocate_data_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                overwrite_existing: t.overwrite_existing,
                run_after_backup: t.run_after_backup,
                poll_interval_minutes: t.poll_interval_minutes,
                verify_checkdb: t.verify_checkdb,
                checkdb_hour_input: t
                    .checkdb_hour_utc
                    .map(|h| h.to_string())
                    .unwrap_or_default(),
                checkdb_hour_label,
                last_sync_label,
                covered_until_label,
                last_checkdb_badge_class,
                last_checkdb_label,
                last_error,
                can_promote,
            }
        })
        .collect()
}

fn archive_format_slug(fmt: ArchiveFormat) -> &'static str {
    match fmt {
        ArchiveFormat::SevenZip => "seven_zip",
        ArchiveFormat::Zip => "zip",
        ArchiveFormat::None => "none",
        ArchiveFormat::LzLab => "lz_lab",
    }
}

fn build_benchmark_record_views(
    records: &[CompressionBenchmarkRecord],
    locale: Locale,
) -> Vec<BenchmarkRecordView> {
    let is_de = locale == Locale::De;
    records
        .iter()
        .map(|rec| {
            let sample_label = match &rec.sample_source {
                BenchmarkSampleSource::SyntheticDbPages => {
                    if is_de {
                        "Synthetische DB-Pages".to_string()
                    } else {
                        "Synthetic DB pages".to_string()
                    }
                }
                BenchmarkSampleSource::ExistingFile { file_name } => file_name.clone(),
            };
            let chosen_label = rec
                .chosen
                .as_ref()
                .map(|c| {
                    let lbl = format_spec_label(&BenchmarkProfileSpec {
                        format: c.format,
                        level: c.level,
                        lzlab_profile: c.lzlab_profile,
                        lzlab_codec: c.lzlab_codec,
                        parity_k: c.parity_k,
                    });
                    match c.job_name.as_deref() {
                        Some(jn) if !jn.is_empty() => format!("{lbl} ({jn})"),
                        _ => lbl,
                    }
                })
                .unwrap_or_default();
            let results = rec
                .results
                .iter()
                .map(|r| {
                    let is_chosen = rec.chosen.as_ref().is_some_and(|c| {
                        c.format == r.format
                            && c.level == r.level
                            && c.lzlab_profile == r.lzlab_profile
                            && c.lzlab_codec == r.lzlab_codec
                            && c.parity_k == r.parity_k
                    });
                    BenchmarkResultRowView {
                        format_value: archive_format_slug(r.format).to_string(),
                        level: r.level,
                        lzlab_profile: r
                            .lzlab_profile
                            .map(|p| p.as_str().to_string())
                            .unwrap_or_default(),
                        lzlab_codec: r
                            .lzlab_codec
                            .map(|c| c.as_str().to_string())
                            .unwrap_or_default(),
                        parity_k: r.parity_k.map(|k| k.to_string()).unwrap_or_default(),
                        sidecar_mib: if r.sidecar_size_bytes > 0 {
                            format!("{:.2} MiB", r.sidecar_size_bytes as f64 / (1024.0 * 1024.0))
                        } else {
                            String::new()
                        },
                        is_beta: r.is_beta,
                        label: r.label.clone(),
                        ratio_pct: format!("{:.1}%", r.compression_ratio_percent),
                        savings_pct: format!("{:.1}%", r.space_savings_percent),
                        throughput: format!("{:.1} MiB/s", r.throughput_mib_per_sec),
                        projected_archive_gb: format!("{:.1} GiB", r.projected_archive_gb),
                        projected_minutes: format!("{:.1} min", r.projected_duration_minutes),
                        is_recommended: !r.is_beta
                            && r.format == rec.recommendation.format
                            && r.level == rec.recommendation.level,
                        exceeds_timeout: r.exceeds_timeout_budget,
                        is_chosen,
                    }
                })
                .collect();
            BenchmarkRecordView {
                id: rec.id.to_string(),
                created_utc: rec.created_at_utc.format("%Y-%m-%d %H:%M UTC").to_string(),
                server_name: rec.server_name.clone(),
                seven_zip_version: rec.seven_zip_version.clone(),
                seven_zip_sha256_prefix: rec.seven_zip_sha256_prefix.clone(),
                lzlab_version: rec.lzlab_version.clone().unwrap_or_default(),
                lzlab_sha256_prefix: rec.lzlab_sha256_prefix.clone().unwrap_or_default(),
                lzlab_simd_path: rec.lzlab_simd_path.clone().unwrap_or_default(),
                sample_label,
                sample_mib: format!("{:.1}", rec.sample_size_bytes as f64 / (1024.0 * 1024.0)),
                projected_db_gb: rec.projected_db_gb,
                threads: rec.threads,
                encrypted: rec.encrypted,
                recommended_label: crate::benchmark::format_profile_label(
                    rec.recommendation.format,
                    rec.recommendation.level,
                ),
                recommended_reason: if is_de {
                    rec.recommendation.reason_de.clone()
                } else {
                    rec.recommendation.reason_en.clone()
                },
                chosen_label,
                results,
            }
        })
        .collect()
}

fn suggested_projected_db_gb(catalog: &Mutex<CatalogStore>) -> u64 {
    let max_bytes = catalog
        .lock()
        .ok()
        .and_then(|cat| cat.list_backups(None, 200).ok())
        .into_iter()
        .flatten()
        .map(|row| row.manifest.original_size_bytes)
        .max()
        .unwrap_or(0);
    if max_bytes == 0 {
        return DEFAULT_PROJECTED_DB_GB;
    }
    let gib = max_bytes.div_ceil(1024 * 1024 * 1024);
    gib.max(1)
}

#[allow(clippy::too_many_arguments)]
fn render_backup_jobs_page(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    render_backup_jobs_page_with_draft_and_db_gb(
        cfg,
        state,
        locale,
        theme,
        edit_id,
        force_new,
        None,
        DEFAULT_PROJECTED_DB_GB,
        status_message,
        status_is_error,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_backup_jobs_page_with_draft(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    draft_job: Option<BackupJobConfig>,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    render_backup_jobs_page_with_draft_and_db_gb(
        cfg,
        state,
        locale,
        theme,
        edit_id,
        force_new,
        draft_job,
        DEFAULT_PROJECTED_DB_GB,
        status_message,
        status_is_error,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_backup_jobs_page_with_draft_and_db_gb(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    draft_job: Option<BackupJobConfig>,
    default_projected_db_gb: u64,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let chrome = UiChrome::build(locale, theme, cfg.mode);
    let mut default_job = BackupJobConfig::default();
    if let Some(first_conn) = cfg.connections.first() {
        default_job.connection_id = first_conn.id.clone();
    }
    let (editing_job, show_editor) = if let Some(draft) = draft_job {
        (draft, true)
    } else if let Some(id) = edit_id {
        if let Some(found) = cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(id)) {
            (found.clone(), true)
        } else {
            (default_job, true)
        }
    } else if force_new || cfg.jobs.is_empty() {
        default_job.id = String::new();
        (default_job, true)
    } else {
        (default_job, false)
    };
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();
    let archive_pw_set = vault_snap
        .source_for(&editing_job.compression.password_env)
        .is_configured();
    let bench_records = CompressionBenchmarkStore::load(&cfg.data_dir).unwrap_or_default();
    let cat_opt = open_catalog_if_exists(&cfg.data_dir);
    let mut preview_cfg = cfg.clone();
    if show_editor && editing_job.enabled {
        preview_cfg
            .jobs
            .retain(|j| !j.id.eq_ignore_ascii_case(&editing_job.id));
        preview_cfg.jobs.push(editing_job.clone());
    }
    let worm_proj =
        estimate_daemon_worm_locked_space(&preview_cfg, None, cat_opt.as_ref(), &bench_records);
    let cfg_free_quota_gb = worm_proj.estimate.free_quota_bytes / GIB;
    let worm_lock_summary = format_worm_locked_space_summary(&worm_proj, locale);
    let worm_lock_warn = worm_proj.estimate.exceeds_warn_threshold;
    let worm_lock_over_quota = worm_proj.estimate.exceeds_free_quota;

    render_template(BackupJobsTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/backup-jobs".to_string(),
        page_title: if locale == Locale::De {
            "Backup-Jobs"
        } else {
            "Backup Jobs"
        }
        .to_string(),
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
        status_message,
        status_is_error,
        jobs: build_job_summary_views(cfg, locale),
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        editing: build_job_editor_view(&editing_job),
        show_editor,
        smtp_configured: cfg.notify.smtp.is_some(),
        archive_pw_set,
        lzlab_enabled_beta: cfg.lzlab.enabled_beta,
        benchmark_history: build_benchmark_record_views(&bench_records, locale),
        default_projected_db_gb,
        auto_threads: db2worm_archiver::recommended_auto_threads(),
        cfg_mode: match cfg.mode {
            OperatingMode::Test => "test",
            OperatingMode::Production => "production",
        }
        .to_string(),
        cfg_quota_gb: cfg.storage.quota_gb,
        cfg_free_quota_gb,
        cfg_worm_lock_days: cfg.storage.worm_lock_days,
        worm_lock_summary,
        worm_lock_warn,
        worm_lock_over_quota,
        worm_confirm_required: worm_lock_warn,
    })
}

async fn backup_jobs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let (flash_msg, flash_err) = state.take_flash(params.flash_id.as_deref());
    let db_gb = suggested_projected_db_gb(&state.catalog);
    render_backup_jobs_page_with_draft_and_db_gb(
        &cfg,
        &state,
        locale,
        theme,
        params.edit.as_deref(),
        params.new.is_some(),
        None,
        db_gb,
        flash_msg,
        flash_err,
    )
}

async fn save_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let mut numeric_err: Option<String> = None;
    let parse_u32_field = |k: &str, default: u32, err_slot: &mut Option<String>| -> u32 {
        match get_s(k) {
            None => default,
            Some(raw) => match raw.parse::<u32>() {
                Ok(v) => v,
                Err(_) => {
                    if err_slot.is_none() {
                        *err_slot =
                            Some(format!("Invalid integer for '{k}': '{raw}' (op={op_id})"));
                    }
                    default
                }
            },
        }
    };
    let parse_u64_field = |k: &str, default: u64, err_slot: &mut Option<String>| -> u64 {
        match get_s(k) {
            None => default,
            Some(raw) => match raw.parse::<u64>() {
                Ok(v) => v,
                Err(_) => {
                    if err_slot.is_none() {
                        *err_slot =
                            Some(format!("Invalid integer for '{k}': '{raw}' (op={op_id})"));
                    }
                    default
                }
            },
        }
    };

    let name = get_s("name").unwrap_or_else(|| "Backup Job".to_string());
    let editing_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = editing_id.is_none();
    let id = editing_id.unwrap_or_else(|| slugify_id(&name));
    let connection_id = get_s("connection_id").unwrap_or_default();

    // Collect selected databases from BOTH checkboxes (`selected_db`) and comma/newline text box (`selected_databases_csv`)
    let mut selected_set = BTreeSet::new();
    let mut selected_databases = Vec::new();
    for db in extract_all_urlencoded_fields(&body, "selected_db") {
        let trimmed = db.trim().to_string();
        if !trimmed.is_empty() && selected_set.insert(trimmed.to_ascii_lowercase()) {
            selected_databases.push(trimmed);
        }
    }
    if let Some(csv) = get_s("selected_databases_csv") {
        for part in csv.split([',', '\n', ';']) {
            let trimmed = part.trim().to_string();
            if !trimmed.is_empty() && selected_set.insert(trimmed.to_ascii_lowercase()) {
                selected_databases.push(trimmed);
            }
        }
    }

    let mut run_weekdays = Vec::new();
    for raw in extract_all_urlencoded_fields(&body, "run_weekdays") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<u32>() {
            Ok(w) => run_weekdays.push(w),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(format!(
                        "Invalid weekday value '{trimmed}' (expected 1..=7, op={op_id})"
                    ));
                }
            }
        }
    }
    let mut days_of_month = Vec::new();
    if let Some(raw) = get_s("days_of_month_csv") {
        for part in raw.split([',', ' ', ';']) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.parse::<u32>() {
                Ok(d) => days_of_month.push(d),
                Err(_) => {
                    if numeric_err.is_none() {
                        numeric_err = Some(format!(
                            "Invalid day-of-month value '{trimmed}' (expected 1..=31, op={op_id})"
                        ));
                    }
                }
            }
        }
    }

    let (first_full_start_utc, first_full_err) = match get_s("first_full_start_iso") {
        Some(raw) => match DateTime::parse_from_rfc3339(&raw) {
            Ok(dt) => (Some(dt.with_timezone(&Utc)), None),
            Err(e) => (
                None,
                Some(format!(
                    "Invalid First Full Start timestamp (use RFC3339 UTC, e.g. 2026-12-20T01:05:00Z): {e}"
                )),
            ),
        },
        None => (None, None),
    };

    let (custom_7z_switches, switches_err) = match get_s("custom_7z_switches") {
        Some(raw) => match parse_and_validate_7z_switches(&raw) {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(format!("Rejected 7-Zip switches: {e}"))),
        },
        None => (Vec::new(), None),
    };

    let split_volume_mb = match get_s("split_volume_mb") {
        None => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(format!(
                        "Invalid integer for 'split_volume_mb': '{raw}' (op={op_id})"
                    ));
                }
                None
            }
        },
    };

    let estimated_db_size_gb = match get_s("estimated_db_size_gb") {
        None => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(0) => None,
            Ok(v) => Some(v),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(format!(
                        "Invalid integer for 'estimated_db_size_gb': '{raw}' (op={op_id})"
                    ));
                }
                None
            }
        },
    };

    let job = BackupJobConfig {
        id: id.clone(),
        name: name.clone(),
        enabled: get_b("enabled"),
        connection_id,
        selection_mode: match get_s("selection_mode").as_deref() {
            Some("all_non_system") => DatabaseSelectionMode::AllNonSystem,
            _ => DatabaseSelectionMode::Selected,
        },
        selected_databases,
        show_system_databases: get_b("show_system_databases"),
        destination_label: get_s("destination_label").unwrap_or_else(|| "primary-nas".to_string()),
        estimated_db_size_gb,
        schedule: JobScheduleConfig {
            full_interval_hours: parse_u32_field("full_interval_hours", 24, &mut numeric_err),
            full_hour_utc: parse_u32_field("full_hour_utc", 1, &mut numeric_err),
            full_minute_utc: parse_u32_field("full_minute_utc", 5, &mut numeric_err),
            diff_enabled: get_b("diff_enabled"),
            diff_interval_hours: parse_u32_field("diff_interval_hours", 4, &mut numeric_err),
            diff_start_hour_utc: parse_u32_field("diff_start_hour_utc", 5, &mut numeric_err),
            diff_end_hour_utc: parse_u32_field("diff_end_hour_utc", 21, &mut numeric_err),
            diff_minute_utc: parse_u32_field("diff_minute_utc", 5, &mut numeric_err),
            log_enabled: get_b("log_enabled"),
            log_interval_minutes: parse_u32_field("log_interval_minutes", 10, &mut numeric_err),
            log_offset_minute: parse_u32_field("log_offset_minute", 5, &mut numeric_err),
            run_weekdays,
            days_of_month,
            first_full_start_utc,
            run_missed_backups: get_b("run_missed_backups"),
            restore_test_enabled: get_b("restore_test_enabled"),
            allow_restore_test_on_source_server: get_b("allow_restore_test_on_source_server"),
            restore_test_weekday: parse_u32_field("restore_test_weekday", 7, &mut numeric_err),
            restore_test_hour_utc: parse_u32_field("restore_test_hour_utc", 6, &mut numeric_err),
            restore_test_minute_utc: parse_u32_field(
                "restore_test_minute_utc",
                5,
                &mut numeric_err,
            ),
        },
        compression: CompressionOptions {
            format: match get_s("archive_format").as_deref() {
                Some("zip") => ArchiveFormat::Zip,
                Some("none") => ArchiveFormat::None,
                Some("lz_lab") | Some("lzlab") => ArchiveFormat::LzLab,
                _ => ArchiveFormat::SevenZip,
            },
            level: parse_u32_field("compression_level", 1, &mut numeric_err).min(255) as u8,
            lzlab_profile: match get_s("lzlab_profile").as_deref() {
                Some("lean") => LzLabProfile::Lean,
                Some("ratio") => LzLabProfile::Ratio,
                _ => LzLabProfile::Compact,
            },
            lzlab_codec: get_s("lzlab_codec")
                .as_deref()
                .and_then(LzLabCodec::parse)
                .unwrap_or(LzLabCodec::Zstd),
            lzlab_zstd_level: parse_u32_field(
                "lzlab_zstd_level",
                u32::from(LZLAB_DEFAULT_ZSTD_LEVEL),
                &mut numeric_err,
            )
            .min(255) as u8,
            recovery_parity_k: match get_s("recovery_parity_k") {
                None => None,
                Some(raw)
                    if raw.eq_ignore_ascii_case("off")
                        || raw.eq_ignore_ascii_case("none")
                        || raw == "0" =>
                {
                    None
                }
                Some(raw) => match raw.parse::<u8>() {
                    Ok(k) => Some(k),
                    Err(_) => {
                        if numeric_err.is_none() {
                            numeric_err =
                                Some(format!("invalid integer for 'recovery_parity_k': '{raw}'"));
                        }
                        None
                    }
                },
            },
            threads: match get_s("compression_threads") {
                None => None,
                Some(raw) if raw.eq_ignore_ascii_case("auto") => None,
                Some(raw) => match raw.parse::<u8>() {
                    Ok(t) => Some(t),
                    Err(_) => {
                        if numeric_err.is_none() {
                            numeric_err = Some(format!(
                                "invalid integer for 'compression_threads': '{raw}'"
                            ));
                        }
                        None
                    }
                },
            },
            priority: match get_s("compression_priority").as_deref() {
                Some("low") => CompressionPriority::Low,
                Some("normal") => CompressionPriority::Normal,
                Some("high") => CompressionPriority::High,
                _ => CompressionPriority::BelowNormal,
            },
            split_volume_mb,
            filename_template: get_s("filename_template")
                .unwrap_or_else(|| "{db}_{kind}_{timestamp}".to_string()),
            custom_7z_switches,
            encrypt: get_b("encrypt"),
            password_env: get_s("password_env")
                .unwrap_or_else(|| "DB2WORM_7Z_PASSWORD".to_string()),
        },
        scripts: CustomScriptsConfig {
            enabled: get_b("scripts_enabled"),
            before_backup_sql: get_s("before_backup_sql"),
            after_backup_sql: get_s("after_backup_sql"),
            before_backup_script: get_s("before_backup_script"),
            after_backup_script: get_s("after_backup_script"),
            timeout_secs: parse_u64_field("script_timeout_secs", 300, &mut numeric_err),
        },
        options: JobOptionsConfig {
            temp_staging_dir: get_s("temp_staging_dir").map(PathBuf::from),
            subfolder_per_database: get_b("subfolder_per_database"),
            one_db_at_a_time: get_b("one_db_at_a_time"),
            checksum: get_b("checksum"),
            verify_after_backup: get_b("verify_after_backup"),
            copy_only: get_b("copy_only"),
            ignore_offline_databases: get_b("ignore_offline_databases"),
            sql_compression: match get_s("sql_compression").as_deref() {
                Some("compress") => SqlServerCompressionMode::Compress,
                Some("server_default") => SqlServerCompressionMode::ServerDefault,
                _ => SqlServerCompressionMode::DoNotCompress,
            },
            broken_chain_behavior: match get_s("broken_chain_behavior").as_deref() {
                Some("generate_warning") => BrokenChainBehavior::GenerateWarning,
                Some("make_full_backup") => BrokenChainBehavior::MakeFullBackup,
                _ => BrokenChainBehavior::GenerateError,
            },
            local_backup_copy_dir: get_s("local_backup_copy_dir").map(PathBuf::from),
        },
        notifications: JobNotificationConfig {
            notify_on_failure: get_b("notify_on_failure"),
            notify_on_success: get_b("notify_on_success"),
            send_email_confirmation: get_b("send_email_confirmation"),
            dead_man_switch_url: get_s("dead_man_switch_url"),
        },
    };

    let draft_for_retry = |mut j: BackupJobConfig| {
        if is_creating {
            j.id = String::new();
        }
        j
    };

    if is_creating
        && current
            .jobs
            .iter()
            .any(|existing| existing.id.eq_ignore_ascii_case(&id))
    {
        return render_backup_jobs_page_with_draft(
            &current,
            &state,
            ui_locale,
            ui_theme,
            None,
            true,
            Some(draft_for_retry(job)),
            format!(
                "Rejected backup job: a job with id '{id}' already exists. Edit the existing job or choose a distinct name (op={op_id})."
            ),
            true,
        )
        .into_response();
    }

    if let Some(err) = numeric_err.or(first_full_err).or(switches_err) {
        return render_backup_jobs_page_with_draft(
            &current,
            &state,
            ui_locale,
            ui_theme,
            Some(&id),
            false,
            Some(draft_for_retry(job)),
            err,
            true,
        )
        .into_response();
    }

    // Enforce daemon-level DB2WORM_SCRIPTS_DIR confinement before enabling OS scripts via Web UI (#93).
    if job.scripts.enabled {
        let os_scripts = [
            job.scripts.before_backup_script.as_deref(),
            job.scripts.after_backup_script.as_deref(),
        ];
        if os_scripts
            .iter()
            .any(|s| s.is_some_and(|p| !p.trim().is_empty()))
        {
            let script_err = match configured_scripts_dir() {
                None => Some(format!(
                    "OS custom scripts cannot be enabled via Web UI unless {SCRIPTS_DIR_ENV} is configured in the daemon service environment (#93)."
                )),
                Some(root) => os_scripts
                    .iter()
                    .flatten()
                    .filter(|p| !p.trim().is_empty())
                    .find_map(|p| validate_script_path_in_root(p, &root).err()),
            };
            if let Some(reason) = script_err {
                return render_backup_jobs_page_with_draft(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    Some(&id),
                    false,
                    Some(draft_for_retry(job)),
                    format!("Rejected custom OS script: {reason} (op={op_id})"),
                    true,
                )
                .into_response();
            }
        }
    }

    let mut candidate = current.clone();
    candidate.jobs.retain(|j| !j.id.eq_ignore_ascii_case(&id));
    candidate.jobs.push(job.clone());
    if job.enabled {
        for task in candidate.restore_tasks.iter().filter(|t| t.enabled) {
            if let Some(target_conn) = candidate
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id) && c.enabled)
                && let Some(reason) = hotspare_collides_with_backup_source(
                    &candidate,
                    target_conn,
                    &task.source_database,
                    task.target_database_name.as_deref(),
                )
            {
                return render_backup_jobs_page_with_draft(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    Some(&id),
                    false,
                    Some(draft_for_retry(job)),
                    format!("Rejected backup job: {reason} (op={op_id})"),
                    true,
                )
                .into_response();
            }
        }
        if !get_b("confirm_worm_locked_space") {
            let proj = {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                compute_worm_projection_sync(&candidate, None, Some(&cat))
            };
            if proj.estimate.exceeds_warn_threshold {
                let msg = format_worm_confirm_required_error(&proj, ui_locale, op_id);
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "jobs.worm_confirm_required",
                        "E_WORM_SPACE_CONFIRM",
                        msg.clone(),
                    ));
                }
                return render_backup_jobs_page_with_draft(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    Some(&id),
                    false,
                    Some(draft_for_retry(job)),
                    msg,
                    true,
                )
                .into_response();
            }
        }
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "jobs.save",
                    format!("Saved backup job '{name}' (id={id})"),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!("Backup-Job '{name}' gespeichert (op={op_id})."),
                Locale::En => format!("Saved backup job '{name}' (op={op_id})."),
            };
            render_backup_jobs_page(
                &candidate, &state, ui_locale, ui_theme, None, false, msg, false,
            )
            .into_response()
        }
        Err(err) => render_backup_jobs_page_with_draft(
            &current,
            &state,
            ui_locale,
            ui_theme,
            Some(&id),
            false,
            Some(draft_for_retry(job)),
            format!("Rejected backup job: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn delete_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let mut candidate = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&candidate, &headers, Some(&params));
    candidate
        .jobs
        .retain(|j| !j.id.eq_ignore_ascii_case(id.trim()));
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "jobs.delete",
                    format!("Deleted backup job '{id}'"),
                ));
            }
            render_backup_jobs_page(
                &candidate,
                &state,
                ui_locale,
                ui_theme,
                None,
                false,
                format!("Deleted backup job '{id}' (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => render_backup_jobs_page(
            &state.config_snapshot(),
            &state,
            ui_locale,
            ui_theme,
            None,
            false,
            format!("Failed to delete backup job: {err}"),
            true,
        )
        .into_response(),
    }
}

async fn run_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    if !cfg
        .jobs
        .iter()
        .any(|j| j.id.eq_ignore_ascii_case(id.trim()))
    {
        let msg = match ui_locale {
            Locale::De => format!("Backup-Job '{id}' existiert nicht in der Konfiguration."),
            Locale::En => format!("Backup job '{id}' does not exist in configuration."),
        };
        return render_backup_jobs_page(&cfg, &state, ui_locale, ui_theme, None, false, msg, true)
            .into_response();
    }
    let action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    // Route through JobCoordinator so execution_lock, /jobs/{id}, /health running_jobs,
    // graceful shutdown drain, and OperationId stay unified (#88).
    let op_id =
        state
            .coordinator
            .spawn_named_job(Arc::clone(&state), id.trim().to_string(), action);
    let msg = match ui_locale {
        Locale::De => format!(
            "Backup-Job '{id}' wurde im Hintergrund gestartet ({action:?}, op={op_id}). Live-Fortschritt und Abbruch findest du direkt unten unter „Laufende & Letzte Jobs“."
        ),
        Locale::En => format!(
            "Backup job '{id}' started in the background ({action:?}, op={op_id}). Track live progress and cancellation directly below under 'Live Activity & Recent Runs'."
        ),
    };
    let flash_id = state.push_flash(msg, false);
    build_prg_redirect(
        "/backup-jobs",
        ui_locale,
        ui_theme,
        &flash_id,
        Some("live-activity"),
    )
}

async fn save_server_and_smtp_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };

    if let Some(name) = get_s("server_name") {
        candidate.server.server_name = name;
    }
    if let Some(role_raw) = get_s("server_role") {
        candidate.server.role = ServerRole::parse_or_default(&role_raw);
    }
    if let Some(tz) = get_s("timezone") {
        candidate.server.timezone = tz;
    }
    candidate.server.health_check_enabled = get_b("health_check_enabled");
    if let Some(raw_min) = get_s("min_free_disk_gb") {
        match raw_min.parse::<u64>() {
            Ok(min_gb) => candidate.server.min_free_disk_gb = min_gb,
            Err(_) => {
                return render_settings_page_async(
                    current,
                    Arc::clone(&state),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected server/SMTP settings: invalid min_free_disk_gb '{raw_min}' (op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        }
    }
    candidate.server.alert_on_server_down = get_b("alert_on_server_down");
    candidate.server.alert_on_db_health_error = get_b("alert_on_db_health_error");

    if let Some(smtp_host) = get_s("smtp_host") {
        let port = match get_s("smtp_port") {
            None => 587,
            Some(raw) => match raw.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    return render_settings_page_async(
                        current,
                        Arc::clone(&state),
                        ui_locale,
                        ui_theme,
                        format!(
                            "Rejected server/SMTP settings: invalid smtp_port '{raw}' (1..=65535, op={op_id})"
                        ),
                        true,
                    )
                    .await
                    .into_response();
                }
            },
        };
        let to: Vec<String> = get_s("smtp_to")
            .map(|raw| {
                raw.split([',', ';', '\n'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let tls_mode = match get_s("smtp_tls_mode").as_deref() {
            Some("start_tls") => SmtpTlsMode::StartTls,
            Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
            Some("none") => SmtpTlsMode::None,
            _ => SmtpTlsMode::Auto,
        };
        candidate.notify.smtp = Some(SmtpConfig {
            host: smtp_host,
            port,
            username: get_s("smtp_username").unwrap_or_default(),
            password: candidate
                .notify
                .smtp
                .as_ref()
                .and_then(|s| s.password.clone()),
            from: get_s("smtp_from").unwrap_or_default(),
            to,
            tls_mode,
        });
    } else if extract_urlencoded_field(&body, "smtp_host").is_some() {
        candidate.notify.smtp = None;
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "settings.server_smtp",
                    format!(
                        "Updated server '{}' health checks & SMTP settings",
                        candidate.server.server_name
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!("Server- & E-Mail-Einstellungen gespeichert (op={op_id})."),
                Locale::En => format!("Server & SMTP settings saved (op={op_id})."),
            };
            render_settings_page(&candidate, &state, ui_locale, ui_theme, msg, false)
                .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("Rejected server/SMTP settings: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn save_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let engine = match get_s("engine").as_deref() {
        Some("postgresql") | Some("postgres") => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let name = get_s("name").unwrap_or_else(|| "DBMS Server".to_string());
    let explicit_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = explicit_id.is_none();
    let id = explicit_id.unwrap_or_else(|| slugify_id(&name));
    if is_creating
        && current
            .connections
            .iter()
            .any(|c| c.id.eq_ignore_ascii_case(&id))
    {
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!(
                "Rejected DBMS connection: a connection with id '{id}' already exists. Choose a distinct name or remove the existing connection first (op={op_id})."
            ),
            true,
        )
        .into_response();
    }
    let prev = current
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&id));
    let windows_auth = engine == DatabaseEngine::MsSql && get_b("windows_auth");
    let vault_pw_raw =
        extract_urlencoded_field(&body, "vault_password").filter(|s| !s.trim().is_empty());
    let mut password_env = get_s("password_env");
    if !windows_auth && vault_pw_raw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&id));
    }
    let port = match get_s("port") {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return render_settings_page_async(
                    current,
                    Arc::clone(&state),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected DBMS connection: invalid port '{raw}' (1..=65535, op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let conn = DbmsConnectionConfig {
        id: id.clone(),
        name: name.clone(),
        engine,
        host: get_s("host").unwrap_or_else(|| "127.0.0.1".to_string()),
        port,
        instance_name: if engine == DatabaseEngine::MsSql {
            get_s("instance_name")
        } else {
            None
        },
        windows_auth,
        username: get_s("username"),
        password_env: password_env.clone(),
        encrypt_connection: get_b("encrypt_connection"),
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && get_b("trust_server_certificate"),
        ca_cert_path: get_s("ca_cert_path")
            .map(PathBuf::from)
            .or_else(|| prev.and_then(|p| p.ca_cert_path.clone())),
        sql_server_staging_dir: get_s("sql_server_staging_dir")
            .map(PathBuf::from)
            .or_else(|| prev.and_then(|p| p.sql_server_staging_dir.clone())),
        enabled: prev.is_none_or(|p| p.enabled),
    };
    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(&id));
    candidate.connections.push(conn);

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            let mut vault_err: Option<String> = None;
            if !windows_auth
                && let (Some(key), Some(raw_pw)) = (password_env.clone(), vault_pw_raw.clone())
            {
                let dd = candidate.data_dir.clone();
                match tokio::task::spawn_blocking(move || save_secret(&dd, &key, &raw_pw)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => vault_err = Some(e.to_string()),
                    Err(e) => vault_err = Some(e.to_string()),
                }
            }
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "connections.save",
                    format!("Saved DBMS connection '{name}' (id={id})"),
                ));
            }
            let (msg, is_err) = if let Some(ve) = vault_err {
                (
                    match ui_locale {
                        Locale::De => format!(
                            "DBMS-Verbindung '{name}' gespeichert, aber Tresor-Speicherung des Passworts fehlgeschlagen: {ve} (op={op_id})"
                        ),
                        Locale::En => format!(
                            "Saved DBMS connection '{name}', but storing password in Secret Vault failed: {ve} (op={op_id})"
                        ),
                    },
                    true,
                )
            } else {
                (
                    match ui_locale {
                        Locale::De => format!("DBMS-Verbindung '{name}' gespeichert (op={op_id})."),
                        Locale::En => format!("Saved DBMS connection '{name}' (op={op_id})."),
                    },
                    false,
                )
            };
            render_settings_page_async(
                candidate,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                msg,
                is_err,
            )
            .await
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("Rejected DBMS connection: {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn remove_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(id.trim()));
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "connections.remove",
                    format!("Removed DBMS connection '{id}'"),
                ));
            }
            render_settings_page(
                &candidate,
                &state,
                ui_locale,
                ui_theme,
                format!("Removed DBMS connection '{id}' (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("Cannot remove DBMS connection '{id}': {err} (op={op_id})"),
            true,
        )
        .into_response(),
    }
}

async fn save_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let name = get_s("name").unwrap_or_else(|| "Standby Mirror Task".to_string());
    let explicit_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = explicit_id.is_none();
    let id = explicit_id.unwrap_or_else(|| slugify_id(&name));
    if is_creating
        && current
            .restore_tasks
            .iter()
            .any(|t| t.id.eq_ignore_ascii_case(&id))
    {
        return render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!(
                "Rejected restore task: a task with id '{id}' already exists. Edit it or choose a distinct name (op={op_id})."
            ),
            true,
        )
        .await
        .into_response();
    }
    let checkdb_hour_utc = match get_s("checkdb_hour_utc") {
        None => None,
        Some(raw) => match raw.parse::<u32>() {
            Ok(h) => Some(h),
            Err(_) => {
                return render_restore_page_async(
                    Arc::clone(&state),
                    current,
                    UiParams::default(),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected restore task: checkdb_hour_utc must be an integer 0..23 or blank (op={op_id})."
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let poll_interval_minutes = match get_s("poll_interval_minutes") {
        None => 0,
        Some(raw) => match raw.parse::<u32>() {
            Ok(m) => m,
            Err(_) => {
                return render_restore_page_async(
                    Arc::clone(&state),
                    current,
                    UiParams::default(),
                    ui_locale,
                    ui_theme,
                    format!(
                        "Rejected restore task: poll_interval_minutes must be a non-negative integer (op={op_id})."
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let task = RestoreMirrorTaskConfig {
        id: id.clone(),
        name: name.clone(),
        enabled: get_b("enabled"),
        source_job_id: get_s("source_job_id"),
        source_database: get_s("source_database").unwrap_or_else(|| "*".to_string()),
        source_worm_subdir: extract_urlencoded_field(&body, "source_worm_subdir")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| current.storage.subdir.clone()),
        target_connection_id: get_s("target_connection_id").unwrap_or_default(),
        target_database_name: get_s("target_database_name"),
        restore_mode: RestoreMirrorMode::parse_or_default(
            get_s("restore_mode").as_deref(),
            RestoreMirrorMode::Recovery,
        ),
        relocate_data_dir: get_s("relocate_data_dir").map(PathBuf::from),
        overwrite_existing: get_b("overwrite_existing"),
        run_after_backup: get_b("run_after_backup"),
        poll_interval_minutes,
        verify_checkdb: get_b("verify_checkdb"),
        checkdb_hour_utc,
    };
    if task.enabled
        && let Some(target_conn) = current
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id) && c.enabled)
        && let Some(reason) = hotspare_collides_with_backup_source(
            &current,
            target_conn,
            &task.source_database,
            task.target_database_name.as_deref(),
        )
    {
        return render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Rejected restore task: {reason} (op={op_id})"),
            true,
        )
        .await
        .into_response();
    }
    let mut candidate = current.clone();
    candidate
        .restore_tasks
        .retain(|t| !t.id.eq_ignore_ascii_case(&id));
    candidate.restore_tasks.push(task);

    let redirect_loc = format!(
        "/restore?lang={}&theme={}#section-standby",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.save",
                    format!("Saved standby restore task '{name}' (id={id})"),
                ));
            }
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Rejected restore task: {err} (op={op_id})"),
            true,
        )
        .await
        .into_response(),
    }
}

async fn toggle_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let Some(task) = candidate
        .restore_tasks
        .iter_mut()
        .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
    else {
        return render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Standby restore task '{id}' not found (op={op_id})."),
            true,
        )
        .await
        .into_response();
    };
    task.enabled = !task.enabled;
    let new_enabled = task.enabled;
    let redirect_loc = format!(
        "/restore?lang={}&theme={}#section-standby",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate);
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.toggle",
                    format!("Toggled standby restore task '{id}' enabled={new_enabled}"),
                ));
            }
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Failed to update restore task '{id}': {err} (op={op_id})"),
            true,
        )
        .await
        .into_response(),
    }
}

async fn delete_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate
        .restore_tasks
        .retain(|t| !t.id.eq_ignore_ascii_case(id.trim()));
    let redirect_loc = format!(
        "/restore?lang={}&theme={}#section-standby",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate);
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "restore_tasks.delete",
                format!("Deleted standby restore task '{id}'"),
            ));
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_restore_page_async(
            Arc::clone(&state),
            current,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Failed to delete restore task '{id}': {err} (op={op_id})"),
            true,
        )
        .await
        .into_response(),
    }
}

async fn run_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    dispatch_restore_task_action(state, headers, params, body, false).await
}

async fn verify_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    dispatch_restore_task_action(state, headers, params, body, true).await
}

async fn dispatch_restore_task_action(
    state: Arc<AppState>,
    headers: HeaderMap,
    params: UiParams,
    body: String,
    force_verify: bool,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
        .cloned()
    else {
        return render_restore_page_async(
            Arc::clone(&state),
            cfg,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Standby restore task '{id}' not found."),
            true,
        )
        .await
        .into_response();
    };
    if let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        && let Some(reason) = hotspare_collides_with_backup_source(
            &cfg,
            target_conn,
            &task.source_database,
            task.target_database_name.as_deref(),
        )
    {
        return render_restore_page_async(
            Arc::clone(&state),
            cfg,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Refused running restore task '{}': {reason}", task.name),
            true,
        )
        .await
        .into_response();
    }
    let op_id =
        state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), task.id.clone(), force_verify);
    let msg = match (ui_locale, force_verify) {
        (Locale::De, false) => format!(
            "Warm-Standby-Sync für '{}' im Hintergrund gestartet (op={op_id}). Status unter /jobs/{op_id} oder Verlauf.",
            task.name
        ),
        (Locale::En, false) => format!(
            "Warm-Standby sync for '{}' started in background (op={op_id}). Track progress under /jobs/{op_id} or History.",
            task.name
        ),
        (Locale::De, true) => format!(
            "Isolierter Restore- & DBCC-CHECKDB-Lauf für '{}' im Hintergrund gestartet (op={op_id}). Prüfe das Ergebnis im Verlauf oder auf dem Dashboard.",
            task.name
        ),
        (Locale::En, true) => format!(
            "Isolated Restore + DBCC CHECKDB run for '{}' started in background (op={op_id}). Check results in History or Dashboard.",
            task.name
        ),
    };
    let flash_id = state.push_flash(msg, false);
    build_prg_redirect("/restore", ui_locale, ui_theme, &flash_id, None)
}

async fn promote_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let confirm = extract_urlencoded_field(&body, "confirm_promote")
        .as_deref()
        .is_some_and(|v| v == "true" || v == "on" || v == "1");
    let target_db = extract_urlencoded_field(&body, "target_db")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));

    if !confirm {
        let msg = match ui_locale {
            Locale::De => format!(
                "Notfall-Failover abgebrochen: Bitte bestätige die Sicherheits-Checkbox, bevor die Warm-Standby-Datenbank ONLINE geschaltet wird (op={op_id})."
            ),
            Locale::En => format!(
                "Emergency Failover cancelled: check the confirmation box before promoting the warm-standby database ONLINE (op={op_id})."
            ),
        };
        return render_restore_page_async(
            Arc::clone(&state),
            cfg,
            UiParams::default(),
            ui_locale,
            ui_theme,
            msg,
            true,
        )
        .await
        .into_response();
    }

    if !cfg
        .restore_tasks
        .iter()
        .any(|t| t.id.eq_ignore_ascii_case(id.trim()))
    {
        return render_restore_page_async(
            Arc::clone(&state),
            cfg,
            UiParams::default(),
            ui_locale,
            ui_theme,
            format!("Standby restore task '{id}' not found (op={op_id})."),
            true,
        )
        .await
        .into_response();
    }

    // Dispatch Emergency Failover promote onto JobCoordinator so tab close never interrupts
    // WITH RECOVERY, execution_lock prevents races with sync polls, and task.enabled is
    // automatically disabled upon successful promotion (#113, #126).
    let task_id_bg = id.clone();
    let target_db_bg = target_db.clone();
    let promo_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        format!("promote:{}", id.trim().to_ascii_lowercase()),
        move |bg_state, bg_op_id| async move {
            let snap = bg_state.config_snapshot();
            let summary = promote_standby_mirror_task(
                &snap,
                &bg_state.catalog,
                &task_id_bg,
                target_db_bg.as_deref(),
                bg_op_id,
            )
            .await;

            // Auto-disable task.enabled = false under config_write_lock when all databases in the
            // task have been promoted so scheduled standby syncs cannot resume against production (#113).
            if summary.failed_dbs.is_empty() && !summary.promoted_dbs.is_empty() {
                let should_disable = match StandbyStateStore::load_checked(&snap.data_dir) {
                    Ok(sb_state) => {
                        let task_entries = sb_state.entries_for_task(&task_id_bg);
                        let is_wildcard = snap
                            .restore_tasks
                            .iter()
                            .find(|t| t.id.eq_ignore_ascii_case(task_id_bg.trim()))
                            .is_some_and(|t| t.source_database.trim() == "*");
                        target_db_bg.is_none()
                            || (!is_wildcard
                                && !task_entries.is_empty()
                                && task_entries.iter().all(|e| e.promoted_at_utc.is_some()))
                    }
                    Err(err) => {
                        tracing::warn!(task_id = %task_id_bg, error = %err, "Failed loading standby_state.json for auto-disable check (#14)");
                        target_db_bg.is_none()
                    }
                };
                if should_disable {
                    let _cfg_guard = bg_state.config_write_lock.lock().await;
                    let mut fresh = bg_state.config_snapshot();
                    if let Some(t) = fresh
                        .restore_tasks
                        .iter_mut()
                        .find(|t| t.id.eq_ignore_ascii_case(task_id_bg.trim()))
                        && t.enabled
                    {
                        t.enabled = false;
                        if save_config_async(fresh.clone(), bg_state.config_path.clone())
                            .await
                            .is_ok()
                        {
                            bg_state.replace_config(fresh);
                            if let Ok(cat) = bg_state.catalog.lock() {
                                let _ = cat.record_audit_event(&AuditEvent::success(
                                    bg_op_id,
                                    "restore_tasks.promoted_disabled",
                                    format!(
                                        "Automatically disabled standby task '{}' after failover promotion",
                                        task_id_bg
                                    ),
                                ));
                            }
                        }
                    }
                }
            }

            let failed_empty = summary.failed_dbs.is_empty();
            ActionRunSummary {
                operation_id: bg_op_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: summary.promoted_dbs,
                failed_dbs: summary.failed_dbs,
                preflight_warnings: Vec::new(),
                alert_decision: if failed_empty {
                    "standby_promoted".to_string()
                } else {
                    "standby_promote_failed".to_string()
                },
                dead_man_pinged: false,
            }
        },
    );

    let msg = match ui_locale {
        Locale::De => format!(
            "Notfall-Failover (WITH RECOVERY) für '{}' im Hintergrund gestartet (op={promo_op_id}). Status unter /jobs/{promo_op_id} oder Verlauf.",
            id
        ),
        Locale::En => format!(
            "Emergency Failover (WITH RECOVERY) for '{}' started in background (op={promo_op_id}). Track progress at /jobs/{promo_op_id} or History.",
            id
        ),
    };
    let flash_id = state.push_flash(msg, false);
    build_prg_redirect("/restore", ui_locale, ui_theme, &flash_id, None)
}

async fn preview_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PreviewRestoreTaskRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(req.task_id.trim()))
        .cloned()
    else {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(format!("Restore task '{}' not found.", req.task_id)),
            operation_id: op_id.to_string(),
        })
        .into_response();
    };
    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        .cloned()
    else {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(format!(
                "Target DBMS connection '{}' not found.",
                task.target_connection_id
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    };

    // Prefer live WORM manifest scan so dedicated Warm-Standby Server B (empty SQLite) works
    // identically to Server A; fall back to local catalog (offloaded via spawn_blocking) if needed (#126).
    // Preserve explicit empty `source_worm_subdir` (`""` = share root, matching live sync & #72).
    let subdir = task.source_worm_subdir.trim().to_string();
    let dd_smb = cfg.data_dir.clone();
    let smb_pw =
        tokio::task::spawn_blocking(move || resolve_secret(&dd_smb, "DB2WORM_SMB_PASSWORD"))
            .await
            .ok()
            .flatten();
    let mut manifests: Vec<db2worm_core::BackupManifest> = Vec::new();
    let mut worm_err: Option<String> = None;
    match check_network_gate(&cfg).await {
        Ok(_) => match open_configured_storage(&cfg, smb_pw.as_ref()).await {
            Ok(backend) => {
                match reconstruct_all_timelines(backend.as_ref(), &subdir).await {
                    Ok(timelines) => {
                        for tl in timelines {
                            manifests.extend(tl.manifests);
                        }
                    }
                    Err(err) => {
                        worm_err = Some(redact_secret(&err.to_string(), smb_pw.as_ref()));
                    }
                }
                let _ = backend.close().await;
            }
            Err(err) => {
                worm_err = Some(redact_secret(&err.to_string(), smb_pw.as_ref()));
            }
        },
        Err(err) => {
            worm_err = Some(err.to_string());
        }
    }
    if manifests.is_empty() {
        let st_bg = Arc::clone(&state);
        let target_id_filter = cfg.storage.target_id.clone();
        let subdir_filter = subdir.clone();
        manifests = tokio::task::spawn_blocking(move || {
            st_bg
                .catalog
                .lock()
                .map(|c| {
                    c.list_backups(None, usize::MAX)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|r| {
                            r.target_id.eq_ignore_ascii_case(&target_id_filter)
                                && rel_path_within_subdir(&r.rel_path, &subdir_filter)
                        })
                        .map(|r| r.manifest)
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
    }
    if manifests.is_empty()
        && let Some(err_msg) = worm_err
    {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(format!("WORM scan failed: {err_msg}")),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    match build_standby_restore_plan(&task, &target_conn, &manifests) {
        Ok(plan) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.preview",
                    format!(
                        "Computed standby mirror plan for '{}' -> {} ({:?})",
                        plan.source_database, plan.target_database, plan.restore_mode
                    ),
                ));
            }
            Json(PreviewRestoreTaskResponse {
                ok: true,
                plan: Some(plan),
                error: None,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(err) => Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(err),
            operation_id: op_id.to_string(),
        })
        .into_response(),
    }
}

// ============================================================================
// Guided 3-Wizard Setup Hub (/setup & /api/wizard/...)
// ============================================================================

fn clean_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, Serialize)]
struct WizardRecoveryPoint {
    timestamp_rfc3339: String,
    short_label: String,
    kind: String,
    size_bytes: u64,
    is_copy_only: bool,
}

#[derive(Debug, Clone, Serialize)]
struct WizardCatalogDb {
    name: String,
    engine: String,
    source_id: String,
    backup_count: usize,
    latest_utc: String,
    points: Vec<WizardRecoveryPoint>,
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    csrf_token: String,
    auth_active: bool,
    detected_os: String,
    seven_zip_ok: bool,
    seven_zip_status: String,
    cfg_server_name: String,
    cfg_server_role: String,
    cfg_timezone: String,
    cfg_timezone_is_preset: bool,
    cfg_mode: String,
    active_storage_type: String,
    cfg_network_profile: String,
    cfg_tailscale_target_ip: String,
    cfg_vendor_profile: String,
    cfg_smb_unc: String,
    cfg_smb_username: String,
    cfg_s3_endpoint: String,
    cfg_s3_region: String,
    cfg_s3_bucket: String,
    s3_access_key_env: String,
    s3_secret_key_env: String,
    cfg_local_path: String,
    cfg_subdir: String,
    cfg_quota_gb: u64,
    cfg_worm_lock_days: u32,
    cfg_encrypt_archives: bool,
    cfg_recovery_key_confirmed: bool,
    cfg_telegram_chat_id: String,
    telegram_token_env: String,
    cfg_webhook_urls: String,
    smb_secret_ready: bool,
    seven_zip_secret_ready: bool,
    telegram_secret_ready: bool,
    db_secret_ready: bool,
    connections: Vec<DbmsConnectionView>,
    catalog_dbs_json: String,
}

fn manifest_recoverable_boundary_utc(m: &db2worm_core::BackupManifest) -> DateTime<Utc> {
    if m.engine == DatabaseEngine::MsSql
        && let Some(ref lsn) = m.mssql_lsn
    {
        return match m.backup_kind {
            BackupKind::Log => lsn
                .backup_start_utc
                .or(lsn.backup_finish_utc)
                .unwrap_or(m.created_at_utc),
            BackupKind::Full | BackupKind::Diff => {
                lsn.backup_finish_utc.unwrap_or(m.created_at_utc)
            }
        };
    }
    m.created_at_utc
}

fn is_scanned_tier_dir(segment: &str) -> bool {
    matches!(segment, "FULL" | "DIFF" | "LOG")
}

/// Returns `true` only when `rel_path` matches one of the exact layouts scanned by
/// `reconstruct_all_timelines_with_diagnostics` under `clean_subdir` (`<root>/<TIER>/<file>` or
/// `<root>/<db>/<TIER>/<file>`, skipping internal storage dirs).
fn rel_path_within_subdir(rel_path: &str, clean_subdir: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let rel_parts: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let clean_norm = clean_subdir.replace('\\', "/");
    let sub_parts: Vec<&str> = clean_norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if rel_parts.len() < sub_parts.len()
        || !rel_parts
            .iter()
            .zip(sub_parts.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return false;
    }
    match &rel_parts[sub_parts.len()..] {
        [tier, _file] => is_scanned_tier_dir(tier),
        [db_dir, tier, _file] => {
            !db2worm_core::is_internal_storage_dir(db_dir) && is_scanned_tier_dir(tier)
        }
        _ => false,
    }
}

fn collect_wizard_catalog_dbs(
    catalog: &Mutex<CatalogStore>,
    scope_target_id: Option<&str>,
    scope_subdir: Option<&str>,
) -> Vec<WizardCatalogDb> {
    let Ok(cat) = catalog.lock() else {
        return Vec::new();
    };
    let rows = cat
        .list_recent_per_timeline(scope_target_id, scope_subdir, 24)
        .unwrap_or_default();
    let mut grouped: std::collections::BTreeMap<
        (String, String, String),
        Vec<db2worm_catalog::CatalogBackupRow>,
    > = std::collections::BTreeMap::new();
    for row in rows {
        if let Some(tid) = scope_target_id
            && !tid.trim().is_empty()
            && !row.target_id.eq_ignore_ascii_case(tid.trim())
        {
            continue;
        }
        if let Some(sub) = scope_subdir
            && !rel_path_within_subdir(&row.rel_path, sub)
        {
            continue;
        }
        let sid = row.manifest.source_id.clone().unwrap_or_default();
        let key = (
            format!("{:?}", row.manifest.engine),
            db2worm_core::db_name_key(row.manifest.engine, &row.manifest.database_name),
            db2worm_core::source_id_key(row.manifest.engine, &sid),
        );
        grouped.entry(key).or_default().push(row);
    }
    let mut out = Vec::with_capacity(grouped.len());
    for (_key, mut group) in grouped {
        group.sort_by_key(|r| manifest_recoverable_boundary_utc(&r.manifest));
        let Some(last) = group.last() else {
            continue;
        };
        let name = last.manifest.database_name.clone();
        let engine = match last.manifest.engine {
            DatabaseEngine::MsSql => "mssql",
            DatabaseEngine::PostgreSql => "postgresql",
        }
        .to_string();
        let source_id = last.manifest.source_id.clone().unwrap_or_default();
        let latest_utc = manifest_recoverable_boundary_utc(&last.manifest)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let backup_count = group.len();
        let start = group.len().saturating_sub(24);
        let points = group[start..]
            .iter()
            .map(|r| {
                let ts = manifest_recoverable_boundary_utc(&r.manifest);
                WizardRecoveryPoint {
                    timestamp_rfc3339: ts.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                    short_label: ts.format("%m-%d %H:%M UTC").to_string(),
                    kind: r.manifest.backup_kind.as_str().to_string(),
                    size_bytes: r.manifest.archive_size_bytes,
                    is_copy_only: r.manifest.is_copy_only,
                }
            })
            .collect();
        out.push(WizardCatalogDb {
            name,
            engine,
            source_id,
            backup_count,
            latest_utc,
            points,
        });
    }
    out
}

async fn setup_wizards_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(locale, theme, cfg.mode);

    let data_dir = cfg.data_dir.clone();
    let cfg_for_bg = Arc::clone(&cfg);
    let st_bg = Arc::clone(&state);
    let sz_info = state.cached_seven_zip_status().await;
    let scope_tid = cfg.storage.target_id.clone();
    let scope_sub = normalize_rel_path(&cfg.storage.subdir).ok();
    let (vault_snap, catalog_dbs) = tokio::task::spawn_blocking(move || {
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let dbs =
            collect_wizard_catalog_dbs(&st_bg.catalog, Some(&scope_tid), scope_sub.as_deref());
        (vault, dbs)
    })
    .await
    .unwrap_or_else(|_| (SecretVault::default(), Vec::new()));

    let active_storage_type = if cfg_for_bg.storage.local_path.is_some() {
        "local"
    } else if cfg_for_bg
        .storage
        .s3_endpoint
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        "s3"
    } else {
        "smb"
    }
    .to_string();

    let tg_env = cfg_for_bg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.bot_token_env.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_TELEGRAM_BOT_TOKEN_ENV)
        .to_string();

    let cfg_timezone_is_preset = cfg_for_bg.server.timezone.trim().is_empty()
        || PRESET_TIMEZONES
            .iter()
            .any(|z| z.eq_ignore_ascii_case(cfg_for_bg.server.timezone.trim()));

    let detected_os = format!(
        "{} ({})",
        match std::env::consts::OS {
            "windows" => "Windows",
            "linux" => "Linux",
            other => other,
        },
        std::env::consts::ARCH
    );

    let catalog_dbs_json = serde_json::to_string(&catalog_dbs).unwrap_or_else(|_| "[]".to_string());
    let tmpl = SetupTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/setup".to_string(),
        page_title: if locale == Locale::De {
            "Einrichtungs-Assistenten".to_string()
        } else {
            "Setup Wizards".to_string()
        },
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
        detected_os,
        seven_zip_ok: sz_info.0,
        seven_zip_status: sz_info.1,
        cfg_server_name: cfg_for_bg.server.server_name.clone(),
        cfg_server_role: cfg_for_bg.server.role.as_str().to_string(),
        cfg_timezone: cfg_for_bg.server.timezone.clone(),
        cfg_timezone_is_preset,
        cfg_mode: match cfg_for_bg.mode {
            OperatingMode::Test => "test",
            OperatingMode::Production => "production",
        }
        .to_string(),
        active_storage_type,
        cfg_network_profile: match cfg_for_bg.network_profile {
            NetworkProfile::TailscaleStrict => "tailscale_strict",
            NetworkProfile::OfflineLan => "offline_lan",
        }
        .to_string(),
        cfg_tailscale_target_ip: cfg_for_bg.tailscale_target_ip.clone().unwrap_or_default(),
        cfg_vendor_profile: vendor_profile_slug(cfg_for_bg.storage.vendor_profile).to_string(),
        cfg_smb_unc: cfg_for_bg.storage.smb_unc.clone().unwrap_or_default(),
        cfg_smb_username: cfg_for_bg.storage.smb_username.clone().unwrap_or_default(),
        cfg_s3_endpoint: cfg_for_bg.storage.s3_endpoint.clone().unwrap_or_default(),
        cfg_s3_region: cfg_for_bg
            .storage
            .s3_region
            .clone()
            .unwrap_or_else(|| "us-east-1".to_string()),
        cfg_s3_bucket: cfg_for_bg.storage.s3_bucket.clone().unwrap_or_default(),
        s3_access_key_env: cfg_for_bg
            .storage
            .s3_access_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_ACCESS_KEY")
            .to_string(),
        s3_secret_key_env: cfg_for_bg
            .storage
            .s3_secret_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_SECRET_KEY")
            .to_string(),
        cfg_local_path: cfg_for_bg
            .storage
            .local_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        cfg_subdir: cfg_for_bg.storage.subdir.clone(),
        cfg_quota_gb: cfg_for_bg.storage.quota_gb,
        cfg_worm_lock_days: cfg_for_bg.storage.worm_lock_days,
        cfg_encrypt_archives: cfg_for_bg.encrypt_archives,
        cfg_recovery_key_confirmed: cfg_for_bg.recovery_key_confirmed,
        cfg_telegram_chat_id: cfg_for_bg
            .notify
            .telegram
            .as_ref()
            .map(|t| t.chat_id.clone())
            .unwrap_or_default(),
        telegram_token_env: tg_env.clone(),
        cfg_webhook_urls: cfg_for_bg.notify.webhook_urls.join("\n"),
        smb_secret_ready: vault_snap
            .source_for("DB2WORM_SMB_PASSWORD")
            .is_configured(),
        seven_zip_secret_ready: vault_snap.source_for("DB2WORM_7Z_PASSWORD").is_configured(),
        telegram_secret_ready: vault_snap.source_for(&tg_env).is_configured(),
        db_secret_ready: vault_snap.source_for("DB2WORM_DB_PASSWORD").is_configured(),
        connections: build_connection_views_with_vault(&cfg_for_bg, &vault_snap),
        catalog_dbs_json,
    };
    render_template(tmpl)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct WizardDoctorRequest {
    csrf_token: Option<String>,
    /// Optional wizard mode (`"backup"` or `"hotspare"`). When omitted (`{}`), audits the saved config.
    wizard_mode: Option<String>,
    server_name: Option<String>,
    timezone: Option<String>,
    engine: Option<String>,
    host: Option<String>,
    port: Option<String>,
    instance_name: Option<String>,
    windows_auth: Option<bool>,
    username: Option<String>,
    password_env: Option<String>,
    db_password_once: Option<String>,
    encrypt_connection: Option<bool>,
    trust_server_certificate: Option<bool>,
    selection_mode: Option<String>,
    selected_databases: Option<Vec<String>>,
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    vendor_profile: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    smb_password_once: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
    local_path: Option<String>,
    subdir: Option<String>,
    quota_gb: Option<u64>,
    worm_lock_days: Option<u32>,
    encrypt_archives: Option<bool>,
    recovery_key_confirmed: Option<bool>,
    archive_password_once: Option<String>,
    verify_after_backup: Option<bool>,
    schedule_preset: Option<String>,
    telegram_chat_id: Option<String>,
    webhook_urls: Option<String>,
    mode: Option<String>,
    estimated_db_size_gb: Option<u64>,
    // Optional hotspare wizard fields
    combined_mode: Option<bool>,
    source_database: Option<String>,
    target_database_name: Option<String>,
}

#[derive(Debug, Serialize)]
struct WizardDoctorResponse {
    ok: bool,
    passed: bool,
    operation_id: String,
    checks: Vec<DoctorCheck>,
}

struct EndpointKey<'a> {
    engine: DatabaseEngine,
    host: &'a str,
    port: Option<u16>,
    instance_name: Option<&'a str>,
}

fn endpoints_match(a: EndpointKey<'_>, b: EndpointKey<'_>) -> bool {
    if a.engine != b.engine || !a.host.trim().eq_ignore_ascii_case(b.host.trim()) {
        return false;
    }
    let norm_inst = |i: Option<&str>| i.map(str::trim).unwrap_or("").to_ascii_lowercase();
    let ia = norm_inst(a.instance_name);
    let ib = norm_inst(b.instance_name);
    if ia != ib {
        return false;
    }
    let eff_port = |eng: DatabaseEngine, p: Option<u16>, inst: &str| match eng {
        DatabaseEngine::MsSql if inst.is_empty() => {
            Some(p.unwrap_or(db2worm_db_mssql::DEFAULT_MSSQL_PORT))
        }
        DatabaseEngine::MsSql => p,
        DatabaseEngine::PostgreSql => Some(p.unwrap_or(DEFAULT_POSTGRES_PORT)),
    };
    eff_port(a.engine, a.port, &ia) == eff_port(b.engine, b.port, &ib)
}

async fn wizard_doctor_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardDoctorRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let saved_cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&saved_cfg, &headers, None);

    let Some(wiz_mode) = clean_opt(req.wizard_mode).map(|m| m.to_ascii_lowercase()) else {
        let rep = run_doctor(&saved_cfg, ui_locale).await;
        return Json(WizardDoctorResponse {
            ok: true,
            passed: rep.passed,
            operation_id: rep.operation_id.to_string(),
            checks: rep.checks,
        })
        .into_response();
    };

    let op_id = OperationId::new();
    let mut draft = saved_cfg.clone();
    let mut opts = DoctorRunOptions::default();

    if let Some(name) = clean_opt(req.server_name) {
        draft.server.server_name = name;
    }
    if let Some(tz) = clean_opt(req.timezone) {
        draft.server.timezone = tz;
    }
    apply_wizard_storage_and_notify(
        &mut draft,
        WizardStorageNotifyInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            vendor_profile: req.vendor_profile,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            local_path: req.local_path,
            subdir: req.subdir,
            telegram_chat_id: req.telegram_chat_id,
            webhook_urls: req.webhook_urls,
        },
    );
    if let Some(q) = req.quota_gb.filter(|&v| v > 0) {
        draft.storage.quota_gb = q;
    }
    if let Some(lock_d) = req.worm_lock_days {
        draft.storage.worm_lock_days = lock_d;
        if draft.storage.retention_days < lock_d {
            draft.storage.retention_days = lock_d;
        }
    }
    if let Some(enc) = req.encrypt_archives {
        draft.encrypt_archives = enc;
    }
    if let Some(conf) = req.recovery_key_confirmed {
        draft.recovery_key_confirmed = conf;
    }
    if let Some(mode_raw) = clean_opt(req.mode) {
        draft.mode = if mode_raw.eq_ignore_ascii_case("production") {
            OperatingMode::Production
        } else {
            OperatingMode::Test
        };
    }
    let draft_estimated_db_gb = req.estimated_db_size_gb.filter(|&v| v > 0);

    // Archive password never leaves localhost — accept optional in-form password (preserving whitespace).
    if let Some(enc_once) = req
        .archive_password_once
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        opts.secret_overrides.insert(
            "DB2WORM_7Z_PASSWORD".to_string(),
            SecretString::new(enc_once.to_string()),
        );
    }

    // Anti-exfiltration guard (#92) for unsaved storage endpoints (SMB / S3).
    let same_smb = draft
        .storage
        .smb_unc
        .as_deref()
        .map(str::trim)
        .zip(saved_cfg.storage.smb_unc.as_deref().map(str::trim))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let same_s3 = draft
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .zip(saved_cfg.storage.s3_endpoint.as_deref().map(str::trim))
        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && draft
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.s3_bucket.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a == b);

    let smb_once = req
        .smb_password_once
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| SecretString::new(s.to_string()));
    if draft.storage.local_path.is_none() {
        if draft
            .storage
            .s3_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            if !same_s3 {
                let ak_env = draft
                    .storage
                    .s3_access_key_env
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("DB2WORM_S3_ACCESS_KEY")
                    .to_string();
                let sk_env = draft
                    .storage
                    .s3_secret_key_env
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("DB2WORM_S3_SECRET_KEY")
                    .to_string();
                opts.blocked_stored_keys.insert(ak_env);
                opts.blocked_stored_keys.insert(sk_env);
                opts.storage_exfil_block_reason = Some(
                    "S3 target differs from saved configuration — save storage settings first before testing with stored S3 keys (#92)."
                        .to_string(),
                );
            }
        } else if draft.storage.smb_unc.is_some() {
            if !same_smb {
                opts.blocked_stored_keys
                    .insert("DB2WORM_SMB_PASSWORD".to_string());
                if let Some(pw) = smb_once {
                    opts.secret_overrides
                        .insert("DB2WORM_SMB_PASSWORD".to_string(), pw);
                } else {
                    opts.storage_exfil_block_reason = Some(
                        "SMB target differs from saved configuration — enter a one-time SMB password (or click Vault in Step 3) before running Doctor (#92)."
                            .to_string(),
                    );
                }
            } else if let Some(pw) = smb_once {
                opts.secret_overrides
                    .insert("DB2WORM_SMB_PASSWORD".to_string(), pw);
            }
        }
    }

    // Build in-memory draft connection & job/restore-task matching the active wizard.
    let engine = match clean_opt(req.engine)
        .unwrap_or_else(|| "mssql".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "postgresql" | "postgres" | "pg" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = clean_opt(req.host).unwrap_or_default();
    let port = match clean_opt(req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(WizardDoctorResponse {
                    ok: true,
                    passed: false,
                    operation_id: op_id.to_string(),
                    checks: vec![DoctorCheck {
                        name: "config".to_string(),
                        status: CheckStatus::Fail,
                        detail: format!("Invalid database port '{raw}' (must be 1..65535)."),
                    }],
                })
                .into_response();
            }
        },
        None => None,
    };
    let eff_instance = (engine == DatabaseEngine::MsSql)
        .then(|| clean_opt(req.instance_name))
        .flatten();
    let default_pw_key = if wiz_mode == "hotspare" {
        "DB2WORM_HOTSPARE_DB_PASSWORD"
    } else {
        "DB2WORM_DB_PASSWORD"
    };
    let pw_env = clean_opt(req.password_env).or_else(|| Some(default_pw_key.to_string()));
    if let Some(ref env_name) = pw_env
        && let Err(err) = validate_db_password_env_name(env_name)
    {
        return Json(WizardDoctorResponse {
            ok: true,
            passed: false,
            operation_id: op_id.to_string(),
            checks: vec![DoctorCheck {
                name: "config".to_string(),
                status: CheckStatus::Fail,
                detail: err,
            }],
        })
        .into_response();
    }

    let windows_auth = engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false);
    let encrypt_connection = req.encrypt_connection.unwrap_or(true);
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && req.trust_server_certificate.unwrap_or(true);
    let draft_ep = EndpointKey {
        engine,
        host: &host,
        port,
        instance_name: eff_instance.as_deref(),
    };
    let matching_conns: Vec<_> = saved_cfg
        .connections
        .iter()
        .filter(|c| {
            endpoints_match(
                EndpointKey {
                    engine: c.engine,
                    host: &c.host,
                    port: c.port,
                    instance_name: c.instance_name.as_deref(),
                },
                EndpointKey {
                    engine: draft_ep.engine,
                    host: draft_ep.host,
                    port: draft_ep.port,
                    instance_name: draft_ep.instance_name,
                },
            )
        })
        .collect();
    let matching_dbs: Vec<_> = saved_cfg
        .databases
        .iter()
        .filter(|d| {
            endpoints_match(
                EndpointKey {
                    engine: d.engine,
                    host: &d.host,
                    port: d.port,
                    instance_name: d.instance_name.as_deref(),
                },
                EndpointKey {
                    engine: draft_ep.engine,
                    host: draft_ep.host,
                    port: draft_ep.port,
                    instance_name: draft_ep.instance_name,
                },
            )
        })
        .collect();
    let same_db_endpoint = !matching_conns.is_empty() || !matching_dbs.is_empty();

    if !windows_auth && let Some(ref key) = pw_env {
        let db_once = req
            .db_password_once
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| SecretString::new(s.to_string()));
        if let Some(pw) = db_once {
            opts.blocked_stored_keys.insert(key.clone());
            opts.secret_overrides.insert(key.clone(), pw);
        } else if !same_db_endpoint {
            opts.blocked_stored_keys.insert(key.clone());
            opts.db_exfil_block_reason = Some(
                "Database target differs from saved configuration — enter the DB password in Step 2 (or save first) before running Doctor (#92)."
                    .to_string(),
            );
        } else {
            // Mirror `resolve_db_connection_request` (#20, #92): only allow reusing a stored DB secret
            // when a matching saved connection/DB owns that `password_env` (SQL login, not Windows Auth)
            // and neither TLS encryption nor certificate validation is downgraded.
            let allowed_conn = matching_conns.iter().any(|c| {
                let saved_env = c
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                let env_ok = saved_env.eq_ignore_ascii_case(key);
                let tls_ok = !(c.encrypt_connection && !encrypt_connection);
                let trust_ok = !(engine == DatabaseEngine::MsSql
                    && !c.trust_server_certificate
                    && trust_server_certificate);
                !c.windows_auth && env_ok && tls_ok && trust_ok
            });
            let allowed_db = matching_dbs.iter().any(|d| {
                let saved_env = d
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                let env_ok = saved_env.eq_ignore_ascii_case(key);
                let trust_ok = !(engine == DatabaseEngine::MsSql
                    && !d.trust_server_certificate
                    && trust_server_certificate);
                !d.windows_auth && env_ok && encrypt_connection && trust_ok
            });
            if !allowed_conn && !allowed_db {
                opts.blocked_stored_keys.insert(key.clone());
                opts.db_exfil_block_reason = Some(
                    "Refused reusing stored database credentials: password_env, authentication mode, TLS encryption, or certificate trust must match the saved connection without downgrading security (#20, #92)."
                        .to_string(),
                );
            }
        }
    }

    let draft_conn_id = "wizard-draft-conn".to_string();
    let draft_conn = DbmsConnectionConfig {
        id: draft_conn_id.clone(),
        name: match engine {
            DatabaseEngine::MsSql => format!("MS SQL ({host})"),
            DatabaseEngine::PostgreSql => format!("PostgreSQL ({host})"),
        },
        engine,
        host: host.clone(),
        port,
        instance_name: eff_instance,
        windows_auth,
        username: clean_opt(req.username),
        password_env: pw_env,
        encrypt_connection,
        trust_server_certificate,
        ca_cert_path: matching_conns
            .iter()
            .find_map(|c| c.ca_cert_path.clone())
            .or_else(|| matching_dbs.iter().find_map(|d| d.ca_cert_path.clone())),
        sql_server_staging_dir: if engine == DatabaseEngine::MsSql {
            matching_conns
                .iter()
                .find_map(|c| c.sql_server_staging_dir.clone())
                .or_else(|| {
                    matching_dbs
                        .iter()
                        .find_map(|d| d.sql_server_staging_dir.clone())
                })
        } else {
            None
        },
        enabled: true,
    };

    if wiz_mode == "hotspare" {
        draft.server.role = if req.combined_mode.unwrap_or(false) {
            ServerRole::Combined
        } else {
            ServerRole::Hotspare
        };
        draft.connections = vec![draft_conn];
        draft.databases.clear();
        draft.jobs.clear();
        draft.restore_tasks = vec![RestoreMirrorTaskConfig {
            id: "wizard-draft-standby".to_string(),
            name: "Hotspare Draft".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: clean_opt(req.source_database).unwrap_or_else(|| "*".to_string()),
            source_worm_subdir: draft.storage.subdir.clone(),
            target_connection_id: draft_conn_id,
            target_database_name: clean_opt(req.target_database_name),
            ..RestoreMirrorTaskConfig::default()
        }];
    } else {
        draft.server.role = ServerRole::Backup;
        let preset = clean_opt(req.schedule_preset).unwrap_or_else(|| "standard".to_string());
        let job_sched = apply_wizard_schedule_preset(&mut draft.schedule, engine, preset.as_str());
        let selection_mode = match clean_opt(req.selection_mode).as_deref() {
            Some("selected") => DatabaseSelectionMode::Selected,
            _ => DatabaseSelectionMode::AllNonSystem,
        };
        let selected_dbs: Vec<String> = req
            .selected_databases
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let draft_job = BackupJobConfig {
            id: "wizard-draft-job".to_string(),
            name: format!("{} Backup", draft.server.server_name),
            enabled: true,
            connection_id: draft_conn_id,
            selection_mode,
            selected_databases: selected_dbs,
            destination_label: draft.storage.target_id.clone(),
            estimated_db_size_gb: draft_estimated_db_gb,
            show_system_databases: false,
            schedule: job_sched,
            notifications: JobNotificationConfig::default(),
            compression: CompressionOptions {
                encrypt: draft.encrypt_archives,
                ..CompressionOptions::default()
            },
            scripts: CustomScriptsConfig::default(),
            options: JobOptionsConfig {
                verify_after_backup: req.verify_after_backup.unwrap_or(false),
                ..JobOptionsConfig::default()
            },
        };
        draft.connections = vec![draft_conn];
        draft.jobs = vec![draft_job];
        draft.databases.clear();
        draft.restore_tasks.clear();
    }

    let rep = run_doctor_with_options(&draft, ui_locale, &opts).await;
    Json(WizardDoctorResponse {
        ok: true,
        passed: rep.passed,
        operation_id: rep.operation_id.to_string(),
        checks: rep.checks,
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
struct WizardReconstructRequest {
    csrf_token: Option<String>,
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    smb_password_once: Option<String>,
    local_path: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
    s3_access_key_once: Option<String>,
    s3_secret_key_once: Option<String>,
    subdir: Option<String>,
}

#[derive(Debug, Serialize)]
struct WizardReconstructResponse {
    ok: bool,
    summary: String,
    reconstructed_count: usize,
    databases: Vec<WizardCatalogDb>,
    operation_id: String,
}

#[derive(Debug, Default)]
struct WizardStorageOverrideInput {
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    local_path: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
    subdir: Option<String>,
}

/// Applies transient Wizard storage overrides onto a cloned `DaemonConfig` without mutating
/// saved `db2worm.toml`, keeping reconstruct, plan CLI generation, and live disaster execution
/// consistent across SMB3, S3, and Local targets.
fn apply_wizard_storage_override(cfg: &mut DaemonConfig, input: WizardStorageOverrideInput) {
    if let Some(np) = clean_opt(input.network_profile) {
        cfg.network_profile = match np.as_str() {
            "offline_lan" => NetworkProfile::OfflineLan,
            _ => NetworkProfile::TailscaleStrict,
        };
    }
    if input.tailscale_target_ip.is_some() {
        cfg.tailscale_target_ip = clean_opt(input.tailscale_target_ip);
    }
    if input.smb_unc.is_some() {
        cfg.storage.smb_unc = clean_opt(input.smb_unc);
    }
    if input.smb_username.is_some() {
        cfg.storage.smb_username = clean_opt(input.smb_username);
    }
    if input.local_path.is_some() {
        cfg.storage.local_path = clean_opt(input.local_path).map(PathBuf::from);
    }
    if input.s3_endpoint.is_some() {
        cfg.storage.s3_endpoint = clean_opt(input.s3_endpoint);
    }
    if input.s3_region.is_some() {
        cfg.storage.s3_region = clean_opt(input.s3_region);
    }
    if input.s3_bucket.is_some() {
        cfg.storage.s3_bucket = clean_opt(input.s3_bucket);
    }
    if let Some(st) = clean_opt(input.storage_type) {
        match st.as_str() {
            "smb" => {
                cfg.storage.local_path = None;
                cfg.storage.s3_endpoint = None;
                cfg.storage.s3_region = None;
                cfg.storage.s3_bucket = None;
            }
            "s3" => {
                cfg.storage.local_path = None;
                cfg.storage.smb_unc = None;
                cfg.storage.smb_username = None;
            }
            "local" => {
                cfg.storage.smb_unc = None;
                cfg.storage.smb_username = None;
                cfg.storage.s3_endpoint = None;
                cfg.storage.s3_region = None;
                cfg.storage.s3_bucket = None;
            }
            _ => {}
        }
    }
    if let Some(raw_sub) = input.subdir {
        cfg.storage.subdir = raw_sub.trim().to_string();
    }
    if cfg.network_profile == NetworkProfile::TailscaleStrict && cfg.tailscale_target_ip.is_none() {
        cfg.tailscale_target_ip = extract_tailscale_ip_from_storage(&cfg.storage);
    }
    // Fail-safe tighten SMB3 encryption if the override moved away from TailscaleStrict or a literal Tailscale IP.
    if cfg.storage.smb_transport_encryption == SmbTransportEncryption::AutoInTailscale
        && crate::pipeline::effective_smb_require_encryption(cfg)
    {
        cfg.storage.smb_transport_encryption = SmbTransportEncryption::Required;
    }
}

/// Returns `(same_smb, same_s3)` comparing an overridden candidate storage target against the
/// persisted `db2worm.toml` config for `#92` credential anti-exfiltration enforcement.
fn wizard_storage_matches_saved(candidate: &DaemonConfig, saved: &DaemonConfig) -> (bool, bool) {
    let saved_is_local = saved.storage.local_path.is_some();
    let saved_is_s3 = !saved_is_local
        && saved
            .storage
            .s3_endpoint
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
    let saved_is_smb = !saved_is_local && !saved_is_s3;

    let same_smb = saved_is_smb
        && candidate.storage.local_path.is_none()
        && candidate.storage.s3_endpoint.is_none()
        && candidate
            .storage
            .smb_unc
            .as_deref()
            .map(str::trim)
            .zip(saved.storage.smb_unc.as_deref().map(str::trim))
            .is_some_and(|(a, b)| !a.is_empty() && a.eq_ignore_ascii_case(b));
    let same_s3 = saved_is_s3
        && candidate.storage.local_path.is_none()
        && candidate
            .storage
            .s3_endpoint
            .as_deref()
            .map(str::trim)
            .zip(saved.storage.s3_endpoint.as_deref().map(str::trim))
            .is_some_and(|(a, b)| !a.is_empty() && a.eq_ignore_ascii_case(b))
        && candidate
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .zip(saved.storage.s3_bucket.as_deref().map(str::trim))
            .is_some_and(|(a, b)| !a.is_empty() && a == b);
    (same_smb, same_s3)
}

async fn wizard_reconstruct_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardReconstructRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let saved_cfg = state.config_snapshot();
    let mut scan_cfg = saved_cfg.clone();

    apply_wizard_storage_override(
        &mut scan_cfg,
        WizardStorageOverrideInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            local_path: req.local_path,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            subdir: req.subdir,
        },
    );

    // Anti-exfiltration guard (#92): never send stored vault/env SMB or S3 credentials to an unsaved target!
    let (same_smb, same_s3) = wizard_storage_matches_saved(&scan_cfg, &saved_cfg);

    let pw_once = req
        .smb_password_once
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    let s3_ak_once = clean_opt(req.s3_access_key_once).map(SecretString::new);
    let s3_sk_once = clean_opt(req.s3_secret_key_once).map(SecretString::new);
    let s3_keys_once = match (s3_ak_once.as_ref(), s3_sk_once.as_ref()) {
        (Some(ak), Some(sk)) => Some((ak, sk)),
        (Some(_), None) | (None, Some(_)) => {
            return Json(WizardReconstructResponse {
                ok: false,
                summary: "Provide both one-time S3 Access Key and Secret Key together before scanning an unsaved S3 endpoint.".to_string(),
                reconstructed_count: 0,
                databases: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
        (None, None) => None,
    };

    if scan_cfg.storage.local_path.is_none()
        && scan_cfg.storage.s3_endpoint.is_some()
        && !same_s3
        && s3_keys_once.is_none()
    {
        return Json(WizardReconstructResponse {
            ok: false,
            summary: "S3 target differs from saved configuration — enter one-time S3 Access & Secret Keys or save storage settings first before scanning with stored S3 keys (#92).".to_string(),
            reconstructed_count: 0,
            databases: Vec::new(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    if scan_cfg.storage.local_path.is_none()
        && scan_cfg.storage.s3_endpoint.is_none()
        && scan_cfg.storage.smb_unc.is_some()
        && !same_smb
        && pw_once.is_none()
    {
        return Json(WizardReconstructResponse {
            ok: false,
            summary: "SMB target differs from saved configuration — enter a one-time SMB password or save storage settings first (#92).".to_string(),
            reconstructed_count: 0,
            databases: Vec::new(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    if let Err(err) = check_network_gate(&scan_cfg).await {
        return Json(WizardReconstructResponse {
            ok: false,
            summary: format!("Network gate blocked scan: {err}"),
            reconstructed_count: 0,
            databases: Vec::new(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let smb_pw = if same_smb {
        pw_once
            .clone()
            .or_else(|| resolve_secret(&saved_cfg.data_dir, "DB2WORM_SMB_PASSWORD"))
    } else {
        pw_once.clone()
    };

    let backend =
        match open_configured_storage_with_s3_override(&scan_cfg, smb_pw.as_ref(), s3_keys_once)
            .await
        {
            Ok(b) => b,
            Err(err) => {
                let safe1 = redact_secret(&err.to_string(), smb_pw.as_ref());
                let safe2 = redact_secret(&safe1, s3_ak_once.as_ref());
                let safe = redact_secret(&safe2, s3_sk_once.as_ref());
                return Json(WizardReconstructResponse {
                    ok: false,
                    summary: format!("Storage connection failed: {safe}"),
                    reconstructed_count: 0,
                    databases: Vec::new(),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        };

    let subdir = scan_cfg.storage.subdir.clone();
    let scan_res = reconstruct_all_timelines_with_diagnostics(backend.as_ref(), &subdir).await;
    let _ = backend.close().await;

    match scan_res {
        Ok(diag) => {
            let corrupted = diag.diagnostics.len();
            let root = normalize_rel_path(&subdir).unwrap_or_else(|_| subdir.clone());
            let target_id = scan_cfg.storage.target_id.clone();
            let st_bg = Arc::clone(&state);
            let persist_res: Result<(usize, Vec<WizardCatalogDb>), String> =
                tokio::task::spawn_blocking(move || {
                    let mut items = Vec::new();
                    for tl in &diag.timelines {
                        let fallback_db_dir =
                            join_rel(&root, &sanitize_identifier(&tl.database_name));
                        for m in &tl.manifests {
                            let rel = if let Some(dir) = tl.manifest_dirs.get(&m.backup_id) {
                                join_rel(dir, &m.archive_file_name)
                            } else {
                                let tier_dir = join_rel(&fallback_db_dir, m.backup_kind.as_str());
                                join_rel(&tier_dir, &m.archive_file_name)
                            };
                            items.push((rel, m));
                        }
                    }
                    let batch: Vec<(&str, &str, &db2worm_core::BackupManifest)> = items
                        .iter()
                        .map(|(rel, m)| (target_id.as_str(), rel.as_str(), *m))
                        .collect();
                    let cat = st_bg
                        .catalog
                        .lock()
                        .map_err(|_| "catalog mutex poisoned".to_string())?;
                    let imported = match cat.record_backups_batch(&batch) {
                        Ok(c) => c,
                        Err(err) => {
                            let _ = cat.record_audit_event(&AuditEvent::failure(
                                op_id,
                                "wizard.reconstruct",
                                "E_CATALOG_WRITE",
                                format!("Failed persisting reconstructed manifests: {err}"),
                            ));
                            return Err(format!("Failed persisting reconstructed manifests: {err}"));
                        }
                    };
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "wizard.reconstruct",
                        format!(
                            "Scanned {imported} manifest(s) from WORM storage ({corrupted} unreadable)"
                        ),
                    ));
                    drop(cat);
                    Ok((
                        imported,
                        collect_wizard_catalog_dbs(&st_bg.catalog, Some(&target_id), Some(&root)),
                    ))
                })
                .await
                .unwrap_or_else(|e| Err(format!("Catalog persistence task failed: {e}")));

            let (count, dbs) = match persist_res {
                Ok(pair) => pair,
                Err(err_msg) => {
                    return Json(WizardReconstructResponse {
                        ok: false,
                        summary: err_msg,
                        reconstructed_count: 0,
                        databases: Vec::new(),
                        operation_id: op_id.to_string(),
                    })
                    .into_response();
                }
            };

            let summary = if corrupted > 0 {
                format!(
                    "Scanned {count} backup manifest(s) across {} database(s) ({corrupted} unreadable manifest(s) skipped).",
                    dbs.len()
                )
            } else {
                format!(
                    "Scanned {count} backup manifest(s) across {} database(s) directly from WORM storage.",
                    dbs.len()
                )
            };
            Json(WizardReconstructResponse {
                ok: true,
                summary,
                reconstructed_count: count,
                databases: dbs,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(err) => {
            let safe = redact_secret(&err.to_string(), smb_pw.as_ref());
            Json(WizardReconstructResponse {
                ok: false,
                summary: format!("Failed scanning WORM manifests: {safe}"),
                reconstructed_count: 0,
                databases: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct WizardBackupApplyRequest {
    csrf_token: Option<String>,
    server_name: Option<String>,
    timezone: Option<String>,
    server_role: Option<String>,
    engine: String,
    connection_id: Option<String>,
    connection_name: Option<String>,
    host: String,
    port: Option<String>,
    instance_name: Option<String>,
    windows_auth: Option<bool>,
    username: Option<String>,
    password_env: Option<String>,
    encrypt_connection: Option<bool>,
    trust_server_certificate: Option<bool>,
    selection_mode: Option<String>,
    selected_databases: Option<Vec<String>>,
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    vendor_profile: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
    local_path: Option<String>,
    subdir: Option<String>,
    encrypt_archives: Option<bool>,
    recovery_key_confirmed: Option<bool>,
    verify_after_backup: Option<bool>,
    schedule_preset: Option<String>,
    telegram_chat_id: Option<String>,
    webhook_urls: Option<String>,
    mode: Option<String>,
    confirm_no_competing_backup_tool: Option<bool>,
    worm_lock_days: Option<u32>,
    quota_gb: Option<u64>,
    estimated_db_size_gb: Option<u64>,
    confirm_worm_locked_space: Option<bool>,
    start_first_backup: Option<bool>,
}

#[derive(Debug, Serialize)]
struct WizardApplyResponse {
    ok: bool,
    summary: String,
    operation_id: String,
    job_ids: Vec<String>,
    server_role: String,
    mode: String,
}

struct WizardStorageNotifyInput {
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    vendor_profile: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
    local_path: Option<String>,
    subdir: Option<String>,
    telegram_chat_id: Option<String>,
    webhook_urls: Option<String>,
}

fn apply_wizard_storage_and_notify(candidate: &mut DaemonConfig, input: WizardStorageNotifyInput) {
    if let Some(np) = clean_opt(input.network_profile) {
        candidate.network_profile = match np.as_str() {
            "offline_lan" => NetworkProfile::OfflineLan,
            _ => NetworkProfile::TailscaleStrict,
        };
    }
    if input.tailscale_target_ip.is_some() {
        candidate.tailscale_target_ip = clean_opt(input.tailscale_target_ip);
    }
    if let Some(vp) = clean_opt(input.vendor_profile) {
        candidate.storage.vendor_profile = parse_vendor_profile(&vp);
    }
    if input.smb_unc.is_some() {
        candidate.storage.smb_unc = clean_opt(input.smb_unc);
    }
    if input.smb_username.is_some() {
        candidate.storage.smb_username = clean_opt(input.smb_username);
    }
    if input.s3_endpoint.is_some() {
        candidate.storage.s3_endpoint = clean_opt(input.s3_endpoint);
    }
    if input.s3_region.is_some() {
        candidate.storage.s3_region = clean_opt(input.s3_region);
    }
    if input.s3_bucket.is_some() {
        candidate.storage.s3_bucket = clean_opt(input.s3_bucket);
    }
    if input.local_path.is_some() {
        candidate.storage.local_path = clean_opt(input.local_path).map(PathBuf::from);
    }
    if let Some(st) = clean_opt(input.storage_type) {
        match st.as_str() {
            "smb" => {
                candidate.storage.local_path = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
            }
            "s3" => {
                candidate.storage.local_path = None;
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
            }
            "local" => {
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
            }
            _ => {}
        }
    }
    if let Some(raw_sub) = input.subdir {
        candidate.storage.subdir = raw_sub.trim().to_string();
    }
    if candidate.network_profile == NetworkProfile::TailscaleStrict
        && candidate.tailscale_target_ip.is_none()
    {
        candidate.tailscale_target_ip = extract_tailscale_ip_from_storage(&candidate.storage);
    }
    // Fail-safe tighten SMB3 encryption if the wizard moved away from TailscaleStrict or a literal Tailscale IP.
    if candidate.storage.smb_transport_encryption == SmbTransportEncryption::AutoInTailscale
        && crate::pipeline::effective_smb_require_encryption(candidate)
    {
        candidate.storage.smb_transport_encryption = SmbTransportEncryption::Required;
    }
    if let Some(raw_hooks) = input.webhook_urls {
        candidate.notify.webhook_urls = raw_hooks
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if input.telegram_chat_id.is_some() {
        if let Some(chat_id) = clean_opt(input.telegram_chat_id) {
            let existing = candidate.notify.telegram.as_ref();
            candidate.notify.telegram = Some(TelegramConfig {
                chat_id,
                bot_token_env: existing
                    .map(|t| t.bot_token_env.clone())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_TELEGRAM_BOT_TOKEN_ENV.to_string()),
                bot_token: existing.and_then(|t| t.bot_token.clone()),
                api_base_url: existing.and_then(|t| t.api_base_url.clone()),
            });
        } else {
            candidate.notify.telegram = None;
        }
    }
}

fn hotspare_collides_with_backup_source(
    cfg: &DaemonConfig,
    target_conn: &DbmsConnectionConfig,
    source_database: &str,
    target_database_name: Option<&str>,
) -> Option<String> {
    crate::jobs::check_hotspare_source_collision(
        &cfg.databases,
        &cfg.connections,
        &cfg.jobs,
        target_conn,
        source_database,
        target_database_name,
    )
}

fn unique_wizard_connection_id(
    conns: &[DbmsConnectionConfig],
    base_slug: &str,
    engine: DatabaseEngine,
    host: &str,
    port: Option<u16>,
    instance_name: Option<&str>,
) -> String {
    let matches_endpoint = |c: &DbmsConnectionConfig| {
        c.engine == engine
            && c.host.eq_ignore_ascii_case(host)
            && c.port == port
            && c.instance_name
                .as_deref()
                .unwrap_or("")
                .eq_ignore_ascii_case(instance_name.unwrap_or(""))
    };
    if let Some(existing) = conns.iter().find(|c| c.id.eq_ignore_ascii_case(base_slug)) {
        if matches_endpoint(existing) {
            return existing.id.clone();
        }
        for n in 2..=10_000u32 {
            let cand = format!("{base_slug}-{n}");
            if let Some(found) = conns.iter().find(|c| c.id.eq_ignore_ascii_case(&cand)) {
                if matches_endpoint(found) {
                    return found.id.clone();
                }
            } else {
                return cand;
            }
        }
    }
    base_slug.to_string()
}

async fn wizard_apply_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardBackupApplyRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let mut candidate = current.clone();

    if let Some(name) = clean_opt(req.server_name) {
        candidate.server.server_name = name;
    }
    if let Some(tz) = clean_opt(req.timezone) {
        candidate.server.timezone = tz;
    }
    candidate.server.role = match clean_opt(req.server_role).as_deref() {
        Some(r) => ServerRole::parse_or_default(r),
        None if !candidate.restore_tasks.is_empty() => ServerRole::Combined,
        None => ServerRole::Backup,
    };

    let engine = match req.engine.trim().to_ascii_lowercase().as_str() {
        "postgresql" | "postgres" | "pg" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = req.host.trim().to_string();
    if host.is_empty() {
        return Json(WizardApplyResponse {
            ok: false,
            summary: "Database server host must not be empty.".to_string(),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    let port = match clean_opt(req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: format!("Invalid database port '{raw}' (must be 1..65535)."),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: format!("{:?}", candidate.mode),
                })
                .into_response();
            }
        },
        None => None,
    };
    let pw_env = clean_opt(req.password_env).or_else(|| Some("DB2WORM_DB_PASSWORD".to_string()));
    if let Some(ref env_name) = pw_env
        && let Err(err) = validate_db_password_env_name(env_name)
    {
        return Json(WizardApplyResponse {
            ok: false,
            summary: err,
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    let conn_name = clean_opt(req.connection_name).unwrap_or_else(|| match engine {
        DatabaseEngine::MsSql => format!("MS SQL ({host})"),
        DatabaseEngine::PostgreSql => format!("PostgreSQL ({host})"),
    });
    let eff_instance = (engine == DatabaseEngine::MsSql)
        .then(|| clean_opt(req.instance_name))
        .flatten();
    let conn_id = clean_opt(req.connection_id)
        .filter(|id| {
            candidate
                .connections
                .iter()
                .any(|c| c.id.eq_ignore_ascii_case(id))
        })
        .unwrap_or_else(|| {
            let slug = slugify_id(&conn_name);
            let base = if slug.is_empty() {
                "wizard-primary-db"
            } else {
                slug.as_str()
            };
            unique_wizard_connection_id(
                &candidate.connections,
                base,
                engine,
                &host,
                port,
                eff_instance.as_deref(),
            )
        });
    let existing_conn = candidate
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id));
    let preserved_ca_cert = existing_conn.and_then(|c| c.ca_cert_path.clone());
    let preserved_staging_dir = if engine == DatabaseEngine::MsSql {
        existing_conn.and_then(|c| c.sql_server_staging_dir.clone())
    } else {
        None
    };
    let new_conn = DbmsConnectionConfig {
        id: conn_id.clone(),
        name: conn_name.clone(),
        engine,
        host,
        port,
        instance_name: eff_instance,
        windows_auth: engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false),
        username: clean_opt(req.username),
        password_env: pw_env,
        encrypt_connection: req.encrypt_connection.unwrap_or(true),
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && req.trust_server_certificate.unwrap_or(true),
        ca_cert_path: preserved_ca_cert,
        sql_server_staging_dir: preserved_staging_dir,
        enabled: true,
    };
    if let Some(slot) = candidate
        .connections
        .iter_mut()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
    {
        *slot = new_conn;
    } else {
        candidate.connections.push(new_conn);
    }

    apply_wizard_storage_and_notify(
        &mut candidate,
        WizardStorageNotifyInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            vendor_profile: req.vendor_profile,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            local_path: req.local_path,
            subdir: req.subdir,
            telegram_chat_id: req.telegram_chat_id,
            webhook_urls: req.webhook_urls,
        },
    );

    if let Some(enc) = req.encrypt_archives {
        candidate.encrypt_archives = enc;
    }
    if let Some(conf) = req.recovery_key_confirmed {
        candidate.recovery_key_confirmed = conf;
    }
    if let Some(q) = req.quota_gb.filter(|&v| v > 0) {
        candidate.storage.quota_gb = q;
    }
    if let Some(lock_d) = req.worm_lock_days {
        candidate.storage.worm_lock_days = lock_d;
        if candidate.storage.retention_days < lock_d {
            candidate.storage.retention_days = lock_d;
        }
    }
    let mut direct_fresh_cutover_approved = false;
    if let Some(mode_raw) = clean_opt(req.mode) {
        let requested_mode = if mode_raw.eq_ignore_ascii_case("production") {
            OperatingMode::Production
        } else {
            OperatingMode::Test
        };
        if current.mode == OperatingMode::Test && requested_mode == OperatingMode::Production {
            let existing_targets = !current.databases.is_empty() || !current.jobs.is_empty();
            if existing_targets {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: "Cutover safeguard: an existing TEST installation cannot switch directly to PRODUCTION from the wizard. Use Settings -> Guided Test-to-Production Cutover so competing backup tools (e.g. SqlBak) cannot lose their differential/log chain.".to_string(),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: "test".to_string(),
                })
                .into_response();
            }
            if !req.confirm_no_competing_backup_tool.unwrap_or(false) {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: "Cutover safeguard: direct PRODUCTION activation on a fresh server requires explicit confirmation that no competing backup tool (e.g. SqlBak, Veeam, SQL Agent backup jobs) is active on this server.".to_string(),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: "test".to_string(),
                })
                .into_response();
            }
            direct_fresh_cutover_approved = true;
        }
        candidate.mode = requested_mode;
    }

    let preset = clean_opt(req.schedule_preset).unwrap_or_else(|| "standard".to_string());
    let job_sched = apply_wizard_schedule_preset(&mut candidate.schedule, engine, preset.as_str());

    let selection_mode = match clean_opt(req.selection_mode).as_deref() {
        Some("selected") => DatabaseSelectionMode::Selected,
        _ => DatabaseSelectionMode::AllNonSystem,
    };
    let selected_dbs: Vec<String> = req
        .selected_databases
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if selection_mode == DatabaseSelectionMode::Selected && selected_dbs.is_empty() {
        return Json(WizardApplyResponse {
            ok: false,
            summary: "Select at least one database (or choose 'All Non-System Databases')."
                .to_string(),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    let job_id = "wizard-backup-job".to_string();
    let new_job = BackupJobConfig {
        id: job_id.clone(),
        name: format!("{} Backup", candidate.server.server_name),
        enabled: true,
        connection_id: conn_id,
        selection_mode,
        selected_databases: selected_dbs,
        destination_label: candidate.storage.target_id.clone(),
        estimated_db_size_gb: req.estimated_db_size_gb.filter(|&v| v > 0),
        show_system_databases: false,
        schedule: job_sched,
        notifications: JobNotificationConfig::default(),
        compression: CompressionOptions {
            encrypt: candidate.encrypt_archives,
            ..CompressionOptions::default()
        },
        scripts: CustomScriptsConfig::default(),
        options: JobOptionsConfig {
            verify_after_backup: req.verify_after_backup.unwrap_or(false),
            ..JobOptionsConfig::default()
        },
    };
    if let Some(slot) = candidate
        .jobs
        .iter_mut()
        .find(|j| j.id.eq_ignore_ascii_case(&job_id))
    {
        *slot = new_job;
    } else {
        candidate.jobs.push(new_job);
    }
    for task in candidate.restore_tasks.iter().filter(|t| t.enabled) {
        if let Some(t_conn) = candidate
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id) && c.enabled)
            && let Some(msg) = hotspare_collides_with_backup_source(
                &candidate,
                t_conn,
                &task.source_database,
                task.target_database_name.as_deref(),
            )
        {
            return Json(WizardApplyResponse {
                ok: false,
                summary: msg,
                operation_id: op_id.to_string(),
                job_ids: Vec::new(),
                server_role: candidate.server.role.as_str().to_string(),
                mode: format!("{:?}", candidate.mode),
            })
            .into_response();
        }
    }

    if !req.confirm_worm_locked_space.unwrap_or(false) {
        let proj = {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            compute_worm_projection_sync(&candidate, None, Some(&cat))
        };
        if proj.estimate.exceeds_warn_threshold {
            let msg = format_worm_confirm_required_error(&proj, candidate.locale, op_id);
            return Json(serde_json::json!({
                "ok": false,
                "summary": msg,
                "operation_id": op_id.to_string(),
                "job_ids": [],
                "server_role": candidate.server.role.as_str(),
                "mode": format!("{:?}", candidate.mode),
                "worm_confirm_required": true,
            }))
            .into_response();
        }
    }

    if let Err(err) = save_config_async(candidate.clone(), state.config_path.clone()).await {
        return Json(WizardApplyResponse {
            ok: false,
            summary: format!("Configuration validation failed: {err}"),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    state.replace_config(candidate.clone());
    let mut dispatched_jobs = Vec::new();
    if req.start_first_backup.unwrap_or(false) {
        let act = match candidate.mode {
            OperatingMode::Test => ScheduledAction::FullCopyOnly,
            OperatingMode::Production => ScheduledAction::FullRegular,
        };
        let jid = state
            .coordinator
            .spawn_named_job(Arc::clone(&state), job_id.clone(), act);
        dispatched_jobs.push(jid.to_string());
    }
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        if direct_fresh_cutover_approved {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "cutover.direct_activated",
                "Production mode activated via Backup Server Wizard on fresh server (no competing backup tool confirmed)",
            ));
        }
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "wizard.backup.apply",
            format!(
                "Backup Server Wizard applied (role={}, mode={:?}, jobs_started={})",
                candidate.server.role.as_str(),
                candidate.mode,
                dispatched_jobs.len()
            ),
        ));
    }

    let mode_str = match candidate.mode {
        OperatingMode::Test => "test",
        OperatingMode::Production => "production",
    };
    Json(WizardApplyResponse {
        ok: true,
        summary: if dispatched_jobs.is_empty() {
            format!(
                "Backup Server configuration saved (role={}, mode={mode_str}).",
                candidate.server.role.as_str()
            )
        } else {
            format!(
                "Backup Server saved (role={}, mode={mode_str}) and first backup started in background (job {}).",
                candidate.server.role.as_str(),
                dispatched_jobs[0]
            )
        },
        operation_id: op_id.to_string(),
        job_ids: dispatched_jobs,
        server_role: candidate.server.role.as_str().to_string(),
        mode: mode_str.to_string(),
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
struct WizardHotspareApplyRequest {
    csrf_token: Option<String>,
    server_name: Option<String>,
    combined_mode: Option<bool>,
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    vendor_profile: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
    local_path: Option<String>,
    subdir: Option<String>,
    engine: String,
    connection_id: Option<String>,
    connection_name: Option<String>,
    host: String,
    port: Option<String>,
    instance_name: Option<String>,
    windows_auth: Option<bool>,
    username: Option<String>,
    password_env: Option<String>,
    encrypt_connection: Option<bool>,
    trust_server_certificate: Option<bool>,
    source_database: Option<String>,
    target_database_name: Option<String>,
    standby_mode: Option<String>,
    poll_interval_minutes: Option<u32>,
    checkdb_hour_utc: Option<u32>,
    encrypt_archives: Option<bool>,
    telegram_chat_id: Option<String>,
    webhook_urls: Option<String>,
    start_initial_sync: Option<bool>,
}

async fn wizard_apply_hotspare_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardHotspareApplyRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let mut candidate = current.clone();

    if let Some(name) = clean_opt(req.server_name) {
        candidate.server.server_name = name;
    }
    // Preserve dedicated Hotspare role when `combined_mode` is omitted, even if paused backup
    // jobs or legacy DB targets remain configured (scheduler pauses them while role == Hotspare).
    let has_active_backups = current.server.role != ServerRole::Hotspare
        && (current.jobs.iter().any(|j| j.enabled) || current.databases.iter().any(|d| d.enabled));
    candidate.server.role = match req.combined_mode {
        Some(true) => ServerRole::Combined,
        Some(false) => ServerRole::Hotspare,
        None if has_active_backups => ServerRole::Combined,
        None => ServerRole::Hotspare,
    };

    let engine = match req.engine.trim().to_ascii_lowercase().as_str() {
        "postgresql" | "postgres" | "pg" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = req.host.trim().to_string();
    if host.is_empty() {
        return Json(WizardApplyResponse {
            ok: false,
            summary: "Hotspare target database host must not be empty.".to_string(),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    let port = match clean_opt(req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: format!("Invalid target database port '{raw}' (must be 1..65535)."),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: format!("{:?}", candidate.mode),
                })
                .into_response();
            }
        },
        None => None,
    };
    let pw_env = clean_opt(req.password_env).or_else(|| Some("DB2WORM_DB_PASSWORD".to_string()));
    if let Some(ref env_name) = pw_env
        && let Err(err) = validate_db_password_env_name(env_name)
    {
        return Json(WizardApplyResponse {
            ok: false,
            summary: err,
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    let conn_name = clean_opt(req.connection_name).unwrap_or_else(|| match engine {
        DatabaseEngine::MsSql => format!("Hotspare MS SQL ({host})"),
        DatabaseEngine::PostgreSql => format!("Hotspare PostgreSQL ({host})"),
    });
    let eff_instance = (engine == DatabaseEngine::MsSql)
        .then(|| clean_opt(req.instance_name))
        .flatten();
    let conn_id = clean_opt(req.connection_id)
        .filter(|id| {
            candidate
                .connections
                .iter()
                .any(|c| c.id.eq_ignore_ascii_case(id))
        })
        .unwrap_or_else(|| {
            let slug = slugify_id(&conn_name);
            let base = if slug.is_empty() {
                "wizard-hotspare-db"
            } else {
                slug.as_str()
            };
            unique_wizard_connection_id(
                &candidate.connections,
                base,
                engine,
                &host,
                port,
                eff_instance.as_deref(),
            )
        });
    let existing_conn = candidate
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id));
    let preserved_ca_cert = existing_conn.and_then(|c| c.ca_cert_path.clone());
    let preserved_staging_dir = if engine == DatabaseEngine::MsSql {
        existing_conn.and_then(|c| c.sql_server_staging_dir.clone())
    } else {
        None
    };
    let new_conn = DbmsConnectionConfig {
        id: conn_id.clone(),
        name: conn_name,
        engine,
        host,
        port,
        instance_name: eff_instance,
        windows_auth: engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false),
        username: clean_opt(req.username),
        password_env: pw_env,
        encrypt_connection: req.encrypt_connection.unwrap_or(true),
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && req.trust_server_certificate.unwrap_or(true),
        ca_cert_path: preserved_ca_cert,
        sql_server_staging_dir: preserved_staging_dir,
        enabled: true,
    };
    if let Some(slot) = candidate
        .connections
        .iter_mut()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
    {
        *slot = new_conn;
    } else {
        candidate.connections.push(new_conn);
    }

    apply_wizard_storage_and_notify(
        &mut candidate,
        WizardStorageNotifyInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            vendor_profile: req.vendor_profile,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            local_path: req.local_path,
            subdir: req.subdir,
            telegram_chat_id: req.telegram_chat_id,
            webhook_urls: req.webhook_urls,
        },
    );
    if let Some(enc) = req.encrypt_archives {
        candidate.encrypt_archives = enc;
    }

    let mode = RestoreMirrorMode::parse_or_default(
        clean_opt(req.standby_mode).as_deref(),
        RestoreMirrorMode::Standby,
    );
    let source_database = clean_opt(req.source_database).unwrap_or_else(|| "*".to_string());
    let target_database_name = clean_opt(req.target_database_name);
    if let Some(t_conn) = candidate
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
        && let Some(collision_msg) = hotspare_collides_with_backup_source(
            &candidate,
            t_conn,
            &source_database,
            target_database_name.as_deref(),
        )
    {
        return Json(WizardApplyResponse {
            ok: false,
            summary: collision_msg,
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    let poll_interval_minutes = req.poll_interval_minutes.unwrap_or(10).clamp(1, 1440);
    let checkdb_hour_utc = req.checkdb_hour_utc.map(|h| h.min(23));
    let task_id = "wizard-hotspare-task".to_string();
    let new_task = RestoreMirrorTaskConfig {
        id: task_id.clone(),
        name: format!("Hotspare Mirror ({})", candidate.server.server_name),
        enabled: true,
        source_job_id: None,
        source_worm_subdir: candidate.storage.subdir.clone(),
        source_database,
        target_connection_id: conn_id,
        target_database_name,
        restore_mode: mode,
        relocate_data_dir: None,
        overwrite_existing: true,
        run_after_backup: candidate.server.role == ServerRole::Combined,
        poll_interval_minutes,
        verify_checkdb: true,
        checkdb_hour_utc,
    };
    if let Some(slot) = candidate
        .restore_tasks
        .iter_mut()
        .find(|t| t.id.eq_ignore_ascii_case(&task_id))
    {
        *slot = new_task;
    } else {
        candidate.restore_tasks.push(new_task);
    }

    if let Err(err) = save_config_async(candidate.clone(), state.config_path.clone()).await {
        return Json(WizardApplyResponse {
            ok: false,
            summary: format!("Hotspare configuration validation failed: {err}"),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    state.replace_config(candidate.clone());
    let mut dispatched = Vec::new();
    if req.start_initial_sync.unwrap_or(false) {
        let jid = state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), task_id.clone(), true);
        dispatched.push(jid.to_string());
    }
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "wizard.hotspare.apply",
            format!(
                "Hotspare Server Wizard applied (role={}, initial_sync_started={})",
                candidate.server.role.as_str(),
                !dispatched.is_empty()
            ),
        ));
    }

    let sched_note = if candidate.server.role == ServerRole::Combined {
        "backup schedules remain active"
    } else {
        "backup schedules paused"
    };
    let verify_label = if engine == DatabaseEngine::PostgreSql {
        "restore verification"
    } else {
        "DBCC CHECKDB"
    };
    Json(WizardApplyResponse {
        ok: true,
        summary: if dispatched.is_empty() {
            format!(
                "Hotspare Server saved (server_role={}) — {sched_note}, continuous sync & nightly {verify_label} active.",
                candidate.server.role.as_str()
            )
        } else {
            format!(
                "Hotspare Server activated (server_role={}) — {sched_note}, initial Sync + {verify_label} started (job {}).",
                candidate.server.role.as_str(),
                dispatched[0]
            )
        },
        operation_id: op_id.to_string(),
        job_ids: dispatched,
        server_role: candidate.server.role.as_str().to_string(),
        mode: match candidate.mode {
            OperatingMode::Test => "test",
            OperatingMode::Production => "production",
        }
        .to_string(),
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
struct WizardDisasterPlanRequest {
    csrf_token: Option<String>,
    database: String,
    engine: Option<String>,
    source_id: Option<String>,
    source_worm_subdir: Option<String>,
    stop_at_utc: Option<String>,
    target_database: Option<String>,
    allow_overwrite: Option<bool>,
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    local_path: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
}

#[derive(Debug, Serialize)]
struct WizardDisasterPlanStep {
    kind: String,
    finished_utc: String,
    archive_file_name: String,
    archive_size_bytes: u64,
    codec_badge: String,
}

/// Formats a concise archive codec + optional LZLab parity sidecar badge for restore plans.
fn format_manifest_codec_badge(manifest: Option<&db2worm_core::BackupManifest>) -> String {
    let Some(m) = manifest else {
        return "7z".to_string();
    };
    let base = match m.archive_codec {
        Some(db2worm_core::ArchiveCodec::LzLabV1) => "LZLab (.lzl)",
        Some(db2worm_core::ArchiveCodec::Zip) => "ZIP",
        Some(db2worm_core::ArchiveCodec::None) => "Raw",
        Some(db2worm_core::ArchiveCodec::SevenZip) => "7z",
        None => {
            let lower = m.archive_file_name.to_ascii_lowercase();
            if lower.ends_with(".lzl") {
                "LZLab (.lzl)"
            } else if lower.ends_with(".zip") {
                "ZIP"
            } else if lower.ends_with(".7z") {
                "7z"
            } else {
                "Raw"
            }
        }
    };
    match m.recovery_sidecar.as_ref() {
        Some(sc) => {
            let ext = match sc.format {
                db2worm_core::RecoverySidecarFormat::Lzrf01 => ".lzf",
                db2worm_core::RecoverySidecarFormat::Lzlr01 => ".lzr",
            };
            format!("{base} + {ext} K{}", sc.parity_k)
        }
        None => base.to_string(),
    }
}

/// Shared single-source-of-truth builder for `db2worm-restore prepare` CLI commands rendered on
/// both `/restore` and Setup Wizard 3 (Disaster Recovery), including storage flags and LZLab pins.
#[allow(clippy::too_many_arguments)]
fn build_restore_prepare_cli_command(
    cfg: &DaemonConfig,
    subdir: &str,
    db_name: &str,
    is_pg: bool,
    source_id: Option<&str>,
    target_db: &str,
    allow_overwrite: bool,
    stop_at_utc: Option<DateTime<Utc>>,
    output_dir: &str,
    chain_uses_lzlab: bool,
) -> String {
    // Literal POSIX single-quoting prevents `$VAR`, `$(...)`, backtick, and backslash expansion
    // (matching `db2worm-restore/src/engine.rs` shell quoting and stripping any control chars).
    let cli_quote = |raw: &str| {
        let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
        format!("'{}'", clean.replace('\'', "'\"'\"'"))
    };
    let storage_cli_flag = if let Some(ref p) = cfg.storage.local_path {
        format!("--local-dir {}", cli_quote(&p.display().to_string()))
    } else if let Some(ref ep) = cfg.storage.s3_endpoint {
        let region = cfg
            .storage
            .s3_region
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("us-east-1");
        format!(
            "--s3-endpoint {} --s3-region {} --s3-bucket {}",
            cli_quote(ep),
            cli_quote(region),
            cli_quote(cfg.storage.s3_bucket.as_deref().unwrap_or_default())
        )
    } else {
        format!(
            "--smb-unc {} --smb-user {}",
            cli_quote(cfg.storage.smb_unc.as_deref().unwrap_or_default()),
            cli_quote(cfg.storage.smb_username.as_deref().unwrap_or_default())
        )
    };
    let source_flag = match source_id {
        Some("") => " --source-id ''".to_string(),
        Some(s) => format!(" --source-id {}", cli_quote(s)),
        None => String::new(),
    };
    let overwrite_flag = if allow_overwrite {
        " --allow-overwrite"
    } else {
        ""
    };
    let stop_flag = stop_at_utc
        .map(|ts| {
            format!(
                " --stop-at {}",
                cli_quote(&ts.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true))
            )
        })
        .unwrap_or_default();
    let engine_cli_flag = if is_pg {
        " --engine postgres"
    } else {
        " --engine mssql"
    };
    let include_lzlab =
        chain_uses_lzlab || cfg.lzlab.enabled_beta || cfg.lzlab.binary_path.is_some();
    let mut lzlab_flags = String::new();
    if include_lzlab {
        if let Some(ref bin) = cfg.lzlab.binary_path {
            let s = bin.display().to_string();
            if !s.trim().is_empty() {
                lzlab_flags.push_str(&format!(" --lzlab-bin {}", cli_quote(&s)));
            }
        }
        if let Some(sha) = cfg
            .lzlab
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lzlab_flags.push_str(&format!(" --lzlab-sha256 {}", cli_quote(sha)));
        }
    }
    format!(
        "db2worm-restore {storage_cli_flag} --subdir {} prepare --database {}{engine_cli_flag}{source_flag} --target-db {}{overwrite_flag}{stop_flag}{lzlab_flags} --output-dir {}",
        cli_quote(subdir),
        cli_quote(db_name),
        cli_quote(target_db),
        cli_quote(output_dir),
    )
}

#[derive(Debug, Serialize)]
struct WizardDisasterPlanResponse {
    ok: bool,
    engine: String,
    covered_until_utc: String,
    steps: Vec<WizardDisasterPlanStep>,
    total_archive_bytes: u64,
    limitation: Option<String>,
    restore_script: String,
    cli_command: String,
    error: Option<String>,
    operation_id: String,
}

async fn wizard_disaster_plan_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardDisasterPlanRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let mut plan_cfg = cfg.clone();
    apply_wizard_storage_override(
        &mut plan_cfg,
        WizardStorageOverrideInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            local_path: req.local_path,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            subdir: None,
        },
    );
    let db_name = req.database.trim().to_string();
    if db_name.is_empty() {
        return Json(WizardDisasterPlanResponse {
            ok: false,
            engine: String::new(),
            covered_until_utc: String::new(),
            steps: Vec::new(),
            total_archive_bytes: 0,
            limitation: None,
            restore_script: String::new(),
            cli_command: String::new(),
            error: Some("Please select a database first.".to_string()),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let target_utc: Option<DateTime<Utc>> = match clean_opt(req.stop_at_utc) {
        Some(raw) => match DateTime::parse_from_rfc3339(&raw) {
            Ok(dt) => Some(dt.with_timezone(&Utc)),
            Err(err) => {
                return Json(WizardDisasterPlanResponse {
                    ok: false,
                    engine: String::new(),
                    covered_until_utc: String::new(),
                    steps: Vec::new(),
                    total_archive_bytes: 0,
                    limitation: None,
                    restore_script: String::new(),
                    cli_command: String::new(),
                    error: Some(format!("Invalid RFC3339 UTC timestamp '{raw}': {err}")),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        },
        None => None,
    };

    // Preserve explicit `Some("")` to target the share root; fall back only when omitted (`None`).
    let raw_plan_subdir = match req.source_worm_subdir {
        Some(raw) => raw.trim().to_string(),
        None => cfg.storage.subdir.clone(),
    };
    let plan_subdir = match normalize_rel_path(&raw_plan_subdir) {
        Ok(clean) => clean,
        Err(err) => {
            return Json(WizardDisasterPlanResponse {
                ok: false,
                engine: String::new(),
                covered_until_utc: String::new(),
                steps: Vec::new(),
                total_archive_bytes: 0,
                limitation: None,
                restore_script: String::new(),
                cli_command: String::new(),
                error: Some(format!(
                    "Invalid WORM storage subdirectory '{raw_plan_subdir}': {err}"
                )),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };

    let requested_engine: Option<DatabaseEngine> = match clean_opt(req.engine) {
        Some(raw) => {
            if raw.eq_ignore_ascii_case("mssql") {
                Some(DatabaseEngine::MsSql)
            } else if raw.eq_ignore_ascii_case("postgres") || raw.eq_ignore_ascii_case("postgresql")
            {
                Some(DatabaseEngine::PostgreSql)
            } else {
                return Json(WizardDisasterPlanResponse {
                    ok: false,
                    engine: String::new(),
                    covered_until_utc: String::new(),
                    steps: Vec::new(),
                    total_archive_bytes: 0,
                    limitation: None,
                    restore_script: String::new(),
                    cli_command: String::new(),
                    error: Some(format!(
                        "Invalid database engine '{raw}' (expected 'mssql' or 'postgresql')."
                    )),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        }
        None => None,
    };

    let st_bg = Arc::clone(&state);
    let db_for_q = db_name.clone();
    let scope_tid_q = cfg.storage.target_id.clone();
    let scope_sub_q = plan_subdir.clone();
    // Preserve explicit `Some("")` for legacy untagged manifests vs `None` (omitted -> require unique source/engine).
    let raw_source_id = req.source_id.map(|s| s.trim().to_string());
    let raw_source_id_for_cli = raw_source_id.clone();
    let (rows, ambiguity_err) = tokio::task::spawn_blocking(move || {
        let mut all = st_bg
            .catalog
            .lock()
            .map(|c| {
                c.list_all_active_for_database(&db_for_q)
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        // Scope strictly to active storage target, WORM subdirectory, requested engine, and
        // engine-specific DB name equality (#65).
        all.retain(|r| {
            (scope_tid_q.trim().is_empty() || r.target_id.eq_ignore_ascii_case(scope_tid_q.trim()))
                && rel_path_within_subdir(&r.rel_path, &scope_sub_q)
                && requested_engine.is_none_or(|eng| r.manifest.engine == eng)
                && db2worm_core::db_names_match(
                    r.manifest.engine,
                    &r.manifest.database_name,
                    &db_for_q,
                )
        });
        match raw_source_id.as_deref() {
            Some("") => {
                all.retain(|r| {
                    r.manifest
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                });
                let engines: std::collections::BTreeSet<String> =
                    all.iter().map(|r| format!("{:?}", r.manifest.engine)).collect();
                if engines.len() > 1 {
                    let list: Vec<String> = engines.into_iter().collect();
                    return (
                        Vec::new(),
                        Some(format!(
                            "Ambiguous restore plan: '{db_for_q}' exists for multiple engines ({}). Pass 'engine' explicitly.",
                            list.join(", ")
                        )),
                    );
                }
                (all, None)
            }
            Some(sid) => {
                all.retain(|r| {
                    r.manifest
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| {
                            db2worm_core::source_id_key(r.manifest.engine, s)
                                == db2worm_core::source_id_key(r.manifest.engine, sid)
                        })
                });
                let engines: std::collections::BTreeSet<String> =
                    all.iter().map(|r| format!("{:?}", r.manifest.engine)).collect();
                if engines.len() > 1 {
                    let list: Vec<String> = engines.into_iter().collect();
                    return (
                        Vec::new(),
                        Some(format!(
                            "Ambiguous restore plan: '{db_for_q}' ({sid}) exists for multiple engines ({}). Pass 'engine' explicitly.",
                            list.join(", ")
                        )),
                    );
                }
                (all, None)
            }
            None => {
                let mut distinct_sources: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                for r in &all {
                    let eng = match r.manifest.engine {
                        DatabaseEngine::MsSql => "mssql",
                        DatabaseEngine::PostgreSql => "postgres",
                    };
                    let key = r
                        .manifest
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!("{eng}:{}", db2worm_core::source_id_key(r.manifest.engine, s)))
                        .unwrap_or_else(|| format!("{eng}:[legacy/untagged]"));
                    distinct_sources.insert(key);
                }
                if distinct_sources.len() > 1 {
                    let list: Vec<String> = distinct_sources.into_iter().collect();
                    return (
                        Vec::new(),
                        Some(format!(
                            "Ambiguous restore plan: '{db_for_q}' exists across {} sources/engines ({}). Select a specific source_id and engine explicitly.",
                            list.len(),
                            list.join(", ")
                        )),
                    );
                }
                (all, None)
            }
        }
    })
    .await
    .unwrap_or_default();

    if let Some(amb_err) = ambiguity_err {
        return Json(WizardDisasterPlanResponse {
            ok: false,
            engine: String::new(),
            covered_until_utc: String::new(),
            steps: Vec::new(),
            total_archive_bytes: 0,
            limitation: None,
            restore_script: String::new(),
            cli_command: String::new(),
            error: Some(amb_err),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    if rows.is_empty() {
        return Json(WizardDisasterPlanResponse {
            ok: false,
            engine: String::new(),
            covered_until_utc: String::new(),
            steps: Vec::new(),
            total_archive_bytes: 0,
            limitation: None,
            restore_script: String::new(),
            cli_command: String::new(),
            error: Some(format!(
                "No backups indexed for '{db_name}'. Run 'Scan WORM Storage' in Step 1 first."
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let manifests: Vec<_> = rows.iter().map(|r| r.manifest.clone()).collect();
    let is_pg = manifests[0].engine == DatabaseEngine::PostgreSql;
    let target_db =
        clean_opt(req.target_database).unwrap_or_else(|| format!("{db_name}_Recovered"));
    let allow_overwrite = req.allow_overwrite.unwrap_or(false);

    let chain_uses_lzlab = manifests.iter().any(|m| {
        m.archive_codec == Some(db2worm_core::ArchiveCodec::LzLabV1) || m.recovery_sidecar.is_some()
    });
    let cli_command = build_restore_prepare_cli_command(
        &plan_cfg,
        &plan_subdir,
        &db_name,
        is_pg,
        raw_source_id_for_cli.as_deref(),
        &target_db,
        allow_overwrite,
        target_utc,
        "./restore-kit",
        chain_uses_lzlab,
    );

    let is_system_target = matches!(
        target_db.to_ascii_lowercase().as_str(),
        "master" | "model" | "msdb" | "tempdb" | "postgres" | "template0" | "template1"
    );
    let renamed_safe_target =
        !db2worm_core::db_names_match(manifests[0].engine, &target_db, &db_name)
            && !is_system_target;

    if is_pg {
        match select_latest_postgres_manifest(&manifests, target_utc) {
            Ok(m) => {
                let safe_db = sanitize_identifier(&m.database_name);
                let dump_rel = format!("./restore-kit/pg_{}/{}", m.backup_id, m.original_file_name);
                let globals = format!("./restore-kit/pg_{}/{safe_db}_globals.sql", m.backup_id);
                let has_globals = matches!(
                    m.pg_globals_status,
                    Some(PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords)
                );
                let script = match generate_postgres_restore_script_with_options(
                    &target_db,
                    allow_overwrite,
                    renamed_safe_target,
                    &dump_rel,
                    has_globals.then_some(globals.as_str()),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return Json(WizardDisasterPlanResponse {
                            ok: false,
                            engine: "postgresql".to_string(),
                            covered_until_utc: m
                                .created_at_utc
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                            steps: Vec::new(),
                            total_archive_bytes: m.archive_size_bytes,
                            limitation: None,
                            restore_script: String::new(),
                            cli_command,
                            error: Some(format!("Restore script generation failed: {e}")),
                            operation_id: op_id.to_string(),
                        })
                        .into_response();
                    }
                };
                let steps = vec![WizardDisasterPlanStep {
                    kind: m.backup_kind.as_str().to_string(),
                    finished_utc: m.created_at_utc.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
                    archive_file_name: m.archive_file_name.clone(),
                    archive_size_bytes: m.archive_size_bytes,
                    codec_badge: format_manifest_codec_badge(Some(m)),
                }];
                Json(WizardDisasterPlanResponse {
                    ok: true,
                    engine: "postgresql".to_string(),
                    covered_until_utc: m
                        .created_at_utc
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                    steps,
                    total_archive_bytes: m.archive_size_bytes,
                    limitation: None,
                    restore_script: script,
                    cli_command,
                    error: None,
                    operation_id: op_id.to_string(),
                })
                .into_response()
            }
            Err(err) => Json(WizardDisasterPlanResponse {
                ok: false,
                engine: "postgresql".to_string(),
                covered_until_utc: String::new(),
                steps: Vec::new(),
                total_archive_bytes: 0,
                limitation: None,
                restore_script: String::new(),
                cli_command,
                error: Some(err.to_string()),
                operation_id: op_id.to_string(),
            })
            .into_response(),
        }
    } else {
        match build_mssql_plan_from_manifests(&manifests, target_utc) {
            Ok(plan) => {
                let mut steps = Vec::with_capacity(plan.steps.len());
                let mut script_steps = Vec::with_capacity(plan.steps.len());
                let mut total_bytes = 0u64;
                for (idx, h) in plan.steps.iter().enumerate() {
                    let matched = manifests.iter().find(|m| {
                        m.mssql_lsn
                            .as_ref()
                            .is_some_and(|l| l.backup_set_guid == h.backup_set_guid)
                    });
                    let size = matched.map(|m| m.archive_size_bytes).unwrap_or(0);
                    total_bytes = total_bytes.saturating_add(size);
                    let arch = matched
                        .map(|m| m.archive_file_name.clone())
                        .unwrap_or_else(|| h.backup_set_guid.clone());
                    let native_name = matched
                        .map(|m| m.original_file_name.clone())
                        .unwrap_or_else(|| format!("{}.bak", h.backup_set_guid));
                    let step_id = matched
                        .map(|m| m.backup_id.to_string())
                        .unwrap_or_else(|| h.backup_set_guid.clone());
                    steps.push(WizardDisasterPlanStep {
                        kind: h.backup_kind.as_str().to_string(),
                        finished_utc: h
                            .backup_finish_utc
                            .format("%Y-%m-%d %H:%M:%S UTC")
                            .to_string(),
                        archive_file_name: arch,
                        archive_size_bytes: size,
                        codec_badge: format_manifest_codec_badge(matched),
                    });
                    // Match `stage_and_decrypt_chain_with_options`'s per-step folder layout so
                    // repeated `<db>_LOG.trn` native filenames never overwrite each other (#6).
                    script_steps.push((
                        h.backup_kind,
                        format!(r"C:\RestoreKit\step_{idx:03}_{step_id}\{native_name}"),
                    ));
                }
                let first = &plan.steps[0];
                let offset_windows: Vec<(
                    chrono::DateTime<chrono::Utc>,
                    chrono::DateTime<chrono::Utc>,
                    Option<i32>,
                )> = plan
                    .steps
                    .iter()
                    .map(|s| {
                        (
                            s.backup_start_utc,
                            s.backup_finish_utc,
                            s.server_utc_offset_minutes,
                        )
                    })
                    .collect();
                let (stopat_tz_offset, dst_ambiguous) =
                    db2worm_core::select_stopat_offset_minutes(&offset_windows, target_utc, None);
                let dst_limitation = dst_ambiguous.then(|| {
                    "Target timestamp falls between backup steps spanning a DST transition; verify local STOPAT offset before executing restore."
                        .to_string()
                });
                // Preserve per-step logical file membership so post-FULL files emit MOVE on their
                // introducing DIFF/LOG step rather than failing on the FULL statement.
                let per_step_logical_files: Vec<Vec<_>> =
                    plan.steps.iter().map(|s| s.logical_files.clone()).collect();
                let use_checksum = plan
                    .steps
                    .iter()
                    .all(|s| s.has_backup_checksums.unwrap_or(true));
                let script = match generate_mssql_restore_script_with_options(
                    &target_db,
                    &script_steps,
                    &MsSqlRestoreScriptOptions {
                        allow_overwrite,
                        stop_at_utc: target_utc,
                        server_utc_offset_minutes: stopat_tz_offset,
                        logical_files: &first.logical_files,
                        per_step_logical_files: &per_step_logical_files,
                        use_checksum,
                        skip_restore_test_suffix_guard: renamed_safe_target,
                        ..Default::default()
                    },
                ) {
                    Ok(mut s) => {
                        if let Some(ref warn_text) = dst_limitation {
                            s = format!("-- WARNING: {warn_text}\n{s}");
                        }
                        s
                    }
                    Err(e) => {
                        return Json(WizardDisasterPlanResponse {
                            ok: false,
                            engine: "mssql".to_string(),
                            covered_until_utc: plan
                                .covered_until_utc
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                            steps,
                            total_archive_bytes: total_bytes,
                            limitation: dst_limitation,
                            restore_script: String::new(),
                            cli_command,
                            error: Some(format!("Restore script generation failed: {e}")),
                            operation_id: op_id.to_string(),
                        })
                        .into_response();
                    }
                };
                Json(WizardDisasterPlanResponse {
                    ok: true,
                    engine: "mssql".to_string(),
                    covered_until_utc: plan
                        .covered_until_utc
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    steps,
                    total_archive_bytes: total_bytes,
                    limitation: dst_limitation,
                    restore_script: script,
                    cli_command,
                    error: None,
                    operation_id: op_id.to_string(),
                })
                .into_response()
            }
            Err(err) => {
                let best_hint =
                    build_mssql_best_reachable_from_manifests(&manifests, target_utc)
                        .ok()
                        .map(|best| {
                            format!(
                                "Best reachable intact recovery point: {} ({} step(s)). Use --latest-reachable or select that timestamp.",
                                best.plan
                                    .covered_until_utc
                                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                                best.plan.steps.len()
                            )
                        });
                Json(WizardDisasterPlanResponse {
                    ok: false,
                    engine: "mssql".to_string(),
                    covered_until_utc: String::new(),
                    steps: Vec::new(),
                    total_archive_bytes: 0,
                    limitation: best_hint,
                    restore_script: String::new(),
                    cli_command,
                    error: Some(err.to_string()),
                    operation_id: op_id.to_string(),
                })
                .into_response()
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct WizardDisasterExecuteRequest {
    csrf_token: Option<String>,
    target_connection_id: String,
    source_database: String,
    source_id: Option<String>,
    source_worm_subdir: Option<String>,
    target_database: String,
    stop_at_utc: Option<String>,
    allow_overwrite: Option<bool>,
    confirm_overwrite: Option<bool>,
    run_checkdb: Option<bool>,
    relocate_data_dir: Option<String>,
    storage_type: Option<String>,
    network_profile: Option<String>,
    tailscale_target_ip: Option<String>,
    smb_unc: Option<String>,
    smb_username: Option<String>,
    local_path: Option<String>,
    s3_endpoint: Option<String>,
    s3_region: Option<String>,
    s3_bucket: Option<String>,
    smb_password_once: Option<String>,
    s3_access_key_once: Option<String>,
    s3_secret_key_once: Option<String>,
    archive_password_once: Option<String>,
}

#[derive(Debug, Serialize)]
struct WizardDisasterExecuteResponse {
    ok: bool,
    summary: String,
    job_id: Option<String>,
    operation_id: String,
}

async fn wizard_disaster_execute_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardDisasterExecuteRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let conn_id = req.target_connection_id.trim().to_string();
    let source_db = req.source_database.trim().to_string();
    let target_db = req.target_database.trim().to_string();
    if conn_id.is_empty() || source_db.is_empty() || target_db.is_empty() {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary:
                "Target DBMS connection, source database, and target database name are required."
                    .to_string(),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    // Anti-exfiltration guard (#92): live disaster restore ONLY runs against a saved DBMS connection.
    if !cfg
        .connections
        .iter()
        .any(|c| c.id.eq_ignore_ascii_case(&conn_id) && c.enabled)
    {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: format!(
                "Target DBMS connection '{conn_id}' must be saved and enabled before starting a live disaster restore (#92)."
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    if matches!(
        target_db.to_ascii_lowercase().as_str(),
        "master" | "model" | "msdb" | "tempdb" | "postgres" | "template0" | "template1"
    ) {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: format!(
                "Safety guard: refusing to restore over system database '{target_db}'."
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let allow_overwrite = req.allow_overwrite.unwrap_or(false);
    let confirm_overwrite = req.confirm_overwrite.unwrap_or(false);
    if (allow_overwrite || target_db.eq_ignore_ascii_case(&source_db)) && !confirm_overwrite {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: format!(
                "Safety guard: restoring into '{target_db}' with overwrite or matching source name requires explicit overwrite confirmation."
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let stop_at_utc = match clean_opt(req.stop_at_utc) {
        Some(raw) => match DateTime::parse_from_rfc3339(&raw) {
            Ok(dt) => Some(dt.with_timezone(&Utc)),
            Err(err) => {
                return Json(WizardDisasterExecuteResponse {
                    ok: false,
                    summary: format!("Invalid RFC3339 UTC timestamp '{raw}': {err}"),
                    job_id: None,
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        },
        None => None,
    };

    // Preserve explicit `Some("")` to target the share root; fall back only when omitted (`None`).
    let raw_subdir = match req.source_worm_subdir {
        Some(raw) => raw.trim().to_string(),
        None => cfg.storage.subdir.clone(),
    };
    let subdir = match normalize_rel_path(&raw_subdir) {
        Ok(clean) => clean,
        Err(err) => {
            return Json(WizardDisasterExecuteResponse {
                ok: false,
                summary: format!("Invalid WORM storage subdirectory '{raw_subdir}': {err}"),
                job_id: None,
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };

    let has_storage_override = req.storage_type.is_some()
        || req.network_profile.is_some()
        || req.tailscale_target_ip.is_some()
        || req.smb_unc.is_some()
        || req.smb_username.is_some()
        || req.local_path.is_some()
        || req.s3_endpoint.is_some()
        || req.s3_region.is_some()
        || req.s3_bucket.is_some();

    let mut exec_cfg = cfg.clone();
    apply_wizard_storage_override(
        &mut exec_cfg,
        WizardStorageOverrideInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            local_path: req.local_path,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            subdir: Some(subdir.clone()),
        },
    );

    if exec_cfg.storage.local_path.is_none()
        && exec_cfg.storage.s3_endpoint.is_none()
        && exec_cfg.storage.smb_unc.is_none()
    {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: "Select a WORM storage target (SMB UNC, S3 endpoint/bucket, or local path) in Step 1 before executing live disaster restore.".to_string(),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    if let Err(err) = exec_cfg.validate_smb_transport_policy() {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: format!("Storage transport security policy blocked disaster restore: {err}"),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let smb_once = clean_opt(req.smb_password_once).map(SecretString::new);
    let s3_ak_once = clean_opt(req.s3_access_key_once).map(SecretString::new);
    let s3_sk_once = clean_opt(req.s3_secret_key_once).map(SecretString::new);
    let s3_keys_once = match (s3_ak_once, s3_sk_once) {
        (Some(ak), Some(sk)) => Some((ak, sk)),
        (Some(_), None) | (None, Some(_)) => {
            return Json(WizardDisasterExecuteResponse {
                ok: false,
                summary: "Provide both one-time S3 Access Key and Secret Key together before starting live disaster restore against an S3 endpoint.".to_string(),
                job_id: None,
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
        (None, None) => None,
    };
    let arch_once = clean_opt(req.archive_password_once).map(SecretString::new);

    // Anti-exfiltration guard (#92): never send stored vault/env SMB or S3 credentials to an unsaved target!
    let (same_smb, same_s3) = wizard_storage_matches_saved(&exec_cfg, &cfg);
    if exec_cfg.storage.local_path.is_none()
        && exec_cfg.storage.s3_endpoint.is_some()
        && !same_s3
        && s3_keys_once.is_none()
    {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: "S3 target differs from saved configuration — enter one-time S3 Access & Secret Keys or save storage settings first before starting live disaster restore (#92).".to_string(),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    if exec_cfg.storage.local_path.is_none()
        && exec_cfg.storage.s3_endpoint.is_none()
        && exec_cfg.storage.smb_unc.is_some()
        && !same_smb
        && smb_once.is_none()
    {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: "SMB target differs from saved configuration — enter a one-time SMB password or save storage settings first before starting live disaster restore (#92).".to_string(),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let storage_override = if has_storage_override || s3_keys_once.is_some() {
        let allow_stored_storage_secrets = if exec_cfg.storage.local_path.is_some() {
            false
        } else if exec_cfg.storage.s3_endpoint.is_some() {
            same_s3 && s3_keys_once.is_none()
        } else {
            same_smb
        };
        Some(crate::DisasterStorageOverride {
            network_profile: exec_cfg.network_profile,
            tailscale_target_ip: exec_cfg.tailscale_target_ip,
            storage: exec_cfg.storage,
            allow_stored_storage_secrets,
            s3_keys_override: s3_keys_once,
        })
    } else {
        None
    };

    let dr_req = DisasterRestoreRequest {
        source_database: source_db.clone(),
        // Preserve `Some("")` for explicit legacy untagged timelines vs `None` (requires unique source).
        source_id: req.source_id.map(|s| s.trim().to_string()),
        source_worm_subdir: subdir,
        target_database: target_db.clone(),
        stop_at_utc,
        allow_overwrite,
        run_checkdb: req.run_checkdb.unwrap_or(true),
        relocate_data_dir: clean_opt(req.relocate_data_dir).map(PathBuf::from),
    };

    let job_id = state.coordinator.spawn_disaster_restore_with_storage(
        Arc::clone(&state),
        conn_id,
        dr_req,
        smb_once,
        arch_once,
        storage_override,
    );
    Json(WizardDisasterExecuteResponse {
        ok: true,
        summary: format!(
            "Live Disaster Recovery started in background for '{source_db}' -> '{target_db}' (job {job_id})."
        ),
        job_id: Some(job_id.to_string()),
        operation_id: job_id.to_string(),
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestLzLabRequest {
    csrf_token: Option<String>,
    binary_path: Option<String>,
    expected_sha256: Option<String>,
}

/// Live external LZLab 0.7.2 (CLI 3) Beta verification endpoint (`--capabilities` + `self-test` + SHA-256 pin check).
async fn test_lzlab_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TestLzLabRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let raw_draft_path = req.binary_path.as_deref().map(str::trim);
    let candidate_path = match raw_draft_path {
        Some(p) if !p.is_empty() => {
            if p.chars().any(|c| c.is_control()) {
                return Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": "LZLab binary path must not contain control characters."
                }))
                .into_response();
            }
            PathBuf::from(p)
        }
        _ => match cfg
            .lzlab
            .binary_path
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .or_else(db2worm_archiver::find_lzlab_binary)
        {
            Some(p) => p,
            None => {
                return Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": "No external lzlab 0.7.2 binary configured or found in PATH. Enter the path to your external lzlab binary."
                }))
                .into_response();
            }
        },
    };

    // Defense-in-depth: refuse to execute unrelated binaries from an unsaved HTTP draft field.
    let stem_ok = candidate_path
        .file_stem()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.to_ascii_lowercase().contains("lzlab"));
    if !stem_ok {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": "Rejected binary path: executable filename must contain 'lzlab' (e.g. lzlab or lzlab.exe)."
        }))
        .into_response();
    }

    let expected_sha = match req.expected_sha256.as_deref().map(str::trim) {
        Some("") => None,
        Some(pin) => Some(pin.to_ascii_lowercase()),
        None => cfg
            .lzlab
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase),
    };
    if let Some(ref pin) = expected_sha
        && !is_valid_sha256_hex(pin)
    {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": "expected_sha256 must be a 64-character hexadecimal SHA-256 digest."
        }))
        .into_response();
    }

    let mut lcfg = db2worm_archiver::LzLabConfig::new(candidate_path);
    lcfg.command_timeout = Duration::from_secs(30);
    if let Some(pin) = expected_sha {
        lcfg = lcfg.with_expected_sha256(pin);
    }
    let archiver = match db2worm_archiver::LzLabArchiver::new(lcfg) {
        Ok(a) => a,
        Err(err) => {
            return Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err.to_string()
            }))
            .into_response();
        }
    };

    match archiver.run_self_test().await {
        Ok(report) => {
            let data_dir = cfg.data_dir.clone();
            let rep_for_cache = report.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = std::fs::create_dir_all(&data_dir);
                if let Ok(json) = serde_json::to_string_pretty(&rep_for_cache) {
                    let cache_path = data_dir.join(LZLAB_SELFTEST_CACHE_FILE);
                    let tmp = data_dir.join(format!(
                        ".{LZLAB_SELFTEST_CACHE_FILE}.{}.tmp",
                        OperationId::new()
                    ));
                    if std::fs::write(&tmp, json).is_ok() {
                        let _ = db2worm_core::atomic_replace_file(&tmp, &cache_path);
                    }
                }
            })
            .await;
            let simd = report.capabilities.simd_summary();
            let codecs_str = report.capabilities.codecs_summary();
            let short_sha: String = report.binary_sha256.chars().take(12).collect();
            let summary = format!(
                "LZLab v{} (CLI {}) OK (codecs: {codecs_str}, formats: {}/{}/{}, SIMD: {}, self-test {} ms, SHA-256 {}…)",
                report.capabilities.version,
                report.capabilities.cli,
                report.capabilities.archive,
                report.capabilities.recovery,
                report.capabilities.file_recovery,
                simd,
                report.duration_ms,
                short_sha
            );
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "lzlab.self_test",
                    &summary,
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "operation_id": op_id.to_string(),
                "version": report.capabilities.version,
                "cli": report.capabilities.cli,
                "codecs": report.capabilities.codecs,
                "supports_lz4": report.capabilities.supports_lz4(),
                "supports_fast1": report.capabilities.supports_fast1(),
                "binary_sha256": report.binary_sha256,
                "simd_path": simd,
                "duration_ms": report.duration_ms,
                "archive_format": report.capabilities.archive,
                "recovery_format": report.capabilities.recovery,
                "file_recovery_format": report.capabilities.file_recovery,
                "encryption": report.capabilities.encryption,
                "summary": summary
            }))
            .into_response()
        }
        Err(err) => {
            let err_msg = err.to_string();
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "lzlab.self_test",
                    "E_LZLAB_SELFTEST",
                    &err_msg,
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err_msg
            }))
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchmarkRunRequest {
    csrf_token: Option<String>,
    sample_mib: Option<u64>,
    projected_db_gb: Option<u64>,
    threads: Option<u8>,
    priority: Option<String>,
    encrypted: Option<bool>,
    include_lzlab_beta: Option<bool>,
    job_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BenchmarkChooseRequest {
    csrf_token: Option<String>,
    benchmark_id: String,
    format: String,
    level: u8,
    lzlab_profile: Option<String>,
    lzlab_codec: Option<String>,
    parity_k: Option<u8>,
    job_id: Option<String>,
}

async fn benchmark_history_handler(State(state): State<Arc<AppState>>) -> Response {
    let data_dir = state.config_snapshot().data_dir.clone();
    match tokio::task::spawn_blocking(move || CompressionBenchmarkStore::load(&data_dir)).await {
        Ok(Ok(records)) => {
            Json(serde_json::json!({ "ok": true, "records": records })).into_response()
        }
        Ok(Err(err)) => Json(serde_json::json!({ "ok": false, "error": err })).into_response(),
        Err(err) => {
            Json(serde_json::json!({ "ok": false, "error": format!("history load failed: {err}") }))
                .into_response()
        }
    }
}

async fn benchmark_run_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BenchmarkRunRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let sample_mib = req
        .sample_mib
        .unwrap_or(crate::benchmark::DEFAULT_SAMPLE_MIB);
    let projected_db_gb = req.projected_db_gb.unwrap_or(DEFAULT_PROJECTED_DB_GB);
    let threads = req.threads.unwrap_or(2);
    if threads > MAX_WEB_BENCHMARK_THREADS {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!("threads ({threads}) exceeds Web UI limit (1..={MAX_WEB_BENCHMARK_THREADS})")
        }))
        .into_response();
    }
    let priority = match req
        .priority
        .as_deref()
        .unwrap_or("below_normal")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "low" => CompressionPriority::Low,
        "below_normal" => CompressionPriority::BelowNormal,
        "normal" => CompressionPriority::Normal,
        "high" => CompressionPriority::High,
        other => {
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("invalid priority '{other}'")
            }))
            .into_response();
        }
    };
    let job_id = clean_opt(req.job_id);
    let job_name = job_id
        .as_deref()
        .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)))
        .map(|j| j.name.clone());
    let want_lzlab = req.include_lzlab_beta.unwrap_or(false);
    let lzlab_archiver = if want_lzlab {
        match resolve_lzlab_archiver(
            &cfg,
            Some(threads),
            matches!(
                priority,
                CompressionPriority::Low | CompressionPriority::BelowNormal
            ),
        ) {
            Ok(Some(lz)) => Some(lz),
            Ok(None) => {
                return Json(serde_json::json!({
                    "ok": false,
                    "error": "LZLab Beta is disabled. Enable LZLab 0.7.2 (Beta) under Settings first."
                }))
                .into_response();
            }
            Err(err) => {
                return Json(serde_json::json!({ "ok": false, "error": err })).into_response();
            }
        }
    } else {
        None
    };
    let bench_req = CompressionBenchmarkRequest {
        sample_mib,
        projected_db_gb,
        threads,
        priority,
        encrypted: req.encrypted.unwrap_or(true),
        job_id,
        job_name,
        server_name: cfg.server.server_name.clone(),
        sample_file: None,
        profiles: default_benchmark_profiles(),
        lzlab: lzlab_archiver,
        include_lzlab_beta: want_lzlab,
    };
    if let Err(err) = validate_benchmark_request(&bench_req, MAX_WEB_SAMPLE_MIB) {
        return Json(serde_json::json!({ "ok": false, "error": err })).into_response();
    }
    let data_dir = cfg.data_dir.clone();
    let job_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        "benchmark:compression".to_string(),
        move |st, op_id| async move {
            match run_compression_benchmark(&data_dir, &bench_req).await {
                Ok(rec) => {
                    let msg = format!(
                        "Compression benchmark completed (7-Zip v{}, {} profiles, rec={} L{})",
                        rec.seven_zip_version,
                        rec.results.len(),
                        archive_format_slug(rec.recommendation.format),
                        rec.recommendation.level
                    );
                    if let Ok(cat) = st.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            op_id,
                            "benchmark.compression",
                            &msg,
                        ));
                    }
                    ActionRunSummary {
                        operation_id: op_id,
                        action: ScheduledAction::RestoreTest,
                        succeeded_dbs: vec!["benchmark:compression".to_string()],
                        failed_dbs: Vec::new(),
                        preflight_warnings: Vec::new(),
                        alert_decision: "none".to_string(),
                        dead_man_pinged: false,
                    }
                }
                Err(err) => {
                    if let Ok(cat) = st.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            op_id,
                            "benchmark.compression",
                            "E_BENCHMARK",
                            &err,
                        ));
                    }
                    ActionRunSummary {
                        operation_id: op_id,
                        action: ScheduledAction::RestoreTest,
                        succeeded_dbs: Vec::new(),
                        failed_dbs: vec![("benchmark:compression".to_string(), err)],
                        preflight_warnings: Vec::new(),
                        alert_decision: "none".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    );
    Json(serde_json::json!({
        "ok": true,
        "job_id": job_op_id.to_string(),
        "operation_id": job_op_id.to_string(),
        "summary": format!("Compression benchmark started in background (job {job_op_id}).")
    }))
    .into_response()
}

async fn benchmark_choose_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BenchmarkChooseRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let bench_id = req.benchmark_id.trim().to_string();
    if bench_id.len() != 26 || !bench_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Json(serde_json::json!({ "ok": false, "error": "Invalid benchmark_id" }))
            .into_response();
    }
    let format = match req.format.trim().to_ascii_lowercase().as_str() {
        "seven_zip" | "7z" => ArchiveFormat::SevenZip,
        "zip" => ArchiveFormat::Zip,
        "none" => ArchiveFormat::None,
        "lz_lab" | "lzlab" => ArchiveFormat::LzLab,
        other => {
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("Unsupported format '{other}'")
            }))
            .into_response();
        }
    };
    let lzlab_codec = match req.lzlab_codec.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match LzLabCodec::parse(raw) {
            Some(c) => Some(c),
            None => {
                return Json(serde_json::json!({
                    "ok": false,
                    "error": format!("Unsupported LZLab codec '{raw}' (expected zstd, zstd_fast1, or lz4)")
                }))
                .into_response();
            }
        },
    };
    let eff_lzlab_codec = lzlab_codec.unwrap_or_default();
    if format == ArchiveFormat::LzLab {
        if eff_lzlab_codec == LzLabCodec::Zstd
            && !(LZLAB_MIN_ZSTD_LEVEL..=LZLAB_MAX_ZSTD_LEVEL).contains(&req.level)
        {
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("LZLab Zstandard level {} out of range ({LZLAB_MIN_ZSTD_LEVEL}..={LZLAB_MAX_ZSTD_LEVEL})", req.level)
            }))
            .into_response();
        }
    } else if req.level > 9 {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!("Compression level {} out of range (0..=9)", req.level)
        }))
        .into_response();
    }
    let lzlab_profile = match req.lzlab_profile.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match LzLabProfile::parse(raw) {
            Some(p) => Some(p),
            None => {
                return Json(serde_json::json!({
                    "ok": false,
                    "error": format!("Unsupported LZLab profile '{raw}' (expected compact, lean, or ratio)")
                }))
                .into_response();
            }
        },
    };
    if format == ArchiveFormat::LzLab
        && lzlab_profile == Some(LzLabProfile::Ratio)
        && eff_lzlab_codec != LzLabCodec::Zstd
    {
        return Json(serde_json::json!({
            "ok": false,
            "error": "LZLab 0.7.2 'ratio' profile accepts only numeric Zstandard levels (1..=19)"
        }))
        .into_response();
    }
    let parity_k = match req.parity_k {
        None | Some(0) => None,
        Some(k) if is_valid_lzlab_parity_k(k) => Some(k),
        Some(k) => {
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("LZLab parity K must be 8, 16, 32, or 64 (got {k})")
            }))
            .into_response();
        }
    };
    let cfg = state.config_snapshot();
    let job_id = clean_opt(req.job_id);
    let job_name = job_id
        .as_deref()
        .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)))
        .map(|j| j.name.clone());
    let data_dir = cfg.data_dir.clone();
    let lvl = req.level;
    let bench_id_audit = bench_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        CompressionBenchmarkStore::mark_chosen_by_id_with_options(
            &data_dir,
            &bench_id,
            format,
            lvl,
            lzlab_profile,
            lzlab_codec,
            parity_k,
            job_id,
            job_name,
        )
    })
    .await;
    match res {
        Ok(Ok(record)) => {
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "benchmark.choose",
                    format!(
                        "Selected {} L{lvl} from benchmark {bench_id_audit}",
                        archive_format_slug(format)
                    ),
                ));
            }
            Json(serde_json::json!({ "ok": true, "record": record })).into_response()
        }
        Ok(Err(err)) => Json(serde_json::json!({ "ok": false, "error": err })).into_response(),
        Err(err) => {
            Json(serde_json::json!({ "ok": false, "error": format!("choose task failed: {err}") }))
                .into_response()
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use db2worm_core::AuditOutcome;
    use tempfile::tempdir;

    async fn spawn_test_web(
        admin_token: Option<&str>,
    ) -> (
        String,
        Arc<AppState>,
        tokio::task::JoinHandle<()>,
        tempfile::TempDir,
    ) {
        let dir = tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            ..Default::default()
        };
        let cat = CatalogStore::open_in_memory().unwrap();
        let state = Arc::new(AppState::new_with_token(
            cfg,
            cat,
            dir.path().join("db2worm.toml"),
            admin_token.map(ToString::to_string),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(Arc::clone(&state));
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        (format!("http://{addr}"), state, handle, dir)
    }

    #[tokio::test]
    async fn history_filter_sort_and_filtered_csv_export_stay_in_sync_and_safe() {
        let (base, state, handle, _dir) = spawn_test_web(None).await;
        {
            let cat = state.catalog.lock().unwrap();
            let now = Utc::now();
            cat.record_audit_events_batch(&[
                AuditEvent {
                    timestamp_utc: now - chrono::Duration::minutes(3),
                    operation_id: OperationId::new(),
                    action: "zeta.probe".to_string(),
                    outcome: AuditOutcome::Warning,
                    error_code: None,
                    detail: "Auto-lock window pending".to_string(),
                },
                AuditEvent {
                    timestamp_utc: now - chrono::Duration::minutes(2),
                    operation_id: OperationId::new(),
                    action: "alpha.backup".to_string(),
                    outcome: AuditOutcome::Failure,
                    error_code: Some("E_DISK".to_string()),
                    detail: "=HYPERLINK(\"http://evil.invalid\",\"click\")".to_string(),
                },
                AuditEvent {
                    timestamp_utc: now - chrono::Duration::minutes(1),
                    operation_id: OperationId::new(),
                    action: "beta.backup".to_string(),
                    outcome: AuditOutcome::Failure,
                    error_code: Some("E_DISK".to_string()),
                    detail: "Disk free space below threshold".to_string(),
                },
                AuditEvent {
                    timestamp_utc: now,
                    operation_id: OperationId::new(),
                    action: "gamma.backup".to_string(),
                    outcome: AuditOutcome::Success,
                    error_code: None,
                    detail: "Uploaded cleanly".to_string(),
                },
            ])
            .unwrap();
        }

        let client = reqwest::Client::new();

        // 1. Filtered + sorted HTML view renders matching export link & sorted rows
        let html = client
            .get(format!(
                "{base}/history?q=E_DISK&outcome=failure&sort=action&dir=asc"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            html.contains(
                "/export/events.csv?q=E_DISK&#38;outcome=failure&#38;sort=action&#38;dir=asc"
            ) || html.contains(
                "/export/events.csv?q=E_DISK&amp;outcome=failure&amp;sort=action&amp;dir=asc"
            ),
            "export button must carry exact active filter & sort params"
        );
        let pos_alpha = html.find("alpha.backup").unwrap();
        let pos_beta = html.find("beta.backup").unwrap();
        assert!(
            pos_alpha < pos_beta,
            "sort=action&dir=asc must place alpha before beta"
        );
        assert!(!html.contains("gamma.backup"));
        assert!(!html.contains("zeta.probe"));

        // 2. Unrecognized sort/outcome/dir params fall back cleanly without errors
        let fallback_resp = client
            .get(format!(
                "{base}/history?outcome=bogus&sort=action;DROP+TABLE&dir=sideways&lang=de"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(fallback_resp.status(), StatusCode::OK);
        let fallback_html = fallback_resp.text().await.unwrap();
        assert!(
            fallback_html.contains("Verlauf &#38; Ereignisse")
                || fallback_html.contains("Verlauf &amp; Ereignisse"),
            "German history heading missing"
        );
        assert!(fallback_html.contains("gamma.backup"));

        // 3. Filtered + sorted CSV export matches the exact active view & neutralizes formulas
        let csv_resp = client
            .get(format!(
                "{base}/export/events.csv?q=E_DISK&outcome=failure&sort=action&dir=asc"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(csv_resp.status(), StatusCode::OK);
        let disp = csv_resp
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(disp.contains("db2worm-events.csv"));
        let csv = csv_resp.text().await.unwrap();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "header + 2 matching failure rows expected, got:\n{csv}"
        );
        assert_eq!(
            lines[0],
            "timestamp_utc,operation_id,action,outcome,error_code,detail"
        );
        assert!(lines[1].contains(",alpha.backup,failure,E_DISK,"));
        assert!(
            lines[1].contains("\"'=HYPERLINK("),
            "spreadsheet formula injection must be neutralized in events CSV: {}",
            lines[1]
        );
        assert!(lines[2].contains(",beta.backup,failure,E_DISK,"));

        handle.abort();
    }

    #[tokio::test]
    async fn export_events_csv_enforces_admin_token_when_configured() {
        let (base, _state, handle, _dir) =
            spawn_test_web(Some("super-secret-admin-token-123")).await;
        let client = reqwest::Client::new();

        let unauth = client
            .get(format!("{base}/export/events.csv"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let authed = client
            .get(format!("{base}/export/events.csv"))
            .header(header::AUTHORIZATION, "Bearer super-secret-admin-token-123")
            .send()
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);
        let body = authed.text().await.unwrap();
        assert!(body.starts_with("timestamp_utc,operation_id,action,outcome,error_code,detail\n"));

        handle.abort();
    }

    #[test]
    fn export_events_error_includes_code_next_step_and_operation_id() {
        let op_id = OperationId::new();
        let rendered = format_export_events_error(op_id, "SQLite busy");
        assert!(rendered.contains("[E_EXPORT_EVENTS]"));
        assert!(rendered.contains("SQLite busy"));
        assert!(rendered.contains("Next step:"));
        assert!(rendered.contains("db2wormd doctor"));
        assert!(rendered.contains(&format!("operation_id={op_id}")));
    }

    #[tokio::test]
    async fn live_jobs_api_cancel_no_overlap_and_compression_controls() {
        let (base, state, handle, dir) = spawn_test_web(None).await;
        let client = reqwest::Client::new();
        let csrf = state.csrf_token.clone();

        // 1. Inspect staging dir helper ignores marker file and reports live byte totals
        let stg_dir = dir.path().join("staging_probe");
        std::fs::create_dir_all(&stg_dir).unwrap();
        std::fs::write(stg_dir.join(crate::STAGING_MARKER_FILE), b"{}").unwrap();
        std::fs::write(stg_dir.join("eazy_FULL.bak"), vec![0u8; 2048]).unwrap();
        std::fs::write(stg_dir.join(".db2worm_tmp_1.7z"), vec![1u8; 512]).unwrap();
        let (bytes, count, last_mod) = crate::inspect_staging_dir_progress(&stg_dir).unwrap();
        assert_eq!(bytes, 2560);
        assert_eq!(count, 2);
        assert!(last_mod.is_some());

        // 2. Hold execution_lock so queued jobs & no-overlap coalescing can be tested deterministically
        let lock_guard = state.coordinator.execution_lock().lock_owned().await;
        let full_id_1 = state.coordinator.spawn_named_job(
            Arc::clone(&state),
            "erp-nightly".to_string(),
            ScheduledAction::FullCopyOnly,
        );
        // No-overlap coalescing: duplicate FULL (even FullRegular) for same job returns SAME OperationId!
        let full_id_dup = state.coordinator.spawn_named_job(
            Arc::clone(&state),
            "erp-nightly".to_string(),
            ScheduledAction::FullRegular,
        );
        assert_eq!(full_id_1, full_id_dup);

        // LOG for the same job MUST still queue independently behind FULL
        let log_id = state.coordinator.spawn_named_job(
            Arc::clone(&state),
            "erp-nightly".to_string(),
            ScheduledAction::Log,
        );
        assert_ne!(full_id_1, log_id);

        // 3. GET /api/jobs exposes both queued jobs without leaking server filesystem paths
        let list_resp = client.get(format!("{base}/api/jobs")).send().await.unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_text = list_resp.text().await.unwrap();
        assert!(!list_text.contains("active_staging_dir"));
        let list_json: serde_json::Value = serde_json::from_str(&list_text).unwrap();
        assert_eq!(list_json["ok"], true);
        assert_eq!(list_json["queued_count"], 2);
        assert_eq!(list_json["jobs"].as_array().unwrap().len(), 2);

        // 4. Cancel without CSRF fails closed (403); unknown id returns 404
        let no_csrf = client
            .post(format!("{base}/api/jobs/{full_id_1}/cancel"))
            .header(header::ORIGIN, &base)
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

        let missing_cancel = client
            .post(format!(
                "{base}/api/jobs/01NONEXISTENT00000000000000/cancel"
            ))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_cancel.status(), StatusCode::NOT_FOUND);

        // 5. Valid cancel of queued job succeeds immediately and records `job.cancelled` audit event
        let cancel_ok = client
            .post(format!("{base}/api/jobs/{full_id_1}/cancel"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();
        assert_eq!(cancel_ok.status(), StatusCode::OK);
        let cancel_json: serde_json::Value = cancel_ok.json().await.unwrap();
        assert_eq!(cancel_json["ok"], true);
        assert_eq!(cancel_json["state"], "cancelled");

        // Re-cancelling an already finished/cancelled job returns 409 ALREADY_FINISHED with Next step & operation_id
        let cancel_again = client
            .post(format!("{base}/api/jobs/{full_id_1}/cancel"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();
        assert_eq!(cancel_again.status(), StatusCode::CONFLICT);
        let again_json: serde_json::Value = cancel_again.json().await.unwrap();
        assert_eq!(again_json["code"], "ALREADY_FINISHED");
        assert!(again_json["error"].as_str().unwrap().contains("Next step:"));
        assert!(
            again_json["error"]
                .as_str()
                .unwrap()
                .contains("operation_id=")
        );

        // Cancel remaining queued log_id before releasing execution_lock
        let _ = client
            .post(format!("{base}/api/jobs/{log_id}/cancel"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();

        // 5b. Queued Disaster Restore & Standby Sync jobs are cancellable before Point of No Return!
        let dr_id = state.coordinator.spawn_disaster_restore(
            Arc::clone(&state),
            "sql-main".to_string(),
            crate::DisasterRestoreRequest {
                source_worm_subdir: "DB2WORM".to_string(),
                source_database: "eazybusiness".to_string(),
                source_id: None,
                target_database: "eazybusiness_Recovered".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            None,
            None,
        );
        let sb_id = state.coordinator.spawn_standby_task(
            Arc::clone(&state),
            "rt-hotspare".to_string(),
            false,
        );
        let dr_cancel_resp = client
            .post(format!("{base}/api/jobs/{dr_id}/cancel"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();
        assert_eq!(dr_cancel_resp.status(), StatusCode::OK);
        let dr_cancel_json: serde_json::Value = dr_cancel_resp.json().await.unwrap();
        assert_eq!(dr_cancel_json["state"], "cancelled");

        let sb_cancel_resp = client
            .post(format!("{base}/api/jobs/{sb_id}/cancel"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();
        assert_eq!(sb_cancel_resp.status(), StatusCode::OK);
        let sb_cancel_json: serde_json::Value = sb_cancel_resp.json().await.unwrap();
        assert_eq!(sb_cancel_json["state"], "cancelled");

        // 5c. Once a restore crosses Point of No Return (`RestoreCommitting`), `/api/jobs` hides
        //     `cancellable` with `protected_reason = "restore_committing"` and `/cancel` returns 409!
        let ponr_id = state.coordinator.spawn_disaster_restore(
            Arc::clone(&state),
            "sql-main".to_string(),
            crate::DisasterRestoreRequest {
                source_worm_subdir: "DB2WORM".to_string(),
                source_database: "eazybusiness".to_string(),
                source_id: None,
                target_database: "eazybusiness_PONR".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            None,
            None,
        );
        assert!(
            state.coordinator.enter_test_protected_phase(
                ponr_id,
                crate::ProtectedCancelPhase::RestoreCommitting
            )
        );
        let ponr_status: serde_json::Value = client
            .get(format!("{base}/jobs/{ponr_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ponr_status["cancellable"], false);
        assert_eq!(ponr_status["protected_reason"], "restore_committing");
        let ponr_cancel = client
            .post(format!("{base}/api/jobs/{ponr_id}/cancel"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();
        assert_eq!(ponr_cancel.status(), StatusCode::CONFLICT);
        let ponr_json: serde_json::Value = ponr_cancel.json().await.unwrap();
        assert_eq!(ponr_json["code"], "PROTECTED_RESTORE_COMMITTING");
        assert!(
            ponr_json["error"]
                .as_str()
                .unwrap()
                .contains("[E_CANCEL_POINT_OF_NO_RETURN]")
        );
        assert!(ponr_json["error"].as_str().unwrap().contains("Next step:"));
        // Clear protected phase & cancel cleanly before releasing execution_lock
        state.coordinator.clear_test_protected_phase(ponr_id);
        let _ = client
            .post(format!("{base}/api/jobs/{ponr_id}/cancel"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap();
        drop(lock_guard);

        // 6. Save backup job with level=2 and threads=4, verify rendered HTML & persisted TOML
        {
            let mut cfg_guard = state.config.lock().unwrap();
            let cfg_mut = Arc::make_mut(&mut *cfg_guard);
            cfg_mut.connections.push(DbmsConnectionConfig {
                id: "sql-main".to_string(),
                name: "SQL Main".to_string(),
                engine: DatabaseEngine::MsSql,
                host: "127.0.0.1".to_string(),
                port: Some(1433),
                instance_name: None,
                windows_auth: false,
                username: Some("db2worm_backup".to_string()),
                password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
                encrypt_connection: true,
                trust_server_certificate: true,
                ca_cert_path: None,
                sql_server_staging_dir: None,
                enabled: true,
            });
        }
        let form = format!(
            "csrf_token={csrf}&id=&editing_id=&name=Fast+136G+Job&enabled=true&connection_id=sql-main&selection_mode=selected&selected_databases_csv=eazybusiness&destination_label=WORM&full_interval_hours=24&full_hour_utc=1&full_minute_utc=5&diff_interval_hours=4&diff_start_hour_utc=5&diff_end_hour_utc=21&diff_minute_utc=5&log_interval_minutes=10&log_offset_minute=5&run_weekdays=1&restore_test_weekday=7&restore_test_hour_utc=6&restore_test_minute_utc=5&archive_format=seven_zip&compression_level=2&compression_threads=4&compression_priority=below_normal&filename_template=%7Bdb%7D_%7Bkind%7D_%7Btimestamp%7D&password_env=DB2WORM_7Z_PASSWORD&script_timeout_secs=300&sql_compression=compress&broken_chain_behavior=generate_error&one_db_at_a_time=true&subfolder_per_database=true&checksum=true&notify_on_failure=true"
        );
        let save_resp = client
            .post(format!("{base}/backup-jobs/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .unwrap();
        assert_eq!(save_resp.status(), StatusCode::OK);
        let html = save_resp.text().await.unwrap();
        assert!(
            html.contains("7-Zip L2 (4T)"),
            "job summary must show level and threads"
        );
        assert!(
            html.contains("SQL COMPRESS"),
            "job summary must badge SQL COMPRESS"
        );
        assert!(
            html.contains("id=\"live-activity\""),
            "live activity monitor card must render"
        );
        assert!(
            html.contains("id=\"cancel-job-dialog\""),
            "cancel confirmation dialog must render"
        );
        let saved_cfg = state.config_snapshot();
        assert_eq!(saved_cfg.jobs.len(), 1);
        assert_eq!(saved_cfg.jobs[0].compression.level, 2);
        assert_eq!(saved_cfg.jobs[0].compression.threads, Some(4));

        // Invalid compression_threads (99) is rejected cleanly
        let bad_form = format!(
            "csrf_token={csrf}&id=fast-136g-job&editing_id=fast-136g-job&name=Fast+136G+Job&enabled=true&connection_id=sql-main&selection_mode=selected&selected_databases_csv=eazybusiness&destination_label=WORM&full_interval_hours=24&full_hour_utc=1&full_minute_utc=5&diff_interval_hours=4&diff_start_hour_utc=5&diff_end_hour_utc=21&diff_minute_utc=5&log_interval_minutes=10&log_offset_minute=5&run_weekdays=1&restore_test_weekday=7&restore_test_hour_utc=6&restore_test_minute_utc=5&archive_format=seven_zip&compression_level=1&compression_threads=99&compression_priority=below_normal&filename_template=%7Bdb%7D_%7Bkind%7D_%7Btimestamp%7D&password_env=DB2WORM_7Z_PASSWORD&script_timeout_secs=300&sql_compression=do_not_compress&broken_chain_behavior=generate_error&one_db_at_a_time=true&subfolder_per_database=true&checksum=true&notify_on_failure=true"
        );
        let bad_resp = client
            .post(format!("{base}/backup-jobs/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(bad_form)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::OK);
        assert_eq!(state.config_snapshot().jobs[0].compression.threads, Some(4));

        handle.abort();
    }

    #[tokio::test]
    async fn export_support_bundle_endpoint_enforces_auth_and_redacts_secrets() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.server.server_name = "WEB-PROD-SQL01".to_string();
        cfg.storage.local_path = Some(dir.path().join("worm"));
        cfg.storage.smb_unc = None;
        cfg.notify.webhook_urls = vec!["https://hooks.secret-corp.invalid/tok-999".to_string()];
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        catalog
            .record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "backup.failed",
                "E_TEST",
                "Failed host 10.99.88.77 on WEB-PROD-SQL01 password=TopSecretValue!",
            ))
            .unwrap();
        let state = Arc::new(AppState::new_with_token(
            cfg,
            catalog,
            cfg_path,
            Some("AdminTokenForSupportBundleTest123!".to_string()),
        ));
        let router = build_router(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1) Unauthenticated request MUST be rejected with 401
        let unauth = client
            .get(format!(
                "{base}/api/diagnostics/support-bundle?days=7&include_doctor=false"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2) Authenticated request returns sanitized attachment JSON with Cache-Control: no-store
        let ok = client
            .get(format!(
                "{base}/api/diagnostics/support-bundle?days=7&include_doctor=false"
            ))
            .header(
                header::AUTHORIZATION,
                "Bearer AdminTokenForSupportBundleTest123!",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            ok.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let disp = ok
            .headers()
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(disp.contains("attachment; filename=\"db2worm-support-"));
        let body = ok.text().await.unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["window_days"], 7);
        assert!(parsed["doctor"].is_null());
        for forbidden in [
            "WEB-PROD-SQL01",
            "10.99.88.77",
            "TopSecretValue!",
            "hooks.secret-corp.invalid",
            "AdminTokenForSupportBundleTest123!",
        ] {
            assert!(
                !body.contains(forbidden),
                "HTTP support bundle leaked '{forbidden}'"
            );
        }

        // 3) Settings and History HTML expose the Support Bundle download controls
        let settings_html = client
            .get(format!("{base}/settings"))
            .header(
                header::AUTHORIZATION,
                "Bearer AdminTokenForSupportBundleTest123!",
            )
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(settings_html.contains("id=\"section-support\""));
        assert!(settings_html.contains("/api/diagnostics/support-bundle"));

        let history_html = client
            .get(format!("{base}/history"))
            .header(
                header::AUTHORIZATION,
                "Bearer AdminTokenForSupportBundleTest123!",
            )
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(history_html.contains("/api/diagnostics/support-bundle"));

        handle.abort();
    }

    #[tokio::test]
    async fn settings_ui_saves_and_validates_smb_encryption_remote_verify_and_test_upload_speed() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::TailscaleStrict,
            tailscale_target_ip: Some("100.64.10.20".to_string()),
            ..Default::default()
        };
        cfg.storage.smb_unc = Some(r"\\100.64.10.20\sqlbackup".to_string());
        cfg.storage.smb_username = Some("sqlbackup".to_string());
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new(cfg, catalog, cfg_path));
        let csrf = state.csrf_token.clone();
        let router = build_router(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        let encode_form = |pairs: &[(&str, &str)]| -> String {
            pairs
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        percent_encode_query_value(k),
                        percent_encode_query_value(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&")
        };

        // 1. Valid save under `tailscale_strict` + literal Tailscale IP persists both new options!
        let valid_form = encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("quota_gb", "4096"),
            ("retention_days", "35"),
            ("worm_lock_days", "30"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("network_profile", "tailscale_strict"),
            ("tailscale_target_ip", "100.64.10.20"),
            ("storage_type", "smb"),
            ("smb_unc", r"\\100.64.10.20\sqlbackup"),
            ("smb_username", "sqlbackup"),
            ("smb_transport_encryption", "auto_in_tailscale"),
            ("smb_adaptive_large_mtu_present", "1"),
            ("smb_parallel_streams", "4"),
            ("remote_verify_mode", "size_and_manifest_only"),
            ("subdir", "DB2WORM"),
        ]);
        let save_ok = client
            .post(format!("{base}/settings/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(valid_form)
            .send()
            .await
            .unwrap();
        assert_eq!(save_ok.status(), StatusCode::OK);
        let snap = state.config_snapshot();
        assert_eq!(
            snap.storage.smb_transport_encryption,
            SmbTransportEncryption::AutoInTailscale
        );
        assert!(!snap.storage.smb_adaptive_large_mtu);
        assert_eq!(snap.storage.smb_parallel_streams, 4);
        assert_eq!(
            snap.storage.remote_verify_mode,
            RemoteVerifyMode::SizeAndManifestOnly
        );

        let html = client
            .get(format!("{base}/settings"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html.contains("value=\"auto_in_tailscale\" selected"));
        assert!(html.contains("value=\"size_and_manifest_only\" selected"));
        assert!(html.contains("value=\"4\" selected"));
        assert!(html.contains("btn-ab-benchmark"));

        // 2. Submitting `auto_in_tailscale` under `offline_lan` MUST be rejected in BOTH
        //    `/settings/save` AND `/api/storage/test`!
        let invalid_form = encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("quota_gb", "4096"),
            ("retention_days", "35"),
            ("worm_lock_days", "30"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("network_profile", "offline_lan"),
            ("storage_type", "smb"),
            ("smb_unc", r"\\100.64.10.20\sqlbackup"),
            ("smb_username", "sqlbackup"),
            ("smb_transport_encryption", "auto_in_tailscale"),
            ("remote_verify_mode", "size_and_manifest_only"),
            ("subdir", "DB2WORM"),
        ]);
        let save_rej = client
            .post(format!("{base}/settings/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(invalid_form)
            .send()
            .await
            .unwrap();
        assert_eq!(save_rej.status(), StatusCode::OK);
        let save_rej_body = save_rej.text().await.unwrap();
        assert!(save_rej_body.contains("tailscale_strict"));
        assert_eq!(
            state.config_snapshot().network_profile,
            NetworkProfile::TailscaleStrict
        );

        let test_rej: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": r"\\100.64.10.20\sqlbackup",
                "smb_username": "sqlbackup",
                "smb_transport_encryption": "auto_in_tailscale",
                "subdir": "DB2WORM"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(test_rej["ok"], false);
        assert!(
            test_rej["summary"]
                .as_str()
                .unwrap_or("")
                .contains("tailscale_strict")
        );

        // 3. Switch to local + offline_lan and verify `/actions/test-upload` surfaces MB/s (Mbit/s)!
        let local_form = encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("quota_gb", "4096"),
            ("retention_days", "35"),
            ("worm_lock_days", "30"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("network_profile", "offline_lan"),
            ("storage_type", "local"),
            ("local_path", worm_dir.to_str().unwrap()),
            ("smb_transport_encryption", "required"),
            ("remote_verify_mode", "full_sha256"),
            ("subdir", "DB2WORM"),
        ]);
        client
            .post(format!("{base}/settings/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(local_form)
            .send()
            .await
            .unwrap();

        let upload_body = client
            .post(format!("{base}/actions/test-upload"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(encode_form(&[
                ("csrf_token", csrf.as_str()),
                ("note", "throughput-check"),
            ]))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            upload_body.contains("MB/s") && upload_body.contains("Mbit/s"),
            "test-upload banner must display upload throughput"
        );

        // 3b. Live A/B Upload Speed Benchmark endpoint enforces CSRF and cleans up `.part` files
        let bench_no_csrf = client
            .post(format!("{base}/api/storage/benchmark-upload"))
            .header(header::ORIGIN, &base)
            .json(&serde_json::json!({ "payload_mib": 1 }))
            .send()
            .await
            .unwrap();
        assert_eq!(bench_no_csrf.status(), StatusCode::FORBIDDEN);

        let bench_ok: serde_json::Value = client
            .post(format!("{base}/api/storage/benchmark-upload"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "payload_mib": 1,
                "profile_b_adaptive_large_mtu": true,
                "profile_b_parallel_streams": 2
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bench_ok["ok"], true, "bench response: {bench_ok}");
        assert_eq!(bench_ok["report"]["payload_mib"], 1);
        assert_eq!(bench_ok["report"]["profile_a"]["cleanup_ok"], true);
        assert_eq!(bench_ok["report"]["profile_b"]["cleanup_ok"], true);

        // Failed benchmark MUST retain redacted cause, concrete recovery step, and operation_id.
        let (err_summary, err_next) = format_storage_benchmark_error(
            &PipelineError::Storage(db2worm_storage::StorageError::AccessDenied {
                path: "_worm_probes/test.part".to_string(),
                detail: "STATUS_ACCESS_DENIED".to_string(),
            }),
            "Access denied at _worm_probes/test.part",
            Locale::En,
        );
        assert!(err_summary.contains("Access denied"));
        assert!(err_next.contains("Next step:"));
        let (_, tail_next) = format_storage_benchmark_error(
            &PipelineError::Storage(db2worm_storage::StorageError::Smb(
                "SMB3 resume tail verification mismatch at 0..65536".to_string(),
            )),
            "tail mismatch",
            Locale::De,
        );
        assert!(tail_next.contains("Nächster Schritt:"));

        // 4. Wizard fail-safe helper resets `AutoInTailscale` -> `Required` when switching to OfflineLan
        let mut wiz_cfg = DaemonConfig {
            network_profile: NetworkProfile::TailscaleStrict,
            ..Default::default()
        };
        wiz_cfg.storage.smb_unc = Some(r"\\100.64.10.20\sqlbackup".to_string());
        wiz_cfg.storage.smb_transport_encryption = SmbTransportEncryption::AutoInTailscale;
        apply_wizard_storage_and_notify(
            &mut wiz_cfg,
            WizardStorageNotifyInput {
                network_profile: Some("offline_lan".to_string()),
                tailscale_target_ip: None,
                vendor_profile: None,
                storage_type: Some("smb".to_string()),
                smb_unc: Some(r"\\192.168.1.10\sqlbackup".to_string()),
                smb_username: Some("sqlbackup".to_string()),
                s3_endpoint: None,
                s3_region: None,
                s3_bucket: None,
                local_path: None,
                subdir: Some("DB2WORM".to_string()),
                telegram_chat_id: None,
                webhook_urls: None,
            },
        );
        assert_eq!(
            wiz_cfg.storage.smb_transport_encryption,
            SmbTransportEncryption::Required
        );
        assert!(wiz_cfg.validate().is_ok());

        handle.abort();
    }

    #[tokio::test]
    async fn lzlab_beta_web_api_settings_jobs_and_estimate_roundtrip() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir);
        cfg.storage.smb_unc = None;
        cfg.storage.smb_username = None;
        cfg.storage.quota_gb = 4096;
        cfg.storage.worm_lock_days = 7;
        cfg.storage.retention_days = 14;
        cfg.connections.push(DbmsConnectionConfig {
            id: "local-sql".to_string(),
            name: "Local SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new(cfg, catalog, cfg_path));
        let csrf = state.csrf_token.clone();
        let router = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();
        let encode_form = |pairs: &[(&str, &str)]| -> String {
            pairs
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        percent_encode_query_value(k),
                        percent_encode_query_value(v)
                    )
                })
                .collect::<Vec<_>>()
                .join("&")
        };

        // 1. `/api/lzlab/test` blocks unrelated binaries before spawning
        let bad_bin: serde_json::Value = client
            .post(format!("{base}/api/lzlab/test"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "binary_path": "/bin/sh"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_bin["ok"], false);
        assert!(bad_bin["error"].as_str().unwrap().contains("lzlab"));

        // 2. `/api/lzlab/test` succeeds with mock LZLab 0.5.0 binary and writes selftest cache
        let mock_bin = db2worm_archiver::mock_lzlab::build_mock_lzlab_binary();
        let mock_bin_str = mock_bin.display().to_string();
        let ok_test: serde_json::Value = client
            .post(format!("{base}/api/lzlab/test"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "binary_path": mock_bin_str,
                "expected_sha256": ""
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_test["ok"], true, "unexpected error: {ok_test}");
        assert_eq!(ok_test["version"], "0.7.2");
        assert_eq!(ok_test["cli"], 3);
        assert_eq!(ok_test["supports_lz4"], true);
        assert_eq!(ok_test["supports_fast1"], true);
        assert_eq!(ok_test["encryption"], false);
        let pin = ok_test["binary_sha256"].as_str().unwrap().to_string();
        assert_eq!(pin.len(), 64);

        // 3. `/settings/save` persists LZLab Beta opt-in, path, and SHA-256 pin
        let save_settings = client
            .post(format!("{base}/settings/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(encode_form(&[
                ("csrf_token", csrf.as_str()),
                ("locale", "en"),
                ("theme", "light"),
                ("mode", "test"),
                ("quota_gb", "4096"),
                ("retention_days", "14"),
                ("worm_lock_days", "7"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("log_interval_minutes", "10"),
                ("lzlab_enabled_beta_present", "1"),
                ("lzlab_enabled_beta", "true"),
                ("lzlab_binary_path", mock_bin_str.as_str()),
                ("lzlab_expected_sha256", pin.as_str()),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(save_settings.status(), StatusCode::OK);
        let snap = state.config_snapshot();
        assert!(snap.lzlab.enabled_beta);
        assert_eq!(snap.lzlab.expected_sha256.as_deref(), Some(pin.as_str()));

        // 4. `/backup-jobs/save` accepts Path 1 (encrypted 7-Zip + .lzf K32), rejects encrypted `.lzl`,
        //    and accepts Path 2 (unencrypted `.lzl` lean L2 + `.lzr` K32)
        let path1_resp = client
            .post(format!("{base}/backup-jobs/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(encode_form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "Encrypted 7z Plus Parity"),
                ("enabled", "true"),
                ("connection_id", "local-sql"),
                ("selection_mode", "selected"),
                ("selected_databases_csv", "OrdersDB"),
                ("archive_format", "seven_zip"),
                ("compression_level", "1"),
                ("recovery_parity_k", "32"),
                ("encrypt", "true"),
                ("password_env", "DB2WORM_7Z_PASSWORD"),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(path1_resp.status(), StatusCode::OK);
        let jobs = state.config_snapshot().jobs;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].compression.format, ArchiveFormat::SevenZip);
        assert_eq!(jobs[0].compression.recovery_parity_k, Some(32));
        assert!(jobs[0].compression.encrypt);

        let blocked_lzl = client
            .post(format!("{base}/backup-jobs/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(encode_form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "Blocked Encrypted Lzl"),
                ("enabled", "true"),
                ("connection_id", "local-sql"),
                ("selection_mode", "selected"),
                ("selected_databases_csv", "OrdersDB"),
                ("archive_format", "lz_lab"),
                ("lzlab_profile", "lean"),
                ("lzlab_zstd_level", "2"),
                ("recovery_parity_k", "32"),
                ("encrypt", "true"),
            ]))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            blocked_lzl.contains("encryption") || blocked_lzl.contains("LZLab"),
            "encrypted .lzl job must be rejected with clear error"
        );
        assert_eq!(state.config_snapshot().jobs.len(), 1);

        let path2_resp = client
            .post(format!("{base}/backup-jobs/save"))
            .header(header::ORIGIN, &base)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(encode_form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "Beta Zstd Job"),
                ("enabled", "true"),
                ("connection_id", "local-sql"),
                ("selection_mode", "selected"),
                ("selected_databases_csv", "OrdersDB"),
                ("archive_format", "lz_lab"),
                ("lzlab_profile", "lean"),
                ("lzlab_codec", "zstd_fast1"),
                ("lzlab_zstd_level", "2"),
                ("recovery_parity_k", "32"),
            ]))
            .send()
            .await
            .unwrap();
        assert_eq!(path2_resp.status(), StatusCode::OK);
        let jobs2 = state.config_snapshot().jobs;
        assert_eq!(jobs2.len(), 2);
        let lzl_job = jobs2
            .iter()
            .find(|j| j.compression.format == ArchiveFormat::LzLab)
            .expect("LZLab job saved");
        assert_eq!(lzl_job.compression.lzlab_profile, LzLabProfile::Lean);
        assert_eq!(lzl_job.compression.lzlab_codec, LzLabCodec::ZstdFast1);
        assert_eq!(lzl_job.compression.lzlab_zstd_level, 2);
        assert_eq!(lzl_job.compression.recovery_parity_k, Some(32));
        assert!(!lzl_job.compression.encrypt);

        // 5. `/api/worm/estimate` reflects parity overhead when `recovery_parity_k` is set
        let est_plain: serde_json::Value = client
            .post(format!("{base}/api/worm/estimate"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "source": "job",
                "enabled": true,
                "connection_id": "local-sql",
                "selection_mode": "selected",
                "selected_databases": ["OrdersDB"],
                "estimated_db_size_gb": 1000,
                "archive_format": "seven_zip",
                "compression_level": 1,
                "recovery_parity_k": 0
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let est_parity: serde_json::Value = client
            .post(format!("{base}/api/worm/estimate"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "source": "job",
                "enabled": true,
                "connection_id": "local-sql",
                "selection_mode": "selected",
                "selected_databases": ["OrdersDB"],
                "estimated_db_size_gb": 1000,
                "archive_format": "seven_zip",
                "compression_level": 1,
                "recovery_parity_k": 8
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            est_parity["estimated_locked_gb"].as_u64().unwrap()
                > est_plain["estimated_locked_gb"].as_u64().unwrap(),
            "K=8 parity must increase WORM locked-space projection: plain={est_plain}, parity={est_parity}"
        );

        handle.abort();
    }

    #[test]
    fn sanitize_login_next_path_blocks_open_redirects_and_preserves_ui_routes() {
        assert_eq!(sanitize_login_next_path(None), "/");
        assert_eq!(sanitize_login_next_path(Some("")), "/");
        assert_eq!(sanitize_login_next_path(Some("//evil.example/steal")), "/");
        assert_eq!(sanitize_login_next_path(Some("https://evil.example/")), "/");
        assert_eq!(sanitize_login_next_path(Some("/\\evil.example")), "/");
        assert_eq!(
            sanitize_login_next_path(Some("/restore\r\nX-Injected: 1")),
            "/"
        );
        assert_eq!(sanitize_login_next_path(Some("/login?next=/")), "/");
        assert_eq!(sanitize_login_next_path(Some("/logout")), "/");
        assert_eq!(sanitize_login_next_path(Some("/api/jobs")), "/");
        assert_eq!(sanitize_login_next_path(Some("/export/config.toml")), "/");
        assert_eq!(sanitize_login_next_path(Some("/jobs/01ABC")), "/");
        assert_eq!(
            sanitize_login_next_path(Some("/restore?db=erp&lang=de")),
            "/restore?db=erp&lang=de"
        );
        assert_eq!(
            sanitize_login_next_path(Some("/backup-jobs?edit=nightly")),
            "/backup-jobs?edit=nightly"
        );
    }

    #[test]
    fn format_next_runs_summary_respects_hotspare_and_modern_jobs() {
        let now = Utc::now();
        let mut hotspare = DaemonConfig::default();
        hotspare.server.role = ServerRole::Hotspare;
        let hs_en = format_next_runs_summary(&hotspare, now, Locale::En);
        let hs_de = format_next_runs_summary(&hotspare, now, Locale::De);
        assert!(hs_en.contains("Hotspare") && hs_en.contains("paused"));
        assert!(hs_de.contains("Hotspare") && hs_de.contains("pausiert"));

        let mut modern = DaemonConfig::default();
        modern.jobs.push(BackupJobConfig {
            id: "nightly".to_string(),
            name: "Nightly".to_string(),
            enabled: true,
            ..Default::default()
        });
        let modern_en = format_next_runs_summary(&modern, now, Locale::En);
        assert!(
            modern_en.contains("job:Nightly"),
            "modern jobs summary should name scheduled jobs: {modern_en}"
        );

        let legacy = DaemonConfig::default();
        let legacy_en = format_next_runs_summary(&legacy, now, Locale::En);
        assert!(legacy_en.contains("FULL"), "legacy summary: {legacy_en}");
    }

    #[tokio::test]
    async fn prg_redirects_login_deeplink_signout_and_upload_benchmark_history_work() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir);
        cfg.storage.smb_unc = None;
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new_with_token(
            cfg.clone(),
            catalog,
            cfg_path.clone(),
            Some("super-secret-token".to_string()),
        ));
        let csrf = state.csrf_token.clone();
        let router = build_router(Arc::clone(&state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base = format!("http://{addr}");
        let no_redir = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1. Unauthenticated deep-link GET /settings?lang=en returns 401 with hidden `next`.
        let unauth = no_redir
            .get(format!("{base}/settings?lang=en"))
            .header(header::ACCEPT, "text/html")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let unauth_html = unauth.text().await.unwrap();
        assert!(
            unauth_html.contains(r#"name="next" value="/settings?lang=en""#),
            "login page must preserve deep-link next target: {unauth_html}"
        );

        // 2. Submitting POST /login redirects to the preserved deep-link and sets session cookie.
        let login_resp = no_redir
            .post(format!("{base}/login"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!(
                "token=super-secret-token&next={}",
                percent_encode_query_value("/settings?lang=en")
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            login_resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some("/settings?lang=en")
        );
        let cookie_hdr = login_resp
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .expect("session cookie")
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 3. Authenticated page renders Sign Out form (`action="/logout"`).
        let settings_html = no_redir
            .get(format!("{base}/settings?lang=en"))
            .header(header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            settings_html.contains(r#"action="/logout""#),
            "authenticated pages must render Sign Out button"
        );

        // 4. POST /actions/backup-now returns 303 See Other (PRG) with one-time flash_id.
        let prg_resp = no_redir
            .post(format!("{base}/actions/backup-now?lang=en"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie_hdr)
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(prg_resp.status(), StatusCode::SEE_OTHER);
        let loc = prg_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("Location header")
            .to_string();
        assert!(
            loc.starts_with("/settings?") && loc.contains("flash_id="),
            "unexpected PRG location: {loc}"
        );
        let first_get = no_redir
            .get(format!("{base}{loc}"))
            .header(header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            first_get.contains("/jobs/"),
            "first GET after PRG must display flash message"
        );
        let second_get = no_redir
            .get(format!("{base}{loc}"))
            .header(header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            !second_get.contains("Backup dispatched in background"),
            "one-time flash must be consumed so reload does not replay"
        );

        // 5. Upload benchmark policy rejection + history endpoint (`GET /api/storage/benchmark-upload/history`).
        let rej: serde_json::Value = no_redir
            .post(format!("{base}/api/storage/benchmark-upload"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie_hdr)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "payload_mib": 1,
                "profile_b_smb_transport_encryption": "auto_in_tailscale"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rej["ok"], false, "OfflineLan must reject auto_in_tailscale");

        let ok_bench: serde_json::Value = no_redir
            .post(format!("{base}/api/storage/benchmark-upload"))
            .header(header::ORIGIN, &base)
            .header(header::COOKIE, &cookie_hdr)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "payload_mib": 1
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_bench["ok"], true, "local benchmark should succeed");

        let hist: serde_json::Value = no_redir
            .get(format!("{base}/api/storage/benchmark-upload/history"))
            .header(header::COOKIE, &cookie_hdr)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hist["ok"], true);
        assert_eq!(hist["history"].as_array().map(Vec::len), Some(1));

        handle.abort();

        // 6. Unauthenticated loopback router hides Sign Out form.
        let cat2 = CatalogStore::open(&data_dir.join("catalog2.db")).unwrap();
        let open_state = Arc::new(AppState::new(cfg, cat2, cfg_path));
        let open_router = build_router(open_state);
        let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_addr = open_listener.local_addr().unwrap();
        let open_handle = tokio::spawn(async move {
            let _ = axum::serve(open_listener, open_router).await;
        });
        let open_html = no_redir
            .get(format!("http://{open_addr}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            !open_html.contains(r#"action="/logout""#),
            "unauthenticated loopback mode must not show Sign Out button"
        );
        open_handle.abort();
    }

    #[tokio::test]
    async fn login_blocks_cross_origin_before_rate_limit_and_cli_helper_includes_lzlab_pins() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;
        cfg.lzlab.enabled_beta = true;
        cfg.lzlab.binary_path = Some(PathBuf::from("/opt/lzlab/lzlab"));
        cfg.lzlab.expected_sha256 = Some("a".repeat(64));

        // 1. Shared CLI builder includes storage flags, engine, subdir, and LZLab pin flags.
        let cmd = build_restore_prepare_cli_command(
            &cfg,
            "DB2WORM",
            "ERP",
            false,
            Some("mssql:srv:1433::ERP"),
            "ERP_Recovered",
            true,
            None,
            "./restore-kit",
            true,
        );
        assert!(cmd.contains("db2worm-restore --local-dir"));
        assert!(cmd.contains("--engine mssql"));
        assert!(cmd.contains("--lzlab-bin '/opt/lzlab/lzlab'"));
        assert!(cmd.contains(&format!("--lzlab-sha256 '{}'", "a".repeat(64))));
        assert!(cmd.contains("--allow-overwrite"));

        // Codec badge formatting for 7z + .lzf and LZLab + .lzr
        let mut manifest = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
            backup_id: db2worm_core::BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "ERP".to_string(),
            backup_kind: db2worm_core::BackupKind::Full,
            is_copy_only: false,
            created_at_utc: Utc::now(),
            created_at_epoch: Utc::now().timestamp(),
            archive_file_name: "ERP_FULL.7z".to_string(),
            archive_size_bytes: 1024,
            archive_sha256: "b".repeat(64),
            original_file_name: "ERP.bak".to_string(),
            original_size_bytes: 2048,
            encrypted: true,
            header_encrypted: true,
            compression_level: 1,
            server_free_bytes: 10_000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: Some(db2worm_core::ArchiveCodec::SevenZip),
            original_sha256: None,
            recovery_sidecar: Some(db2worm_core::RecoverySidecarMetadata {
                file_name: "ERP_FULL.7z.lzf".to_string(),
                size_bytes: 256,
                sha256: "c".repeat(64),
                format: db2worm_core::RecoverySidecarFormat::Lzrf01,
                parity_k: 32,
                tool_version: "0.7.2".to_string(),
                tool_sha256: None,
                status: db2worm_core::RecoveryProtectionStatus::Verified,
            }),
            lzlab_variant: None,
        };
        assert_eq!(
            format_manifest_codec_badge(Some(&manifest)),
            "7z + .lzf K32"
        );
        manifest.archive_codec = Some(db2worm_core::ArchiveCodec::LzLabV1);
        manifest.recovery_sidecar.as_mut().unwrap().format =
            db2worm_core::RecoverySidecarFormat::Lzlr01;
        manifest.recovery_sidecar.as_mut().unwrap().parity_k = 16;
        assert_eq!(
            format_manifest_codec_badge(Some(&manifest)),
            "LZLab (.lzl) + .lzr K16"
        );

        // 2. Cross-origin POST /login returns 403 BEFORE incrementing brute-force rate limit!
        let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new_with_token(
            cfg,
            cat,
            cfg_path,
            Some("super-secret-admin-token-12345".to_string()),
        ));
        let router = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        for _ in 0..12 {
            let resp = client
                .post(format!("{base}/login"))
                .header(header::ORIGIN, "https://evil.example")
                .header("sec-fetch-site", "cross-site")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body("token=wrong&next=%2F")
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "cross-site POST /login must be blocked with 403"
            );
        }
        // Legitimate same-origin login must NOT be rate-limited despite 12 cross-site attempts!
        let ok_login = client
            .post(format!("{base}/login"))
            .header(header::ORIGIN, &base)
            .header("sec-fetch-site", "same-origin")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("token=super-secret-admin-token-12345&next=%2F")
            .send()
            .await
            .unwrap();
        assert_eq!(
            ok_login.status(),
            StatusCode::SEE_OTHER,
            "legitimate login must succeed without lockout from cross-origin attempts"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn wizard_disaster_plan_and_execute_carry_selected_storage_with_92_guard() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::TailscaleStrict,
            tailscale_target_ip: Some("100.64.0.10".to_string()),
            ..Default::default()
        };
        cfg.storage.smb_unc = Some(r"\\100.64.0.10\saved_share".to_string());
        cfg.storage.smb_username = Some("saved_ro".to_string());
        cfg.storage.local_path = None;
        cfg.storage.subdir = "DB2WORM".to_string();
        cfg.connections.push(DbmsConnectionConfig {
            id: "local-sql".to_string(),
            name: "Local SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();

        let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let now = Utc::now();
        let manifest = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
            backup_id: db2worm_core::BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "DrAppDb".to_string(),
            backup_kind: db2worm_core::BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "DrAppDb_FULL.7z".to_string(),
            archive_size_bytes: 1024,
            archive_sha256: "b".repeat(64),
            original_file_name: "DrAppDb.dump".to_string(),
            original_size_bytes: 2048,
            encrypted: false,
            header_encrypted: false,
            compression_level: 1,
            server_free_bytes: 100_000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: Some("postgres:127.0.0.1:5432:-:DrAppDb".to_string()),
            pg_globals_status: None,
            archive_codec: Some(db2worm_core::ArchiveCodec::SevenZip),
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
        };
        cat.record_backup(
            &cfg.storage.target_id,
            "DB2WORM/DrAppDb/FULL/DrAppDb_FULL.7z",
            &manifest,
        )
        .unwrap();

        let state = Arc::new(AppState::new(cfg, cat, cfg_path));
        let csrf = state.csrf_token.clone();
        let router = build_router(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let client = reqwest::Client::new();

        // 1. /api/wizard/disaster/plan reflects Wizard 3's overridden S3 storage in cli_command!
        let plan_resp: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "DrAppDb",
                "engine": "postgresql",
                "source_id": "postgres:127.0.0.1:5432:-:DrAppDb",
                "source_worm_subdir": "DB2WORM",
                "target_database": "DrAppDb_Recovered",
                "storage_type": "s3",
                "s3_endpoint": "https://dr-minio.example.internal:9000",
                "s3_region": "eu-central-1",
                "s3_bucket": "dr-worm-bucket"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(plan_resp["ok"], true, "plan response: {plan_resp}");
        let cli_cmd = plan_resp["cli_command"].as_str().unwrap_or("");
        assert!(
            cli_cmd.contains("--s3-endpoint 'https://dr-minio.example.internal:9000'")
                && cli_cmd.contains("--s3-region 'eu-central-1'")
                && cli_cmd.contains("--s3-bucket 'dr-worm-bucket'"),
            "CLI command must use Wizard 3 selected S3 storage, got: {cli_cmd}"
        );
        assert!(
            !cli_cmd.contains("saved_share"),
            "CLI command must not leak old saved SMB share: {cli_cmd}"
        );

        // 2. /api/wizard/disaster/execute rejects unsaved SMB target without one-time password (#92).
        let smb_blocked: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": "local-sql",
                "source_database": "DrAppDb",
                "target_database": "DrAppDb_Recovered",
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": r"\\10.99.0.5\other_share",
                "smb_username": "dr_ro"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(smb_blocked["ok"], false);
        assert!(
            smb_blocked["summary"]
                .as_str()
                .unwrap_or("")
                .contains("#92"),
            "expected #92 SMB guard rejection, got: {smb_blocked}"
        );

        // 3. /api/wizard/disaster/execute rejects unsaved S3 target without one-time keys (#92).
        let s3_blocked: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": "local-sql",
                "source_database": "DrAppDb",
                "target_database": "DrAppDb_Recovered",
                "storage_type": "s3",
                "network_profile": "offline_lan",
                "s3_endpoint": "https://dr-minio.example.internal:9000",
                "s3_bucket": "dr-worm-bucket"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(s3_blocked["ok"], false);
        assert!(
            s3_blocked["summary"].as_str().unwrap_or("").contains("#92"),
            "expected #92 S3 guard rejection, got: {s3_blocked}"
        );

        // 4. /api/wizard/disaster/execute rejects half-supplied S3 one-time credentials.
        let s3_half: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .header(header::ORIGIN, &base)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": "local-sql",
                "source_database": "DrAppDb",
                "target_database": "DrAppDb_Recovered",
                "storage_type": "s3",
                "network_profile": "offline_lan",
                "s3_endpoint": "https://dr-minio.example.internal:9000",
                "s3_bucket": "dr-worm-bucket",
                "s3_access_key_once": "ONLY_ACCESS_KEY"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(s3_half["ok"], false);
        assert!(
            s3_half["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Access Key and Secret Key"),
            "expected paired S3 credentials error, got: {s3_half}"
        );

        handle.abort();
    }
}
