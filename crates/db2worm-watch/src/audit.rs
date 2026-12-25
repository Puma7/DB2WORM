use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, Datelike, Duration, Timelike, Utc};
use db2worm_core::{
    BackupKind, BackupManifest, DatabaseEngine, MANIFEST_FILE_SUFFIX, OperationId,
    PART_FILE_SUFFIX, is_internal_storage_dir, sha256_file_with_cancel,
};
use db2worm_db_mssql::{BackupHeaderInfo, resolve_restore_chain};
use db2worm_db_postgres::{
    PgError, PgRestorePlan, extract_pg_pitr_chain_inputs, find_unanchored_pg_wal,
    resolve_pg_pitr_chain_with_segsize,
};
use db2worm_notify::{
    AlertDecision, AlertState, diff_max_age_minutes_in_window, plan_alert_transition,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

use crate::check_ages::{CheckAges, CheckableFile};

pub(crate) const MAX_SCAN_DEPTH: usize = 16;
pub(crate) const SKIPPED_NAS_DIRS: &[&str] = &["#snapshot", "@eaDir", "#recycle"];
/// Maximum `.manifest.json` size (4 MiB) to guard against OOM on corrupt/rogue files (#105).
pub(crate) const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum WatchError {
    #[error("Backup root directory '{0}' not found or unreadable")]
    RootNotFound(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Core error: {0}")]
    Core(#[from] db2worm_core::CoreError),

    #[error("Notification error: {0}")]
    Notify(#[from] db2worm_notify::NotifyError),

    #[error("Storage backend error: {0}")]
    Storage(#[from] db2worm_storage::StorageError),

    #[error("Watcher audit cancelled by shutdown signal")]
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    pub backup_root: PathBuf,
    pub state_dir: PathBuf,
    /// Optional required database specs: either `"db"` or `"db:mssql:full+diff+log"` / `"db:postgres:full"` (#10).
    pub required_databases: Vec<String>,
    /// Decommissioned databases (name or source ID) exempt from freshness checks unless required.
    pub retired_databases: Vec<String>,
    pub max_full_age_hours: i64,
    pub max_diff_age_minutes_day: i64,
    pub max_diff_age_minutes_night: i64,
    pub diff_daytime_start_hour_utc: u32,
    pub diff_daytime_end_hour_utc: u32,
    pub check_diffs: bool,
    pub max_log_age_minutes: i64,
    pub check_logs: bool,
    pub quota_bytes: u64,
    pub max_usage_percent: u8,
    pub min_server_free_bytes: u64,
    pub max_stuck_part_age_hours: i64,
    pub orphan_archive_grace_minutes: i64,
    pub require_worm_locked: bool,
    pub worm_lock_grace_minutes: i64,
    /// Shortest acceptable WORM lock in days, set here on the watcher and not by the backup server
    /// (`0` = no minimum). A value above 0 also enables the `require_worm_locked` checks.
    pub min_worm_lock_days: u32,
    pub verify_scrub_ttl_hours: i64,
    /// Longest time one audit spends on hashing archives (`None` = no limit). What is left over
    /// comes first in the next audit, so alerts, status file and ping never wait for a full scrub.
    pub scrub_time_limit: Option<std::time::Duration>,
    /// Longest time an archive or sidecar may go without a confirmed checksum check before the
    /// audit reports a problem (`0` = no limit).
    pub scrub_max_age_hours: i64,
    pub allow_empty_inventory: bool,
    pub reminder_hours: i64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            backup_root: PathBuf::from("/backups/DB2WORM"),
            state_dir: PathBuf::from("/state"),
            required_databases: Vec::new(),
            retired_databases: Vec::new(),
            max_full_age_hours: 26,
            max_diff_age_minutes_day: 360,
            max_diff_age_minutes_night: 660,
            diff_daytime_start_hour_utc: 5,
            diff_daytime_end_hour_utc: 21,
            check_diffs: false,
            max_log_age_minutes: 45,
            check_logs: false,
            quota_bytes: 0,
            max_usage_percent: 85,
            min_server_free_bytes: 50 * db2worm_core::GIB,
            max_stuck_part_age_hours: 24,
            orphan_archive_grace_minutes: 30,
            require_worm_locked: false,
            worm_lock_grace_minutes: 15,
            min_worm_lock_days: 0,
            verify_scrub_ttl_hours: 24,
            scrub_time_limit: None,
            scrub_max_age_hours: 72,
            allow_empty_inventory: false,
            reminder_hours: db2worm_notify::DEFAULT_REMINDER_HOURS,
        }
    }
}

impl WatchConfig {
    /// Whether the audit checks WORM locks at all.
    pub(crate) const fn checks_worm_locks(&self) -> bool {
        self.require_worm_locked || self.min_worm_lock_days > 0
    }

    /// When a lock that starts at `locked_from` may end at the earliest, if a minimum is set.
    pub(crate) fn min_worm_lock_until(&self, locked_from: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if self.min_worm_lock_days == 0 {
            return None;
        }
        locked_from.checked_add_signed(Duration::days(i64::from(self.min_worm_lock_days)))
    }

    /// Whether a file on the NAS must be locked now. With a minimum, the lock may end once both the
    /// minimum and the date in the manifest have passed. Without one, a file must stay locked for as
    /// long as it exists. `stored_at` is when the file system of the NAS created the manifest: the
    /// backup server writes the date in it and could move it in either direction.
    fn must_be_locked_on_nas(
        &self,
        manifest: &BackupManifest,
        stored_at: Option<DateTime<Utc>>,
        now_utc: DateTime<Utc>,
    ) -> bool {
        let created = manifest.created_at_utc;
        let stored = stored_at.unwrap_or(created);
        self.checks_worm_locks()
            && is_past_worm_grace(now_utc, created.min(stored), self.worm_lock_grace_minutes)
            && self
                .min_worm_lock_until(created.max(stored))
                .is_none_or(|min_until| {
                    now_utc < min_until.max(manifest.worm_lock_until_utc.unwrap_or(min_until))
                })
    }
}

pub(crate) fn is_past_worm_grace(
    now_utc: DateTime<Utc>,
    created_at_utc: DateTime<Utc>,
    grace_minutes: i64,
) -> bool {
    grace_minutes <= 0 || (now_utc - created_at_utc) > Duration::minutes(grace_minutes)
}

/// Creation time of a file, as recorded by the file system itself. `None` where it has none.
fn stored_at(meta: &std::fs::Metadata) -> Option<DateTime<Utc>> {
    let created: DateTime<Utc> = meta.created().ok()?.into();
    // Some file systems report 1970 or 1980 for "unknown".
    (created.year() > 2000).then_some(created)
}

/// Cached SHA-256 computation keyed by relative manifest path; stores the actual computed digest
/// AND inode `ctime_ns` so any change in expected manifest SHA-256 or Linux `chattr -i` immutability
/// unlock is caught immediately (#18, #123).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedArchiveDigest {
    archive_file_name: String,
    size_bytes: u64,
    mtime_ns: u128,
    #[serde(default)]
    ctime_ns: i128,
    computed_sha256: String,
    verified_at_epoch: i64,
    #[serde(default)]
    is_immutable: bool,
    /// Tracks whether `detect_linux_immutable_flag` actually ran for this cached `(mtime, ctime)`
    /// so enabling `require_worm_locked` later never reuses an unchecked `false` default.
    #[serde(default)]
    immutable_checked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct VerifiedCache {
    #[serde(default)]
    entries: HashMap<String, CachedArchiveDigest>,
    #[serde(default)]
    check_ages: CheckAges,
    /// Manifests found locked, with their `ctime`, which changes when the lock is removed.
    #[serde(default)]
    locked_manifests: HashMap<String, i128>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchAuditReport {
    pub operation_id: OperationId,
    pub checked_at_utc: DateTime<Utc>,
    pub manifests_total: usize,
    pub manifests_verified_now: usize,
    pub worm_readonly_archives: usize,
    /// Archives confirmed immutable via Linux inode flags (`FS_IMMUTABLE_FL`, #51).
    pub worm_immutable_archives: usize,
    /// Archives (`.7z`, `.zip`, `.lzl`, `.lzf`, `.lzr`, raw) without a matching `.manifest.json` past the grace window (#71).
    pub orphaned_archives: usize,
    /// Manifests whose optional LZLab parity sidecar (`.lzf`/`.lzr`) is missing or corrupt while the archive itself may remain intact.
    #[serde(default)]
    pub degraded_sidecars: usize,
    /// Archives and sidecars whose checksum check is due but was left for the next audit.
    #[serde(default)]
    pub scrub_pending: usize,
    /// Archives and sidecars without a confirmed check for longer than
    /// [`WatchConfig::scrub_max_age_hours`].
    #[serde(default)]
    pub scrub_overdue: usize,
    /// Oldest last check of all archives and sidecars. One that was never checked counts from when
    /// the watcher first saw it.
    #[serde(default)]
    pub oldest_check_at_utc: Option<DateTime<Utc>>,
    /// The contents are not checked at all (`--s3-skip-scrub`).
    #[serde(default)]
    pub contents_not_checked: bool,
    pub total_used_bytes: u64,
    pub active_checks: Vec<String>,
    pub problems: Vec<String>,
    pub healthy: bool,
    pub alert_decision: String,
}

/// Planned audit output separating alert computation from `AlertState` persistence so callers
/// persist state ONLY after notification delivery succeeds (#34).
#[derive(Debug, Clone)]
pub struct PlannedWatchAudit {
    pub report: WatchAuditReport,
    pub alert_state_path: PathBuf,
    pub next_alert_state: AlertState,
    pub decision: AlertDecision,
}

#[derive(Debug, Clone)]
pub(crate) struct AuditedBucket {
    pub(crate) display_name: String,
    pub(crate) database_name: String,
    pub(crate) engine: DatabaseEngine,
    pub(crate) source_id: Option<String>,
    pub(crate) manifests: Vec<BackupManifest>,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AuditCounters {
    pub(crate) manifests_total: usize,
    pub(crate) manifests_verified_now: usize,
    pub(crate) worm_readonly_archives: usize,
    pub(crate) worm_immutable_archives: usize,
    pub(crate) orphaned_archives: usize,
    pub(crate) degraded_sidecars: usize,
    pub(crate) scrub_pending: usize,
    pub(crate) scrub_overdue: usize,
    pub(crate) oldest_check_at_utc: Option<DateTime<Utc>>,
    pub(crate) contents_not_checked: bool,
    pub(crate) total_used_bytes: u64,
}

/// How often the checksum cache is saved during a long scrub.
const SCRUB_CACHE_SAVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Time spent on hashing in one audit, compared with [`WatchConfig::scrub_time_limit`].
pub(crate) struct ScrubBudget {
    limit: Option<std::time::Duration>,
    spent: std::time::Duration,
    last_save: std::time::Instant,
}

impl ScrubBudget {
    pub(crate) fn new(cfg: &WatchConfig) -> Self {
        Self {
            limit: cfg.scrub_time_limit,
            spent: std::time::Duration::ZERO,
            last_save: std::time::Instant::now(),
        }
    }

    /// `false`: leave this file for the next audit.
    pub(crate) fn allows_next(&self) -> bool {
        self.limit.is_none_or(|limit| self.spent < limit)
    }

    /// Counts one hashed file. `true`: save the cache now, so that an interruption loses little.
    pub(crate) fn hashed(&mut self, started: std::time::Instant) -> bool {
        self.spent += started.elapsed();
        let save = self.last_save.elapsed() >= SCRUB_CACHE_SAVE_INTERVAL;
        if save {
            self.last_save = std::time::Instant::now();
        }
        save
    }
}

/// Clocks differ a little; a backup dated later than this comes from a wrong clock.
const MAX_CLOCK_SKEW_MINUTES: i64 = 60;

fn is_future_dated(manifest: &BackupManifest, now_utc: DateTime<Utc>) -> bool {
    manifest.created_at_utc - now_utc > Duration::minutes(MAX_CLOCK_SKEW_MINUTES)
}

/// Newest future-dated backup of a database while its clock still looks wrong. Locked backups keep
/// their wrong date, so a newer backup with a correct date ends the report.
fn unresolved_future_date(
    manifests: &[BackupManifest],
    now_utc: DateTime<Utc>,
    max_full_age_hours: i64,
) -> Option<DateTime<Utc>> {
    let (future, normal): (Vec<_>, Vec<_>) =
        manifests.iter().partition(|m| is_future_dated(m, now_utc));
    let newest = future.iter().map(|m| m.created_at_utc).max()?;
    let last_lsn = |list: &[&BackupManifest]| {
        list.iter()
            .filter_map(|m| m.mssql_lsn.as_ref()?.last_lsn.parse::<u128>().ok())
            .max()
    };
    let clock_corrected = match (last_lsn(&future), last_lsn(&normal)) {
        (Some(wrong), Some(correct)) => correct > wrong,
        _ => normal.iter().any(|m| {
            m.backup_kind == BackupKind::Full
                && now_utc - m.created_at_utc <= Duration::hours(max_full_age_hours)
        }),
    };
    (!clock_corrected).then_some(newest)
}

pub(crate) fn manifest_bucket_key(manifest: &BackupManifest) -> (String, String) {
    // Scope buckets by engine and respect engine case rules so MS SQL mixed-case merges while
    // PostgreSQL `AppDB` vs `appdb` stay strictly distinct (#65, #123).
    let engine_tag = match manifest.engine {
        DatabaseEngine::MsSql => "mssql",
        DatabaseEngine::PostgreSql => "postgres",
        DatabaseEngine::Files => "files",
    };
    if let Some(sid) = manifest
        .source_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        (
            format!(
                "{engine_tag}:{}",
                db2worm_core::source_id_key(manifest.engine, sid)
            ),
            format!("{} ({sid})", manifest.database_name),
        )
    } else {
        (
            format!(
                "{engine_tag}:{}",
                db2worm_core::db_name_key(manifest.engine, &manifest.database_name)
            ),
            manifest.database_name.clone(),
        )
    }
}

fn manifest_server_key(manifest: &BackupManifest) -> String {
    if let Some(sid) = manifest
        .source_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Some((server_part, _db_part)) = sid.rsplit_once(':')
    {
        return server_part.to_ascii_lowercase();
    }
    "default".to_string()
}

fn is_tier_spec_token(token: &str) -> bool {
    !token.is_empty()
        && token.split('+').all(|part| {
            let p = part.trim();
            p.eq_ignore_ascii_case("full")
                || p.eq_ignore_ascii_case("diff")
                || p.eq_ignore_ascii_case("log")
        })
}

fn parse_engine_token(token: &str) -> Option<DatabaseEngine> {
    if token.eq_ignore_ascii_case("mssql") {
        Some(DatabaseEngine::MsSql)
    } else if token.eq_ignore_ascii_case("postgres") || token.eq_ignore_ascii_case("postgresql") {
        Some(DatabaseEngine::PostgreSql)
    } else if token.eq_ignore_ascii_case("files") {
        Some(DatabaseEngine::Files)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
struct DbExpectation {
    name: String,
    engine_override: Option<DatabaseEngine>,
    expect_diff: Option<bool>,
    expect_log: Option<bool>,
}

/// Parses required database specs while preserving colon-delimited `source_id` strings
/// (e.g. `mssql:srv-a:1433:-:eazybusiness`, `mssql:srv-a:1433:-:eazybusiness:mssql:full+diff`,
/// `cache_db:mssql:full+diff`, or plain `eazybusiness`, #123).
fn looks_like_source_id(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    // `files:<server>:<job>`
    if parts.len() == 3 && parts[0].eq_ignore_ascii_case("files") {
        return !parts[1].trim().is_empty() && !parts[2].trim().is_empty();
    }
    parts.len() == 5
        && parse_engine_token(parts[0]).is_some()
        && (parts[2] == "-" || parts[2].parse::<u16>().is_ok())
        && !parts[4].trim().is_empty()
}

fn parse_db_expectation(raw: &str) -> DbExpectation {
    let mut remainder = raw.trim();
    let mut expect_diff = None;
    let mut expect_log = None;
    let mut engine_override = None;

    if !looks_like_source_id(remainder)
        && let Some((left, last)) = remainder.rsplit_once(':')
        && !left.trim().is_empty()
        && is_tier_spec_token(last.trim())
    {
        let lower = last.trim().to_ascii_lowercase();
        expect_diff = Some(lower.contains("diff"));
        expect_log = Some(lower.contains("log"));
        remainder = left.trim();
    }

    if !looks_like_source_id(remainder)
        && let Some((left, last)) = remainder.rsplit_once(':')
        && !left.trim().is_empty()
        && let Some(eng) = parse_engine_token(last.trim())
    {
        engine_override = Some(eng);
        remainder = left.trim();
    }

    DbExpectation {
        name: remainder.to_string(),
        engine_override,
        expect_diff,
        expect_log,
    }
}

fn relative_key(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn metadata_ctime_ns(meta: &std::fs::Metadata) -> i128 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        i128::from(meta.ctime())
            .saturating_mul(1_000_000_000)
            .saturating_add(i128::from(meta.ctime_nsec()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

pub(crate) fn is_backup_archive_filename(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "7z" | "zip"
                    | "tar"
                    | "bak"
                    | "trn"
                    | "dump"
                    | "lzl"
                    | "lzf"
                    | "lzr"
                    | "wal"
                    | "history"
                    | "backup"
            )
        })
}

pub(crate) fn build_active_checks(cfg: &WatchConfig, checks_contents: bool) -> Vec<String> {
    let mut active_checks = vec![
        format!("full_max_age={}h", cfg.max_full_age_hours),
        format!("orphan_grace={}m", cfg.orphan_archive_grace_minutes),
    ];
    if cfg.check_diffs {
        active_checks.push(format!(
            "diff_max_age={}m_day/{}m_night",
            cfg.max_diff_age_minutes_day, cfg.max_diff_age_minutes_night
        ));
    }
    if cfg.check_logs {
        active_checks.push(format!("log_max_age={}m", cfg.max_log_age_minutes));
    }
    if cfg.checks_worm_locks() {
        active_checks.push(format!(
            "require_worm_locked(grace={}m)",
            cfg.worm_lock_grace_minutes
        ));
    }
    if cfg.min_worm_lock_days > 0 {
        active_checks.push(format!("min_worm_lock={}d", cfg.min_worm_lock_days));
    }
    if checks_contents && cfg.scrub_max_age_hours > 0 {
        active_checks.push(format!("scrub_max_age={}h", cfg.scrub_max_age_hours));
    }
    if cfg.quota_bytes > 0 {
        active_checks.push(format!(
            "quota={}GB({}%)",
            cfg.quota_bytes / db2worm_core::GIB,
            cfg.max_usage_percent
        ));
    }
    active_checks
}

/// Independent NAS-side audit that returns the report plus pending `AlertState` without committing
/// alert state before notification dispatch (#34).
pub fn run_nas_audit_planned(
    cfg: &WatchConfig,
    now_utc: DateTime<Utc>,
) -> Result<PlannedWatchAudit, WatchError> {
    run_nas_audit_planned_with_cancel(cfg, now_utc, None)
}

/// Same as `run_nas_audit_planned`, checking an optional cooperative cancellation flag during
/// long SHA-256 scrub loops so `SIGTERM` / `SIGINT` stops cleanly without waiting for TB scrubs (#123).
pub fn run_nas_audit_planned_with_cancel(
    cfg: &WatchConfig,
    now_utc: DateTime<Utc>,
    cancel: Option<&AtomicBool>,
) -> Result<PlannedWatchAudit, WatchError> {
    let op_id = OperationId::new();
    if !cfg.backup_root.is_dir() {
        return Err(WatchError::RootNotFound(
            cfg.backup_root.display().to_string(),
        ));
    }
    std::fs::create_dir_all(&cfg.state_dir)?;

    let cache_path = cfg.state_dir.join("verified_cache.json");
    let mut cache: VerifiedCache = if cache_path.is_file() {
        serde_json::from_str(&std::fs::read_to_string(&cache_path)?).unwrap_or_default()
    } else {
        VerifiedCache::default()
    };

    let active_checks = build_active_checks(cfg, true);

    let mut problems = Vec::new();
    let mut manifests_total = 0usize;
    let mut manifests_verified_now = 0usize;
    let mut worm_readonly_archives = 0usize;
    let mut worm_immutable_archives = 0usize;
    let mut orphaned_archives = 0usize;
    let mut degraded_sidecars = 0usize;
    let mut total_used_bytes = 0u64;
    let mut seen_manifest_keys = HashSet::new();
    let mut manifest_referenced_archives: HashSet<PathBuf> = HashSet::new();
    let mut discovered_archives: Vec<(PathBuf, DateTime<Utc>)> = Vec::new();
    let mut by_db: BTreeMap<String, AuditedBucket> = BTreeMap::new();
    let mut scrub_pending = 0usize;
    let mut checkable_files: Vec<CheckableFile> = Vec::new();
    let mut scrub_budget = ScrubBudget::new(cfg);
    let mut cache_dirty = false;

    let mut files = Vec::new();
    collect_files_recursive(&cfg.backup_root, 0, &mut files)?;
    // Never checked first, then the oldest check, so that a time limit reaches every archive.
    files.sort_by_cached_key(|path| {
        let key = relative_key(&cfg.backup_root, path);
        let checked = cache
            .entries
            .get(&key)
            .filter(|_| !cache.check_ages.is_waiting(&format!("{key}::sidecar")))
            .map(|e| e.verified_at_epoch);
        (checked, key)
    });

    let scrub_ttl_secs = cfg.verify_scrub_ttl_hours.saturating_mul(3600);
    let now_epoch = now_utc.timestamp();

    for path in &files {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            if cache_dirty && let Ok(json) = serde_json::to_string(&cache) {
                let _ = write_file_atomic(&cache_path, &json);
            }
            return Err(WatchError::Cancelled);
        }
        // Gracefully skip files removed concurrently during atomic `.part` -> final renames (#51).
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WatchError::Io(err)),
        };
        total_used_bytes = total_used_bytes.saturating_add(meta.len());

        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();

        // Flag stuck `.part` files older than threshold.
        if name.ends_with(PART_FILE_SUFFIX)
            && let Ok(modified) = meta.modified()
        {
            let mod_utc: DateTime<Utc> = modified.into();
            if now_utc - mod_utc > Duration::hours(cfg.max_stuck_part_age_hours) {
                problems.push(format!(
                    "Stuck partial upload found on NAS (> {}h old): '{}'",
                    cfg.max_stuck_part_age_hours, name
                ));
            }
            continue;
        }

        if is_backup_archive_filename(name) {
            let mod_utc: DateTime<Utc> = meta
                .modified()
                .map(DateTime::<Utc>::from)
                .unwrap_or(now_utc);
            discovered_archives.push((path.clone(), mod_utc));
            continue;
        }

        if !name.ends_with(MANIFEST_FILE_SUFFIX) {
            continue;
        }

        manifests_total += 1;
        let rel_key = relative_key(&cfg.backup_root, path);
        seen_manifest_keys.insert(rel_key.clone());

        if meta.len() > MAX_MANIFEST_BYTES {
            problems.push(format!(
                "Manifest '{rel_key}' exceeds {} MiB safety limit ({} B)",
                MAX_MANIFEST_BYTES / (1024 * 1024),
                meta.len()
            ));
            continue;
        }

        let raw_bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(WatchError::Io(err)),
        };
        let raw_json = match String::from_utf8(raw_bytes) {
            Ok(s) => s,
            Err(err) => {
                problems.push(format!("Invalid UTF-8 manifest '{rel_key}': {err}"));
                continue;
            }
        };
        let manifest = match BackupManifest::from_json(&raw_json) {
            Ok(m) => m,
            Err(err) => {
                problems.push(format!("Invalid manifest '{rel_key}': {err}"));
                continue;
            }
        };
        if manifest.manifest_file_name() != name {
            problems.push(format!(
                "Manifest filename mismatch for '{rel_key}': expected '{}'",
                manifest.manifest_file_name()
            ));
            continue;
        }

        let archive_path = path
            .parent()
            .unwrap_or(&cfg.backup_root)
            .join(&manifest.archive_file_name);
        manifest_referenced_archives.insert(archive_path.clone());
        // Register paired LZLab recovery sidecar BEFORE missing-archive early `continue` so a
        // missing archive never generates a false-positive "Orphaned archive without manifest"
        // alert for its legitimate `.lzf`/`.lzr` sidecar.
        if let Some(sc) = manifest.recovery_sidecar.as_ref() {
            let sidecar_path = path
                .parent()
                .unwrap_or(&cfg.backup_root)
                .join(&sc.file_name);
            manifest_referenced_archives.insert(sidecar_path);
        }

        let must_be_locked = cfg.must_be_locked_on_nas(&manifest, stored_at(&meta), now_utc);
        if must_be_locked {
            // The manifest holds the checksum and the end of the lock, so it needs the lock as well.
            let ctime_ns = metadata_ctime_ns(&meta);
            let is_known = cache.locked_manifests.get(&rel_key) == Some(&ctime_ns);
            let is_locked = if cfg!(unix) {
                is_known || detect_linux_immutable_flag(path)
            } else {
                meta.permissions().readonly()
            };
            if !is_locked {
                problems.push(format!(
                    "Manifest '{}' is NOT WORM-locked after {} min grace period",
                    manifest.manifest_file_name(),
                    cfg.worm_lock_grace_minutes
                ));
            } else if cfg!(unix) && !is_known {
                cache.locked_manifests.insert(rel_key.clone(), ctime_ns);
                cache_dirty = true;
            }
        }

        // A link could lead to any locked file outside the backups, so it does not count as one.
        let arch_meta = match std::fs::symlink_metadata(&archive_path) {
            Ok(m) if m.is_file() => m,
            _ => {
                problems.push(format!(
                    "Missing backup archive for manifest '{rel_key}': '{}'",
                    manifest.archive_file_name
                ));
                if cache.entries.remove(&rel_key).is_some() {
                    cache_dirty = true;
                }
                // Exclude missing-archive manifests from `by_db` so they never mask stale intact
                // FULL backups or broken LSN chains during bucket evaluation (#33).
                continue;
            }
        };

        let is_readonly = arch_meta.permissions().readonly();
        if is_readonly {
            worm_readonly_archives += 1;
        }
        let mtime_ns = arch_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        let ctime_ns = metadata_ctime_ns(&arch_meta);

        // Include `ctime_ns` in cache validation so Linux `chattr -i` unlocks invalidate cached
        // immutability immediately, and honor `verify_scrub_ttl_hours = 0` + backward clock skew (#123).
        let cached_entry = cache.entries.get(&rel_key).filter(|entry| {
            entry.archive_file_name == manifest.archive_file_name
                && entry.size_bytes == arch_meta.len()
                && entry.mtime_ns == mtime_ns
                && entry.ctime_ns == ctime_ns
        });
        let still_fresh = cached_entry.is_some_and(|entry| {
            scrub_ttl_secs > 0
                && now_epoch >= entry.verified_at_epoch
                && (now_epoch - entry.verified_at_epoch) < scrub_ttl_secs
        });
        let scrub_now = !still_fresh && scrub_budget.allows_next();
        // Reuse cached immutability ONLY when `lsattr` was actually checked for this `(mtime, ctime)`
        // (`chattr +i/-i` always bumps `ctime`), avoiding both `lsattr` fork storms and stale `false`
        // results when `require_worm_locked` is enabled after an earlier disabled audit.
        let (is_immutable, cache_is_immutable, cache_immutable_checked) =
            if !cfg.checks_worm_locks() {
                if still_fresh && let Some(entry) = cached_entry {
                    (false, entry.is_immutable, entry.immutable_checked)
                } else {
                    (false, false, false)
                }
            } else if still_fresh
                && let Some(entry) = cached_entry
                && entry.immutable_checked
            {
                (entry.is_immutable, entry.is_immutable, true)
            } else {
                let detected = detect_linux_immutable_flag(&archive_path);
                (detected, detected, true)
            };
        if is_immutable {
            worm_immutable_archives += 1;
        }
        // On Linux/Unix, POSIX `chmod 444` (`readonly()`) does NOT prove WORM immutability because
        // an attacker/owner can `chmod +w` or unlink; require the kernel `chattr +i` flag (#21).
        let is_worm_locked = if cfg!(unix) {
            is_immutable
        } else {
            is_immutable || is_readonly
        };
        if must_be_locked && !is_worm_locked {
            problems.push(format!(
                "Archive '{}' is NOT WORM-locked after {} min grace period",
                manifest.archive_file_name, cfg.worm_lock_grace_minutes
            ));
        }

        // Compare cached computed digest against current manifest expected SHA-256 EVERY run (#18)!
        // Extract the owned digest BEFORE any mutable cache invalidation below so borrows stay disjoint.
        let cached_digest = if !scrub_now && arch_meta.len() == manifest.archive_size_bytes {
            cached_entry.map(|entry| entry.computed_sha256.clone())
        } else {
            None
        };

        let mut archive_corrupt_reason: Option<String> = None;
        if arch_meta.len() != manifest.archive_size_bytes {
            archive_corrupt_reason = Some(format!(
                "Archive size mismatch (SHA-256 checksum MISMATCH) on NAS for '{}' (expected {} B, got {} B)",
                manifest.archive_file_name,
                manifest.archive_size_bytes,
                arch_meta.len()
            ));
            if cache.entries.remove(&rel_key).is_some() {
                cache_dirty = true;
            }
        }

        let actual_sha = if archive_corrupt_reason.is_some() {
            None
        } else if let Some(sha) = cached_digest {
            if let Some(entry) = cache.entries.get_mut(&rel_key)
                && (entry.is_immutable != cache_is_immutable
                    || entry.immutable_checked != cache_immutable_checked)
            {
                entry.is_immutable = cache_is_immutable;
                entry.immutable_checked = cache_immutable_checked;
                cache_dirty = true;
            }
            scrub_pending += usize::from(!still_fresh);
            Some(sha)
        } else if !scrub_now {
            // New or changed: without a cache entry it comes first in the next audit.
            scrub_pending += 1;
            if let Some(old) = cache.entries.remove(&rel_key) {
                cache
                    .check_ages
                    .invalidated(&rel_key, old.verified_at_epoch);
                cache_dirty = true;
            }
            None
        } else {
            let started = std::time::Instant::now();
            match sha256_file_with_cancel(&archive_path, cancel) {
                Ok(Some((sha, _))) => {
                    manifests_verified_now += 1;
                    cache.entries.insert(
                        rel_key.clone(),
                        CachedArchiveDigest {
                            archive_file_name: manifest.archive_file_name.clone(),
                            size_bytes: arch_meta.len(),
                            mtime_ns,
                            ctime_ns,
                            computed_sha256: sha.clone(),
                            verified_at_epoch: now_epoch,
                            is_immutable: cache_is_immutable,
                            immutable_checked: cache_immutable_checked,
                        },
                    );
                    cache_dirty = true;
                    if scrub_budget.hashed(started) {
                        write_file_atomic(&cache_path, &serde_json::to_string(&cache)?)?;
                    }
                    Some(sha)
                }
                Ok(None) => {
                    if cache_dirty && let Ok(json) = serde_json::to_string(&cache) {
                        let _ = write_file_atomic(&cache_path, &json);
                    }
                    return Err(WatchError::Cancelled);
                }
                Err(err) => {
                    problems.push(format!(
                        "Failed to read '{}' for checksum verification: {err}",
                        manifest.archive_file_name
                    ));
                    continue;
                }
            }
        };

        if archive_corrupt_reason.is_none() {
            checkable_files.push(CheckableFile {
                key: rel_key.clone(),
                file_name: manifest.archive_file_name.clone(),
            });
        }
        if let Some(ref actual_sha) = actual_sha
            && !actual_sha.eq_ignore_ascii_case(&manifest.archive_sha256)
        {
            archive_corrupt_reason = Some(format!(
                "SHA-256 checksum MISMATCH on NAS for '{}'",
                manifest.archive_file_name
            ));
        }

        // Verify optional V2 LZLab parity sidecar (`.lzf` / `.lzr`) — including WORM lock status
        // when `require_worm_locked` is enabled — without masking intact archive availability.
        // Deduplicate `degraded_sidecars` so each manifest increments it at most once.
        let mut intact_sidecar_hint: Option<String> = None;
        if let Some(sc) = manifest.recovery_sidecar.as_ref() {
            let sidecar_path = path
                .parent()
                .unwrap_or(&cfg.backup_root)
                .join(&sc.file_name);
            let sidecar_cache_key = format!("{rel_key}::sidecar");
            seen_manifest_keys.insert(sidecar_cache_key.clone());
            let mut sidecar_degraded = false;

            match std::fs::symlink_metadata(&sidecar_path) {
                Ok(sc_meta) if sc_meta.is_file() => {
                    let sc_mtime_ns = sc_meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map_or(0, |d| d.as_nanos());
                    let sc_ctime_ns = metadata_ctime_ns(&sc_meta);
                    let sc_cached_entry = cache.entries.get(&sidecar_cache_key).filter(|entry| {
                        entry.archive_file_name == sc.file_name
                            && entry.size_bytes == sc_meta.len()
                            && entry.mtime_ns == sc_mtime_ns
                            && entry.ctime_ns == sc_ctime_ns
                    });
                    let sc_still_fresh = sc_cached_entry.is_some_and(|entry| {
                        scrub_ttl_secs > 0
                            && now_epoch >= entry.verified_at_epoch
                            && (now_epoch - entry.verified_at_epoch) < scrub_ttl_secs
                    });
                    let (sc_is_immutable, sc_cache_immutable, sc_cache_immutable_checked) =
                        if !cfg.checks_worm_locks() {
                            if sc_still_fresh && let Some(entry) = sc_cached_entry {
                                (false, entry.is_immutable, entry.immutable_checked)
                            } else {
                                (false, false, false)
                            }
                        } else if sc_still_fresh
                            && let Some(entry) = sc_cached_entry
                            && entry.immutable_checked
                        {
                            (entry.is_immutable, entry.is_immutable, true)
                        } else {
                            let detected = detect_linux_immutable_flag(&sidecar_path);
                            (detected, detected, true)
                        };
                    let sc_worm_locked = if cfg!(unix) {
                        sc_is_immutable
                    } else {
                        sc_is_immutable || sc_meta.permissions().readonly()
                    };
                    if must_be_locked && !sc_worm_locked {
                        sidecar_degraded = true;
                        problems.push(format!(
                            "Degraded parity protection for '{}': recovery sidecar '{}' is NOT WORM-locked after {} min grace period",
                            manifest.archive_file_name, sc.file_name, cfg.worm_lock_grace_minutes
                        ));
                    }

                    if sc_meta.len() != sc.size_bytes {
                        sidecar_degraded = true;
                        problems.push(format!(
                            "Degraded parity protection for '{}': recovery sidecar '{}' size mismatch (expected {} B, got {} B)",
                            manifest.archive_file_name,
                            sc.file_name,
                            sc.size_bytes,
                            sc_meta.len()
                        ));
                        if cache.entries.remove(&sidecar_cache_key).is_some() {
                            cache_dirty = true;
                        }
                    } else {
                        checkable_files.push(CheckableFile {
                            key: sidecar_cache_key.clone(),
                            file_name: sc.file_name.clone(),
                        });
                        // Checked together with its archive, so that it cannot fall behind.
                        let sc_scrub_now =
                            !sc_still_fresh && (scrub_now || scrub_budget.allows_next());
                        let sc_sha_opt = if !sc_scrub_now && let Some(entry) = sc_cached_entry {
                            scrub_pending += usize::from(!sc_still_fresh);
                            let sha = entry.computed_sha256.clone();
                            if let Some(entry_mut) = cache.entries.get_mut(&sidecar_cache_key)
                                && (entry_mut.is_immutable != sc_cache_immutable
                                    || entry_mut.immutable_checked != sc_cache_immutable_checked)
                            {
                                entry_mut.is_immutable = sc_cache_immutable;
                                entry_mut.immutable_checked = sc_cache_immutable_checked;
                                cache_dirty = true;
                            }
                            Some(sha)
                        } else if !sc_scrub_now {
                            scrub_pending += 1;
                            if let Some(old) = cache.entries.remove(&sidecar_cache_key) {
                                cache
                                    .check_ages
                                    .invalidated(&sidecar_cache_key, old.verified_at_epoch);
                                cache_dirty = true;
                            }
                            None
                        } else {
                            let started = std::time::Instant::now();
                            match sha256_file_with_cancel(&sidecar_path, cancel) {
                                Ok(Some((sha, _))) => {
                                    cache.entries.insert(
                                        sidecar_cache_key,
                                        CachedArchiveDigest {
                                            archive_file_name: sc.file_name.clone(),
                                            size_bytes: sc_meta.len(),
                                            mtime_ns: sc_mtime_ns,
                                            ctime_ns: sc_ctime_ns,
                                            computed_sha256: sha.clone(),
                                            verified_at_epoch: now_epoch,
                                            is_immutable: sc_cache_immutable,
                                            immutable_checked: sc_cache_immutable_checked,
                                        },
                                    );
                                    cache_dirty = true;
                                    if scrub_budget.hashed(started) {
                                        write_file_atomic(
                                            &cache_path,
                                            &serde_json::to_string(&cache)?,
                                        )?;
                                    }
                                    Some(sha)
                                }
                                Ok(None) => {
                                    if cache_dirty && let Ok(json) = serde_json::to_string(&cache) {
                                        let _ = write_file_atomic(&cache_path, &json);
                                    }
                                    return Err(WatchError::Cancelled);
                                }
                                Err(err) => {
                                    sidecar_degraded = true;
                                    problems.push(format!(
                                        "Degraded parity protection for '{}': failed to read recovery sidecar '{}': {err}",
                                        manifest.archive_file_name, sc.file_name
                                    ));
                                    None
                                }
                            }
                        };
                        if let Some(actual_sc_sha) = sc_sha_opt {
                            if !actual_sc_sha.eq_ignore_ascii_case(&sc.sha256) {
                                sidecar_degraded = true;
                                problems.push(format!(
                                    "Degraded parity protection for '{}': recovery sidecar '{}' SHA-256 mismatch",
                                    manifest.archive_file_name, sc.file_name
                                ));
                            } else {
                                intact_sidecar_hint = Some(format!(
                                    "intact LZLab recovery sidecar '{}' (K={}) available for `db2worm-restore repair`",
                                    sc.file_name, sc.parity_k
                                ));
                            }
                        }
                    }
                }
                _ => {
                    sidecar_degraded = true;
                    problems.push(format!(
                        "Degraded parity protection for '{}': recovery sidecar '{}' is missing on NAS",
                        manifest.archive_file_name, sc.file_name
                    ));
                    if cache.entries.remove(&sidecar_cache_key).is_some() {
                        cache_dirty = true;
                    }
                }
            }
            if sidecar_degraded {
                degraded_sidecars += 1;
            }
        }

        if let Some(corrupt_msg) = archive_corrupt_reason {
            if let Some(hint) = intact_sidecar_hint {
                problems.push(format!("{corrupt_msg} — {hint}"));
            } else {
                problems.push(corrupt_msg);
            }
            // Exclude corrupted or truncated archives from `by_db` so they never mask stale intact
            // FULL anchors or broken LSN chains during bucket evaluation.
            continue;
        }

        let (bucket_key, display_name) = manifest_bucket_key(&manifest);
        let engine = manifest.engine;
        by_db
            .entry(bucket_key)
            .or_insert_with(|| AuditedBucket {
                display_name,
                database_name: manifest.database_name.clone(),
                engine,
                source_id: manifest.source_id.clone(),
                manifests: Vec::new(),
            })
            .manifests
            .push(manifest);
    }

    // Report orphaned `.7z` archives without a sibling `.manifest.json` past the grace period (#71).
    for (arch_path, mod_utc) in &discovered_archives {
        if !manifest_referenced_archives.contains(arch_path)
            && now_utc - *mod_utc > Duration::minutes(cfg.orphan_archive_grace_minutes)
        {
            orphaned_archives += 1;
            let rel = relative_key(&cfg.backup_root, arch_path);
            problems.push(format!(
                "Orphaned archive without manifest (> {} min old): '{}'",
                cfg.orphan_archive_grace_minutes, rel
            ));
        }
    }

    // Prune deleted manifests from local verification cache and persist atomically ONLY when modified (#123).
    let before_retain = cache.entries.len();
    cache.entries.retain(|k, _| seen_manifest_keys.contains(k));
    cache
        .locked_manifests
        .retain(|k, _| seen_manifest_keys.contains(k));
    if cache.entries.len() != before_retain {
        cache_dirty = true;
    }
    let mut check_ages = cache.check_ages.clone();
    let ages = check_ages.summarize(
        cfg,
        op_id,
        now_epoch,
        &checkable_files,
        &seen_manifest_keys,
        |key| cache.entries.get(key).map(|e| e.verified_at_epoch),
    );
    problems.extend(ages.problem);
    if check_ages != cache.check_ages {
        cache.check_ages = check_ages;
        cache_dirty = true;
    }
    if cache_dirty {
        write_file_atomic(&cache_path, &serde_json::to_string(&cache)?)?;
    }

    evaluate_inventory_and_plan(
        cfg,
        op_id,
        now_utc,
        "NAS",
        "No backup manifests found under backup root (empty mount or wrong subdirectory)",
        AuditCounters {
            manifests_total,
            manifests_verified_now,
            worm_readonly_archives,
            worm_immutable_archives,
            orphaned_archives,
            degraded_sidecars,
            scrub_pending,
            scrub_overdue: ages.overdue,
            oldest_check_at_utc: ages.oldest_check_at_utc,
            contents_not_checked: false,
            total_used_bytes,
        },
        active_checks,
        problems,
        &by_db,
    )
}

/// Matches a bucket by database name or by its exact source ID.
fn bucket_matches(bucket: &AuditedBucket, name: &str) -> bool {
    db2worm_core::db_names_match(bucket.engine, &bucket.database_name, name)
        || bucket.source_id.as_deref().is_some_and(|sid| {
            db2worm_core::source_id_key(bucket.engine, sid)
                == db2worm_core::source_id_key(bucket.engine, name)
        })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_inventory_and_plan(
    cfg: &WatchConfig,
    op_id: OperationId,
    now_utc: DateTime<Utc>,
    target_label: &str,
    empty_inventory_msg: &str,
    counters: AuditCounters,
    active_checks: Vec<String>,
    mut problems: Vec<String>,
    by_db: &BTreeMap<String, AuditedBucket>,
) -> Result<PlannedWatchAudit, WatchError> {
    // Empty inventory MUST NOT report healthy unless explicitly opted in (#10)!
    if counters.manifests_total == 0 && !cfg.allow_empty_inventory {
        problems.push(empty_inventory_msg.to_string());
    }

    // Build audited DB targets: required specs (case-insensitive, #103) or all discovered buckets (#10, #103).
    let audit_targets: Vec<(String, Option<&AuditedBucket>, DbExpectation)> =
        if !cfg.required_databases.is_empty() {
            let mut targets = Vec::new();
            for raw in cfg
                .required_databases
                .iter()
                .filter(|s| !s.trim().is_empty())
            {
                let exp = parse_db_expectation(raw);
                let matched: Vec<&AuditedBucket> = by_db
                    .values()
                    .filter(|b| {
                        bucket_matches(b, &exp.name)
                            && exp.engine_override.is_none_or(|eng| b.engine == eng)
                    })
                    .collect();
                if matched.is_empty() {
                    targets.push((exp.name.clone(), None, exp));
                } else {
                    for bucket in matched {
                        targets.push((bucket.display_name.clone(), Some(bucket), exp.clone()));
                    }
                }
            }
            targets
        } else {
            by_db
                .values()
                .map(|bucket| {
                    let exp = DbExpectation {
                        name: bucket.display_name.clone(),
                        engine_override: None,
                        expect_diff: None,
                        expect_log: None,
                    };
                    (bucket.display_name.clone(), Some(bucket), exp)
                })
                .collect()
        };

    // An explicit requirement wins over the list of retired databases.
    let is_retired = |bucket: &AuditedBucket| {
        let required = !cfg.required_databases.is_empty()
            && audit_targets
                .iter()
                .any(|(_, target, _)| target.is_some_and(|t| std::ptr::eq(t, bucket)));
        !required
            && cfg
                .retired_databases
                .iter()
                .any(|name| bucket_matches(bucket, name.trim()))
    };

    for (db, bucket_opt, exp) in &audit_targets {
        let Some(bucket) = bucket_opt else {
            problems.push(format!(
                "Database '{db}': no backup manifests found on {target_label}"
            ));
            continue;
        };
        let db_manifests = &bucket.manifests;
        // A retired database gets no new backups, but the existing ones must stay restorable. So
        // only the age limits are skipped below, never the chain checks.
        // Each file backup job has its own schedule, unknown here. So its age counts only if the job
        // is listed as required.
        let retired = is_retired(bucket)
            || (cfg.required_databases.is_empty() && bucket.engine == DatabaseEngine::Files);

        let engine = exp
            .engine_override
            .or_else(|| db_manifests.first().map(|m| m.engine))
            .unwrap_or(DatabaseEngine::MsSql);

        if !retired
            && let Some(ts) = unresolved_future_date(db_manifests, now_utc, cfg.max_full_age_hours)
        {
            problems.push(format!(
                "Database '{db}': the newest backup is dated in the future ({}), so its age cannot be checked. Next step: Correct the clock of the database server or of this watcher and run a new backup",
                ts.to_rfc3339()
            ));
        }
        let dated_manifests: Vec<BackupManifest> = db_manifests
            .iter()
            .filter(|m| !is_future_dated(m, now_utc))
            .cloned()
            .collect();
        // A locked backup with a wrong date would otherwise count as the newest for years. Only
        // while there is no other FULL, the chain may start with it.
        let chain_manifests = if dated_manifests
            .iter()
            .any(|m| m.backup_kind == BackupKind::Full)
        {
            &dated_manifests
        } else {
            db_manifests
        };

        let latest_full = dated_manifests
            .iter()
            // Every file backup restores a complete state, and most of them are DIFFs.
            .filter(|m| m.backup_kind == BackupKind::Full || engine == DatabaseEngine::Files)
            .map(|m| m.created_at_utc)
            .max();
        match latest_full {
            Some(ts) if retired || now_utc - ts <= Duration::hours(cfg.max_full_age_hours) => {}
            Some(ts) => problems.push(format!(
                "Database '{db}': latest FULL backup is too old (last: {}, max {}h)",
                ts.to_rfc3339(),
                cfg.max_full_age_hours
            )),
            // Only future-dated ones: reported above.
            None if db_manifests
                .iter()
                .any(|m| m.backup_kind == BackupKind::Full) => {}
            None => problems.push(format!(
                "Database '{db}': no FULL backup found on {target_label}"
            )),
        }

        // A fresh DIFF of files is worth nothing without the FULL that holds the unchanged files.
        if engine == DatabaseEngine::Files
            && let Some(newest) = dated_manifests.iter().max_by_key(|m| m.created_at_utc)
            && db2worm_core::file_index::full_for(newest, db_manifests).is_none()
        {
            problems.push(format!(
                "Database '{db}': the newest file backup cannot be restored completely, because the FULL backup that it builds on is missing on {target_label}. Next step: start a new backup of this job in DB2WORM"
            ));
        }

        // DIFF freshness check with active daytime/night window (#71) — MS SQL by default (or explicit override).
        let should_check_diff = !retired
            && exp
                .expect_diff
                .unwrap_or(cfg.check_diffs && engine == DatabaseEngine::MsSql);
        if should_check_diff {
            let max_diff_mins = diff_max_age_minutes_in_window(
                now_utc.hour(),
                cfg.diff_daytime_start_hour_utc,
                cfg.diff_daytime_end_hour_utc,
                cfg.max_diff_age_minutes_day,
                cfg.max_diff_age_minutes_night,
            );
            let latest_diff = dated_manifests
                .iter()
                .filter(|m| m.backup_kind == BackupKind::Diff)
                .map(|m| m.created_at_utc)
                .max();
            match latest_diff {
                Some(ts) if now_utc - ts <= Duration::minutes(max_diff_mins) => {}
                Some(ts) => problems.push(format!(
                    "Database '{db}': latest DIFF backup is too old (last: {}, max {} min)",
                    ts.to_rfc3339(),
                    max_diff_mins
                )),
                None => problems.push(format!(
                    "Database '{db}': no DIFF backup found on {target_label}"
                )),
            }
        }

        // LOG / WAL freshness check (#10): check MS SQL LOGs and actively physical PostgreSQL
        // WAL-PITR timelines, while never falsely demanding LOGs from logical dump-only DBs OR
        // PostgreSQL DBs that have switched from physical PITR back to newer logical dumps!
        let latest_logical_pg_full = chain_manifests
            .iter()
            .filter(|m| {
                m.engine == DatabaseEngine::PostgreSql
                    && m.backup_kind == BackupKind::Full
                    && m.pg_pitr.is_none()
            })
            .map(|m| m.created_at_utc)
            .max();
        let latest_physical_pg_ts = chain_manifests
            .iter()
            .filter(|m| m.engine == DatabaseEngine::PostgreSql && m.pg_pitr.is_some())
            .map(|m| {
                m.pg_pitr
                    .as_ref()
                    .and_then(|p| p.last_commit_utc)
                    .map_or(m.created_at_utc, |c| c.max(m.created_at_utc))
            })
            .max();
        let active_pg_pitr = engine == DatabaseEngine::PostgreSql
            && latest_physical_pg_ts.is_some_and(|phys_ts| {
                latest_logical_pg_full.is_none_or(|log_ts| phys_ts >= log_ts)
            });
        let should_check_log = !retired
            && exp
                .expect_log
                .unwrap_or(cfg.check_logs && (engine == DatabaseEngine::MsSql || active_pg_pitr));
        if should_check_log {
            let latest_log = dated_manifests
                .iter()
                .filter(|m| {
                    m.backup_kind == BackupKind::Log
                        && (!active_pg_pitr
                            || m.pg_pitr
                                .as_ref()
                                .is_some_and(|p| p.wal_segment_name.is_some()))
                })
                .map(|m| m.created_at_utc)
                .max();
            match latest_log {
                Some(ts) if now_utc - ts <= Duration::minutes(cfg.max_log_age_minutes) => {}
                Some(ts) => problems.push(format!(
                    "Database '{db}': latest LOG backup is too old (last: {}, max {} min)",
                    ts.to_rfc3339(),
                    cfg.max_log_age_minutes
                )),
                None => problems.push(format!(
                    "Database '{db}': no LOG backup found on {target_label}"
                )),
            }
        }

        // Validate MS SQL LSN continuity if manifests carry LSN headers!
        let headers: Vec<BackupHeaderInfo> = chain_manifests
            .iter()
            .filter_map(manifest_to_mssql_header)
            .collect();
        if !headers.is_empty() {
            match resolve_restore_chain(&headers, None) {
                Ok(plan) => {
                    if !retired
                        && now_utc - plan.covered_until_utc
                            > Duration::hours(cfg.max_full_age_hours)
                    {
                        problems.push(format!(
                            "Database '{db}': recoverable chain stops at {}, exceeding max FULL age ({}h)",
                            plan.covered_until_utc.to_rfc3339(),
                            cfg.max_full_age_hours
                        ));
                    } else if should_check_log
                        && now_utc - plan.covered_until_utc
                            > Duration::minutes(cfg.max_log_age_minutes)
                    {
                        problems.push(format!(
                            "Database '{db}': recoverable chain stops at {}, exceeding max LOG age ({} min)",
                            plan.covered_until_utc.to_rfc3339(),
                            cfg.max_log_age_minutes
                        ));
                    }
                }
                Err(err) => {
                    problems.push(format!("Database '{db}': broken restore chain: {err}"));
                }
            }
        }

        // Validate PostgreSQL physical PITR (`pg_basebackup` + contiguous WAL segments) on BOTH
        // NAS and S3 when physical PITR is the active recovery strategy for this bucket!
        if active_pg_pitr && let Some(pitr_res) = validate_pg_pitr_bucket(chain_manifests) {
            match pitr_res {
                Ok(plan) => {
                    if !retired
                        && now_utc - plan.archive_current_until_utc()
                            > Duration::hours(cfg.max_full_age_hours)
                    {
                        problems.push(format!(
                            "Database '{db}': PostgreSQL PITR chain stops at {}, exceeding max FULL age ({}h). Next step: Trigger a fresh PostgreSQL pg_basebackup FULL and verify archive_command uploads to {target_label} (operation_id={op_id})",
                            plan.covered_until_utc.to_rfc3339(),
                            cfg.max_full_age_hours
                        ));
                    } else if should_check_log
                        && plan.commit_coverage_verified
                        && now_utc - plan.archive_current_until_utc()
                            > Duration::minutes(cfg.max_log_age_minutes)
                    {
                        problems.push(format!(
                            "Database '{db}': PostgreSQL PITR commit coverage stops at {}, exceeding max LOG age ({} min). Next step: Verify PostgreSQL archive_command / `db2wormd archive-wal` delivery and inspect `pg_stat_archiver` (operation_id={op_id})",
                            plan.covered_until_utc.to_rfc3339(),
                            cfg.max_log_age_minutes
                        ));
                    }
                }
                Err(err) => {
                    problems.push(format!(
                        "Database '{db}': broken PostgreSQL PITR WAL chain: {err}. Next step: Run a fresh PostgreSQL pg_basebackup FULL to re-anchor PITR and inspect `pg_stat_archiver` / {target_label} WAL uploads (operation_id={op_id})"
                    ));
                }
            }
            let (bases, wals, _) = extract_pg_pitr_chain_inputs(chain_manifests);
            // No segment name here: it changes with every archived segment and would re-alert.
            if find_unanchored_pg_wal(&bases, &wals).is_some() {
                problems.push(format!(
                    "Database '{db}': The newest WAL belongs to a new timeline or a re-initialised cluster that has no base backup yet, so PITR does not cover it. Next step: Run a fresh PostgreSQL pg_basebackup FULL now (operation_id={op_id})"
                ));
            }
        }
    }

    // Newest value per server. Backups of a retired database keep their last value forever.
    let mut latest_server_free: BTreeMap<String, (DateTime<Utc>, u64)> = BTreeMap::new();
    for manifest in by_db
        .values()
        .filter(|bucket| bucket.engine != DatabaseEngine::Files && !is_retired(bucket))
        .flat_map(|bucket| &bucket.manifests)
        .filter(|m| !is_future_dated(m, now_utc))
    {
        let newest = latest_server_free
            .entry(manifest_server_key(manifest))
            .or_insert((manifest.created_at_utc, manifest.server_free_bytes));
        if manifest.created_at_utc > newest.0 {
            *newest = (manifest.created_at_utc, manifest.server_free_bytes);
        }
    }
    for (server_key, (_, free_bytes)) in latest_server_free {
        if free_bytes < cfg.min_server_free_bytes {
            let label = if server_key == "default" {
                String::new()
            } else {
                format!(" ({server_key})")
            };
            problems.push(format!(
                "Backup server{label} free space critically low: {} GB free (min {} GB)",
                free_bytes / db2worm_core::GIB,
                cfg.min_server_free_bytes / db2worm_core::GIB
            ));
        }
    }

    if let Some(pct) = counters
        .total_used_bytes
        .saturating_mul(100)
        .checked_div(cfg.quota_bytes)
        && pct >= u64::from(cfg.max_usage_percent)
    {
        problems.push(format!(
            "{target_label} backup quota nearly full: {}% used ({} GB of {} GB)",
            pct,
            counters.total_used_bytes / db2worm_core::GIB,
            cfg.quota_bytes / db2worm_core::GIB
        ));
    }

    let alert_state_path = cfg.state_dir.join("alert_state.json");
    let current_alert_state = AlertState::load(&alert_state_path)?;
    let (decision, next_alert_state) =
        plan_alert_transition(&current_alert_state, &problems, cfg.reminder_hours, now_utc);

    let healthy = problems.is_empty();
    let decision_label = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    if healthy {
        info!(
            operation_id = %op_id,
            target = %target_label,
            manifests_total = counters.manifests_total,
            manifests_verified_now = counters.manifests_verified_now,
            worm_readonly_archives = counters.worm_readonly_archives,
            worm_immutable_archives = counters.worm_immutable_archives,
            "Watcher audit healthy"
        );
    } else {
        warn!(
            operation_id = %op_id,
            target = %target_label,
            problem_count = problems.len(),
            decision = %decision_label,
            "Watcher audit detected issues"
        );
    }

    Ok(PlannedWatchAudit {
        report: WatchAuditReport {
            operation_id: op_id,
            checked_at_utc: now_utc,
            manifests_total: counters.manifests_total,
            manifests_verified_now: counters.manifests_verified_now,
            worm_readonly_archives: counters.worm_readonly_archives,
            worm_immutable_archives: counters.worm_immutable_archives,
            orphaned_archives: counters.orphaned_archives,
            degraded_sidecars: counters.degraded_sidecars,
            scrub_pending: counters.scrub_pending,
            scrub_overdue: counters.scrub_overdue,
            oldest_check_at_utc: counters.oldest_check_at_utc,
            contents_not_checked: counters.contents_not_checked,
            total_used_bytes: counters.total_used_bytes,
            active_checks,
            problems,
            healthy,
            alert_decision: decision_label,
        },
        alert_state_path,
        next_alert_state,
        decision,
    })
}

/// Convenience wrapper that runs the audit and persists alert state immediately (used in standalone tests).
pub fn run_nas_audit(
    cfg: &WatchConfig,
    now_utc: DateTime<Utc>,
) -> Result<WatchAuditReport, WatchError> {
    let planned = run_nas_audit_planned(cfg, now_utc)?;
    planned.next_alert_state.save(&planned.alert_state_path)?;
    Ok(planned.report)
}

pub fn write_file_atomic(path: &Path, contents: &str) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let tmp_name = format!(".{name}.{}.tmp", OperationId::new());
    let tmp = match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(p) => p.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };
    struct TmpCleanupGuard<'a> {
        path: &'a Path,
        armed: bool,
    }
    impl Drop for TmpCleanupGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = std::fs::remove_file(self.path);
            }
        }
    }
    let mut guard = TmpCleanupGuard {
        path: &tmp,
        armed: true,
    };
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    db2worm_core::atomic_replace_file(&tmp, path)?;
    guard.armed = false;
    Ok(())
}

/// Queries Linux inode immutability (`FS_IMMUTABLE_FL` `'i'` flag via `lsattr -d`) without unsafe code (#51).
fn detect_linux_immutable_flag(path: &Path) -> bool {
    #[cfg(unix)]
    {
        let Ok(out) = std::process::Command::new("lsattr")
            .arg("-d")
            .arg("--")
            .arg(path)
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        stdout
            .split_whitespace()
            .next()
            .is_some_and(|flags| flags.contains('i'))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn manifest_to_mssql_header(m: &BackupManifest) -> Option<BackupHeaderInfo> {
    if m.engine != DatabaseEngine::MsSql {
        return None;
    }
    let lsn = m.mssql_lsn.as_ref()?;
    Some(BackupHeaderInfo {
        file_path: m.archive_file_name.clone(),
        database_name: m.database_name.clone(),
        backup_kind: m.backup_kind,
        is_copy_only: m.is_copy_only,
        is_damaged: lsn.is_damaged,
        first_lsn: lsn.first_lsn.parse::<u128>().ok()?,
        last_lsn: lsn.last_lsn.parse::<u128>().ok()?,
        checkpoint_lsn: lsn.checkpoint_lsn.parse::<u128>().ok()?,
        database_backup_lsn: lsn.database_backup_lsn.parse::<u128>().ok()?,
        backup_set_guid: lsn.backup_set_guid.clone(),
        differential_base_guid: lsn.differential_base_guid.clone(),
        recovery_fork_id: lsn.recovery_fork_id.clone(),
        backup_start_utc: lsn.backup_start_utc.unwrap_or(m.created_at_utc),
        backup_finish_utc: lsn.backup_finish_utc.unwrap_or(m.created_at_utc),
        server_utc_offset_minutes: lsn.server_utc_offset_minutes,
        logical_files: lsn.logical_files.clone(),
        has_backup_checksums: lsn.has_backup_checksums,
    })
}

/// Validates PostgreSQL physical PITR (`pg_basebackup` + contiguous WAL segments) for a database
/// bucket when any manifest carries `pg_pitr` metadata; returns `None` for logical-only PG DBs.
pub(crate) fn validate_pg_pitr_bucket(
    db_manifests: &[BackupManifest],
) -> Option<Result<PgRestorePlan, PgError>> {
    let (bases, wals, segsize) = extract_pg_pitr_chain_inputs(db_manifests);
    if bases.is_empty() && wals.is_empty() {
        return None;
    }
    Some(resolve_pg_pitr_chain_with_segsize(
        &bases, &wals, None, segsize,
    ))
}

/// Safely walks backup directories without following symlinks, skipping NAS metadata/internal dirs
/// (`#snapshot`, `@eaDir`, `#recycle`, `_worm_probes`, etc.), bounded by `MAX_SCAN_DEPTH` (#51).
fn collect_files_recursive(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), std::io::Error> {
    if depth > MAX_SCAN_DEPTH {
        return Ok(());
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if is_internal_storage_dir(&name_str)
                || SKIPPED_NAS_DIRS
                    .iter()
                    .any(|skip| skip.eq_ignore_ascii_case(&name_str))
            {
                continue;
            }
            collect_files_recursive(&path, depth + 1, out)?;
        } else if ft.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

#[cfg(test)]
mod parse_tests {
    use super::*;

    #[test]
    fn parse_db_expectation_preserves_source_ids_with_reserved_db_names() {
        let pg = parse_db_expectation("postgres:srv-a:5432:-:postgres");
        assert_eq!(pg.name, "postgres:srv-a:5432:-:postgres");
        assert_eq!(pg.engine_override, None);
        assert_eq!(pg.expect_diff, None);
        assert_eq!(pg.expect_log, None);

        let ms_full = parse_db_expectation("mssql:srv-a:1433:-:full");
        assert_eq!(ms_full.name, "mssql:srv-a:1433:-:full");
        assert_eq!(ms_full.engine_override, None);
        assert_eq!(ms_full.expect_diff, None);
        assert_eq!(ms_full.expect_log, None);

        let files = parse_db_expectation("files:srv-a:full");
        assert_eq!(files.name, "files:srv-a:full");
        assert_eq!(files.expect_diff, None);
        let files = parse_db_expectation("files:srv-a:images:full+diff");
        assert_eq!(files.name, "files:srv-a:images");
        assert_eq!(files.expect_diff, Some(true));

        let ms_log = parse_db_expectation("mssql:srv-a:1433:-:log");
        assert_eq!(ms_log.name, "mssql:srv-a:1433:-:log");
        assert_eq!(ms_log.engine_override, None);
        assert_eq!(ms_log.expect_log, None);

        let pg_7 = parse_db_expectation("postgres:srv-a:5432:-:postgres:postgresql:full");
        assert_eq!(pg_7.name, "postgres:srv-a:5432:-:postgres");
        assert_eq!(pg_7.engine_override, Some(DatabaseEngine::PostgreSql));
        assert_eq!(pg_7.expect_diff, Some(false));
        assert_eq!(pg_7.expect_log, Some(false));

        let ms_7 = parse_db_expectation("mssql:srv-a:1433:-:eazybusiness:mssql:full+diff");
        assert_eq!(ms_7.name, "mssql:srv-a:1433:-:eazybusiness");
        assert_eq!(ms_7.engine_override, Some(DatabaseEngine::MsSql));
        assert_eq!(ms_7.expect_diff, Some(true));
        assert_eq!(ms_7.expect_log, Some(false));

        let short = parse_db_expectation("eazybusiness:mssql:full+log");
        assert_eq!(short.name, "eazybusiness");
        assert_eq!(short.engine_override, Some(DatabaseEngine::MsSql));
        assert_eq!(short.expect_diff, Some(false));
        assert_eq!(short.expect_log, Some(true));
    }
}
