use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use chrono::{DateTime, Datelike, Timelike, Utc};
use db2worm_catalog::{
    CatalogStore, WORM_LOCK_WARN_FREE_QUOTA_PERCENT, WormLockedSpaceEstimate, WormScheduleInput,
    count_diff_runs_per_day, count_log_runs_per_day, estimate_worm_locked_space,
    fallback_diff_archive_bytes, fallback_log_archive_bytes,
};
use db2worm_core::{
    ArchiveCodec, BackupKind, DatabaseEngine, GIB, LZLAB_DEFAULT_PARITY_K,
    LZLAB_DEFAULT_ZSTD_LEVEL, Locale, LzLabCodec, LzLabProfile, db_name_key,
    estimate_lzlab_lzf_bytes, is_system_database, lzlab_parity_overhead_bps, sanitize_identifier,
    validate_lzlab_job_settings_with_codec,
};
use serde::{Deserialize, Serialize};

use crate::benchmark::CompressionBenchmarkRecord;
use crate::config::{DaemonConfig, DatabaseTargetConfig, OperatingMode};
use crate::schedule_clock::ScheduleTimeBasis;
use crate::scheduler::ScheduledAction;

const fn default_true() -> bool {
    true
}

fn default_server_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "DB2WORM-Server".to_string())
}

fn default_timezone() -> String {
    "UTC".to_string()
}

const fn default_min_free_disk_gb() -> u64 {
    20
}

/// Operational role of this DB2WORM host:
/// - `Backup`: primary backup server (runs scheduled `FULL`/`DIFF`/`LOG` jobs -> WORM storage).
/// - `Hotspare`: dedicated warm-standby / verification server (pauses backup schedules; runs Read-Only WORM sync + nightly `DBCC CHECKDB`).
/// - `Combined`: runs both backup jobs and warm-standby restore tasks on the same host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerRole {
    #[default]
    Backup,
    Hotspare,
    Combined,
}

impl ServerRole {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hotspare" | "standby" | "restore" => Self::Hotspare,
            "combined" | "both" => Self::Combined,
            _ => Self::Backup,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Backup => "backup",
            Self::Hotspare => "hotspare",
            Self::Combined => "combined",
        }
    }
}

/// Host identity, role, timezone, and health-check alert thresholds displayed on the Server Overview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerIdentityConfig {
    pub server_name: String,
    pub role: ServerRole,
    /// IANA name (e.g. `Europe/Berlin`) used for all displayed and typed times.
    pub timezone: String,
    /// Clock that the schedule hours in this file refer to.
    pub schedule_time_basis: ScheduleTimeBasis,
    pub health_check_enabled: bool,
    pub min_free_disk_gb: u64,
    pub alert_on_server_down: bool,
    pub alert_on_db_health_error: bool,
}

impl Default for ServerIdentityConfig {
    fn default() -> Self {
        Self {
            server_name: default_server_name(),
            role: ServerRole::Backup,
            timezone: default_timezone(),
            schedule_time_basis: ScheduleTimeBasis::Utc,
            health_check_enabled: true,
            min_free_disk_gb: default_min_free_disk_gb(),
            alert_on_server_down: true,
            alert_on_db_health_error: true,
        }
    }
}

/// A named Database Management System connection on this server (supports multiple MS SQL / PostgreSQL instances per host).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbmsConnectionConfig {
    pub id: String,
    pub name: String,
    pub engine: DatabaseEngine,
    pub host: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub instance_name: Option<String>,
    #[serde(default)]
    pub windows_auth: bool,
    #[serde(default)]
    pub username: Option<String>,
    /// Environment variable name holding the password (never stored plaintext in TOML).
    #[serde(default)]
    pub password_env: Option<String>,
    #[serde(default = "default_true")]
    pub encrypt_connection: bool,
    #[serde(default)]
    pub trust_server_certificate: bool,
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    #[serde(default)]
    pub sql_server_staging_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl DbmsConnectionConfig {
    /// Materializes a concrete `DatabaseTargetConfig` for a single database on this DBMS connection.
    #[must_use]
    pub fn to_database_target(
        &self,
        database_name: &str,
        options: &JobOptionsConfig,
    ) -> DatabaseTargetConfig {
        DatabaseTargetConfig {
            name: database_name.trim().to_string(),
            engine: self.engine,
            host: self.host.clone(),
            port: self.port,
            instance_name: self.instance_name.clone(),
            username: self.username.clone(),
            password_env: self.password_env.clone(),
            windows_auth: self.engine == DatabaseEngine::MsSql && self.windows_auth,
            trust_server_certificate: self.trust_server_certificate,
            ca_cert_path: self.ca_cert_path.clone(),
            sql_server_staging_dir: self.sql_server_staging_dir.clone(),
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: options.pg_backup_mode,
            sql_compress: options.sql_compression == SqlServerCompressionMode::Compress,
            enabled: self.enabled,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseSelectionMode {
    /// Automatically discovers and backs up every non-system database on the DBMS connection.
    AllNonSystem,
    /// Backs up only the explicitly checked databases in `selected_databases`.
    #[default]
    Selected,
}

pub use db2worm_core::file_job::{ArchiveFormat, slugify_id};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionPriority {
    Low,
    #[default]
    BelowNormal,
    Normal,
    High,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SqlServerCompressionMode {
    #[default]
    DoNotCompress,
    Compress,
    ServerDefault,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokenChainBehavior {
    GenerateWarning,
    #[default]
    GenerateError,
    /// Automatically self-heal a broken DIFF/LOG chain by taking a fresh regular FULL backup.
    MakeFullBackup,
}

fn default_compression_level() -> u8 {
    1
}

fn default_filename_template() -> String {
    "{db}_{kind}_{timestamp}".to_string()
}

fn default_password_env() -> String {
    "DB2WORM_7Z_PASSWORD".to_string()
}

const fn default_lzlab_zstd_level() -> u8 {
    LZLAB_DEFAULT_ZSTD_LEVEL
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressionOptions {
    pub format: ArchiveFormat,
    /// Compression level `0` (Store) .. `9` (Ultra). Defaults to `1` (Fastest LZMA2).
    pub level: u8,
    /// Optional explicit CPU thread count (`-mmt=N`, `1..=16`). `None` uses Auto (`clamp(cores/2, 2, 4)`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u8>,
    pub priority: CompressionPriority,
    /// Optional split volume size in MiB (e.g., `4096` -> `-v4096m`).
    pub split_volume_mb: Option<u64>,
    /// Safe filename pattern supporting `{db}`, `{kind}`, `{timestamp}`, `{host}`, `{job}`.
    pub filename_template: String,
    /// Allowlist-validated extra 7-Zip compression tuning switches (e.g., `-m0=lzma2`, `-mmt=6`).
    pub custom_7z_switches: Vec<String>,
    pub encrypt: bool,
    pub password_env: String,
    /// LZLab compression profile (`compact`, `lean`, `ratio`) when `format = lz_lab`.
    #[serde(default)]
    pub lzlab_profile: LzLabProfile,
    /// LZLab codec preset (`zstd`, `zstd_fast1`, `lz4`) when `format = lz_lab`.
    #[serde(default)]
    pub lzlab_codec: LzLabCodec,
    /// LZLab Zstandard compression level (`1..=19`, default `2`) when `format = lz_lab` and `lzlab_codec = zstd`.
    #[serde(default = "default_lzlab_zstd_level")]
    pub lzlab_zstd_level: u8,
    /// Optional LZLab parity group size `K` (`8`, `16`, `32`, `64`) for detached `.lzf` protection
    /// on 7-Zip/ZIP/None archives or paired `.lzr` protection on `.lzl` archives.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_parity_k: Option<u8>,
}

impl Default for CompressionOptions {
    fn default() -> Self {
        Self {
            format: ArchiveFormat::SevenZip,
            level: default_compression_level(),
            threads: None,
            priority: CompressionPriority::BelowNormal,
            split_volume_mb: None,
            filename_template: default_filename_template(),
            custom_7z_switches: Vec::new(),
            encrypt: true,
            password_env: default_password_env(),
            lzlab_profile: LzLabProfile::Compact,
            lzlab_codec: LzLabCodec::Zstd,
            lzlab_zstd_level: default_lzlab_zstd_level(),
            recovery_parity_k: None,
        }
    }
}

const fn default_script_timeout_secs() -> u64 {
    300
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CustomScriptsConfig {
    /// Explicit opt-in switch before executing any custom SQL or OS hook script.
    pub enabled: bool,
    pub before_backup_sql: Option<String>,
    pub after_backup_sql: Option<String>,
    /// Path to `.cmd`, `.bat`, `.ps1`, `.sh`, or executable script run before the job.
    pub before_backup_script: Option<String>,
    /// Path to `.cmd`, `.bat`, `.ps1`, `.sh`, or executable script run after the job.
    pub after_backup_script: Option<String>,
    pub timeout_secs: u64,
}

impl Default for CustomScriptsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            before_backup_sql: None,
            after_backup_sql: None,
            before_backup_script: None,
            after_backup_script: None,
            timeout_secs: default_script_timeout_secs(),
        }
    }
}

fn default_all_weekdays() -> Vec<u32> {
    vec![1, 2, 3, 4, 5, 6, 7]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JobScheduleConfig {
    pub full_interval_hours: u32,
    pub full_hour_utc: u32,
    pub full_minute_utc: u32,
    pub diff_enabled: bool,
    pub diff_interval_hours: u32,
    pub diff_start_hour_utc: u32,
    pub diff_end_hour_utc: u32,
    pub diff_minute_utc: u32,
    pub log_enabled: bool,
    pub log_interval_minutes: u32,
    pub log_offset_minute: u32,
    /// ISO weekdays (1 = Mon .. 7 = Sun) on which FULL backups run. DIFF/LOG run every day.
    pub run_weekdays: Vec<u32>,
    /// Optional days of the month (1..=31) for FULL backups. Empty means every day.
    pub days_of_month: Vec<u32>,
    /// Optional earliest UTC timestamp before scheduled runs begin.
    pub first_full_start_utc: Option<DateTime<Utc>>,
    /// Coalesced catch-up when a scheduled window was missed during downtime.
    pub run_missed_backups: bool,
    /// Explicit opt-in for automated weekly restore tests (default `false` so fresh jobs never
    /// schedule live restores unannounced).
    pub restore_test_enabled: bool,
    /// Explicit opt-in allowing restore tests to run directly on the source/production server when
    /// no dedicated standby target exists (default `false`).
    pub allow_restore_test_on_source_server: bool,
    /// The operator tests these backups on another server, so nothing reminds of missing tests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restore_tested_elsewhere: bool,
    pub restore_test_weekday: u32,
    pub restore_test_hour_utc: u32,
    pub restore_test_minute_utc: u32,
}

impl Default for JobScheduleConfig {
    fn default() -> Self {
        Self {
            full_interval_hours: 24,
            full_hour_utc: 1,
            full_minute_utc: 5,
            diff_enabled: true,
            diff_interval_hours: 4,
            diff_start_hour_utc: 5,
            diff_end_hour_utc: 21,
            diff_minute_utc: 5,
            log_enabled: true,
            log_interval_minutes: 10,
            log_offset_minute: 5,
            run_weekdays: default_all_weekdays(),
            days_of_month: Vec::new(),
            first_full_start_utc: None,
            run_missed_backups: true,
            restore_test_enabled: false,
            allow_restore_test_on_source_server: false,
            restore_tested_elsewhere: false,
            restore_test_weekday: 7,
            restore_test_hour_utc: 6,
            restore_test_minute_utc: 5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JobOptionsConfig {
    /// Custom temporary staging folder on the server (auto-cleaned after upload).
    pub temp_staging_dir: Option<PathBuf>,
    /// Place each database into its own `<subdir>/<db>/` subfolder.
    pub subfolder_per_database: bool,
    /// Backup one DB -> compress -> encrypt -> upload -> clean -> repeat (recommended default).
    pub one_db_at_a_time: bool,
    pub checksum: bool,
    pub verify_after_backup: bool,
    pub copy_only: bool,
    pub ignore_offline_databases: bool,
    pub sql_compression: SqlServerCompressionMode,
    pub broken_chain_behavior: BrokenChainBehavior,
    /// Optional secondary local backup folder destination alongside primary WORM storage.
    pub local_backup_copy_dir: Option<PathBuf>,
    /// Days to keep the copies in `local_backup_copy_dir`. `None` never deletes any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_copy_retention_days: Option<u32>,
    /// Shorter limit for DIFF and LOG copies. `None` uses `local_copy_retention_days`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_copy_diff_log_retention_days: Option<u32>,
    /// Most space for all copies of this job in GB; the oldest are removed first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_copy_max_gb: Option<u32>,
    /// Which backups are copied.
    #[serde(default)]
    pub local_copy_content: crate::pipeline::LocalCopyContent,
    /// Write a copy only when the upload fails.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_copy_only_on_failure: bool,
    /// Read every copy again after writing it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_copy_verify: bool,
    /// PostgreSQL backup engine mode (`logical_dump` default vs opt-in `physical_base_and_wal` for WAL-PITR).
    #[serde(default)]
    pub pg_backup_mode: crate::config::PostgreSqlBackupMode,
}

impl JobOptionsConfig {
    /// The second copy this job writes, if it has a folder for it.
    fn local_copy_target(&self) -> Option<crate::pipeline::LocalCopyTarget> {
        let root = self
            .local_backup_copy_dir
            .clone()
            .filter(|dir| !dir.as_os_str().is_empty())?;
        Some(crate::pipeline::LocalCopyTarget {
            root,
            subfolder_per_database: self.subfolder_per_database,
            retention_days: self.local_copy_retention_days,
            diff_log_retention_days: self.local_copy_diff_log_retention_days,
            max_gb: self.local_copy_max_gb,
            content: self.local_copy_content,
            only_on_failure: self.local_copy_only_on_failure,
            verify_after_write: self.local_copy_verify,
            full_max_age_hours: None,
        })
    }
}

impl Default for JobOptionsConfig {
    fn default() -> Self {
        Self {
            temp_staging_dir: None,
            subfolder_per_database: true,
            one_db_at_a_time: true,
            checksum: true,
            // Off by default so pure backup logins need ONLY `db_backupoperator` + read-only `msdb`
            // metadata (no `CREATE DATABASE` in `master`). `WITH CHECKSUM` + 7-Zip + SHA-256 +
            // Hotspare `DBCC CHECKDB` verify integrity without extra SQL Server grants.
            verify_after_backup: false,
            copy_only: false,
            ignore_offline_databases: false,
            sql_compression: SqlServerCompressionMode::DoNotCompress,
            broken_chain_behavior: BrokenChainBehavior::GenerateError,
            local_backup_copy_dir: None,
            local_copy_retention_days: None,
            local_copy_diff_log_retention_days: None,
            local_copy_max_gb: None,
            local_copy_content: crate::pipeline::LocalCopyContent::All,
            local_copy_only_on_failure: false,
            local_copy_verify: false,
            pg_backup_mode: crate::config::PostgreSqlBackupMode::LogicalDump,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JobNotificationConfig {
    pub notify_on_failure: bool,
    pub notify_on_success: bool,
    pub send_email_confirmation: bool,
    pub dead_man_switch_url: Option<String>,
}

impl Default for JobNotificationConfig {
    fn default() -> Self {
        Self {
            notify_on_failure: true,
            notify_on_success: false,
            send_email_confirmation: false,
            dead_man_switch_url: None,
        }
    }
}

/// Complete named Backup Job tying together a DBMS Connection, database checklist, destinations,
/// schedule, compression/encryption, custom scripts, job options, and alerts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupJobConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub connection_id: String,
    pub selection_mode: DatabaseSelectionMode,
    pub selected_databases: Vec<String>,
    pub show_system_databases: bool,
    pub destination_label: String,
    /// Optional estimated total raw database size in GiB used for pre-upload WORM locked-space
    /// projections before any backup exists in the catalog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_db_size_gb: Option<u64>,
    pub schedule: JobScheduleConfig,
    pub compression: CompressionOptions,
    pub scripts: CustomScriptsConfig,
    pub options: JobOptionsConfig,
    pub notifications: JobNotificationConfig,
}

impl BackupJobConfig {
    /// The second copy this job writes, if it has a folder for it.
    #[must_use]
    pub fn local_copy_target(&self) -> Option<crate::pipeline::LocalCopyTarget> {
        self.options
            .local_copy_target()
            .map(|target| crate::pipeline::LocalCopyTarget {
                full_max_age_hours: Some(self.schedule.full_max_age_hours()),
                ..target
            })
    }

    /// Whether DIFF and LOG runs have anything to do: only SQL Server has them, and its system
    /// databases get FULL backups only.
    #[must_use]
    pub fn takes_diff_and_log(&self, cfg: &DaemonConfig) -> bool {
        let is_postgres = cfg.connections.iter().any(|c| {
            c.engine == DatabaseEngine::PostgreSql && c.id.eq_ignore_ascii_case(&self.connection_id)
        });
        let mut selected = self
            .selected_databases
            .iter()
            .filter(|name| !name.trim().is_empty())
            .peekable();
        let has_only_system_databases = self.selection_mode == DatabaseSelectionMode::Selected
            && selected.peek().is_some()
            && selected.all(|name| is_system_database(DatabaseEngine::MsSql, name));
        !is_postgres && !has_only_system_databases
    }

    /// When `action` really runs next. The schedule alone also names DIFF and LOG runs that a job
    /// for PostgreSQL never has.
    #[must_use]
    pub fn next_run(
        &self,
        cfg: &DaemonConfig,
        action: ScheduledAction,
        after: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        if matches!(action, ScheduledAction::Diff | ScheduledAction::Log)
            && !self.takes_diff_and_log(cfg)
        {
            return None;
        }
        crate::schedule_clock::next_job_run(
            &self.schedule,
            cfg.mode,
            action,
            cfg.schedule_clock(),
            after,
        )
    }
}

impl Default for BackupJobConfig {
    fn default() -> Self {
        Self {
            id: "default-job".to_string(),
            name: "Primary WORM Backup".to_string(),
            enabled: true,
            connection_id: String::new(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: Vec::new(),
            show_system_databases: false,
            destination_label: "primary-nas".to_string(),
            estimated_db_size_gb: None,
            schedule: JobScheduleConfig::default(),
            compression: CompressionOptions::default(),
            scripts: CustomScriptsConfig::default(),
            options: JobOptionsConfig::default(),
            notifications: JobNotificationConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreMirrorMode {
    /// `WITH RECOVERY` — database is immediately online and readable/writable on the target server.
    #[default]
    Recovery,
    /// `WITH NORECOVERY` — warm-standby mirror ready to apply subsequent DIFF/LOG backups continuously.
    NoRecovery,
    /// `WITH STANDBY` — read-only warm-standby mirror that can still apply subsequent DIFF/LOG backups.
    Standby,
}

impl RestoreMirrorMode {
    /// Parses both canonical snake_case (`no_recovery`, `standby`, `recovery`) and legacy compact
    /// slugs (`norecovery`) case-insensitively, falling back to `default` when omitted or unknown.
    #[must_use]
    pub fn parse_or_default(raw: Option<&str>, default: Self) -> Self {
        match raw
            .map(str::trim)
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "no_recovery" | "norecovery" => Self::NoRecovery,
            "standby" => Self::Standby,
            "recovery" => Self::Recovery,
            _ => default,
        }
    }
}

/// Automated Restore / Warm-Standby Mirror task that restores fresh backups from WORM storage
/// onto a secondary database or mirror DBMS server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RestoreMirrorTaskConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    /// Optional job ID that triggers this restore task right after backup completion.
    pub source_job_id: Option<String>,
    /// Database name to restore (`*` for all databases found in the source folder/job).
    pub source_database: String,
    /// WORM storage subdirectory to monitor/restore from (defaults to primary `storage.subdir`).
    pub source_worm_subdir: String,
    /// Target DBMS connection ID (standby/mirror server).
    pub target_connection_id: String,
    /// Optional target database rename (e.g. `eazybusiness_Mirror`). Empty keeps source name.
    pub target_database_name: Option<String>,
    pub restore_mode: RestoreMirrorMode,
    pub relocate_data_dir: Option<PathBuf>,
    pub overwrite_existing: bool,
    pub run_after_backup: bool,
    /// Optional polling interval (minutes) when running as a dedicated standby mirror server (`0` = manual/post-backup only).
    pub poll_interval_minutes: u32,
    /// Run isolated `RESTORE ... WITH RECOVERY` + `DBCC CHECKDB` (or PostgreSQL `pg_restore` check)
    /// and alert immediately on any physical/logical corruption.
    #[serde(default = "default_true")]
    pub verify_checkdb: bool,
    /// Optional nightly UTC hour (`0..=23`) to run isolated `DBCC CHECKDB` verification (`None` = verify every new FULL).
    #[serde(default)]
    pub checkdb_hour_utc: Option<u32>,
    /// Pause the mirror when a check finds errors in the database, until an operator decides.
    /// Off: the mirror keeps following the main server and only raises the alert.
    #[serde(default)]
    pub pause_on_corruption: bool,
}

impl Default for RestoreMirrorTaskConfig {
    fn default() -> Self {
        Self {
            id: "standby-mirror".to_string(),
            name: "Warm Standby Mirror".to_string(),
            enabled: false,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: String::new(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 0,
            verify_checkdb: true,
            checkdb_hour_utc: None,
            pause_on_corruption: false,
        }
    }
}

/// Strictly validates user-supplied 7-Zip tuning switches (e.g., `-m0=lzma2 -mmt=6 -md=64m`).
/// Validates custom 7-Zip command-line switches by delegating every token directly to
/// `db2worm_archiver::validate_extra_7z_switch` (single source of truth, #18, #68).
pub fn parse_and_validate_7z_switches(raw: &str) -> Result<Vec<String>, String> {
    let mut switches = Vec::new();
    for token in raw.split_whitespace() {
        db2worm_archiver::validate_extra_7z_switch(token).map_err(|e| e.to_string())?;
        switches.push(token.to_string());
    }
    Ok(switches)
}

/// Renders a safe backup base filename from a template (`{db}`, `{kind}`, `{timestamp}`, `{host}`, `{job}`).
#[must_use]
pub fn render_backup_filename(
    template: &str,
    db: &str,
    kind: BackupKind,
    host: &str,
    job_id: &str,
    ts_utc: DateTime<Utc>,
) -> String {
    let base = if template.trim().is_empty() {
        default_filename_template()
    } else {
        template.trim().to_string()
    };
    let rendered = base
        .replace("{db}", &sanitize_identifier(db))
        .replace("{kind}", kind.as_str())
        .replace("{timestamp}", &ts_utc.format("%Y%m%dT%H%M%SZ").to_string())
        .replace("{host}", &sanitize_identifier(host))
        .replace("{job}", &sanitize_identifier(job_id));
    sanitize_identifier(&rendered)
}

/// Calendar selectors (`run_weekdays`, `days_of_month`) choose the days of FULL backups only.
/// DIFF and LOG backups keep running every day: pausing them would silently stretch the recovery
/// point to the next selected day and let the transaction log grow without bound (#140).
fn full_calendar_day_allowed(
    sched: &JobScheduleConfig,
    target: ScheduledAction,
    weekday: u32,
    day_of_month: u32,
) -> bool {
    if !matches!(
        target,
        ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular
    ) {
        return true;
    }
    (sched.run_weekdays.is_empty() || sched.run_weekdays.contains(&weekday))
        && (sched.days_of_month.is_empty() || sched.days_of_month.contains(&day_of_month))
}

/// Evaluates whether a single `target` action is due at `now_utc` without allocating a `Vec` (#104).
fn job_action_matches_at(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    target: ScheduledAction,
    now_utc: DateTime<Utc>,
) -> bool {
    if let Some(first_start) = sched.first_full_start_utc
        && now_utc < first_start
    {
        return false;
    }
    let hour = now_utc.hour();
    let minute = now_utc.minute();
    let weekday = now_utc.weekday().number_from_monday();

    if target == ScheduledAction::RestoreTest {
        return sched.restore_test_enabled
            && weekday == sched.restore_test_weekday
            && hour == sched.restore_test_hour_utc
            && minute == sched.restore_test_minute_utc;
    }

    if !full_calendar_day_allowed(sched, target, weekday, now_utc.day()) {
        return false;
    }

    match target {
        ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular => {
            let expected_full = match mode {
                OperatingMode::Test => ScheduledAction::FullCopyOnly,
                OperatingMode::Production => ScheduledAction::FullRegular,
            };
            if target != expected_full {
                return false;
            }
            if sched.full_interval_hours <= 24 {
                let interval = sched.full_interval_hours.max(1);
                let hours_since_anchor = (hour + 24 - sched.full_hour_utc) % 24;
                minute == sched.full_minute_utc && hours_since_anchor.is_multiple_of(interval)
            } else {
                let mut weekday_mask: u8 = 0;
                for &w in &sched.run_weekdays {
                    if (1..=7).contains(&w) {
                        weekday_mask |= 1 << (w - 1);
                    }
                }
                let strict_weekday_subset = weekday_mask != 0 && weekday_mask != 0b0111_1111;
                let use_calendar_anchor = (sched.full_interval_hours == 168
                    && (strict_weekday_subset || !sched.days_of_month.is_empty()))
                    || (sched.full_interval_hours >= 672 && !sched.days_of_month.is_empty());
                if use_calendar_anchor {
                    // Weekly (168h) with a strict subset of weekdays (< 7 unique days) or explicit
                    // days-of-month, and Monthly (>=672h) with explicit days-of-month honor those
                    // calendar selectors directly (even when `first_full_start_utc` is set, since
                    // line 562 already gates `now_utc < first_start`, #67, #88, #124).
                    hour == sched.full_hour_utc && minute == sched.full_minute_utc
                } else {
                    let interval_days = i64::from(sched.full_interval_hours.div_ceil(24));
                    let epoch_days = now_utc.timestamp().div_euclid(86_400);
                    // Anchor Monday (1970-01-05 = epoch day 4) normally, or the first allowed weekday
                    // on/after `first_full_start_utc` (or epoch Monday when unset) on multi-week
                    // intervals so e.g. 336h + [Tue] fires every other Tuesday instead of silently
                    // never firing (#37, #67, #88).
                    let anchor_days = sched.first_full_start_utc.map_or_else(
                        || {
                            if strict_weekday_subset && interval_days > 7 && interval_days % 7 == 0
                            {
                                let first_wd = (1..=7u8)
                                    .find(|&w| (weekday_mask & (1 << (w - 1))) != 0)
                                    .unwrap_or(1);
                                4 + i64::from(first_wd - 1)
                            } else {
                                4
                            }
                        },
                        |dt| {
                            let base_day = dt.timestamp().div_euclid(86_400);
                            if strict_weekday_subset && interval_days > 7 && interval_days % 7 == 0
                            {
                                let start_wd = dt.weekday().number_from_monday();
                                let offset = (0..7u32)
                                    .find(|&d| {
                                        let wd = ((start_wd - 1 + d) % 7) + 1;
                                        (weekday_mask & (1 << (wd - 1))) != 0
                                    })
                                    .unwrap_or(0);
                                base_day + i64::from(offset)
                            } else {
                                base_day
                            }
                        },
                    );
                    hour == sched.full_hour_utc
                        && minute == sched.full_minute_utc
                        && (epoch_days - anchor_days).rem_euclid(interval_days) == 0
                }
            }
        }
        ScheduledAction::Diff => {
            if mode != OperatingMode::Production
                || !sched.diff_enabled
                || sched.diff_interval_hours == 0
            {
                return false;
            }
            let in_window = if sched.diff_start_hour_utc <= sched.diff_end_hour_utc {
                hour >= sched.diff_start_hour_utc && hour <= sched.diff_end_hour_utc
            } else {
                hour >= sched.diff_start_hour_utc || hour <= sched.diff_end_hour_utc
            };
            let hours_since_start = (hour + 24 - sched.diff_start_hour_utc) % 24;
            in_window
                && hours_since_start.is_multiple_of(sched.diff_interval_hours)
                && minute == sched.diff_minute_utc
        }
        ScheduledAction::Log => {
            if mode != OperatingMode::Production
                || !sched.log_enabled
                || sched.log_interval_minutes == 0
            {
                return false;
            }
            let minute_of_day = hour * 60 + minute;
            (minute_of_day % sched.log_interval_minutes)
                == (sched.log_offset_minute % sched.log_interval_minutes)
        }
        ScheduledAction::RestoreTest => false,
    }
}

/// Pure, deterministic UTC evaluator for a rich `JobScheduleConfig` (supports weekdays, days of month,
/// `first_full_start_utc`, custom `full_interval_hours`, overnight DIFF windows, and minute-of-day LOGs).
#[must_use]
pub fn due_job_actions_at(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    now_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    let full_action = match mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let mut actions = Vec::new();
    for candidate in [
        full_action,
        ScheduledAction::Diff,
        ScheduledAction::Log,
        ScheduledAction::RestoreTest,
    ] {
        if job_action_matches_at(sched, mode, candidate, now_utc) {
            actions.push(candidate);
        }
    }
    actions
}

/// A weekly or monthly FULL is made up even after a longer pause, because the next one is far away.
pub(crate) const MISSED_FULL_DAYS: i64 = 31;
/// How late the scheduler may look, for example under high load, without losing a run.
pub(crate) const LATE_CHECK_MINUTES: i64 = 5;

/// Evaluates coalesced scheduled actions across `(after_exclusive_utc, through_inclusive_utc]`.
///
/// DIFF, LOG and restore tests count for a day, a FULL for [`MISSED_FULL_DAYS`]. When
/// `run_missed_backups` is `false`, only the last [`LATE_CHECK_MINUTES`] count.
#[must_use]
pub fn due_job_actions_in_range(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    after_exclusive_utc: DateTime<Utc>,
    through_inclusive_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    if through_inclusive_utc <= after_exclusive_utc {
        return Vec::new();
    }
    let prev_min = after_exclusive_utc.timestamp().div_euclid(60);
    let end_min = through_inclusive_utc.timestamp().div_euclid(60);
    if end_min <= prev_min {
        return Vec::new();
    }
    let start_min = prev_min + 1;
    let mut actions = Vec::new();
    let capped_start = if sched.run_missed_backups {
        let full = match mode {
            OperatingMode::Test => ScheduledAction::FullCopyOnly,
            OperatingMode::Production => ScheduledAction::FullRegular,
        };
        let since = after_exclusive_utc
            .max(through_inclusive_utc - chrono::Duration::days(MISSED_FULL_DAYS));
        if next_job_action_after(sched, mode, full, since)
            .is_some_and(|due| due <= through_inclusive_utc)
        {
            actions.push(full);
        }
        start_min.max(end_min - 1439)
    } else {
        start_min.max(end_min - LATE_CHECK_MINUTES + 1)
    };
    for m in capped_start..=end_min {
        if let Some(ts) = DateTime::<Utc>::from_timestamp(m * 60, 0) {
            for act in due_job_actions_at(sched, mode, ts) {
                if !actions.contains(&act) {
                    actions.push(act);
                }
            }
        }
    }
    actions
}

impl JobScheduleConfig {
    /// How old the newest FULL of a healthy job can get: the longest pause in its schedule and a day
    /// for a run that failed, but at least two days.
    #[must_use]
    pub fn full_max_age_hours(&self) -> i64 {
        // Enough to see every pause of a schedule by weekdays or by days of the month.
        const RUNS: usize = 8;
        let next = |after: &DateTime<Utc>| {
            next_job_action_after(
                self,
                OperatingMode::Production,
                ScheduledAction::FullRegular,
                *after,
            )
        };
        let runs: Vec<DateTime<Utc>> = std::iter::successors(next(&Utc::now()), next)
            .take(RUNS)
            .collect();
        runs.windows(2)
            .map(|pair| (pair[1] - pair[0]).num_hours() + 24)
            .max()
            .unwrap_or(0)
            .max(db2worm_catalog::DEFAULT_FRESH_FULL_MAX_HOURS)
    }
}

/// Computes the next scheduled UTC timestamp strictly after `after_utc` for `target` (searches up to 366 days).
/// Skips disallowed days and fixed non-matching minutes in O(1) without heap allocation (#104, #124).
#[must_use]
pub fn next_job_action_after(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    target: ScheduledAction,
    after_utc: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    // O(1) fast-exit for actions disabled by mode or schedule flags.
    let impossible = match target {
        ScheduledAction::FullCopyOnly => mode != OperatingMode::Test,
        ScheduledAction::FullRegular => mode != OperatingMode::Production,
        ScheduledAction::Diff => {
            mode != OperatingMode::Production
                || !sched.diff_enabled
                || sched.diff_interval_hours == 0
        }
        ScheduledAction::Log => {
            mode != OperatingMode::Production
                || !sched.log_enabled
                || sched.log_interval_minutes == 0
        }
        ScheduledAction::RestoreTest => !sched.restore_test_enabled,
    };
    if impossible {
        return None;
    }

    let min_after = after_utc.timestamp().div_euclid(60) + 1;
    let start_min = match sched.first_full_start_utc {
        Some(first) if first > after_utc => {
            let ts = first.timestamp();
            let floored = ts.div_euclid(60);
            let candidate = if ts.rem_euclid(60) == 0 {
                floored
            } else {
                floored + 1
            };
            candidate.max(min_after)
        }
        _ => min_after,
    };
    let end_min = start_min + 366 * 1440;
    let mut cur_min = start_min;

    while cur_min < end_min {
        let Some(ts) = DateTime::<Utc>::from_timestamp(cur_min * 60, 0) else {
            break;
        };
        if job_action_matches_at(sched, mode, target, ts) {
            return Some(ts);
        }
        let weekday = ts.weekday().number_from_monday();
        let minute_of_day = i64::from(ts.hour() * 60 + ts.minute());
        if target == ScheduledAction::RestoreTest {
            let target_mod =
                i64::from(sched.restore_test_hour_utc * 60 + sched.restore_test_minute_utc);
            if weekday == sched.restore_test_weekday && minute_of_day < target_mod {
                cur_min += target_mod - minute_of_day;
            } else {
                cur_min += 1440 - minute_of_day;
            }
            continue;
        }
        if !full_calendar_day_allowed(sched, target, weekday, ts.day()) {
            // Jump straight to 00:00 UTC of the next day.
            cur_min += 1440 - minute_of_day;
            continue;
        }
        if matches!(
            target,
            ScheduledAction::FullCopyOnly | ScheduledAction::FullRegular
        ) && sched.full_interval_hours > 24
        {
            let target_mod = i64::from(sched.full_hour_utc * 60 + sched.full_minute_utc);
            if minute_of_day < target_mod {
                cur_min += target_mod - minute_of_day;
            } else {
                cur_min += 1440 - minute_of_day;
            }
            continue;
        }
        cur_min += 1;
    }
    None
}

/// Validates that a database `password_env` variable name is well-formed and does NOT reference
/// reserved non-database daemon or cloud secrets (#92).
pub fn validate_db_password_env_name(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.len() < 2
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        || trimmed.starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(format!(
            "Invalid password_env name '{trimmed}': must be 2..=128 ASCII chars matching [A-Za-z_][A-Za-z0-9_]*"
        ));
    }
    let upper = trimmed.to_ascii_uppercase();
    const FORBIDDEN_EXACT: &[&str] = &[
        "DB2WORM_7Z_PASSWORD",
        "DB2WORM_SMB_PASSWORD",
        "DB2WORM_S3_ACCESS_KEY",
        "DB2WORM_S3_SECRET_KEY",
        crate::config::SFTP_PASSWORD_KEY,
        crate::config::SFTP_PRIVATE_KEY_KEY,
        "DB2WORM_SMTP_PASSWORD",
        "DB2WORM_TELEGRAM_BOT_TOKEN",
        "DB2WORM_ADMIN_TOKEN",
        "DB2WORM_SCRIPTS_DIR",
        "PGPASSWORD",
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
    ];
    const FORBIDDEN_PREFIXES: &[&str] = &["AWS_", "AZURE_", "GOOGLE_", "GCP_", "GITHUB_", "SSH_"];
    if FORBIDDEN_EXACT.contains(&upper.as_str())
        || FORBIDDEN_PREFIXES.iter().any(|p| upper.starts_with(p))
    {
        return Err(format!(
            "password_env '{trimmed}' is reserved for non-database secrets and cannot be used as a database password variable (#92)"
        ));
    }
    Ok(())
}

pub use db2worm_core::normalize_db_instance_key;

/// Daemon configuration adapter over [`db2worm_core::evaluate_hotspare_source_collision`] (#27).
#[must_use]
pub fn check_hotspare_source_collision(
    legacy_databases: &[crate::config::DatabaseTargetConfig],
    connections: &[DbmsConnectionConfig],
    jobs: &[BackupJobConfig],
    target_conn: &DbmsConnectionConfig,
    source_database: &str,
    target_database_name: Option<&str>,
) -> Option<String> {
    let target_key = normalize_db_instance_key(
        target_conn.engine,
        &target_conn.host,
        target_conn.port,
        target_conn.instance_name.as_deref(),
    );
    let mut same_instance_all_non_system = false;
    let mut active_source_dbs: Vec<&str> = Vec::new();
    for db in legacy_databases.iter().filter(|d| d.enabled) {
        if normalize_db_instance_key(db.engine, &db.host, db.port, db.instance_name.as_deref())
            == target_key
        {
            active_source_dbs.push(db.name.trim());
        }
    }
    for job in jobs.iter().filter(|j| j.enabled) {
        if let Some(src_conn) = connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id) && c.enabled)
            && normalize_db_instance_key(
                src_conn.engine,
                &src_conn.host,
                src_conn.port,
                src_conn.instance_name.as_deref(),
            ) == target_key
        {
            match job.selection_mode {
                DatabaseSelectionMode::AllNonSystem => {
                    same_instance_all_non_system = true;
                }
                DatabaseSelectionMode::Selected => {
                    for db_name in &job.selected_databases {
                        let trimmed = db_name.trim();
                        if !trimmed.is_empty() {
                            active_source_dbs.push(trimmed);
                        }
                    }
                }
            }
        }
    }
    db2worm_core::evaluate_hotspare_source_collision(
        target_conn.engine,
        same_instance_all_non_system,
        &active_source_dbs,
        source_database,
        target_database_name,
    )
}

pub fn validate_multi_server_config(
    server: &ServerIdentityConfig,
    connections: &[DbmsConnectionConfig],
    jobs: &[BackupJobConfig],
    restore_tasks: &[RestoreMirrorTaskConfig],
) -> Result<(), String> {
    validate_multi_server_config_with_legacy(server, &[], connections, jobs, restore_tasks)
}

/// Legacy-aware variant of `validate_multi_server_config` that also enforces Hotspare
/// source-DB overwrite guards against `[[databases]]` entries (#54).
pub fn validate_multi_server_config_with_legacy(
    server: &ServerIdentityConfig,
    legacy_databases: &[DatabaseTargetConfig],
    connections: &[DbmsConnectionConfig],
    jobs: &[BackupJobConfig],
    restore_tasks: &[RestoreMirrorTaskConfig],
) -> Result<(), String> {
    if server.server_name.trim().is_empty() {
        return Err("server.server_name must not be empty".to_string());
    }

    let mut conn_info = std::collections::HashMap::new();
    for conn in connections {
        if conn.id.trim().is_empty() || conn.name.trim().is_empty() || conn.host.trim().is_empty() {
            return Err("DBMS connection id, name, and host must not be empty".to_string());
        }
        if conn.engine == DatabaseEngine::Files {
            return Err(format!(
                "connection '{}': files are backed up by [[file_jobs]], not by a connection",
                conn.name
            ));
        }
        let cid = conn.id.trim().to_ascii_lowercase();
        if conn_info.insert(cid, (conn.enabled, conn.engine)).is_some() {
            return Err(format!("duplicate DBMS connection id '{}'", conn.id));
        }
        if let Some(pw_env) = conn.password_env.as_deref() {
            validate_db_password_env_name(pw_env)?;
        }
        if conn.engine == DatabaseEngine::PostgreSql
            && conn.username.as_deref().is_none_or(|u| u.trim().is_empty())
        {
            return Err(format!(
                "PostgreSQL connection '{}' requires a non-empty username",
                conn.name
            ));
        }
    }

    let mut job_ids = HashSet::new();
    for job in jobs {
        if job.id.trim().is_empty() || job.name.trim().is_empty() {
            return Err("Backup job id and name must not be empty".to_string());
        }
        if !job_ids.insert(job.id.trim().to_ascii_lowercase()) {
            return Err(format!("duplicate backup job id '{}'", job.id));
        }
        if job.enabled && job.connection_id.trim().is_empty() {
            return Err(format!(
                "Enabled backup job '{}' must select a DBMS connection",
                job.name
            ));
        }
        let mut job_conn_engine: Option<DatabaseEngine> = None;
        if !job.connection_id.trim().is_empty() {
            let key = job.connection_id.trim().to_ascii_lowercase();
            match conn_info.get(&key) {
                None => {
                    return Err(format!(
                        "Backup job '{}' references unknown connection_id '{}'",
                        job.name, job.connection_id
                    ));
                }
                Some((false, _)) if job.enabled => {
                    return Err(format!(
                        "Enabled backup job '{}' references disabled connection_id '{}'",
                        job.name, job.connection_id
                    ));
                }
                Some((_, eng)) => {
                    job_conn_engine = Some(*eng);
                }
            }
        }
        if job.selected_databases.iter().any(|db| db.trim().is_empty()) {
            return Err(format!(
                "Backup job '{}': selected_databases must not contain blank entries",
                job.name
            ));
        }
        validate_job_schedule(&job.name, &job.schedule)?;
        if let (Some(full), Some(diff_log)) = (
            job.options.local_copy_retention_days,
            job.options.local_copy_diff_log_retention_days,
        ) && diff_log > full
            && full > 0
        {
            return Err(format!(
                "Backup job '{}': DIFF and LOG copies cannot be kept longer ({diff_log} days) than full copies ({full} days), because they need their full backup. Next step: shorten the time for DIFF and LOG copies",
                job.name
            ));
        }
        if job.compression.level > 9 {
            return Err(format!(
                "Backup job '{}' compression level {} out of range (0..=9)",
                job.name, job.compression.level
            ));
        }
        if let Some(threads) = job.compression.threads
            && !(1..=16).contains(&threads)
        {
            return Err(format!(
                "Backup job '{}' compression threads {} out of range (1..=16)",
                job.name, threads
            ));
        }
        if job.compression.split_volume_mb.is_some() {
            return Err(format!(
                "Backup job '{}': split_volume_mb is not supported yet (WORM manifests require single-file archives; SMB3 streaming & S3 Multipart already support arbitrarily large single archives, #90)",
                job.name
            ));
        }
        if job.compression.format == ArchiveFormat::None && job.compression.encrypt {
            return Err(format!(
                "Backup job '{}': encrypt = true cannot be combined with archive_format = none (use 7z, zip or lz_lab for AES-256 encryption, or disable encrypt explicitly, #89)",
                job.name
            ));
        }
        validate_lzlab_job_settings_with_codec(
            job.compression.format == ArchiveFormat::LzLab,
            job.compression.lzlab_profile,
            job.compression.lzlab_codec,
            job.compression.lzlab_zstd_level,
            job.compression.recovery_parity_k,
        )
        .map_err(|err| format!("Backup job '{}': {err}", job.name))?;
        if job.compression.encrypt {
            if job.compression.password_env.trim().is_empty() {
                if job.enabled {
                    return Err(format!(
                        "Enabled backup job '{}' with encryption enabled requires a non-empty password_env",
                        job.name
                    ));
                }
            } else {
                crate::secrets::validate_secret_key(&job.compression.password_env).map_err(
                    |err| {
                        format!(
                            "Backup job '{}' has invalid compression.password_env '{}': {err}",
                            job.name, job.compression.password_env
                        )
                    },
                )?;
            }
        }
        if job.enabled && job.options.copy_only {
            if job.schedule.diff_enabled {
                return Err(format!(
                    "Enabled backup job '{}' cannot combine copy_only = true with diff_enabled = true (SQL Server has no COPY_ONLY differential backups, #66)",
                    job.name
                ));
            }
            if job.options.broken_chain_behavior == BrokenChainBehavior::MakeFullBackup {
                return Err(format!(
                    "Enabled backup job '{}' cannot combine copy_only = true with broken_chain_behavior = make_full_backup (auto-upgraded FULL would clear COPY_ONLY and break competing chains, #66)",
                    job.name
                ));
            }
        }
        if job.options.pg_backup_mode == crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal {
            if job_conn_engine.is_some_and(|eng| eng != DatabaseEngine::PostgreSql) {
                return Err(format!(
                    "Backup job '{}': pg_backup_mode = physical_base_and_wal is only valid for PostgreSQL connections",
                    job.name
                ));
            }
            if job.selection_mode == DatabaseSelectionMode::AllNonSystem
                || job.selected_databases.len() != 1
            {
                return Err(format!(
                    "Backup job '{}': PostgreSQL physical PITR (pg_basebackup + WAL) snapshots the whole cluster under one timeline label and requires selection_mode = 'selected' with exactly 1 database/cluster name (e.g. 'pg_cluster')",
                    job.name
                ));
            }
            if matches!(
                job.compression.format,
                ArchiveFormat::None | ArchiveFormat::LzLab
            ) {
                return Err(format!(
                    "Backup job '{}': PostgreSQL physical PITR (pg_basebackup) bundles multi-file tarsets (base.tar, backup_manifest, tablespaces) and requires archive_format = 'seven_zip' or 'zip' (got {:?})",
                    job.name, job.compression.format
                ));
            }
        }
        if job.scripts.enabled && job.scripts.timeout_secs == 0 {
            return Err(format!(
                "Backup job '{}': scripts.timeout_secs must be >= 1",
                job.name
            ));
        }
        for sw in &job.compression.custom_7z_switches {
            if sw.is_empty() || sw.chars().any(char::is_whitespace) {
                return Err(format!(
                    "Backup job '{}': custom_7z_switches entry '{}' must be a single non-empty token without whitespace",
                    job.name, sw
                ));
            }
            parse_and_validate_7z_switches(sw)?;
        }
    }

    let mut rt_ids = HashSet::new();
    for task in restore_tasks {
        if task.id.trim().is_empty() || task.name.trim().is_empty() {
            return Err("Restore task id and name must not be empty".to_string());
        }
        if !rt_ids.insert(task.id.trim().to_ascii_lowercase()) {
            return Err(format!("duplicate restore task id '{}'", task.id));
        }
        if task.enabled && task.target_connection_id.trim().is_empty() {
            return Err(format!(
                "Enabled restore task '{}' must select a target_connection_id",
                task.name
            ));
        }
        if !task.target_connection_id.trim().is_empty() {
            let key = task.target_connection_id.trim().to_ascii_lowercase();
            match conn_info.get(&key) {
                None => {
                    return Err(format!(
                        "Restore task '{}' references unknown target_connection_id '{}'",
                        task.name, task.target_connection_id
                    ));
                }
                Some((false, _)) if task.enabled => {
                    return Err(format!(
                        "Enabled restore task '{}' references disabled target_connection_id '{}'",
                        task.name, task.target_connection_id
                    ));
                }
                _ => {}
            }
        }
        if let Some(ref sj) = task.source_job_id
            && !sj.trim().is_empty()
            && !job_ids.contains(&sj.trim().to_ascii_lowercase())
        {
            return Err(format!(
                "Restore task '{}' references unknown source_job_id '{}'",
                task.name, sj
            ));
        }
        if !task.source_worm_subdir.trim().is_empty() {
            db2worm_storage::normalize_rel_path(&task.source_worm_subdir).map_err(|err| {
                format!(
                    "Restore task '{}' has invalid source_worm_subdir '{}': {err}",
                    task.name, task.source_worm_subdir
                )
            })?;
        }
        if let Some(h) = task.checkdb_hour_utc
            && h > 23
        {
            return Err(format!(
                "Restore task '{}': checkdb_hour_utc must be 0..=23 (got {h})",
                task.name
            ));
        }
        if task.source_database.trim().is_empty() {
            return Err(format!(
                "Restore task '{}': source_database must not be empty (use '*' for all databases)",
                task.name
            ));
        }
        if task.enabled
            && let Some(target_conn) = connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(task.target_connection_id.trim()) && c.enabled)
            && let Some(reason) = check_hotspare_source_collision(
                legacy_databases,
                connections,
                jobs,
                target_conn,
                &task.source_database,
                task.target_database_name.as_deref(),
            )
        {
            return Err(format!("Restore task '{}': {reason}", task.name));
        }
    }

    Ok(())
}

fn validate_job_schedule(job_name: &str, s: &JobScheduleConfig) -> Result<(), String> {
    if s.full_interval_hours == 0 || s.full_interval_hours > 744 {
        return Err(format!(
            "Job '{job_name}': full_interval_hours must be 1..=744"
        ));
    }
    if s.full_hour_utc > 23 || s.full_minute_utc > 59 {
        return Err(format!(
            "Job '{job_name}': full_hour_utc/full_minute_utc out of range"
        ));
    }
    if s.diff_start_hour_utc > 23 || s.diff_end_hour_utc > 23 || s.diff_minute_utc > 59 {
        return Err(format!(
            "Job '{job_name}': diff schedule hour/minute out of range"
        ));
    }
    if s.diff_interval_hours == 0 || s.diff_interval_hours > 24 {
        return Err(format!(
            "Job '{job_name}': diff_interval_hours must be 1..=24"
        ));
    }
    if s.log_interval_minutes == 0 || s.log_interval_minutes > 1440 || s.log_offset_minute > 59 {
        return Err(format!(
            "Job '{job_name}': log schedule interval/offset out of range"
        ));
    }
    if s.run_weekdays.iter().any(|w| !(1..=7).contains(w)) {
        return Err(format!("Job '{job_name}': run_weekdays must be 1..=7"));
    }
    if s.days_of_month.iter().any(|d| !(1..=31).contains(d)) {
        return Err(format!("Job '{job_name}': days_of_month must be 1..=31"));
    }
    if !(1..=7).contains(&s.restore_test_weekday)
        || s.restore_test_hour_utc > 23
        || s.restore_test_minute_utc > 59
    {
        return Err(format!(
            "Job '{job_name}': restore_test schedule out of range"
        ));
    }
    if s.full_interval_hours > 24 && (!s.run_weekdays.is_empty() || !s.days_of_month.is_empty()) {
        let probe_start = s
            .first_full_start_utc
            .map(|first| first - chrono::Duration::minutes(1))
            .or_else(|| DateTime::<Utc>::from_timestamp(1_767_225_600, 0))
            .unwrap_or_else(Utc::now);
        if next_job_action_after(
            s,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            probe_start,
        )
        .is_none()
        {
            return Err(format!(
                "Job '{job_name}': full backup schedule never fires within 366 days (check full_interval_hours, run_weekdays, days_of_month, and first_full_start_utc)"
            ));
        }
    }
    Ok(())
}

/// Source used to derive the compressed archive size for a pre-upload WORM locked-space estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WormEstimateBasis {
    CatalogHistory,
    UserEstimatedDbSize,
    BenchmarkProjection,
    NoneAvailable,
}

/// Combined WORM locked-space projection plus provenance metadata for UI, `doctor`, and guards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigWormLockProjection {
    pub estimate: WormLockedSpaceEstimate,
    pub basis: WormEstimateBasis,
    pub basis_source_gb: u64,
    pub compression_ratio_pct: u8,
}

/// Conservative default compressed archive ratio (percent of raw DB size) used before any
/// real backups or compression benchmarks have been recorded.
#[must_use]
pub const fn default_compression_ratio_pct(format: ArchiveFormat, level: u8) -> u8 {
    default_compression_ratio_pct_for_codec(format, level, LzLabCodec::Zstd)
}

/// Codec-aware conservative default compressed archive ratio (percent of raw DB size).
#[must_use]
pub const fn default_compression_ratio_pct_for_codec(
    format: ArchiveFormat,
    level: u8,
    lzlab_codec: LzLabCodec,
) -> u8 {
    match format {
        ArchiveFormat::None => 100,
        ArchiveFormat::SevenZip => {
            if level == 0 {
                100
            } else {
                50
            }
        }
        ArchiveFormat::Zip => {
            if level == 0 {
                100
            } else {
                60
            }
        }
        ArchiveFormat::LzLab => match lzlab_codec {
            LzLabCodec::Zstd => 38,
            LzLabCodec::ZstdFast1 => 42,
            LzLabCodec::Lz4 => 48,
        },
    }
}

/// Looks up the latest measured archive-only compression ratio (percent of raw DB size, clamped to
/// `5..=100`) matching `format` and `level` from recorded compression benchmarks, if available.
#[must_use]
pub fn benchmark_compression_ratio_pct(
    format: ArchiveFormat,
    level: u8,
    benchmarks: &[CompressionBenchmarkRecord],
) -> Option<u8> {
    benchmark_compression_ratio_pct_for_codec(format, level, LzLabCodec::Zstd, benchmarks)
}

/// Codec-aware lookup of the latest measured archive-only compression ratio from recorded benchmarks.
/// Any `.lzf`/`.lzr` parity sidecar bytes recorded on the benchmark row are subtracted so callers
/// add the target job's configured parity overhead exactly once.
#[must_use]
pub fn benchmark_compression_ratio_pct_for_codec(
    format: ArchiveFormat,
    level: u8,
    lzlab_codec: LzLabCodec,
    benchmarks: &[CompressionBenchmarkRecord],
) -> Option<u8> {
    for rec in benchmarks {
        if let Some(prof) = rec.results.iter().find(|r| {
            r.format == format
                && r.compression_ratio_percent > 0.0
                && if format == ArchiveFormat::LzLab {
                    let row_codec = r.lzlab_codec.unwrap_or_default();
                    row_codec == lzlab_codec
                        && (lzlab_codec != LzLabCodec::Zstd || r.level == level)
                } else {
                    r.level == level
                }
        }) {
            let archive_only_ratio = if prof.sidecar_size_bytes > 0 && rec.sample_size_bytes > 0 {
                let archive_only = prof
                    .archive_size_bytes
                    .saturating_sub(prof.sidecar_size_bytes);
                (archive_only as f64 / rec.sample_size_bytes as f64) * 100.0
            } else {
                prof.compression_ratio_percent
            };
            let pct = archive_only_ratio.round().clamp(5.0, 100.0) as u8;
            return Some(pct);
        }
    }
    None
}

fn build_endpoint_source_id_key(
    engine: DatabaseEngine,
    host: &str,
    port: Option<u16>,
    instance_name: Option<&str>,
    database_name: &str,
) -> String {
    let eng = match engine {
        DatabaseEngine::MsSql => "mssql",
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => "postgres",
    };
    let port_str = port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "default".to_string());
    let inst = instance_name.unwrap_or("-");
    let raw = format!("{eng}:{}:{port_str}:{inst}:{database_name}", host.trim());
    db2worm_core::source_id_key(engine, &raw)
}

fn load_recent_catalog_rows(
    cfg: &DaemonConfig,
    catalog: &CatalogStore,
) -> Vec<db2worm_catalog::CatalogBackupRow> {
    let target_scope =
        (!cfg.storage.target_id.trim().is_empty()).then_some(cfg.storage.target_id.trim());
    catalog
        .list_recent_per_timeline(target_scope, Some(cfg.storage.subdir.as_str()), 24)
        .unwrap_or_default()
}

fn manifest_matches_compression_profile(
    m: &db2worm_core::BackupManifest,
    format: ArchiveFormat,
    level: u8,
) -> bool {
    let lower = m.archive_file_name.to_ascii_lowercase();
    match format {
        ArchiveFormat::SevenZip => lower.ends_with(".7z") && m.compression_level == level,
        ArchiveFormat::Zip => lower.ends_with(".zip") && m.compression_level == level,
        ArchiveFormat::LzLab => {
            m.effective_codec() == ArchiveCodec::LzLabV1 && m.compression_level == level
        }
        ArchiveFormat::None => {
            !lower.ends_with(".7z")
                && !lower.ends_with(".zip")
                && m.effective_codec() != ArchiveCodec::LzLabV1
        }
    }
}

fn estimate_sidecar_bytes_for_artifact(archive_bytes: u64, parity_k: Option<u8>) -> u64 {
    let Some(k) = parity_k else {
        return 0;
    };
    if archive_bytes == 0 {
        return 0;
    }
    estimate_lzlab_lzf_bytes(archive_bytes, k)
        .unwrap_or_else(|_| archive_bytes.saturating_mul(lzlab_parity_overhead_bps(k)) / 10_000)
}

fn add_sidecar_to_artifact(archive_bytes: u64, parity_k: Option<u8>) -> u64 {
    archive_bytes.saturating_add(estimate_sidecar_bytes_for_artifact(archive_bytes, parity_k))
}

fn projected_archive_and_protected_bytes(
    m: &db2worm_core::BackupManifest,
    target_format: ArchiveFormat,
    target_level: u8,
    target_ratio_pct: u8,
    target_parity_k: Option<u8>,
) -> (u64, u64) {
    let matches_profile = manifest_matches_compression_profile(m, target_format, target_level);
    let base = if matches_profile {
        m.archive_size_bytes
    } else if m.original_size_bytes > 0 {
        (m.original_size_bytes
            .saturating_mul(u64::from(target_ratio_pct))
            / 100)
            .max(1)
    } else {
        m.archive_size_bytes
    };
    let sidecar = match target_parity_k {
        None => 0,
        Some(k) => {
            if matches_profile
                && let Some(sc) = m.recovery_sidecar.as_ref()
                && sc.parity_k == k
            {
                sc.size_bytes
            } else {
                estimate_sidecar_bytes_for_artifact(base, Some(k))
            }
        }
    };
    (base, base.saturating_add(sidecar))
}

type TimelineKey = (String, String, String);

struct CatalogSizeSummary {
    full_archive_base: u64,
    full_archive: u64,
    diff_archive: u64,
    log_archive: u64,
    fallback_diff_total: u64,
    fallback_log_total: u64,
    full_raw: u64,
    covered_full_dbs: usize,
}

fn aggregate_per_db_catalog_sizes(
    latest_full: &HashMap<TimelineKey, (u64, u64, u64)>,
    latest_diff: &HashMap<TimelineKey, u64>,
    log_sums: &HashMap<TimelineKey, (u64, u64)>,
    logs_per_day: u32,
    target_parity_k: Option<u8>,
) -> CatalogSizeSummary {
    let covered_full_dbs = latest_full.len();
    let full_archive_base = latest_full
        .values()
        .fold(0u64, |acc, &(base, _, _)| acc.saturating_add(base));
    let full_archive = latest_full
        .values()
        .fold(0u64, |acc, &(_, prot, _)| acc.saturating_add(prot));
    let full_raw = latest_full
        .values()
        .fold(0u64, |acc, &(_, _, raw)| acc.saturating_add(raw));
    let fallback_diff_total = latest_full.values().fold(0u64, |acc, &(base, _, _)| {
        acc.saturating_add(add_sidecar_to_artifact(
            fallback_diff_archive_bytes(base),
            target_parity_k,
        ))
    });
    let fallback_log_total = latest_full.values().fold(0u64, |acc, &(base, _, _)| {
        acc.saturating_add(add_sidecar_to_artifact(
            fallback_log_archive_bytes(base, logs_per_day),
            target_parity_k,
        ))
    });

    // Fill missing per-database DIFF/LOG history from each uncovered database's FULL archive
    // before aggregating so partial DIFF/LOG history never drops newly added databases.
    let diff_archive = if latest_diff.is_empty() {
        0
    } else {
        let mut total = latest_diff
            .values()
            .fold(0u64, |acc, &arch| acc.saturating_add(arch));
        for (key, &(base_full, _, _)) in latest_full {
            if !latest_diff.contains_key(key) {
                total = total.saturating_add(add_sidecar_to_artifact(
                    fallback_diff_archive_bytes(base_full),
                    target_parity_k,
                ));
            }
        }
        total
    };

    let log_archive = if log_sums.is_empty() {
        0
    } else {
        let mut total = log_sums.values().fold(0u64, |acc, &(sum, cnt)| {
            acc.saturating_add(sum / cnt.max(1))
        });
        for (key, &(base_full, _, _)) in latest_full {
            if !log_sums.contains_key(key) {
                total = total.saturating_add(add_sidecar_to_artifact(
                    fallback_log_archive_bytes(base_full, logs_per_day),
                    target_parity_k,
                ));
            }
        }
        total
    };

    CatalogSizeSummary {
        full_archive_base,
        full_archive,
        diff_archive,
        log_archive,
        fallback_diff_total,
        fallback_log_total,
        full_raw,
        covered_full_dbs,
    }
}

#[allow(clippy::too_many_arguments)]
fn catalog_archive_sizes_for_connection(
    rows: &[db2worm_catalog::CatalogBackupRow],
    conn: &DbmsConnectionConfig,
    allowed_db_keys: Option<&HashSet<String>>,
    target_format: ArchiveFormat,
    target_level: u8,
    target_ratio_pct: u8,
    target_parity_k: Option<u8>,
    logs_per_day: u32,
) -> CatalogSizeSummary {
    let mut latest_full: HashMap<TimelineKey, (u64, u64, u64)> = HashMap::new();
    let mut latest_diff: HashMap<TimelineKey, u64> = HashMap::new();
    let mut log_sums: HashMap<TimelineKey, (u64, u64)> = HashMap::new();
    for row in rows {
        let m = &row.manifest;
        if m.engine != conn.engine {
            continue;
        }
        let dkey = db_name_key(m.engine, &m.database_name);
        if let Some(allowed) = allowed_db_keys
            && !allowed.contains(&dkey)
        {
            continue;
        }
        let Some(src_raw) = m
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let src_key = db2worm_core::source_id_key(m.engine, src_raw);
        let expected = build_endpoint_source_id_key(
            conn.engine,
            &conn.host,
            conn.port,
            conn.instance_name.as_deref(),
            &m.database_name,
        );
        if src_key != expected {
            continue;
        }
        let (base_bytes, prot_bytes) = projected_archive_and_protected_bytes(
            m,
            target_format,
            target_level,
            target_ratio_pct,
            target_parity_k,
        );
        let map_key = (format!("{:?}", m.engine), src_key, dkey);
        match m.backup_kind {
            BackupKind::Full => {
                latest_full.entry(map_key).or_insert((
                    base_bytes,
                    prot_bytes,
                    m.original_size_bytes,
                ));
            }
            BackupKind::Diff => {
                latest_diff.entry(map_key).or_insert(prot_bytes);
            }
            BackupKind::Log => {
                let entry = log_sums.entry(map_key).or_insert((0, 0));
                if entry.1 < 24 {
                    entry.0 = entry.0.saturating_add(prot_bytes);
                    entry.1 += 1;
                }
            }
        }
    }
    aggregate_per_db_catalog_sizes(
        &latest_full,
        &latest_diff,
        &log_sums,
        logs_per_day,
        target_parity_k,
    )
}

fn catalog_archive_sizes_for_legacy_targets(
    rows: &[db2worm_catalog::CatalogBackupRow],
    targets: &[&DatabaseTargetConfig],
    logs_per_day: u32,
) -> CatalogSizeSummary {
    let allowed_sources: HashSet<(String, String)> = targets
        .iter()
        .map(|db| {
            (
                format!("{:?}", db.engine),
                build_endpoint_source_id_key(
                    db.engine,
                    &db.host,
                    db.port,
                    db.instance_name.as_deref(),
                    &db.name,
                ),
            )
        })
        .collect();
    let mut latest_full: HashMap<TimelineKey, (u64, u64, u64)> = HashMap::new();
    let mut latest_diff: HashMap<TimelineKey, u64> = HashMap::new();
    let mut log_sums: HashMap<TimelineKey, (u64, u64)> = HashMap::new();
    for row in rows {
        let m = &row.manifest;
        let Some(src_raw) = m
            .source_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let eng_key = format!("{:?}", m.engine);
        let src_key = db2worm_core::source_id_key(m.engine, src_raw);
        if !allowed_sources.contains(&(eng_key.clone(), src_key.clone())) {
            continue;
        }
        let dkey = db_name_key(m.engine, &m.database_name);
        let map_key = (eng_key, src_key, dkey);
        match m.backup_kind {
            BackupKind::Full => {
                latest_full.entry(map_key).or_insert((
                    m.archive_size_bytes,
                    m.archive_size_bytes,
                    m.original_size_bytes,
                ));
            }
            BackupKind::Diff => {
                latest_diff.entry(map_key).or_insert(m.archive_size_bytes);
            }
            BackupKind::Log => {
                let entry = log_sums.entry(map_key).or_insert((0, 0));
                if entry.1 < 24 {
                    entry.0 = entry.0.saturating_add(m.archive_size_bytes);
                    entry.1 += 1;
                }
            }
        }
    }
    aggregate_per_db_catalog_sizes(&latest_full, &latest_diff, &log_sums, logs_per_day, None)
}

/// Maximum window size scanned directly day-by-day (10 years); bounds ring-buffer memory (`<= 87 KiB`).
const EXACT_SCAN_MAX_LOCK_DAYS: usize = 3660;

#[allow(clippy::too_many_arguments)]
fn peak_job_runs_in_window_slice(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    start_date: chrono::NaiveDate,
    window_days: usize,
    scan_days: usize,
    diff_enabled: bool,
    diffs_per_day: u32,
    log_enabled: bool,
    logs_per_day: u32,
    full_bytes: u64,
    diff_bytes: u64,
    log_bytes: u64,
) -> (u64, u64, u64) {
    if window_days == 0 || window_days > EXACT_SCAN_MAX_LOCK_DAYS || scan_days < window_days {
        return (0, 0, 0);
    }
    let full_action = match mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let full_hour = sched.full_hour_utc.min(23);
    let full_min = sched.full_minute_utc.min(59);
    let fulls_per_matching_day = if sched.full_interval_hours <= 24 {
        24u64.div_ceil(u64::from(sched.full_interval_hours.max(1)))
    } else {
        1
    };
    let diff_hour = sched.diff_start_hour_utc.min(23);
    let diff_min = sched.diff_minute_utc.min(59);
    let first_log_min = if sched.log_interval_minutes > 0 {
        sched.log_offset_minute % sched.log_interval_minutes
    } else {
        1440
    };

    // Fixed-cap ring buffer keeps heap allocation strictly bounded (`<= 3660 * 24` bytes)
    // regardless of how many calendar cycle days are scanned.
    let ring_len = window_days.clamp(1, EXACT_SCAN_MAX_LOCK_DAYS);
    let mut ring: Vec<(u64, u64, u64)> = vec![(0, 0, 0); ring_len];
    let mut cur_f = 0u64;
    let mut cur_d = 0u64;
    let mut cur_l = 0u64;
    let mut best = (0u64, 0u64, 0u64);
    let mut best_score: u128 = 0;

    for idx in 0..scan_days {
        let Some(date) = start_date.checked_add_days(chrono::Days::new(idx as u64)) else {
            break;
        };
        let f = date
            .and_hms_opt(full_hour, full_min, 0)
            .map(|ndt| ndt.and_utc())
            .filter(|&dt| job_action_matches_at(sched, mode, full_action, dt))
            .map_or(0, |_| fulls_per_matching_day);
        let d = if diff_enabled && diffs_per_day > 0 {
            date.and_hms_opt(diff_hour, diff_min, 0)
                .map(|ndt| ndt.and_utc())
                .filter(|&dt| {
                    job_action_matches_at(
                        sched,
                        OperatingMode::Production,
                        ScheduledAction::Diff,
                        dt,
                    )
                })
                .map_or(0, |_| u64::from(diffs_per_day))
        } else {
            0
        };
        let l = if log_enabled && logs_per_day > 0 && first_log_min < 1440 {
            date.and_hms_opt(first_log_min / 60, first_log_min % 60, 0)
                .map(|ndt| ndt.and_utc())
                .filter(|&dt| {
                    job_action_matches_at(
                        sched,
                        OperatingMode::Production,
                        ScheduledAction::Log,
                        dt,
                    )
                })
                .map_or(0, |_| u64::from(logs_per_day))
        } else {
            0
        };
        let slot = idx % ring_len;
        if idx >= ring_len {
            let (of, od, ol) = ring[slot];
            cur_f = cur_f.saturating_sub(of);
            cur_d = cur_d.saturating_sub(od);
            cur_l = cur_l.saturating_sub(ol);
        }
        ring[slot] = (f, d, l);
        cur_f = cur_f.saturating_add(f);
        cur_d = cur_d.saturating_add(d);
        cur_l = cur_l.saturating_add(l);
        if idx + 1 >= ring_len {
            let score = u128::from(cur_f)
                .saturating_mul(u128::from(full_bytes))
                .saturating_add(u128::from(cur_d).saturating_mul(u128::from(diff_bytes)))
                .saturating_add(u128::from(cur_l).saturating_mul(u128::from(log_bytes)));
            if score > best_score
                || (score == best_score
                    && cur_f.saturating_add(cur_d).saturating_add(cur_l)
                        > best.0.saturating_add(best.1).saturating_add(best.2))
            {
                best_score = score;
                best = (cur_f, cur_d, cur_l);
            }
        }
    }
    best
}

fn schedule_recurrence_days(sched: &JobScheduleConfig) -> usize {
    if sched.days_of_month.is_empty() {
        // Without day-of-month selectors, period is `lcm(7, interval_days) <= 7 * 31 = 217 <= 366`.
        return 366;
    }
    let mut weekday_mask: u8 = 0;
    for &w in &sched.run_weekdays {
        if (1..=7).contains(&w) {
            weekday_mask |= 1 << (w - 1);
        }
    }
    let strict_weekday_subset = weekday_mask != 0 && weekday_mask != 0b0111_1111;
    let interval_anchored = sched.full_interval_hours > 24
        && sched.full_interval_hours != 168
        && sched.full_interval_hours < 672;
    if strict_weekday_subset {
        // Complete Gregorian (weekday, day-of-month, leap-year) cycle is 28 years (10,227 days);
        // double to 56 years (20,454 days) when combined with multi-day interval parity.
        if interval_anchored { 20_454 } else { 10_227 }
    } else if interval_anchored {
        10_227
    } else {
        // 4-year leap cycle covers every month length including Feb 29.
        1_461
    }
}

/// Computes the peak simultaneous `(full_count, diff_count, log_count)` locked within any
/// `worm_lock_days` sliding window by directly evaluating `job_action_matches_at` (Single Source
/// of Truth — covers full Gregorian calendar cycles, cluster dates, multi-day rounding, and anchors).
#[allow(clippy::too_many_arguments)]
fn peak_job_runs_in_worm_window(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    worm_lock_days: u32,
    diff_enabled: bool,
    diffs_per_day: u32,
    log_enabled: bool,
    logs_per_day: u32,
    full_bytes: u64,
    diff_bytes: u64,
    log_bytes: u64,
) -> (u64, u64, u64) {
    if worm_lock_days == 0 || full_bytes == 0 {
        return (0, 0, 0);
    }
    let today = Utc::now().date_naive();
    let start_date = sched
        .first_full_start_utc
        .map(|dt| dt.date_naive().max(today))
        .unwrap_or(today);
    let cycle_days = schedule_recurrence_days(sched);
    if (worm_lock_days as usize) <= EXACT_SCAN_MAX_LOCK_DAYS {
        let w = worm_lock_days as usize;
        peak_job_runs_in_window_slice(
            sched,
            mode,
            start_date,
            w,
            w + cycle_days,
            diff_enabled,
            diffs_per_day,
            log_enabled,
            logs_per_day,
            full_bytes,
            diff_bytes,
            log_bytes,
        )
    } else {
        const FOUR_YEAR_CHUNK: usize = 1_461;
        let cycles = u64::from(worm_lock_days / (FOUR_YEAR_CHUNK as u32));
        let rem = (worm_lock_days % (FOUR_YEAR_CHUNK as u32)) as usize;
        let (fy, dy, ly) = peak_job_runs_in_window_slice(
            sched,
            mode,
            start_date,
            FOUR_YEAR_CHUNK,
            FOUR_YEAR_CHUNK + cycle_days,
            diff_enabled,
            diffs_per_day,
            log_enabled,
            logs_per_day,
            full_bytes,
            diff_bytes,
            log_bytes,
        );
        let (fr, dr, lr) = if rem > 0 {
            peak_job_runs_in_window_slice(
                sched,
                mode,
                start_date,
                rem,
                rem + cycle_days,
                diff_enabled,
                diffs_per_day,
                log_enabled,
                logs_per_day,
                full_bytes,
                diff_bytes,
                log_bytes,
            )
        } else {
            (0, 0, 0)
        };
        (
            fy.saturating_mul(cycles).saturating_add(fr),
            dy.saturating_mul(cycles).saturating_add(dr),
            ly.saturating_mul(cycles).saturating_add(lr),
        )
    }
}

fn estimate_job_worm_locked_space_with_rows(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    mode: OperatingMode,
    recent_rows: &[db2worm_catalog::CatalogBackupRow],
    used_bytes: u64,
    benchmarks: &[CompressionBenchmarkRecord],
) -> ConfigWormLockProjection {
    let quota_bytes = cfg.storage.quota_gb.saturating_mul(GIB);
    let conn = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id));
    let engine = conn.map(|c| c.engine).unwrap_or(DatabaseEngine::MsSql);
    let is_mssql = engine == DatabaseEngine::MsSql;

    let prod = mode == OperatingMode::Production;
    let diff_enabled = prod && is_mssql && job.schedule.diff_enabled;
    let diffs_per_day = if diff_enabled {
        count_diff_runs_per_day(
            job.schedule.diff_start_hour_utc,
            job.schedule.diff_end_hour_utc,
            job.schedule.diff_interval_hours,
        )
    } else {
        0
    };
    let log_enabled = prod && is_mssql && job.schedule.log_enabled;
    let logs_per_day = if log_enabled {
        count_log_runs_per_day(
            job.schedule.log_interval_minutes,
            job.schedule.log_offset_minute,
        )
    } else {
        0
    };

    let effective_level = if job.compression.format == ArchiveFormat::LzLab {
        job.compression.lzlab_zstd_level
    } else {
        job.compression.level
    };
    let ratio_pct = benchmark_compression_ratio_pct_for_codec(
        job.compression.format,
        effective_level,
        job.compression.lzlab_codec,
        benchmarks,
    )
    .unwrap_or_else(|| {
        default_compression_ratio_pct_for_codec(
            job.compression.format,
            effective_level,
            job.compression.lzlab_codec,
        )
    });

    let allowed_keys: Option<HashSet<String>> = if job.selection_mode
        == DatabaseSelectionMode::Selected
        && !job.selected_databases.is_empty()
    {
        Some(
            job.selected_databases
                .iter()
                .map(|s| db_name_key(engine, s))
                .collect(),
        )
    } else {
        None
    };

    let effective_parity_k = job.compression.recovery_parity_k.or_else(|| {
        (job.compression.format == ArchiveFormat::LzLab).then_some(LZLAB_DEFAULT_PARITY_K)
    });

    let cat = conn
        .map(|c| {
            catalog_archive_sizes_for_connection(
                recent_rows,
                c,
                allowed_keys.as_ref(),
                job.compression.format,
                effective_level,
                ratio_pct,
                effective_parity_k,
                logs_per_day,
            )
        })
        .unwrap_or(CatalogSizeSummary {
            full_archive_base: 0,
            full_archive: 0,
            diff_archive: 0,
            log_archive: 0,
            fallback_diff_total: 0,
            fallback_log_total: 0,
            full_raw: 0,
            covered_full_dbs: 0,
        });

    let all_selected_covered = allowed_keys
        .as_ref()
        .is_none_or(|keys| cat.covered_full_dbs >= keys.len());
    let user_full_bytes = job.estimated_db_size_gb.filter(|&gb| gb > 0).map(|est_gb| {
        let b = est_gb
            .saturating_mul(GIB)
            .saturating_mul(u64::from(ratio_pct))
            / 100;
        (b.max(1), est_gb)
    });
    let bench_full_bytes = benchmarks
        .first()
        .filter(|b| b.projected_db_gb > 0)
        .map(|bench| {
            let b = bench
                .projected_db_gb
                .saturating_mul(GIB)
                .saturating_mul(u64::from(ratio_pct))
                / 100;
            (b.max(1), bench.projected_db_gb)
        });

    let (total_full_base, basis, basis_source_gb) =
        if cat.full_archive_base > 0 && all_selected_covered {
            let raw_gb = cat.full_raw.div_ceil(GIB).max(1);
            (
                cat.full_archive_base,
                WormEstimateBasis::CatalogHistory,
                raw_gb,
            )
        } else if cat.full_archive_base > 0 {
            // Partial catalog history (e.g. a large new DB was added alongside a small backed-up DB):
            // never drop the operator's total size estimate or benchmark fallback below what it projects!
            if let Some((u_bytes, est_gb)) = user_full_bytes
                && u_bytes > cat.full_archive_base
            {
                (u_bytes, WormEstimateBasis::UserEstimatedDbSize, est_gb)
            } else if user_full_bytes.is_none()
                && let Some((b_bytes, b_gb)) = bench_full_bytes
                && b_bytes > cat.full_archive_base
            {
                (b_bytes, WormEstimateBasis::BenchmarkProjection, b_gb)
            } else {
                let raw_gb = cat.full_raw.div_ceil(GIB).max(1);
                (
                    cat.full_archive_base,
                    WormEstimateBasis::CatalogHistory,
                    raw_gb,
                )
            }
        } else if let Some((u_bytes, est_gb)) = user_full_bytes {
            (u_bytes, WormEstimateBasis::UserEstimatedDbSize, est_gb)
        } else if let Some((b_bytes, b_gb)) = bench_full_bytes {
            (b_bytes, WormEstimateBasis::BenchmarkProjection, b_gb)
        } else {
            (0, WormEstimateBasis::NoneAvailable, 0)
        };

    // Account for LZLab minimum parity-group sizes (`estimate_lzlab_lzf_bytes`, ~1 MiB+ per small
    // artifact) per database/artifact rather than percentage-only scaling so frequent small LOGs
    // or partial catalog histories never understate locked WORM storage.
    let uncovered_full_base = total_full_base.saturating_sub(cat.full_archive_base);
    let uncovered_dbs = allowed_keys
        .as_ref()
        .map(|k| k.len().saturating_sub(cat.covered_full_dbs).max(1))
        .unwrap_or(1) as u64;
    let (uncovered_full_protected, uncovered_diff_protected, uncovered_log_protected) =
        if uncovered_full_base == 0 {
            (0, 0, 0)
        } else if effective_parity_k.is_none() {
            (
                uncovered_full_base,
                fallback_diff_archive_bytes(uncovered_full_base),
                fallback_log_archive_bytes(uncovered_full_base, logs_per_day),
            )
        } else {
            let base_each = uncovered_full_base / uncovered_dbs;
            let rem = uncovered_full_base % uncovered_dbs;
            let first_full = base_each.saturating_add(rem);
            let full_tot = add_sidecar_to_artifact(first_full, effective_parity_k).saturating_add(
                uncovered_dbs
                    .saturating_sub(1)
                    .saturating_mul(add_sidecar_to_artifact(base_each, effective_parity_k)),
            );
            let diff_tot = add_sidecar_to_artifact(
                fallback_diff_archive_bytes(first_full),
                effective_parity_k,
            )
            .saturating_add(uncovered_dbs.saturating_sub(1).saturating_mul(
                add_sidecar_to_artifact(fallback_diff_archive_bytes(base_each), effective_parity_k),
            ));
            let log_tot = add_sidecar_to_artifact(
                fallback_log_archive_bytes(first_full, logs_per_day),
                effective_parity_k,
            )
            .saturating_add(uncovered_dbs.saturating_sub(1).saturating_mul(
                add_sidecar_to_artifact(
                    fallback_log_archive_bytes(base_each, logs_per_day),
                    effective_parity_k,
                ),
            ));
            (full_tot, diff_tot, log_tot)
        };

    let full_archive_bytes = cat.full_archive.saturating_add(uncovered_full_protected);
    let diff_archive_bytes = if cat.diff_archive > 0 {
        cat.diff_archive.saturating_add(uncovered_diff_protected)
    } else if effective_parity_k.is_some() && total_full_base > 0 {
        cat.fallback_diff_total
            .saturating_add(uncovered_diff_protected)
    } else {
        0
    };
    let log_archive_bytes = if cat.log_archive > 0 {
        cat.log_archive.saturating_add(uncovered_log_protected)
    } else if effective_parity_k.is_some() && total_full_base > 0 {
        cat.fallback_log_total
            .saturating_add(uncovered_log_protected)
    } else {
        0
    };
    let effective_diff_bytes = if diff_archive_bytes > 0 {
        diff_archive_bytes
    } else {
        fallback_diff_archive_bytes(full_archive_bytes)
    };
    let effective_log_bytes = if log_archive_bytes > 0 {
        log_archive_bytes
    } else {
        fallback_log_archive_bytes(full_archive_bytes, logs_per_day)
    };
    let (full_count, diff_count, log_count) = peak_job_runs_in_worm_window(
        &job.schedule,
        mode,
        cfg.storage.worm_lock_days,
        diff_enabled,
        diffs_per_day,
        log_enabled,
        logs_per_day,
        full_archive_bytes,
        effective_diff_bytes,
        effective_log_bytes,
    );

    let estimate = estimate_worm_locked_space(&WormScheduleInput {
        worm_lock_days: cfg.storage.worm_lock_days,
        quota_bytes,
        used_bytes,
        full_count,
        full_archive_bytes,
        diff_count,
        diff_archive_bytes,
        log_count,
        logs_per_day,
        log_archive_bytes,
    });

    ConfigWormLockProjection {
        estimate,
        basis,
        basis_source_gb,
        compression_ratio_pct: ratio_pct,
    }
}

/// Estimates WORM locked storage over `cfg.storage.worm_lock_days` for a single backup job.
#[must_use]
pub fn estimate_job_worm_locked_space(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    mode: OperatingMode,
    catalog: Option<&CatalogStore>,
    used_bytes: u64,
    benchmarks: &[CompressionBenchmarkRecord],
) -> ConfigWormLockProjection {
    let recent_rows = catalog
        .map(|c| load_recent_catalog_rows(cfg, c))
        .unwrap_or_default();
    estimate_job_worm_locked_space_with_rows(cfg, job, mode, &recent_rows, used_bytes, benchmarks)
}

/// Estimates combined WORM locked storage across ALL enabled named jobs AND any enabled legacy
/// `[[databases]]` schedules (matching the daemon scheduler, which dispatches both) under
/// `mode_override.unwrap_or(cfg.mode)`.
#[must_use]
pub fn estimate_daemon_worm_locked_space(
    cfg: &DaemonConfig,
    mode_override: Option<OperatingMode>,
    catalog: Option<&CatalogStore>,
    benchmarks: &[CompressionBenchmarkRecord],
) -> ConfigWormLockProjection {
    let mode = mode_override.unwrap_or(cfg.mode);
    let quota_bytes = cfg.storage.quota_gb.saturating_mul(GIB);
    let target_scope =
        (!cfg.storage.target_id.trim().is_empty()).then_some(cfg.storage.target_id.trim());
    let used_bytes = catalog
        .and_then(|c| c.active_storage_totals_for_target(target_scope).ok())
        .map(|(_, bytes)| bytes)
        .unwrap_or(0);
    let free_quota_bytes = quota_bytes.saturating_sub(used_bytes);
    let recent_rows = catalog
        .map(|c| load_recent_catalog_rows(cfg, c))
        .unwrap_or_default();

    let mut full_count = 0u64;
    let mut diff_count = 0u64;
    let mut log_count = 0u64;
    let mut full_locked_bytes = 0u64;
    let mut diff_locked_bytes = 0u64;
    let mut log_locked_bytes = 0u64;
    let mut basis = WormEstimateBasis::NoneAvailable;
    let mut basis_source_gb = 0u64;
    let mut ratio_pct = 50u8;

    let mut merge_proj = |proj: ConfigWormLockProjection| {
        full_count = full_count.saturating_add(proj.estimate.full_count);
        diff_count = diff_count.saturating_add(proj.estimate.diff_count);
        log_count = log_count.saturating_add(proj.estimate.log_count);
        full_locked_bytes = full_locked_bytes.saturating_add(proj.estimate.full_locked_bytes);
        diff_locked_bytes = diff_locked_bytes.saturating_add(proj.estimate.diff_locked_bytes);
        log_locked_bytes = log_locked_bytes.saturating_add(proj.estimate.log_locked_bytes);
        basis_source_gb = basis_source_gb.saturating_add(proj.basis_source_gb);
        if proj.basis != WormEstimateBasis::NoneAvailable {
            ratio_pct = proj.compression_ratio_pct;
            if basis == WormEstimateBasis::NoneAvailable
                || proj.basis == WormEstimateBasis::CatalogHistory
            {
                basis = proj.basis;
            }
        }
    };

    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        merge_proj(estimate_job_worm_locked_space_with_rows(
            cfg,
            job,
            mode,
            &recent_rows,
            used_bytes,
            benchmarks,
        ));
    }

    // Also include enabled legacy `[[databases]]` + `[schedule]` because the daemon scheduler
    // dispatches legacy targets independently alongside named `[[jobs]]`.
    // Estimate MS SQL and PostgreSQL separately so PostgreSQL FULL bytes never inflate MS SQL
    // DIFF/LOG fallbacks (executor.rs excludes PostgreSQL from DIFF/LOG actions).
    let enabled_legacy: Vec<&DatabaseTargetConfig> =
        cfg.databases.iter().filter(|d| d.enabled).collect();
    if !enabled_legacy.is_empty() {
        let legacy_ratio =
            benchmark_compression_ratio_pct(ArchiveFormat::SevenZip, 3, benchmarks).unwrap_or(50);
        let prod = mode == OperatingMode::Production;
        let mssql_legacy: Vec<&DatabaseTargetConfig> = enabled_legacy
            .iter()
            .copied()
            .filter(|d| d.engine == DatabaseEngine::MsSql)
            .collect();
        let pg_legacy: Vec<&DatabaseTargetConfig> = enabled_legacy
            .iter()
            .copied()
            .filter(|d| d.engine == DatabaseEngine::PostgreSql)
            .collect();
        let mut any_legacy_catalog = false;
        for (engine_targets, is_mssql_group) in [(&mssql_legacy, true), (&pg_legacy, false)] {
            if engine_targets.is_empty() {
                continue;
            }
            let diff_enabled = prod && is_mssql_group && cfg.schedule.diff_interval_hours > 0;
            let diffs_per_day = if diff_enabled {
                count_diff_runs_per_day(
                    cfg.schedule.diff_start_hour_utc,
                    cfg.schedule.diff_end_hour_utc,
                    cfg.schedule.diff_interval_hours,
                )
            } else {
                0
            };
            let log_enabled = prod && is_mssql_group && cfg.schedule.log_interval_minutes > 0;
            let logs_per_day = if log_enabled {
                count_log_runs_per_day(
                    cfg.schedule.log_interval_minutes,
                    cfg.schedule.log_offset_minute,
                )
            } else {
                0
            };
            let legacy_cat = catalog_archive_sizes_for_legacy_targets(
                &recent_rows,
                engine_targets,
                logs_per_day,
            );
            if legacy_cat.full_archive == 0 {
                continue;
            }
            any_legacy_catalog = true;
            let lock_days = u64::from(cfg.storage.worm_lock_days);
            let estimate = estimate_worm_locked_space(&WormScheduleInput {
                worm_lock_days: cfg.storage.worm_lock_days,
                quota_bytes,
                used_bytes,
                full_count: lock_days,
                full_archive_bytes: legacy_cat.full_archive,
                diff_count: if diff_enabled {
                    lock_days.saturating_mul(u64::from(diffs_per_day))
                } else {
                    0
                },
                diff_archive_bytes: legacy_cat.diff_archive,
                log_count: if log_enabled {
                    lock_days.saturating_mul(u64::from(logs_per_day))
                } else {
                    0
                },
                logs_per_day,
                log_archive_bytes: legacy_cat.log_archive,
            });
            merge_proj(ConfigWormLockProjection {
                estimate,
                basis: WormEstimateBasis::CatalogHistory,
                basis_source_gb: legacy_cat.full_raw.div_ceil(GIB).max(1),
                compression_ratio_pct: legacy_ratio,
            });
        }
        // Before any legacy catalog history exists, fall back once to the latest benchmark projection.
        if !any_legacy_catalog
            && let Some(bench) = benchmarks.first().filter(|b| b.projected_db_gb > 0)
        {
            let full_bytes = (bench
                .projected_db_gb
                .saturating_mul(GIB)
                .saturating_mul(u64::from(legacy_ratio))
                / 100)
                .max(1);
            let has_mssql = !mssql_legacy.is_empty();
            let diff_enabled = prod && has_mssql && cfg.schedule.diff_interval_hours > 0;
            let diffs_per_day = if diff_enabled {
                count_diff_runs_per_day(
                    cfg.schedule.diff_start_hour_utc,
                    cfg.schedule.diff_end_hour_utc,
                    cfg.schedule.diff_interval_hours,
                )
            } else {
                0
            };
            let log_enabled = prod && has_mssql && cfg.schedule.log_interval_minutes > 0;
            let logs_per_day = if log_enabled {
                count_log_runs_per_day(
                    cfg.schedule.log_interval_minutes,
                    cfg.schedule.log_offset_minute,
                )
            } else {
                0
            };
            let lock_days = u64::from(cfg.storage.worm_lock_days);
            let estimate = estimate_worm_locked_space(&WormScheduleInput {
                worm_lock_days: cfg.storage.worm_lock_days,
                quota_bytes,
                used_bytes,
                full_count: lock_days,
                full_archive_bytes: full_bytes,
                diff_count: if diff_enabled {
                    lock_days.saturating_mul(u64::from(diffs_per_day))
                } else {
                    0
                },
                diff_archive_bytes: 0,
                log_count: if log_enabled {
                    lock_days.saturating_mul(u64::from(logs_per_day))
                } else {
                    0
                },
                logs_per_day,
                log_archive_bytes: 0,
            });
            merge_proj(ConfigWormLockProjection {
                estimate,
                basis: WormEstimateBasis::BenchmarkProjection,
                basis_source_gb: bench.projected_db_gb,
                compression_ratio_pct: legacy_ratio,
            });
        }
    }

    let estimated_locked_bytes = full_locked_bytes
        .saturating_add(diff_locked_bytes)
        .saturating_add(log_locked_bytes);
    let pct_free = if estimated_locked_bytes == 0 {
        0
    } else {
        u128::from(estimated_locked_bytes)
            .saturating_mul(100)
            .checked_div(u128::from(free_quota_bytes))
            .map_or(u16::MAX, |p| {
                u16::try_from(p.min(u128::from(u16::MAX))).unwrap_or(u16::MAX)
            })
    };
    let pct_total = if estimated_locked_bytes == 0 {
        0
    } else {
        u128::from(estimated_locked_bytes)
            .saturating_mul(100)
            .checked_div(u128::from(quota_bytes))
            .map_or(u16::MAX, |p| {
                u16::try_from(p.min(u128::from(u16::MAX))).unwrap_or(u16::MAX)
            })
    };
    let exceeds_warn_threshold = estimated_locked_bytes > 0
        && u128::from(estimated_locked_bytes).saturating_mul(100)
            >= u128::from(free_quota_bytes)
                .saturating_mul(u128::from(WORM_LOCK_WARN_FREE_QUOTA_PERCENT));

    ConfigWormLockProjection {
        estimate: WormLockedSpaceEstimate {
            worm_lock_days: cfg.storage.worm_lock_days,
            full_count,
            diff_count,
            log_count,
            full_locked_bytes,
            diff_locked_bytes,
            log_locked_bytes,
            estimated_locked_bytes,
            quota_bytes,
            used_bytes,
            free_quota_bytes,
            pct_of_free_quota: pct_free,
            pct_of_total_quota: pct_total,
            exceeds_warn_threshold,
            exceeds_free_quota: estimated_locked_bytes > free_quota_bytes,
            exceeds_total_quota: estimated_locked_bytes > quota_bytes,
        },
        basis,
        basis_source_gb,
        compression_ratio_pct: ratio_pct,
    }
}

/// Estimates combined WORM locked storage for all schedules OTHER than `exclude_job_id`
/// (other enabled named jobs + any enabled legacy `[[databases]]`), so the Job Editor and Setup
/// Wizard live previews accurately combine existing locked commitments with the draft being edited.
#[must_use]
pub fn estimate_daemon_worm_locked_space_excluding_job(
    cfg: &DaemonConfig,
    exclude_job_id: Option<&str>,
    mode_override: Option<OperatingMode>,
    catalog: Option<&CatalogStore>,
    benchmarks: &[CompressionBenchmarkRecord],
) -> ConfigWormLockProjection {
    let mut others = cfg.clone();
    if let Some(ex) = exclude_job_id.map(str::trim).filter(|s| !s.is_empty()) {
        others.jobs.retain(|j| !j.id.eq_ignore_ascii_case(ex));
    }
    estimate_daemon_worm_locked_space(&others, mode_override, catalog, benchmarks)
}

/// Formats a concise EN/DE human-readable summary of a `ConfigWormLockProjection`.
#[must_use]
pub fn format_worm_locked_space_summary(proj: &ConfigWormLockProjection, locale: Locale) -> String {
    let e = &proj.estimate;
    if e.worm_lock_days == 0 {
        return match locale {
            Locale::De => "WORM-Sperre = 0 Tage (keine Sperrbindung)".to_string(),
            Locale::En => "WORM lock = 0 days (no lock-period accumulation)".to_string(),
        };
    }
    if e.estimated_locked_bytes == 0 {
        let quota_gb = e.quota_bytes / GIB;
        return match locale {
            Locale::De => format!(
                "Noch keine DB-Größe/Archivhistorie (Sperre {}d, NAS-Kontingent {} GiB) — DB-Größe im Job eintragen oder erst im 7-Tage-Testordner starten",
                e.worm_lock_days, quota_gb
            ),
            Locale::En => format!(
                "No DB size or archive history yet ({}d lock, {} GiB NAS quota) — enter estimated DB size in the job or start in a 7-day trial folder",
                e.worm_lock_days, quota_gb
            ),
        };
    }
    let locked_gb = e.estimated_locked_bytes.div_ceil(GIB);
    let free_gb = e.free_quota_bytes / GIB;
    let quota_gb = e.quota_bytes / GIB;
    let pct_str = if e.pct_of_free_quota == u16::MAX {
        ">999%".to_string()
    } else {
        format!("{}%", e.pct_of_free_quota)
    };
    let basis_label = match (proj.basis, locale) {
        (WormEstimateBasis::CatalogHistory, Locale::De) => "Archivhistorie",
        (WormEstimateBasis::CatalogHistory, Locale::En) => "archive history",
        (WormEstimateBasis::UserEstimatedDbSize, Locale::De) => "geschätzte DB-Größe",
        (WormEstimateBasis::UserEstimatedDbSize, Locale::En) => "estimated DB size",
        (WormEstimateBasis::BenchmarkProjection, Locale::De) => "Benchmark-Prognose",
        (WormEstimateBasis::BenchmarkProjection, Locale::En) => "benchmark projection",
        (WormEstimateBasis::NoneAvailable, _) => "-",
    };
    match locale {
        Locale::De => format!(
            "~{} GiB über {}d gesperrt ({} FULL, {} DIFF, {} LOG; Basis: {}) vs. {} GiB frei / {} GiB Kontingent ({})",
            locked_gb,
            e.worm_lock_days,
            e.full_count,
            e.diff_count,
            e.log_count,
            basis_label,
            free_gb,
            quota_gb,
            pct_str
        ),
        Locale::En => format!(
            "~{} GiB locked over {}d ({} FULL, {} DIFF, {} LOG; basis: {}) vs. {} GiB free / {} GiB quota ({})",
            locked_gb,
            e.worm_lock_days,
            e.full_count,
            e.diff_count,
            e.log_count,
            basis_label,
            free_gb,
            quota_gb,
            pct_str
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn utc(y: i32, mo: u32, d: u32, h: u32, m: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, mo, d, h, m, 0).unwrap()
    }

    #[test]
    fn a_healthy_full_can_be_as_old_as_the_longest_pause_in_the_schedule() {
        let age = |change: fn(&mut JobScheduleConfig)| {
            let mut schedule = JobScheduleConfig::default();
            change(&mut schedule);
            schedule.full_max_age_hours()
        };
        assert_eq!(age(|_| ()), 48);
        assert_eq!(age(|s| s.full_interval_hours = 168), 192);
        assert_eq!(age(|s| s.run_weekdays = vec![7]), 192);
        assert_eq!(age(|s| s.run_weekdays = vec![1, 2, 3, 4, 5]), 96);
    }

    #[test]
    fn slugify_filename_and_7z_switch_allowlist_work() {
        assert_eq!(
            slugify_id("Local SQL Server (WAWI)"),
            "local-sql-server-wawi"
        );
        assert_eq!(slugify_id("   !!!  "), "item");

        let ok = parse_and_validate_7z_switches(
            "-m0=lzma2 -m1=bcj -M0=lzma2 -mmt=6 -md=64m -ms=off -mqs=on -mf=on",
        )
        .unwrap();
        assert_eq!(
            ok,
            vec![
                "-m0=lzma2",
                "-m1=bcj",
                "-M0=lzma2",
                "-mmt=6",
                "-md=64m",
                "-ms=off",
                "-mqs=on",
                "-mf=on"
            ]
        );
        for bad in [
            "-pSecret",
            "@list.txt",
            "-o/tmp/evil",
            "-mx=5",
            "-ms=",
            "-m0=lzma2;calc",
            "-m0=a/b",
            "-m0=lzma2:d=1g",
            "-m0=lzma2:1g",
            "-m0=lzma2:30",
            "-m0=lzma2:c=2g",
            "-m0=lzma2:mt",
            "-m0=ppmd:mem=2g",
            "-m1=lzma2:d1024m",
            "-md=128m",
            "-mmt=on",
        ] {
            assert!(
                parse_and_validate_7z_switches(bad).is_err(),
                "must reject {bad}"
            );
        }

        let ts = utc(2026, 12, 17, 1, 5);
        let name = render_backup_filename(
            "{host}_{job}_{db}_{kind}_{timestamp}",
            "eazybusiness",
            BackupKind::Full,
            "SRV-01",
            "nightly",
            ts,
        );
        assert_eq!(name, "SRV-01_nightly_eazybusiness_FULL_20261217T010500Z");
        let fallback = render_backup_filename("", "db1", BackupKind::Log, "h", "j", ts);
        assert_eq!(fallback, "db1_LOG_20261217T010500Z");
    }

    #[test]
    fn rich_job_scheduler_honors_weekdays_days_of_month_first_start_and_missed_backups() {
        let mut sched = JobScheduleConfig {
            full_interval_hours: 12,
            full_hour_utc: 1,
            full_minute_utc: 5,
            diff_start_hour_utc: 22,
            diff_end_hour_utc: 4,
            diff_interval_hours: 2,
            diff_minute_utc: 15,
            log_interval_minutes: 10,
            log_offset_minute: 5,
            run_weekdays: vec![1, 3, 5], // Mon, Wed, Fri
            days_of_month: vec![16, 18], // 2026-12-16 is Wed, 2026-12-18 is Fri
            first_full_start_utc: Some(utc(2026, 12, 16, 1, 0)),
            run_missed_backups: true,
            restore_test_enabled: true,
            restore_test_weekday: 7,
            restore_test_hour_utc: 6,
            restore_test_minute_utc: 5,
            ..Default::default()
        };

        // Before first_full_start_utc -> nothing fires
        assert!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 0, 55))
                .is_empty()
        );

        // Wed Dec 16 01:05 -> FULL + LOG (both match :05)
        let due_am = due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 1, 5));
        assert!(due_am.contains(&ScheduledAction::FullRegular));
        assert!(due_am.contains(&ScheduledAction::Log));

        // 12-hour interval -> 13:05 also fires FULL!
        assert!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 13, 5))
                .contains(&ScheduledAction::FullRegular)
        );

        // Overnight DIFF window 22..04 -> 00:15 fires DIFF
        assert!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 16, 2, 15))
                .contains(&ScheduledAction::Diff)
        );

        // Thu Dec 17 -> FULL excluded by weekday & day-of-month, but LOG/DIFF keep running so the
        // recovery point never stretches to the next FULL day (#140).
        assert_eq!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 17, 1, 5)),
            vec![ScheduledAction::Log]
        );
        assert_eq!(
            due_job_actions_at(&sched, OperatingMode::Production, utc(2026, 12, 17, 2, 15)),
            vec![ScheduledAction::Diff, ScheduledAction::Log]
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Production,
                ScheduledAction::Log,
                utc(2026, 12, 17, 1, 5),
            ),
            Some(utc(2026, 12, 17, 1, 15))
        );
        // Weekday and day-of-month selectors each exclude a FULL on their own.
        let mut only_dom = sched.clone();
        only_dom.run_weekdays.clear();
        let mut only_weekday = sched.clone();
        only_weekday.days_of_month.clear();
        for partial in [&only_dom, &only_weekday] {
            assert!(
                !due_job_actions_at(partial, OperatingMode::Production, utc(2026, 12, 17, 1, 5))
                    .contains(&ScheduledAction::FullRegular)
            );
        }

        // Test mode produces FullCopyOnly and never DIFF/LOG
        let due_test = due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 16, 1, 5));
        assert_eq!(due_test, vec![ScheduledAction::FullCopyOnly]);

        // Missed backup catch-up coalesces intervening slots
        let missed = due_job_actions_in_range(
            &sched,
            OperatingMode::Production,
            utc(2026, 12, 16, 1, 0),
            utc(2026, 12, 16, 1, 20),
        );
        assert!(missed.contains(&ScheduledAction::FullRegular));
        assert!(missed.contains(&ScheduledAction::Log));
        assert!(
            due_job_actions_in_range(
                &sched,
                OperatingMode::Production,
                utc(2026, 12, 16, 1, 20),
                utc(2026, 12, 16, 1, 20),
            )
            .is_empty()
        );

        // run_missed_backups = false evaluates only the exact end minute
        sched.run_missed_backups = false;
        let no_catchup = due_job_actions_in_range(
            &sched,
            OperatingMode::Production,
            utc(2026, 12, 16, 1, 0),
            utc(2026, 12, 16, 1, 20),
        );
        assert!(no_catchup.is_empty());

        // Next due action finds Fri Dec 18 01:05 and Sun Dec 20 06:05 (RestoreTest)
        let next_full = next_job_action_after(
            &sched,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            utc(2026, 12, 16, 13, 10),
        );
        assert_eq!(next_full, Some(utc(2026, 12, 18, 1, 5)));
        let next_rt = next_job_action_after(
            &sched,
            OperatingMode::Production,
            ScheduledAction::RestoreTest,
            utc(2026, 12, 16, 13, 10),
        );
        assert_eq!(next_rt, Some(utc(2026, 12, 20, 6, 5)));
        // Same-day jump before RestoreTest minute + disabled/impossible action fast-exits (#104)
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Production,
                ScheduledAction::RestoreTest,
                utc(2026, 12, 20, 5, 0),
            ),
            Some(utc(2026, 12, 20, 6, 5))
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::FullRegular,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Production,
                ScheduledAction::FullCopyOnly,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::Diff,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        assert_eq!(
            next_job_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::Log,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        let mut no_rt = sched.clone();
        no_rt.restore_test_enabled = false;
        assert_eq!(
            next_job_action_after(
                &no_rt,
                OperatingMode::Production,
                ScheduledAction::RestoreTest,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );
        // Default new job schedule leaves weekly restore tests opt-in (disabled).
        let default_job_sched = JobScheduleConfig::default();
        assert!(!default_job_sched.restore_test_enabled);
        assert!(!default_job_sched.allow_restore_test_on_source_server);
        assert_eq!(
            next_job_action_after(
                &default_job_sched,
                OperatingMode::Test,
                ScheduledAction::RestoreTest,
                utc(2026, 12, 16, 0, 0),
            ),
            None
        );

        // Multi-day interval (>24h, e.g. 48h)
        sched.full_interval_hours = 48;
        sched.run_weekdays.clear();
        sched.days_of_month.clear();
        assert!(
            due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 16, 1, 5))
                .contains(&ScheduledAction::FullCopyOnly)
        );
        assert!(
            due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 17, 1, 5)).is_empty()
        );
        assert!(
            due_job_actions_at(&sched, OperatingMode::Test, utc(2026, 12, 18, 1, 5))
                .contains(&ScheduledAction::FullCopyOnly)
        );
    }

    #[test]
    fn multi_server_validation_and_target_conversion_cover_all_guardrails() {
        let server = ServerIdentityConfig::default();
        let conn = DbmsConnectionConfig {
            id: "mssql-main".to_string(),
            name: "Local SQL (WAWI)".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: Some("WAWI".to_string()),
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let opts = JobOptionsConfig {
            sql_compression: SqlServerCompressionMode::Compress,
            ..Default::default()
        };
        let target = conn.to_database_target("eazybusiness", &opts);
        assert_eq!(target.name, "eazybusiness");
        assert!(target.windows_auth);
        assert!(target.sql_compress);
        assert!(target.trust_server_certificate);

        let mut job = BackupJobConfig {
            id: "job-wawi".to_string(),
            name: "WAWI Nightly".to_string(),
            connection_id: "mssql-main".to_string(),
            ..Default::default()
        };
        job.compression.custom_7z_switches = vec!["-m0=lzma2".to_string()];

        let rt = RestoreMirrorTaskConfig {
            id: "rt-1".to_string(),
            name: "Standby Mirror".to_string(),
            target_connection_id: "mssql-main".to_string(),
            ..Default::default()
        };

        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                std::slice::from_ref(&rt)
            )
            .is_ok()
        );

        // Error branches
        let mut bad_srv = server.clone();
        bad_srv.server_name.clear();
        assert!(validate_multi_server_config(&bad_srv, &[], &[], &[]).is_err());

        let dup_conns = vec![conn.clone(), conn.clone()];
        assert!(validate_multi_server_config(&server, &dup_conns, &[], &[]).is_err());

        let pg_no_user = DbmsConnectionConfig {
            id: "pg-1".to_string(),
            name: "PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            windows_auth: false,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        assert!(validate_multi_server_config(&server, &[pg_no_user], &[], &[]).is_err());

        let mut bad_job = job.clone();
        bad_job.connection_id = "missing-conn".to_string();
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_job], &[])
                .is_err()
        );

        let mut bad_lvl = job.clone();
        bad_lvl.compression.level = 12;
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_lvl], &[])
                .is_err()
        );

        let mut bad_threads_zero = job.clone();
        bad_threads_zero.compression.threads = Some(0);
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[bad_threads_zero],
                &[]
            )
            .is_err()
        );

        let mut bad_threads_hi = job.clone();
        bad_threads_hi.compression.threads = Some(32);
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[bad_threads_hi],
                &[]
            )
            .is_err()
        );

        let mut good_threads = job.clone();
        good_threads.compression.level = 2;
        good_threads.compression.threads = Some(4);
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[good_threads],
                &[]
            )
            .is_ok()
        );

        let mut bad_split = job.clone();
        bad_split.compression.split_volume_mb = Some(4096);
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_split], &[])
                .is_err()
        );

        let mut bad_none_enc = job.clone();
        bad_none_enc.compression.format = ArchiveFormat::None;
        bad_none_enc.compression.encrypt = true;
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[bad_none_enc],
                &[]
            )
            .is_err()
        );

        // Regression tests for #66: enabled copy_only jobs cannot enable DIFF or MakeFullBackup.
        let mut co_diff = job.clone();
        co_diff.options.copy_only = true;
        co_diff.schedule.diff_enabled = true;
        co_diff.options.broken_chain_behavior = BrokenChainBehavior::GenerateWarning;
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[co_diff], &[])
                .is_err()
        );
        let mut co_make_full = job.clone();
        co_make_full.options.copy_only = true;
        co_make_full.schedule.diff_enabled = false;
        co_make_full.options.broken_chain_behavior = BrokenChainBehavior::MakeFullBackup;
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[co_make_full],
                &[]
            )
            .is_err()
        );
        let mut co_valid = job.clone();
        co_valid.options.copy_only = true;
        co_valid.schedule.diff_enabled = false;
        co_valid.options.broken_chain_behavior = BrokenChainBehavior::GenerateWarning;
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[co_valid], &[])
                .is_ok()
        );
        let mut co_disabled = job.clone();
        co_disabled.enabled = false;
        co_disabled.options.copy_only = true;
        co_disabled.schedule.diff_enabled = true;
        co_disabled.options.broken_chain_behavior = BrokenChainBehavior::MakeFullBackup;
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[co_disabled], &[])
                .is_ok()
        );

        // Regression tests for #54: reject blank source_database and enforce legacy [[databases]] collisions.
        let mut blank_src_rt = rt.clone();
        blank_src_rt.source_database = "   ".to_string();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[blank_src_rt]
            )
            .is_err()
        );
        let legacy_db = DatabaseTargetConfig {
            name: "ERP".to_string(),
            engine: conn.engine,
            host: conn.host.clone(),
            port: conn.port,
            instance_name: conn.instance_name.clone(),
            username: conn.username.clone(),
            password_env: conn.password_env.clone(),
            windows_auth: conn.windows_auth,
            trust_server_certificate: conn.trust_server_certificate,
            ca_cert_path: conn.ca_cert_path.clone(),
            sql_server_staging_dir: conn.sql_server_staging_dir.clone(),
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: crate::config::PostgreSqlBackupMode::LogicalDump,
            sql_compress: false,
            enabled: true,
        };
        let mut colliding_legacy_rt = rt.clone();
        colliding_legacy_rt.target_connection_id = conn.id.clone();
        colliding_legacy_rt.source_database = "ERP".to_string();
        colliding_legacy_rt.target_database_name = None;
        assert!(
            validate_multi_server_config_with_legacy(
                &server,
                std::slice::from_ref(&legacy_db),
                std::slice::from_ref(&conn),
                &[],
                std::slice::from_ref(&colliding_legacy_rt)
            )
            .is_ok()
        );
        colliding_legacy_rt.enabled = true;
        assert!(
            validate_multi_server_config_with_legacy(
                &server,
                &[legacy_db],
                std::slice::from_ref(&conn),
                &[],
                &[colliding_legacy_rt]
            )
            .is_err()
        );

        // Standby CHECKDB verification defaults & hour bounds validation
        assert!(rt.verify_checkdb);
        assert!(rt.checkdb_hour_utc.is_none());
        let mut valid_rt_hour = rt.clone();
        valid_rt_hour.checkdb_hour_utc = Some(23);
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[valid_rt_hour]
            )
            .is_ok()
        );
        let mut bad_rt_hour = rt.clone();
        bad_rt_hour.checkdb_hour_utc = Some(24);
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[bad_rt_hour]
            )
            .is_err()
        );

        // Regression tests for #88: no 30s double-firing when run_missed_backups = false,
        // and weekly FULL (168h) + Sunday weekday without first_full_start_utc MUST fire!
        let no_missed_sched = JobScheduleConfig {
            run_missed_backups: false,
            ..Default::default()
        };
        let t1 = Utc.with_ymd_and_hms(2026, 12, 17, 1, 5, 10).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 12, 17, 1, 5, 40).unwrap();
        assert!(
            due_job_actions_in_range(&no_missed_sched, OperatingMode::Production, t1, t2)
                .is_empty()
        );
        let t0 = Utc.with_ymd_and_hms(2026, 12, 17, 1, 4, 40).unwrap();
        assert!(
            due_job_actions_in_range(&no_missed_sched, OperatingMode::Production, t0, t1)
                .contains(&ScheduledAction::FullRegular)
        );

        let weekly_sun = JobScheduleConfig {
            full_interval_hours: 168,
            full_hour_utc: 2,
            full_minute_utc: 0,
            run_weekdays: vec![7], // Sunday only
            first_full_start_utc: None,
            ..Default::default()
        };
        let sun = Utc.with_ymd_and_hms(2026, 12, 20, 2, 0, 0).unwrap(); // 2026-12-20 is Sunday
        assert!(
            due_job_actions_at(&weekly_sun, OperatingMode::Production, sun)
                .contains(&ScheduledAction::FullRegular)
        );
        let next_sun = next_job_action_after(
            &weekly_sun,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2026, 12, 17, 0, 0, 0).unwrap(),
        );
        assert_eq!(next_sun, Some(sun));

        let mut bad_sched = job.clone();
        bad_sched.schedule.days_of_month = vec![32];
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[bad_sched], &[])
                .is_err()
        );

        let mut bad_rt = rt.clone();
        bad_rt.target_connection_id = "nope".to_string();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[bad_rt]
            )
            .is_err()
        );

        // Tightened validation checks (#96, #101, #103)
        let mut enabled_no_conn = job.clone();
        enabled_no_conn.enabled = true;
        enabled_no_conn.connection_id.clear();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[enabled_no_conn],
                &[]
            )
            .is_err()
        );

        let mut blank_pw_env = job.clone();
        blank_pw_env.enabled = true;
        blank_pw_env.compression.encrypt = true;
        blank_pw_env.compression.password_env = "   ".to_string();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[blank_pw_env],
                &[]
            )
            .is_err()
        );

        let mut zero_timeout = job.clone();
        zero_timeout.scripts.enabled = true;
        zero_timeout.scripts.timeout_secs = 0;
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[zero_timeout],
                &[]
            )
            .is_err()
        );

        let mut enabled_rt_no_conn = rt.clone();
        enabled_rt_no_conn.enabled = true;
        enabled_rt_no_conn.target_connection_id.clear();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&job),
                &[enabled_rt_no_conn]
            )
            .is_err()
        );

        let mut dangling_rt_job = rt.clone();
        dangling_rt_job.source_job_id = Some("deleted-job".to_string());
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[job.clone()],
                &[dangling_rt_job]
            )
            .is_err()
        );

        // validate_db_password_env_name rejects reserved daemon/cloud secrets & bad identifiers (#92)
        assert!(validate_db_password_env_name("").is_ok());
        assert!(validate_db_password_env_name("DB2WORM_DB_PASSWORD").is_ok());
        assert!(validate_db_password_env_name("ERP_SQL_PASS_1").is_ok());
        assert!(validate_db_password_env_name("123_BAD").is_err());
        assert!(validate_db_password_env_name("BAD-NAME").is_err());
        assert!(validate_db_password_env_name("DB2WORM_7Z_PASSWORD").is_err());
        assert!(validate_db_password_env_name("DB2WORM_S3_SECRET_KEY").is_err());
        assert!(validate_db_password_env_name("AWS_SECRET_ACCESS_KEY").is_err());
        let mut bad_conn_env = conn.clone();
        bad_conn_env.password_env = Some("DB2WORM_7Z_PASSWORD".to_string());
        assert!(validate_multi_server_config(&server, &[bad_conn_env], &[], &[]).is_err());

        // Regression tests for #124:
        // 1. Weekly (168h) & Monthly (720h) with default run_weekdays = [1..=7] must NOT fire daily!
        let weekly_default = JobScheduleConfig {
            full_interval_hours: 168,
            full_hour_utc: 2,
            full_minute_utc: 0,
            ..Default::default()
        };
        let mut weekly_hits = 0usize;
        for d in 14..=20 {
            if due_job_actions_at(
                &weekly_default,
                OperatingMode::Production,
                utc(2026, 12, d, 2, 0),
            )
            .contains(&ScheduledAction::FullRegular)
            {
                weekly_hits += 1;
            }
        }
        assert_eq!(
            weekly_hits, 1,
            "168h with default [1..=7] must fire once per 7 days"
        );

        let monthly_default = JobScheduleConfig {
            full_interval_hours: 720,
            full_hour_utc: 2,
            full_minute_utc: 0,
            ..Default::default()
        };
        let mut monthly_hits = 0usize;
        for d in 1..=30 {
            if due_job_actions_at(
                &monthly_default,
                OperatingMode::Production,
                utc(2026, 11, d, 2, 0),
            )
            .contains(&ScheduledAction::FullRegular)
            {
                monthly_hits += 1;
            }
        }
        assert_eq!(
            monthly_hits, 1,
            "720h with default [1..=7] must fire once per 30 days"
        );

        // 2. LOG with log_offset_minute >= log_interval_minutes fires cleanly post-midnight.
        let offset_log = JobScheduleConfig {
            log_interval_minutes: 10,
            log_offset_minute: 15,
            ..Default::default()
        };
        assert!(
            due_job_actions_at(
                &offset_log,
                OperatingMode::Production,
                utc(2026, 12, 16, 0, 5)
            )
            .contains(&ScheduledAction::Log)
        );
        assert!(
            !due_job_actions_at(
                &offset_log,
                OperatingMode::Production,
                utc(2026, 12, 16, 0, 6)
            )
            .contains(&ScheduledAction::Log)
        );

        // 3. next_job_action_after does NOT skip exact first_full_start_utc and supports >32d horizon.
        let exact_start = JobScheduleConfig {
            full_interval_hours: 24,
            full_hour_utc: 1,
            full_minute_utc: 5,
            first_full_start_utc: Some(utc(2026, 12, 16, 1, 5)),
            ..Default::default()
        };
        assert_eq!(
            next_job_action_after(
                &exact_start,
                OperatingMode::Production,
                ScheduledAction::FullRegular,
                utc(2026, 12, 16, 0, 0),
            ),
            Some(utc(2026, 12, 16, 1, 5))
        );
        // Day 31 + Monday (Jan 31, 2027 is Sun; Mar 31, 2027 is Wed; May 31, 2027 is Mon -> >150 days out!)
        let rare_dom = JobScheduleConfig {
            full_interval_hours: 720,
            full_hour_utc: 3,
            full_minute_utc: 0,
            run_weekdays: vec![1],
            days_of_month: vec![31],
            ..Default::default()
        };
        assert_eq!(
            next_job_action_after(
                &rare_dom,
                OperatingMode::Production,
                ScheduledAction::FullRegular,
                utc(2027, 1, 1, 0, 0),
            ),
            Some(utc(2027, 5, 31, 3, 0))
        );

        // 4. Per-element custom_7z_switches, blank selected_databases, disabled conn, compression.password_env & source_worm_subdir.
        let mut ws_switch_job = BackupJobConfig {
            id: "j-sw".to_string(),
            name: "SW".to_string(),
            connection_id: "mssql-main".to_string(),
            ..Default::default()
        };
        ws_switch_job.compression.custom_7z_switches = vec!["-m0=lzma2 -mmt=2".to_string()];
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[ws_switch_job],
                &[]
            )
            .is_err()
        );

        let mut blank_db_job = BackupJobConfig {
            id: "j-db".to_string(),
            name: "DB".to_string(),
            connection_id: "mssql-main".to_string(),
            selected_databases: vec!["ok".to_string(), "  ".to_string()],
            ..Default::default()
        };
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[blank_db_job.clone()],
                &[]
            )
            .is_err()
        );
        blank_db_job.selected_databases = vec!["ok".to_string()];
        blank_db_job.compression.password_env = "DB2WORM_ADMIN_TOKEN".to_string();
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                &[blank_db_job.clone()],
                &[]
            )
            .is_err()
        );

        let mut disabled_conn = conn.clone();
        disabled_conn.enabled = false;
        let ok_job = BackupJobConfig {
            id: "j-ok".to_string(),
            name: "OK".to_string(),
            connection_id: "mssql-main".to_string(),
            ..Default::default()
        };
        assert!(
            validate_multi_server_config(&server, &[disabled_conn.clone()], &[ok_job], &[])
                .is_err()
        );
        let mut enabled_rt = rt.clone();
        enabled_rt.enabled = true;
        assert!(
            validate_multi_server_config(&server, &[disabled_conn], &[], &[enabled_rt]).is_err()
        );

        let mut bad_sub_rt = rt.clone();
        bad_sub_rt.source_worm_subdir = "../escape".to_string();
        assert!(
            validate_multi_server_config(&server, std::slice::from_ref(&conn), &[], &[bad_sub_rt])
                .is_err()
        );

        // ServerRole parsing, stringification & backwards-compatible default deserialization
        assert_eq!(ServerRole::parse_or_default("backup"), ServerRole::Backup);
        assert_eq!(
            ServerRole::parse_or_default("hotspare"),
            ServerRole::Hotspare
        );
        assert_eq!(
            ServerRole::parse_or_default("standby"),
            ServerRole::Hotspare
        );
        assert_eq!(
            ServerRole::parse_or_default("COMBINED"),
            ServerRole::Combined
        );
        assert_eq!(ServerRole::parse_or_default("unknown"), ServerRole::Backup);
        assert_eq!(ServerRole::Backup.as_str(), "backup");
        assert_eq!(ServerRole::Hotspare.as_str(), "hotspare");
        assert_eq!(ServerRole::Combined.as_str(), "combined");
        let legacy_server: ServerIdentityConfig =
            toml::from_str("server_name = \"LegacyHost\"\ntimezone = \"UTC\"\n").unwrap();
        assert_eq!(legacy_server.role, ServerRole::Backup);

        // Hotspare source-collision guard enforced inside validate_multi_server_config (#27)
        let mut enabled_job = job.clone();
        enabled_job.enabled = true;
        enabled_job.selection_mode = DatabaseSelectionMode::Selected;
        enabled_job.selected_databases = vec!["erp".to_string()];
        let mut colliding_rt = rt.clone();
        colliding_rt.enabled = true;
        colliding_rt.source_database = "erp".to_string();
        colliding_rt.target_database_name = None;
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&enabled_job),
                &[colliding_rt],
            )
            .is_err()
        );
        // Distinct source database restored under its own name on a server backing up only `erp` MUST pass.
        let mut non_colliding_rt = rt.clone();
        non_colliding_rt.enabled = true;
        non_colliding_rt.source_database = "sales".to_string();
        non_colliding_rt.target_database_name = None;
        assert!(
            validate_multi_server_config(
                &server,
                std::slice::from_ref(&conn),
                std::slice::from_ref(&enabled_job),
                &[non_colliding_rt],
            )
            .is_ok()
        );
        // PGPASSWORD is forbidden in database password_env (#20).
        assert!(validate_db_password_env_name("PGPASSWORD").is_err());
    }

    #[test]
    fn multi_week_full_interval_fires_on_allowed_weekday_without_explicit_anchor() {
        let sched = JobScheduleConfig {
            full_interval_hours: 336, // bi-weekly
            full_hour_utc: 2,
            full_minute_utc: 15,
            run_weekdays: vec![2], // Tuesday only
            first_full_start_utc: None,
            ..Default::default()
        };
        let mut fired = 0usize;
        let base = Utc.with_ymd_and_hms(2026, 1, 5, 2, 15, 0).unwrap(); // Monday
        for d in 0..28 {
            let ts = base + chrono::Duration::days(d);
            if job_action_matches_at(
                &sched,
                OperatingMode::Production,
                ScheduledAction::FullRegular,
                ts,
            ) {
                fired += 1;
            }
        }
        assert_eq!(
            fired, 2,
            "bi-weekly Tuesday schedule must fire twice in 28 days (#37)"
        );

        let all_weekdays = JobScheduleConfig {
            full_interval_hours: 336,
            full_hour_utc: 2,
            full_minute_utc: 15,
            run_weekdays: vec![1, 2, 3, 4, 5, 6, 7],
            first_full_start_utc: None,
            ..Default::default()
        };
        let mut fired_all = 0usize;
        for d in 0..28 {
            if job_action_matches_at(
                &all_weekdays,
                OperatingMode::Production,
                ScheduledAction::FullRegular,
                base + chrono::Duration::days(d),
            ) {
                fired_all += 1;
            }
        }
        assert_eq!(fired_all, 2);

        let anchored = JobScheduleConfig {
            full_interval_hours: 336,
            full_hour_utc: 2,
            full_minute_utc: 15,
            run_weekdays: vec![3],
            first_full_start_utc: Some(Utc.with_ymd_and_hms(2026, 1, 7, 2, 15, 0).unwrap()), // Wednesday
            ..Default::default()
        };
        assert!(job_action_matches_at(
            &anchored,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2026, 1, 21, 2, 15, 0).unwrap(),
        ));

        // Issue #67: first_full_start_utc must NOT break weekly/bi-weekly/monthly calendar selectors.
        let weekly_sun = JobScheduleConfig {
            full_interval_hours: 168,
            full_hour_utc: 2,
            full_minute_utc: 0,
            run_weekdays: vec![7],
            first_full_start_utc: Some(Utc.with_ymd_and_hms(2026, 12, 16, 2, 0, 0).unwrap()), // Wed
            ..Default::default()
        };
        assert!(job_action_matches_at(
            &weekly_sun,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2026, 12, 20, 2, 0, 0).unwrap(), // Sun
        ));

        let biweekly_tue = JobScheduleConfig {
            full_interval_hours: 336,
            full_hour_utc: 2,
            full_minute_utc: 0,
            run_weekdays: vec![2],
            first_full_start_utc: Some(Utc.with_ymd_and_hms(2026, 12, 16, 2, 0, 0).unwrap()), // Wed
            ..Default::default()
        };
        assert!(job_action_matches_at(
            &biweekly_tue,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2026, 12, 22, 2, 0, 0).unwrap(), // first Tue on/after Wed Dec 16
        ));
        assert!(!job_action_matches_at(
            &biweekly_tue,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2026, 12, 29, 2, 0, 0).unwrap(), // off-week Tue
        ));
        assert!(job_action_matches_at(
            &biweekly_tue,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2027, 1, 5, 2, 0, 0).unwrap(), // next bi-weekly Tue
        ));

        let monthly_first = JobScheduleConfig {
            full_interval_hours: 720,
            full_hour_utc: 3,
            full_minute_utc: 0,
            days_of_month: vec![1],
            first_full_start_utc: Some(Utc.with_ymd_and_hms(2026, 12, 16, 3, 0, 0).unwrap()),
            ..Default::default()
        };
        assert!(job_action_matches_at(
            &monthly_first,
            OperatingMode::Production,
            ScheduledAction::FullRegular,
            Utc.with_ymd_and_hms(2027, 1, 1, 3, 0, 0).unwrap(),
        ));

        // Issue #73: validate_db_password_env_name enforces min length 2 and OS-reserved blocklist.
        for bad in [
            "X",
            "PATH",
            "PATHEXT",
            "COMSPEC",
            "SYSTEMROOT",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
        ] {
            assert!(
                validate_db_password_env_name(bad).is_err(),
                "expected validate_db_password_env_name to reject {bad:?}"
            );
        }
        assert!(validate_db_password_env_name("AB").is_ok());

        // Issue #67: reject impossible full-schedule filter intersections (zero Wed 31sts in 2026).
        let impossible = JobScheduleConfig {
            full_interval_hours: 336,
            full_hour_utc: 2,
            full_minute_utc: 0,
            run_weekdays: vec![3],
            days_of_month: vec![31],
            first_full_start_utc: Some(Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()),
            ..Default::default()
        };
        assert!(validate_job_schedule("impossible", &impossible).is_err());
        assert!(validate_job_schedule("weekly-sun", &weekly_sun).is_ok());
        assert!(validate_job_schedule("biweekly-tue", &biweekly_tue).is_ok());
        assert!(validate_job_schedule("monthly-first", &monthly_first).is_ok());

        // Pre-upload WORM locked-space estimator (100 GiB DB, daily FULL, 30d lock, 1 TiB quota -> warns!)
        let mut cfg = DaemonConfig::default();
        cfg.storage.quota_gb = 1024;
        cfg.storage.worm_lock_days = 30;
        cfg.storage.retention_days = 35;
        cfg.mode = OperatingMode::Test;
        // Empty config -> NoneAvailable
        let empty_proj = estimate_daemon_worm_locked_space(&cfg, None, None, &[]);
        assert_eq!(empty_proj.basis, WormEstimateBasis::NoneAvailable);
        assert!(!empty_proj.estimate.exceeds_warn_threshold);
        assert!(format_worm_locked_space_summary(&empty_proj, Locale::En).contains("7-day"));
        assert!(format_worm_locked_space_summary(&empty_proj, Locale::De).contains("7-Tage"));

        cfg.connections.push(DbmsConnectionConfig {
            id: "sql-prod".to_string(),
            name: "Prod SQL".to_string(),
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
        cfg.jobs.push(BackupJobConfig {
            id: "erp-daily".to_string(),
            name: "ERP Daily".to_string(),
            enabled: true,
            connection_id: "sql-prod".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["ERP".to_string()],
            estimated_db_size_gb: Some(100),
            ..Default::default()
        });
        let proj_test = estimate_daemon_worm_locked_space(&cfg, None, None, &[]);
        assert_eq!(proj_test.basis, WormEstimateBasis::UserEstimatedDbSize);
        assert_eq!(proj_test.estimate.full_count, 30);
        assert_eq!(proj_test.estimate.diff_count, 0);
        assert_eq!(proj_test.estimate.log_count, 0);
        assert_eq!(proj_test.estimate.estimated_locked_bytes, 1500 * GIB);
        assert!(proj_test.estimate.exceeds_warn_threshold);
        assert!(proj_test.estimate.exceeds_total_quota);
        assert!(format_worm_locked_space_summary(&proj_test, Locale::En).contains("1500 GiB"));
        assert!(format_worm_locked_space_summary(&proj_test, Locale::De).contains("1500 GiB"));

        // Production mode override includes DIFF + LOG on top of FULL
        let proj_prod =
            estimate_daemon_worm_locked_space(&cfg, Some(OperatingMode::Production), None, &[]);
        assert!(proj_prod.estimate.diff_count > 0);
        assert!(proj_prod.estimate.log_count > 0);
        assert!(
            proj_prod.estimate.estimated_locked_bytes > proj_test.estimate.estimated_locked_bytes
        );

        // Short 7-day trial lock drops below 50% threshold (350 GiB / 1024 GiB = 34%)
        cfg.storage.worm_lock_days = 7;
        let proj_trial = estimate_daemon_worm_locked_space(&cfg, None, None, &[]);
        assert!(!proj_trial.estimate.exceeds_warn_threshold);
        assert_eq!(proj_trial.estimate.pct_of_free_quota, 34);

        // Zero WORM lock summary
        cfg.storage.worm_lock_days = 0;
        let proj_zero = estimate_daemon_worm_locked_space(&cfg, None, None, &[]);
        assert!(format_worm_locked_space_summary(&proj_zero, Locale::En).contains("0 days"));
        assert!(format_worm_locked_space_summary(&proj_zero, Locale::De).contains("0 Tage"));

        // Catalog history takes precedence over user estimate, and legacy [[databases]] works too
        cfg.storage.worm_lock_days = 30;
        let tmp = tempfile::tempdir().unwrap();
        let cat = CatalogStore::open(&tmp.path().join("cat.db")).unwrap();
        let now = Utc::now();
        for (kind, sz) in [
            (BackupKind::Full, 40 * GIB),
            (BackupKind::Diff, 4 * GIB),
            (BackupKind::Log, 8 * 1024 * 1024),
        ] {
            let id = db2worm_core::BackupId::new();
            let base = db2worm_core::BackupManifest::build_base_name("ERP", kind, now, id);
            let m = db2worm_core::BackupManifest {
                schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
                backup_id: id,
                engine: DatabaseEngine::MsSql,
                database_name: "ERP".to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: now,
                created_at_epoch: now.timestamp(),
                archive_file_name: format!("{base}.7z"),
                archive_size_bytes: sz,
                archive_sha256: "a".repeat(64),
                original_file_name: "ERP.bak".to_string(),
                original_size_bytes: sz * 2,
                encrypted: true,
                header_encrypted: true,
                compression_level: default_compression_level(),
                server_free_bytes: 200 * GIB,
                worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
                mssql_lsn: None,
                tool_version: "1.0.0-rc.14".to_string(),
                source_id: Some("mssql:127.0.0.1:1433:-:ERP".to_string()),
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            };
            cat.record_backup(&cfg.storage.target_id, "DB2WORM/ERP/test.7z", &m)
                .unwrap();
        }
        let proj_cat = estimate_daemon_worm_locked_space(
            &cfg,
            Some(OperatingMode::Production),
            Some(&cat),
            &[],
        );
        assert_eq!(proj_cat.basis, WormEstimateBasis::CatalogHistory);
        assert_eq!(proj_cat.estimate.full_locked_bytes, 30 * 40 * GIB);
        assert!(
            format_worm_locked_space_summary(&proj_cat, Locale::En).contains("archive history")
        );
        assert!(format_worm_locked_space_summary(&proj_cat, Locale::De).contains("Archivhistorie"));

        // Server B with same DB name ("ERP") MUST NOT inherit Server A's catalog archive!
        cfg.connections.push(DbmsConnectionConfig {
            id: "sql-server-b".to_string(),
            name: "Prod SQL B".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.2".to_string(),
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
        let job_b = BackupJobConfig {
            id: "erp-server-b".to_string(),
            name: "ERP Server B".to_string(),
            enabled: true,
            connection_id: "sql-server-b".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["ERP".to_string()],
            estimated_db_size_gb: Some(200),
            ..Default::default()
        };
        let proj_b =
            estimate_job_worm_locked_space(&cfg, &job_b, OperatingMode::Test, Some(&cat), 0, &[]);
        assert_eq!(proj_b.basis, WormEstimateBasis::UserEstimatedDbSize);
        assert_eq!(proj_b.estimate.full_locked_bytes, 30 * 100 * GIB);

        // Partial catalog history: job selects ["ERP", "BigNewDB"] where only "ERP" (40 GiB FULL)
        // is in catalog while operator supplies combined estimated_db_size_gb = 300 (150 GiB FULL)
        // -> must NOT discard the entered 300 GiB estimate!
        let mut partial_job = cfg.jobs[0].clone();
        partial_job.selected_databases = vec!["ERP".to_string(), "BigNewDB".to_string()];
        partial_job.estimated_db_size_gb = Some(300);
        let proj_partial = estimate_job_worm_locked_space(
            &cfg,
            &partial_job,
            OperatingMode::Test,
            Some(&cat),
            0,
            &[],
        );
        assert_eq!(proj_partial.basis, WormEstimateBasis::UserEstimatedDbSize);
        assert_eq!(proj_partial.estimate.full_locked_bytes, 30 * 150 * GIB);

        // Multi-target used_bytes isolation: 900 GiB on an unrelated old target MUST NOT eat into
        // the current target's free quota!
        let old_id = db2worm_core::BackupId::new();
        let old_base =
            db2worm_core::BackupManifest::build_base_name("OldDB", BackupKind::Full, now, old_id);
        let old_m = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: old_id,
            engine: DatabaseEngine::MsSql,
            database_name: "OldDB".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: format!("{old_base}.7z"),
            archive_size_bytes: 900 * GIB,
            archive_sha256: "b".repeat(64),
            original_file_name: "OldDB.bak".to_string(),
            original_size_bytes: 1800 * GIB,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.14".to_string(),
            source_id: Some("mssql:10.9.9.9:1433:-:OldDB".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        cat.record_backup("legacy-other-nas", "DB2WORM/OldDB/old.7z", &old_m)
            .unwrap();
        let mut fresh_target_cfg = cfg.clone();
        fresh_target_cfg.storage.target_id = "brand-new-nas".to_string();
        fresh_target_cfg.storage.quota_gb = 1000;
        fresh_target_cfg.jobs[0].estimated_db_size_gb = Some(4); // 2 GiB * 30d = 60 GiB (6% of 1000 GiB!)
        let proj_fresh_target = estimate_daemon_worm_locked_space(
            &fresh_target_cfg,
            Some(OperatingMode::Test),
            Some(&cat),
            &[],
        );
        assert_eq!(proj_fresh_target.estimate.used_bytes, 0);
        assert_eq!(proj_fresh_target.estimate.free_quota_bytes, 1000 * GIB);
        assert!(!proj_fresh_target.estimate.exceeds_warn_threshold);

        // Non-divisor LOG interval (1000 min, offset 5 -> 2 LOGs/day, NOT 1440/1000 = 1!)
        let mut mod_log_job = cfg.jobs[0].clone();
        mod_log_job.schedule.diff_enabled = false;
        mod_log_job.schedule.log_enabled = true;
        mod_log_job.schedule.log_interval_minutes = 1000;
        mod_log_job.schedule.log_offset_minute = 5;
        let proj_mod_log = estimate_job_worm_locked_space(
            &cfg,
            &mod_log_job,
            OperatingMode::Production,
            Some(&cat),
            0,
            &[],
        );
        assert_eq!(proj_mod_log.estimate.log_count, 60); // 30 days * 2 LOGs/day!

        // Switching an existing job from 7-Zip (40 GiB compressed / 80 GiB original) to
        // ArchiveFormat::None (uncompressed) MUST reproject from original_size_bytes (80 GiB * 30d = 2400 GiB)!
        let mut uncomp_job = cfg.jobs[0].clone();
        uncomp_job.compression.format = ArchiveFormat::None;
        uncomp_job.compression.level = 0;
        let proj_uncomp = estimate_job_worm_locked_space(
            &cfg,
            &uncomp_job,
            OperatingMode::Test,
            Some(&cat),
            0,
            &[],
        );
        assert_eq!(proj_uncomp.estimate.full_locked_bytes, 30 * 80 * GIB);

        // Mixed legacy engines (100 GiB PostgreSQL FULL + 1 GiB MS SQL FULL):
        // DIFF & LOG fallbacks must be derived ONLY from the 1 GiB MS SQL FULL, never from the 100 GiB PG FULL!
        let pg_id = db2worm_core::BackupId::new();
        let pg_base =
            db2worm_core::BackupManifest::build_base_name("PgBig", BackupKind::Full, now, pg_id);
        let pg_m = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: pg_id,
            engine: DatabaseEngine::PostgreSql,
            database_name: "PgBig".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: format!("{pg_base}.7z"),
            archive_size_bytes: 100 * GIB,
            archive_sha256: "c".repeat(64),
            original_file_name: "PgBig.dump".to_string(),
            original_size_bytes: 200 * GIB,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 500 * GIB,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.14".to_string(),
            source_id: Some("postgres:127.0.0.1:5432:-:PgBig".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        let ms_small_id = db2worm_core::BackupId::new();
        let ms_small_base = db2worm_core::BackupManifest::build_base_name(
            "SmallSql",
            BackupKind::Full,
            now,
            ms_small_id,
        );
        let ms_small_m = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: ms_small_id,
            engine: DatabaseEngine::MsSql,
            database_name: "SmallSql".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: format!("{ms_small_base}.7z"),
            archive_size_bytes: GIB,
            archive_sha256: "d".repeat(64),
            original_file_name: "SmallSql.bak".to_string(),
            original_size_bytes: 2 * GIB,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 500 * GIB,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.14".to_string(),
            source_id: Some("mssql:127.0.0.1:1433:-:SmallSql".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        let mixed_cat_dir = tempfile::tempdir().unwrap();
        let mixed_cat = CatalogStore::open(&mixed_cat_dir.path().join("m.db")).unwrap();
        mixed_cat
            .record_backup(&cfg.storage.target_id, "DB2WORM/PgBig/pg.7z", &pg_m)
            .unwrap();
        mixed_cat
            .record_backup(
                &cfg.storage.target_id,
                "DB2WORM/SmallSql/ms.7z",
                &ms_small_m,
            )
            .unwrap();
        let mut mixed_eng_cfg = DaemonConfig::default();
        mixed_eng_cfg.storage.quota_gb = 4096;
        mixed_eng_cfg.storage.worm_lock_days = 30;
        mixed_eng_cfg.databases.push(DatabaseTargetConfig {
            name: "PgBig".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("postgres".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: crate::config::PostgreSqlBackupMode::LogicalDump,
            sql_compress: false,
            enabled: true,
        });
        mixed_eng_cfg.databases.push(DatabaseTargetConfig {
            name: "SmallSql".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            username: Some("sa".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: crate::config::PostgreSqlBackupMode::LogicalDump,
            sql_compress: false,
            enabled: true,
        });
        let proj_mixed_eng = estimate_daemon_worm_locked_space(
            &mixed_eng_cfg,
            Some(OperatingMode::Production),
            Some(&mixed_cat),
            &[],
        );
        // FULL = 30 * (100 + 1) = 3030 GiB; DIFF = 30 * 5 * (1 GiB / 10) = 15 GiB (NOT 1515 GiB!)
        assert_eq!(proj_mixed_eng.estimate.full_locked_bytes, 3030 * GIB);
        assert!(
            proj_mixed_eng.estimate.diff_locked_bytes <= 20 * GIB,
            "PG FULL must not inflate MS SQL DIFF fallback: {}",
            proj_mixed_eng.estimate.diff_locked_bytes / GIB
        );

        // Legacy [[databases]] path + mixed (named job + legacy DB) accumulation!
        let mut legacy_cfg = DaemonConfig::default();
        legacy_cfg.storage.quota_gb = 1024;
        legacy_cfg.storage.worm_lock_days = 30;
        legacy_cfg.databases.push(DatabaseTargetConfig {
            name: "ERP".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            username: Some("db2worm_backup".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: crate::config::PostgreSqlBackupMode::LogicalDump,
            sql_compress: false,
            enabled: true,
        });
        let proj_legacy_cat = estimate_daemon_worm_locked_space(
            &legacy_cfg,
            Some(OperatingMode::Production),
            Some(&cat),
            &[],
        );
        assert_eq!(proj_legacy_cat.basis, WormEstimateBasis::CatalogHistory);
        assert!(proj_legacy_cat.estimate.exceeds_warn_threshold);

        let mut mixed_cfg = legacy_cfg.clone();
        mixed_cfg.connections.push(cfg.connections[1].clone());
        mixed_cfg.jobs.push(BackupJobConfig {
            id: "small-job".to_string(),
            name: "Small Job".to_string(),
            enabled: true,
            connection_id: "sql-server-b".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["TinyDB".to_string()],
            estimated_db_size_gb: Some(2),
            ..Default::default()
        });
        let proj_mixed = estimate_daemon_worm_locked_space(
            &mixed_cfg,
            Some(OperatingMode::Test),
            Some(&cat),
            &[],
        );
        assert_eq!(
            proj_mixed.estimate.full_locked_bytes,
            (30 * 40 * GIB) + (30 * GIB)
        );
        let proj_excl = estimate_daemon_worm_locked_space_excluding_job(
            &mixed_cfg,
            Some("small-job"),
            Some(OperatingMode::Test),
            Some(&cat),
            &[],
        );
        assert_eq!(proj_excl.estimate.full_locked_bytes, 30 * 40 * GIB);

        let bench = CompressionBenchmarkRecord {
            id: db2worm_core::OperationId::new(),
            created_at_utc: now,
            server_name: "Srv".to_string(),
            os: "linux/x86_64".to_string(),
            cpu_count: 4,
            job_id: None,
            job_name: None,
            seven_zip_version: "26.06".to_string(),
            seven_zip_sha256_prefix: "a".repeat(16),
            sample_source: crate::benchmark::BenchmarkSampleSource::SyntheticDbPages,
            sample_size_bytes: 32 * 1024 * 1024,
            projected_db_gb: 80,
            threads: 2,
            priority: CompressionPriority::BelowNormal,
            encrypted: true,
            results: vec![crate::benchmark::BenchmarkProfileResult {
                format: ArchiveFormat::SevenZip,
                level: 3,
                label: "7z-3".to_string(),
                archive_size_bytes: 12 * 1024 * 1024,
                compression_ratio_percent: 40.0,
                space_savings_percent: 60.0,
                duration_ms: 1000,
                throughput_mib_per_sec: 32.0,
                projected_archive_gb: 32.0,
                projected_duration_minutes: 40.0,
                exceeds_timeout_budget: false,
                is_beta: false,
                can_encrypt: true,
                lzlab_profile: None,
                lzlab_codec: None,
                parity_k: None,
                sidecar_size_bytes: 0,
                audit_ms: 0,
                threads: None,
                cpu_percent: None,
            }],
            recommendation: crate::benchmark::BenchmarkRecommendation {
                format: ArchiveFormat::SevenZip,
                level: 3,
                reason_en: "Best balance".to_string(),
                reason_de: "Beste Balance".to_string(),
            },
            fastest: None,
            upload_speed: None,
            chosen: None,
            lzlab_version: None,
            lzlab_sha256_prefix: None,
            lzlab_simd_path: None,
            matrix: None,
            real_backup: None,
        };
        let proj_legacy_bench = estimate_daemon_worm_locked_space(
            &legacy_cfg,
            Some(OperatingMode::Test),
            None,
            std::slice::from_ref(&bench),
        );
        assert_eq!(
            proj_legacy_bench.basis,
            WormEstimateBasis::BenchmarkProjection
        );
        assert_eq!(proj_legacy_bench.compression_ratio_pct, 40);
        assert!(
            format_worm_locked_space_summary(&proj_legacy_bench, Locale::En)
                .contains("benchmark projection")
        );
        assert!(
            format_worm_locked_space_summary(&proj_legacy_bench, Locale::De)
                .contains("Benchmark-Prognose")
        );

        // Multi-DB job with partial DIFF/LOG history: SmallDB has FULL (1 GiB) + DIFF (100 MiB) +
        // LOG (1 MiB), while BigDB has FULL (100 GiB) ONLY. Uncovered BigDB must receive its
        // FULL-based DIFF/LOG fallback instead of being dropped when summing.
        let mib = 1024 * 1024;
        let partial_cat_dir = tempfile::tempdir().unwrap();
        let partial_cat = CatalogStore::open(&partial_cat_dir.path().join("p.db")).unwrap();
        let mk_ms = |db: &str, kind: BackupKind, arch: u64, raw: u64| {
            let id = db2worm_core::BackupId::new();
            let base = db2worm_core::BackupManifest::build_base_name(db, kind, now, id);
            db2worm_core::BackupManifest {
                schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
                backup_id: id,
                engine: DatabaseEngine::MsSql,
                database_name: db.to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: now,
                created_at_epoch: now.timestamp(),
                archive_file_name: format!("{base}.7z"),
                archive_size_bytes: arch,
                archive_sha256: "e".repeat(64),
                original_file_name: format!("{db}.bak"),
                original_size_bytes: raw,
                encrypted: true,
                header_encrypted: true,
                compression_level: 3,
                server_free_bytes: 500 * GIB,
                worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
                mssql_lsn: None,
                tool_version: "1.0.0-rc.14".to_string(),
                source_id: Some(format!("mssql:127.0.0.1:1433:-:{db}")),
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            }
        };
        partial_cat
            .record_backup(
                &cfg.storage.target_id,
                "DB2WORM/SmallDB/f.7z",
                &mk_ms("SmallDB", BackupKind::Full, GIB, 2 * GIB),
            )
            .unwrap();
        partial_cat
            .record_backup(
                &cfg.storage.target_id,
                "DB2WORM/SmallDB/d.7z",
                &mk_ms("SmallDB", BackupKind::Diff, 100 * mib, 200 * mib),
            )
            .unwrap();
        partial_cat
            .record_backup(
                &cfg.storage.target_id,
                "DB2WORM/SmallDB/l.7z",
                &mk_ms("SmallDB", BackupKind::Log, mib, 2 * mib),
            )
            .unwrap();
        partial_cat
            .record_backup(
                &cfg.storage.target_id,
                "DB2WORM/BigDB/f.7z",
                &mk_ms("BigDB", BackupKind::Full, 100 * GIB, 200 * GIB),
            )
            .unwrap();

        let mut partial_cfg = cfg.clone();
        partial_cfg.storage.quota_gb = 10_000;
        partial_cfg.storage.worm_lock_days = 30;
        partial_cfg.jobs[0].selection_mode = DatabaseSelectionMode::Selected;
        partial_cfg.jobs[0].selected_databases = vec!["SmallDB".to_string(), "BigDB".to_string()];
        partial_cfg.jobs[0].estimated_db_size_gb = None;
        let proj_partial = estimate_job_worm_locked_space(
            &partial_cfg,
            &partial_cfg.jobs[0],
            OperatingMode::Production,
            Some(&partial_cat),
            0,
            &[],
        );
        // Expected per-DIFF = 100 MiB (SmallDB) + 10 GiB (BigDB fallback); 30d * 5/day = 150 runs
        let expected_per_diff = 100 * mib + fallback_diff_archive_bytes(100 * GIB);
        assert_eq!(
            proj_partial.estimate.diff_locked_bytes,
            150 * expected_per_diff
        );
        // Expected per-LOG = 1 MiB (SmallDB) + fallback(100 GiB, 144); 30d * 144/day = 4320 runs
        let expected_per_log = mib + fallback_log_archive_bytes(100 * GIB, 144);
        assert_eq!(
            proj_partial.estimate.log_locked_bytes,
            4320 * expected_per_log
        );

        // Also test newly added 3rd DB with NO FULL/DIFF/LOG history yet + user estimated total size:
        partial_cfg.jobs[0].selected_databases =
            vec!["SmallDB".to_string(), "BrandNewDB".to_string()];
        partial_cfg.jobs[0].estimated_db_size_gb = Some(200); // 100 GiB compressed -> 99 GiB uncovered
        let proj_uncovered = estimate_job_worm_locked_space(
            &partial_cfg,
            &partial_cfg.jobs[0],
            OperatingMode::Production,
            Some(&partial_cat),
            0,
            &[],
        );
        let expected_uncov_diff = 100 * mib + fallback_diff_archive_bytes(99 * GIB);
        let expected_uncov_log = mib + fallback_log_archive_bytes(99 * GIB, 144);
        assert_eq!(
            proj_uncovered.estimate.diff_locked_bytes,
            150 * expected_uncov_diff
        );
        assert_eq!(
            proj_uncovered.estimate.log_locked_bytes,
            4320 * expected_uncov_log
        );

        // Exact scheduler-driven calendar window tests (Single Source of Truth via job_action_matches_at):
        // 1) 48h interval restricted to Mondays over 30-day lock fires every other Monday -> 3 FULLs (NOT 15!).
        let mut sched_cfg = cfg.clone();
        sched_cfg.storage.quota_gb = 1000;
        sched_cfg.storage.worm_lock_days = 30;
        sched_cfg.jobs[0].estimated_db_size_gb = Some(80); // 40 GiB compressed
        sched_cfg.jobs[0].schedule.full_interval_hours = 48;
        sched_cfg.jobs[0].schedule.run_weekdays = vec![1]; // Mondays only
        sched_cfg.jobs[0].schedule.days_of_month.clear();
        sched_cfg.jobs[0].schedule.diff_enabled = false;
        sched_cfg.jobs[0].schedule.log_enabled = false;
        let proj_48h_mon = estimate_job_worm_locked_space(
            &sched_cfg,
            &sched_cfg.jobs[0],
            OperatingMode::Test,
            None,
            0,
            &[],
        );
        assert_eq!(proj_48h_mon.estimate.full_count, 3);
        assert_eq!(proj_48h_mon.estimate.full_locked_bytes, 120 * GIB);
        assert!(!proj_48h_mon.estimate.exceeds_warn_threshold);

        // 2) Clustered days_of_month [1..=7] with 7-day lock locks all 7 FULLs simultaneously (NOT prorated 2!).
        sched_cfg.storage.worm_lock_days = 7;
        sched_cfg.jobs[0].estimated_db_size_gb = Some(200); // 100 GiB compressed
        sched_cfg.jobs[0].schedule.full_interval_hours = 24;
        sched_cfg.jobs[0].schedule.run_weekdays = vec![1, 2, 3, 4, 5, 6, 7];
        sched_cfg.jobs[0].schedule.days_of_month = vec![1, 2, 3, 4, 5, 6, 7];
        let proj_clustered = estimate_job_worm_locked_space(
            &sched_cfg,
            &sched_cfg.jobs[0],
            OperatingMode::Test,
            None,
            0,
            &[],
        );
        assert_eq!(proj_clustered.estimate.full_count, 7);
        assert_eq!(proj_clustered.estimate.full_locked_bytes, 700 * GIB);
        assert!(proj_clustered.estimate.exceeds_warn_threshold);

        // 3) 25h non-multiple-of-24 interval rounds up to 2 whole days -> 15 FULLs in 30d.
        sched_cfg.storage.worm_lock_days = 30;
        sched_cfg.jobs[0].estimated_db_size_gb = Some(40); // 20 GiB compressed
        sched_cfg.jobs[0].schedule.full_interval_hours = 25;
        sched_cfg.jobs[0].schedule.days_of_month.clear();
        let proj_25h = estimate_job_worm_locked_space(
            &sched_cfg,
            &sched_cfg.jobs[0],
            OperatingMode::Test,
            None,
            0,
            &[],
        );
        assert_eq!(proj_25h.estimate.full_count, 15);
        assert_eq!(proj_25h.estimate.full_locked_bytes, 300 * GIB);
        assert!(!proj_25h.estimate.exceeds_warn_threshold);

        // 4) Weekly 168h with Mon-Fri fires on every selected weekday -> 22 FULLs in 30d;
        //    Weekly 168h with all 7 weekdays is interval-anchored -> 5 FULLs in 30d.
        sched_cfg.jobs[0].schedule.full_interval_hours = 168;
        sched_cfg.jobs[0].schedule.run_weekdays = vec![1, 2, 3, 4, 5];
        let proj_168_mf = estimate_job_worm_locked_space(
            &sched_cfg,
            &sched_cfg.jobs[0],
            OperatingMode::Test,
            None,
            0,
            &[],
        );
        assert_eq!(proj_168_mf.estimate.full_count, 22);

        sched_cfg.jobs[0].schedule.run_weekdays = vec![1, 2, 3, 4, 5, 6, 7];
        let proj_168_all = estimate_job_worm_locked_space(
            &sched_cfg,
            &sched_cfg.jobs[0],
            OperatingMode::Test,
            None,
            0,
            &[],
        );
        assert_eq!(proj_168_all.estimate.full_count, 5);

        // 5) Multi-year lock (>3660 days) stays fast via cycle scaling.
        sched_cfg.storage.worm_lock_days = 4000;
        sched_cfg.jobs[0].schedule.full_interval_hours = 24;
        let proj_long = estimate_job_worm_locked_space(
            &sched_cfg,
            &sched_cfg.jobs[0],
            OperatingMode::Test,
            None,
            0,
            &[],
        );
        assert_eq!(proj_long.estimate.full_count, 4000);

        // 6) Combined weekday + day-of-month recurrence (28-year Gregorian cycle):
        //    Wednesdays on days 1..=2 over 30-day lock hits Feb 2 + Mar 1 in leap year 2028 -> 2 FULLs!
        sched_cfg.storage.quota_gb = 1000;
        sched_cfg.storage.worm_lock_days = 30;
        sched_cfg.jobs[0].estimated_db_size_gb = Some(600); // 300 GiB compressed
        sched_cfg.jobs[0].schedule.full_interval_hours = 24;
        sched_cfg.jobs[0].schedule.run_weekdays = vec![3]; // Wednesdays
        sched_cfg.jobs[0].schedule.days_of_month = vec![1, 2];
        let proj_wed_dom = estimate_job_worm_locked_space(
            &sched_cfg,
            &sched_cfg.jobs[0],
            OperatingMode::Test,
            None,
            0,
            &[],
        );
        assert_eq!(proj_wed_dom.estimate.full_count, 2);
        assert_eq!(proj_wed_dom.estimate.full_locked_bytes, 600 * GIB);
        assert!(proj_wed_dom.estimate.exceeds_warn_threshold);

        // Default compression ratio helper covers all archive formats & levels
        assert_eq!(default_compression_ratio_pct(ArchiveFormat::None, 0), 100);
        assert_eq!(
            default_compression_ratio_pct(ArchiveFormat::SevenZip, 0),
            100
        );
        assert_eq!(
            default_compression_ratio_pct(ArchiveFormat::SevenZip, 3),
            50
        );
        assert_eq!(default_compression_ratio_pct(ArchiveFormat::Zip, 0), 100);
        assert_eq!(default_compression_ratio_pct(ArchiveFormat::Zip, 3), 60);
        assert_eq!(default_compression_ratio_pct(ArchiveFormat::LzLab, 2), 38);

        // Benchmark rows that include `.lzr`/`.lzf` sidecar bytes must return the archive-only
        // ratio so WORM locked-space projection adds parity overhead exactly once!
        let sample_bytes = 100 * 1024 * 1024u64; // 100 MiB
        let archive_only = 40 * 1024 * 1024u64; // 40% archive-only
        let sidecar_bytes = 10 * 1024 * 1024u64; // 10% sidecar -> 50% combined
        let bench_rec = crate::benchmark::CompressionBenchmarkRecord {
            id: db2worm_core::OperationId::new(),
            created_at_utc: Utc::now(),
            server_name: "srv".to_string(),
            os: "linux".to_string(),
            cpu_count: 4,
            job_id: None,
            job_name: None,
            seven_zip_version: "26.06".to_string(),
            seven_zip_sha256_prefix: "abcdef012345".to_string(),
            sample_source: crate::benchmark::BenchmarkSampleSource::SyntheticDbPages,
            sample_size_bytes: sample_bytes,
            projected_db_gb: 100,
            threads: 2,
            priority: CompressionPriority::BelowNormal,
            encrypted: false,
            results: vec![crate::benchmark::BenchmarkProfileResult {
                format: ArchiveFormat::LzLab,
                level: 2,
                label: "LZLab compact L2 + .lzr K8".to_string(),
                archive_size_bytes: archive_only + sidecar_bytes,
                compression_ratio_percent: 50.0,
                space_savings_percent: 50.0,
                duration_ms: 100,
                throughput_mib_per_sec: 100.0,
                projected_archive_gb: 50.0,
                projected_duration_minutes: 1.0,
                exceeds_timeout_budget: false,
                is_beta: true,
                can_encrypt: true,
                lzlab_profile: Some(db2worm_core::LzLabProfile::Compact),
                lzlab_codec: Some(LzLabCodec::Zstd),
                parity_k: Some(8),
                sidecar_size_bytes: sidecar_bytes,
                audit_ms: 10,
                threads: None,
                cpu_percent: None,
            }],
            recommendation: crate::benchmark::BenchmarkRecommendation {
                format: ArchiveFormat::SevenZip,
                level: 1,
                reason_en: "ok".to_string(),
                reason_de: "ok".to_string(),
            },
            fastest: None,
            upload_speed: None,
            chosen: None,
            lzlab_version: Some("0.7.2".to_string()),
            lzlab_sha256_prefix: Some("1234567890ab".to_string()),
            lzlab_simd_path: Some("avx2".to_string()),
            matrix: None,
            real_backup: None,
        };
        assert_eq!(
            benchmark_compression_ratio_pct(ArchiveFormat::LzLab, 2, &[bench_rec]),
            Some(40)
        );
    }

    #[test]
    fn worm_projection_accounts_for_lzlab_minimum_parity_group_and_recorded_sidecars() {
        let dir = tempfile::tempdir().unwrap();
        let cat = CatalogStore::open(&dir.path().join("parity_proj.db")).unwrap();
        let now = Utc::now();

        let make_row = |kind: BackupKind,
                        arch_bytes: u64,
                        orig_bytes: u64,
                        sc: Option<db2worm_core::RecoverySidecarMetadata>| {
            let id = db2worm_core::BackupId::new();
            let base = db2worm_core::BackupManifest::build_base_name("erp", kind, now, id);
            db2worm_core::BackupManifest {
                schema_version: if sc.is_some() {
                    db2worm_core::MANIFEST_SCHEMA_VERSION_V2
                } else {
                    db2worm_core::MANIFEST_SCHEMA_VERSION
                },
                backup_id: id,
                engine: DatabaseEngine::MsSql,
                database_name: "erp".to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: now,
                created_at_epoch: now.timestamp(),
                archive_file_name: format!("{base}.7z"),
                archive_size_bytes: arch_bytes,
                archive_sha256: "a".repeat(64),
                original_file_name: format!("{base}.bak"),
                original_size_bytes: orig_bytes,
                encrypted: true,
                header_encrypted: true,
                compression_level: 1,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
                mssql_lsn: None,
                pg_globals_status: None,
                tool_version: "1.0.0-rc.17".to_string(),
                source_id: Some("mssql:127.0.0.1:1433:-:erp".to_string()),
                archive_codec: sc.as_ref().map(|_| ArchiveCodec::SevenZip),
                original_sha256: sc.as_ref().map(|_| "b".repeat(64)),
                recovery_sidecar: sc,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            }
        };

        // 1. Small 64 KiB LOG archive without sidecar yet -> enabling K=32 must apply full 1,066,208 B parity-group floor!
        let m_full = make_row(BackupKind::Full, 100 * 1024 * 1024, 300 * 1024 * 1024, None);
        let m_log = make_row(BackupKind::Log, 65_536, 256 * 1024, None);
        cat.record_backup(
            "primary",
            &format!("DB2WORM/erp/FULL/{}", m_full.archive_file_name),
            &m_full,
        )
        .unwrap();
        cat.record_backup(
            "primary",
            &format!("DB2WORM/erp/LOG/{}", m_log.archive_file_name),
            &m_log,
        )
        .unwrap();

        let conn = DbmsConnectionConfig {
            id: "c1".to_string(),
            name: "SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: false,
            username: Some("sa".to_string()),
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let mut job = BackupJobConfig {
            id: "j1".to_string(),
            name: "ERP".to_string(),
            connection_id: "c1".to_string(),
            enabled: true,
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["erp".to_string()],
            ..Default::default()
        };
        job.compression.format = ArchiveFormat::SevenZip;
        job.compression.level = 1;
        job.compression.recovery_parity_k = Some(32);
        job.schedule.diff_enabled = false;
        job.schedule.log_enabled = true;
        job.schedule.log_interval_minutes = 60; // 24 LOGs/day

        let mut cfg = DaemonConfig {
            mode: OperatingMode::Production,
            connections: vec![conn],
            jobs: vec![job.clone()],
            ..Default::default()
        };
        cfg.storage.target_id = "primary".to_string();
        cfg.storage.worm_lock_days = 1;
        cfg.storage.quota_gb = 100;

        let proj_est = estimate_job_worm_locked_space(
            &cfg,
            &job,
            OperatingMode::Production,
            Some(&cat),
            0,
            &[],
        );
        let expected_lzf_floor = estimate_lzlab_lzf_bytes(65_536, 32).unwrap();
        assert_eq!(expected_lzf_floor, 1_066_208);
        assert_eq!(proj_est.estimate.log_count, 24);
        assert_eq!(
            proj_est.estimate.log_locked_bytes,
            24 * (65_536 + expected_lzf_floor)
        );

        // 2. Recorded matching K=32 sidecar size in catalog is used verbatim!
        let cat_rec = CatalogStore::open(&dir.path().join("parity_recorded.db")).unwrap();
        let sc_log = db2worm_core::RecoverySidecarMetadata {
            file_name: "erp_log.7z.lzf".to_string(),
            size_bytes: 1_234_567,
            sha256: "c".repeat(64),
            format: db2worm_core::RecoverySidecarFormat::Lzrf01,
            parity_k: 32,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: db2worm_core::RecoveryProtectionStatus::Verified,
        };
        let m_log_rec = make_row(BackupKind::Log, 65_536, 256 * 1024, Some(sc_log));
        cat_rec
            .record_backup(
                "primary",
                &format!("DB2WORM/erp/FULL/{}", m_full.archive_file_name),
                &m_full,
            )
            .unwrap();
        cat_rec
            .record_backup(
                "primary",
                &format!("DB2WORM/erp/LOG/{}", m_log_rec.archive_file_name),
                &m_log_rec,
            )
            .unwrap();

        let proj_rec = estimate_job_worm_locked_space(
            &cfg,
            &job,
            OperatingMode::Production,
            Some(&cat_rec),
            0,
            &[],
        );
        assert_eq!(
            proj_rec.estimate.log_locked_bytes,
            24 * (65_536 + 1_234_567)
        );

        // Changing target K to 8 ignores the K=32 recorded size and estimates with K=8!
        let mut job_k8 = job.clone();
        job_k8.compression.recovery_parity_k = Some(8);
        let proj_k8 = estimate_job_worm_locked_space(
            &cfg,
            &job_k8,
            OperatingMode::Production,
            Some(&cat_rec),
            0,
            &[],
        );
        let expected_k8_floor = estimate_lzlab_lzf_bytes(65_536, 8).unwrap();
        assert_eq!(
            proj_k8.estimate.log_locked_bytes,
            24 * (65_536 + expected_k8_floor)
        );

        // 3. No-catalog multi-DB estimate with LZLab K=32 applies per-DB minimum parity floor to fallback LOGs!
        let mut job_nocat = job;
        job_nocat.selected_databases = vec!["DbA".to_string(), "DbB".to_string()];
        job_nocat.estimated_db_size_gb = Some(1);
        job_nocat.schedule.diff_enabled = true;
        let proj_nocat = estimate_job_worm_locked_space(
            &cfg,
            &job_nocat,
            OperatingMode::Production,
            None,
            0,
            &[],
        );
        assert!(
            proj_nocat.estimate.log_locked_bytes >= 24 * 2 * expected_lzf_floor,
            "expected per-DB parity floor on fallback LOGs, got {}",
            proj_nocat.estimate.log_locked_bytes
        );
    }

    #[test]
    fn restore_mirror_mode_parses_both_canonical_and_compact_slugs() {
        assert_eq!(
            RestoreMirrorMode::parse_or_default(Some("no_recovery"), RestoreMirrorMode::Recovery),
            RestoreMirrorMode::NoRecovery
        );
        assert_eq!(
            RestoreMirrorMode::parse_or_default(Some("NORecovery"), RestoreMirrorMode::Standby),
            RestoreMirrorMode::NoRecovery
        );
        assert_eq!(
            RestoreMirrorMode::parse_or_default(Some(" standby "), RestoreMirrorMode::Recovery),
            RestoreMirrorMode::Standby
        );
        assert_eq!(
            RestoreMirrorMode::parse_or_default(Some("recovery"), RestoreMirrorMode::Standby),
            RestoreMirrorMode::Recovery
        );
        assert_eq!(
            RestoreMirrorMode::parse_or_default(None, RestoreMirrorMode::Standby),
            RestoreMirrorMode::Standby
        );
        assert_eq!(
            RestoreMirrorMode::parse_or_default(Some("unknown"), RestoreMirrorMode::Recovery),
            RestoreMirrorMode::Recovery
        );
    }

    #[test]
    fn physical_pg_pitr_job_validation_enforces_engine_single_bucket_and_container_format() {
        let srv = ServerIdentityConfig::default();
        let pg_conn = DbmsConnectionConfig {
            id: "pg-1".to_string(),
            name: "PG Primary".to_string(),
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
        let ms_conn = DbmsConnectionConfig {
            id: "ms-1".to_string(),
            name: "MS Primary".to_string(),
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
        };
        let conns = vec![pg_conn, ms_conn];

        let mut base_job = BackupJobConfig {
            id: "pg-pitr".to_string(),
            name: "PG PITR".to_string(),
            enabled: true,
            connection_id: "pg-1".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["pg_cluster".to_string()],
            options: JobOptionsConfig {
                pg_backup_mode: crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal,
                ..Default::default()
            },
            ..Default::default()
        };
        base_job.compression.format = ArchiveFormat::SevenZip;
        base_job.compression.encrypt = false;

        // Valid SevenZip and Zip physical PITR jobs succeed.
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[base_job.clone()], &[])
                .is_ok()
        );
        let mut zip_job = base_job.clone();
        zip_job.compression.format = ArchiveFormat::Zip;
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[zip_job], &[]).is_ok()
        );

        // Reject PhysicalBaseAndWal on an MS SQL connection.
        let mut ms_job = base_job.clone();
        ms_job.connection_id = "ms-1".to_string();
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[ms_job], &[])
                .unwrap_err()
                .contains("only valid for PostgreSQL")
        );

        // Reject AllNonSystem even when selected_databases has 1 entry.
        let mut all_job = base_job.clone();
        all_job.selection_mode = DatabaseSelectionMode::AllNonSystem;
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[all_job], &[])
                .unwrap_err()
                .contains("exactly 1 database/cluster name")
        );

        // Reject 0 or 2 selected databases.
        let mut empty_job = base_job.clone();
        empty_job.selected_databases.clear();
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[empty_job], &[]).is_err()
        );
        let mut two_db_job = base_job.clone();
        two_db_job.selected_databases.push("second_db".to_string());
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[two_db_job], &[])
                .is_err()
        );

        // Reject ArchiveFormat::None and ArchiveFormat::LzLab for multi-file pg_basebackup tarsets.
        let mut none_fmt = base_job.clone();
        none_fmt.compression.format = ArchiveFormat::None;
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[none_fmt], &[])
                .unwrap_err()
                .contains("seven_zip")
        );
        let mut lzlab_fmt = base_job;
        lzlab_fmt.compression.format = ArchiveFormat::LzLab;
        assert!(
            validate_multi_server_config_with_legacy(&srv, &[], &conns, &[lzlab_fmt], &[])
                .unwrap_err()
                .contains("seven_zip")
        );
    }

    #[test]
    fn diff_and_log_copies_may_not_outlive_their_full_copies() {
        let check = |full: Option<u32>, diff_log: u32| {
            let mut job = BackupJobConfig {
                id: "nightly".to_string(),
                name: "Nightly".to_string(),
                enabled: false,
                ..Default::default()
            };
            job.options.local_copy_retention_days = full;
            job.options.local_copy_diff_log_retention_days = Some(diff_log);
            validate_multi_server_config(&ServerIdentityConfig::default(), &[], &[job], &[])
        };
        assert!(check(Some(14), 14).is_ok());
        assert!(check(None, 30).is_ok());
        assert!(
            check(Some(14), 15)
                .unwrap_err()
                .contains("cannot be kept longer")
        );
    }
}
