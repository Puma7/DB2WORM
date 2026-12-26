use std::path::{Path, PathBuf};

use chrono_tz::Tz;
use db2worm_core::{
    DatabaseEngine, Locale, NetworkProfile, SecretString, SftpTargetFields, SftpTargetProblem,
    WormProtectionLevel, validate_smb_transport_encryption_policy,
};
pub use db2worm_core::{RemoteVerifyMode, SmbTransportEncryption};
use db2worm_notify::NotifyConfig;
use db2worm_storage::{NasVendorProfile, S3ObjectLockMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::jobs::{
    BackupJobConfig, DbmsConnectionConfig, RestoreMirrorTaskConfig, ServerIdentityConfig,
};
use crate::local_time::{DisplayClock, parse_time_zone};
use crate::schedule_clock::{ScheduleClock, ScheduleTimeBasis};

pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8742";
pub const DEFAULT_UPDATE_REPO: &str = "Puma7/DB2WORM";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Prerelease,
}

impl UpdateChannel {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("prerelease") {
            Self::Prerelease
        } else {
            Self::Stable
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Prerelease => "prerelease",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateConfig {
    #[serde(default)]
    pub channel: UpdateChannel,
    #[serde(default = "default_update_repo")]
    pub repo: String,
}

fn default_update_repo() -> String {
    DEFAULT_UPDATE_REPO.to_string()
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            channel: UpdateChannel::Stable,
            repo: default_update_repo(),
        }
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Configuration I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid TOML configuration: {0}")]
    TomlRead(#[from] Box<toml::de::Error>),

    #[error("Invalid TOML configuration in '{}': {source}", path.display())]
    TomlReadFile {
        path: PathBuf,
        #[source]
        source: Box<toml::de::Error>,
    },

    #[error("Failed to serialize TOML configuration: {0}")]
    TomlWrite(#[from] toml::ser::Error),

    #[error("Configuration validation failed: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Light,
    Dark,
}

impl Theme {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("dark") {
            Self::Dark
        } else {
            Self::Light
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatingMode {
    /// Safe parallel test mode: runs COPY_ONLY FULL only; DIFF and LOG remain disabled.
    #[default]
    Test,
    /// Full production mode: regular FULL + DIFF + LOG + automated restore tests.
    Production,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    pub full_hour_utc: u32,
    pub full_minute_utc: u32,
    pub diff_start_hour_utc: u32,
    pub diff_end_hour_utc: u32,
    pub diff_interval_hours: u32,
    pub diff_minute_utc: u32,
    pub log_interval_minutes: u32,
    pub log_offset_minute: u32,
    /// Explicit opt-in for automated weekly restore tests (default `false` so fresh installations
    /// never schedule unannounced live restores onto a production database server).
    #[serde(default)]
    pub restore_test_enabled: bool,
    /// Explicit opt-in permitting automated restore tests directly against the source/production
    /// database server when no dedicated standby target exists (default `false`).
    #[serde(default)]
    pub allow_restore_test_on_source_server: bool,
    /// ISO weekday (1 = Mon .. 7 = Sun).
    pub restore_test_weekday: u32,
    pub restore_test_hour_utc: u32,
    pub restore_test_minute_utc: u32,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            full_hour_utc: 1,
            full_minute_utc: 5,
            diff_start_hour_utc: 5,
            diff_end_hour_utc: 21,
            diff_interval_hours: 4,
            diff_minute_utc: 5,
            log_interval_minutes: 10,
            log_offset_minute: 5,
            restore_test_enabled: false,
            allow_restore_test_on_source_server: false,
            restore_test_weekday: 7, // Sunday
            restore_test_hour_utc: 6,
            restore_test_minute_utc: 5,
        }
    }
}

/// Vault key of the SFTP password. With an encrypted private key it is the passphrase of that key.
pub const SFTP_PASSWORD_KEY: &str = "DB2WORM_SFTP_PASSWORD";
/// Vault key of the private key (OpenSSH format) for the SFTP login.
pub const SFTP_PRIVATE_KEY_KEY: &str = "DB2WORM_SFTP_PRIVATE_KEY";

/// Secrets for the login on an SFTP server.
#[derive(Debug, Clone, Default)]
pub struct SftpLogin {
    pub password: Option<SecretString>,
    pub private_key: Option<SecretString>,
}

impl SftpLogin {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.password.is_none() && self.private_key.is_none()
    }
}

/// Which of the configured storage targets is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageKind {
    Local,
    S3,
    Sftp,
    Smb,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageTargetConfig {
    pub target_id: String,
    pub vendor_profile: NasVendorProfile,
    pub smb_unc: Option<String>,
    pub smb_username: Option<String>,
    #[serde(default)]
    pub smb_transport_encryption: SmbTransportEncryption,
    /// Automatically promote SMB3 transfers from `64 KiB` to `256 KiB–1 MiB` Large-MTU after a
    /// deadlock-free warmup probe (falls back to `64 KiB` on low-credit NAS servers).
    #[serde(default = "default_true")]
    pub smb_adaptive_large_mtu: bool,
    /// Number of parallel SMB3 TCP streams (`1..=4`, default `2`) used for transfers `>= 8 MiB`.
    #[serde(default = "default_smb_parallel_streams")]
    pub smb_parallel_streams: u8,
    #[serde(default)]
    pub remote_verify_mode: RemoteVerifyMode,
    /// Maximum consecutive seconds a storage transfer or startup connection may ride out
    /// transient internet, Tailscale, or NAS outages (`0..=3600`, default `600` = 10 minutes).
    /// Resets whenever transfer bytes advance; `0` disables inline outage retries.
    #[serde(default = "default_upload_outage_tolerance_secs")]
    pub upload_outage_tolerance_secs: u64,
    /// Temporarily bypass the stuck-`.part` circuit breaker for FULL/DIFF uploads after inspecting
    /// WORM-locked `.part` leftovers (`false` default; LOG backups are always exempt).
    #[serde(default)]
    pub override_stuck_part_breaker: bool,
    pub local_path: Option<PathBuf>,
    #[serde(default)]
    pub s3_endpoint: Option<String>,
    #[serde(default)]
    pub s3_region: Option<String>,
    #[serde(default)]
    pub s3_bucket: Option<String>,
    #[serde(default)]
    pub s3_access_key_env: Option<String>,
    #[serde(default)]
    pub s3_secret_key_env: Option<String>,
    #[serde(default)]
    pub s3_object_lock_mode: Option<S3ObjectLockMode>,
    /// Optional custom PEM CA certificate bundle for corporate PKI / self-hosted HTTPS S3 targets
    /// (preserves HTTPS-only verification; never weakens `allow_insecure_http = false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_ca_cert_path: Option<PathBuf>,
    /// SFTP server (beta). Used when neither `local_path` nor `s3_endpoint` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_host: Option<String>,
    /// `None` means port 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_username: Option<String>,
    /// Folder on the server that holds `subdir`: absolute, or relative to the login folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_path: Option<String>,
    /// Confirmed key of the server (`SHA256:...`). Without it nothing is sent, not even the login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sftp_host_key: Option<String>,
    /// Login typed in for one action. When set, stored secrets are not used, so that they never
    /// reach a server that is not saved.
    #[serde(skip)]
    pub sftp_login_once: Option<SftpLogin>,
    pub subdir: String,
    pub quota_gb: u64,
    pub retention_days: u32,
    pub worm_lock_days: u32,
}

fn filled(value: Option<&String>) -> Option<&str> {
    value.map(|v| v.trim()).filter(|v| !v.is_empty())
}

impl StorageTargetConfig {
    /// Precedence: local folder, S3, SFTP, SMB3. SMB is also the answer when nothing is configured.
    #[must_use]
    pub fn kind(&self) -> StorageKind {
        if self.local_path.is_some() {
            StorageKind::Local
        } else if filled(self.s3_endpoint.as_ref()).is_some() {
            StorageKind::S3
        } else if filled(self.sftp_host.as_ref()).is_some() {
            StorageKind::Sftp
        } else {
            StorageKind::Smb
        }
    }

    #[must_use]
    pub fn sftp_port_or_default(&self) -> u16 {
        self.sftp_port.unwrap_or(db2worm_storage::DEFAULT_SFTP_PORT)
    }

    /// `user@host:port/folder` of the SFTP target, for display.
    #[must_use]
    pub fn sftp_address(&self) -> String {
        let host = filled(self.sftp_host.as_ref()).unwrap_or("-");
        let host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let path = filled(self.sftp_path.as_ref()).unwrap_or("");
        let sep = if path.is_empty() || path.starts_with('/') {
            ""
        } else {
            "/"
        };
        format!(
            "{}@{host}:{}{sep}{path}",
            filled(self.sftp_username.as_ref()).unwrap_or("-"),
            self.sftp_port_or_default(),
        )
    }

    /// Whether both name the same SFTP server with the same confirmed key, so that the stored
    /// login may be sent there.
    #[must_use]
    pub fn same_sftp_server(&self, other: &Self) -> bool {
        let server = |s: &Self| {
            Some((
                filled(s.sftp_host.as_ref())?.to_ascii_lowercase(),
                s.sftp_port_or_default(),
                filled(s.sftp_username.as_ref())?.to_string(),
                filled(s.sftp_host_key.as_ref())?.to_string(),
            ))
        };
        server(self).is_some_and(|own| server(other) == Some(own))
    }

    /// SFTP cannot lock files: gives an SFTP target its own profile and no lock period, and takes
    /// the SFTP profile away from any other target.
    pub fn align_profile_with_kind(&mut self) {
        match (self.kind(), self.vendor_profile) {
            (StorageKind::Sftp, _) => {
                self.vendor_profile = NasVendorProfile::Sftp;
                self.worm_lock_days = 0;
            }
            (StorageKind::Local, NasVendorProfile::Sftp) => {
                self.vendor_profile = NasVendorProfile::LocalUsbOffline;
            }
            (StorageKind::S3, NasVendorProfile::Sftp) => {
                self.vendor_profile = NasVendorProfile::S3ObjectLock;
            }
            (StorageKind::Smb, NasVendorProfile::Sftp) => {
                self.vendor_profile = NasVendorProfile::GenericSmb;
            }
            _ => {}
        }
    }

    /// Protection to show for a backup on this target. Nothing on SFTP is protected, whatever a
    /// manifest copied from another storage says.
    #[must_use]
    pub fn shown_worm_level(&self, recorded: WormProtectionLevel) -> WormProtectionLevel {
        if self.kind() == StorageKind::Sftp {
            WormProtectionLevel::Standard
        } else {
            recorded
        }
    }

    /// Names the first wrong field of the SFTP target.
    pub fn check_sftp_fields(&self) -> Result<(), SftpTargetProblem> {
        SftpTargetFields {
            host: self.sftp_host.as_deref().unwrap_or_default(),
            port: self.sftp_port_or_default(),
            username: self.sftp_username.as_deref().unwrap_or_default(),
            path: self.sftp_path.as_deref().unwrap_or_default(),
            host_key: filled(self.sftp_host_key.as_ref()),
        }
        .check()
    }

    fn validate_sftp(&self) -> Result<(), String> {
        if self.kind() != StorageKind::Sftp {
            return if self.vendor_profile == NasVendorProfile::Sftp {
                Err("storage.vendor_profile = \"sftp\" needs storage.sftp_host, and no local_path or s3_endpoint".to_string())
            } else {
                Ok(())
            };
        }
        self.check_sftp_fields()
            .map_err(|problem| problem.to_string())?;
        if self.vendor_profile != NasVendorProfile::Sftp || self.worm_lock_days != 0 {
            return Err(
                "an SFTP target cannot lock files: set storage.vendor_profile = \"sftp\" and storage.worm_lock_days = 0"
                    .to_string(),
            );
        }
        Ok(())
    }
}

impl Default for StorageTargetConfig {
    fn default() -> Self {
        Self {
            target_id: "primary-nas".to_string(),
            vendor_profile: NasVendorProfile::SynologyWriteOnce,
            smb_unc: Some(r"\\100.64.0.10\sqlbackup".to_string()),
            smb_username: Some("sqlbackup".to_string()),
            smb_transport_encryption: SmbTransportEncryption::Required,
            smb_adaptive_large_mtu: true,
            smb_parallel_streams: db2worm_storage::SMB_DEFAULT_PARALLEL_STREAMS,
            remote_verify_mode: RemoteVerifyMode::FullSha256,
            upload_outage_tolerance_secs: db2worm_storage::DEFAULT_OUTAGE_TOLERANCE_SECS,
            override_stuck_part_breaker: false,
            local_path: None,
            s3_endpoint: None,
            s3_region: None,
            s3_bucket: None,
            s3_access_key_env: None,
            s3_secret_key_env: None,
            s3_object_lock_mode: None,
            s3_ca_cert_path: None,
            sftp_host: None,
            sftp_port: None,
            sftp_username: None,
            sftp_path: None,
            sftp_host_key: None,
            sftp_login_once: None,
            subdir: "DB2WORM".to_string(),
            quota_gb: 4096,
            retention_days: 35,
            worm_lock_days: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostgreSqlBackupMode {
    /// Logical per-database `pg_dump -Fc` + `pg_dumpall --globals-only` (default).
    #[default]
    LogicalDump,
    /// Cluster-wide physical `pg_basebackup --format=tar --wal-method=stream` for continuous WAL PITR.
    PhysicalBaseAndWal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseTargetConfig {
    pub name: String,
    pub engine: DatabaseEngine,
    pub host: String,
    pub port: Option<u16>,
    /// Optional MS SQL named instance (e.g., `WAWI` for `MSSQL$WAWI`).
    pub instance_name: Option<String>,
    pub username: Option<String>,
    /// Environment variable name holding the database password (never store plaintext passwords in TOML).
    pub password_env: Option<String>,
    /// Use Windows Integrated Authentication (SSPI) for MS SQL Server.
    #[serde(default)]
    pub windows_auth: bool,
    /// Trust self-signed SQL Server TLS certificate (defaults to `false` for security, #48).
    #[serde(default)]
    pub trust_server_certificate: bool,
    /// Optional CA certificate file path for SQL Server TLS verification (#48).
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    /// Optional SQL-Server-side path corresponding to the daemon staging dir for remote/containerized SQL (#24).
    #[serde(default)]
    pub sql_server_staging_dir: Option<PathBuf>,
    /// Optional explicit instance-wide `msdb` backup-history retention horizon in days (`None` = disabled, #36).
    #[serde(default)]
    pub msdb_cleanup_retention_days: Option<u32>,
    /// Fail PostgreSQL backup if `pg_dumpall --globals-only` cannot export cluster roles/tablespaces (#72).
    #[serde(default)]
    pub require_pg_globals: bool,
    /// PostgreSQL backup engine mode (`logical_dump` default vs opt-in `physical_base_and_wal` for WAL-PITR).
    #[serde(default)]
    pub pg_backup_mode: PostgreSqlBackupMode,
    /// Enable SQL Server native backup compression (default `false` so 7-Zip performs single-pass compression).
    #[serde(default)]
    pub sql_compress: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

const fn default_smb_parallel_streams() -> u8 {
    db2worm_storage::SMB_DEFAULT_PARALLEL_STREAMS
}

const fn default_upload_outage_tolerance_secs() -> u64 {
    db2worm_storage::DEFAULT_OUTAGE_TOLERANCE_SECS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub bind_addr: String,
    pub locale: Locale,
    pub theme: Theme,
    pub data_dir: PathBuf,
    pub mode: OperatingMode,
    pub encrypt_archives: bool,
    /// Must be explicitly set to `true` after the operator exports and verifies the 7-Zip recovery key.
    pub recovery_key_confirmed: bool,
    pub network_profile: NetworkProfile,
    pub tailscale_target_ip: Option<String>,
    /// Opt-in direct-link guard: block backups/uploads if Tailscale cannot establish a direct
    /// peer-to-peer UDP link after active hole-punching and would fall back to a throttled DERP relay.
    #[serde(default)]
    pub tailscale_require_direct: bool,
    pub storage: StorageTargetConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<DatabaseTargetConfig>,
    pub schedule: ScheduleConfig,
    pub notify: NotifyConfig,
    #[serde(default)]
    pub server: ServerIdentityConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connections: Vec<DbmsConnectionConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jobs: Vec<BackupJobConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restore_tasks: Vec<RestoreMirrorTaskConfig>,
    /// Backups of files and folders (Beta).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_jobs: Vec<crate::file_jobs::FileJobConfig>,
    /// Databases that deliberately have no backup, so nothing points them out:
    /// `connection-id/database`, or just the name for every server.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_databases: Vec<String>,
    #[serde(default)]
    pub updates: UpdateConfig,
    /// Overrides for the bundled LZLab program (`.lzl` archives and `.lzf` repair data).
    #[serde(default)]
    pub lzlab: LzLabDaemonConfig,
    /// Optional explicit path to a `db2worm-watch` status JSON file (`watcher_status.json`).
    /// When omitted, `<data_dir>/watcher_status.json` is auto-detected if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watcher_status_path: Option<PathBuf>,
}

/// Optional overrides for the bundled LZLab program.
///
/// The former `enabled_beta` key is ignored: LZLab ships with DB2WORM and each job decides whether
/// to use it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LzLabDaemonConfig {
    /// Path to a different `lzlab` program than the bundled one.
    pub binary_path: Option<PathBuf>,
    /// Optional 64-char hex SHA-256 digest pinning the exact `lzlab` program.
    pub expected_sha256: Option<String>,
    /// Optional `--max-memory <MiB>` preflight RAM ceiling passed to `lzlab` (protects RAM-tight DB hosts).
    pub max_memory_mib: Option<u64>,
    /// Unset picks a count from the CPU cores. Optional `--audit-threads <1..=6>` concurrency cap for LZLab verification passes (`1..=2` on `0.7.2`–`0.7.3`, `1..=6` since `0.7.4`).
    pub audit_threads: Option<u8>,
    /// Optional `--decode-threads <1..=8>` parallel decode worker cap for `unpack-verified` (`0.7.5+`).
    pub decode_threads: Option<u8>,
}

impl LzLabDaemonConfig {
    /// The explicitly configured program path; blank counts as unset.
    #[must_use]
    pub fn configured_binary_path(&self) -> Option<&Path> {
        self.binary_path
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
    }
}

/// Filename of the cached per-binary-SHA-256 `lzlab self-test` verification receipt inside `<data_dir>/`.
pub const LZLAB_SELFTEST_CACHE_FILE: &str = "lzlab_selftest.json";

/// Shown when a job or archive needs LZLab and no `lzlab` program was found.
pub const LZLAB_MISSING: &str = "the LZLab program that ships with DB2WORM was not found; reinstall DB2WORM or set its path under Settings -> System -> LZLab";

/// Resolves the LZLab program: the path from `[lzlab]`, else the bundled copy, else `PATH`.
/// Returns `None` when there is none.
pub fn resolve_lzlab_archiver(
    cfg: &DaemonConfig,
    threads_override: Option<u8>,
    low_priority: bool,
) -> Result<Option<db2worm_archiver::LzLabArchiver>, String> {
    resolve_lzlab_archiver_with_discovery(
        cfg,
        threads_override,
        low_priority,
        db2worm_archiver::find_pinned_lzlab_binary,
    )
}

/// Resolves and self-tests the LZLab program for restore, hotspare and disaster recovery.
///
/// A broken program is an error when the configuration relies on LZLab ([`DaemonConfig::uses_lzlab`]).
/// Otherwise it only logs a warning, so plain 7-Zip restores keep working.
pub async fn resolve_verified_lzlab_for_restore(
    cfg: &DaemonConfig,
) -> Result<Option<db2worm_archiver::LzLabArchiver>, String> {
    resolve_verified_lzlab_for_restore_with_discovery(
        cfg,
        db2worm_archiver::find_pinned_lzlab_binary,
    )
    .await
}

async fn resolve_verified_lzlab_for_restore_with_discovery(
    cfg: &DaemonConfig,
    discover: impl FnOnce(Option<&str>) -> Option<PathBuf>,
) -> Result<Option<db2worm_archiver::LzLabArchiver>, String> {
    let checked = match resolve_lzlab_archiver_with_discovery(cfg, None, true, discover) {
        Ok(None) => return Ok(None),
        Ok(Some(lz)) => ensure_lzlab_self_tested(&cfg.data_dir, &lz)
            .await
            .map(|_| lz),
        Err(err) => Err(err),
    };
    match checked {
        Ok(lz) => Ok(Some(lz)),
        Err(err) if cfg.uses_lzlab() => Err(err),
        Err(err) => {
            tracing::warn!(error = %err, "LZLab is not usable; continuing the restore without it");
            Ok(None)
        }
    }
}

fn resolve_lzlab_archiver_with_discovery(
    cfg: &DaemonConfig,
    threads_override: Option<u8>,
    low_priority: bool,
    discover: impl FnOnce(Option<&str>) -> Option<PathBuf>,
) -> Result<Option<db2worm_archiver::LzLabArchiver>, String> {
    let lz = &cfg.lzlab;
    let Some(path) = lz
        .configured_binary_path()
        .map(Path::to_path_buf)
        .or_else(|| discover(lz.expected_sha256.as_deref()))
    else {
        return Ok(None);
    };
    let mut lcfg = db2worm_archiver::LzLabConfig::new(path);
    lcfg.low_priority = low_priority;
    lcfg.max_threads = threads_override;
    if let Some(pin) = lz
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        lcfg = lcfg.with_expected_sha256(pin.to_string());
    }
    if let Some(mib) = lz.max_memory_mib {
        lcfg = lcfg.with_max_memory_mib(mib);
    }
    if let Some(audit) = lz.audit_threads {
        lcfg = lcfg.with_audit_threads(audit);
    }
    if let Some(decode) = lz.decode_threads {
        lcfg = lcfg.with_decode_threads(decode);
    }
    db2worm_archiver::LzLabArchiver::new(lcfg)
        .map(|lz| Some(lz.with_observer(crate::lzl_health::recorder(&cfg.data_dir))))
        .map_err(|e| e.to_string())
}

/// Runs `lzlab --capabilities` + `lzlab self-test` at least once per binary SHA-256 and caches the
/// verified receipt in `<data_dir>/lzlab_selftest.json` (automatically invalidated on binary change).
pub async fn ensure_lzlab_self_tested(
    data_dir: &Path,
    lzlab: &db2worm_archiver::LzLabArchiver,
) -> Result<db2worm_archiver::LzLabSelfTestReport, String> {
    let verifier = lzlab.clone();
    let actual_sha = tokio::task::spawn_blocking(move || verifier.verify_binary())
        .await
        .map_err(|e| format!("LZLab binary hash task failed: {e}"))?
        .map_err(|e| e.to_string())?;
    let cache_path = data_dir.join(LZLAB_SELFTEST_CACHE_FILE);
    if cache_path.is_file()
        && let Ok(raw) = std::fs::read_to_string(&cache_path)
        // Older receipts lack the list of ciphers, so the program is asked once more.
        && raw.contains("\"ciphers\"")
        && let Ok(cached) = serde_json::from_str::<db2worm_archiver::LzLabSelfTestReport>(&raw)
        && cached.binary_sha256.eq_ignore_ascii_case(&actual_sha)
        && cached.capabilities.validate_contract().is_ok()
    {
        return Ok(cached);
    }
    let report = lzlab.run_self_test().await.map_err(|e| e.to_string())?;
    save_lzlab_receipt(data_dir, &lzlab.config().binary_path, &report);
    Ok(report)
}

/// Why the web interface must not set `path` as the LZLab program, or `None` if it may.
///
/// The service runs this program with its own rights. A new path therefore has to lie where only an
/// administrator can put files; any other path has to be entered in `db2worm.toml` on the server.
#[must_use]
pub fn untrusted_lzlab_path(path: &Path, saved: &DaemonConfig, locale: Locale) -> Option<String> {
    if saved.lzlab.configured_binary_path() == Some(path) {
        return None;
    }
    let text = path.to_string_lossy();
    let is_lzlab = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .is_some_and(|stem| stem.to_ascii_lowercase().contains("lzlab"));
    // Network paths are refused before any access: opening one would already send a Windows login.
    let is_network = text.starts_with(r"\\") || text.starts_with("//");
    let is_allowed = is_lzlab
        && !is_network
        && path.is_absolute()
        && !text.chars().any(char::is_control)
        && db2worm_archiver::is_in_trusted_lzlab_dir(path);
    (!is_allowed).then(|| match locale {
        Locale::De => "Dieser Pfad zu lzlab ist hier nicht erlaubt, denn der Dienst würde das Programm mit seinen Rechten starten. Erlaubt sind Dateien namens lzlab im Programmordner von DB2WORM oder in einem Ordner aus PATH. Nächster Schritt: das Feld leer lassen, dann nimmt DB2WORM das mitgelieferte Programm, oder den Pfad auf dem Server in db2worm.toml unter [lzlab] binary_path eintragen.".to_string(),
        Locale::En => "This path to lzlab is not allowed here, because the service would run the program with its own rights. Allowed are files named lzlab in the program folder of DB2WORM or in a folder of PATH. Next step: leave the field empty to use the bundled program, or enter the path on the server in db2worm.toml under [lzlab] binary_path.".to_string(),
    })
}

/// Saves the receipt of a passed self-test together with the program it belongs to.
pub(crate) fn save_lzlab_receipt(
    data_dir: &Path,
    program: &Path,
    report: &db2worm_archiver::LzLabSelfTestReport,
) {
    let _ = std::fs::create_dir_all(data_dir);
    let Ok(mut receipt) = serde_json::to_value(report) else {
        return;
    };
    receipt["program"] = program.to_string_lossy().into();
    let tmp = data_dir.join(format!(
        ".{LZLAB_SELFTEST_CACHE_FILE}.{}.tmp",
        db2worm_core::OperationId::new()
    ));
    if std::fs::write(&tmp, format!("{receipt:#}")).is_ok() {
        let _ = db2worm_core::atomic_replace_file(&tmp, &data_dir.join(LZLAB_SELFTEST_CACHE_FILE));
    }
}

/// `true` when a saved receipt belongs to another program than the configured one. The test in the
/// settings also accepts paths that are not saved.
pub(crate) fn is_receipt_of_other_lzlab(raw: &str, lzlab: &LzLabDaemonConfig) -> bool {
    let program = serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .and_then(|receipt| receipt["program"].as_str().map(PathBuf::from));
    let resolve = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    match (program, lzlab.configured_binary_path()) {
        (Some(tested), Some(configured)) => resolve(&tested) != resolve(configured),
        _ => false,
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            locale: Locale::En,
            theme: Theme::Light,
            data_dir: PathBuf::from("./db2worm-data"),
            mode: OperatingMode::Test,
            encrypt_archives: true,
            recovery_key_confirmed: false,
            network_profile: NetworkProfile::TailscaleStrict,
            tailscale_target_ip: Some("100.64.0.10".to_string()),
            tailscale_require_direct: false,
            storage: StorageTargetConfig::default(),
            databases: Vec::new(),
            schedule: ScheduleConfig::default(),
            notify: NotifyConfig {
                reminder_hours: db2worm_notify::DEFAULT_REMINDER_HOURS,
                ..Default::default()
            },
            server: ServerIdentityConfig::default(),
            connections: Vec::new(),
            jobs: Vec::new(),
            file_jobs: Vec::new(),
            restore_tasks: Vec::new(),
            ignored_databases: Vec::new(),
            updates: UpdateConfig::default(),
            lzlab: LzLabDaemonConfig::default(),
            watcher_status_path: None,
        }
    }
}

impl DaemonConfig {
    /// `true` when a job writes LZLab archives or repair data, or a program path is configured.
    #[must_use]
    pub fn uses_lzlab(&self) -> bool {
        self.lzlab.configured_binary_path().is_some()
            || self.jobs.iter().any(|job| {
                job.compression.format == crate::jobs::ArchiveFormat::LzLab
                    || job.compression.recovery_parity_k.is_some()
            })
            || self
                .file_jobs
                .iter()
                .any(|job| job.format == crate::jobs::ArchiveFormat::LzLab)
    }

    /// Creates a starter configuration whose `data_dir` is anchored to `explicit_data_dir` or
    /// the config file's parent directory (never writing into `System32` or `/` under SCM/systemd, #23, #46).
    #[must_use]
    pub fn for_config_path(cfg_path: &Path, explicit_data_dir: Option<PathBuf>) -> Self {
        let mut cfg = Self::default();
        if let Some(dir) = explicit_data_dir {
            cfg.data_dir = dir;
        } else if let Some(parent) = non_empty_parent(cfg_path) {
            cfg.data_dir = parent.join("data");
        }
        cfg
    }

    /// The legacy top-level `[schedule]` only runs with enabled legacy `[[databases]]`, or when
    /// neither `[[jobs]]` nor `[[restore_tasks]]` nor `[[file_jobs]]` exist (#67, #88, #124).
    #[must_use]
    pub fn runs_legacy_schedule(&self) -> bool {
        self.databases.iter().any(|d| d.enabled)
            || (self.jobs.is_empty() && self.restore_tasks.is_empty() && self.file_jobs.is_empty())
    }

    /// Time zone of this server; an unknown name counts as UTC and is reported by `doctor`.
    #[must_use]
    pub fn time_zone(&self) -> Tz {
        parse_time_zone(&self.server.timezone).unwrap_or(Tz::UTC)
    }

    /// Shows and reads times in the server's time zone.
    #[must_use]
    pub fn display_clock(&self, locale: Locale) -> DisplayClock {
        DisplayClock::new(self.time_zone(), locale)
    }

    /// Clock that the hours in all schedules refer to.
    #[must_use]
    pub fn schedule_clock(&self) -> ScheduleClock {
        match self.server.schedule_time_basis {
            ScheduleTimeBasis::Utc => ScheduleClock::Utc,
            ScheduleTimeBasis::Local => ScheduleClock::Local(self.time_zone()),
        }
    }

    /// Zone that the hours in all schedules refer to, e.g. `UTC` or `Europe/Berlin`.
    #[must_use]
    pub fn schedule_zone_name(&self) -> &'static str {
        match self.schedule_clock() {
            ScheduleClock::Utc => "UTC",
            ScheduleClock::Local(tz) => tz.name(),
        }
    }

    /// The configured report file of the watcher. An empty value counts as not set.
    #[must_use]
    pub fn watcher_report_path(&self) -> Option<PathBuf> {
        self.watcher_status_path
            .clone()
            .filter(|path| !path.to_string_lossy().trim().is_empty())
    }

    /// Whether nothing is backed up or mirrored yet.
    #[must_use]
    pub fn is_unused(&self) -> bool {
        self.has_no_databases() && self.file_jobs.is_empty()
    }

    /// Whether no database is backed up or mirrored yet.
    #[must_use]
    pub fn has_no_databases(&self) -> bool {
        self.jobs.is_empty() && self.databases.is_empty() && self.restore_tasks.is_empty()
    }

    /// Whether this server backs up files and folders. A standby server pauses these jobs.
    #[must_use]
    pub fn runs_file_jobs(&self) -> bool {
        self.server.role != crate::jobs::ServerRole::Hotspare
            && self.file_jobs.iter().any(|j| j.enabled)
    }

    /// A server without any database plans in local time from the start. Jobs for files always do.
    pub fn use_local_schedules_if_unused(&mut self) {
        if self.has_no_databases() {
            self.server.schedule_time_basis = ScheduleTimeBasis::Local;
        }
    }

    /// Enters the time zone of this machine when the configuration of an installer left it empty and
    /// nothing is planned yet. Otherwise an empty zone keeps meaning UTC.
    #[must_use]
    pub fn fill_empty_time_zone(&mut self) -> bool {
        let fill = self.server.timezone.trim().is_empty() && self.is_unused();
        if fill {
            self.server.timezone = crate::local_time::system_time_zone_name();
        }
        fill
    }

    /// Whether the vault entry `key` encrypts archives (the default key or one chosen in a job).
    #[must_use]
    pub fn is_archive_password_key(&self, key: &str) -> bool {
        std::iter::once("DB2WORM_7Z_PASSWORD")
            .chain(
                self.jobs
                    .iter()
                    .map(|job| job.compression.password_env.as_str()),
            )
            .any(|known| known.trim().eq_ignore_ascii_case(key.trim()))
    }

    /// Directories outside `data_dir` that the configured storage and jobs write to. The systemd
    /// unit has to list them, because it mounts the rest of the filesystem read-only.
    #[must_use]
    pub fn external_write_paths(&self) -> Vec<PathBuf> {
        let jobs = self.jobs.iter().flat_map(|job| {
            [
                job.options.temp_staging_dir.as_ref(),
                job.options.local_backup_copy_dir.as_ref(),
            ]
        });
        let mut paths: Vec<PathBuf> = std::iter::once(self.storage.local_path.as_ref())
            .chain(jobs)
            .chain(self.file_jobs.iter().map(|job| job.local_copy_dir.as_ref()))
            .flatten()
            .filter(|p| !p.as_os_str().is_empty() && !p.starts_with(&self.data_dir))
            .cloned()
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let cfg = Self::load_unvalidated(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parses configuration syntax without running semantic validation so diagnostic commands
    /// (`db2wormd doctor --json`) can still report structured `config: Fail` and audit other barriers (#74).
    pub fn load_unvalidated(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|source| ConfigError::TomlReadFile {
            path: path.to_path_buf(),
            source: Box::new(source),
        })
    }

    /// Saves configuration atomically via sibling temp file + `sync_all` + rename (#47).
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        if let Some(parent) = non_empty_parent(path) {
            std::fs::create_dir_all(parent)?;
        }
        let body = self.to_pretty_toml()?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("db2worm.toml");
        let tmp_path =
            path.with_file_name(format!(".{name}.{}.tmp", db2worm_core::OperationId::new()));
        {
            use std::io::Write;
            #[cfg(unix)]
            let mut f = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)?
            };
            #[cfg(not(unix))]
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            f.write_all(body.as_bytes())?;
            f.sync_all()?;
        }
        db2worm_core::atomic_replace_file(&tmp_path, path)?;
        Ok(())
    }

    pub fn to_pretty_toml(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Delegates SMB3 transport-encryption policy validation to `db2worm-core` (Single Source of Truth).
    pub fn validate_smb_transport_policy(&self) -> Result<(), String> {
        let smb_active = self.storage.kind() == StorageKind::Smb;
        let literal_ts_ip = extract_tailscale_ip_from_storage(&self.storage).is_some();
        validate_smb_transport_encryption_policy(
            self.network_profile,
            self.storage.smb_transport_encryption,
            smb_active,
            literal_ts_ip,
        )
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.bind_addr.trim().is_empty() {
            return Err(ConfigError::Validation(
                "bind_addr must not be empty".to_string(),
            ));
        }
        crate::file_jobs::validate_file_jobs(&self.file_jobs).map_err(ConfigError::Validation)?;
        let any_encryption_active = self.encrypt_archives
            || self.jobs.iter().any(|j| j.enabled && j.compression.encrypt)
            || self.file_jobs.iter().any(|j| j.enabled && j.encrypt);
        if self.mode == OperatingMode::Production
            && any_encryption_active
            && !self.recovery_key_confirmed
        {
            return Err(ConfigError::Validation(
                "Production mode with encryption requires recovery_key_confirmed = true after exporting the 7-Zip recovery key."
                    .to_string(),
            ));
        }
        if self.schedule.full_hour_utc > 23 || self.schedule.full_minute_utc > 59 {
            return Err(ConfigError::Validation(
                "full schedule hour/minute out of range".to_string(),
            ));
        }
        if self.schedule.diff_start_hour_utc > 23
            || self.schedule.diff_end_hour_utc > 23
            || self.schedule.diff_minute_utc > 59
        {
            return Err(ConfigError::Validation(
                "diff schedule hour/minute out of range (0..=23 / 0..=59)".to_string(),
            ));
        }
        if self.schedule.log_offset_minute > 59 {
            return Err(ConfigError::Validation(
                "log_offset_minute must be 0..=59".to_string(),
            ));
        }
        if self.schedule.restore_test_hour_utc > 23 || self.schedule.restore_test_minute_utc > 59 {
            return Err(ConfigError::Validation(
                "restore_test schedule hour/minute out of range (0..=23 / 0..=59)".to_string(),
            ));
        }
        if self.schedule.diff_interval_hours == 0 || self.schedule.diff_interval_hours > 24 {
            return Err(ConfigError::Validation(
                "diff_interval_hours must be 1..=24".to_string(),
            ));
        }
        if self.schedule.log_interval_minutes == 0 || self.schedule.log_interval_minutes > 1440 {
            return Err(ConfigError::Validation(
                "log_interval_minutes must be 1..=1440".to_string(),
            ));
        }
        if !(1..=7).contains(&self.schedule.restore_test_weekday) {
            return Err(ConfigError::Validation(
                "restore_test_weekday must be 1 (Mon) .. 7 (Sun)".to_string(),
            ));
        }
        if self.storage.quota_gb == 0 || self.storage.retention_days == 0 {
            return Err(ConfigError::Validation(
                "storage.quota_gb and storage.retention_days must be >= 1".to_string(),
            ));
        }
        self.storage
            .validate_sftp()
            .map_err(ConfigError::Validation)?;
        const MAX_RETENTION_DAYS: u32 = 365_000;
        if self.storage.retention_days > MAX_RETENTION_DAYS {
            return Err(ConfigError::Validation(format!(
                "storage.retention_days must be <= {MAX_RETENTION_DAYS} (got {})",
                self.storage.retention_days
            )));
        }
        if self.storage.worm_lock_days > MAX_RETENTION_DAYS {
            return Err(ConfigError::Validation(format!(
                "storage.worm_lock_days must be <= {MAX_RETENTION_DAYS} (got {})",
                self.storage.worm_lock_days
            )));
        }
        if self.storage.smb_parallel_streams == 0
            || self.storage.smb_parallel_streams > db2worm_storage::SMB_MAX_PARALLEL_STREAMS
        {
            return Err(ConfigError::Validation(format!(
                "storage.smb_parallel_streams must be 1..={} (got {})",
                db2worm_storage::SMB_MAX_PARALLEL_STREAMS,
                self.storage.smb_parallel_streams
            )));
        }
        if self.storage.upload_outage_tolerance_secs > db2worm_storage::MAX_OUTAGE_TOLERANCE_SECS {
            return Err(ConfigError::Validation(format!(
                "storage.upload_outage_tolerance_secs must be <= {} (got {})",
                db2worm_storage::MAX_OUTAGE_TOLERANCE_SECS,
                self.storage.upload_outage_tolerance_secs
            )));
        }
        if let Some(local) = self.storage.local_path.as_ref()
            && local.to_string_lossy().trim().is_empty()
        {
            return Err(ConfigError::Validation(
                "storage.local_path must not be empty when set".to_string(),
            ));
        }
        if let Some(ep) = self.storage.s3_endpoint.as_deref()
            && ep.contains('@')
        {
            return Err(ConfigError::Validation(
                "storage.s3_endpoint must not contain a user name or password; save the S3 keys as secrets instead".to_string(),
            ));
        }
        if !self.storage.subdir.trim().is_empty() {
            db2worm_storage::normalize_rel_path(&self.storage.subdir)
                .map_err(|err| ConfigError::Validation(format!("Invalid storage.subdir: {err}")))?;
        }
        if let Some(ep) = self.storage.s3_endpoint.as_deref()
            && !ep.trim().is_empty()
            && self
                .storage
                .s3_bucket
                .as_deref()
                .is_none_or(|b| b.trim().is_empty())
        {
            return Err(ConfigError::Validation(
                "storage.s3_bucket is required when storage.s3_endpoint is configured".to_string(),
            ));
        }
        if let Some(bucket) = self.storage.s3_bucket.as_deref()
            && !bucket.trim().is_empty()
            && self
                .storage
                .s3_endpoint
                .as_deref()
                .is_none_or(|ep| ep.trim().is_empty())
        {
            return Err(ConfigError::Validation(
                "storage.s3_endpoint is required when storage.s3_bucket is configured".to_string(),
            ));
        }
        if let Some(env_name) = self.storage.s3_access_key_env.as_deref() {
            validate_env_var_name("storage.s3_access_key_env", env_name)?;
        }
        if let Some(env_name) = self.storage.s3_secret_key_env.as_deref() {
            validate_env_var_name("storage.s3_secret_key_env", env_name)?;
        }
        if let Some(ca) = self.storage.s3_ca_cert_path.as_ref() {
            let ca_str = ca.to_string_lossy();
            if ca_str.trim().is_empty() || ca_str.chars().any(char::is_control) {
                return Err(ConfigError::Validation(
                    "storage.s3_ca_cert_path must not be empty or contain control characters when set"
                        .to_string(),
                ));
            }
        }
        if self.tailscale_require_direct && self.network_profile == NetworkProfile::OfflineLan {
            return Err(ConfigError::Validation(
                "tailscale_require_direct = true cannot be combined with network_profile = offline_lan (switch network_profile to 'tailscale_strict' or disable tailscale_require_direct)."
                    .to_string(),
            ));
        }
        self.validate_smb_transport_policy()
            .map_err(ConfigError::Validation)?;
        let mut seen_names = std::collections::HashSet::new();
        for db in &self.databases {
            if db.engine == DatabaseEngine::Files {
                return Err(ConfigError::Validation(format!(
                    "database '{}': files are backed up by [[file_jobs]], not by [[databases]]",
                    db.name
                )));
            }
            if db.name.trim().is_empty() || db.host.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "database name and host must not be empty".to_string(),
                ));
            }
            if !seen_names.insert(db.name.trim().to_ascii_lowercase()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate database name '{}' in [[databases]]",
                    db.name
                )));
            }
            if let Some(pw_env) = db.password_env.as_deref() {
                crate::jobs::validate_db_password_env_name(pw_env)
                    .map_err(ConfigError::Validation)?;
            }
            if let Some(days) = db.msdb_cleanup_retention_days
                && days > MAX_RETENTION_DAYS
            {
                return Err(ConfigError::Validation(format!(
                    "database '{}' msdb_cleanup_retention_days must be <= {MAX_RETENTION_DAYS} (got {days})",
                    db.name
                )));
            }
            if db.engine == DatabaseEngine::PostgreSql
                && db.username.as_deref().is_none_or(|u| u.trim().is_empty())
            {
                return Err(ConfigError::Validation(format!(
                    "PostgreSQL database '{}' requires a non-empty username",
                    db.name
                )));
            }
            if db.engine != DatabaseEngine::PostgreSql
                && db.pg_backup_mode == PostgreSqlBackupMode::PhysicalBaseAndWal
            {
                return Err(ConfigError::Validation(format!(
                    "database '{}': pg_backup_mode = physical_base_and_wal is only valid for PostgreSQL",
                    db.name
                )));
            }
        }
        if let Some(ref smtp) = self.notify.smtp {
            if smtp.host.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "notify.smtp.host must not be empty".to_string(),
                ));
            }
            if smtp.port == 0 {
                return Err(ConfigError::Validation(
                    "notify.smtp.port must be 1..=65535".to_string(),
                ));
            }
            if smtp.from.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "notify.smtp.from must not be empty".to_string(),
                ));
            }
            if !smtp.to.iter().any(|r| !r.trim().is_empty()) {
                return Err(ConfigError::Validation(
                    "notify.smtp.to must contain at least one non-empty recipient".to_string(),
                ));
            }
            if smtp.tls_mode == db2worm_notify::SmtpTlsMode::None
                && !smtp.username.trim().is_empty()
            {
                return Err(ConfigError::Validation(
                    "notify.smtp.tls_mode = none cannot be combined with SMTP authentication username (use start_tls or implicit_tls)".to_string(),
                ));
            }
        }
        if let Some(ref tg) = self.notify.telegram {
            db2worm_notify::validate_telegram_chat_id(&tg.chat_id)
                .map_err(ConfigError::Validation)?;
            validate_env_var_name("notify.telegram.bot_token_env", &tg.bot_token_env)?;
        }
        if let Some(pin) = self
            .lzlab
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !db2worm_core::is_valid_sha256_hex(pin)
        {
            return Err(ConfigError::Validation(
                "lzlab.expected_sha256 must be a 64-character hexadecimal SHA-256 digest"
                    .to_string(),
            ));
        }
        if self.lzlab.max_memory_mib == Some(0) {
            return Err(ConfigError::Validation(
                "lzlab.max_memory_mib must be > 0 when set".to_string(),
            ));
        }
        if self
            .lzlab
            .audit_threads
            .is_some_and(|t| !(1..=db2worm_core::LZLAB_MAX_AUDIT_THREADS).contains(&t))
        {
            return Err(ConfigError::Validation(format!(
                "lzlab.audit_threads must be within 1..={} for LZLab",
                db2worm_core::LZLAB_MAX_AUDIT_THREADS
            )));
        }
        if self
            .lzlab
            .decode_threads
            .is_some_and(|t| !(1..=db2worm_core::LZLAB_MAX_DECODE_THREADS).contains(&t))
        {
            return Err(ConfigError::Validation(format!(
                "lzlab.decode_threads must be within 1..={} for LZLab",
                db2worm_core::LZLAB_MAX_DECODE_THREADS
            )));
        }
        crate::jobs::validate_multi_server_config_with_legacy(
            &self.server,
            &self.databases,
            &self.connections,
            &self.jobs,
            &self.restore_tasks,
        )
        .map_err(ConfigError::Validation)?;
        Ok(())
    }
}

fn validate_env_var_name(field_name: &str, raw: &str) -> Result<(), ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err(ConfigError::Validation(format!(
            "{field_name} must be a valid environment variable name"
        )));
    }
    Ok(())
}

/// Returns `true` ONLY when `bind_addr` listens strictly on a loopback address (`127.x.x.x`, `::1`, or `localhost`, #47).
#[must_use]
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        trimmed.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Returns `Some(parent)` only when `path` has a non-empty parent directory (prevents `create_dir_all("")` errors).
#[must_use]
pub fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
}

fn parse_tailscale_ip(raw_host: &str) -> Option<String> {
    let trimmed = raw_host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or_else(|| raw_host.trim());
    let ip: std::net::IpAddr = trimmed.parse().ok()?;
    db2worm_tailscale::is_tailscale_ip(ip).then(|| ip.to_string())
}

/// Extracts a Tailscale CGNAT/ULA IP from the active `storage` target (`s3_endpoint` or `smb_unc`)
/// so operators do not need to enter the NAS Tailscale IP twice in Settings.
#[must_use]
pub fn extract_tailscale_ip_from_storage(storage: &StorageTargetConfig) -> Option<String> {
    if storage
        .local_path
        .as_ref()
        .is_some_and(|p| !p.as_os_str().is_empty())
    {
        return None;
    }
    if let Some(raw_s3) = storage.s3_endpoint.as_deref()
        && !raw_s3.trim().is_empty()
    {
        return reqwest::Url::parse(raw_s3.trim())
            .ok()
            .and_then(|parsed| parsed.host_str().and_then(parse_tailscale_ip));
    }
    if storage.kind() == StorageKind::Sftp {
        return storage.sftp_host.as_deref().and_then(parse_tailscale_ip);
    }
    if let Some(raw_unc) = storage.smb_unc.as_deref() {
        let trimmed = raw_unc.trim();
        let rest = trimmed
            .strip_prefix("\\\\")
            .or_else(|| trimmed.strip_prefix("//"))?;
        let host = rest.split(['\\', '/']).next().unwrap_or("");
        return parse_tailscale_ip(host);
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_notify::{SmtpConfig, SmtpTlsMode};

    use super::*;

    #[test]
    fn the_web_interface_only_takes_lzlab_from_folders_of_an_administrator() {
        let mut saved = DaemonConfig::default();
        let program_dir = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let foreign = tempfile::tempdir().unwrap();
        let problem = |saved: &DaemonConfig, path: &Path| {
            untrusted_lzlab_path(path, saved, Locale::En).unwrap_or_default()
        };
        assert_eq!(problem(&saved, &program_dir.join("lzlab-1.0")), "");
        let network = format!("//{}", program_dir.join("lzlab").display());
        for refused in [
            program_dir.join("other"),
            program_dir.join("lzlab\n"),
            foreign.path().join("lzlab"),
            PathBuf::from("lzlab"),
            PathBuf::from(r"\\server\share\lzlab.exe"),
            PathBuf::from(network),
        ] {
            let text = problem(&saved, &refused);
            assert!(text.contains("is not allowed here"), "{refused:?}: {text}");
        }
        // What is already set in `db2worm.toml` can be saved again.
        saved.lzlab.binary_path = Some(foreign.path().join("lzlab"));
        assert_eq!(problem(&saved, &foreign.path().join("lzlab")), "");
    }

    #[test]
    fn a_self_test_only_counts_for_the_configured_lzlab() {
        let lzlab = |path: &str| LzLabDaemonConfig {
            binary_path: Some(PathBuf::from(path)),
            ..Default::default()
        };
        let receipt = r#"{"program":"/opt/a/lzlab"}"#;
        assert!(is_receipt_of_other_lzlab(receipt, &lzlab("/opt/b/lzlab")));
        assert!(!is_receipt_of_other_lzlab(receipt, &lzlab("/opt/a/lzlab")));
        // Without a configured program, or in a receipt of an older version, there is nothing to compare.
        assert!(!is_receipt_of_other_lzlab(receipt, &lzlab("")));
        assert!(!is_receipt_of_other_lzlab("{}", &lzlab("/opt/b/lzlab")));
    }

    #[test]
    fn a_server_with_only_file_jobs_is_in_use_but_has_no_databases() {
        let mut cfg = DaemonConfig::default();
        cfg.databases.clear();
        assert!(cfg.is_unused() && cfg.has_no_databases() && !cfg.runs_file_jobs());
        cfg.file_jobs = vec![crate::file_jobs::FileJobConfig::default()];
        assert!(!cfg.is_unused() && cfg.has_no_databases() && cfg.runs_file_jobs());
        cfg.server.role = crate::jobs::ServerRole::Hotspare;
        assert!(!cfg.runs_file_jobs(), "a standby server pauses them");
        cfg.server.role = crate::jobs::ServerRole::Backup;
        cfg.file_jobs[0].enabled = false;
        assert!(!cfg.runs_file_jobs());
        cfg.file_jobs.clear();
        cfg.restore_tasks = vec![crate::jobs::RestoreMirrorTaskConfig::default()];
        assert!(!cfg.is_unused() && !cfg.has_no_databases());
        cfg.restore_tasks.clear();
        cfg.jobs = vec![crate::jobs::BackupJobConfig::default()];
        assert!(!cfg.is_unused() && !cfg.has_no_databases());
    }

    #[test]
    fn an_empty_watcher_report_path_counts_as_not_set() {
        let mut cfg = DaemonConfig::default();
        assert_eq!(cfg.watcher_report_path(), None);
        cfg.watcher_status_path = Some(PathBuf::from(" "));
        assert_eq!(cfg.watcher_report_path(), None);
        cfg.watcher_status_path = Some(PathBuf::from("/srv/watch.json"));
        assert_eq!(
            cfg.watcher_report_path(),
            Some(PathBuf::from("/srv/watch.json"))
        );
    }

    #[test]
    fn file_jobs_count_for_lzlab_encryption_and_the_legacy_schedule() {
        use crate::jobs::ArchiveFormat;
        let with = |change: fn(&mut crate::file_jobs::FileJobConfig)| {
            let mut job = crate::file_jobs::FileJobConfig {
                id: "images".to_string(),
                name: "Images".to_string(),
                folders: vec![std::env::temp_dir()],
                ..Default::default()
            };
            change(&mut job);
            DaemonConfig {
                encrypt_archives: false,
                file_jobs: vec![job],
                ..DaemonConfig::default()
            }
        };
        assert!(DaemonConfig::default().runs_legacy_schedule());
        assert!(!with(|_| {}).runs_legacy_schedule());
        assert!(!with(|_| {}).uses_lzlab());
        assert!(with(|j| j.format = ArchiveFormat::LzLab).uses_lzlab());

        // Production needs the exported key as soon as one active job encrypts.
        let is_valid = |mut cfg: DaemonConfig| {
            cfg.mode = OperatingMode::Production;
            cfg.validate().is_ok()
        };
        assert!(!is_valid(with(|_| {})));
        assert!(is_valid(with(|j| j.encrypt = false)));
        assert!(is_valid(with(|j| j.enabled = false)));
    }

    #[test]
    fn a_stored_sftp_login_belongs_to_one_server() {
        let secret = || Some(SecretString::new("pass-1"));
        assert!(SftpLogin::default().is_empty());
        let password = SftpLogin {
            password: secret(),
            private_key: None,
        };
        let private_key = SftpLogin {
            password: None,
            private_key: secret(),
        };
        assert!(!password.is_empty() && !private_key.is_empty());

        let saved = StorageTargetConfig {
            sftp_host: Some("sftp.example.com".to_string()),
            sftp_username: Some("backup".to_string()),
            sftp_host_key: Some(format!("SHA256:{}", "A".repeat(43))),
            ..Default::default()
        };
        let mut same = saved.clone();
        same.sftp_host = Some(" SFTP.example.com".to_string());
        same.sftp_port = Some(22);
        assert!(same.same_sftp_server(&saved));
        let changes: [fn(&mut StorageTargetConfig); 4] = [
            |s| s.sftp_host = Some("other.example.com".to_string()),
            |s| s.sftp_port = Some(2222),
            |s| s.sftp_username = Some("other".to_string()),
            |s| s.sftp_host_key = None,
        ];
        for change in changes {
            let mut other = saved.clone();
            change(&mut other);
            assert!(!other.same_sftp_server(&saved));
            // Two targets without a confirmed key are never the same.
            assert!(other.sftp_host_key.is_some() || !other.same_sftp_server(&other));
        }

        let locked = WormProtectionLevel::Verified;
        assert_eq!(
            saved.shown_worm_level(locked),
            WormProtectionLevel::Standard
        );
        let share = StorageTargetConfig::default();
        assert_eq!(share.shown_worm_level(locked), locked);
    }

    #[test]
    fn only_an_unused_server_gets_the_time_zone_of_the_machine() {
        let mut cfg = DaemonConfig::default();
        cfg.server.timezone = "Europe/Berlin".to_string();
        assert!(!cfg.fill_empty_time_zone());
        assert_eq!(cfg.server.timezone, "Europe/Berlin");
        cfg.server.timezone = String::new();
        assert!(cfg.fill_empty_time_zone());
        assert_eq!(
            cfg.server.timezone,
            crate::local_time::system_time_zone_name()
        );
        // With plans, an empty zone keeps its meaning (UTC).
        cfg.server.timezone = String::new();
        cfg.jobs.push(crate::jobs::BackupJobConfig::default());
        assert!(!cfg.fill_empty_time_zone());
        assert!(cfg.server.timezone.is_empty());
    }

    #[test]
    fn saving_the_time_zone_keeps_a_relative_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig {
            data_dir: PathBuf::from("data"),
            ..Default::default()
        };
        cfg.server.timezone = String::new();
        cfg.save(&path).unwrap();
        let running = crate::load_service_config(&path).unwrap();
        assert_eq!(running.data_dir, dir.path().join("data"));
        let saved = DaemonConfig::load(&path).unwrap();
        assert_eq!(saved.data_dir, PathBuf::from("data"));
        assert_eq!(saved.server.timezone, running.server.timezone);
        assert!(!saved.server.timezone.is_empty());
    }

    #[test]
    fn an_unused_server_schedules_in_its_own_time_zone() {
        let zoned = || {
            let mut cfg = DaemonConfig::default();
            cfg.server.timezone = "Europe/Berlin".to_string();
            cfg
        };
        let mut unused = zoned();
        assert_eq!(unused.time_zone(), Tz::Europe__Berlin);
        assert!(unused.is_unused());
        assert_eq!(unused.schedule_zone_name(), "UTC");
        unused.use_local_schedules_if_unused();
        assert_eq!(unused.schedule_zone_name(), "Europe/Berlin");

        // Jobs for files count as use, but leave the schedules of later database jobs free.
        let mut with_files = zoned();
        with_files.file_jobs.push(Default::default());
        assert!(!with_files.is_unused());
        with_files.use_local_schedules_if_unused();
        assert_eq!(with_files.schedule_zone_name(), "Europe/Berlin");

        // Any existing job, database or mirror keeps the schedules as they are.
        let mut with_job = zoned();
        with_job.jobs.push(BackupJobConfig::default());
        let mut with_mirror = zoned();
        with_mirror
            .restore_tasks
            .push(RestoreMirrorTaskConfig::default());
        let mut with_database = zoned();
        with_database.databases.push(DatabaseTargetConfig {
            name: "shop".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: None,
            username: None,
            password_env: None,
            windows_auth: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            sql_compress: true,
            enabled: true,
        });
        for mut used in [with_job, with_mirror, with_database] {
            assert!(!used.is_unused());
            used.use_local_schedules_if_unused();
            assert_eq!(used.schedule_zone_name(), "UTC");
        }
    }

    fn valid_smtp() -> SmtpConfig {
        SmtpConfig {
            host: "mail.example.com".to_string(),
            port: 587,
            username: "alerts@example.com".to_string(),
            password: None,
            from: "db2worm@example.com".to_string(),
            to: vec!["ops@example.com".to_string()],
            tls_mode: SmtpTlsMode::StartTls,
        }
    }

    fn sample_conn() -> DbmsConnectionConfig {
        DbmsConnectionConfig {
            id: "c1".to_string(),
            name: "Main SQL".to_string(),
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
        }
    }

    #[test]
    fn smtp_validation_checks_host_port_from_to_and_tls_auth_barriers() {
        let mut cfg = DaemonConfig::default();
        cfg.notify.smtp = Some(valid_smtp());
        assert!(cfg.validate().is_ok());

        // Blank host rejected
        cfg.notify.smtp = Some(SmtpConfig {
            host: "   ".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Port 0 rejected
        cfg.notify.smtp = Some(SmtpConfig {
            port: 0,
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Blank from rejected
        cfg.notify.smtp = Some(SmtpConfig {
            from: "  ".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Empty or whitespace-only recipients rejected
        cfg.notify.smtp = Some(SmtpConfig {
            to: vec!["   ".to_string()],
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());
        cfg.notify.smtp = Some(SmtpConfig {
            to: Vec::new(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        // Plaintext SMTP (`tls_mode = None`) MUST reject non-empty username, allow empty username
        cfg.notify.smtp = Some(SmtpConfig {
            tls_mode: SmtpTlsMode::None,
            username: "authuser".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_err());

        cfg.notify.smtp = Some(SmtpConfig {
            tls_mode: SmtpTlsMode::None,
            username: "   ".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_ok());

        cfg.notify.smtp = Some(SmtpConfig {
            tls_mode: SmtpTlsMode::ImplicitTls,
            username: "authuser".to_string(),
            ..valid_smtp()
        });
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn validation_checks_encrypted_jobs_s3_endpoint_and_storage_subdir() {
        let mut cfg = DaemonConfig {
            mode: OperatingMode::Production,
            encrypt_archives: false,
            recovery_key_confirmed: false,
            connections: vec![sample_conn()],
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());

        // Disabled encrypted job does NOT require recovery_key_confirmed.
        let mut job = BackupJobConfig {
            id: "j1".to_string(),
            name: "Nightly".to_string(),
            connection_id: "c1".to_string(),
            enabled: false,
            ..Default::default()
        };
        job.compression.encrypt = true;
        cfg.jobs = vec![job.clone()];
        assert!(cfg.validate().is_ok());

        // Enabled unencrypted job does NOT require recovery_key_confirmed.
        job.enabled = true;
        job.compression.encrypt = false;
        cfg.jobs = vec![job.clone()];
        assert!(cfg.validate().is_ok());

        // Enabled encrypted job in Production MUST require recovery_key_confirmed.
        job.compression.encrypt = true;
        cfg.jobs = vec![job];
        assert!(cfg.validate().is_err());
        cfg.recovery_key_confirmed = true;
        assert!(cfg.validate().is_ok());

        // storage.s3_bucket without storage.s3_endpoint rejected; blank bucket allowed; both allowed.
        cfg.storage.s3_bucket = Some("worm-bucket".to_string());
        cfg.storage.s3_endpoint = None;
        assert!(cfg.validate().is_err());
        cfg.storage.s3_endpoint = Some("   ".to_string());
        assert!(cfg.validate().is_err());
        cfg.storage.s3_endpoint = Some("https://s3.example.com".to_string());
        assert!(cfg.validate().is_ok());
        cfg.storage.s3_bucket = Some("   ".to_string());
        cfg.storage.s3_endpoint = None;
        assert!(cfg.validate().is_ok());

        // storage.s3_ca_cert_path rejects blank or control-character paths and allows valid PEM paths.
        cfg.storage.s3_ca_cert_path = Some(PathBuf::from("   "));
        assert!(cfg.validate().is_err());
        cfg.storage.s3_ca_cert_path = Some(PathBuf::from("/etc/ssl/ca\n.pem"));
        assert!(cfg.validate().is_err());
        cfg.storage.s3_ca_cert_path = Some(PathBuf::from("/etc/ssl/s3-ca.pem"));
        assert!(cfg.validate().is_ok());
        cfg.storage.s3_ca_cert_path = None;
        cfg.storage.s3_bucket = None;

        // storage.subdir validated via normalize_rel_path when non-empty.
        cfg.storage.subdir = "../escape".to_string();
        assert!(cfg.validate().is_err());
        cfg.storage.subdir = String::new();
        assert!(cfg.validate().is_ok());
        cfg.storage.subdir = "DB2WORM/Prod".to_string();
        assert!(cfg.validate().is_ok());

        // Telegram notification validation + Tailscale IP auto-derivation from SMB/S3.
        cfg.notify.telegram = Some(db2worm_notify::TelegramConfig {
            chat_id: "   ".to_string(),
            bot_token_env: "DB2WORM_TELEGRAM_BOT_TOKEN".to_string(),
            bot_token: None,
            api_base_url: None,
        });
        assert!(cfg.validate().is_err());
        cfg.notify.telegram = Some(db2worm_notify::TelegramConfig {
            chat_id: "-1001234567890".to_string(),
            bot_token_env: "   ".to_string(),
            bot_token: None,
            api_base_url: None,
        });
        assert!(cfg.validate().is_err());
        cfg.notify.telegram = Some(db2worm_notify::TelegramConfig {
            chat_id: "-1001234567890".to_string(),
            bot_token_env: "BAD-ENV!".to_string(),
            bot_token: None,
            api_base_url: None,
        });
        assert!(cfg.validate().is_err());
        cfg.notify.telegram = Some(db2worm_notify::TelegramConfig {
            chat_id: "-1001234567890".to_string(),
            bot_token_env: "DB2WORM_TELEGRAM_BOT_TOKEN".to_string(),
            bot_token: None,
            api_base_url: None,
        });
        assert!(cfg.validate().is_ok());

        let mut st = StorageTargetConfig {
            local_path: Some(PathBuf::from("")),
            smb_unc: Some(r"\\100.64.12.34\sqlbackup".to_string()),
            s3_endpoint: Some("   ".to_string()),
            ..Default::default()
        };
        assert_eq!(
            extract_tailscale_ip_from_storage(&st).as_deref(),
            Some("100.64.12.34")
        );
        st.local_path = Some(PathBuf::from("/mnt/local-usb"));
        assert_eq!(extract_tailscale_ip_from_storage(&st), None);
        st.local_path = None;
        st.s3_endpoint = None;
        st.smb_unc = Some("//100.100.1.2/share".to_string());
        assert_eq!(
            extract_tailscale_ip_from_storage(&st).as_deref(),
            Some("100.100.1.2")
        );
        st.smb_unc = Some(r"\\192.168.1.10\sqlbackup".to_string());
        assert_eq!(extract_tailscale_ip_from_storage(&st), None);
        st.smb_unc = Some(r"100.64.12.34\sqlbackup".to_string());
        assert_eq!(extract_tailscale_ip_from_storage(&st), None);
        st.smb_unc = Some(r"\\100.64.12.34\sqlbackup".to_string());
        st.s3_endpoint = Some("https://100.77.8.9:9000".to_string());
        assert_eq!(
            extract_tailscale_ip_from_storage(&st).as_deref(),
            Some("100.77.8.9")
        );
        let mut blank_local = DaemonConfig::default();
        blank_local.storage.local_path = Some(PathBuf::from("   "));
        assert!(blank_local.validate().is_err());
        st.s3_endpoint = Some("https://[fd7a:115c:a1e0::1]:9000".to_string());
        assert_eq!(
            extract_tailscale_ip_from_storage(&st).as_deref(),
            Some("fd7a:115c:a1e0::1")
        );
        st.s3_endpoint = Some("https://s3.eu-central-1.amazonaws.com".to_string());
        assert_eq!(extract_tailscale_ip_from_storage(&st), None);
    }

    #[test]
    fn validates_s3_and_telegram_env_var_names() {
        let mut cfg = DaemonConfig::default();
        cfg.storage.s3_access_key_env = Some("AWS_ACCESS_KEY_ID".to_string());
        cfg.storage.s3_secret_key_env = Some("AWS_SECRET_ACCESS_KEY".to_string());
        assert!(cfg.validate().is_ok());

        for bad in ["", "   ", "BAD-KEY", r"BAD\KEY", "BAD\nKEY"] {
            let mut bad_ak = DaemonConfig::default();
            bad_ak.storage.s3_access_key_env = Some(bad.to_string());
            assert!(
                bad_ak.validate().is_err(),
                "expected invalid s3_access_key_env for {bad:?}"
            );

            let mut bad_sk = DaemonConfig::default();
            bad_sk.storage.s3_secret_key_env = Some(bad.to_string());
            assert!(
                bad_sk.validate().is_err(),
                "expected invalid s3_secret_key_env for {bad:?}"
            );
        }
    }

    #[test]
    fn validates_retention_upper_bounds_and_load_unvalidated() {
        let mut cfg = DaemonConfig::default();
        cfg.storage.retention_days = 365_000;
        cfg.storage.worm_lock_days = 365_000;
        cfg.databases.push(DatabaseTargetConfig {
            name: "erp".to_string(),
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
            msdb_cleanup_retention_days: Some(365_000),
            require_pg_globals: false,
            pg_backup_mode: PostgreSqlBackupMode::LogicalDump,
            sql_compress: false,
            enabled: true,
        });
        assert!(cfg.validate().is_ok());

        let mut bad_ret = cfg.clone();
        bad_ret.storage.retention_days = 365_001;
        assert!(bad_ret.validate().is_err());

        let mut bad_worm = cfg.clone();
        bad_worm.storage.worm_lock_days = 365_001;
        assert!(bad_worm.validate().is_err());

        let mut bad_msdb = cfg.clone();
        bad_msdb.databases[0].msdb_cleanup_retention_days = Some(365_001);
        assert!(bad_msdb.validate().is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.toml");
        std::fs::write(&path, toml::to_string(&bad_ret).unwrap()).unwrap();
        assert!(DaemonConfig::load(&path).is_err());
        let parsed = DaemonConfig::load_unvalidated(&path).expect("syntax-valid config loads");
        assert_eq!(parsed.storage.retention_days, 365_001);
    }

    #[test]
    fn starter_toml_omits_empty_arrays_so_documented_table_blocks_append_cleanly() {
        let cfg = DaemonConfig::default();
        assert!(!cfg.schedule.restore_test_enabled);
        assert!(!cfg.schedule.allow_restore_test_on_source_server);

        let rendered = cfg.to_pretty_toml().unwrap();
        for forbidden in [
            "databases = []",
            "connections = []",
            "jobs = []",
            "restore_tasks = []",
        ] {
            assert!(
                !rendered.contains(forbidden),
                "starter config must omit '{forbidden}' so [[...]] blocks can be appended"
            );
        }

        // Appending the documented docker/README.md [[connections]], [[jobs]], and [[databases]] blocks
        // directly to a fresh init-config file must parse and validate without duplicate-key errors.
        let appended = format!(
            "{rendered}\n\
[[connections]]\n\
id = \"pg-docker\"\n\
name = \"Docker PostgreSQL 17\"\n\
engine = \"postgresql\"\n\
host = \"127.0.0.1\"\n\
port = 54320\n\
username = \"postgres\"\n\
password_env = \"DB2WORM_PG_PASSWORD\"\n\
encrypt_connection = false\n\
enabled = true\n\n\
[[jobs]]\n\
id = \"job-pg-docker\"\n\
name = \"Docker PostgreSQL Backup\"\n\
enabled = true\n\
connection_id = \"pg-docker\"\n\
selection_mode = \"selected\"\n\
selected_databases = [\"db2worm_test\"]\n\n\
[[databases]]\n\
name = \"master\"\n\
engine = \"mssql\"\n\
host = \"127.0.0.1\"\n\
port = 14330\n\
username = \"sa\"\n\
password_env = \"DB2WORM_MSSQL_PASSWORD\"\n\
trust_server_certificate = true\n"
        );
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("docker-test.toml");
        std::fs::write(&cfg_path, appended).unwrap();
        let loaded = DaemonConfig::load(&cfg_path).expect("appended docker blocks must load");
        assert_eq!(loaded.connections.len(), 1);
        assert_eq!(loaded.jobs.len(), 1);
        assert_eq!(loaded.databases.len(), 1);
        assert!(!loaded.jobs[0].schedule.restore_test_enabled);
        assert!(!loaded.jobs[0].schedule.allow_restore_test_on_source_server);

        // Broken TOML surfaces file path in ConfigError::TomlReadFile.
        let bad_path = dir.path().join("dup.toml");
        std::fs::write(&bad_path, "jobs = []\n[[jobs]]\nid = \"a\"\n").unwrap();
        let err = DaemonConfig::load(&bad_path).unwrap_err();
        assert!(matches!(err, ConfigError::TomlReadFile { .. }));
        let msg = err.to_string();
        assert!(msg.contains("dup.toml"));
        assert!(msg.contains("duplicate key"));
    }

    #[test]
    fn validates_smb_transport_encryption_and_remote_verify_mode_invariants() {
        // Parse/as_str roundtrips (kills config.rs mutants)
        assert_eq!(
            SmbTransportEncryption::parse_or_default("auto_in_tailscale"),
            SmbTransportEncryption::AutoInTailscale
        );
        assert_eq!(
            SmbTransportEncryption::parse_or_default("  AUTO_IN_TAILSCALE  "),
            SmbTransportEncryption::AutoInTailscale
        );
        assert_eq!(
            SmbTransportEncryption::parse_or_default("required"),
            SmbTransportEncryption::Required
        );
        assert_eq!(
            SmbTransportEncryption::parse_or_default("invalid"),
            SmbTransportEncryption::Required
        );
        assert_eq!(SmbTransportEncryption::Required.as_str(), "required");
        assert_eq!(
            SmbTransportEncryption::AutoInTailscale.as_str(),
            "auto_in_tailscale"
        );

        assert_eq!(
            RemoteVerifyMode::parse_or_default("size_and_manifest_only"),
            RemoteVerifyMode::SizeAndManifestOnly
        );
        assert_eq!(
            RemoteVerifyMode::parse_or_default("  SIZE_AND_MANIFEST_ONLY "),
            RemoteVerifyMode::SizeAndManifestOnly
        );
        assert_eq!(
            RemoteVerifyMode::parse_or_default("full_sha256"),
            RemoteVerifyMode::FullSha256
        );
        assert_eq!(
            RemoteVerifyMode::parse_or_default("other"),
            RemoteVerifyMode::FullSha256
        );
        assert_eq!(RemoteVerifyMode::FullSha256.as_str(), "full_sha256");
        assert_eq!(
            RemoteVerifyMode::SizeAndManifestOnly.as_str(),
            "size_and_manifest_only"
        );

        // Strict defaults & TOML backwards compatibility
        let default_cfg = DaemonConfig::default();
        assert_eq!(
            default_cfg.storage.smb_transport_encryption,
            SmbTransportEncryption::Required
        );
        assert_eq!(
            default_cfg.storage.remote_verify_mode,
            RemoteVerifyMode::FullSha256
        );
        assert!(default_cfg.storage.smb_adaptive_large_mtu);
        assert_eq!(
            default_cfg.storage.smb_parallel_streams,
            db2worm_storage::SMB_DEFAULT_PARALLEL_STREAMS
        );
        let stripped_toml: String = default_cfg
            .to_pretty_toml()
            .unwrap()
            .lines()
            .filter(|l| {
                !l.starts_with("smb_transport_encryption")
                    && !l.starts_with("remote_verify_mode")
                    && !l.starts_with("smb_adaptive_large_mtu")
                    && !l.starts_with("smb_parallel_streams")
                    && !l.starts_with("upload_outage_tolerance_secs")
                    && !l.starts_with("override_stuck_part_breaker")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let parsed_legacy: DaemonConfig = toml::from_str(&stripped_toml).unwrap();
        assert_eq!(
            parsed_legacy.storage.smb_transport_encryption,
            SmbTransportEncryption::Required
        );
        assert_eq!(
            parsed_legacy.storage.upload_outage_tolerance_secs,
            db2worm_storage::DEFAULT_OUTAGE_TOLERANCE_SECS
        );
        assert!(!parsed_legacy.storage.override_stuck_part_breaker);
        assert_eq!(
            parsed_legacy.storage.remote_verify_mode,
            RemoteVerifyMode::FullSha256
        );
        assert!(parsed_legacy.storage.smb_adaptive_large_mtu);
        assert_eq!(
            parsed_legacy.storage.smb_parallel_streams,
            db2worm_storage::SMB_DEFAULT_PARALLEL_STREAMS
        );

        // smb_parallel_streams exact boundary validation (0 rejected, 1 & 4 accepted, 5 rejected)
        let mut streams_zero = default_cfg.clone();
        streams_zero.storage.smb_parallel_streams = 0;
        assert!(streams_zero.validate().is_err());
        let mut streams_one = default_cfg.clone();
        streams_one.storage.smb_parallel_streams = 1;
        assert!(streams_one.validate().is_ok());
        let mut streams_max = default_cfg.clone();
        streams_max.storage.smb_parallel_streams = db2worm_storage::SMB_MAX_PARALLEL_STREAMS;
        assert!(streams_max.validate().is_ok());
        let mut streams_over = default_cfg.clone();
        streams_over.storage.smb_parallel_streams = db2worm_storage::SMB_MAX_PARALLEL_STREAMS + 1;
        assert!(streams_over.validate().is_err());

        // upload_outage_tolerance_secs boundary checks (0..=3600)
        assert_eq!(
            default_cfg.storage.upload_outage_tolerance_secs,
            db2worm_storage::DEFAULT_OUTAGE_TOLERANCE_SECS
        );
        assert!(!default_cfg.storage.override_stuck_part_breaker);
        let mut outage_zero = default_cfg.clone();
        outage_zero.storage.upload_outage_tolerance_secs = 0;
        assert!(outage_zero.validate().is_ok());
        let mut outage_max = default_cfg.clone();
        outage_max.storage.upload_outage_tolerance_secs =
            db2worm_storage::MAX_OUTAGE_TOLERANCE_SECS;
        assert!(outage_max.validate().is_ok());
        let mut outage_over = default_cfg.clone();
        outage_over.storage.upload_outage_tolerance_secs =
            db2worm_storage::MAX_OUTAGE_TOLERANCE_SECS + 1;
        assert!(outage_over.validate().is_err());

        // TailscaleStrict + AutoInTailscale + literal Tailscale IPv4 or IPv6 succeeds
        let ok_v4 = DaemonConfig {
            network_profile: NetworkProfile::TailscaleStrict,
            storage: StorageTargetConfig {
                smb_unc: Some(r"\\100.64.12.34\sqlbackup".to_string()),
                smb_transport_encryption: SmbTransportEncryption::AutoInTailscale,
                smb_adaptive_large_mtu: false,
                smb_parallel_streams: 4,
                remote_verify_mode: RemoteVerifyMode::SizeAndManifestOnly,
                upload_outage_tolerance_secs: 900,
                override_stuck_part_breaker: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(ok_v4.validate().is_ok());
        let roundtrip: DaemonConfig = toml::from_str(&ok_v4.to_pretty_toml().unwrap()).unwrap();
        assert_eq!(
            roundtrip.storage.smb_transport_encryption,
            SmbTransportEncryption::AutoInTailscale
        );
        assert!(!roundtrip.storage.smb_adaptive_large_mtu);
        assert_eq!(roundtrip.storage.smb_parallel_streams, 4);
        assert_eq!(
            roundtrip.storage.remote_verify_mode,
            RemoteVerifyMode::SizeAndManifestOnly
        );
        assert_eq!(roundtrip.storage.upload_outage_tolerance_secs, 900);
        assert!(roundtrip.storage.override_stuck_part_breaker);

        let mut ok_v6 = ok_v4.clone();
        ok_v6.storage.smb_unc = Some(r"\\[fd7a:115c:a1e0::1]\sqlbackup".to_string());
        assert!(ok_v6.validate().is_ok());

        // OfflineLan + AutoInTailscale MUST be rejected
        let mut bad_offline = ok_v4.clone();
        bad_offline.network_profile = NetworkProfile::OfflineLan;
        let err = bad_offline.validate().unwrap_err().to_string();
        assert!(err.contains("tailscale_strict"), "got: {err}");

        // TailscaleStrict + AutoInTailscale + non-Tailscale LAN IP or hostname MUST be rejected
        let mut bad_lan_ip = ok_v4.clone();
        bad_lan_ip.storage.smb_unc = Some(r"\\192.168.1.20\sqlbackup".to_string());
        let err_lan = bad_lan_ip.validate().unwrap_err().to_string();
        assert!(err_lan.contains("literal Tailscale IP"), "got: {err_lan}");

        let mut bad_hostname = ok_v4.clone();
        bad_hostname.storage.smb_unc = Some(r"\\nas.local\sqlbackup".to_string());
        assert!(bad_hostname.validate().is_err());

        // Blank s3_endpoint still treats SMB as active (kills `.trim().is_empty()` mutant)
        let mut blank_s3 = bad_lan_ip.clone();
        blank_s3.storage.s3_endpoint = Some("   ".to_string());
        assert!(blank_s3.validate().is_err());

        // Local or S3 target under TailscaleStrict does not fail SMB Tailscale-IP check
        let local_ok = DaemonConfig {
            network_profile: NetworkProfile::TailscaleStrict,
            storage: StorageTargetConfig {
                local_path: Some(PathBuf::from("/tmp/worm")),
                smb_unc: None,
                smb_transport_encryption: SmbTransportEncryption::AutoInTailscale,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(local_ok.validate().is_ok());

        let s3_ok = DaemonConfig {
            network_profile: NetworkProfile::TailscaleStrict,
            storage: StorageTargetConfig {
                smb_unc: None,
                s3_endpoint: Some("https://s3.eu-central-1.amazonaws.com".to_string()),
                s3_bucket: Some("worm-bucket".to_string()),
                smb_transport_encryption: SmbTransportEncryption::AutoInTailscale,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(s3_ok.validate().is_ok());
    }

    #[tokio::test]
    async fn lzlab_config_validation_resolution_and_selftest_cache_invalidation() {
        use db2worm_archiver::lzlab::mock_lzlab;
        use db2worm_core::sha256_file;

        // Invalid expected_sha256 rejected by DaemonConfig::validate
        let bad_sha = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                binary_path: None,
                expected_sha256: Some("not-a-sha256".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_sha.validate().is_err());

        // Invalid max_memory_mib / audit_threads rejected by DaemonConfig::validate
        let bad_mem = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                max_memory_mib: Some(0),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_mem.validate().is_err());
        let bad_audit = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                audit_threads: Some(7),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_audit.validate().is_err());
        let bad_audit_zero = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                audit_threads: Some(0),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_audit_zero.validate().is_err());
        let bad_decode = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                decode_threads: Some(9),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_decode.validate().is_err());
        let bad_decode_zero = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                decode_threads: Some(0),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(bad_decode_zero.validate().is_err());
        let ok_075_threads = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                audit_threads: Some(6),
                decode_threads: Some(8),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(ok_075_threads.validate().is_ok());
        let ok_min_threads = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                audit_threads: Some(1),
                decode_threads: Some(1),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(ok_min_threads.validate().is_ok());

        // Nothing configured and nothing installed: no archiver, no error.
        let discover = |cfg: &DaemonConfig, found: Option<PathBuf>| {
            resolve_lzlab_archiver_with_discovery(cfg, None, true, |_| found)
        };
        assert!(discover(&DaemonConfig::default(), None).unwrap().is_none());

        // The bundled program is used without any setting, and the configured pin reaches it.
        let bin = mock_lzlab::build_mock_lzlab_binary();
        let (bin_sha, _) = sha256_file(&bin).unwrap();
        let discovered_restore = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                binary_path: None,
                expected_sha256: Some(bin_sha.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut asked_pin = None;
        let via_path =
            resolve_lzlab_archiver_with_discovery(&discovered_restore, None, true, |pin| {
                asked_pin = pin.map(str::to_string);
                Some(bin.clone())
            })
            .unwrap()
            .unwrap();
        assert_eq!(asked_pin.as_deref(), Some(bin_sha.as_str()));
        assert_eq!(
            via_path.config().expected_sha256.as_deref(),
            Some(bin_sha.as_str())
        );

        let restore_only = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                binary_path: Some(bin.clone()),
                expected_sha256: Some(bin_sha.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(restore_only.validate().is_ok());
        let resolved_restore = resolve_lzlab_archiver(&restore_only, None, true)
            .unwrap()
            .unwrap();

        // Resolves with explicit threads, memory cap, audit_threads, decode_threads & runs + caches self-test
        let enabled = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                binary_path: Some(bin),
                expected_sha256: Some(bin_sha.clone()),
                max_memory_mib: Some(512),
                audit_threads: Some(2),
                decode_threads: Some(4),
            },
            ..Default::default()
        };
        let arch = resolve_lzlab_archiver(&enabled, Some(3), false)
            .unwrap()
            .unwrap();
        assert_eq!(arch.config().max_threads, Some(3));
        // Without explicit values the archiver picks the counts itself.
        assert_eq!(resolved_restore.config().max_threads, None);
        assert_eq!(resolved_restore.config().audit_threads, None);
        assert_eq!(arch.config().max_memory_mib, Some(512));
        assert_eq!(arch.config().audit_threads, Some(2));
        assert_eq!(arch.config().decode_threads, Some(4));
        assert!(!arch.config().low_priority);

        let dir = tempfile::tempdir().unwrap();
        let first = ensure_lzlab_self_tested(dir.path(), &resolved_restore)
            .await
            .unwrap();
        assert_eq!(first.binary_sha256, bin_sha);
        assert!(dir.path().join(LZLAB_SELFTEST_CACHE_FILE).is_file());
        // Cached hit returns identical report
        let second = ensure_lzlab_self_tested(dir.path(), &resolved_restore)
            .await
            .unwrap();
        assert_eq!(second.binary_sha256, bin_sha);

        // A receipt from an older DB2WORM does not know every capability and is replaced.
        let cache = dir.path().join(LZLAB_SELFTEST_CACHE_FILE);
        let old = std::fs::read_to_string(&cache)
            .unwrap()
            .replace("\"ciphers\"", "\"unknown\"");
        std::fs::write(&cache, old).unwrap();
        ensure_lzlab_self_tested(dir.path(), &resolved_restore)
            .await
            .unwrap();
        assert!(
            std::fs::read_to_string(&cache)
                .unwrap()
                .contains("\"ciphers\"")
        );

        // Stale cache SHA-256 must invalidate and re-run self-test
        let mut stale = first;
        stale.binary_sha256 = "f".repeat(64);
        std::fs::write(
            dir.path().join(LZLAB_SELFTEST_CACHE_FILE),
            serde_json::to_string_pretty(&stale).unwrap(),
        )
        .unwrap();
        let refreshed = ensure_lzlab_self_tested(dir.path(), &resolved_restore)
            .await
            .unwrap();
        assert_eq!(refreshed.binary_sha256, bin_sha);

        // A nonexistent binary_path fails fast
        let missing_bin = DaemonConfig {
            lzlab: LzLabDaemonConfig {
                binary_path: Some(PathBuf::from("/nonexistent/path/to/lzlab_missing_bin")),
                expected_sha256: None,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(resolve_lzlab_archiver(&missing_bin, None, true).is_err());

        // An encrypted LZLab job is a valid configuration.
        let mut lzl_enc = DaemonConfig {
            connections: vec![sample_conn()],
            ..Default::default()
        };
        let mut lzl_job = BackupJobConfig {
            id: "j-lzl".to_string(),
            name: "LZLab Encrypted".to_string(),
            connection_id: "c1".to_string(),
            enabled: true,
            ..Default::default()
        };
        lzl_job.compression.format = crate::jobs::ArchiveFormat::LzLab;
        lzl_job.compression.encrypt = true;
        lzl_enc.jobs = vec![lzl_job];
        lzl_enc.validate().unwrap();

        // `resolve_verified_lzlab_for_restore` fails only when the configuration relies on LZLab:
        let verify_dir = tempfile::tempdir().unwrap();
        let valid_explicit = DaemonConfig {
            data_dir: verify_dir.path().to_path_buf(),
            lzlab: LzLabDaemonConfig {
                binary_path: Some(enabled.lzlab.binary_path.clone().unwrap()),
                expected_sha256: Some(bin_sha.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            resolve_verified_lzlab_for_restore(&valid_explicit)
                .await
                .unwrap()
                .is_some(),
            "explicit binary_path with valid self-test must return Some(archiver)"
        );

        // 1) A job uses LZLab + broken program -> Err
        for (format, parity) in [
            (crate::jobs::ArchiveFormat::LzLab, None),
            (crate::jobs::ArchiveFormat::SevenZip, Some(32)),
        ] {
            let mut job = BackupJobConfig::default();
            job.compression.format = format;
            job.compression.recovery_parity_k = parity;
            let job_uses_lzlab = DaemonConfig {
                data_dir: verify_dir.path().to_path_buf(),
                jobs: vec![job],
                ..Default::default()
            };
            assert!(job_uses_lzlab.uses_lzlab());
            assert!(
                resolve_verified_lzlab_for_restore_with_discovery(&job_uses_lzlab, |_| {
                    Some(PathBuf::from("/nonexistent/path/to/broken_path_lzlab"))
                })
                .await
                .is_err()
            );
        }

        // 2) Explicit via binary_path only + missing binary -> Err
        let path_only_missing = DaemonConfig {
            data_dir: verify_dir.path().to_path_buf(),
            lzlab: LzLabDaemonConfig {
                binary_path: Some(PathBuf::from("/nonexistent/path/to/lzlab_missing_bin")),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            resolve_verified_lzlab_for_restore(&path_only_missing)
                .await
                .is_err()
        );

        // 3) Unconfigured with empty binary_path ("") + broken PATH binary -> Ok(None)
        let unconfigured_empty_path = DaemonConfig {
            data_dir: verify_dir.path().to_path_buf(),
            lzlab: LzLabDaemonConfig {
                binary_path: Some(PathBuf::new()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            resolve_verified_lzlab_for_restore_with_discovery(&unconfigured_empty_path, |_| {
                Some(PathBuf::from("/nonexistent/path/to/broken_path_lzlab"))
            })
            .await
            .unwrap()
            .is_none()
        );

        // 4) Unconfigured + nothing discovered -> Ok(None)
        let unconfigured_none = DaemonConfig {
            data_dir: verify_dir.path().to_path_buf(),
            lzlab: LzLabDaemonConfig::default(),
            ..Default::default()
        };
        assert!(
            resolve_verified_lzlab_for_restore_with_discovery(&unconfigured_none, |_| None)
                .await
                .unwrap()
                .is_none()
        );

        // 5) Self-test / pin failure on explicit binary_path -> Err
        let valid_bin_path = enabled.lzlab.binary_path.clone().unwrap();
        let explicit_bad_pin = DaemonConfig {
            data_dir: verify_dir.path().to_path_buf(),
            lzlab: LzLabDaemonConfig {
                binary_path: Some(valid_bin_path.clone()),
                expected_sha256: Some("0".repeat(64)),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            resolve_verified_lzlab_for_restore(&explicit_bad_pin)
                .await
                .is_err()
        );

        // 6) Self-test / pin failure on opportunistic PATH-discovered binary -> Ok(None)
        let opportunistic_bad_pin = DaemonConfig {
            data_dir: verify_dir.path().to_path_buf(),
            lzlab: LzLabDaemonConfig {
                binary_path: None,
                expected_sha256: Some("0".repeat(64)),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            resolve_verified_lzlab_for_restore_with_discovery(&opportunistic_bad_pin, |_| {
                Some(valid_bin_path)
            })
            .await
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn former_lzlab_switch_is_ignored() {
        for value in ["true", "false"] {
            let current = DaemonConfig::default().to_pretty_toml().unwrap();
            let former =
                current.replace("[lzlab]\n", &format!("[lzlab]\nenabled_beta = {value}\n"));
            assert_ne!(former, current);
            let cfg: DaemonConfig = toml::from_str(&former).unwrap();
            assert_eq!(cfg.lzlab, LzLabDaemonConfig::default());
            assert!(!cfg.uses_lzlab());
        }
    }

    #[test]
    fn legacy_schedule_runs_only_without_newer_task_types_or_with_legacy_databases() {
        let mut cfg = DaemonConfig::default();
        assert!(cfg.runs_legacy_schedule());
        cfg.jobs = vec![crate::jobs::BackupJobConfig::default()];
        assert!(!cfg.runs_legacy_schedule());
        cfg.jobs.clear();
        cfg.restore_tasks = vec![crate::RestoreMirrorTaskConfig::default()];
        assert!(!cfg.runs_legacy_schedule());

        let legacy: DaemonConfig = toml::from_str(&format!(
            "{}\n[[databases]]\nname = \"erp\"\nengine = \"mssql\"\nhost = \"127.0.0.1\"\n",
            cfg.to_pretty_toml().unwrap()
        ))
        .unwrap();
        assert!(legacy.databases[0].enabled && legacy.runs_legacy_schedule());
    }

    #[test]
    fn external_write_paths_lists_directories_outside_data_dir_once() {
        let mut cfg = DaemonConfig {
            data_dir: PathBuf::from("/var/lib/db2worm"),
            ..DaemonConfig::default()
        };
        cfg.storage.local_path = Some(PathBuf::from("/mnt/usb"));
        let mut job = crate::jobs::BackupJobConfig::default();
        job.options.temp_staging_dir = Some(PathBuf::from("/var/lib/db2worm/stage"));
        job.options.local_backup_copy_dir = Some(PathBuf::from("/srv/copies"));
        let mut twin = job.clone();
        twin.options.temp_staging_dir = Some(PathBuf::new());
        cfg.jobs = vec![job, twin];
        cfg.file_jobs = vec![crate::file_jobs::FileJobConfig {
            local_copy_dir: Some(PathBuf::from("/srv/file-copies")),
            ..Default::default()
        }];
        assert_eq!(
            cfg.external_write_paths(),
            ["/mnt/usb", "/srv/copies", "/srv/file-copies"].map(PathBuf::from)
        );
        cfg.jobs[0].compression.password_env = "ERP_ARCHIVE_KEY".to_string();
        assert!(cfg.is_archive_password_key("erp_archive_key"));
        assert!(cfg.is_archive_password_key("DB2WORM_7Z_PASSWORD"));
        assert!(!cfg.is_archive_password_key("DB2WORM_SMB_PASSWORD"));
        cfg.storage.local_path = None;
        cfg.jobs.clear();
        cfg.file_jobs.clear();
        assert!(cfg.external_write_paths().is_empty());
    }

    #[test]
    fn legacy_database_rejects_physical_pg_mode_on_mssql() {
        let mut cfg = DaemonConfig::default();
        cfg.databases.push(DatabaseTargetConfig {
            name: "erp".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            username: None,
            password_env: None,
            windows_auth: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: PostgreSqlBackupMode::PhysicalBaseAndWal,
            sql_compress: false,
            enabled: true,
        });
        assert!(
            cfg.validate()
                .unwrap_err()
                .to_string()
                .contains("only valid for PostgreSQL")
        );
        cfg.databases[0].engine = DatabaseEngine::PostgreSql;
        cfg.databases[0].username = Some("postgres".to_string());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn tailscale_require_direct_defaults_false_and_rejects_offline_lan() {
        let cfg_default = DaemonConfig::default();
        assert!(!cfg_default.tailscale_require_direct);
        assert!(cfg_default.validate().is_ok());

        // Legacy TOML omitting `tailscale_require_direct` deserializes cleanly as `false`.
        let toml_without_field = cfg_default
            .to_pretty_toml()
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with("tailscale_require_direct"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed_legacy: DaemonConfig = toml::from_str(&toml_without_field).unwrap();
        assert!(!parsed_legacy.tailscale_require_direct);

        // Strict Tailscale profile permits `tailscale_require_direct = true` and round-trips it.
        let strict_cfg = DaemonConfig {
            network_profile: NetworkProfile::TailscaleStrict,
            tailscale_require_direct: true,
            ..Default::default()
        };
        assert!(strict_cfg.validate().is_ok());
        let roundtrip: DaemonConfig =
            toml::from_str(&strict_cfg.to_pretty_toml().unwrap()).unwrap();
        assert!(roundtrip.tailscale_require_direct);

        // OfflineLan + `tailscale_require_direct = true` fails validation deterministically.
        let bad_cfg = DaemonConfig {
            network_profile: NetworkProfile::OfflineLan,
            tailscale_require_direct: true,
            ..Default::default()
        };
        let err = bad_cfg.validate().unwrap_err().to_string();
        assert!(err.contains("tailscale_require_direct"));
        assert!(err.contains("offline_lan"));
    }
}
