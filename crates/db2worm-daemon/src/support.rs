use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use db2worm_archiver::{SevenZipArchiver, SevenZipConfig};
use db2worm_catalog::CatalogStore;
use db2worm_core::{GIB, Locale, available_space_bytes};
use serde::Serialize;

use crate::benchmark::CompressionBenchmarkStore;
use crate::config::{
    DaemonConfig, PostgreSqlBackupMode, SFTP_PASSWORD_KEY, SFTP_PRIVATE_KEY_KEY, StorageKind,
};
use crate::config_history::list_config_snapshots;
use crate::doctor::{CheckStatus, DoctorCheck, DoctorReport, run_doctor};
use crate::jobs::DatabaseSelectionMode;
use crate::pipeline::{UploadBenchmarkStore, list_pending_uploads};
use crate::secrets::{ADMIN_TOKEN_VAULT_KEY, SecretSource, resolve_admin_token, secret_source};
use crate::service::read_service_log_tail;
use crate::standby::{StandbyStateStore, collect_host_health_snapshot};
use crate::status::collect_daemon_status;
use crate::updater::detect_platform_install_mode;
use crate::{BackgroundJobStatus, LiveJobsSnapshot};

pub const SUPPORT_BUNDLE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_SUPPORT_WINDOW_DAYS: u16 = 7;
pub const MIN_SUPPORT_WINDOW_DAYS: u16 = 1;
pub const MAX_SUPPORT_WINDOW_DAYS: u16 = 30;
pub const DEFAULT_MAX_AUDIT_EVENTS: usize = 2_000;
pub const DEFAULT_MAX_BACKUPS_LISTED: usize = 500;
pub const DEFAULT_MAX_RESTORE_TESTS: usize = 50;
pub const DEFAULT_MAX_BENCHMARKS: usize = 20;
pub const DEFAULT_MAX_LOG_LINES: usize = 2_500;
pub const DEFAULT_MAX_LOG_BYTES: usize = 768 * 1024;
pub const DEFAULT_DOCTOR_TIMEOUT_SECS: u64 = 25;
pub const MAX_SUPPORT_BUNDLE_JSON_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SupportBundleOptions {
    pub window_days: u16,
    pub include_doctor: bool,
    pub max_audit_events: usize,
    pub max_log_lines: usize,
    pub max_log_bytes: usize,
    pub doctor_timeout: Duration,
}

impl Default for SupportBundleOptions {
    fn default() -> Self {
        Self {
            window_days: DEFAULT_SUPPORT_WINDOW_DAYS,
            include_doctor: true,
            max_audit_events: DEFAULT_MAX_AUDIT_EVENTS,
            max_log_lines: DEFAULT_MAX_LOG_LINES,
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            doctor_timeout: Duration::from_secs(DEFAULT_DOCTOR_TIMEOUT_SECS),
        }
    }
}

impl SupportBundleOptions {
    #[must_use]
    pub fn clamped_window_days(&self) -> u16 {
        self.window_days
            .clamp(MIN_SUPPORT_WINDOW_DAYS, MAX_SUPPORT_WINDOW_DAYS)
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RedactionSummary {
    pub ips_redacted: usize,
    pub tailscale_ips_redacted: usize,
    pub ipv6_redacted: usize,
    pub hosts_redacted: usize,
    pub databases_redacted: usize,
    pub users_redacted: usize,
    pub shares_redacted: usize,
    pub urls_redacted: usize,
    pub emails_redacted: usize,
    pub secrets_redacted: usize,
    pub known_entities_replaced: usize,
}

/// Deterministic, zero-regex pseudonymizer and secret redactor.
///
/// The same sensitive entity (e.g. an IP address, Tailscale IP, hostname, username, UNC share,
/// or database name) always receives the same pseudonym (`IP_1`, `TS_IP_1`, `HOST_1`, `DB_1`, ...)
/// across config, doctor checks, status, audit events, and log lines so cross-references remain
/// debuggable without exposing real infrastructure details or credentials.
#[derive(Debug, Default)]
pub struct SupportRedactor {
    ips: HashMap<String, String>,
    ts_ips: HashMap<String, String>,
    ipv6s: HashMap<String, String>,
    hosts: HashMap<String, String>,
    dbs: HashMap<String, String>,
    users: HashMap<String, String>,
    shares: HashMap<String, String>,
    buckets: HashMap<String, String>,
    servers: HashMap<String, String>,
    emails: HashMap<String, String>,
    urls: HashMap<String, String>,
    conns: HashMap<String, String>,
    jobs: HashMap<String, String>,
    tasks: HashMap<String, String>,
    dirs: HashMap<String, String>,
    instances: HashMap<String, String>,
    sources: HashMap<String, String>,
    /// `(needle_lower, replacement, require_word_boundary)` sorted longest-first before sweep.
    known_entities: Vec<(String, String, bool)>,
    known_seen: HashMap<String, String>,
    known_sorted: bool,
    summary: RedactionSummary,
}

impl SupportRedactor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn summary(&self) -> RedactionSummary {
        self.summary.clone()
    }

    fn alloc_alias(
        map: &mut HashMap<String, String>,
        prefix: &str,
        raw: &str,
        case_insensitive: bool,
    ) -> (String, bool) {
        let trimmed = raw.trim();
        let key = if case_insensitive {
            trimmed.to_lowercase()
        } else {
            trimmed.to_string()
        };
        if let Some(existing) = map.get(&key) {
            return (existing.clone(), false);
        }
        let next = map.len() + 1;
        let alias = format!("{prefix}_{next}");
        map.insert(key, alias.clone());
        (alias, true)
    }

    fn register_known(&mut self, needle: &str, alias: &str) {
        let trimmed = needle.trim();
        if trimmed.chars().count() < 3 {
            return;
        }
        let lower = trimmed.to_lowercase();
        // "SQL Server" as the name of a connection reveals nothing, but occurs in many messages.
        if is_common_text(&lower)
            || lower
                .split(|c: char| c.is_whitespace() || matches!(c, '-' | '_'))
                .all(|word| word.is_empty() || is_common_text(word))
        {
            return;
        }
        if self.known_seen.contains_key(&lower) {
            return;
        }
        let all_alnum_like = lower
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-');
        let require_word_boundary = all_alnum_like && lower.chars().count() < 6;
        self.known_seen.insert(lower.clone(), alias.to_string());
        self.known_entities
            .push((lower, alias.to_string(), require_word_boundary));
        self.known_sorted = false;
    }

    pub fn alias_ipv4(&mut self, ip: Ipv4Addr) -> String {
        if ip.is_loopback() || ip.is_unspecified() {
            return ip.to_string();
        }
        let text = ip.to_string();
        if is_tailscale_cgnat(ip) {
            let (alias, is_new) = Self::alloc_alias(&mut self.ts_ips, "TS_IP", &text, false);
            if is_new {
                self.summary.tailscale_ips_redacted += 1;
            }
            self.register_known(&text, &alias);
            alias
        } else {
            let (alias, is_new) = Self::alloc_alias(&mut self.ips, "IP", &text, false);
            if is_new {
                self.summary.ips_redacted += 1;
            }
            self.register_known(&text, &alias);
            alias
        }
    }

    pub fn alias_ipv6(&mut self, ip: Ipv6Addr) -> String {
        if ip.is_loopback() || ip.is_unspecified() {
            return ip.to_string();
        }
        let text = ip.to_string();
        let (alias, is_new) = Self::alloc_alias(&mut self.ipv6s, "IPV6", &text, true);
        if is_new {
            self.summary.ipv6_redacted += 1;
        }
        self.register_known(&text, &alias);
        alias
    }

    pub fn alias_host(&mut self, raw: &str) -> String {
        let trimmed = raw.trim().trim_matches(['[', ']']);
        if trimmed.is_empty() {
            return String::new();
        }
        if trimmed.eq_ignore_ascii_case("localhost") || trimmed == "." || trimmed == "(local)" {
            return trimmed.to_string();
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(v4) => self.alias_ipv4(v4),
                IpAddr::V6(v6) => self.alias_ipv6(v6),
            };
        }
        let (alias, is_new) = Self::alloc_alias(&mut self.hosts, "HOST", trimmed, true);
        if is_new {
            self.summary.hosts_redacted += 1;
        }
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_db(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return trimmed.to_string();
        }
        let (alias, is_new) = Self::alloc_alias(&mut self.dbs, "DB", trimmed, true);
        if is_new {
            self.summary.databases_redacted += 1;
        }
        self.register_known(trimmed, &alias);
        let sanitized = db2worm_core::sanitize_identifier(trimmed);
        if !sanitized.eq_ignore_ascii_case(trimmed) {
            self.register_known(&sanitized, &alias);
        }
        alias
    }

    pub fn alias_user(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, is_new) = Self::alloc_alias(&mut self.users, "USER", trimmed, true);
        if is_new {
            self.summary.users_redacted += 1;
        }
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_share(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, is_new) = Self::alloc_alias(&mut self.shares, "SHARE", trimmed, true);
        if is_new {
            self.summary.shares_redacted += 1;
        }
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_bucket(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, _) = Self::alloc_alias(&mut self.buckets, "BUCKET", trimmed, true);
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_server(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, is_new) = Self::alloc_alias(&mut self.servers, "SERVER", trimmed, true);
        if is_new {
            self.summary.hosts_redacted += 1;
        }
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_email(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, is_new) = Self::alloc_alias(&mut self.emails, "EMAIL", trimmed, true);
        if is_new {
            self.summary.emails_redacted += 1;
        }
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_url(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let scheme = trimmed
            .split_once("://")
            .map(|(s, _)| s.to_ascii_lowercase())
            .unwrap_or_else(|| "url".to_string());
        let (alias, is_new) = Self::alloc_alias(&mut self.urls, "URL", trimmed, false);
        if is_new {
            self.summary.urls_redacted += 1;
        }
        self.register_known(trimmed, &format!("{scheme}://[{alias}]"));
        format!("{scheme}://[{alias}]")
    }

    pub fn alias_conn(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, _) = Self::alloc_alias(&mut self.conns, "CONN", trimmed, true);
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_job(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, _) = Self::alloc_alias(&mut self.jobs, "JOB", trimmed, true);
        self.register_known(trimmed, &alias);
        alias
    }

    pub fn alias_task(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, _) = Self::alloc_alias(&mut self.tasks, "TASK", trimmed, true);
        self.register_known(trimmed, &alias);
        alias
    }

    /// Pseudonymizes structured `doctor` check names such as `db:<name>`, `conn:<id>`,
    /// `job:<id>`, `job_staging:<id>`, `job_db:<id>[:<db>|*]`, and `restore_task:<id>` so
    /// check names correlate 1:1 with the redacted config aliases without leaking raw names.
    pub fn redact_doctor_check_name(&mut self, name: &str) -> String {
        if let Some(db) = name.strip_prefix("db:") {
            return format!("db:{}", self.alias_db(db));
        }
        if let Some(conn_id) = name.strip_prefix("conn:") {
            return format!("conn:{}", self.alias_conn(conn_id));
        }
        if let Some(job_id) = name.strip_prefix("job:") {
            return format!("job:{}", self.alias_job(job_id));
        }
        for prefix in [
            "job_staging:",
            "job_space:",
            "job_copy_folder:",
            "file_job:",
        ] {
            if let Some(job_id) = name.strip_prefix(prefix) {
                return format!("{prefix}{}", self.alias_job(job_id));
            }
        }
        if let Some(rest) = name.strip_prefix("job_db:") {
            if let Some((job_id, db_part)) = rest.split_once(':') {
                let job_alias = self.alias_job(job_id);
                let db_alias = if db_part.trim() == "*" {
                    "*".to_string()
                } else {
                    self.alias_db(db_part)
                };
                return format!("job_db:{job_alias}:{db_alias}");
            }
            return format!("job_db:{}", self.alias_job(rest));
        }
        if let Some(task_id) = name.strip_prefix("restore_task:") {
            return format!("restore_task:{}", self.alias_task(task_id));
        }
        self.redact_text(name)
    }

    pub fn alias_dir(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let (alias, _) = Self::alloc_alias(&mut self.dirs, "DIR", trimmed, true);
        self.register_known(trimmed, &alias);
        alias
    }

    /// Pseudonymizes a catalog `source_id` (`<engine>:<host>:<port>:<instance>:<db>` or opaque
    /// fallback) so remote hostnames, IPs, instances, and database names never leak into support
    /// bundles even on Hotspare/Recovery servers where the source server is not in local config.
    pub fn alias_source_id(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if let Some((eng, rest)) = trimmed.split_once(':')
            && matches!(
                eng.to_ascii_lowercase().as_str(),
                "mssql" | "postgres" | "postgresql"
            )
        {
            let host_and_tail = if let Some(bracketed) = rest.strip_prefix('[') {
                bracketed.split_once("]:")
            } else {
                rest.split_once(':')
            };
            if let Some((host, after_host)) = host_and_tail
                && let Some((port, after_port)) = after_host.split_once(':')
                && !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && let Some((inst, db)) = after_port.split_once(':')
            {
                let eng_norm = eng.to_ascii_lowercase();
                let host_alias = self.alias_host(host);
                let inst_trimmed = inst.trim();
                let inst_alias = if inst_trimmed.is_empty() || inst_trimmed == "-" {
                    "-".to_string()
                } else {
                    let (a, _) = Self::alloc_alias(&mut self.instances, "INST", inst_trimmed, true);
                    self.register_known(inst_trimmed, &a);
                    a
                };
                let db_alias = self.alias_db(db);
                let aliased = format!("{eng_norm}:{host_alias}:{port}:{inst_alias}:{db_alias}");
                self.register_known(trimmed, &aliased);
                return aliased;
            }
        }
        let (alias, _) = Self::alloc_alias(&mut self.sources, "SOURCE", trimmed, true);
        self.register_known(trimmed, &alias);
        alias
    }

    /// Converts an unstructured `db2worm-watch` problem line into a zero-leak diagnostic summary
    /// using strict allowlist categorization and structured DB/`source_id` pseudonymization so
    /// watcher-only databases, hostnames, instances, and archive filenames never leak on hosts
    /// whose local config/catalog does not list them.
    pub fn summarize_watcher_problem(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("Database '")
            && let Some((label, reason)) = rest.split_once("': ")
        {
            let lower_label = label.to_ascii_lowercase();
            let sid_split = lower_label
                .find(" (mssql:")
                .or_else(|| lower_label.find(" (postgres:"))
                .or_else(|| lower_label.find(" (postgresql:"));
            let target = if let Some(idx) = sid_split
                && let Some(sid_part) = label[idx + 2..].strip_suffix(')')
            {
                let db_alias = self.alias_db(&label[..idx]);
                let sid_alias = self.alias_source_id(sid_part);
                format!("{db_alias} ({sid_alias})")
            } else if label.split_once(':').is_some_and(|(eng, _)| {
                matches!(
                    eng.to_ascii_lowercase().as_str(),
                    "mssql" | "postgres" | "postgresql"
                )
            }) {
                self.alias_source_id(label)
            } else {
                self.alias_db(label)
            };
            let cat = if reason.contains("no backup manifests found") {
                "no backup manifests found on WORM storage"
            } else if reason.contains("latest FULL backup is too old") {
                "latest FULL backup is too old"
            } else if reason.contains("no FULL backup found") {
                "no FULL backup found on WORM storage"
            } else if reason.contains("latest DIFF backup is too old") {
                "latest DIFF backup is too old"
            } else if reason.contains("no DIFF backup found") {
                "no DIFF backup found on WORM storage"
            } else if reason.contains("latest LOG backup is too old") {
                "latest LOG backup is too old"
            } else if reason.contains("no LOG backup found") {
                "no LOG backup found on WORM storage"
            } else if reason.contains("PostgreSQL PITR chain stops") && reason.contains("FULL") {
                "PostgreSQL PITR chain exceeds max FULL age"
            } else if reason.contains("PostgreSQL PITR commit coverage stops") {
                "PostgreSQL PITR commit coverage exceeds max LOG age"
            } else if reason.contains("broken PostgreSQL PITR WAL chain") {
                "broken PostgreSQL PITR WAL chain"
            } else if reason.contains("recoverable chain stops") && reason.contains("FULL") {
                "recoverable chain exceeds max FULL age"
            } else if reason.contains("recoverable chain stops") {
                "recoverable chain exceeds max LOG age"
            } else if reason.contains("broken restore chain") {
                "broken restore chain"
            } else {
                "freshness or chain issue (details omitted for privacy)"
            };
            return format!("Database '{target}': {cat}");
        }
        if trimmed.starts_with("Stuck partial upload") {
            return "Stuck partial upload (.part) found on WORM storage".to_string();
        }
        if trimmed.starts_with("Orphaned archive") {
            return "Orphaned archive without manifest found on WORM storage".to_string();
        }
        if trimmed.starts_with("No backup manifests found") {
            return "No backup manifests found under backup root".to_string();
        }
        if trimmed.starts_with("Degraded parity protection") {
            return if trimmed.contains("NOT S3 Object Lock COMPLIANCE-protected") {
                "Degraded parity protection: recovery sidecar not S3 Object Lock COMPLIANCE-protected"
                    .to_string()
            } else if trimmed.contains("S3 Object Lock retain-until") {
                "Degraded parity protection: recovery sidecar S3 Object Lock retain-until shortened"
                    .to_string()
            } else if trimmed.contains("NOT WORM-locked") {
                "Degraded parity protection: recovery sidecar not WORM-locked".to_string()
            } else if trimmed.contains("size mismatch") {
                "Degraded parity protection: recovery sidecar size mismatch".to_string()
            } else if trimmed.contains("SHA-256 mismatch") {
                "Degraded parity protection: recovery sidecar SHA-256 mismatch".to_string()
            } else if trimmed.contains("missing on S3") || trimmed.contains("disappeared on S3") {
                "Degraded parity protection: recovery sidecar missing on S3".to_string()
            } else if trimmed.contains("missing on NAS") {
                "Degraded parity protection: recovery sidecar missing on NAS".to_string()
            } else {
                "Degraded parity protection: recovery sidecar unreadable".to_string()
            };
        }
        if trimmed.contains("NOT S3 Object Lock COMPLIANCE-protected") {
            return if trimmed.starts_with("Manifest ") {
                "Backup manifest not S3 Object Lock COMPLIANCE-protected after grace period"
                    .to_string()
            } else {
                "Backup archive not S3 Object Lock COMPLIANCE-protected after grace period"
                    .to_string()
            };
        }
        if trimmed.contains("S3 Object Lock retain-until") {
            return if trimmed.starts_with("Manifest ") {
                "Backup manifest S3 Object Lock retain-until earlier than expected".to_string()
            } else {
                "Backup archive S3 Object Lock retain-until earlier than expected".to_string()
            };
        }
        if trimmed.contains("disappeared during S3 Object Lock check") {
            return "Backup manifest disappeared during S3 Object Lock check".to_string();
        }
        if trimmed.contains("NOT WORM-locked") {
            return "Backup archive not WORM-locked after grace period".to_string();
        }
        if trimmed.starts_with("Missing backup archive") {
            return "Missing backup archive for manifest".to_string();
        }
        if trimmed.starts_with("Manifest ")
            || trimmed.starts_with("Invalid UTF-8 manifest")
            || trimmed.starts_with("Invalid manifest")
        {
            return "Invalid or oversized backup manifest on WORM storage".to_string();
        }
        if trimmed.starts_with("Backup server") && trimmed.contains("free space") {
            return "Backup server free space critically low".to_string();
        }
        if trimmed.starts_with("The contents of some archives") {
            return "Checksum checks of some archives are overdue".to_string();
        }
        if trimmed.starts_with("S3 backup quota") {
            return "S3 backup quota nearly full".to_string();
        }
        if trimmed.starts_with("NAS backup quota") {
            return "NAS backup quota nearly full".to_string();
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("sha-256")
            || lower.contains("checksum")
            || lower.contains("size mismatch")
            || lower.contains("corrupt")
        {
            return "Backup archive integrity or checksum error on WORM storage".to_string();
        }
        "Unclassified watcher problem (details omitted to prevent identifier leakage)".to_string()
    }

    pub fn redact_bind_addr(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
            let host = match sock.ip() {
                IpAddr::V4(v4) => self.alias_ipv4(v4),
                IpAddr::V6(v6) => format!("[{}]", self.alias_ipv6(v6)),
            };
            return format!("{host}:{}", sock.port());
        }
        self.redact_text(trimmed)
    }

    pub fn redact_unc(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let stripped = trimmed.trim_start_matches(['\\', '/']);
        let mut parts = stripped.split(['\\', '/']).filter(|p| !p.is_empty());
        let Some(host) = parts.next() else {
            return "[REDACTED_UNC]".to_string();
        };
        let host_alias = self.alias_host(host);
        if let Some(share) = parts.next() {
            let share_alias = self.alias_share(share);
            if parts.next().is_some() {
                format!(r"\\{host_alias}\{share_alias}\[PATH]")
            } else {
                format!(r"\\{host_alias}\{share_alias}")
            }
        } else {
            format!(r"\\{host_alias}")
        }
    }

    pub fn seed_os_identity(&mut self) {
        for key in ["COMPUTERNAME", "HOSTNAME"] {
            if let Ok(val) = std::env::var(key) {
                let t = val.trim();
                if t.len() >= 3 {
                    let _ = self.alias_server(t);
                }
            }
        }
        for key in ["USERNAME", "USER"] {
            if let Ok(val) = std::env::var(key) {
                let t = val.trim();
                if t.len() >= 3
                    && !matches!(
                        t.to_ascii_lowercase().as_str(),
                        "root" | "system" | "runner" | "db2worm"
                    )
                {
                    let _ = self.alias_user(t);
                }
            }
        }
    }

    fn seed_url_host(&mut self, raw_url: &str) {
        if let Some((_, rest)) = raw_url.trim().split_once("://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
            let host = if let Some(bracketed) = host_port.strip_prefix('[') {
                bracketed.split(']').next().unwrap_or(bracketed)
            } else {
                host_port.split(':').next().unwrap_or(host_port)
            };
            if !host.trim().is_empty() {
                let _ = self.alias_host(host);
            }
        }
    }

    pub fn seed_from_config(&mut self, cfg: &DaemonConfig) {
        self.seed_os_identity();
        if !cfg.server.server_name.trim().is_empty() {
            let _ = self.alias_server(&cfg.server.server_name);
        }
        if let Some(ref ts_ip) = cfg.tailscale_target_ip {
            let _ = self.alias_host(ts_ip);
        }
        if let Some(ref unc) = cfg.storage.smb_unc {
            let _ = self.redact_unc(unc);
        }
        if let Some(ref user) = cfg.storage.smb_username {
            let _ = self.alias_user(user);
        }
        if let Some(ref ep) = cfg.storage.s3_endpoint {
            let _ = self.alias_url(ep);
            self.seed_url_host(ep);
        }
        if let Some(ref bucket) = cfg.storage.s3_bucket {
            let _ = self.alias_bucket(bucket);
        }
        if let Some(ref ca) = cfg.storage.s3_ca_cert_path {
            let _ = self.alias_dir(&ca.display().to_string());
        }
        if let Some(ref host) = cfg.storage.sftp_host {
            let _ = self.alias_host(host.trim());
        }
        if let Some(ref user) = cfg.storage.sftp_username {
            let _ = self.alias_user(user);
        }
        if let Some(ref path) = cfg.storage.sftp_path {
            let _ = self.alias_dir(path);
        }
        if let Some(ref local) = cfg.storage.local_path {
            let _ = self.alias_dir(&local.display().to_string());
        }
        if let Some(ref lz_bin) = cfg.lzlab.binary_path {
            let _ = self.alias_dir(&lz_bin.display().to_string());
        }
        let _ = self.alias_dir(&cfg.data_dir.display().to_string());
        if !cfg.storage.subdir.trim().is_empty()
            && !cfg.storage.subdir.trim().eq_ignore_ascii_case("DB2WORM")
        {
            let _ = self.alias_share(&cfg.storage.subdir);
        }
        for conn in &cfg.connections {
            let conn_alias = self.alias_conn(&conn.id);
            if !conn.name.trim().is_empty() {
                self.register_known(&conn.name, &conn_alias);
            }
            let _ = self.alias_host(&conn.host);
            if let Some(ref inst) = conn.instance_name {
                let _ = self.alias_host(inst);
            }
            if let Some(ref user) = conn.username {
                let _ = self.alias_user(user);
            }
            if let Some(ref dir) = conn.sql_server_staging_dir {
                let _ = self.alias_dir(&dir.display().to_string());
            }
            if let Some(ref ca) = conn.ca_cert_path {
                let _ = self.alias_dir(&ca.display().to_string());
            }
        }
        for db in &cfg.databases {
            let _ = self.alias_db(&db.name);
            let _ = self.alias_host(&db.host);
            if let Some(ref inst) = db.instance_name {
                let _ = self.alias_host(inst);
            }
            if let Some(ref user) = db.username {
                let _ = self.alias_user(user);
            }
            if let Some(ref dir) = db.sql_server_staging_dir {
                let _ = self.alias_dir(&dir.display().to_string());
            }
            if let Some(ref ca) = db.ca_cert_path {
                let _ = self.alias_dir(&ca.display().to_string());
            }
        }
        if let Some(ref path) = cfg.watcher_status_path {
            let _ = self.alias_dir(&path.display().to_string());
        }
        for job in &cfg.file_jobs {
            let job_alias = self.alias_job(&job.id);
            self.register_known(&job.name, &job_alias);
            for folder in job.folders.iter().chain(&job.local_copy_dir) {
                let _ = self.alias_dir(&folder.display().to_string());
            }
            for path in job.exclude.iter().filter(|p| p.contains(['/', '\\'])) {
                let _ = self.alias_dir(path);
            }
        }
        for job in &cfg.jobs {
            let job_alias = self.alias_job(&job.id);
            if !job.name.trim().is_empty() {
                self.register_known(&job.name, &job_alias);
            }
            for db in &job.selected_databases {
                let _ = self.alias_db(db);
            }
            if let Some(ref d) = job.options.temp_staging_dir {
                let _ = self.alias_dir(&d.display().to_string());
            }
            if let Some(ref d) = job.options.local_backup_copy_dir {
                let _ = self.alias_dir(&d.display().to_string());
            }
            for script in [
                &job.scripts.before_backup_script,
                &job.scripts.after_backup_script,
            ]
            .into_iter()
            .flatten()
            {
                let _ = self.alias_dir(script);
            }
            if let Some(ref u) = job.notifications.dead_man_switch_url {
                let _ = self.alias_url(u);
                self.seed_url_host(u);
            }
        }
        for task in &cfg.restore_tasks {
            let task_alias = self.alias_task(&task.id);
            if !task.name.trim().is_empty() {
                self.register_known(&task.name, &task_alias);
            }
            let _ = self.alias_db(&task.source_database);
            if let Some(ref tdb) = task.target_database_name {
                let _ = self.alias_db(tdb);
            }
            if let Some(ref d) = task.relocate_data_dir {
                let _ = self.alias_dir(&d.display().to_string());
            }
            if !task.source_worm_subdir.trim().is_empty()
                && !task
                    .source_worm_subdir
                    .trim()
                    .eq_ignore_ascii_case("DB2WORM")
            {
                let _ = self.alias_share(&task.source_worm_subdir);
            }
        }
        for url in &cfg.notify.webhook_urls {
            let _ = self.alias_url(url);
            self.seed_url_host(url);
        }
        if let Some(ref dms) = cfg.notify.dead_man_switch_url {
            let _ = self.alias_url(dms);
            self.seed_url_host(dms);
        }
        if let Some(ref tg) = cfg.notify.telegram {
            let _ = self.alias_user(&tg.chat_id);
            if let Some(ref base) = tg.api_base_url {
                let _ = self.alias_url(base);
                self.seed_url_host(base);
            }
        }
        if let Some(ref smtp) = cfg.notify.smtp {
            let _ = self.alias_host(&smtp.host);
            let _ = self.alias_user(&smtp.username);
            let _ = self.alias_email(&smtp.from);
            for to in &smtp.to {
                let _ = self.alias_email(to);
            }
        }
    }

    /// Runs the full layered redaction pipeline over arbitrary free-text (logs, errors, summaries).
    pub fn redact_text(&mut self, input: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let s1 = self.sweep_urls(input);
        let s2 = self.sweep_telegram_tokens(&s1);
        let s3 = self.sweep_inline_secrets(&s2);
        let s4 = self.sweep_unc_paths(&s3);
        let s5 = self.sweep_user_home_paths(&s4);
        let s6 = self.sweep_emails(&s5);
        let s7 = self.sweep_ipv4(&s6);
        let s8 = self.sweep_ipv6(&s7);
        self.sweep_known_entities(&s8)
    }

    fn sweep_urls(&mut self, input: &str) -> String {
        const SCHEMES: &[&str] = &[
            "https://",
            "http://",
            "smb://",
            "postgres://",
            "postgresql://",
            "sqlserver://",
        ];
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let mut matched_scheme: Option<usize> = None;
            for sch in SCHEMES {
                if ascii_prefix_matches(bytes, i, sch)
                    && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                {
                    matched_scheme = Some(sch.len());
                    break;
                }
            }
            if let Some(sch_len) = matched_scheme {
                let mut end = i + sch_len;
                while end < bytes.len() {
                    let b = bytes[end];
                    if b.is_ascii_whitespace()
                        || matches!(b, b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}' | b',')
                    {
                        break;
                    }
                    end += 1;
                }
                while end > i + sch_len && matches!(bytes[end - 1], b'.' | b';' | b':') {
                    end -= 1;
                }
                let raw_url = &input[i..end];
                if end > i + sch_len {
                    let alias = self.alias_url(raw_url);
                    out.push_str(&alias);
                    i = end;
                    continue;
                }
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_telegram_tokens(&mut self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
                let mut d_end = i;
                while d_end < bytes.len() && bytes[d_end].is_ascii_digit() {
                    d_end += 1;
                }
                let d_len = d_end - i;
                if (7..=12).contains(&d_len) && d_end < bytes.len() && bytes[d_end] == b':' {
                    let mut t_end = d_end + 1;
                    while t_end < bytes.len()
                        && (bytes[t_end].is_ascii_alphanumeric()
                            || bytes[t_end] == b'_'
                            || bytes[t_end] == b'-')
                    {
                        t_end += 1;
                    }
                    if t_end - (d_end + 1) >= 25 {
                        out.push_str("[REDACTED_TOKEN]");
                        self.summary.secrets_redacted += 1;
                        i = t_end;
                        continue;
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_inline_secrets(&mut self, input: &str) -> String {
        const AUTH_SCHEMES: &[&str] = &["bearer ", "basic "];
        const KV_KEYS: &[&str] = &[
            "authorization",
            "x-db2worm-token",
            "password",
            "passwd",
            "pwd",
            "secret_key",
            "access_key",
            "api_key",
            "apikey",
            "bot_token",
            "secret",
            "token",
        ];
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            // 1) Bearer / Basic auth tokens
            let mut matched_auth = None;
            if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() {
                for sch in AUTH_SCHEMES {
                    if ascii_prefix_matches(bytes, i, sch) {
                        matched_auth = Some(sch.len());
                        break;
                    }
                }
            }
            if let Some(sch_len) = matched_auth {
                let mut v_start = i + sch_len;
                while v_start < bytes.len() && bytes[v_start] == b' ' {
                    v_start += 1;
                }
                let mut v_end = v_start;
                while v_end < bytes.len()
                    && !bytes[v_end].is_ascii_whitespace()
                    && !matches!(bytes[v_end], b'"' | b'\'' | b',' | b';' | b')' | b'}')
                {
                    v_end += 1;
                }
                if v_end > v_start && !input[v_start..v_end].starts_with("[REDACTED") {
                    out.push_str(&input[i..v_start]);
                    out.push_str("[REDACTED]");
                    self.summary.secrets_redacted += 1;
                    i = v_end;
                    continue;
                }
            }

            // 2) key=value or key: value (including JSON `"password": "..."`)
            let mut matched_kv: Option<(usize, usize)> = None;
            if i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                for key in KV_KEYS {
                    if bytes.len() - i > key.len() && ascii_prefix_matches(bytes, i, key) {
                        let mut p = i + key.len();
                        if p < bytes.len() && matches!(bytes[p], b'"' | b'\'') {
                            p += 1;
                        }
                        while p < bytes.len() && bytes[p] == b' ' {
                            p += 1;
                        }
                        if p < bytes.len() && matches!(bytes[p], b'=' | b':') {
                            p += 1;
                            while p < bytes.len() && bytes[p] == b' ' {
                                p += 1;
                            }
                            if p < bytes.len() {
                                let (v_start, v_end) = if matches!(bytes[p], b'"' | b'\'') {
                                    let q = bytes[p];
                                    let vs = p + 1;
                                    let mut ve = vs;
                                    while ve < bytes.len() && bytes[ve] != q {
                                        if bytes[ve] == b'\\' && ve + 1 < bytes.len() {
                                            let next_len = input[ve + 1..]
                                                .chars()
                                                .next()
                                                .map_or(1, char::len_utf8);
                                            ve += 1 + next_len;
                                        } else {
                                            let step = input[ve..]
                                                .chars()
                                                .next()
                                                .map_or(1, char::len_utf8);
                                            ve += step;
                                        }
                                    }
                                    (vs, ve)
                                } else {
                                    let mut vs = p;
                                    let mut ve = vs;
                                    while ve < bytes.len()
                                        && !bytes[ve].is_ascii_whitespace()
                                        && !matches!(bytes[ve], b';' | b',' | b')' | b'}' | b'&')
                                    {
                                        ve += 1;
                                    }
                                    // Preserve HTTP auth scheme (`Authorization: Bearer <token>`)
                                    // and redact the credential token that follows instead of only
                                    // replacing the word `Bearer` and leaving the JWT exposed!
                                    if key.eq_ignore_ascii_case("authorization")
                                        && ve > vs
                                        && matches!(
                                            input[vs..ve].to_ascii_lowercase().as_str(),
                                            "bearer"
                                                | "basic"
                                                | "token"
                                                | "apikey"
                                                | "digest"
                                                | "aws4-hmac-sha256"
                                        )
                                    {
                                        let mut after = ve;
                                        while after < bytes.len() && bytes[after] == b' ' {
                                            after += 1;
                                        }
                                        if after > ve && after < bytes.len() {
                                            let mut tok_end = after;
                                            while tok_end < bytes.len()
                                                && !bytes[tok_end].is_ascii_whitespace()
                                                && !matches!(
                                                    bytes[tok_end],
                                                    b';' | b',' | b')' | b'}' | b'"' | b'\''
                                                )
                                            {
                                                tok_end += 1;
                                            }
                                            if tok_end > after {
                                                vs = after;
                                                ve = tok_end;
                                            }
                                        }
                                    }
                                    (vs, ve)
                                };
                                if v_end > v_start {
                                    let val = &input[v_start..v_end];
                                    let safe_placeholder = val.starts_with("[REDACTED")
                                        || val.eq_ignore_ascii_case("true")
                                        || val.eq_ignore_ascii_case("false")
                                        || val.eq_ignore_ascii_case("none")
                                        || val.eq_ignore_ascii_case("null")
                                        || val.eq_ignore_ascii_case("missing")
                                        || val.eq_ignore_ascii_case("vault")
                                        || val.eq_ignore_ascii_case("env")
                                        || val.starts_with("DB2WORM_");
                                    if !safe_placeholder {
                                        matched_kv = Some((v_start, v_end));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some((v_start, v_end)) = matched_kv {
                out.push_str(&input[i..v_start]);
                out.push_str("[REDACTED]");
                self.summary.secrets_redacted += 1;
                i = v_end;
                continue;
            }

            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_unc_paths(&mut self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if i + 3 < bytes.len()
                && bytes[i] == b'\\'
                && bytes[i + 1] == b'\\'
                && (i == 0 || bytes[i - 1] != b'\\')
                && (bytes[i + 2].is_ascii_alphanumeric() || bytes[i + 2] == b'[')
            {
                let mut end = i + 2;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(bytes[end], b'"' | b'\'' | b',' | b';' | b')' | b'>' | b'}')
                {
                    end += 1;
                }
                let raw = &input[i..end];
                if raw[2..].contains('\\') {
                    let masked = self.redact_unc(raw);
                    out.push_str(&masked);
                    i = end;
                    continue;
                }
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_user_home_paths(&mut self, input: &str) -> String {
        const PREFIXES: &[&str] = &[r"\users\", "/home/", "/users/"];
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let mut matched: Option<usize> = None;
            for pfx in PREFIXES {
                if bytes.len() - i > pfx.len() && ascii_prefix_matches(bytes, i, pfx) {
                    matched = Some(pfx.len());
                    break;
                }
            }
            if let Some(pfx_len) = matched {
                let u_start = i + pfx_len;
                let mut u_end = u_start;
                while u_end < bytes.len()
                    && !matches!(
                        bytes[u_end],
                        b'\\' | b'/' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b')'
                    )
                {
                    u_end += 1;
                }
                if u_end > u_start {
                    let raw_user = &input[u_start..u_end];
                    if !raw_user.starts_with("USER_")
                        && !matches!(
                            raw_user.to_ascii_lowercase().as_str(),
                            "public" | "default" | "shared"
                        )
                    {
                        let alias = self.alias_user(raw_user);
                        out.push_str(&input[i..u_start]);
                        out.push_str(&alias);
                        i = u_end;
                        continue;
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_emails(&mut self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if is_email_local_byte(bytes[i])
                && (i == 0 || !is_email_local_byte(bytes[i - 1]))
                && let Some((end, candidate)) = parse_email_at(input, i)
            {
                let alias = self.alias_email(candidate);
                out.push_str(&alias);
                i = end;
                continue;
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_ipv4(&mut self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'.'
                    || bytes[i - 1] == b'_');
            if prev_ok
                && bytes[i].is_ascii_digit()
                && let Some((end, ip)) = parse_ipv4_token(input, i)
            {
                let alias = self.alias_ipv4(ip);
                out.push_str(&alias);
                i = end;
                continue;
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_ipv6(&mut self, input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b':');
            if prev_ok && (bytes[i].is_ascii_hexdigit() || bytes[i] == b':') {
                let mut end = i;
                let mut colon_count = 0usize;
                while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b':') {
                    if bytes[end] == b':' {
                        colon_count += 1;
                    }
                    end += 1;
                }
                let trimmed_end = if end > i && bytes[end - 1] == b':' && colon_count >= 2 {
                    // Preserve trailing `:` separator (e.g. `fe80::1: failed` -> only `fe80::1`).
                    if end >= i + 2 && bytes[end - 2] != b':' {
                        end - 1
                    } else {
                        end
                    }
                } else {
                    end
                };
                if colon_count >= 2 && trimmed_end > i + 2 {
                    let cand = &input[i..trimmed_end];
                    // Reject clock timestamps like `12:34:56` (no `::` and only 2 colons).
                    let is_clock_like = !cand.contains("::") && colon_count == 2;
                    if !is_clock_like && let Ok(ip6) = cand.parse::<Ipv6Addr>() {
                        let alias = self.alias_ipv6(ip6);
                        out.push_str(&alias);
                        i = trimmed_end;
                        continue;
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn sweep_known_entities(&mut self, input: &str) -> String {
        if self.known_entities.is_empty() {
            return input.to_string();
        }
        if !self.known_sorted {
            self.known_entities
                .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
            self.known_sorted = true;
        }
        let mut current = input.to_string();
        let mut replaced_count = 0usize;
        for (needle_lower, replacement, require_boundary) in &self.known_entities {
            if !needle_lower.is_ascii() {
                if !current.is_ascii() {
                    // Safe char-based fallback for non-ASCII identifiers.
                    let next = replace_case_insensitive_unicode(
                        &current,
                        needle_lower,
                        replacement,
                        *require_boundary,
                        &mut replaced_count,
                    );
                    current = next;
                }
            } else {
                let next = replace_case_insensitive_ascii(
                    &current,
                    needle_lower,
                    replacement,
                    *require_boundary,
                    &mut replaced_count,
                );
                current = next;
            }
        }
        self.summary.known_entities_replaced += replaced_count;
        current
    }
}

/// Byte-slice ASCII prefix match that can never panic on multi-byte UTF-8 boundaries.
/// Whether `lower` is a term of DB2WORM itself, which the redaction would make unreadable.
fn is_common_text(lower: &str) -> bool {
    matches!(
        lower,
        "localhost"
            | "127.0.0.1"
            | "0.0.0.0"
            | "::1"
            | "utc"
            | "microsoft"
            | "mssql"
            | "postgres"
            | "postgresql"
            | "db2worm"
            | "full"
            | "diff"
            | "log"
            | "test"
            | "backup"
            | "backups"
            | "hotspare"
            | "combined"
            | "primary-nas"
            | "nas"
            | "default-job"
            | "default"
            | "local"
            | "primary"
            | "standby"
            | "sql"
            | "server"
            | "database"
            | "databases"
            | "restore"
    )
}

fn ascii_prefix_matches(bytes: &[u8], i: usize, needle: &str) -> bool {
    bytes
        .get(i..i.saturating_add(needle.len()))
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle.as_bytes()))
}

fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (b & 0xC0) == 64
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn parse_email_at(s: &str, start: usize) -> Option<(usize, &str)> {
    let bytes = s.as_bytes();
    let mut i = start;
    while i < bytes.len() && is_email_local_byte(bytes[i]) {
        i += 1;
    }
    if i == start || i >= bytes.len() || bytes[i] != b'@' {
        return None;
    }
    let domain_start = i + 1;
    let mut j = domain_start;
    while j < bytes.len() && is_email_domain_byte(bytes[j]) {
        j += 1;
    }
    while j > domain_start && bytes[j - 1] == b'.' {
        j -= 1;
    }
    let domain = &s[domain_start..j];
    let (host_part, tld) = domain.rsplit_once('.')?;
    if host_part.is_empty() || tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some((j, &s[start..j]))
}

fn parse_ipv4_token(s: &str, start: usize) -> Option<(usize, Ipv4Addr)> {
    let bytes = s.as_bytes();
    let mut end = start;
    let mut dots = 0usize;
    while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
        if bytes[end] == b'.' {
            dots += 1;
        }
        end += 1;
    }
    if dots != 3 {
        return None;
    }
    if end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        return None;
    }
    let ip: Ipv4Addr = s[start..end].parse().ok()?;
    Some((end, ip))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Recognizes DB2WORM-generated filename / staging-directory delimiters immediately following a
/// short database identifier (e.g. `ERP_FULL_2026...7z`, `ERP_LOG.trn`, `ERP_globals.sql`,
/// `ERP_20261220_010500.7z`, or `<ULID>_ERP_<ULID>`) without matching arbitrary snake_case prose.
fn is_generated_filename_right_boundary(rest: &str) -> bool {
    let b = rest.as_bytes();
    if b.first() != Some(&b'_') {
        return false;
    }
    for kw in ["_full", "_diff", "_log", "_globals", "_copy"] {
        if b.len() >= kw.len()
            && b[..kw.len()].eq_ignore_ascii_case(kw.as_bytes())
            && (b.len() == kw.len() || !b[kw.len()].is_ascii_alphanumeric())
        {
            return true;
        }
    }
    if b.len() >= 5 && b[1..5].iter().all(u8::is_ascii_digit) {
        return true;
    }
    if b.len() >= 27
        && b[1..27].iter().all(u8::is_ascii_alphanumeric)
        && (b.len() == 27 || !b[27].is_ascii_alphanumeric())
    {
        return true;
    }
    false
}

/// Recognizes a `<26-char ULID>_` prefix used in DB2WORM staging directory names (`<op>_<db>_<bid>`).
fn is_staging_ulid_left_boundary(prefix: &str) -> bool {
    let b = prefix.as_bytes();
    b.len() >= 27
        && b[b.len() - 1] == b'_'
        && b[b.len() - 27..b.len() - 1]
            .iter()
            .all(u8::is_ascii_alphanumeric)
        && (b.len() == 27 || !b[b.len() - 28].is_ascii_alphanumeric())
}

fn replace_case_insensitive_ascii(
    haystack: &str,
    needle_lower: &str,
    replacement: &str,
    require_boundary: bool,
    count: &mut usize,
) -> String {
    let n_bytes = needle_lower.as_bytes();
    let h_bytes = haystack.as_bytes();
    if n_bytes.is_empty() || n_bytes.len() > h_bytes.len() {
        return haystack.to_string();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut i = 0usize;
    let mut last_emit = 0usize;
    while i + n_bytes.len() <= h_bytes.len() {
        let mut eq = true;
        for k in 0..n_bytes.len() {
            if h_bytes[i + k].to_ascii_lowercase() != n_bytes[k] {
                eq = false;
                break;
            }
        }
        if eq && haystack.is_char_boundary(i) && haystack.is_char_boundary(i + n_bytes.len()) {
            let boundary_ok = if require_boundary {
                let left_ok = i == 0
                    || !is_word_byte(h_bytes[i - 1])
                    || is_staging_ulid_left_boundary(&haystack[..i]);
                let right_ok = i + n_bytes.len() == h_bytes.len()
                    || !is_word_byte(h_bytes[i + n_bytes.len()])
                    || is_generated_filename_right_boundary(&haystack[i + n_bytes.len()..]);
                left_ok && right_ok
            } else {
                true
            };
            if boundary_ok {
                out.push_str(&haystack[last_emit..i]);
                out.push_str(replacement);
                *count += 1;
                i += n_bytes.len();
                last_emit = i;
                continue;
            }
        }
        i += 1;
    }
    if last_emit == 0 {
        return haystack.to_string();
    }
    out.push_str(&haystack[last_emit..]);
    out
}

fn replace_case_insensitive_unicode(
    haystack: &str,
    needle_lower: &str,
    replacement: &str,
    require_boundary: bool,
    count: &mut usize,
) -> String {
    let h_chars: Vec<(usize, char)> = haystack.char_indices().collect();
    let n_chars: Vec<char> = needle_lower.chars().collect();
    if n_chars.is_empty() || n_chars.len() > h_chars.len() {
        return haystack.to_string();
    }
    let mut out = String::with_capacity(haystack.len());
    let mut ci = 0usize;
    let mut last_byte = 0usize;
    while ci + n_chars.len() <= h_chars.len() {
        let mut eq = true;
        for k in 0..n_chars.len() {
            let hc = h_chars[ci + k].1;
            if hc.to_lowercase().next() != Some(n_chars[k]) {
                eq = false;
                break;
            }
        }
        if eq {
            let start_b = h_chars[ci].0;
            let end_b = if ci + n_chars.len() < h_chars.len() {
                h_chars[ci + n_chars.len()].0
            } else {
                haystack.len()
            };
            let boundary_ok = if require_boundary {
                let left_ok = ci == 0
                    || (!h_chars[ci - 1].1.is_alphanumeric() && h_chars[ci - 1].1 != '_')
                    || is_staging_ulid_left_boundary(&haystack[..start_b]);
                let right_ok = ci + n_chars.len() == h_chars.len()
                    || (!h_chars[ci + n_chars.len()].1.is_alphanumeric()
                        && h_chars[ci + n_chars.len()].1 != '_')
                    || is_generated_filename_right_boundary(&haystack[end_b..]);
                left_ok && right_ok
            } else {
                true
            };
            if boundary_ok {
                out.push_str(&haystack[last_byte..start_b]);
                out.push_str(replacement);
                *count += 1;
                ci += n_chars.len();
                last_byte = end_b;
                continue;
            }
        }
        ci += 1;
    }
    if last_byte == 0 {
        return haystack.to_string();
    }
    out.push_str(&haystack[last_byte..]);
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportSystemInfo {
    pub db2worm_version: String,
    pub os: String,
    pub arch: String,
    pub cpu_cores: usize,
    pub install_mode: String,
    pub server_alias: String,
    pub server_role: String,
    pub operating_mode: String,
    pub network_profile: String,
    pub timezone: String,
    pub locale: String,
    pub theme: String,
    pub data_dir_free_gib: Option<f64>,
    pub staging_free_gib: Option<f64>,
    pub disk_healthy: bool,
    pub health_warnings: Vec<String>,
    pub seven_zip_available: bool,
    pub seven_zip_version: Option<String>,
    pub seven_zip_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedStorageSummary {
    pub backend_kind: String,
    pub vendor_profile: String,
    pub target_id_alias: String,
    pub smb_unc_redacted: Option<String>,
    pub smb_username_alias: Option<String>,
    pub smb_transport_encryption: String,
    pub smb_adaptive_large_mtu: bool,
    pub smb_parallel_streams: u8,
    pub remote_verify_mode: String,
    pub upload_outage_tolerance_secs: u64,
    pub override_stuck_part_breaker: bool,
    pub s3_endpoint_redacted: Option<String>,
    pub s3_region: Option<String>,
    pub s3_bucket_alias: Option<String>,
    pub s3_object_lock_mode: Option<String>,
    pub s3_ca_cert_configured: bool,
    pub sftp_host_alias: Option<String>,
    pub sftp_port: Option<u16>,
    pub sftp_username_alias: Option<String>,
    pub sftp_path_alias: Option<String>,
    pub sftp_host_key_confirmed: bool,
    pub subdir_alias: String,
    pub quota_gb: u64,
    pub retention_days: u32,
    pub worm_lock_days: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedConnectionSummary {
    pub id_alias: String,
    pub engine: String,
    pub host_alias: String,
    pub port: Option<u16>,
    pub has_named_instance: bool,
    pub windows_auth: bool,
    pub has_username: bool,
    pub password_env_name: Option<String>,
    pub encrypt_connection: bool,
    pub trust_server_certificate: bool,
    pub ca_cert_configured: bool,
    pub sql_server_staging_dir_configured: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedJobSummary {
    pub id_alias: String,
    pub enabled: bool,
    pub connection_id_alias: String,
    pub selection_mode: String,
    pub selected_database_aliases: Vec<String>,
    pub estimated_db_size_gb: Option<u64>,
    pub archive_format: String,
    pub compression_level: u8,
    pub compression_threads: Option<u8>,
    pub compression_priority: String,
    pub custom_7z_switches: Vec<String>,
    pub encrypt: bool,
    pub lzlab_profile: String,
    pub lzlab_codec: String,
    pub lzlab_zstd_level: u8,
    pub recovery_parity_k: Option<u8>,
    pub sql_compression: String,
    pub pg_backup_mode: String,
    pub verify_after_backup: bool,
    pub checksum: bool,
    pub copy_only: bool,
    pub one_db_at_a_time: bool,
    pub subfolder_per_database: bool,
    pub broken_chain_behavior: String,
    pub custom_staging_dir_configured: bool,
    pub local_backup_copy_configured: bool,
    pub scripts_enabled: bool,
    pub full_interval_hours: u32,
    pub full_hour_utc: u32,
    pub full_minute_utc: u32,
    pub diff_enabled: bool,
    pub diff_interval_hours: u32,
    pub log_enabled: bool,
    pub log_interval_minutes: u32,
    pub restore_test_enabled: bool,
    pub allow_restore_test_on_source_server: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedRestoreTaskSummary {
    pub id_alias: String,
    pub enabled: bool,
    pub source_database_alias: String,
    pub target_connection_id_alias: String,
    pub target_database_alias: Option<String>,
    pub restore_mode: String,
    pub overwrite_existing: bool,
    pub run_after_backup: bool,
    pub poll_interval_minutes: u32,
    pub verify_checkdb: bool,
    pub checkdb_hour_utc: Option<u32>,
    pub pause_on_corruption: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedNotifySummary {
    pub webhook_count: usize,
    pub telegram_configured: bool,
    pub smtp_configured: bool,
    pub smtp_tls_mode: Option<String>,
    pub dead_man_switch_configured: bool,
    pub reminder_hours: i64,
    pub allow_insecure_local_urls: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedLzLabSummary {
    pub in_use: bool,
    pub binary_configured: bool,
    pub sha256_pinned: bool,
    pub audit_threads: Option<u8>,
    pub decode_threads: Option<u8>,
    pub cached_selftest_version: Option<String>,
    pub cached_selftest_simd: Option<String>,
    pub cached_selftest_features: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedConfigSummary {
    pub bind_addr_redacted: String,
    pub encrypt_archives: bool,
    pub recovery_key_confirmed: bool,
    pub tailscale_target_ip_alias: Option<String>,
    pub tailscale_require_direct: bool,
    pub observed_tailscale_relayed: Option<bool>,
    pub min_free_disk_gb: u64,
    pub health_check_enabled: bool,
    pub update_channel: String,
    pub legacy_database_count: usize,
    pub storage: RedactedStorageSummary,
    pub connections: Vec<RedactedConnectionSummary>,
    pub jobs: Vec<RedactedJobSummary>,
    pub restore_tasks: Vec<RedactedRestoreTaskSummary>,
    pub notify: RedactedNotifySummary,
    pub lzlab: RedactedLzLabSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecretInventoryEntry {
    pub key_name: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedStatusSummary {
    pub bind_scope: String,
    pub bind_policy_ok: bool,
    pub bind_policy_error: Option<String>,
    pub admin_auth_source: String,
    pub storage_used_bytes: u64,
    pub storage_quota_bytes: u64,
    pub storage_usage_percent: u8,
    pub active_backup_count: u64,
    pub pending_uploads: usize,
    pub standby_synced_count: usize,
    pub standby_error_count: usize,
    pub standby_state_error: Option<String>,
    pub databases: Vec<RedactedStatusDbRow>,
    pub next_runs: Vec<RedactedNextRun>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedStatusDbRow {
    pub database_alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub engine: String,
    pub backup_count: usize,
    pub latest_full_utc: Option<DateTime<Utc>>,
    pub latest_diff_utc: Option<DateTime<Utc>>,
    pub latest_log_utc: Option<DateTime<Utc>>,
    pub recoverable_until_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_until_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub pg_physical_pitr: bool,
    pub worm_level: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedWatcherStatus {
    pub checked_at_utc: DateTime<Utc>,
    pub manifests_total: usize,
    pub manifests_verified_now: usize,
    pub worm_readonly_archives: usize,
    pub worm_immutable_archives: usize,
    pub orphaned_archives: usize,
    pub degraded_sidecars: usize,
    pub oldest_check_at_utc: Option<DateTime<Utc>>,
    pub contents_not_checked: bool,
    pub total_used_bytes: u64,
    pub healthy: bool,
    pub alert_decision: String,
    pub problems: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedNextRun {
    pub label: String,
    pub next_run_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedLiveJob {
    pub operation_id: String,
    pub action: String,
    pub state: String,
    pub started_at_utc: DateTime<Utc>,
    pub finished_at_utc: Option<DateTime<Utc>>,
    pub job_id_alias: Option<String>,
    pub phase: Option<String>,
    pub phase_detail: Option<String>,
    pub current_db_alias: Option<String>,
    pub completed_dbs_count: usize,
    pub total_dbs_count: usize,
    pub staging_bytes_written: Option<u64>,
    pub staging_file_count: Option<usize>,
    pub protected_reason: Option<String>,
    pub cancel_requested: bool,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub failed_details: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportBackupEntry {
    pub created_at_utc: DateTime<Utc>,
    pub database_alias: String,
    pub engine: String,
    pub backup_kind: String,
    pub copy_only: bool,
    pub original_size_bytes: u64,
    pub archive_size_bytes: u64,
    pub encrypted: bool,
    pub compression_level: u8,
    pub worm_level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_until_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub is_pg_pitr: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportBackupsSummary {
    pub total_in_window: usize,
    pub full_count: usize,
    pub diff_count: usize,
    pub log_count: usize,
    pub total_original_bytes: u64,
    pub total_archive_bytes: u64,
    pub avg_compression_ratio_pct: Option<f64>,
    pub truncated: bool,
    pub entries: Vec<SupportBackupEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedRestoreTestEntry {
    pub operation_id: String,
    pub database_alias: String,
    pub tested_at_utc: DateTime<Utc>,
    pub target_point_in_time_utc: DateTime<Utc>,
    pub duration_secs: u64,
    pub files_restored: usize,
    pub checkdb_passed: bool,
    pub passed: bool,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedStandbyEntry {
    pub task_id_alias: String,
    pub source_database_alias: String,
    pub target_database_alias: String,
    pub engine: String,
    pub last_sync_utc: Option<DateTime<Utc>>,
    pub covered_until_utc: Option<DateTime<Utc>>,
    pub applied_restore_mode: Option<String>,
    pub last_applied_steps: usize,
    pub last_checkdb_utc: Option<DateTime<Utc>>,
    pub last_checkdb_passed: Option<bool>,
    pub last_checkdb_summary: Option<String>,
    pub promoted_at_utc: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedPendingUpload {
    pub backup_id: String,
    pub database_alias: String,
    pub engine: String,
    pub backup_kind: String,
    pub copy_only: bool,
    pub archive_format: String,
    pub original_size_bytes: u64,
    pub created_at_utc: DateTime<Utc>,
    pub native_exists: bool,
    pub archive_exists: bool,
    pub manifest_cached: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedBenchmarkEntry {
    pub recorded_at_utc: DateTime<Utc>,
    pub seven_zip_version: String,
    pub sample_mib: u64,
    pub projected_db_gb: u64,
    pub threads: u8,
    pub encrypted: bool,
    pub recommended_label: String,
    pub chosen_label: Option<String>,
    pub profiles_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_simd_path: Option<String>,
    #[serde(default)]
    pub lzlab_profiles_count: usize,
    /// Measured with blocks of a real backup instead of generated data.
    #[serde(default)]
    pub real_data: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedUploadBenchmarkEntry {
    pub operation_id: String,
    pub recorded_at_utc: DateTime<Utc>,
    pub backend_kind: String,
    pub payload_mib: u32,
    pub smb_dialect: Option<String>,
    pub smb_cipher: Option<String>,
    pub smb_encryption_enforced: Option<bool>,
    pub tailscale_link_mode: Option<String>,
    pub profile_a_mb_per_sec: f64,
    pub profile_b_mb_per_sec: f64,
    pub profile_b_chunk_bytes: usize,
    pub profile_b_active_streams: u8,
    pub profile_b_resumes_used: u32,
    pub speedup_factor: f64,
    pub diagnosis_code: Option<String>,
    pub preflight_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedactedAuditEvent {
    pub timestamp_utc: DateTime<Utc>,
    pub operation_id: String,
    pub action: String,
    pub outcome: String,
    pub error_code: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportAuditSection {
    pub total_in_window: usize,
    pub truncated: bool,
    pub entries: Vec<RedactedAuditEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SupportLogsSection {
    pub sources: Vec<String>,
    pub line_count: usize,
    pub truncated: bool,
    pub lines: Vec<String>,
}

/// Complete, self-contained, redacted diagnostic snapshot safe to inspect and share in bug reports.
#[derive(Debug, Clone, Serialize)]
pub struct SupportBundle {
    pub schema_version: u32,
    pub generated_at_utc: DateTime<Utc>,
    pub window_days: u16,
    pub privacy_notice: String,
    pub redaction_summary: RedactionSummary,
    pub system: SupportSystemInfo,
    pub config: RedactedConfigSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_validation_error: Option<String>,
    #[serde(default)]
    pub config_history_snapshots_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_history_latest_utc: Option<DateTime<Utc>>,
    pub secret_inventory: Vec<SecretInventoryEntry>,
    pub doctor: Option<DoctorReport>,
    pub status: Option<RedactedStatusSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watcher_status: Option<RedactedWatcherStatus>,
    pub live_jobs: Vec<RedactedLiveJob>,
    pub backups_window: SupportBackupsSummary,
    pub restore_tests: Vec<RedactedRestoreTestEntry>,
    pub standby_state: Vec<RedactedStandbyEntry>,
    pub standby_state_error: Option<String>,
    pub pending_uploads: Vec<RedactedPendingUpload>,
    pub compression_benchmarks: Vec<RedactedBenchmarkEntry>,
    #[serde(default)]
    pub upload_benchmarks: Vec<RedactedUploadBenchmarkEntry>,
    pub audit_events: SupportAuditSection,
    pub service_logs: SupportLogsSection,
}

impl SupportBundle {
    /// Serializes the support bundle to pretty JSON, trimming oldest log lines (and oldest audit
    /// events if still necessary) so the output stays strictly within `max_bytes`.
    pub fn to_bounded_pretty_json(
        &mut self,
        max_bytes: usize,
    ) -> Result<String, serde_json::Error> {
        loop {
            let json = serde_json::to_string_pretty(self)?;
            if json.len() <= max_bytes {
                return Ok(json);
            }
            if !self.service_logs.lines.is_empty() {
                let drop_n = (self.service_logs.lines.len() / 2).max(1);
                self.service_logs.lines.drain(..drop_n);
                self.service_logs.line_count = self.service_logs.lines.len();
                self.service_logs.truncated = true;
            } else if !self.audit_events.entries.is_empty() {
                let keep = self.audit_events.entries.len() / 2;
                self.audit_events.entries.truncate(keep);
                self.audit_events.truncated = true;
            } else if !self.backups_window.entries.is_empty() {
                let keep = self.backups_window.entries.len() / 2;
                self.backups_window.entries.truncate(keep);
                self.backups_window.truncated = true;
            } else {
                return Ok(json);
            }
        }
    }
}

fn round_gib(bytes: u64) -> f64 {
    ((bytes as f64 / GIB as f64) * 100.0).round() / 100.0
}

fn collect_secret_inventory(cfg: &DaemonConfig) -> Vec<SecretInventoryEntry> {
    let mut keys: BTreeSet<String> = BTreeSet::new();
    keys.insert("DB2WORM_7Z_PASSWORD".to_string());
    keys.insert(ADMIN_TOKEN_VAULT_KEY.to_string());
    if cfg.storage.smb_unc.is_some() {
        keys.insert("DB2WORM_SMB_PASSWORD".to_string());
    }
    if cfg.storage.s3_endpoint.is_some() {
        keys.insert(
            cfg.storage
                .s3_access_key_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DB2WORM_S3_ACCESS_KEY")
                .to_string(),
        );
        keys.insert(
            cfg.storage
                .s3_secret_key_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DB2WORM_S3_SECRET_KEY")
                .to_string(),
        );
    }
    if cfg.storage.sftp_host.is_some() {
        keys.insert(SFTP_PASSWORD_KEY.to_string());
        keys.insert(SFTP_PRIVATE_KEY_KEY.to_string());
    }
    if let Some(ref tg) = cfg.notify.telegram {
        let env_k = tg.bot_token_env.trim();
        if !env_k.is_empty() {
            keys.insert(env_k.to_string());
        }
    }
    if cfg.notify.smtp.is_some() {
        keys.insert("DB2WORM_SMTP_PASSWORD".to_string());
    }
    for conn in &cfg.connections {
        if let Some(ref k) = conn.password_env {
            let t = k.trim();
            if !t.is_empty() {
                keys.insert(t.to_string());
            }
        }
    }
    for db in &cfg.databases {
        if let Some(ref k) = db.password_env {
            let t = k.trim();
            if !t.is_empty() {
                keys.insert(t.to_string());
            }
        }
    }
    for job in &cfg.jobs {
        let k = job.compression.password_env.trim();
        if !k.is_empty() {
            keys.insert(k.to_string());
        }
    }

    keys.into_iter()
        .map(|key_name| {
            let src = if key_name == ADMIN_TOKEN_VAULT_KEY {
                // The general lookup never hands out the admin token.
                resolve_admin_token(&cfg.data_dir)
                    .ok()
                    .flatten()
                    .map_or(SecretSource::Missing, |(_, source)| source)
            } else {
                secret_source(&cfg.data_dir, &key_name)
            };
            SecretInventoryEntry {
                key_name,
                source: src.as_str().to_string(),
            }
        })
        .collect()
}

fn build_redacted_config(
    cfg: &DaemonConfig,
    redactor: &mut SupportRedactor,
) -> RedactedConfigSummary {
    let backend_kind = if cfg.storage.local_path.is_some() {
        "local"
    } else if cfg
        .storage
        .s3_endpoint
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        "s3"
    } else if cfg.storage.kind() == StorageKind::Sftp {
        "sftp"
    } else if cfg
        .storage
        .smb_unc
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        "smb3"
    } else {
        "unconfigured"
    };

    let storage = RedactedStorageSummary {
        backend_kind: backend_kind.to_string(),
        vendor_profile: format!("{:?}", cfg.storage.vendor_profile),
        target_id_alias: redactor.alias_share(&cfg.storage.target_id),
        smb_unc_redacted: cfg
            .storage
            .smb_unc
            .as_deref()
            .map(|u| redactor.redact_unc(u)),
        smb_username_alias: cfg
            .storage
            .smb_username
            .as_deref()
            .map(|u| redactor.alias_user(u)),
        smb_transport_encryption: cfg.storage.smb_transport_encryption.as_str().to_string(),
        smb_adaptive_large_mtu: cfg.storage.smb_adaptive_large_mtu,
        smb_parallel_streams: cfg.storage.smb_parallel_streams,
        remote_verify_mode: cfg.storage.remote_verify_mode.as_str().to_string(),
        upload_outage_tolerance_secs: cfg.storage.upload_outage_tolerance_secs,
        override_stuck_part_breaker: cfg.storage.override_stuck_part_breaker,
        s3_endpoint_redacted: cfg
            .storage
            .s3_endpoint
            .as_deref()
            .map(|e| redactor.alias_url(e)),
        s3_region: cfg.storage.s3_region.clone(),
        s3_bucket_alias: cfg
            .storage
            .s3_bucket
            .as_deref()
            .map(|b| redactor.alias_bucket(b)),
        s3_object_lock_mode: cfg.storage.s3_object_lock_mode.map(|m| format!("{m:?}")),
        s3_ca_cert_configured: cfg
            .storage
            .s3_ca_cert_path
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty()),
        sftp_host_alias: cfg
            .storage
            .sftp_host
            .as_deref()
            .map(|h| redactor.alias_host(h.trim())),
        sftp_port: cfg.storage.sftp_port,
        sftp_username_alias: cfg
            .storage
            .sftp_username
            .as_deref()
            .map(|u| redactor.alias_user(u)),
        sftp_path_alias: cfg
            .storage
            .sftp_path
            .as_deref()
            .map(|p| redactor.alias_dir(p)),
        sftp_host_key_confirmed: cfg.storage.sftp_host_key.is_some(),
        subdir_alias: if cfg.storage.subdir.trim().eq_ignore_ascii_case("DB2WORM") {
            "DB2WORM".to_string()
        } else {
            redactor.alias_share(&cfg.storage.subdir)
        },
        quota_gb: cfg.storage.quota_gb,
        retention_days: cfg.storage.retention_days,
        worm_lock_days: cfg.storage.worm_lock_days,
    };

    let connections = cfg
        .connections
        .iter()
        .map(|c| RedactedConnectionSummary {
            id_alias: redactor.alias_conn(&c.id),
            engine: format!("{:?}", c.engine),
            host_alias: redactor.alias_host(&c.host),
            port: c.port,
            has_named_instance: c
                .instance_name
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            windows_auth: c.windows_auth,
            has_username: c.username.as_deref().is_some_and(|s| !s.trim().is_empty()),
            password_env_name: c.password_env.clone(),
            encrypt_connection: c.encrypt_connection,
            trust_server_certificate: c.trust_server_certificate,
            ca_cert_configured: c.ca_cert_path.is_some(),
            sql_server_staging_dir_configured: c.sql_server_staging_dir.is_some(),
            enabled: c.enabled,
        })
        .collect();

    let jobs = cfg
        .jobs
        .iter()
        .map(|j| RedactedJobSummary {
            id_alias: redactor.alias_job(&j.id),
            enabled: j.enabled,
            connection_id_alias: redactor.alias_conn(&j.connection_id),
            selection_mode: match j.selection_mode {
                DatabaseSelectionMode::AllNonSystem => "all_non_system".to_string(),
                DatabaseSelectionMode::Selected => "selected".to_string(),
            },
            selected_database_aliases: j
                .selected_databases
                .iter()
                .map(|db| redactor.alias_db(db))
                .collect(),
            estimated_db_size_gb: j.estimated_db_size_gb,
            archive_format: format!("{:?}", j.compression.format),
            compression_level: j.compression.level,
            compression_threads: j.compression.threads,
            compression_priority: format!("{:?}", j.compression.priority),
            custom_7z_switches: j.compression.custom_7z_switches.clone(),
            encrypt: j.compression.encrypt,
            lzlab_profile: j.compression.lzlab_profile.as_str().to_string(),
            lzlab_codec: j.compression.lzlab_codec.as_str().to_string(),
            lzlab_zstd_level: j.compression.lzlab_zstd_level,
            recovery_parity_k: j.compression.recovery_parity_k,
            sql_compression: format!("{:?}", j.options.sql_compression),
            pg_backup_mode: match j.options.pg_backup_mode {
                PostgreSqlBackupMode::LogicalDump => "logical_dump",
                PostgreSqlBackupMode::PhysicalBaseAndWal => "physical_base_and_wal",
            }
            .to_string(),
            verify_after_backup: j.options.verify_after_backup,
            checksum: j.options.checksum,
            copy_only: j.options.copy_only,
            one_db_at_a_time: j.options.one_db_at_a_time,
            subfolder_per_database: j.options.subfolder_per_database,
            broken_chain_behavior: format!("{:?}", j.options.broken_chain_behavior),
            custom_staging_dir_configured: j.options.temp_staging_dir.is_some(),
            local_backup_copy_configured: j.options.local_backup_copy_dir.is_some(),
            scripts_enabled: j.scripts.enabled,
            full_interval_hours: j.schedule.full_interval_hours,
            full_hour_utc: j.schedule.full_hour_utc,
            full_minute_utc: j.schedule.full_minute_utc,
            diff_enabled: j.schedule.diff_enabled,
            diff_interval_hours: j.schedule.diff_interval_hours,
            log_enabled: j.schedule.log_enabled,
            log_interval_minutes: j.schedule.log_interval_minutes,
            restore_test_enabled: j.schedule.restore_test_enabled,
            allow_restore_test_on_source_server: j.schedule.allow_restore_test_on_source_server,
        })
        .collect();

    let restore_tasks = cfg
        .restore_tasks
        .iter()
        .map(|t| RedactedRestoreTaskSummary {
            id_alias: redactor.alias_task(&t.id),
            enabled: t.enabled,
            source_database_alias: redactor.alias_db(&t.source_database),
            target_connection_id_alias: redactor.alias_conn(&t.target_connection_id),
            target_database_alias: t
                .target_database_name
                .as_deref()
                .map(|db| redactor.alias_db(db)),
            restore_mode: format!("{:?}", t.restore_mode),
            overwrite_existing: t.overwrite_existing,
            run_after_backup: t.run_after_backup,
            poll_interval_minutes: t.poll_interval_minutes,
            verify_checkdb: t.verify_checkdb,
            checkdb_hour_utc: t.checkdb_hour_utc,
            pause_on_corruption: t.pause_on_corruption,
        })
        .collect();

    let notify = RedactedNotifySummary {
        webhook_count: cfg.notify.webhook_urls.len(),
        telegram_configured: cfg.notify.telegram.is_some(),
        smtp_configured: cfg.notify.smtp.is_some(),
        smtp_tls_mode: cfg
            .notify
            .smtp
            .as_ref()
            .map(|s| format!("{:?}", s.tls_mode)),
        dead_man_switch_configured: cfg
            .notify
            .dead_man_switch_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty()),
        reminder_hours: cfg.notify.reminder_hours,
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
    };

    let cached_lz_st =
        std::fs::read_to_string(cfg.data_dir.join(crate::config::LZLAB_SELFTEST_CACHE_FILE))
            .ok()
            .and_then(|raw| {
                serde_json::from_str::<db2worm_archiver::LzLabSelfTestReport>(&raw).ok()
            });
    let lzlab = RedactedLzLabSummary {
        in_use: cfg.uses_lzlab(),
        binary_configured: cfg
            .lzlab
            .binary_path
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty()),
        sha256_pinned: cfg
            .lzlab
            .expected_sha256
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
        audit_threads: cfg.lzlab.audit_threads,
        decode_threads: cfg.lzlab.decode_threads,
        cached_selftest_version: cached_lz_st
            .as_ref()
            .map(|r| r.capabilities.version.clone()),
        cached_selftest_simd: cached_lz_st.as_ref().map(|r| r.capabilities.simd_summary()),
        cached_selftest_features: cached_lz_st.map(|r| r.capabilities.features_summary()),
    };

    let observed_tailscale_relayed =
        crate::pipeline::load_observed_tailscale_link_state_for_config(cfg).map(|st| st.is_relayed);

    RedactedConfigSummary {
        bind_addr_redacted: redactor.redact_bind_addr(&cfg.bind_addr),
        encrypt_archives: cfg.encrypt_archives,
        recovery_key_confirmed: cfg.recovery_key_confirmed,
        tailscale_target_ip_alias: cfg
            .tailscale_target_ip
            .as_deref()
            .map(|ip| redactor.alias_host(ip)),
        tailscale_require_direct: cfg.tailscale_require_direct,
        observed_tailscale_relayed,
        min_free_disk_gb: cfg.server.min_free_disk_gb,
        health_check_enabled: cfg.server.health_check_enabled,
        update_channel: cfg.updates.channel.as_str().to_string(),
        legacy_database_count: cfg.databases.len(),
        storage,
        connections,
        jobs,
        restore_tasks,
        notify,
        lzlab,
    }
}

fn scheduled_action_slug(action: crate::ScheduledAction) -> &'static str {
    match action {
        crate::ScheduledAction::FullCopyOnly => "full_copy_only",
        crate::ScheduledAction::FullRegular => "full_regular",
        crate::ScheduledAction::Diff => "diff",
        crate::ScheduledAction::Log => "log",
        crate::ScheduledAction::RestoreTest => "restore_test",
    }
}

fn redact_live_jobs(
    snap: Option<LiveJobsSnapshot>,
    redactor: &mut SupportRedactor,
) -> Vec<RedactedLiveJob> {
    let Some(snapshot) = snap else {
        return Vec::new();
    };
    snapshot
        .jobs
        .into_iter()
        .map(|j: BackgroundJobStatus| {
            let (succeeded_count, failed_count, failed_details) = match j.summary {
                Some(sum) => {
                    let details: Vec<String> = sum
                        .failed_dbs
                        .into_iter()
                        .map(|(db, err)| {
                            let db_a = redactor.alias_db(&db);
                            let err_r = redactor.redact_text(&err);
                            format!("{db_a}: {err_r}")
                        })
                        .collect();
                    let failed_count = details.len();
                    (sum.succeeded_dbs.len(), failed_count, details)
                }
                None => (0, 0, Vec::new()),
            };
            RedactedLiveJob {
                operation_id: j.operation_id.to_string(),
                action: scheduled_action_slug(j.action).to_string(),
                state: j.state,
                started_at_utc: j.started_at_utc,
                finished_at_utc: j.finished_at_utc,
                job_id_alias: j.job_id.as_deref().map(|id| redactor.alias_job(id)),
                phase: j.phase,
                phase_detail: j.phase_detail.as_deref().map(|d| redactor.redact_text(d)),
                current_db_alias: j.current_db.as_deref().map(|db| redactor.alias_db(db)),
                completed_dbs_count: j.completed_dbs_count,
                total_dbs_count: j.total_dbs_count,
                staging_bytes_written: j.staging_bytes_written,
                staging_file_count: j.staging_file_count,
                protected_reason: j.protected_reason,
                cancel_requested: j.cancel_requested,
                succeeded_count,
                failed_count,
                failed_details,
            }
        })
        .collect()
}

/// Generates a complete, sanitized diagnostic support bundle covering system info, redacted
/// config, secret presence inventory (never values), live `doctor` checks, daemon status,
/// recent backup/restore/standby/benchmark history, audit events, and rotating service/ring logs.
pub async fn generate_support_bundle(
    cfg: &DaemonConfig,
    config_path: &Path,
    live_jobs: Option<LiveJobsSnapshot>,
    opts: &SupportBundleOptions,
) -> SupportBundle {
    let now = Utc::now();
    let window_days = opts.clamped_window_days();
    let cutoff = now - chrono::Duration::days(i64::from(window_days));

    let mut redactor = SupportRedactor::new();
    redactor.seed_from_config(cfg);
    // Tailscale messages name the storage peer by its own host name, which no setting contains.
    if let Some(peer) = crate::pipeline::load_observed_tailscale_link_state(&cfg.data_dir)
        .and_then(|state| state.target_peer_hostname)
    {
        let _ = redactor.alias_host(&peer);
    }

    // Pre-seed catalog DB names, standby DB names, live-job discovered DBs (e.g. first-ever
    // `AllNonSystem` run), pending uploads, and restore tests BEFORE redacting any diagnostic text!
    let db_path = cfg.data_dir.join("catalog.db");
    let catalog_open = if db_path.is_file() {
        CatalogStore::open(&db_path).ok()
    } else {
        None
    };
    if let Some(ref store) = catalog_open {
        if let Ok(summaries) = store.database_summaries() {
            for s in &summaries {
                let _ = redactor.alias_db(&s.database_name);
                if let Some(ref sid) = s.source_id {
                    let _ = redactor.alias_source_id(sid);
                }
            }
        }
        if let Ok(rts) = store.list_restore_tests(DEFAULT_MAX_RESTORE_TESTS) {
            for rt in &rts {
                let _ = redactor.alias_db(&rt.database_name);
            }
        }
    }
    // Also before any text: the watcher names servers and databases that this server does not know.
    let watcher_status =
        crate::status::load_watcher_status_snapshot(cfg).map(|ws| RedactedWatcherStatus {
            checked_at_utc: ws.checked_at_utc,
            manifests_total: ws.manifests_total,
            manifests_verified_now: ws.manifests_verified_now,
            worm_readonly_archives: ws.worm_readonly_archives,
            worm_immutable_archives: ws.worm_immutable_archives,
            orphaned_archives: ws.orphaned_archives,
            degraded_sidecars: ws.degraded_sidecars,
            oldest_check_at_utc: ws.oldest_check_at_utc,
            contents_not_checked: ws.contents_not_checked,
            total_used_bytes: ws.total_used_bytes,
            healthy: ws.healthy,
            alert_decision: ws.alert_decision,
            problems: ws
                .problems
                .iter()
                .map(|p| redactor.summarize_watcher_problem(p))
                .collect(),
        });
    let (sb_store, sb_err) = match StandbyStateStore::load_checked(&cfg.data_dir) {
        Ok(s) => (Some(s), None),
        Err(e) => (None, Some(e)),
    };
    for entry in &cfg.ignored_databases {
        let name = entry.split_once('/').map_or(entry.as_str(), |(_, db)| db);
        let _ = redactor.alias_db(name.trim());
    }
    let known_databases = crate::coverage::KnownDatabases::load(&cfg.data_dir);
    for name in known_databases.servers.values().flat_map(|s| &s.databases) {
        if !["master", "model", "msdb", "postgres"].contains(&name.as_str()) {
            let _ = redactor.alias_db(name);
        }
    }
    if let Some(ref s) = sb_store {
        for entry in s.entries.values() {
            let _ = redactor.alias_task(&entry.task_id);
            let _ = redactor.alias_db(&entry.source_database);
            let _ = redactor.alias_db(&entry.target_database);
        }
    }
    let raw_pending_uploads = list_pending_uploads(&cfg.data_dir, None);
    for p in &raw_pending_uploads {
        let _ = redactor.alias_db(&p.database_name);
    }
    if let Some(ref snap) = live_jobs {
        for j in &snap.jobs {
            if let Some(ref jid) = j.job_id {
                let j_alias = redactor.alias_job(jid);
                if let Some(ref jname) = j.job_name
                    && !jname.trim().is_empty()
                {
                    redactor.register_known(jname, &j_alias);
                }
            }
            if let Some(ref db) = j.current_db {
                let _ = redactor.alias_db(db);
            }
            if let Some(ref sum) = j.summary {
                for db in &sum.succeeded_dbs {
                    let _ = redactor.alias_db(db);
                }
                for (db, _) in &sum.failed_dbs {
                    let _ = redactor.alias_db(db);
                }
            }
        }
    }

    // 1. System & 7-Zip diagnostics
    let (seven_zip_available, seven_zip_version, seven_zip_error) = match SevenZipConfig::discover()
    {
        Ok(sz_cfg) => match SevenZipArchiver::new(sz_cfg) {
            Ok(arch) => {
                match tokio::time::timeout(Duration::from_secs(5), arch.detect_version()).await {
                    Ok(Ok(Some((maj, min)))) => (true, Some(format!("{maj}.{min:02}")), None),
                    Ok(Ok(None)) => (true, Some("unknown".to_string()), None),
                    Ok(Err(err)) => (false, None, Some(redactor.redact_text(&err.to_string()))),
                    Err(_) => (
                        false,
                        None,
                        Some("7-Zip version probe timed out".to_string()),
                    ),
                }
            }
            Err(err) => (false, None, Some(redactor.redact_text(&err.to_string()))),
        },
        Err(err) => (false, None, Some(redactor.redact_text(&err.to_string()))),
    };

    let health = collect_host_health_snapshot(cfg);
    let data_dir_free_gib = available_space_bytes(&cfg.data_dir).ok().map(round_gib);
    let staging_dir = cfg.data_dir.join("staging");
    let staging_free_gib = available_space_bytes(&staging_dir)
        .or_else(|_| available_space_bytes(&cfg.data_dir))
        .ok()
        .map(round_gib);
    let cpu_cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);

    let system = SupportSystemInfo {
        db2worm_version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_cores,
        install_mode: detect_platform_install_mode(config_path)
            .as_str()
            .to_string(),
        server_alias: redactor.alias_server(&cfg.server.server_name),
        server_role: cfg.server.role.as_str().to_string(),
        operating_mode: format!("{:?}", cfg.mode).to_ascii_lowercase(),
        network_profile: format!("{:?}", cfg.network_profile),
        timezone: cfg.server.timezone.clone(),
        locale: cfg.locale.code().to_string(),
        theme: cfg.theme.as_str().to_string(),
        data_dir_free_gib,
        staging_free_gib,
        disk_healthy: health.disk_healthy,
        health_warnings: health
            .warnings
            .iter()
            .map(|w| redactor.redact_text(w))
            .collect(),
        seven_zip_available,
        seven_zip_version,
        seven_zip_error,
    };

    // 2. Redacted config & secret inventory (presence only)
    let config = build_redacted_config(cfg, &mut redactor);
    let secret_inventory = collect_secret_inventory(cfg);

    // 3. Optional bounded live doctor report
    let doctor = if opts.include_doctor {
        match tokio::time::timeout(opts.doctor_timeout, run_doctor(cfg, Locale::En)).await {
            Ok(mut rep) => {
                for chk in &mut rep.checks {
                    chk.name = redactor.redact_doctor_check_name(&chk.name);
                    chk.detail = redactor.redact_text(&chk.detail);
                }
                Some(rep)
            }
            Err(_) => Some(DoctorReport {
                operation_id: db2worm_core::OperationId::new(),
                passed: false,
                checks: vec![DoctorCheck {
                    name: "doctor_timeout".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!(
                        "Live doctor timed out after {}s during support bundle export",
                        opts.doctor_timeout.as_secs()
                    ),
                }],
            }),
        }
    } else {
        None
    };

    // 4. Headless daemon status
    let status = collect_daemon_status(cfg, now, Locale::En)
        .ok()
        .map(|st| RedactedStatusSummary {
            bind_scope: st.bind_scope,
            bind_policy_ok: st.bind_policy_ok,
            bind_policy_error: st
                .bind_policy_error
                .as_deref()
                .map(|e| redactor.redact_text(e)),
            admin_auth_source: st.admin_auth_source,
            storage_used_bytes: st.storage_used_bytes,
            storage_quota_bytes: st.storage_quota_bytes,
            storage_usage_percent: st.storage_usage_percent,
            active_backup_count: st.active_backup_count,
            pending_uploads: st.pending_uploads,
            standby_synced_count: st.standby_synced_count,
            standby_error_count: st.standby_error_count,
            standby_state_error: st
                .standby_state_error
                .as_deref()
                .map(|e| redactor.redact_text(e)),
            databases: st
                .databases
                .into_iter()
                .map(|row| RedactedStatusDbRow {
                    database_alias: redactor.alias_db(&row.database_name),
                    source_id: row
                        .source_id
                        .as_deref()
                        .map(|s| redactor.alias_source_id(s)),
                    engine: row.engine,
                    backup_count: row.backup_count,
                    latest_full_utc: row.latest_full_utc,
                    latest_diff_utc: row.latest_diff_utc,
                    latest_log_utc: row.latest_log_utc,
                    recoverable_until_utc: row.recoverable_until_utc,
                    worm_lock_until_utc: row.worm_lock_until_utc,
                    pg_physical_pitr: row.pg_physical_pitr,
                    worm_level: row.worm_level,
                })
                .collect(),
            next_runs: st
                .next_runs
                .into_iter()
                .map(|nr| RedactedNextRun {
                    label: redactor.redact_text(&nr.label),
                    next_run_utc: nr.next_run_utc,
                })
                .collect(),
        });

    // 5. Live & recent background jobs
    let live_jobs_redacted = redact_live_jobs(live_jobs, &mut redactor);

    // 6. Backups in time window, restore tests & audit events from SQLite catalog
    let mut backups_window = SupportBackupsSummary {
        total_in_window: 0,
        full_count: 0,
        diff_count: 0,
        log_count: 0,
        total_original_bytes: 0,
        total_archive_bytes: 0,
        avg_compression_ratio_pct: None,
        truncated: false,
        entries: Vec::new(),
    };
    let mut restore_tests = Vec::new();
    let mut audit_events = SupportAuditSection {
        total_in_window: 0,
        truncated: false,
        entries: Vec::new(),
    };

    if let Some(ref store) = catalog_open {
        let cutoff_epoch = cutoff.timestamp();
        if let Ok(agg) = store.summarize_backups_since(cutoff_epoch) {
            backups_window.total_in_window = agg.total_count;
            backups_window.full_count = agg.full_count;
            backups_window.diff_count = agg.diff_count;
            backups_window.log_count = agg.log_count;
            backups_window.total_original_bytes = agg.total_original_bytes;
            backups_window.total_archive_bytes = agg.total_archive_bytes;
            if backups_window.total_original_bytes > 0 {
                let pct = (backups_window.total_archive_bytes as f64
                    / backups_window.total_original_bytes as f64)
                    * 100.0;
                backups_window.avg_compression_ratio_pct = Some((pct * 10.0).round() / 10.0);
            }
        }
        if let Ok(rows) = store.list_backups_since(cutoff_epoch, DEFAULT_MAX_BACKUPS_LISTED) {
            backups_window.entries = rows
                .into_iter()
                .map(|row| {
                    let m = row.manifest;
                    SupportBackupEntry {
                        created_at_utc: m.created_at_utc,
                        database_alias: redactor.alias_db(&m.database_name),
                        engine: format!("{:?}", m.engine),
                        backup_kind: m.backup_kind.as_str().to_string(),
                        copy_only: m.is_copy_only,
                        original_size_bytes: m.original_size_bytes,
                        archive_size_bytes: m.archive_size_bytes,
                        encrypted: m.encrypted,
                        compression_level: m.compression_level,
                        worm_level: format!("{:?}", row.verified_worm_level),
                        worm_lock_until_utc: m.worm_lock_until_utc,
                        is_pg_pitr: m.pg_pitr.is_some(),
                    }
                })
                .collect();
            backups_window.total_in_window = backups_window
                .total_in_window
                .max(backups_window.entries.len());
            backups_window.truncated =
                backups_window.total_in_window > backups_window.entries.len();
        }

        if let Ok(rts) = store.list_restore_tests(DEFAULT_MAX_RESTORE_TESTS) {
            restore_tests = rts
                .into_iter()
                .map(|rt| RedactedRestoreTestEntry {
                    operation_id: rt.operation_id.to_string(),
                    database_alias: redactor.alias_db(&rt.database_name),
                    tested_at_utc: rt.tested_at_utc,
                    target_point_in_time_utc: rt.target_point_in_time_utc,
                    duration_secs: rt.duration_secs,
                    files_restored: rt.files_restored,
                    checkdb_passed: rt.checkdb_passed,
                    passed: rt.passed,
                    summary: redactor.redact_text(&rt.summary),
                })
                .collect();
        }

        if let Ok(total_audits) = store.count_audit_events_since(cutoff) {
            audit_events.total_in_window = total_audits;
        }
        if let Ok(evs) = store.list_audit_events_since(cutoff, opts.max_audit_events) {
            audit_events.entries = evs
                .into_iter()
                .map(|ev| RedactedAuditEvent {
                    timestamp_utc: ev.timestamp_utc,
                    operation_id: ev.operation_id.to_string(),
                    action: ev.action,
                    outcome: format!("{:?}", ev.outcome).to_ascii_lowercase(),
                    error_code: ev.error_code,
                    detail: redactor.redact_text(&ev.detail),
                })
                .collect();
            audit_events.total_in_window =
                audit_events.total_in_window.max(audit_events.entries.len());
            audit_events.truncated = audit_events.total_in_window > audit_events.entries.len();
        }
    }

    // 7. Standby state, pending uploads & compression benchmarks
    let standby_state: Vec<RedactedStandbyEntry> = sb_store
        .map(|store| {
            store
                .entries
                .values()
                .map(|e| RedactedStandbyEntry {
                    task_id_alias: redactor.alias_task(&e.task_id),
                    source_database_alias: redactor.alias_db(&e.source_database),
                    target_database_alias: redactor.alias_db(&e.target_database),
                    engine: format!("{:?}", e.engine),
                    last_sync_utc: e.last_sync_utc,
                    covered_until_utc: e.covered_until_utc,
                    applied_restore_mode: e.applied_restore_mode.map(|m| format!("{m:?}")),
                    last_applied_steps: e.last_applied_steps,
                    last_checkdb_utc: e.last_checkdb_utc,
                    last_checkdb_passed: e.last_checkdb_passed,
                    last_checkdb_summary: e
                        .last_checkdb_summary
                        .as_deref()
                        .map(|s| redactor.redact_text(s)),
                    promoted_at_utc: e.promoted_at_utc,
                    last_error: e.last_error.as_deref().map(|s| redactor.redact_text(s)),
                })
                .collect()
        })
        .unwrap_or_default();
    let standby_state_error = sb_err.as_deref().map(|e| redactor.redact_text(e));

    let pending_uploads: Vec<RedactedPendingUpload> = raw_pending_uploads
        .into_iter()
        .map(|p| RedactedPendingUpload {
            backup_id: p.backup_id.to_string(),
            database_alias: redactor.alias_db(&p.database_name),
            engine: format!("{:?}", p.engine),
            backup_kind: p.backup_kind.as_str().to_string(),
            copy_only: p.is_copy_only,
            archive_format: format!("{:?}", p.archive_format),
            original_size_bytes: p.original_size_bytes,
            created_at_utc: p.created_at_utc,
            native_exists: p.local_native_path.is_file(),
            archive_exists: p
                .local_archive_path
                .as_ref()
                .is_some_and(|path| path.is_file()),
            manifest_cached: p.manifest.is_some(),
        })
        .collect();

    let compression_benchmarks: Vec<RedactedBenchmarkEntry> =
        CompressionBenchmarkStore::load_newest_first(&cfg.data_dir)
            .unwrap_or_default()
            .into_iter()
            .take(DEFAULT_MAX_BENCHMARKS)
            .map(|b| {
                let lzlab_profiles_count = b.results.iter().filter(|r| r.is_beta).count();
                let recommended_label = b.suggested_label();
                RedactedBenchmarkEntry {
                    recorded_at_utc: b.created_at_utc,
                    seven_zip_version: b.seven_zip_version,
                    sample_mib: b.sample_size_bytes / (1024 * 1024),
                    projected_db_gb: b.projected_db_gb,
                    threads: b.threads,
                    encrypted: b.encrypted,
                    recommended_label,
                    chosen_label: b
                        .chosen
                        .map(|c| crate::benchmark::format_profile_label(c.format, c.level)),
                    profiles_count: b.results.len(),
                    lzlab_version: b.lzlab_version,
                    lzlab_simd_path: b.lzlab_simd_path,
                    lzlab_profiles_count,
                    real_data: b.real_backup.is_some(),
                }
            })
            .collect();

    let upload_benchmarks: Vec<RedactedUploadBenchmarkEntry> =
        UploadBenchmarkStore::load_newest_first(&cfg.data_dir)
            .unwrap_or_default()
            .into_iter()
            .take(DEFAULT_MAX_BENCHMARKS)
            .map(|b| RedactedUploadBenchmarkEntry {
                operation_id: b.operation_id.to_string(),
                recorded_at_utc: b.created_at_utc,
                backend_kind: b.backend_kind,
                payload_mib: b.payload_mib,
                smb_dialect: b.negotiated.as_ref().map(|n| n.dialect.clone()),
                smb_cipher: b
                    .negotiated
                    .as_ref()
                    .and_then(|n| n.encryption_cipher.clone()),
                smb_encryption_enforced: b.smb_encryption_enforced,
                tailscale_link_mode: b
                    .tailscale_link_mode
                    .as_deref()
                    .map(|m| redactor.redact_text(m)),
                profile_a_mb_per_sec: b.profile_a.mb_per_sec,
                profile_b_mb_per_sec: b.profile_b.mb_per_sec,
                profile_b_chunk_bytes: b.profile_b.effective_chunk_bytes,
                profile_b_active_streams: b.profile_b.active_streams,
                profile_b_resumes_used: b.profile_b.resumes_used,
                speedup_factor: b.speedup_factor,
                diagnosis_code: b.diagnosis.map(|d| d.code),
                preflight_warnings: b
                    .preflight_warnings
                    .iter()
                    .map(|w| redactor.redact_text(w))
                    .collect(),
            })
            .collect();

    // 8. Persistent service logs + live in-memory ring buffer tail (every line redacted)
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let (mut log_sources, mut raw_log_lines, logs_truncated) =
        read_service_log_tail(config_path, opts.max_log_bytes, opts.max_log_lines);
    #[cfg(target_os = "linux")]
    if raw_log_lines.is_empty()
        && let Some(jlines) = read_linux_journald_tail(opts.max_log_lines.min(200)).await
    {
        log_sources.push("systemd_journald".to_string());
        raw_log_lines = jlines;
    }
    let redacted_log_lines: Vec<String> = raw_log_lines
        .iter()
        .map(|l| redactor.redact_text(l))
        .collect();
    let service_logs = SupportLogsSection {
        sources: log_sources,
        line_count: redacted_log_lines.len(),
        truncated: logs_truncated,
        lines: redacted_log_lines,
    };

    let config_validation_error = cfg
        .validate()
        .err()
        .map(|e| redactor.redact_text(&e.to_string()));
    let config_history_snaps = list_config_snapshots(&cfg.data_dir).unwrap_or_default();
    let config_history_snapshots_count = config_history_snaps.len();
    let config_history_latest_utc = config_history_snaps.first().map(|s| s.created_at_utc);
    // Keep deterministic audit/status redaction summary populated after all sweeps ran!
    let redaction_summary = redactor.summary();

    SupportBundle {
        schema_version: SUPPORT_BUNDLE_SCHEMA_VERSION,
        generated_at_utc: now,
        window_days,
        privacy_notice: "Sanitized DB2WORM diagnostic bundle: passwords, Vault secrets, bot tokens, auth headers, webhook URLs, real IPs, hostnames, UNC shares, usernames, emails, and database names are stripped or deterministically pseudonymized (e.g. IP_1, TS_IP_1, HOST_1, DB_1). Please review this plain JSON file before sharing externally.".to_string(),
        redaction_summary,
        system,
        config,
        config_validation_error,
        config_history_snapshots_count,
        config_history_latest_utc,
        secret_inventory,
        doctor,
        status,
        watcher_status,
        live_jobs: live_jobs_redacted,
        backups_window,
        restore_tests,
        standby_state,
        standby_state_error,
        pending_uploads,
        compression_benchmarks,
        upload_benchmarks,
        audit_events,
        service_logs,
    }
}

/// Formats the default download/CLI filename `db2worm-support-YYYYMMDD-HHMMSS.json`.
#[must_use]
pub fn default_support_bundle_filename(now: DateTime<Utc>) -> String {
    format!("db2worm-support-{}.json", now.format("%Y%m%d-%H%M%S"))
}

#[cfg(any(target_os = "linux", test))]
fn parse_journald_lines(stdout: &[u8], max_lines: usize) -> Option<Vec<String>> {
    let lines: Vec<String> = String::from_utf8_lossy(stdout)
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .take(max_lines)
        .map(str::to_string)
        .collect();
    (!lines.is_empty()).then_some(lines)
}

#[cfg(target_os = "linux")]
async fn read_linux_journald_tail(max_lines: usize) -> Option<Vec<String>> {
    if max_lines == 0 {
        return None;
    }
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::process::Command::new("journalctl")
            .args([
                "-u",
                "db2worm.service",
                "-u",
                "db2wormd.service",
                "--no-pager",
                "-n",
                &max_lines.to_string(),
            ])
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_journald_lines(&out.stdout, max_lines)
}

/// Validates and writes a support bundle JSON to `output_path` atomically with restricted permissions.
pub fn write_support_bundle_file(output_path: &Path, json: &str) -> std::io::Result<PathBuf> {
    if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = output_path.with_extension(format!("tmp.{}", db2worm_core::OperationId::new()));
    {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    db2worm_core::atomic_replace_file(&tmp, output_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        std::io::Error::other(e.to_string())
    })?;
    Ok(output_path.to_path_buf())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_catalog::RestoreTestRecord;
    use db2worm_core::{
        AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, MANIFEST_SCHEMA_VERSION,
        NetworkProfile, OperationId, WormProtectionLevel,
    };
    use db2worm_notify::{SmtpConfig, SmtpTlsMode, TelegramConfig};
    use tempfile::tempdir;

    use super::*;
    use crate::config::{DatabaseTargetConfig, OperatingMode};
    use crate::jobs::{BackupJobConfig, DbmsConnectionConfig, RestoreMirrorTaskConfig};

    #[test]
    fn redactor_masks_all_sensitive_classes_and_preserves_correlation() {
        let mut r = SupportRedactor::new();
        let mut cfg = DaemonConfig::default();
        cfg.server.server_name = "WIN-SQL-PROD01".to_string();
        cfg.tailscale_target_ip = Some("100.88.12.34".to_string());
        cfg.storage.smb_unc = Some(r"\\100.88.12.34\ap-sql-backup".to_string());
        cfg.storage.smb_username = Some("svc_backup_admin".to_string());
        cfg.storage.subdir = "TenantProd".to_string();
        cfg.notify.webhook_urls =
            vec!["https://ntfy.example.org/secret-topic-99?token=abc".to_string()];
        cfg.notify.dead_man_switch_url = Some("https://hc-ping.com/11111111-2222-3333".to_string());
        cfg.notify.telegram = Some(TelegramConfig {
            chat_id: "-1009876543210".to_string(),
            bot_token_env: "DB2WORM_TELEGRAM_BOT_TOKEN".to_string(),
            bot_token: None,
            api_base_url: None,
        });
        cfg.notify.smtp = Some(SmtpConfig {
            host: "mail.acme-corp.de".to_string(),
            port: 587,
            username: "alerts@acme-corp.de".to_string(),
            password: None,
            from: "backup@acme-corp.de".to_string(),
            to: vec!["ops@acme-corp.de".to_string()],
            tls_mode: SmtpTlsMode::StartTls,
        });
        cfg.databases.push(DatabaseTargetConfig {
            name: "eazybusiness".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "192.168.178.42".to_string(),
            port: Some(1444),
            instance_name: Some("JTLWAWI".to_string()),
            username: Some("sql_backup_user".to_string()),
            password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            sql_compress: false,
            enabled: true,
        });
        r.seed_from_config(&cfg);

        let raw_log = concat!(
            "2026-12-20T12:34:56Z ERROR connect failed to 192.168.178.42:1444 on WIN-SQL-PROD01 ",
            "db=eazybusiness user=sql_backup_user password=UltraSecretPassword!123 ",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig ",
            "tg=123456789:AAH_VerySecretTelegramBotToken1234567890 ",
            "unc=\\\\100.88.12.34\\ap-sql-backup\\TenantProd\\FULL\\a.7z ",
            "path=C:\\Users\\AliceAdmin\\AppData\\Local\\Temp\\x.bak ",
            "webhook=https://ntfy.example.org/secret-topic-99?token=abc ",
            "mailto=ops@acme-corp.de ipv6=fe80::1a2b:3c4d:5e6f:7890 ",
            "loopback=127.0.0.1 v1.0.0-rc.17"
        );
        let cleaned = r.redact_text(raw_log);

        // Zero raw sensitive data may survive!
        for forbidden in [
            "192.168.178.42",
            "100.88.12.34",
            "WIN-SQL-PROD01",
            "eazybusiness",
            "sql_backup_user",
            "UltraSecretPassword!123",
            "eyJhbGciOiJIUzI1NiJ9",
            "AAH_VerySecretTelegramBotToken",
            "ap-sql-backup",
            "TenantProd",
            "AliceAdmin",
            "ntfy.example.org",
            "secret-topic-99",
            "ops@acme-corp.de",
            "fe80::1a2b:3c4d:5e6f:7890",
        ] {
            assert!(
                !cleaned.contains(forbidden),
                "sensitive token '{forbidden}' leaked into redacted log: {cleaned}"
            );
        }

        // Non-sensitive diagnostics (timestamps, loopback, version) MUST stay readable!
        assert!(cleaned.contains("2026-12-20T12:34:56Z"));
        assert!(cleaned.contains("127.0.0.1"));
        assert!(cleaned.contains("v1.0.0-rc.17"));
        assert!(cleaned.contains("TS_IP_1"));
        assert!(cleaned.contains("IP_1"));
        assert!(cleaned.contains("IPV6_1"));
        assert!(cleaned.contains("[REDACTED]"));
        assert!(cleaned.contains("[REDACTED_TOKEN]"));

        // Correlation: second occurrence of the same Tailscale IP resolves to the exact same TS_IP_1!
        let second = r.redact_text("tailscale target 100.88.12.34 unreachable");
        assert!(second.contains("TS_IP_1"));
        assert_eq!(r.redact_bind_addr("127.0.0.1:8742"), "127.0.0.1:8742");
        assert_eq!(r.redact_bind_addr("100.88.12.34:8742"), "TS_IP_1:8742");

        // UTF-8 multi-byte characters across every sweep must NEVER panic and must still redact!
        let unicode_input = "Backup für ERP — Öl & Übertragung 100.88.12.34 https://secret.example.de/über password=\"ge\\üheim\" C:\\Users\\Müller\\tmp";
        let unicode_clean = r.redact_text(unicode_input);
        assert!(unicode_clean.contains("Backup für ERP — Öl & Übertragung"));
        assert!(unicode_clean.contains("TS_IP_1"));
        assert!(unicode_clean.contains("[REDACTED]"));
        for leaked in ["100.88.12.34", "secret.example.de", "ge\\üheim", "Müller"] {
            assert!(
                !unicode_clean.contains(leaked),
                "UTF-8 sweep leaked '{leaked}': {unicode_clean}"
            );
        }

        // Short (3-5 char) database names embedded in generated archive filenames & staging dirs
        // MUST be redacted without clobbering ordinary prose or unrelated snake_case identifiers!
        let erp_alias = r.alias_db("ERP");
        let oel_alias = r.alias_db("ÖlDB");
        let fn_redacted = r.redact_text(
            "uploading ERP_FULL_20261220T100000Z_01MA6NWRZ6BRS9HT10XQA3EY67.7z \
             and ERP_20261220_010500.7z \
             and 01MA6NWRZ6BRS9HT10XQA3EY67_ERP_01MA6NWRZ6BRS9HT10XQA3EY68/ERP_LOG.trn \
             and ÖlDB_FULL_20261220T100000Z_01MA6NWRZ6BRS9HT10XQA3EY67.7z \
             keeping enterprise and erp_worker_pool untouched",
        );
        assert!(fn_redacted.contains(&format!("{erp_alias}_FULL_20261220T100000Z_")));
        assert!(fn_redacted.contains(&format!("{erp_alias}_20261220_010500.7z")));
        assert!(fn_redacted.contains(&format!(
            "01MA6NWRZ6BRS9HT10XQA3EY67_{erp_alias}_01MA6NWRZ6BRS9HT10XQA3EY68/{erp_alias}_LOG.trn"
        )));
        assert!(fn_redacted.contains(&format!("{oel_alias}_FULL_20261220T100000Z_")));
        assert!(fn_redacted.contains("enterprise"));
        assert!(fn_redacted.contains("erp_worker_pool"));
        assert!(!fn_redacted.contains("ERP_FULL"));
        assert!(!fn_redacted.contains("ERP_LOG"));
        assert!(!fn_redacted.contains("ÖlDB_FULL"));

        // Doctor check name redaction covers every dynamic check prefix and keeps correlation!
        assert_eq!(r.redact_doctor_check_name("db:eazybusiness"), "db:DB_1");
        assert_eq!(
            r.redact_doctor_check_name("conn:conn-acme-1"),
            "conn:CONN_1"
        );
        assert_eq!(r.redact_doctor_check_name("job:job-erp-1"), "job:JOB_1");
        assert_eq!(
            r.redact_doctor_check_name("job_copy_folder:job-erp-1"),
            "job_copy_folder:JOB_1"
        );
        assert_eq!(
            r.redact_doctor_check_name("job_staging:job-erp-1"),
            "job_staging:JOB_1"
        );
        assert_eq!(
            r.redact_doctor_check_name("job_db:job-erp-1"),
            "job_db:JOB_1"
        );
        assert_eq!(
            r.redact_doctor_check_name("job_db:job-erp-1:eazybusiness"),
            "job_db:JOB_1:DB_1"
        );
        assert_eq!(
            r.redact_doctor_check_name("job_db:job-erp-1:*"),
            "job_db:JOB_1:*"
        );
        assert_eq!(
            r.redact_doctor_check_name("restore_task:rt-standby-1"),
            "restore_task:TASK_1"
        );
        assert_eq!(r.redact_doctor_check_name("disk_guard"), "disk_guard");

        // All ScheduledAction slugs map cleanly to snake_case
        assert_eq!(
            scheduled_action_slug(crate::ScheduledAction::FullCopyOnly),
            "full_copy_only"
        );
        assert_eq!(
            scheduled_action_slug(crate::ScheduledAction::FullRegular),
            "full_regular"
        );
        assert_eq!(scheduled_action_slug(crate::ScheduledAction::Diff), "diff");
        assert_eq!(scheduled_action_slug(crate::ScheduledAction::Log), "log");
        assert_eq!(
            scheduled_action_slug(crate::ScheduledAction::RestoreTest),
            "restore_test"
        );

        let summary = r.summary();
        assert!(summary.tailscale_ips_redacted >= 1);
        assert!(summary.ips_redacted >= 1);
        assert!(summary.ipv6_redacted >= 1);
        assert!(summary.secrets_redacted >= 3);
        assert!(summary.urls_redacted >= 1);
        assert!(summary.emails_redacted >= 1);
    }

    #[tokio::test]
    async fn generate_support_bundle_collects_full_window_and_respects_size_cap() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            mode: OperatingMode::Production,
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: true,
            recovery_key_confirmed: true,
            ..Default::default()
        };
        cfg.server.server_name = "ERP-HOST-LIVE".to_string();
        cfg.storage.local_path = Some(dir.path().join("worm-store"));
        cfg.storage.smb_unc = None;
        cfg.connections.push(DbmsConnectionConfig {
            id: "conn-prod-sql".to_string(),
            name: "Main SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.20.30.40".to_string(),
            port: Some(1433),
            instance_name: Some("WAWI".to_string()),
            windows_auth: false,
            username: Some("db2worm_svc".to_string()),
            password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.jobs.push(BackupJobConfig {
            id: "job-erp".to_string(),
            name: "Nightly ERP".to_string(),
            connection_id: "conn-prod-sql".to_string(),
            selected_databases: vec!["SecretErpDb".to_string()],
            ..Default::default()
        });
        cfg.restore_tasks.push(RestoreMirrorTaskConfig {
            id: "rt-hotspare".to_string(),
            name: "Hotspare Mirror".to_string(),
            source_database: "SecretErpDb".to_string(),
            target_connection_id: "conn-prod-sql".to_string(),
            ..Default::default()
        });
        cfg.save(&cfg_path).unwrap();

        // Populate catalog with 1 recent backup, 1 old backup outside 7d window, 1 restore test, 2 audit events
        let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let now = Utc::now();
        let make_manifest = |ts: DateTime<Utc>, kind: BackupKind, orig: u64, arch: u64| {
            let id = BackupId::new();
            BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: id,
                engine: DatabaseEngine::MsSql,
                database_name: "SecretErpDb".to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: ts,
                created_at_epoch: ts.timestamp(),
                archive_file_name: format!("SecretErpDb_{}_{id}.7z", kind.as_str()),
                archive_size_bytes: arch,
                archive_sha256: "a".repeat(64),
                original_file_name: "SecretErpDb.bak".to_string(),
                original_size_bytes: orig,
                encrypted: true,
                header_encrypted: true,
                compression_level: 1,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: None,
                pg_globals_status: None,
                tool_version: "1.0.0-rc.17".to_string(),
                source_id: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            }
        };
        let recent_m = make_manifest(
            now - chrono::Duration::hours(3),
            BackupKind::Full,
            10_000,
            2_500,
        );
        let old_m = make_manifest(
            now - chrono::Duration::days(15),
            BackupKind::Full,
            10_000,
            2_500,
        );
        cat.record_backup(
            "primary-nas",
            "DB2WORM/SecretErpDb/FULL/recent.7z",
            &recent_m,
        )
        .unwrap();
        cat.record_backup("primary-nas", "DB2WORM/SecretErpDb/FULL/old.7z", &old_m)
            .unwrap();
        cat.record_restore_test(&RestoreTestRecord {
            operation_id: OperationId::new(),
            database_name: "SecretErpDb".to_string(),
            tested_at_utc: now - chrono::Duration::hours(1),
            target_point_in_time_utc: now - chrono::Duration::hours(3),
            duration_secs: 42,
            files_restored: 1,
            checkdb_passed: true,
            passed: true,
            summary: "CHECKDB passed on SecretErpDb at 10.20.30.40".to_string(),
            source_id: None,
        })
        .unwrap();
        cat.record_audit_event(&AuditEvent::success(
            OperationId::new(),
            "backup.complete",
            "Uploaded SecretErpDb from ERP-HOST-LIVE to 10.20.30.40",
        ))
        .unwrap();
        drop(cat);

        // Write rotating service log with sensitive IP + password token
        let log_path = crate::service::service_log_path_for_config(&cfg_path);
        std::fs::write(
            &log_path,
            "2026-12-20T09:00:00Z INFO started on ERP-HOST-LIVE db=SecretErpDb host=10.20.30.40 password=MyVaultSecret99\n",
        )
        .unwrap();

        let opts = SupportBundleOptions {
            window_days: 7,
            include_doctor: false,
            ..Default::default()
        };
        let mut bundle = generate_support_bundle(&cfg, &cfg_path, None, &opts).await;
        assert_eq!(bundle.schema_version, SUPPORT_BUNDLE_SCHEMA_VERSION);
        assert_eq!(bundle.window_days, 7);
        assert_eq!(bundle.backups_window.total_in_window, 1);
        assert_eq!(bundle.backups_window.full_count, 1);
        assert_eq!(bundle.backups_window.avg_compression_ratio_pct, Some(25.0));
        assert_eq!(bundle.restore_tests.len(), 1);
        assert_eq!(bundle.audit_events.total_in_window, 1);
        assert!(bundle.service_logs.line_count >= 1);
        assert!(
            bundle
                .service_logs
                .lines
                .iter()
                .any(|l| l.contains("started on SERVER_"))
        );

        let json = bundle
            .to_bounded_pretty_json(MAX_SUPPORT_BUNDLE_JSON_BYTES)
            .unwrap();
        for leaked in [
            "ERP-HOST-LIVE",
            "SecretErpDb",
            "10.20.30.40",
            "db2worm_svc",
            "MyVaultSecret99",
        ] {
            assert!(
                !json.contains(leaked),
                "support bundle JSON must not leak '{leaked}'"
            );
        }

        // Write bundle file atomically & verify filename helper
        let out_file = dir.path().join(default_support_bundle_filename(now));
        let written = write_support_bundle_file(&out_file, &json).unwrap();
        assert!(written.is_file());
        assert_eq!(std::fs::read_to_string(&written).unwrap(), json);

        // Size-cap truncation test: tiny ceiling trims log lines cleanly
        for idx in 0..40 {
            bundle
                .service_logs
                .lines
                .push(format!("line {idx} {}", "x".repeat(200)));
        }
        bundle.service_logs.line_count = bundle.service_logs.lines.len();
        let trimmed_json = bundle.to_bounded_pretty_json(8_000).unwrap();
        assert!(trimmed_json.len() <= 8_000 || bundle.service_logs.lines.is_empty());
        assert!(bundle.service_logs.truncated);
    }

    #[tokio::test]
    async fn support_bundle_redacts_s3_doctor_standby_benchmarks_and_live_jobs() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            mode: OperatingMode::Test,
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = None;
        cfg.storage.smb_unc = None;
        cfg.storage.s3_endpoint = Some("https://minio.internal-corp.local:9000".to_string());
        cfg.storage.s3_bucket = Some("corp-worm-bucket".to_string());
        cfg.storage.s3_region = Some("eu-central-1".to_string());
        cfg.lzlab = crate::config::LzLabDaemonConfig {
            binary_path: Some(PathBuf::from("/opt/secret-corp-lzlab/lzlab")),
            expected_sha256: Some("a".repeat(64)),
            ..Default::default()
        };
        let fake_st = db2worm_archiver::LzLabSelfTestReport {
            binary_sha256: "a".repeat(64),
            capabilities: db2worm_archiver::LzLabCapabilities {
                cli: 3,
                exit_codes: 1,
                repair_requires_identity_or_opt_out: true,
                best_effort_scan: true,
                scan_source_bytes: false,
                version: "0.7.2".to_string(),
                archive: "LZLAB01".to_string(),
                archives: Vec::new(),
                ciphers: Vec::new(),
                cipher_auto: None,
                kdf: Vec::new(),
                adaptive: false,
                hybrid: false,
                utf16: false,
                default_codec: "zstd".to_string(),
                default_level: 2,
                codecs: vec!["zstd".to_string(), "fast1".to_string(), "lz4".to_string()],
                methods: vec![0, 1, 3, 5, 6, 7, 8],
                recovery: vec!["LZLR01".to_string()],
                pack_protected: true,
                pack_checked: false,
                pack_stream: false,
                checked_stdio: false,
                pack_stdout: false,
                verify_stdin: false,
                restore_group_read: false,
                pack_verified: true,
                unpack_verified: true,
                file_recovery: "LZRF01".to_string(),
                encryption: false,
                authentication: false,
                block_bytes: db2worm_core::LZLAB_BLOCK_BYTES,
                extra_parity_threads: 1,
                zstd: "1.5.7".to_string(),
                classifier: "avx2".to_string(),
                parity: "avx2".to_string(),
                fallback: false,
                audit_threads: 1,
                max_audit_threads: None,
                max_decode_threads: None,
                plan: true,
                recommend: 0,
                tune_resources: false,
                assess: true,
                salvage_scan: true,
                rebuild: true,
                tail: true,
            },
            duration_ms: 12,
            stdout_summary: "ok".to_string(),
        };
        std::fs::write(
            data_dir.join(crate::config::LZLAB_SELFTEST_CACHE_FILE),
            serde_json::to_string_pretty(&fake_st).unwrap(),
        )
        .unwrap();
        cfg.notify.telegram = Some(TelegramConfig {
            chat_id: "-10011223344".to_string(),
            bot_token_env: "DB2WORM_TELEGRAM_BOT_TOKEN".to_string(),
            bot_token: None,
            api_base_url: Some("https://tg-proxy.internal-corp.local".to_string()),
        });
        cfg.notify.smtp = Some(SmtpConfig {
            host: "smtp.internal-corp.local".to_string(),
            port: 587,
            username: "mailer@internal-corp.local".to_string(),
            password: None,
            from: "db2worm@internal-corp.local".to_string(),
            to: vec!["dba@internal-corp.local".to_string()],
            tls_mode: SmtpTlsMode::StartTls,
        });
        // Configure legacy DB, connection, job, and restore task so live doctor emits dynamic check names!
        cfg.databases.push(DatabaseTargetConfig {
            name: "LegacySecretBillingDb".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "198.51.100.9".to_string(),
            port: Some(1433),
            instance_name: None,
            username: Some("billing_ro".to_string()),
            password_env: Some("DB2WORM_MISSING_BILLING_PW".to_string()),
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            sql_compress: false,
            enabled: true,
        });
        cfg.connections.push(DbmsConnectionConfig {
            id: "conn-secret-99".to_string(),
            name: "AcmeProdSqlServer".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "198.51.100.10".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: false,
            username: Some("acme_svc".to_string()),
            password_env: Some("DB2WORM_MISSING_ACME_PW".to_string()),
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.jobs.push(BackupJobConfig {
            id: "job-secret-99".to_string(),
            name: "AcmeNightlyJob".to_string(),
            connection_id: "conn-secret-99".to_string(),
            selected_databases: vec!["JobSelectedSecretDb".to_string()],
            ..Default::default()
        });
        cfg.restore_tasks.push(RestoreMirrorTaskConfig {
            id: "rt-secret-99".to_string(),
            name: "AcmeHotspareTask".to_string(),
            enabled: true,
            source_database: "JobSelectedSecretDb".to_string(),
            target_connection_id: "conn-secret-99".to_string(),
            target_database_name: Some("JobSelectedSecretDb_Standby".to_string()),
            ..Default::default()
        });
        cfg.save(&cfg_path).unwrap();

        // Populate 520 active backups (> DEFAULT_MAX_BACKUPS_LISTED=500) inside the window to verify
        // exact SQL totals are NEVER truncated by the 500-row entries listing cap!
        let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let now_ts = Utc::now();
        let mut many_manifests = Vec::with_capacity(520);
        for idx in 0..520u64 {
            let id = BackupId::new();
            let ts = now_ts - chrono::Duration::minutes(i64::try_from(idx + 1).unwrap_or(1));
            let kind = if idx == 0 {
                BackupKind::Full
            } else if idx <= 4 {
                BackupKind::Diff
            } else {
                BackupKind::Log
            };
            many_manifests.push(BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: id,
                engine: DatabaseEngine::MsSql,
                database_name: "GmbH_ÜbungDB".to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: ts,
                created_at_epoch: ts.timestamp(),
                archive_file_name: format!("GmbH_ÜbungDB_{}_{id}.7z", kind.as_str()),
                archive_size_bytes: 200,
                archive_sha256: "b".repeat(64),
                original_file_name: "GmbH_ÜbungDB.trn".to_string(),
                original_size_bytes: 1_000,
                encrypted: true,
                header_encrypted: true,
                compression_level: 1,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: None,
                pg_globals_status: None,
                tool_version: "1.0.0-rc.17".to_string(),
                source_id: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            });
        }
        let batch_items: Vec<(&str, &str, &BackupManifest)> = many_manifests
            .iter()
            .map(|m| ("primary-nas", m.archive_file_name.as_str(), m))
            .collect();
        cat.record_backups_batch(&batch_items).unwrap();
        drop(cat);

        // Populate standby_state.json + compression_benchmarks.json
        let mut sb = StandbyStateStore::default();
        let mut entry = crate::standby::StandbyDbState::empty(
            "rt-mirror-1",
            "GmbH_ÜbungDB",
            "GmbH_ÜbungDB",
            "GmbH_ÜbungDB_Hotspare",
            DatabaseEngine::MsSql,
        );
        entry.last_error =
            Some("Failed connecting to minio.internal-corp.local for GmbH_ÜbungDB".to_string());
        sb.upsert(entry);
        sb.save(&data_dir).unwrap();

        let bench = crate::benchmark::CompressionBenchmarkRecord {
            id: OperationId::new(),
            created_at_utc: Utc::now(),
            server_name: "INTERNAL-BENCH-SRV".to_string(),
            os: "windows".to_string(),
            cpu_count: 8,
            job_id: Some("job-1".to_string()),
            job_name: Some("Nightly".to_string()),
            seven_zip_version: "26.06".to_string(),
            seven_zip_sha256_prefix: "abcdef012345".to_string(),
            sample_source: crate::benchmark::BenchmarkSampleSource::SyntheticDbPages,
            sample_size_bytes: 16 * 1024 * 1024,
            projected_db_gb: 120,
            threads: 2,
            priority: crate::jobs::CompressionPriority::BelowNormal,
            encrypted: true,
            results: Vec::new(),
            recommendation: crate::benchmark::BenchmarkRecommendation {
                format: crate::jobs::ArchiveFormat::SevenZip,
                level: 1,
                reason_en: "Fastest".to_string(),
                reason_de: "Schnellste".to_string(),
            },
            fastest: None,
            upload_speed: None,
            chosen: Some(crate::benchmark::ChosenBenchmarkSetting {
                format: crate::jobs::ArchiveFormat::SevenZip,
                level: 1,
                lzlab_profile: None,
                lzlab_codec: None,
                parity_k: None,
                job_id: Some("job-1".to_string()),
                job_name: Some("Nightly".to_string()),
                chosen_at_utc: Utc::now(),
            }),
            lzlab_version: None,
            lzlab_sha256_prefix: None,
            lzlab_simd_path: None,
            matrix: None,
            real_backup: None,
        };
        CompressionBenchmarkStore::save(&data_dir, &[bench]).unwrap();

        // Simulate a live job snapshot with a failure containing raw host & DB name
        let coord = crate::JobCoordinator::new();
        let op = OperationId::new();
        let cancel = crate::JobCancelHandle::new();
        let handle = coord.make_progress_handle(op, cancel);
        handle.set_phase(
            "uploading",
            Some("GmbH_ÜbungDB -> minio.internal-corp.local".to_string()),
        );
        let live_snap = LiveJobsSnapshot {
            jobs: vec![
                BackgroundJobStatus {
                    operation_id: op,
                    action: crate::ScheduledAction::FullCopyOnly,
                    state: "failed".to_string(),
                    started_at_utc: Utc::now(),
                    finished_at_utc: Some(Utc::now()),
                    summary: Some(crate::ActionRunSummary {
                        operation_id: op,
                        action: crate::ScheduledAction::FullCopyOnly,
                        succeeded_dbs: Vec::new(),
                        failed_dbs: vec![(
                            "GmbH_ÜbungDB".to_string(),
                            "timeout reaching minio.internal-corp.local".to_string(),
                        )],
                        preflight_warnings: Vec::new(),
                        alert_decision: "send_new_alert".to_string(),
                        dead_man_pinged: false,
                    }),
                    job_id: Some("job-1".to_string()),
                    job_name: Some("Primary".to_string()),
                    phase: Some("uploading".to_string()),
                    phase_detail: Some("GmbH_ÜbungDB -> minio.internal-corp.local".to_string()),
                    current_db: Some("GmbH_ÜbungDB".to_string()),
                    completed_dbs_count: 0,
                    total_dbs_count: 1,
                    active_pid: None,
                    staging_bytes_written: Some(4096),
                    staging_file_count: Some(1),
                    staging_last_modified_utc: None,
                    active_staging_dir: None,
                    cancellable: false,
                    base_cancellable: false,
                    protected_reason: None,
                    cancel_requested: false,
                    updated_at_utc: Some(Utc::now()),
                    transfer: None,
                    kind: None,
                    is_quiet_sync: false,
                    db_progress: None,
                    network_path: None,
                    network_relayed: false,
                    transport_detail: None,
                    has_run_profile: false,
                    recorder: None,
                },
                // Live first-ever backup of a brand-new `AllNonSystem` database (absent from config & catalog)
                BackgroundJobStatus {
                    operation_id: OperationId::new(),
                    action: crate::ScheduledAction::FullRegular,
                    state: "running".to_string(),
                    started_at_utc: Utc::now(),
                    finished_at_utc: None,
                    summary: None,
                    job_id: Some("job-all-nonsys".to_string()),
                    job_name: Some("AllNonSystemDiscoveryJob".to_string()),
                    phase: Some("uploading".to_string()),
                    phase_detail: Some(
                        "BrandNewAllNonSystemDb_FULL_20261220T100000Z_01MA6NWRZ6BRS9HT10XQA3EY67.7z"
                            .to_string(),
                    ),
                    current_db: Some("BrandNewAllNonSystemDb".to_string()),
                    completed_dbs_count: 0,
                    total_dbs_count: 2,
                    active_pid: None,
                    staging_bytes_written: Some(8192),
                    staging_file_count: Some(1),
                    staging_last_modified_utc: None,
                    active_staging_dir: None,
                    cancellable: false,
                    base_cancellable: false,
                    protected_reason: None,
                    cancel_requested: false,
                    updated_at_utc: Some(Utc::now()),
                    transfer: None,
                    kind: None,
                    is_quiet_sync: false,
                    db_progress: None,
                    network_path: None,
                    network_relayed: false,
                    transport_detail: None,
                    has_run_profile: false,
                    recorder: None,
                },
                // Live short (3-char) newly discovered database embedded in archive filename
                BackgroundJobStatus {
                    operation_id: OperationId::new(),
                    action: crate::ScheduledAction::Log,
                    state: "running".to_string(),
                    started_at_utc: Utc::now(),
                    finished_at_utc: None,
                    summary: None,
                    job_id: Some("job-all-nonsys".to_string()),
                    job_name: Some("AllNonSystemDiscoveryJob".to_string()),
                    phase: Some("uploading".to_string()),
                    phase_detail: Some(
                        "CRM_LOG_20261220T101000Z_01MA6NWRZ6BRS9HT10XQA3EY67.7z".to_string(),
                    ),
                    current_db: Some("CRM".to_string()),
                    completed_dbs_count: 1,
                    total_dbs_count: 2,
                    active_pid: None,
                    staging_bytes_written: Some(2048),
                    staging_file_count: Some(1),
                    staging_last_modified_utc: None,
                    active_staging_dir: None,
                    cancellable: false,
                    base_cancellable: false,
                    protected_reason: None,
                    cancel_requested: false,
                    updated_at_utc: Some(Utc::now()),
                    transfer: None,
                    kind: None,
                    is_quiet_sync: false,
                    db_progress: None,
                    network_path: None,
                    network_relayed: false,
                    transport_detail: None,
                    has_run_profile: false,
                    recorder: None,
                },
            ],
            running_count: 2,
            queued_count: 0,
        };

        let opts = SupportBundleOptions {
            window_days: 99, // clamped to 30
            include_doctor: true,
            doctor_timeout: Duration::from_secs(10),
            ..Default::default()
        };
        let mut bundle = generate_support_bundle(&cfg, &cfg_path, Some(live_snap), &opts).await;
        assert_eq!(bundle.window_days, MAX_SUPPORT_WINDOW_DAYS);
        assert!(bundle.doctor.is_some());
        let doc = bundle.doctor.as_ref().unwrap();
        assert!(
            doc.checks.iter().any(|c| c.name.starts_with("db:DB_")),
            "doctor check names must pseudonymize legacy DB names: {:?}",
            doc.checks.iter().map(|c| &c.name).collect::<Vec<_>>()
        );
        assert!(doc.checks.iter().any(|c| c.name.starts_with("conn:CONN_")));
        assert!(doc.checks.iter().any(|c| c.name.starts_with("job:JOB_")));
        assert!(
            doc.checks
                .iter()
                .any(|c| c.name.starts_with("restore_task:TASK_"))
        );

        assert_eq!(bundle.backups_window.total_in_window, 520);
        assert_eq!(bundle.backups_window.full_count, 1);
        assert_eq!(bundle.backups_window.diff_count, 4);
        assert_eq!(bundle.backups_window.log_count, 515);
        assert_eq!(bundle.backups_window.total_original_bytes, 520_000);
        assert_eq!(bundle.backups_window.total_archive_bytes, 104_000);
        assert_eq!(bundle.backups_window.avg_compression_ratio_pct, Some(20.0));
        assert_eq!(
            bundle.backups_window.entries.len(),
            DEFAULT_MAX_BACKUPS_LISTED
        );
        assert!(bundle.backups_window.truncated);

        assert_eq!(bundle.config.storage.backend_kind, "s3");
        assert_eq!(bundle.config.storage.smb_transport_encryption, "required");
        assert!(bundle.config.storage.smb_adaptive_large_mtu);
        assert_eq!(bundle.config.storage.smb_parallel_streams, 2);
        assert_eq!(bundle.config.storage.remote_verify_mode, "full_sha256");
        assert_eq!(
            bundle.config.storage.upload_outage_tolerance_secs,
            db2worm_storage::DEFAULT_OUTAGE_TOLERANCE_SECS
        );
        assert!(!bundle.config.storage.override_stuck_part_breaker);
        assert!(bundle.config.notify.telegram_configured);
        assert!(bundle.config.notify.smtp_configured);
        assert!(bundle.config.lzlab.in_use);
        assert!(bundle.config.lzlab.binary_configured);
        assert!(bundle.config.lzlab.sha256_pinned);
        assert_eq!(
            bundle.config.lzlab.cached_selftest_version.as_deref(),
            Some("0.7.2")
        );
        assert_eq!(
            bundle.config.lzlab.cached_selftest_simd.as_deref(),
            Some("classifier=avx2, parity=avx2")
        );
        assert_eq!(bundle.standby_state.len(), 1);
        assert_eq!(bundle.compression_benchmarks.len(), 1);
        assert_eq!(bundle.live_jobs.len(), 3);
        assert!(
            bundle
                .secret_inventory
                .iter()
                .any(|s| s.key_name == "DB2WORM_S3_ACCESS_KEY")
        );

        let json = bundle
            .to_bounded_pretty_json(MAX_SUPPORT_BUNDLE_JSON_BYTES)
            .unwrap();
        for forbidden in [
            "minio.internal-corp.local",
            "corp-worm-bucket",
            "tg-proxy.internal-corp.local",
            "smtp.internal-corp.local",
            "mailer@internal-corp.local",
            "dba@internal-corp.local",
            "GmbH_ÜbungDB",
            "-10011223344",
            "LegacySecretBillingDb",
            "JobSelectedSecretDb",
            "JobSelectedSecretDb_Standby",
            "BrandNewAllNonSystemDb",
            "CRM_LOG",
            "job-all-nonsys",
            "AllNonSystemDiscoveryJob",
            "conn-secret-99",
            "AcmeProdSqlServer",
            "job-secret-99",
            "AcmeNightlyJob",
            "rt-secret-99",
            "AcmeHotspareTask",
            "198.51.100.9",
            "198.51.100.10",
            "secret-corp-lzlab",
        ] {
            assert!(
                !json.contains(forbidden),
                "bundle leaked sensitive S3/standby/doctor/Unicode value '{forbidden}'"
            );
        }

        // Verify parse_journald_lines, watcher_status redaction, and config_validation_error capture
        assert_eq!(parse_journald_lines(b"\n", 10), None);
        assert_eq!(
            parse_journald_lines(b"line1\n\nline2\nline3\n", 2),
            Some(vec!["line1".to_string(), "line2".to_string()])
        );
        let dir2 = tempdir().unwrap();
        let data2 = dir2.path().join("data");
        std::fs::create_dir_all(&data2).unwrap();
        let mut invalid_cfg = DaemonConfig {
            data_dir: data2.clone(),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        invalid_cfg.storage.local_path = Some(dir2.path().join("nas"));
        invalid_cfg.storage.smb_unc = None;
        invalid_cfg.schedule.full_hour_utc = 99;
        std::fs::write(
            data2.join(crate::status::WATCHER_STATUS_FILENAME),
            serde_json::json!({
                "checked_at_utc": Utc::now(),
                "manifests_total": 5,
                "manifests_verified_now": 1,
                "worm_readonly_archives": 5,
                "worm_immutable_archives": 5,
                "orphaned_archives": 0,
                "degraded_sidecars": 1,
                "total_used_bytes": 2048,
                "problems": ["Missing parity on 100.64.55.88 for CorpSecretDb"],
                "healthy": false,
                "alert_decision": "send_new_alert"
            })
            .to_string(),
        )
        .unwrap();
        let inv_bundle = generate_support_bundle(
            &invalid_cfg,
            &dir2.path().join("db2worm.toml"),
            None,
            &SupportBundleOptions {
                include_doctor: false,
                ..Default::default()
            },
        )
        .await;
        assert!(
            inv_bundle.config_validation_error.is_some(),
            "invalid config must populate config_validation_error in support bundle"
        );
        let ws = inv_bundle
            .watcher_status
            .expect("watcher_status must be captured in support bundle");
        assert!(!ws.healthy);
        assert_eq!(ws.degraded_sidecars, 1);
        assert!(
            !ws.problems[0].contains("100.64.55.88") && !ws.problems[0].contains("CorpSecretDb"),
            "watcher problem Tailscale IP and unknown DB must not leak: {}",
            ws.problems[0]
        );
    }

    #[tokio::test]
    async fn support_bundle_pseudonymizes_remote_catalog_source_id_components() {
        let mut r = SupportRedactor::new();
        assert_eq!(r.alias_source_id("   "), "");
        let structured = r.alias_source_id("mssql:customer-sql-prod:1433:FinanceInstance:ERP");
        assert_eq!(structured, "mssql:HOST_1:1433:INST_1:DB_1");
        let ipv6_sid = r.alias_source_id("postgres:[2001:db8::5]:5432:-:BillingDb");
        assert_eq!(ipv6_sid, "postgres:IPV6_1:5432:-:DB_2");
        let opaque_sid = r.alias_source_id("custom-legacy-cluster/erp");
        assert_eq!(opaque_sid, "SOURCE_1");

        // Verify allowlist watcher problem sanitizer covers every audit category without leaking identifiers
        let watcher_cases = [
            "Database 'UnknownCustDb (mssql:cust-db01:1433:PayrollInst:UnknownCustDb)': no backup manifests found on NAS",
            "Database 'UnknownCustDb (mssql:cust-db01:1433:PayrollInst:UnknownCustDb)': latest FULL backup is too old (last: 2026-12-01T00:00:00Z, max 24h)",
            "Database 'UnknownCustDb': no FULL backup found on NAS",
            "Database 'postgres:pg-cust:5432:-:PgSecretDb': latest DIFF backup is too old (last: 2026-12-01T00:00:00Z, max 60 min)",
            "Database 'UnknownCustDb': no DIFF backup found on NAS",
            "Database 'UnknownCustDb': latest LOG backup is too old (last: 2026-12-01T00:00:00Z, max 30 min)",
            "Database 'UnknownCustDb': no LOG backup found on NAS",
            "Database 'UnknownCustDb': recoverable chain stops at 2026-12-01T00:00:00Z, exceeding max FULL age (24h)",
            "Database 'UnknownCustDb': recoverable chain stops at 2026-12-01T00:00:00Z, exceeding max LOG age (30 min)",
            "Database 'UnknownCustDb': broken restore chain: missing LSN for SecretFile.7z",
            "Database 'UnknownCustDb': unexpected custom failure mentioning SecretHost",
            "Stuck partial upload found on NAS (> 24h old): UnknownCustDb_FULL.7z.part",
            "Orphaned archive without manifest (> 30 min old): UnknownCustDb/UnknownCustDb_FULL.7z",
            "No backup manifests found under backup root (empty mount or wrong subdirectory)",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': recovery sidecar 'UnknownCustDb_FULL.7z.lzf' is NOT WORM-locked after 15 min grace period",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': recovery sidecar 'UnknownCustDb_FULL.7z.lzf' size mismatch (expected 10 B, got 5 B)",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': recovery sidecar 'UnknownCustDb_FULL.7z.lzf' SHA-256 mismatch",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': recovery sidecar 'UnknownCustDb_FULL.7z.lzf' is missing on NAS",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': failed to read recovery sidecar 'UnknownCustDb_FULL.7z.lzf': permission denied",
            "Archive 'UnknownCustDb_FULL.7z' is NOT WORM-locked after 15 min grace period",
            "Missing backup archive for manifest 'UnknownCustDb/m.json': UnknownCustDb_FULL.7z",
            "Invalid manifest 'UnknownCustDb/m.json': syntax error",
            "Backup server (mssql:cust-db01:1433:PayrollInst) free space critically low: 1 GB free (min 50 GB)",
            "NAS backup quota nearly full: 95% used (950 GB of 1000 GB)",
            "S3 backup quota nearly full: 96% used (960 GB of 1000 GB)",
            "Database 'UnknownCustDb': PostgreSQL PITR chain stops at 2026-12-01T00:00:00Z, exceeding max FULL age (24h). Next step: Trigger a fresh backup",
            "Database 'UnknownCustDb': PostgreSQL PITR commit coverage stops at 2026-12-01T00:00:00Z, exceeding max LOG age (30 min). Next step: Verify archive_command",
            "Database 'UnknownCustDb': broken PostgreSQL PITR WAL chain: missing segment 000000010000000000000004 (SecretFile)",
            "Manifest 'UnknownCustDb/m.manifest.json' is NOT S3 Object Lock COMPLIANCE-protected (level=Standard) after 15 min grace period",
            "Archive 'UnknownCustDb_FULL.7z' is NOT S3 Object Lock COMPLIANCE-protected (level=Standard) after 15 min grace period",
            "Manifest 'UnknownCustDb/m.manifest.json' S3 Object Lock retain-until (2026-12-20T00:00:00Z) is earlier than manifest expectation (2027-01-20T00:00:00Z)",
            "Archive 'UnknownCustDb_FULL.7z' S3 Object Lock retain-until (2026-12-20T00:00:00Z) is earlier than manifest expectation (2027-01-20T00:00:00Z)",
            "Manifest 'UnknownCustDb/m.manifest.json' disappeared during S3 Object Lock check",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': recovery sidecar 'UnknownCustDb_FULL.7z.lzf' is NOT S3 Object Lock COMPLIANCE-protected (level=Standard) after 15 min grace period",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': recovery sidecar 'UnknownCustDb_FULL.7z.lzf' S3 Object Lock retain-until (2026-12-20T00:00:00Z) is earlier than manifest expectation (2027-01-20T00:00:00Z)",
            "Degraded parity protection for 'UnknownCustDb_FULL.7z': recovery sidecar 'UnknownCustDb_FULL.7z.lzf' disappeared on S3",
            "Failed to read 'UnknownCustDb_FULL.7z' for checksum verification: IO error",
            "Completely unrecognized watcher alert mentioning SecretHost and UnknownCustDb",
        ];
        for raw in watcher_cases {
            let clean = r.summarize_watcher_problem(raw);
            for marker in [
                "UnknownCustDb",
                "cust-db01",
                "PayrollInst",
                "pg-cust",
                "PgSecretDb",
                "SecretFile",
                "SecretHost",
            ] {
                assert!(
                    !clean.contains(marker),
                    "watcher problem leaked unexpected identifier: raw='{raw}' -> clean='{clean}'"
                );
            }
        }
        // Assert S3 lock & PG PITR cases are classified specifically (never misclassified as invalid manifest or unclassified).
        assert_eq!(
            r.summarize_watcher_problem(
                "Manifest 'SecretDb/m.manifest.json' is NOT S3 Object Lock COMPLIANCE-protected (level=Standard) after 15 min grace period"
            ),
            "Backup manifest not S3 Object Lock COMPLIANCE-protected after grace period"
        );
        assert_eq!(
            r.summarize_watcher_problem(
                "Archive 'SecretDb_FULL.7z' S3 Object Lock retain-until (2026-12-20T00:00:00Z) is earlier than manifest expectation (2027-01-20T00:00:00Z)"
            ),
            "Backup archive S3 Object Lock retain-until earlier than expected"
        );
        assert_eq!(
            r.summarize_watcher_problem(
                "The contents of some archives or recovery sidecars have not been checked for more than 72 h"
            ),
            "Checksum checks of some archives are overdue"
        );
        assert_eq!(
            r.summarize_watcher_problem("S3 backup quota nearly full: 96% used"),
            "S3 backup quota nearly full"
        );
        assert!(
            r.summarize_watcher_problem(
                "Database 'PgCluster': broken PostgreSQL PITR WAL chain: missing segment 0004"
            )
            .ends_with("': broken PostgreSQL PITR WAL chain")
        );

        let mut cfg_ca = DaemonConfig::default();
        cfg_ca.storage.s3_ca_cert_path = Some(PathBuf::from("/etc/corp-secret-pki/s3-root.pem"));
        let mut r_ca = SupportRedactor::new();
        r_ca.seed_from_config(&cfg_ca);
        let redacted_ca_log = r_ca.redact_text(
            "TLS failed loading custom CA /etc/corp-secret-pki/s3-root.pem for S3 endpoint",
        );
        assert!(!redacted_ca_log.contains("corp-secret-pki"));
        assert!(!redacted_ca_log.contains("s3-root.pem"));
        let cfg_sum = build_redacted_config(&cfg_ca, &mut r_ca);
        assert!(cfg_sum.storage.s3_ca_cert_configured);

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let now = Utc::now();
        let remote_manifest = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "RemoteErpDb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now - chrono::Duration::hours(1),
            created_at_epoch: (now - chrono::Duration::hours(1)).timestamp(),
            archive_file_name: "RemoteErpDb_FULL.7z".to_string(),
            archive_size_bytes: 512,
            archive_sha256: "a".repeat(64),
            original_file_name: "RemoteErpDb.bak".to_string(),
            original_size_bytes: 2048,
            encrypted: true,
            header_encrypted: true,
            compression_level: 1,
            server_free_bytes: 100_000,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            pg_globals_status: None,
            source_id: Some("mssql:customer-sql-prod:1433:FinanceInstance:RemoteErpDb".to_string()),
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        cat.record_backup(
            "primary-nas",
            "DB2WORM/RemoteErpDb_FULL.7z",
            &remote_manifest,
        )
        .unwrap();
        cat.record_audit_event(&AuditEvent::success(
            OperationId::new(),
            "standby.sync",
            "Synced RemoteErpDb from customer-sql-prod (FinanceInstance)",
        ))
        .unwrap();
        drop(cat);
        // Also seed a watcher_status.json referencing a watcher-only customer DB absent from config & catalog!
        std::fs::write(
            data_dir.join(crate::status::WATCHER_STATUS_FILENAME),
            serde_json::json!({
                "checked_at_utc": now,
                "manifests_total": 3,
                "manifests_verified_now": 1,
                "worm_readonly_archives": 3,
                "worm_immutable_archives": 3,
                "orphaned_archives": 0,
                "degraded_sidecars": 0,
                "total_used_bytes": 4096,
                "problems": [
                    "Database 'WatcherOnlyERP (mssql:watcher-only-host:1433:WatcherOnlyInst:WatcherOnlyERP)': latest FULL backup is too old (last: 2026-12-01T00:00:00Z, max 24h)"
                ],
                "healthy": false,
                "alert_decision": "send_new_alert"
            })
            .to_string(),
        )
        .unwrap();

        let mut bundle = generate_support_bundle(
            &cfg,
            &dir.path().join("db2worm.toml"),
            None,
            &SupportBundleOptions {
                include_doctor: false,
                ..Default::default()
            },
        )
        .await;
        let json = bundle
            .to_bounded_pretty_json(MAX_SUPPORT_BUNDLE_JSON_BYTES)
            .unwrap();
        for forbidden in [
            "customer-sql-prod",
            "FinanceInstance",
            "RemoteErpDb",
            "WatcherOnlyERP",
            "watcher-only-host",
            "WatcherOnlyInst",
        ] {
            assert!(
                !json.contains(forbidden),
                "support bundle leaked remote/watcher identifier '{forbidden}': {json}"
            );
        }
        let st = bundle.status.as_ref().expect("status present");
        assert_eq!(st.databases.len(), 1);
        let row = &st.databases[0];
        let sid = row.source_id.as_deref().expect("aliased source_id present");
        assert!(
            sid.starts_with("mssql:HOST_")
                && sid.contains(":1433:INST_")
                && sid.ends_with(&format!(":{}", row.database_alias)),
            "unexpected pseudonymized source_id '{sid}' (db alias '{}')",
            row.database_alias
        );
        let ws = bundle
            .watcher_status
            .as_ref()
            .expect("watcher status present");
        assert!(
            ws.problems[0].starts_with("Database 'DB_")
                && ws.problems[0].contains("(mssql:HOST_")
                && ws.problems[0].contains(":1433:INST_")
                && ws.problems[0].ends_with("': latest FULL backup is too old"),
            "unexpected sanitized watcher problem: {}",
            ws.problems[0]
        );
    }

    #[tokio::test]
    async fn bundle_replaces_the_tailscale_name_of_the_storage() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        crate::pipeline::save_observed_tailscale_link_state(
            dir.path(),
            &crate::pipeline::ObservedTailscaleLinkState {
                checked_at_utc: Utc::now(),
                target_ip: "100.64.0.10".to_string(),
                target_peer_hostname: Some("SecretVaultNas".to_string()),
                link_mode_label: "DERP Relay (fra)".to_string(),
                is_direct: false,
                is_relayed: true,
                derp_region: Some("fra".to_string()),
                direct_endpoint: None,
                require_direct_link: false,
            },
        );
        CatalogStore::open(&dir.path().join("catalog.db"))
            .unwrap()
            .record_audit_event(&db2worm_core::AuditEvent::success(
                OperationId::new(),
                "network_gate.warning",
                "Tailscale target peer 'SecretVaultNas' (100.64.0.10) is relayed",
            ))
            .unwrap();
        let bundle = generate_support_bundle(
            &cfg,
            &dir.path().join("db2worm.toml"),
            None,
            &SupportBundleOptions::default(),
        )
        .await;
        let bundle = serde_json::to_string(&bundle).unwrap();
        assert!(bundle.contains("Tailscale target peer 'HOST_"), "{bundle}");
        assert!(!bundle.to_lowercase().contains("secretvaultnas"));
    }
}
