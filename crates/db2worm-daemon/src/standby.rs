use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Timelike, Utc};
use db2worm_archiver::{LzLabArchiver, SevenZipArchiver};
use db2worm_catalog::{CatalogStore, RestoreTestRecord};
use db2worm_core::{
    AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MsSqlLogicalFile,
    OperationId, PgGlobalsStatus, SecretString, available_space_bytes, sanitize_identifier,
};
use db2worm_db_mssql::{
    BackupHeaderInfo, CheckDbReport, MsSqlDbFileAllocation, MsSqlStepRecovery, MsSqlVolumeInfo,
    RestorePlan, TargetDbState, build_mssql_restore_step_sql_with_checksum,
    build_relocate_dest_path, quote_ident, quote_literal,
};
use db2worm_db_postgres::PgTargetDbOwnership;
use db2worm_restore::{
    MsSqlRecoveryClause, MsSqlRestoreScriptOptions, RestoreError, RestorePhaseCallback,
    RestorePidCallback, RestoreStageHooks, RestoreWarningCallback,
    build_mssql_best_reachable_from_manifests, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script_with_options,
    reconstruct_all_timelines_with_diagnostics, select_latest_postgres_manifest,
    stage_and_decrypt_chain_with_hooks, stage_and_decrypt_postgres_dump_with_hooks,
};
use db2worm_storage::{StorageBackend, TransferProgressCallback, normalize_rel_path};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::{info, warn};

use crate::config::DaemonConfig;
use crate::jobs::{DbmsConnectionConfig, RestoreMirrorMode, RestoreMirrorTaskConfig};

/// Host-level admin opt-in environment variable specifying the confined directory for OS scripts (#93).
pub const SCRIPTS_DIR_ENV: &str = "DB2WORM_SCRIPTS_DIR";

/// Maximum captured stdout/stderr bytes per custom OS script invocation (#93).
const MAX_SCRIPT_OUTPUT_BYTES: u64 = 64 * 1024;

/// Cooldown in hours before retrying a failed isolated `DBCC CHECKDB` / PG check on the same FULL backup (#113).
const FAILED_CHECKDB_COOLDOWN_HOURS: i64 = 6;

/// Deterministic 32-bit FNV-1a hash for bounded disambiguation suffixes.
fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in input.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Builds a bounded, collision-resistant isolated verification database name guaranteed to:
/// - Stay strictly within PostgreSQL `NAMEDATALEN - 1` (63 bytes) or MS SQL `sysname` (128 chars),
/// - Preserve the requested `suffix` (e.g., `_RestoreTest` or `_DB2WORM_Check`),
/// - Never equal `base_db` (preventing PG 63-byte identifier truncation from dropping the live DB, #114).
#[must_use]
pub fn build_safe_verification_db_name(
    base_db: &str,
    engine: DatabaseEngine,
    suffix: &str,
) -> String {
    let max_len = match engine {
        DatabaseEngine::PostgreSql => 63usize,
        DatabaseEngine::MsSql => 128usize,
    };
    let clean_suffix: String = suffix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let effective_suffix = if clean_suffix.is_empty() {
        "_RestoreTest".to_string()
    } else {
        clean_suffix
    };
    let clean_base: String = match engine {
        DatabaseEngine::PostgreSql => {
            let mut s: String = base_db
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            while s.starts_with('-') {
                s.remove(0);
            }
            if s.is_empty() { "db".to_string() } else { s }
        }
        DatabaseEngine::MsSql => {
            let s = sanitize_identifier(base_db);
            if s.is_empty() { "db".to_string() } else { s }
        }
    };
    let direct = format!("{clean_base}{effective_suffix}");
    if direct.len() <= max_len && !direct.eq_ignore_ascii_case(base_db.trim()) {
        return direct;
    }
    let hash_hex = format!("{:08x}", fnv1a_32(base_db));
    let overhead = 1 + hash_hex.len() + effective_suffix.len();
    let max_prefix = max_len.saturating_sub(overhead);
    let prefix: String = clean_base.chars().take(max_prefix).collect();
    let mut candidate = if prefix.is_empty() {
        format!("db_{hash_hex}{effective_suffix}")
    } else {
        format!("{prefix}_{hash_hex}{effective_suffix}")
    };
    if candidate.len() > max_len {
        candidate.truncate(max_len);
    }
    if candidate.eq_ignore_ascii_case(base_db.trim()) {
        let alt_hash = format!("{:08x}", fnv1a_32(&format!("{base_db}#verify")));
        let alt_prefix: String = clean_base
            .chars()
            .take(max_len.saturating_sub(1 + alt_hash.len() + effective_suffix.len()))
            .collect();
        candidate = format!("{alt_prefix}_{alt_hash}{effective_suffix}");
    }
    candidate
}

/// Computes deterministic, collision-free standby target DB names (#113):
/// - Wildcard `*` tasks ALWAYS treat `custom_target` as a prefix (`{prefix}_{source_db}`) so adding or
///   removing a second database never flips existing target names.
/// - Same-named databases from distinct servers (`source_key`) automatically get a deterministic hash
///   suffix so Server B never overwrites Server A's standby database.
fn clamp_target_with_suffix(base: &str, suffix: &str, engine: DatabaseEngine) -> String {
    match engine {
        DatabaseEngine::PostgreSql => {
            // PostgreSQL NAMEDATALEN - 1 = 63 UTF-8 bytes; trim base on char boundary so suffix stays intact (#65).
            const PG_MAX_BYTES: usize = 63;
            let budget = PG_MAX_BYTES.saturating_sub(suffix.len());
            let mut end = 0usize;
            for (idx, ch) in base.char_indices() {
                if idx + ch.len_utf8() > budget {
                    break;
                }
                end = idx + ch.len_utf8();
            }
            format!("{}{suffix}", &base[..end])
        }
        DatabaseEngine::MsSql => {
            const MSSQL_MAX_CHARS: usize = 128;
            let budget = MSSQL_MAX_CHARS.saturating_sub(suffix.chars().count());
            let trimmed: String = base.chars().take(budget).collect();
            format!("{trimmed}{suffix}")
        }
    }
}

fn disambiguate_standby_targets(
    engine: DatabaseEngine,
    wildcard: bool,
    custom_target: Option<&str>,
    items: &[(String, String)],
) -> Vec<String> {
    let raw_targets: Vec<String> = items
        .iter()
        .map(|(_, source_db)| match (wildcard, custom_target) {
            (false, Some(t)) => t.to_string(),
            (true, Some(prefix)) => format!("{prefix}_{source_db}"),
            (_, None) => source_db.clone(),
        })
        .collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for t in &raw_targets {
        *counts
            .entry(db2worm_core::db_name_key(engine, t))
            .or_insert(0) += 1;
    }
    raw_targets
        .into_iter()
        .enumerate()
        .map(|(idx, t)| {
            if counts
                .get(&db2worm_core::db_name_key(engine, &t))
                .copied()
                .unwrap_or(0)
                > 1
            {
                let canon_key = db2worm_core::source_id_key(engine, &items[idx].0);
                let hash = fnv1a_32(&canon_key) & 0x00ff_ffff;
                let suffix = format!("_{hash:06x}");
                clamp_target_with_suffix(&t, &suffix, engine)
            } else {
                t
            }
        })
        .collect()
}

/// Live host health summary powering the Server Overview & Health Check card.
#[derive(Debug, Clone, Serialize)]
pub struct HostHealthSnapshot {
    pub server_name: String,
    pub os_label: String,
    pub version: String,
    pub timezone: String,
    pub local_ip: String,
    pub data_dir_free_gb: u64,
    pub min_free_disk_gb: u64,
    pub disk_healthy: bool,
    pub connections_total: usize,
    pub connections_enabled: usize,
    pub jobs_total: usize,
    pub jobs_enabled: usize,
    pub restore_tasks_total: usize,
    pub healthy: bool,
    pub warnings: Vec<String>,
}

/// Detects the primary outbound IPv4 address via OS routing table lookup (sends zero packets).
/// Probes public and RFC 1918 / RFC 5737 routes so air-gapped `OfflineLan` hosts still detect their LAN IP (#104).
#[must_use]
pub fn detect_local_ip() -> String {
    for probe in [
        "8.8.8.8:80",
        "192.0.2.1:80",
        "10.255.255.1:80",
        "192.168.0.1:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(probe).is_ok()
            && let Ok(addr) = sock.local_addr()
            && !addr.ip().is_loopback()
            && !addr.ip().is_unspecified()
        {
            return addr.ip().to_string();
        }
    }
    "127.0.0.1".to_string()
}

/// Collects live host identity, disk headroom, DBMS connection counts, and health warnings.
#[must_use]
pub fn collect_host_health_snapshot(cfg: &DaemonConfig) -> HostHealthSnapshot {
    let free_bytes = available_space_bytes(&cfg.data_dir).unwrap_or(0);
    let data_dir_free_gb = free_bytes / GIB;
    let min_free = cfg.server.min_free_disk_gb;
    let disk_healthy = !cfg.server.health_check_enabled || data_dir_free_gb >= min_free;
    let mut warnings = Vec::new();
    if !disk_healthy {
        warnings.push(format!(
            "Local drive free space ({data_dir_free_gb} GB) is below threshold ({min_free} GB)."
        ));
    }
    let connections_total = cfg.connections.len();
    let connections_enabled = cfg.connections.iter().filter(|c| c.enabled).count();
    let jobs_total = cfg.jobs.len();
    let jobs_enabled = cfg.jobs.iter().filter(|j| j.enabled).count();
    if connections_total == 0 && cfg.databases.is_empty() {
        warnings.push("No DBMS connection or database target configured yet.".to_string());
    }
    HostHealthSnapshot {
        server_name: cfg.server.server_name.clone(),
        os_label: format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
        version: env!("CARGO_PKG_VERSION").to_string(),
        timezone: cfg.server.timezone.clone(),
        local_ip: detect_local_ip(),
        data_dir_free_gb,
        min_free_disk_gb: min_free,
        disk_healthy,
        connections_total,
        connections_enabled,
        jobs_total,
        jobs_enabled,
        restore_tasks_total: cfg.restore_tasks.len(),
        healthy: disk_healthy,
        warnings,
    }
}

/// Returns the daemon-level configured OS scripts root directory from `DB2WORM_SCRIPTS_DIR`, if set (#93).
#[must_use]
pub fn configured_scripts_dir() -> Option<PathBuf> {
    std::env::var(SCRIPTS_DIR_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Validates that `script_path` contains no shell metacharacters, is a non-symlink regular file,
/// and canonicalizes strictly inside `allowed_root` (#93).
pub fn validate_script_path_in_root(
    script_path: &str,
    allowed_root: &Path,
) -> Result<PathBuf, String> {
    let trimmed = script_path.trim();
    if trimmed.is_empty() {
        return Err("Custom script path is empty".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '&' | '|' | '<' | '>' | '^' | '%' | '!' | ';' | '"' | '\'' | '`' | '$'
            )
    }) {
        return Err(format!(
            "Custom script path '{trimmed}' contains forbidden shell metacharacters or control characters (#93)"
        ));
    }
    let canonical_root = std::fs::canonicalize(allowed_root).map_err(|e| {
        format!(
            "Configured scripts directory '{}' is not accessible: {e}",
            allowed_root.display()
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(format!(
            "Configured scripts directory '{}' is not a directory",
            allowed_root.display()
        ));
    }
    let raw_path = Path::new(trimmed);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        canonical_root.join(raw_path)
    };
    let sym_meta = std::fs::symlink_metadata(&candidate)
        .map_err(|_| format!("Custom script not found: '{trimmed}'"))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!(
            "Custom script '{}' must not be a symbolic link (#93)",
            candidate.display()
        ));
    }
    if !sym_meta.is_file() {
        return Err(format!(
            "Custom script '{}' must be a regular file (not a directory)",
            candidate.display()
        ));
    }
    let canonical_script = std::fs::canonicalize(&candidate).map_err(|e| {
        format!(
            "Failed to resolve custom script '{}': {e}",
            candidate.display()
        )
    })?;
    if !canonical_script.starts_with(&canonical_root) {
        return Err(format!(
            "Custom script '{}' escapes allowed scripts directory '{}' (#93)",
            canonical_script.display(),
            canonical_root.display()
        ));
    }
    Ok(canonical_script)
}

/// Returns `true` if an environment variable name holds secrets that MUST NOT be leaked to child scripts (#93, #118).
#[must_use]
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DB2WORM_")
        || upper.starts_with("AWS_")
        || upper.starts_with("AZURE_")
        || upper.starts_with("GCP_")
        || upper.starts_with("S3_")
        || upper.starts_with("SMB_")
        || upper.starts_with("SMTP_")
        || upper == "PGPASSWORD"
        || upper == "PGPASSFILE"
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("PASSPHRASE")
        || upper.ends_with("_PASS")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("CREDENTIAL")
        || upper.contains("AUTH")
        || upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("CERT_KEY")
        || upper.ends_with("_KEY")
}

/// Resolves an OS script path (`.ps1`, `.cmd`/`.bat`, `.sh`, or executable) into `(program, args)`
/// using pinned OS shell paths where available (#93).
#[must_use]
pub fn resolve_script_invocation(script_path: &str) -> (String, Vec<String>) {
    let trimmed = script_path.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".ps1") {
        let shell = if cfg!(windows) {
            std::env::var("SystemRoot")
                .map(|r| format!(r"{r}\System32\WindowsPowerShell\v1.0\powershell.exe"))
                .unwrap_or_else(|_| "powershell.exe".to_string())
        } else {
            "pwsh".to_string()
        };
        return (
            shell,
            vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                trimmed.to_string(),
            ],
        );
    }
    if lower.ends_with(".cmd") || lower.ends_with(".bat") {
        let cmd_exe = if cfg!(windows) {
            std::env::var("SystemRoot")
                .map(|r| format!(r"{r}\System32\cmd.exe"))
                .unwrap_or_else(|_| "cmd.exe".to_string())
        } else {
            "cmd".to_string()
        };
        return (
            cmd_exe,
            vec![
                "/D".to_string(),
                "/Q".to_string(),
                "/C".to_string(),
                "call".to_string(),
                trimmed.to_string(),
            ],
        );
    }
    if lower.ends_with(".sh") {
        let sh = if cfg!(unix) && Path::new("/bin/sh").is_file() {
            "/bin/sh".to_string()
        } else {
            "sh".to_string()
        };
        return (sh, vec![trimmed.to_string()]);
    }
    (trimmed.to_string(), Vec::new())
}

/// Executes an operator-configured OS script strictly inside `allowed_root` with secret-scrubbed
/// environment, bounded 64 KiB output capture, strict timeout, and `kill_on_drop` (#93).
pub async fn run_custom_os_script_in_dir(
    script_path: &str,
    allowed_root: &Path,
    timeout_secs: u64,
) -> Result<String, String> {
    let canonical = validate_script_path_in_root(script_path, allowed_root)?;
    let raw_canonical = canonical.to_string_lossy().to_string();
    // `cmd.exe` rejects Windows `\\?\` verbatim prefixes returned by `std::fs::canonicalize`.
    let canonical_str = if let Some(unc) = raw_canonical.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw_canonical.strip_prefix(r"\\?\") {
        local.to_string()
    } else {
        raw_canonical
    };
    let (program, args) = resolve_script_invocation(&canonical_str);
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    for (k, _) in std::env::vars() {
        if is_sensitive_env_key(&k) {
            cmd.env_remove(&k);
        }
    }

    let limit = timeout_secs.clamp(1, 3600);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch custom script '{canonical_str}': {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let run_fut = async {
        let read_out = async {
            let mut buf = Vec::new();
            if let Some(mut out) = stdout_pipe {
                let _ = (&mut out)
                    .take(MAX_SCRIPT_OUTPUT_BYTES)
                    .read_to_end(&mut buf)
                    .await;
                // Drain remaining bytes into sink so verbose scripts never die from SIGPIPE / BrokenPipe (#118).
                let _ = tokio::io::copy(&mut out, &mut tokio::io::sink()).await;
            }
            buf
        };
        let read_err = async {
            let mut buf = Vec::new();
            if let Some(mut err) = stderr_pipe {
                let _ = (&mut err)
                    .take(MAX_SCRIPT_OUTPUT_BYTES)
                    .read_to_end(&mut buf)
                    .await;
                let _ = tokio::io::copy(&mut err, &mut tokio::io::sink()).await;
            }
            buf
        };
        let (out_bytes, err_bytes, status_res) = tokio::join!(read_out, read_err, child.wait());
        (out_bytes, err_bytes, status_res)
    };

    let (out_bytes, err_bytes, status_res) =
        tokio::time::timeout(Duration::from_secs(limit), run_fut)
            .await
            .map_err(|_| format!("Custom script '{canonical_str}' timed out after {limit}s"))?;

    let status =
        status_res.map_err(|e| format!("Failed awaiting custom script '{canonical_str}': {e}"))?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&err_bytes).trim().to_string();
        return Err(format!(
            "Custom script '{canonical_str}' exited with {:?}: {stderr}",
            status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&out_bytes).trim().to_string())
}

/// Executes an operator-configured OS pre/post-backup script, requiring daemon-level opt-in via
/// `DB2WORM_SCRIPTS_DIR` (#93).
pub async fn run_custom_os_script(script_path: &str, timeout_secs: u64) -> Result<String, String> {
    let Some(root) = configured_scripts_dir() else {
        return Err(format!(
            "Custom OS scripts are disabled unless {SCRIPTS_DIR_ENV} is configured in the daemon service environment (#93)"
        ));
    };
    run_custom_os_script_in_dir(script_path, &root, timeout_secs).await
}

/// Rendered execution plan for an automated Restore / Warm-Standby Mirror task.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyRestorePlan {
    pub task_id: String,
    pub task_name: String,
    pub source_database: String,
    pub target_database: String,
    pub target_connection_name: String,
    pub engine: String,
    pub restore_mode: RestoreMirrorMode,
    pub step_count: usize,
    pub covered_until_utc: String,
    pub script_preview: String,
}

/// Computes a verified Restore / Warm-Standby Mirror plan from WORM manifests for `task` targeting `target_conn`.
/// Supports wildcard `*` across all matching databases for the target engine, native `MsSqlRecoveryClause`
/// rendering with safe path quoting, Linux/Windows separator handling, and honest PostgreSQL globals/mode notes (#96).
pub fn build_standby_restore_plan(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    manifests: &[BackupManifest],
) -> Result<StandbyRestorePlan, String> {
    let relocate_str = match task.relocate_data_dir.as_ref() {
        Some(p) => {
            let s = p.display().to_string();
            if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                return Err("relocate_data_dir must not contain newlines or NUL bytes".to_string());
            }
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };

    let src_trimmed = task.source_database.trim();
    if src_trimmed.is_empty() {
        return Err(
            "Restore task source_database must not be empty (use '*' for all databases)."
                .to_string(),
        );
    }
    let wildcard = src_trimmed == "*";
    let mut grouped: BTreeMap<String, Vec<BackupManifest>> = BTreeMap::new();
    for m in manifests {
        if m.engine != target_conn.engine {
            continue;
        }
        if !wildcard
            && !db2worm_core::db_names_match(target_conn.engine, &m.database_name, src_trimmed)
        {
            continue;
        }
        let raw_key = m
            .source_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&m.database_name);
        let key = db2worm_core::source_id_key(target_conn.engine, raw_key);
        grouped.entry(key).or_default().push(m.clone());
    }

    if grouped.is_empty() {
        return Err(if wildcard {
            format!(
                "No active {:?} backup manifests available in catalog for standby task.",
                target_conn.engine
            )
        } else {
            format!(
                "No active {:?} backups found for source database '{}'.",
                target_conn.engine,
                task.source_database.trim()
            )
        });
    }

    let custom_target = task
        .target_database_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_linux_target = relocate_str.as_deref().is_some_and(|s| s.starts_with('/'));

    let grouped_vec: Vec<(String, Vec<BackupManifest>)> = grouped.into_iter().collect();
    let target_inputs: Vec<(String, String)> = grouped_vec
        .iter()
        .map(|(k, ms)| (k.clone(), ms[0].database_name.clone()))
        .collect();
    let resolved_targets =
        disambiguate_standby_targets(target_conn.engine, wildcard, custom_target, &target_inputs);

    let mut source_dbs = Vec::with_capacity(grouped_vec.len());
    let mut target_dbs = Vec::with_capacity(grouped_vec.len());
    let mut total_steps = 0usize;
    let mut earliest_covered: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut script_blocks = Vec::with_capacity(grouped_vec.len());

    for ((_, filtered), target_db) in grouped_vec.into_iter().zip(resolved_targets) {
        let source_db = filtered[0].database_name.clone();

        let (step_count, covered_utc, block) = match target_conn.engine {
            DatabaseEngine::MsSql => {
                let plan = build_mssql_plan_from_manifests(&filtered, None).map_err(|e| {
                    format!("Failed to resolve MS SQL restore chain for '{source_db}': {e}")
                })?;
                let mut native_steps = Vec::with_capacity(plan.steps.len());
                for (idx, step) in plan.steps.iter().enumerate() {
                    let matched = filtered
                        .iter()
                        .find(|m| m.archive_file_name == step.file_path);
                    let native_path = if is_linux_target {
                        if let Some(m) = matched {
                            format!(
                                "/var/tmp/db2worm-standby/step_{idx:03}_{}/{}",
                                m.backup_id, m.original_file_name
                            )
                        } else {
                            format!("/var/tmp/db2worm-standby/step_{idx:03}/{}", step.file_path)
                        }
                    } else if let Some(m) = matched {
                        format!(
                            r"C:\DB2WORM-Standby\step_{idx:03}_{}\{}",
                            m.backup_id, m.original_file_name
                        )
                    } else {
                        format!(r"C:\DB2WORM-Standby\step_{idx:03}\{}", step.file_path)
                    };
                    native_steps.push((step.backup_kind, native_path));
                }
                let first_full = plan.steps.first();
                let recovery_clause = match task.restore_mode {
                    RestoreMirrorMode::Recovery => MsSqlRecoveryClause::Recovery,
                    RestoreMirrorMode::NoRecovery => MsSqlRecoveryClause::NoRecovery,
                    RestoreMirrorMode::Standby => MsSqlRecoveryClause::Standby {
                        undo_file_path: build_standby_undo_path(
                            relocate_str.as_deref().unwrap_or(r"C:\DB2WORM-Standby"),
                            &target_db,
                        ),
                    },
                };
                let per_step_logical_files: Vec<Vec<_>> =
                    plan.steps.iter().map(|s| s.logical_files.clone()).collect();
                let script = generate_mssql_restore_script_with_options(
                    &target_db,
                    &native_steps,
                    &MsSqlRestoreScriptOptions {
                        allow_overwrite: task.overwrite_existing,
                        stop_at_utc: None,
                        server_utc_offset_minutes: plan
                            .steps
                            .last()
                            .and_then(|s| s.server_utc_offset_minutes)
                            .or_else(|| first_full.and_then(|s| s.server_utc_offset_minutes)),
                        logical_files: first_full
                            .map(|s| s.logical_files.as_slice())
                            .unwrap_or(&[]),
                        per_step_logical_files: &per_step_logical_files,
                        relocate_data_dir: relocate_str.as_deref(),
                        recovery_clause,
                        use_checksum: plan
                            .steps
                            .iter()
                            .all(|s| s.has_backup_checksums.unwrap_or(true)),
                        skip_restore_test_suffix_guard: true,
                    },
                )
                .map_err(|e| {
                    format!("Failed to render MS SQL standby script for '{source_db}': {e}")
                })?;
                (plan.steps.len(), plan.covered_until_utc, script)
            }
            DatabaseEngine::PostgreSql => {
                let manifest = select_latest_postgres_manifest(&filtered, None).map_err(|e| {
                    format!("Failed to select PostgreSQL backup for '{source_db}': {e}")
                })?;
                let safe_db = sanitize_identifier(&manifest.database_name);
                let globals_name = format!("{safe_db}_globals.sql");
                let has_globals = matches!(
                    manifest.pg_globals_status,
                    Some(PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords)
                );
                let mut script = generate_postgres_restore_script_with_options(
                    &target_db,
                    task.overwrite_existing,
                    true,
                    &manifest.original_file_name,
                    has_globals.then_some(globals_name.as_str()),
                )
                .map_err(|e| {
                    format!("Failed to render PostgreSQL standby script for '{source_db}': {e}")
                })?;
                if task.restore_mode != RestoreMirrorMode::Recovery {
                    script = format!(
                        "# NOTE: PostgreSQL logical pg_dump restores always finish online (RECOVERY); {:?} applies to SQL Server log shipping.\n{script}",
                        task.restore_mode
                    );
                }
                (1, manifest.created_at_utc, script)
            }
        };

        source_dbs.push(source_db);
        target_dbs.push(target_db);
        total_steps += step_count;
        earliest_covered = Some(match earliest_covered {
            Some(prev) => prev.min(covered_utc),
            None => covered_utc,
        });
        script_blocks.push(block);
    }

    let covered = earliest_covered
        .map(|ts| ts.to_rfc3339())
        .unwrap_or_default();
    let (engine_label, header) = match target_conn.engine {
        DatabaseEngine::MsSql => (
            "MsSql".to_string(),
            format!(
                "-- Standby Mirror Target: {} ({})\n-- Source WORM Subdir: {}\n-- Mode: {:?}\n-- Databases ({}): {}\n\n",
                target_conn.name,
                target_conn.host,
                task.source_worm_subdir,
                task.restore_mode,
                source_dbs.len(),
                source_dbs.join(", ")
            ),
        ),
        DatabaseEngine::PostgreSql => (
            "PostgreSql".to_string(),
            format!(
                "# Standby Mirror Target: {} ({})\n# Source WORM Subdir: {}\n# Databases ({}): {}\n\n",
                target_conn.name,
                target_conn.host,
                task.source_worm_subdir,
                source_dbs.len(),
                source_dbs.join(", ")
            ),
        ),
    };

    Ok(StandbyRestorePlan {
        task_id: task.id.clone(),
        task_name: task.name.clone(),
        source_database: source_dbs.join(", "),
        target_database: target_dbs.join(", "),
        target_connection_name: target_conn.name.clone(),
        engine: engine_label,
        restore_mode: task.restore_mode,
        step_count: total_steps,
        covered_until_utc: covered,
        script_preview: format!("{header}{}", script_blocks.join("\n\n")),
    })
}

/// Persistent warm-standby cursor & verification state file under `<data_dir>/standby_state.json`.
pub const STANDBY_STATE_FILE: &str = "standby_state.json";

/// Persisted cursor and verification state for one `(task_id, source_key)` warm-standby database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StandbyDbState {
    pub task_id: String,
    pub source_key: String,
    pub source_database: String,
    pub target_database: String,
    pub engine: DatabaseEngine,
    pub applied_full_guid: Option<String>,
    pub applied_recovery_fork_id: Option<String>,
    pub applied_last_lsn: Option<String>,
    pub applied_backup_id: Option<String>,
    pub covered_until_utc: Option<DateTime<Utc>>,
    pub last_sync_utc: Option<DateTime<Utc>>,
    pub last_checkdb_utc: Option<DateTime<Utc>>,
    pub last_checkdb_passed: Option<bool>,
    pub last_checkdb_summary: Option<String>,
    pub verified_full_guid: Option<String>,
    pub last_applied_steps: usize,
    pub last_error: Option<String>,
    /// Hard failover fence set by Emergency Promote (`WITH RECOVERY`): refuses automatic re-seed (#113).
    #[serde(default)]
    pub promoted_at_utc: Option<DateTime<Utc>>,
    /// Most recent FULL backup GUID on which isolated `DBCC CHECKDB` / PG check was attempted (pass OR fail, #113).
    #[serde(default)]
    pub last_attempted_checkdb_full_guid: Option<String>,
    /// Timestamp of the last CHECKDB attempt (used for cooldown on repeated failures, #113).
    #[serde(default)]
    pub last_attempted_checkdb_utc: Option<DateTime<Utc>>,
    /// Last applied restore mode (`NoRecovery` / `Standby` / `Recovery`) for mode-transition detection (#113).
    #[serde(default)]
    pub applied_restore_mode: Option<RestoreMirrorMode>,
    /// Cumulative logical file metadata from the applied FULL+DIFF+LOG chain for incremental WITH MOVE (#70).
    #[serde(default)]
    pub applied_logical_files: Vec<MsSqlLogicalFile>,
}

impl StandbyDbState {
    #[must_use]
    pub fn empty(
        task_id: impl Into<String>,
        source_key: impl Into<String>,
        source_database: impl Into<String>,
        target_database: impl Into<String>,
        engine: DatabaseEngine,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            source_key: source_key.into(),
            source_database: source_database.into(),
            target_database: target_database.into(),
            engine,
            applied_full_guid: None,
            applied_recovery_fork_id: None,
            applied_last_lsn: None,
            applied_backup_id: None,
            covered_until_utc: None,
            last_sync_utc: None,
            last_checkdb_utc: None,
            last_checkdb_passed: None,
            last_checkdb_summary: None,
            verified_full_guid: None,
            last_applied_steps: 0,
            last_error: None,
            promoted_at_utc: None,
            last_attempted_checkdb_full_guid: None,
            last_attempted_checkdb_utc: None,
            applied_restore_mode: None,
            applied_logical_files: Vec::new(),
        }
    }
}

/// Atomic JSON store tracking incremental warm-standby restore progress and `DBCC CHECKDB` results.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StandbyStateStore {
    pub entries: BTreeMap<String, StandbyDbState>,
}

impl StandbyStateStore {
    #[must_use]
    pub fn entry_key(task_id: &str, source_key: &str) -> String {
        Self::entry_key_for_engine(DatabaseEngine::MsSql, task_id, source_key)
    }

    #[must_use]
    pub fn entry_key_for_engine(engine: DatabaseEngine, task_id: &str, source_key: &str) -> String {
        format!(
            "{}::{}",
            task_id.trim().to_ascii_lowercase(),
            db2worm_core::source_id_key(engine, source_key)
        )
    }

    /// Loads `standby_state.json`, failing closed (`Err`) if the file exists (or existence cannot
    /// be determined) but cannot be read or parsed. All sync/promote/scheduler decision paths MUST
    /// call this instead of `load` so a transient lock or corrupt file never drops failover fences (#14).
    pub fn load_checked(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join(STANDBY_STATE_FILE);
        match path.try_exists() {
            Ok(false) => return Ok(Self::default()),
            Ok(true) => {}
            Err(err) => {
                return Err(format!(
                    "failed checking standby state file '{}': {err}",
                    path.display()
                ));
            }
        }
        let raw = std::fs::read_to_string(&path).map_err(|err| {
            format!(
                "failed reading standby state file '{}': {err}",
                path.display()
            )
        })?;
        serde_json::from_str(&raw).map_err(|err| {
            format!(
                "failed parsing standby state file '{}': {err}",
                path.display()
            )
        })
    }

    /// Display-only loader that logs and returns an empty store when `standby_state.json` cannot be
    /// read or parsed. Mutating sync/promote/scheduler paths MUST use [`Self::load_checked`] (#14).
    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        match Self::load_checked(data_dir) {
            Ok(store) => store,
            Err(err) => {
                warn!(error = %err, "Failed loading standby_state.json; returning empty state for read-only display (#14)");
                Self::default()
            }
        }
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(data_dir).map_err(|e| format!("create data_dir failed: {e}"))?;
        let path = data_dir.join(STANDBY_STATE_FILE);
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize standby state failed: {e}"))?;
        let tmp = data_dir.join(format!(".standby_state.{}.tmp", OperationId::new()));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| format!("create standby state tmp failed: {e}"))?;
            f.write_all(json.as_bytes())
                .map_err(|e| format!("write standby state tmp failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync standby state tmp failed: {e}"))?;
        }
        db2worm_core::atomic_replace_file(&tmp, &path)
            .map_err(|e| format!("atomic replace standby_state.json failed: {e}"))
    }

    #[must_use]
    pub fn get(&self, task_id: &str, source_key: &str) -> Option<&StandbyDbState> {
        self.entries.get(&Self::entry_key(task_id, source_key))
    }

    #[must_use]
    pub fn get_for_engine(
        &self,
        engine: DatabaseEngine,
        task_id: &str,
        source_key: &str,
    ) -> Option<&StandbyDbState> {
        let key = Self::entry_key_for_engine(engine, task_id, source_key);
        if let Some(found) = self.entries.get(&key)
            && (engine != DatabaseEngine::PostgreSql
                || (found.engine == DatabaseEngine::PostgreSql
                    && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &found.source_key)
                        == db2worm_core::source_id_key(DatabaseEngine::PostgreSql, source_key)))
        {
            return Some(found);
        }
        // Preserve pre-upgrade lowercased PostgreSQL entries only when their stored `source_key`
        // matches case-sensitively, so `Shop` and `shop` can never collide (#65).
        if engine == DatabaseEngine::PostgreSql {
            let legacy_key = Self::entry_key(task_id, source_key);
            if legacy_key != key
                && let Some(entry) = self.entries.get(&legacy_key)
                && entry.engine == DatabaseEngine::PostgreSql
                && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &entry.source_key)
                    == db2worm_core::source_id_key(DatabaseEngine::PostgreSql, source_key)
            {
                return Some(entry);
            }
        }
        None
    }

    pub fn upsert(&mut self, state: StandbyDbState) {
        let key = Self::entry_key_for_engine(state.engine, &state.task_id, &state.source_key);
        if state.engine == DatabaseEngine::PostgreSql {
            let state_src_key =
                db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &state.source_key);
            // If a legacy lowercased entry for a DIFFERENT-case PG DB occupies `key`, relocate it
            // to its case-preserving key instead of overwriting its cursor or failover fence (#65).
            let relocate = self.entries.get(&key).and_then(|e| {
                if e.engine == DatabaseEngine::PostgreSql
                    && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &e.source_key)
                        != state_src_key
                {
                    let new_k = Self::entry_key_for_engine(e.engine, &e.task_id, &e.source_key);
                    (new_k != key).then_some(new_k)
                } else {
                    None
                }
            });
            if let Some(new_k) = relocate
                && let Some(existing) = self.entries.remove(&key)
            {
                self.entries.insert(new_k, existing);
            }
            let legacy_key = Self::entry_key(&state.task_id, &state.source_key);
            if legacy_key != key
                && self.entries.get(&legacy_key).is_some_and(|e| {
                    e.engine == DatabaseEngine::PostgreSql
                        && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &e.source_key)
                            == state_src_key
                })
            {
                self.entries.remove(&legacy_key);
            }
        }
        self.entries.insert(key, state);
    }

    #[must_use]
    pub fn entries_for_task(&self, task_id: &str) -> Vec<&StandbyDbState> {
        let prefix = format!("{}::", task_id.trim().to_ascii_lowercase());
        self.entries
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v)
            .collect()
    }
}

/// Deterministic incremental sync plan comparing WORM backup chain against live standby state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandbySyncDecision {
    UpToDate,
    /// Transitions a `RESTORING` (`NORECOVERY`) DB to read-only `STANDBY` without needing a full reseed (#113).
    TransitionToStandby,
    /// Refuses automatic overwrite because the standby DB was promoted to production or brought ONLINE after prior mirroring (#113).
    RefusedPromotedOrOnline {
        reason: String,
    },
    ApplyIncremental {
        steps: Vec<BackupHeaderInfo>,
    },
    FullReseed {
        reason: String,
        steps: Vec<BackupHeaderInfo>,
    },
}

fn opt_eq_ignore_ascii_case(a: Option<&str>, b: &str) -> bool {
    a.is_some_and(|v| v.eq_ignore_ascii_case(b))
}

/// Computes the minimal MS SQL restore action (`UpToDate`, `TransitionToStandby`, `ApplyIncremental`,
/// `FullReseed`, or `RefusedPromotedOrOnline` when failover protection trips, #113).
#[must_use]
pub fn plan_incremental_standby_sync(
    plan: &RestorePlan,
    prev_state: Option<&StandbyDbState>,
    db_state: TargetDbState,
    restore_mode: RestoreMirrorMode,
) -> StandbySyncDecision {
    if let Some(prev) = prev_state
        && let Some(promoted_at) = prev.promoted_at_utc
    {
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: format!(
                "Standby database '{}' was promoted to production at {} (failover fence active); refusing automatic overwrite.",
                prev.target_database,
                promoted_at.to_rfc3339()
            ),
        };
    }

    let Some(full_step) = plan.steps.first() else {
        return StandbySyncDecision::UpToDate;
    };
    let latest_lsn = plan.steps.last().map_or(0, |s| s.last_lsn);

    if restore_mode == RestoreMirrorMode::Recovery {
        if db_state == TargetDbState::Online
            && let Some(prev) = prev_state
            && opt_eq_ignore_ascii_case(
                prev.applied_full_guid.as_deref(),
                &full_step.backup_set_guid,
            )
            && prev.applied_last_lsn.as_deref() == Some(latest_lsn.to_string().as_str())
        {
            return StandbySyncDecision::UpToDate;
        }
        return StandbySyncDecision::FullReseed {
            reason: "Recovery mode requires full restore to update online copy".to_string(),
            steps: plan.steps.clone(),
        };
    }

    if db_state == TargetDbState::NotFound {
        return StandbySyncDecision::FullReseed {
            reason: "Target standby database does not exist yet".to_string(),
            steps: plan.steps.clone(),
        };
    }
    if db_state == TargetDbState::Online {
        return StandbySyncDecision::RefusedPromotedOrOnline {
            reason: "Target database is ONLINE; refusing automatic WITH REPLACE re-seed in NORECOVERY/STANDBY mode to protect live data (#14, #113)."
                .to_string(),
        };
    }
    if !matches!(db_state, TargetDbState::Restoring | TargetDbState::Standby) {
        return StandbySyncDecision::FullReseed {
            reason: format!("Target database is {db_state:?} instead of RESTORING/STANDBY"),
            steps: plan.steps.clone(),
        };
    }

    let Some(prev) = prev_state else {
        return StandbySyncDecision::FullReseed {
            reason: "No prior standby cursor recorded".to_string(),
            steps: plan.steps.clone(),
        };
    };
    if !opt_eq_ignore_ascii_case(
        prev.applied_full_guid.as_deref(),
        &full_step.backup_set_guid,
    ) {
        return StandbySyncDecision::FullReseed {
            reason: "New FULL backup anchor detected in WORM storage".to_string(),
            steps: plan.steps.clone(),
        };
    }
    if !opt_eq_ignore_ascii_case(
        prev.applied_recovery_fork_id.as_deref(),
        &full_step.recovery_fork_id,
    ) {
        return StandbySyncDecision::FullReseed {
            reason: "Recovery fork changed".to_string(),
            steps: plan.steps.clone(),
        };
    }
    let Some(prev_lsn) = prev
        .applied_last_lsn
        .as_deref()
        .and_then(|s| s.parse::<u128>().ok())
    else {
        return StandbySyncDecision::FullReseed {
            reason: "Prior standby LSN cursor missing".to_string(),
            steps: plan.steps.clone(),
        };
    };

    if latest_lsn <= prev_lsn {
        if restore_mode == RestoreMirrorMode::Standby && db_state == TargetDbState::Restoring {
            return StandbySyncDecision::TransitionToStandby;
        }
        return StandbySyncDecision::UpToDate;
    }

    let pending: Vec<BackupHeaderInfo> = plan.steps[1..]
        .iter()
        .filter(|s| s.last_lsn > prev_lsn)
        .cloned()
        .collect();
    let Some(first_pending) = pending.first() else {
        if restore_mode == RestoreMirrorMode::Standby && db_state == TargetDbState::Restoring {
            return StandbySyncDecision::TransitionToStandby;
        }
        return StandbySyncDecision::UpToDate;
    };

    if first_pending.backup_kind == BackupKind::Diff || first_pending.first_lsn <= prev_lsn {
        StandbySyncDecision::ApplyIncremental { steps: pending }
    } else {
        StandbySyncDecision::FullReseed {
            reason: "Incremental LSN continuity mismatch; re-seeding from FULL".to_string(),
            steps: plan.steps.clone(),
        }
    }
}

/// Decides whether isolated `DBCC CHECKDB` / PostgreSQL verification should run for this database now.
/// Enforces case-insensitive GUID matching and a cooldown on repeated failures for the same FULL so a
/// corrupted backup never causes a 24/7 infinite full-restore loop (#113).
#[must_use]
pub fn should_run_checkdb(
    task: &RestoreMirrorTaskConfig,
    prev_state: Option<&StandbyDbState>,
    current_full_id: &str,
    force_verify: bool,
    now_utc: DateTime<Utc>,
) -> bool {
    if force_verify {
        return true;
    }
    if !task.verify_checkdb {
        return false;
    }
    if let Some(hour) = task.checkdb_hour_utc {
        if now_utc.hour() != hour {
            return false;
        }
        if let Some(prev) = prev_state {
            let last_attempt = prev.last_attempted_checkdb_utc.or(prev.last_checkdb_utc);
            let same_day = last_attempt.is_some_and(|t| t.date_naive() == now_utc.date_naive());
            let same_full =
                opt_eq_ignore_ascii_case(prev.verified_full_guid.as_deref(), current_full_id)
                    || opt_eq_ignore_ascii_case(
                        prev.last_attempted_checkdb_full_guid.as_deref(),
                        current_full_id,
                    );
            if same_day && same_full {
                return false;
            }
        }
        return true;
    }
    if let Some(prev) = prev_state {
        if opt_eq_ignore_ascii_case(prev.verified_full_guid.as_deref(), current_full_id) {
            return false;
        }
        if opt_eq_ignore_ascii_case(
            prev.last_attempted_checkdb_full_guid.as_deref(),
            current_full_id,
        ) && let Some(attempted_at) = prev.last_attempted_checkdb_utc.or(prev.last_checkdb_utc)
        {
            let elapsed = (now_utc - attempted_at).abs();
            if elapsed < chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS) {
                return false;
            }
        }
    }
    true
}

/// Evaluates whether the background scheduler should dispatch a warm-standby / nightly CHECKDB task.
#[must_use]
pub fn standby_task_is_due(
    task: &RestoreMirrorTaskConfig,
    state: &StandbyStateStore,
    last_dispatched_utc: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
) -> bool {
    if !task.enabled {
        return false;
    }
    let entries = state.entries_for_task(&task.id);
    // If every tracked DB for this task was promoted to production, do NOT keep scheduling syncs (#113).
    if !entries.is_empty() && entries.iter().all(|e| e.promoted_at_utc.is_some()) {
        return false;
    }
    let last_recorded_sync = entries.iter().filter_map(|e| e.last_sync_utc).max();
    let effective_last_sync = match (last_dispatched_utc, last_recorded_sync) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    if task.poll_interval_minutes > 0 {
        let interval = chrono::Duration::minutes(i64::from(task.poll_interval_minutes));
        // Use `.abs()` so backward NTP jumps exceeding the poll interval never freeze standby forever (#124).
        if effective_last_sync.is_none_or(|t| now_utc.signed_duration_since(t).abs() >= interval) {
            return true;
        }
    }

    if task.verify_checkdb
        && let Some(hour) = task.checkdb_hour_utc
        && now_utc.hour() == hour
    {
        let recent_dispatch = last_dispatched_utc.is_some_and(|t| {
            now_utc.signed_duration_since(t).abs() < chrono::Duration::minutes(15)
        });
        if !recent_dispatch
            && (entries.is_empty()
                || entries.iter().any(|e| {
                    e.promoted_at_utc.is_none()
                        && e.last_attempted_checkdb_utc
                            .or(e.last_checkdb_utc)
                            .is_none_or(|t| t.date_naive() != now_utc.date_naive())
                }))
        {
            return true;
        }
    }

    false
}

/// Builds the OS-appropriate standby `.undo` path for SQL Server `WITH STANDBY`.
/// Uses `build_relocate_file_stem` so DBs like `Sales.EU` and `Sales EU` never collide,
/// and preserves Linux root `"/"` (#70).
#[must_use]
pub fn build_standby_undo_path(base_dir: &str, target_db: &str) -> String {
    let raw = base_dir.trim();
    let stem = db2worm_db_mssql::build_relocate_file_stem(target_db);
    if raw.starts_with('/') {
        let clean = raw.trim_end_matches('/');
        if clean.is_empty() {
            format!("/{stem}_standby.undo")
        } else {
            format!("{clean}/{stem}_standby.undo")
        }
    } else {
        let clean = raw.trim_end_matches(['\\', '/']);
        format!(r"{clean}\{stem}_standby.undo")
    }
}

fn has_active_checkdb_failure(state: &StandbyDbState, current_id: &str) -> bool {
    state.last_checkdb_passed == Some(false)
        && opt_eq_ignore_ascii_case(
            state.last_attempted_checkdb_full_guid.as_deref(),
            current_id,
        )
}

/// Persistent ownership registry tracking temporary `<db>_RestoreTest` databases created by
/// DB2WORM so crash recovery can clean up its own stale test DBs while refusing to drop foreign DBs.
pub const OWNED_RESTORE_TEST_DBS_FILE: &str = "owned_restore_test_dbs.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RestoreTestOwnershipStore {
    #[serde(default)]
    pub owned_keys: BTreeSet<String>,
}

impl RestoreTestOwnershipStore {
    /// Builds a canonical ownership key scoped by engine, endpoint, and database name
    /// (case-insensitive for MS SQL, exact-case for PostgreSQL).
    #[must_use]
    pub fn build_key(
        engine: DatabaseEngine,
        host: &str,
        port: Option<u16>,
        instance_name: Option<&str>,
        target_db: &str,
    ) -> String {
        let default_port = match engine {
            DatabaseEngine::MsSql => 1433,
            DatabaseEngine::PostgreSql => 5432,
        };
        let eff_port = port.unwrap_or(default_port);
        let inst = instance_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "-".to_string());
        let engine_slug = match engine {
            DatabaseEngine::MsSql => "mssql",
            DatabaseEngine::PostgreSql => "postgresql",
        };
        format!(
            "{engine_slug}:{}:{eff_port}:{inst}:{}",
            host.trim().to_ascii_lowercase(),
            db2worm_core::db_name_key(engine, target_db),
        )
    }

    /// Loads `<data_dir>/owned_restore_test_dbs.json`, failing closed on corrupt JSON or I/O errors.
    pub fn load_checked(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join(OWNED_RESTORE_TEST_DBS_FILE);
        match std::fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).map_err(|err| {
                format!(
                    "Failed parsing restore-test ownership registry '{}': {err}",
                    path.display()
                )
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(format!(
                "Failed reading restore-test ownership registry '{}': {err}",
                path.display()
            )),
        }
    }

    #[must_use]
    pub fn is_owned(&self, key: &str) -> bool {
        self.owned_keys.contains(key)
    }

    pub fn record_owned(&mut self, data_dir: &Path, key: String) -> Result<(), String> {
        self.owned_keys.insert(key);
        self.save(data_dir)
    }

    pub fn remove_owned(&mut self, data_dir: &Path, key: &str) -> Result<(), String> {
        if self.owned_keys.remove(key) {
            self.save(data_dir)?;
        }
        Ok(())
    }

    fn save(&self, data_dir: &Path) -> Result<(), String> {
        use std::io::Write as _;
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        let target = data_dir.join(OWNED_RESTORE_TEST_DBS_FILE);
        let tmp = data_dir.join(format!(
            ".{OWNED_RESTORE_TEST_DBS_FILE}.{}.tmp",
            OperationId::new()
        ));
        let payload = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        if let Err(err) = f.write_all(&payload).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(err.to_string());
        }
        drop(f);
        db2worm_core::atomic_replace_file(&tmp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}

fn is_windows_path(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') || raw.contains('\\')
}

fn normalize_volume_prefix(raw: &str, windows: bool) -> String {
    let trimmed = raw.trim();
    if windows {
        let mut s = trimmed.replace('/', "\\").to_ascii_lowercase();
        if !s.ends_with('\\') {
            s.push('\\');
        }
        s
    } else {
        let mut s = trimmed.replace('\\', "/");
        if !s.starts_with('/') {
            s.insert(0, '/');
        }
        if s.len() > 1 && !s.ends_with('/') {
            s.push('/');
        }
        s
    }
}

fn match_mssql_volume<'a>(
    target_dir: &str,
    volumes: &'a [MsSqlVolumeInfo],
) -> Option<&'a MsSqlVolumeInfo> {
    let windows = is_windows_path(target_dir);
    let norm_dir = normalize_volume_prefix(target_dir, windows);
    // Only accept volumes whose verified mount point (or, on Linux SQL Server where
    // `volume_mount_point` is NULL, an existing SQL Server database directory) is an exact or
    // ancestor prefix of `target_dir`. Never guess space from an unrelated sibling mount such as
    // `/var/opt/mssql/data` when restoring to `/mnt/restore`!
    volumes
        .iter()
        .filter_map(|vol| {
            let norm_mount = normalize_volume_prefix(&vol.volume_mount_point, windows);
            let matched = if vol.is_linux_path_fallback && norm_mount == "/" {
                norm_dir == "/"
            } else {
                norm_dir.starts_with(&norm_mount)
            };
            if matched {
                Some((norm_mount.len(), vol))
            } else {
                None
            }
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, vol)| vol)
}

fn normalize_physical_file_path(path: &str) -> String {
    let trimmed = path.trim();
    if is_windows_path(trimmed) {
        let mut s = trimmed.replace('/', "\\").to_ascii_lowercase();
        while s.ends_with('\\') && s.len() > 3 {
            s.pop();
        }
        s
    } else {
        let mut s = trimmed.replace('\\', "/");
        while s.contains("//") {
            s = s.replace("//", "/");
        }
        if s.len() > 1 {
            s = s.trim_end_matches('/').to_string();
        }
        s
    }
}

/// Validates that the SQL Server target data and log volumes returned by `sys.dm_os_volume_stats`
/// have enough free space for every file's allocated `Size` from `RESTORE FILELISTONLY` plus
/// `reserve_bytes`. Combines data + log sizes whenever both resolve to the same volume mount.
pub fn validate_mssql_restore_volume_space(
    files: &[MsSqlLogicalFile],
    data_dir: &str,
    log_dir: &str,
    volumes: &[MsSqlVolumeInfo],
    reserve_bytes: u64,
) -> Result<(), String> {
    validate_mssql_restore_volume_space_with_existing(
        files,
        &[],
        data_dir,
        log_dir,
        volumes,
        reserve_bytes,
        &[],
    )
}

/// Same as [`validate_mssql_restore_volume_space`], additionally crediting existing allocated
/// physical files of the target database (`existing_target_files`) whose exact normalized paths
/// match the relocated destination paths (`relocated_dests`) during `WITH REPLACE` overwrites.
/// New or relocated destination paths that do not match an existing target file retain the full
/// allocation requirement.
pub fn validate_mssql_restore_volume_space_with_existing(
    files: &[MsSqlLogicalFile],
    relocated_dests: &[String],
    data_dir: &str,
    log_dir: &str,
    volumes: &[MsSqlVolumeInfo],
    reserve_bytes: u64,
    existing_target_files: &[MsSqlDbFileAllocation],
) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    let mut existing_by_path: HashMap<String, u64> = HashMap::new();
    for alloc in existing_target_files {
        let norm = normalize_physical_file_path(&alloc.physical_name);
        if !norm.is_empty() {
            let entry = existing_by_path.entry(norm).or_insert(0);
            *entry = entry.saturating_add(alloc.size_bytes);
        }
    }

    let mut required_by_volume: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();
    for (idx, file) in files.iter().enumerate() {
        let target_dir = if file.file_type.eq_ignore_ascii_case("L") {
            log_dir
        } else {
            data_dir
        };
        let Some(vol) = match_mssql_volume(target_dir, volumes) else {
            return Err(format!(
                "Cannot verify SQL Server free space for restore target directory '{target_dir}': no matching volume returned by sys.dm_os_volume_stats (check VIEW SERVER STATE / VIEW SERVER PERFORMANCE STATE permission) — aborting before RESTORE"
            ));
        };
        // On Linux SQL Server (`is_linux_path_fallback = true`), `sys.dm_os_volume_stats` returns
        // NULL mount points so separate directories on the same filesystem produce distinct paths.
        // Aggregate fallback entries conservatively by filesystem `total_bytes` (taking the lowest
        // reported `available_bytes`) so shared-filesystem data + log allocations are ALWAYS summed!
        let agg_key = if vol.is_linux_path_fallback {
            format!("linux_fs:{}", vol.total_bytes)
        } else {
            normalize_volume_prefix(
                &vol.volume_mount_point,
                is_windows_path(&vol.volume_mount_point),
            )
        };
        let reusable = relocated_dests
            .get(idx)
            .and_then(|dest| existing_by_path.remove(&normalize_physical_file_path(dest)))
            .unwrap_or(0);
        let additional_bytes = file.size_bytes.unwrap_or(0).saturating_sub(reusable);
        let entry = required_by_volume
            .entry(agg_key)
            .or_insert_with(|| (vol.volume_mount_point.clone(), 0, vol.available_bytes));
        entry.1 = entry.1.saturating_add(additional_bytes);
        entry.2 = entry.2.min(vol.available_bytes);
    }
    for (_key, (mount, required_bytes, available_bytes)) in required_by_volume {
        let total_needed = required_bytes.saturating_add(reserve_bytes);
        if total_needed > available_bytes {
            return Err(format!(
                "Insufficient free space on SQL Server target volume '{mount}': restore requires {:.2} GiB + {:.2} GiB reserve ({:.2} GiB total), only {:.2} GiB available — aborting before RESTORE",
                required_bytes as f64 / GIB as f64,
                reserve_bytes as f64 / GIB as f64,
                total_needed as f64 / GIB as f64,
                available_bytes as f64 / GIB as f64,
            ));
        }
    }
    Ok(())
}

/// Queries target SQL Server volume free space and validates it against relocated restore file
/// allocations plus the configured reserve BEFORE crossing the Point of No Return.
/// When `overwrite_target_db` is `Some`, queries existing target allocations in `sys.master_files`
/// so in-place `WITH REPLACE` re-seeds only require net growth plus reserve.
/// If volume statistics cannot be queried (e.g. missing `VIEW SERVER STATE` during emergency DR),
/// logs a warning and allows recovery to proceed rather than blocking DR.
async fn check_mssql_target_volume_space(
    executor: &dyn StandbyTargetExecutor,
    logical_files: &[MsSqlLogicalFile],
    relocated_dests: &[String],
    data_dir: &str,
    log_dir: &str,
    overwrite_target_db: Option<&str>,
) -> Result<(), String> {
    let existing_files = match overwrite_target_db {
        Some(db_name) => match executor.query_mssql_db_file_allocations(db_name).await {
            Ok(files) => files,
            Err(err) => {
                warn!(
                    db = %db_name,
                    error = %err,
                    "Could not query existing SQL Server file allocations for overwrite space credit; checking full size"
                );
                Vec::new()
            }
        },
        None => Vec::new(),
    };
    match executor.query_mssql_volume_stats().await {
        Ok(vols) => validate_mssql_restore_volume_space_with_existing(
            logical_files,
            relocated_dests,
            data_dir,
            log_dir,
            &vols,
            executor.volume_reserve_bytes(),
            &existing_files,
        ),
        Err(err) => {
            warn!(
                error = %err,
                "SQL Server volume free-space check unavailable; continuing restore without volume pre-check"
            );
            Ok(())
        }
    }
}

/// Builds a live transfer-progress callback forwarding WORM download byte counters to `progress`.
fn make_transfer_progress_cb(
    progress: Option<&crate::JobProgressHandle>,
) -> Option<TransferProgressCallback> {
    progress.map(|p| {
        let handle = p.clone();
        Arc::new(move |ev: db2worm_storage::TransferProgress| {
            handle.update_transfer_progress(ev.direction, ev.bytes_done, ev.total_bytes);
        }) as TransferProgressCallback
    })
}

/// Pluggable execution layer for live MS SQL & PostgreSQL warm-standby targets (production or test double).
#[async_trait]
pub trait StandbyTargetExecutor: Send + Sync {
    async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String>;
    async fn query_mssql_default_dirs(&self) -> Result<(String, String), String>;
    async fn read_mssql_filelist(
        &self,
        server_backup_path: &str,
    ) -> Result<Vec<MsSqlLogicalFile>, String>;
    async fn query_mssql_volume_stats(&self) -> Result<Vec<MsSqlVolumeInfo>, String> {
        Err("SQL Server volume free-space check unavailable on this executor".to_string())
    }
    async fn query_mssql_db_file_allocations(
        &self,
        _db_name: &str,
    ) -> Result<Vec<MsSqlDbFileAllocation>, String> {
        Ok(Vec::new())
    }
    /// Minimum free-space reserve (in bytes) preserved on SQL Server target volumes before restore.
    fn volume_reserve_bytes(&self) -> u64 {
        0
    }
    async fn query_mssql_db_is_managed_restore_test(&self, _db_name: &str) -> Result<bool, String> {
        Ok(false)
    }
    async fn mark_mssql_db_managed_restore_test(&self, _db_name: &str) -> Result<(), String> {
        Ok(())
    }
    async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String>;
    async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String>;
    async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String>;
    async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String>;
    async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String>;
    fn translate_mssql_backup_path(&self, daemon_local_path: &Path, _work_dir: &Path) -> String {
        daemon_local_path.to_string_lossy().into_owned()
    }
    async fn query_postgres_db_ownership(
        &self,
        _db_name: &str,
    ) -> Result<PgTargetDbOwnership, String> {
        Ok(PgTargetDbOwnership::Foreign)
    }
    async fn restore_and_verify_postgres(
        &self,
        target_db: &str,
        dump_path: &Path,
        overwrite_existing: bool,
        drop_after: bool,
    ) -> Result<String, String>;
}

/// Per-database execution report from a warm-standby sync / `DBCC CHECKDB` run.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyDbRunResult {
    pub source_database: String,
    pub target_database: String,
    pub sync_action: String,
    pub applied_steps: usize,
    pub covered_until_utc: Option<String>,
    pub checkdb_ran: bool,
    pub checkdb_passed: Option<bool>,
    pub checkdb_summary: Option<String>,
    pub error: Option<String>,
}

/// Overall report for a warm-standby / nightly verification task run.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyTaskRunSummary {
    pub operation_id: OperationId,
    pub task_id: String,
    pub task_name: String,
    pub results: Vec<StandbyDbRunResult>,
    pub succeeded_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
    pub alert_decision: String,
    #[serde(default)]
    pub cancelled: bool,
}

/// Report returned by Emergency Failover (`WITH RECOVERY`) promotion of a standby task.
#[derive(Debug, Clone, Serialize)]
pub struct StandbyPromoteSummary {
    pub operation_id: OperationId,
    pub task_id: String,
    pub promoted_dbs: Vec<String>,
    pub failed_dbs: Vec<(String, String)>,
}

struct StandbyWorkGuard(PathBuf);

impl Drop for StandbyWorkGuard {
    fn drop(&mut self) {
        if std::fs::remove_dir_all(&self.0).is_err() {
            #[cfg(windows)]
            for _ in 0..4 {
                std::thread::sleep(Duration::from_millis(150));
                if std::fs::remove_dir_all(&self.0).is_ok() {
                    break;
                }
            }
        }
    }
}

struct StandbyProgressScopeGuard<'a>(Option<&'a crate::JobProgressHandle>);

impl Drop for StandbyProgressScopeGuard<'_> {
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            p.set_active_pid(None);
            p.set_staging_dir(None);
            p.set_protected_phase(None);
            p.clear_transfer_progress();
        }
    }
}

/// Atomically crosses the Point of No Return for a database restore step (`RESTORE DATABASE` /
/// `pg_restore` / `DBCC CHECKDB` / session disconnect). Returns `false` if the operator already
/// requested cancellation before this gate so the caller aborts without touching the target DB.
fn enter_restore_point_of_no_return(
    progress: Option<&crate::JobProgressHandle>,
    phase: &str,
    detail: Option<String>,
) -> bool {
    if let Some(p) = progress {
        if !p.try_enter_protected_phase(crate::ProtectedCancelPhase::RestoreCommitting) {
            return false;
        }
        p.set_phase(phase, detail);
    }
    true
}

enum PreCommitError {
    Cancelled,
    Failed(String),
}

/// Validates MS SQL disaster-recovery relocation paths: always ensures non-empty directories,
/// non-empty file metadata, and unique relocated destination paths, and enforces source-physical-path
/// collision rejection only when `check_source_path_collision` is true (e.g. side-by-side restore
/// on an instance where the live source DB is present).
fn validate_mssql_disaster_relocated_moves(
    target_db: &str,
    logical_files: &[MsSqlLogicalFile],
    data_dir: &str,
    log_dir: &str,
    check_source_path_collision: bool,
) -> Result<(), String> {
    if data_dir.trim().is_empty() || log_dir.trim().is_empty() {
        return Err(
            "Target SQL Server relocation directories are empty — configure relocate_data_dir or InstanceDefaultDataPath before running restore (#114)"
                .to_string(),
        );
    }
    if logical_files.is_empty() {
        return Err(
            "RESTORE FILELISTONLY returned 0 logical files; refusing restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let mut saw_primary_data = false;
    let mut seen_dests = std::collections::HashSet::new();
    for (idx, lf) in logical_files.iter().enumerate() {
        let dest =
            build_relocate_dest_path(target_db, idx, lf, data_dir, log_dir, &mut saw_primary_data);
        if !seen_dests.insert(dest.trim().to_ascii_lowercase()) {
            return Err(format!(
                "Refusing restore for '{target_db}': duplicate relocated destination path '{dest}'"
            ));
        }
        if check_source_path_collision && dest.trim().eq_ignore_ascii_case(lf.physical_name.trim())
        {
            return Err(format!(
                "Refusing side-by-side restore for '{target_db}': relocated file '{dest}' collides with live source physical path '{}'",
                lf.physical_name
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn discover_added_step_files(
    target_db: &str,
    files: &[(BackupKind, String)],
    steps: &[db2worm_db_mssql::BackupHeaderInfo],
    mut all_logical_files: Vec<MsSqlLogicalFile>,
    start_idx: usize,
    data_dir: &str,
    log_dir: &str,
    work_dir: &Path,
    executor: &dyn StandbyTargetExecutor,
) -> Result<(Vec<MsSqlLogicalFile>, Vec<String>, Vec<Vec<usize>>), String> {
    let mut known_logical: HashMap<String, usize> = all_logical_files
        .iter()
        .enumerate()
        .map(|(i, lf)| (lf.logical_name.to_ascii_lowercase(), i))
        .collect();
    let mut per_step_new_indices: Vec<Vec<usize>> = vec![Vec::new(); files.len()];
    for idx in start_idx..files.len() {
        let step_meta = &steps[idx];
        let step_files = if !step_meta.logical_files.is_empty() {
            step_meta.logical_files.clone()
        } else {
            let sp = executor.translate_mssql_backup_path(Path::new(&files[idx].1), work_dir);
            executor.read_mssql_filelist(&sp).await.map_err(|err| {
                format!(
                    "Failed reading RESTORE FILELISTONLY for step {}/{}: {err}",
                    idx + 1,
                    files.len()
                )
            })?
        };
        for lf in step_files {
            let key = lf.logical_name.to_ascii_lowercase();
            if let Some(&existing_idx) = known_logical.get(&key) {
                // Track peak file allocation across FULL -> DIFF -> LOG steps so target volume
                // space guards account for file growth occurring after the base FULL (#114).
                if let Some(step_size) = lf.size_bytes {
                    let prev = all_logical_files[existing_idx].size_bytes.unwrap_or(0);
                    all_logical_files[existing_idx].size_bytes = Some(prev.max(step_size));
                }
            } else {
                let new_idx = all_logical_files.len();
                known_logical.insert(key, new_idx);
                all_logical_files.push(lf);
                per_step_new_indices[idx].push(new_idx);
            }
        }
    }
    let mut saw_primary_data = false;
    let relocated_dests: Vec<String> = all_logical_files
        .iter()
        .enumerate()
        .map(|(i, lf)| {
            build_relocate_dest_path(target_db, i, lf, data_dir, log_dir, &mut saw_primary_data)
        })
        .collect();
    Ok((all_logical_files, relocated_dests, per_step_new_indices))
}

pub(crate) fn append_mssql_move_clauses(
    sql: &str,
    new_indices: &[usize],
    all_logical_files: &[MsSqlLogicalFile],
    relocated_dests: &[String],
) -> Result<String, String> {
    let mut move_parts = Vec::with_capacity(new_indices.len());
    for &file_idx in new_indices {
        let lf = &all_logical_files[file_idx];
        let q_log = quote_literal(&lf.logical_name)
            .map_err(|e| format!("Invalid logical file name: {e}"))?;
        let q_dest = quote_literal(&relocated_dests[file_idx])
            .map_err(|e| format!("Invalid relocated path: {e}"))?;
        move_parts.push(format!("MOVE {q_log} TO {q_dest}"));
    }
    let trimmed = sql.trim_end();
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
    Ok(format!("{body}, {};", move_parts.join(", ")))
}

/// Validates that MS SQL relocation directories and `RESTORE FILELISTONLY` metadata are non-empty
/// and that NO relocated destination file path collides with a source production physical path (#114).
pub(crate) fn validate_mssql_relocated_moves(
    target_db: &str,
    logical_files: &[MsSqlLogicalFile],
    data_dir: &str,
    log_dir: &str,
) -> Result<(), String> {
    if data_dir.trim().is_empty() || log_dir.trim().is_empty() {
        return Err(
            "Target SQL Server relocation directories are empty — configure relocate_data_dir or InstanceDefaultDataPath before running isolated restore (#114)"
                .to_string(),
        );
    }
    if logical_files.is_empty() {
        return Err(
            "RESTORE FILELISTONLY returned 0 logical files; refusing isolated restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let mut saw_primary_data = false;
    for (idx, lf) in logical_files.iter().enumerate() {
        let dest =
            build_relocate_dest_path(target_db, idx, lf, data_dir, log_dir, &mut saw_primary_data);
        if dest.trim().eq_ignore_ascii_case(lf.physical_name.trim()) {
            return Err(format!(
                "Refusing isolated restore for '{target_db}': relocated file '{}' collides with source physical path '{}' (#114)",
                dest, lf.physical_name
            ));
        }
    }
    Ok(())
}

async fn resolve_mssql_relocate_dirs(
    task: &RestoreMirrorTaskConfig,
    executor: &dyn StandbyTargetExecutor,
) -> Result<(String, String), String> {
    if let Some(ref reloc) = task.relocate_data_dir {
        let s = reloc.to_string_lossy().trim().to_string();
        if !s.is_empty() {
            return Ok((s.clone(), s));
        }
    }
    let (data_dir, log_dir) = executor.query_mssql_default_dirs().await.map_err(|e| {
        format!(
            "Failed querying target SQL Server InstanceDefaultDataPath (configure relocate_data_dir explicitly): {e}"
        )
    })?;
    let data_clean = data_dir.trim().to_string();
    if data_clean.is_empty() {
        return Err(
            "Target SQL Server InstanceDefaultDataPath is NULL/empty and relocate_data_dir is not configured — refusing restore without WITH MOVE (#114)"
                .to_string(),
        );
    }
    let log_clean = if log_dir.trim().is_empty() {
        data_clean.clone()
    } else {
        log_dir.trim().to_string()
    };
    Ok((data_clean, log_clean))
}

fn save_standby_state_logged(state_store: &StandbyStateStore, data_dir: &Path) {
    if let Err(err) = state_store.save(data_dir) {
        warn!(error = %err, "Failed persisting standby_state.json (#113)");
    }
}

/// Executes Spur 1 (incremental Warm-Standby sync from WORM storage without requiring Server A's SQLite)
/// and Spur 2 (isolated `*_DB2WORM_Check` restore + `DBCC CHECKDB DATA_PURITY` / `pg_restore` with
/// guaranteed drop cleanup and real `RestoreTestRecord` recording).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: &SevenZipArchiver,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    Box::pin(execute_standby_task_with_executor_opt(
        task,
        target_conn,
        backend,
        Some(archiver),
        catalog,
        data_dir,
        archive_password,
        executor,
        force_verify,
        op_id,
    ))
    .await
}

/// Extended standby execution entrypoint accepting `Option<&SevenZipArchiver>` so `ArchiveFormat::None`
/// raw native `.bak`/`.trn`/`.dump` timelines sync cleanly even without 7-Zip installed (#115).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor_opt(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
) -> StandbyTaskRunSummary {
    Box::pin(execute_standby_task_with_executor_and_progress(
        task,
        target_conn,
        backend,
        archiver,
        catalog,
        data_dir,
        archive_password,
        executor,
        force_verify,
        op_id,
        None,
    ))
    .await
}

/// Full standby execution entrypoint with live phase/PID/staging progress and race-free
/// Point-of-No-Return cooperative cancellation (cancellable during reconstruction, download,
/// SHA-256 verification, and 7-Zip extraction; protected once SQL `RESTORE` / `CHECKDB` begins).
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor_and_progress(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyTaskRunSummary {
    Box::pin(execute_standby_task_with_executor_and_lzlab(
        task,
        target_conn,
        backend,
        archiver,
        None,
        catalog,
        data_dir,
        archive_password,
        executor,
        force_verify,
        op_id,
        progress,
    ))
    .await
}

/// Same as [`execute_standby_task_with_executor_and_progress`], also accepting an optional
/// external LZLab 0.7.2 (CLI 3) adapter for automatic `.lzf`/`.lzr` repair and `.lzl` extraction.
#[allow(clippy::too_many_arguments)]
pub async fn execute_standby_task_with_executor_and_lzlab(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyTaskRunSummary {
    let _progress_guard = StandbyProgressScopeGuard(progress);
    let mut summary = StandbyTaskRunSummary {
        operation_id: op_id,
        task_id: task.id.clone(),
        task_name: task.name.clone(),
        results: Vec::new(),
        succeeded_dbs: Vec::new(),
        failed_dbs: Vec::new(),
        alert_decision: "none".to_string(),
        cancelled: false,
    };

    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        summary.cancelled = true;
        summary.alert_decision = "cancelled".to_string();
        return summary;
    }

    let src_trimmed = task.source_database.trim();
    if src_trimmed.is_empty() {
        summary.failed_dbs.push((
            task.id.clone(),
            "Restore task source_database must not be empty (use '*' for all databases)."
                .to_string(),
        ));
        return summary;
    }

    if let Some(p) = progress {
        p.set_phase("reconstructing", Some(task.source_worm_subdir.clone()));
    }
    let report = match if let Some(p) = progress {
        tokio::select! {
            biased;
            () = p.wait_cancelled_while_unprotected() => {
                summary.cancelled = true;
                summary.alert_decision = "cancelled".to_string();
                return summary;
            }
            res = db2worm_restore::reconstruct_all_timelines_with_diagnostics(
                backend,
                &task.source_worm_subdir,
            ) => res,
        }
    } else {
        db2worm_restore::reconstruct_all_timelines_with_diagnostics(
            backend,
            &task.source_worm_subdir,
        )
        .await
    } {
        Ok(r) => r,
        Err(err) => {
            summary.failed_dbs.push((
                task.source_worm_subdir.clone(),
                format!(
                    "Failed to scan WORM storage '{}': {err}",
                    task.source_worm_subdir
                ),
            ));
            return summary;
        }
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        summary.cancelled = true;
        summary.alert_decision = "cancelled".to_string();
        return summary;
    }
    if let Some(storage_err) = report.diagnostics.iter().find(|d| d.is_storage_error) {
        summary.failed_dbs.push((
            task.source_worm_subdir.clone(),
            format!(
                "Transient/fatal WORM read error while scanning '{}': {} ({}); refusing standby sync to prevent LSN/state regression (#63)",
                task.source_worm_subdir, storage_err.rel_path, storage_err.reason
            ),
        ));
        return summary;
    }
    let timelines = report.timelines;

    let wildcard = src_trimmed == "*";
    let matching: Vec<_> = timelines
        .into_iter()
        .filter(|t| {
            t.engine == target_conn.engine
                && (wildcard
                    || db2worm_core::db_names_match(
                        target_conn.engine,
                        &t.database_name,
                        src_trimmed,
                    ))
        })
        .collect();

    if matching.is_empty() {
        summary.failed_dbs.push((
            task.source_database.clone(),
            format!(
                "No {:?} backups found in WORM folder '{}' matching '{}'",
                target_conn.engine, task.source_worm_subdir, task.source_database
            ),
        ));
        return summary;
    }

    let custom_target = task
        .target_database_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_inputs: Vec<(String, String)> = matching
        .iter()
        .map(|t| {
            let sk = t
                .source_id
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| t.database_name.clone());
            (
                db2worm_core::source_id_key(target_conn.engine, &sk),
                t.database_name.clone(),
            )
        })
        .collect();
    let resolved_targets =
        disambiguate_standby_targets(target_conn.engine, wildcard, custom_target, &target_inputs);
    let mut state_store = match StandbyStateStore::load_checked(data_dir) {
        Ok(store) => store,
        Err(err) => {
            let msg = format!(
                "Refusing standby sync because standby_state.json could not be loaded (failover fence preserved): {err}"
            );
            warn!(task_id = %task.id, error = %msg, "Standby state store unreadable/corrupt; failing closed (#14)");
            summary.failed_dbs.push((task.id.clone(), msg));
            return summary;
        }
    };
    let now_utc = Utc::now();

    let total_dbs = matching.len();
    for (db_idx, (timeline, mut target_db)) in
        matching.into_iter().zip(resolved_targets).enumerate()
    {
        if let Some(p) = progress {
            p.set_protected_phase(None);
            p.set_active_pid(None);
            p.set_staging_dir(None);
            if p.is_cancelled() {
                summary.cancelled = true;
                summary.alert_decision = "cancelled".to_string();
                break;
            }
            p.set_current_db(Some(timeline.database_name.clone()), db_idx, total_dbs);
        }
        let source_db = timeline.database_name.clone();
        let source_key = timeline
            .source_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| source_db.clone());

        let mut prev_state = state_store
            .get_for_engine(target_conn.engine, &task.id, &source_key)
            .cloned();
        // Preserve pre-upgrade PostgreSQL disambiguated target DB names computed from raw mixed-case
        // `source_id` hashes so upgrades keep syncing into the existing standby database (#65).
        if let Some(ref prev) = prev_state {
            let canon_key = db2worm_core::source_id_key(target_conn.engine, &source_key);
            let raw_suffix = format!("_{:06x}", fnv1a_32(&source_key) & 0x00ff_ffff);
            let canon_suffix = format!("_{:06x}", fnv1a_32(&canon_key) & 0x00ff_ffff);
            if raw_suffix != canon_suffix
                && let (Some(prev_base), Some(new_base)) = (
                    prev.target_database.strip_suffix(&raw_suffix),
                    target_db.strip_suffix(&canon_suffix),
                )
                && prev_base == new_base
            {
                target_db = prev.target_database.clone();
            }
        }
        // Also match failover fences keyed by `target_db` (created when promote ran without prior state, #70).
        if prev_state
            .as_ref()
            .is_none_or(|p| p.promoted_at_utc.is_none())
            && let Some(promoted_ts) = state_store
                .entries_for_task(&task.id)
                .into_iter()
                .filter(|e| {
                    db2worm_core::db_names_match(target_conn.engine, &e.target_database, &target_db)
                        && e.promoted_at_utc.is_some()
                })
                .filter_map(|e| e.promoted_at_utc)
                .max()
        {
            let mut fenced = prev_state.unwrap_or_else(|| {
                StandbyDbState::empty(
                    &task.id,
                    &source_key,
                    &source_db,
                    &target_db,
                    target_conn.engine,
                )
            });
            fenced.promoted_at_utc = Some(promoted_ts);
            prev_state = Some(fenced);
        }
        // When target SQL Server uses a shared `sql_server_staging_dir`, stage extracted files inside
        // `<data_dir>/staging/_standby_*` so the remote mount exposes them to SQL Server (#114).
        let work_dir = if target_conn.sql_server_staging_dir.is_some() {
            data_dir.join("staging").join(format!(
                "_standby_{op_id}_{}",
                sanitize_identifier(&source_db)
            ))
        } else {
            data_dir
                .join("standby_work")
                .join(format!("{op_id}_{}", sanitize_identifier(&source_db)))
        };
        let _cleanup_guard = StandbyWorkGuard(work_dir.clone());
        if let Some(p) = progress {
            p.set_staging_dir(Some(work_dir.clone()));
        }

        let db_result = match target_conn.engine {
            DatabaseEngine::MsSql => {
                execute_single_mssql_standby_db_with_progress(
                    task,
                    &timeline.manifests,
                    &timeline.manifest_dirs,
                    &source_db,
                    &source_key,
                    &target_db,
                    prev_state,
                    &mut state_store,
                    data_dir,
                    &work_dir,
                    backend,
                    archiver,
                    lzlab,
                    catalog,
                    archive_password,
                    executor,
                    force_verify,
                    now_utc,
                    op_id,
                    progress,
                )
                .await
            }
            DatabaseEngine::PostgreSql => {
                execute_single_postgres_standby_db_with_progress(
                    task,
                    &timeline.manifests,
                    &timeline.manifest_dirs,
                    &source_db,
                    &source_key,
                    &target_db,
                    prev_state,
                    &mut state_store,
                    data_dir,
                    &work_dir,
                    backend,
                    archiver,
                    lzlab,
                    catalog,
                    archive_password,
                    executor,
                    force_verify,
                    now_utc,
                    op_id,
                    progress,
                )
                .await
            }
        };

        if let Some(p) = progress {
            p.set_protected_phase(None);
            p.set_active_pid(None);
            p.set_staging_dir(None);
            p.set_current_db(None, db_idx + 1, total_dbs);
        }

        let was_cancelled = db_result.sync_action == "cancelled";
        if was_cancelled {
            summary.cancelled = true;
            summary.alert_decision = "cancelled".to_string();
            summary.results.push(db_result);
            break;
        }
        if let Some(ref err) = db_result.error {
            summary.failed_dbs.push((source_db.clone(), err.clone()));
        } else {
            summary.succeeded_dbs.push(source_db.clone());
        }
        summary.results.push(db_result);
        if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
            summary.cancelled = true;
            summary.alert_decision = "cancelled".to_string();
            break;
        }
    }

    save_standby_state_logged(&state_store, data_dir);
    summary
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn execute_single_mssql_standby_db(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
) -> StandbyDbRunResult {
    execute_single_mssql_standby_db_with_progress(
        task,
        manifests,
        manifest_dirs,
        source_db,
        source_key,
        target_db,
        prev_state,
        state_store,
        data_dir,
        work_dir,
        backend,
        archiver,
        None,
        catalog,
        archive_password,
        executor,
        force_verify,
        now_utc,
        op_id,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_mssql_standby_db_with_progress(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyDbRunResult {
    let make_cancelled = || StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action: "cancelled".to_string(),
        applied_steps: 0,
        covered_until_utc: None,
        checkdb_ran: false,
        checkdb_passed: None,
        checkdb_summary: None,
        error: None,
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return make_cancelled();
    }
    let on_pid_cb = |pid: Option<u32>| {
        if let Some(p) = progress {
            p.set_active_pid(pid);
        }
    };
    let on_phase_cb = |phase: &str, detail: Option<String>| {
        if let Some(p) = progress {
            p.set_phase(phase, detail);
        }
    };
    let on_warn_cb = |msg: &str| {
        warn!(operation_id = %op_id, db = source_db, "{msg}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "standby.lzlab_repaired",
                msg.to_string(),
            ));
        }
    };
    let stage_hooks = RestoreStageHooks {
        cancel_flag: progress.map(|p| p.cancel_handle().cancel_flag()),
        cancel_notify: progress.map(|p| p.cancel_handle().cancel_notify()),
        on_pid: progress.map(|_| &on_pid_cb as RestorePidCallback<'_>),
        on_phase: progress.map(|_| &on_phase_cb as RestorePhaseCallback<'_>),
        transfer_progress: make_transfer_progress_cb(progress),
        lzlab,
        on_warning: Some(&on_warn_cb as RestoreWarningCallback<'_>),
        disk_floor_bytes: executor.volume_reserve_bytes(),
    };
    let mut cur_state = prev_state.clone().unwrap_or_else(|| {
        StandbyDbState::empty(
            &task.id,
            source_key,
            source_db,
            target_db,
            DatabaseEngine::MsSql,
        )
    });
    cur_state.target_database = target_db.to_string();

    let plan = match build_mssql_plan_from_manifests(manifests, None) {
        Ok(p) => p,
        Err(err) => {
            let hint = build_mssql_best_reachable_from_manifests(manifests, None)
                .ok()
                .map(|b| {
                    format!(
                        " (best intact fallback: {})",
                        b.plan.covered_until_utc.to_rfc3339()
                    )
                })
                .unwrap_or_default();
            let msg = format!("Broken MS SQL backup chain for '{source_db}': {err}{hint}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "chain_error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let full_step = &plan.steps[0];
    let latest_step = plan.steps.last().unwrap_or(full_step);
    let latest_backup_id = manifests
        .iter()
        .find(|m| m.archive_file_name == latest_step.file_path)
        .map(|m| m.backup_id.to_string());

    let db_state = match executor.query_mssql_db_state(target_db).await {
        Ok(s) => s,
        Err(err) => {
            let msg = format!("Failed querying state of target DB '{target_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    if let Some(ref prev) = prev_state
        && opt_eq_ignore_ascii_case(
            prev.applied_full_guid.as_deref(),
            &full_step.backup_set_guid,
        )
        && opt_eq_ignore_ascii_case(
            prev.applied_recovery_fork_id.as_deref(),
            &full_step.recovery_fork_id,
        )
        && let Some(prev_lsn) = prev
            .applied_last_lsn
            .as_deref()
            .and_then(|s| s.parse::<u128>().ok())
        && latest_step.last_lsn < prev_lsn
    {
        let msg = format!(
            "Refusing standby sync for '{source_db}': latest visible LSN ({}) is behind applied LSN ({prev_lsn}); refusing cursor regression (#63)",
            latest_step.last_lsn
        );
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(msg.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "error".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(msg),
        };
    }

    let decision = plan_incremental_standby_sync(
        &plan,
        prev_state.as_ref(),
        db_state.clone(),
        task.restore_mode,
    );

    let mut reusable_full_chain: Option<Vec<(BackupKind, String)>> = None;
    let mut cached_dirs: Option<(String, String)> = None;
    let mut cached_logical_files: Option<Vec<MsSqlLogicalFile>> = None;
    let mut sync_action = "up_to_date".to_string();
    let mut applied_steps = 0usize;

    let sync_res: Result<(), PreCommitError> = match decision {
        StandbySyncDecision::UpToDate => Ok(()),
        StandbySyncDecision::RefusedPromotedOrOnline { reason } => {
            sync_action = "refused_promoted".to_string();
            warn!(task_id = %task.id, db = target_db, reason = %reason, "Refused automatic standby sync due to failover fence (#113)");
            Err(PreCommitError::Failed(reason))
        }
        StandbySyncDecision::TransitionToStandby => {
            sync_action = "mode_transition".to_string();
            match resolve_mssql_relocate_dirs(task, executor).await {
                Err(e) => Err(PreCommitError::Failed(e)),
                Ok((data_d, log_d)) => {
                    cached_dirs = Some((data_d.clone(), log_d));
                    let undo = build_standby_undo_path(&data_d, target_db);
                    match (quote_ident(target_db), quote_literal(&undo)) {
                        (Ok(q_db), Ok(q_undo)) => {
                            if !enter_restore_point_of_no_return(
                                progress,
                                "restoring_db",
                                Some(target_db.to_string()),
                            ) {
                                Err(PreCommitError::Cancelled)
                            } else {
                                let sql = format!(
                                    "USE [master]; RESTORE DATABASE {q_db} WITH STANDBY = {q_undo};"
                                );
                                match executor.execute_mssql_sql(&sql).await {
                                    Ok(()) => {
                                        cur_state.applied_restore_mode =
                                            Some(RestoreMirrorMode::Standby);
                                        applied_steps = 1;
                                        Ok(())
                                    }
                                    Err(e) => Err(PreCommitError::Failed(e)),
                                }
                            }
                        }
                        (Err(e), _) | (_, Err(e)) => Err(PreCommitError::Failed(e.to_string())),
                    }
                }
            }
        }
        StandbySyncDecision::ApplyIncremental { steps } => {
            sync_action = "incremental".to_string();
            let prefix_len = plan.steps.len().saturating_sub(steps.len());
            let mut seeded_files: Vec<MsSqlLogicalFile> = Vec::new();
            let mut seen_seed = std::collections::HashSet::new();
            for prev_step in &plan.steps[..prefix_len] {
                for lf in &prev_step.logical_files {
                    if seen_seed.insert(lf.logical_name.to_ascii_lowercase()) {
                        seeded_files.push(lf.clone());
                    }
                }
            }
            if seeded_files.is_empty()
                && let Some(ref prev) = prev_state
            {
                seeded_files = prev.applied_logical_files.clone();
            }
            let mut applied_lf = seeded_files.clone();
            let sub_plan = RestorePlan {
                database_name: plan.database_name.clone(),
                steps,
                stop_at_utc: None,
                covered_until_utc: plan.covered_until_utc,
            };
            let sync_dir = work_dir.join("sync");
            let extracted = stage_and_decrypt_chain_with_hooks(
                backend,
                &task.source_worm_subdir,
                manifests,
                Some(manifest_dirs),
                &sub_plan,
                archiver,
                archive_password,
                &sync_dir,
                &stage_hooks,
            )
            .await
            .map_err(|e| match e {
                RestoreError::Cancelled => PreCommitError::Cancelled,
                other => PreCommitError::Failed(format!(
                    "Failed staging incremental chain for '{source_db}': {other}"
                )),
            });
            if let Some(p) = progress {
                p.clear_transfer_progress();
            }
            match extracted {
                Err(e) => Err(e),
                Ok(files) => match resolve_mssql_relocate_dirs(task, executor).await {
                    Err(e) => Err(PreCommitError::Failed(e)),
                    Ok((data_d, log_d)) => {
                        cached_dirs = Some((data_d.clone(), log_d.clone()));
                        let step_moves = if seeded_files.is_empty() {
                            warn!(
                                task_id = %task.id,
                                db = target_db,
                                "Legacy standby state and manifests lack logical_files; skipping incremental WITH MOVE discovery until next FULL reseed (#70)"
                            );
                            Ok(None)
                        } else {
                            let check_source_collision = !source_db.eq_ignore_ascii_case(target_db)
                                && executor
                                    .query_mssql_db_state(source_db)
                                    .await
                                    .is_ok_and(|s| s != TargetDbState::NotFound);
                            discover_added_step_files(
                                target_db,
                                &files,
                                &sub_plan.steps,
                                seeded_files,
                                0,
                                &data_d,
                                &log_d,
                                work_dir,
                                executor,
                            )
                            .await
                            .and_then(|(all_lf, dests, per_step)| {
                                if per_step.iter().any(|v| !v.is_empty()) {
                                    validate_mssql_disaster_relocated_moves(
                                        target_db,
                                        &all_lf,
                                        &data_d,
                                        &log_d,
                                        check_source_collision,
                                    )?;
                                }
                                Ok(Some((all_lf, dests, per_step)))
                            })
                        };
                        match step_moves {
                            Err(e) => Err(PreCommitError::Failed(e)),
                            Ok(moves_opt) => {
                                // POINT OF NO RETURN: atomically lock out cancel before touching target DB!
                                if !enter_restore_point_of_no_return(
                                    progress,
                                    "restoring_db",
                                    Some(target_db.to_string()),
                                ) {
                                    Err(PreCommitError::Cancelled)
                                } else {
                                    let mut step_err: Option<String> = None;
                                    if matches!(
                                        db_state,
                                        TargetDbState::Online | TargetDbState::Standby
                                    ) && let Err(e) =
                                        executor.disconnect_mssql_sessions(target_db).await
                                    {
                                        step_err = Some(e);
                                    }
                                    if step_err.is_none() {
                                        for (idx, (kind, local_path)) in files.iter().enumerate() {
                                            let is_last = idx + 1 == files.len();
                                            let recovery = step_recovery_for_mode(
                                                task.restore_mode,
                                                is_last,
                                                &data_d,
                                                target_db,
                                            );
                                            let server_path = executor.translate_mssql_backup_path(
                                                Path::new(local_path),
                                                work_dir,
                                            );
                                            let step_meta = &sub_plan.steps[idx];
                                            let use_checksum =
                                                step_meta.has_backup_checksums.unwrap_or(true);
                                            let mut sql =
                                                match build_mssql_restore_step_sql_with_checksum(
                                                    target_db,
                                                    *kind,
                                                    &server_path,
                                                    &recovery,
                                                    false,
                                                    use_checksum,
                                                    &[],
                                                    None,
                                                    None,
                                                ) {
                                                    Ok(s) => s,
                                                    Err(e) => {
                                                        step_err = Some(e.to_string());
                                                        break;
                                                    }
                                                };
                                            if let Some((ref all_lf, ref dests, ref per_step)) =
                                                moves_opt
                                                && !per_step[idx].is_empty()
                                            {
                                                match append_mssql_move_clauses(
                                                    &sql,
                                                    &per_step[idx],
                                                    all_lf,
                                                    dests,
                                                ) {
                                                    Ok(updated) => sql = updated,
                                                    Err(e) => {
                                                        step_err = Some(e);
                                                        break;
                                                    }
                                                }
                                            }
                                            if let Err(e) = executor.execute_mssql_sql(&sql).await {
                                                step_err = Some(e);
                                                break;
                                            }
                                            // Persist per-step LSN immediately so mid-chain failure never wedges in Msg 4326 (#113)!
                                            applied_steps += 1;
                                            cur_state.applied_full_guid =
                                                Some(full_step.backup_set_guid.clone());
                                            cur_state.applied_recovery_fork_id =
                                                Some(full_step.recovery_fork_id.clone());
                                            cur_state.applied_last_lsn =
                                                Some(step_meta.last_lsn.to_string());
                                            cur_state.covered_until_utc =
                                                Some(step_meta.backup_finish_utc);
                                            cur_state.applied_restore_mode = Some(if is_last {
                                                task.restore_mode
                                            } else {
                                                RestoreMirrorMode::NoRecovery
                                            });
                                            cur_state.last_applied_steps = applied_steps;
                                            if let Some((ref all_lf, _, ref per_step)) = moves_opt {
                                                for &fi in &per_step[idx] {
                                                    applied_lf.push(all_lf[fi].clone());
                                                }
                                            }
                                            if !applied_lf.is_empty() {
                                                cur_state.applied_logical_files =
                                                    applied_lf.clone();
                                            }
                                            state_store.upsert(cur_state.clone());
                                            save_standby_state_logged(state_store, data_dir);
                                        }
                                    }
                                    match step_err {
                                        Some(e) => Err(PreCommitError::Failed(e)),
                                        None => Ok(()),
                                    }
                                }
                            }
                        }
                    }
                },
            }
        }
        StandbySyncDecision::FullReseed { reason, steps: _ } => {
            sync_action = "full_reseed".to_string();
            info!(task_id = %task.id, db = source_db, target = target_db, reason = %reason, "Re-seeding warm-standby database from FULL");
            if db_state != TargetDbState::NotFound && !task.overwrite_existing {
                Err(PreCommitError::Failed(format!(
                    "Target database '{target_db}' already exists ({db_state:?}) and overwrite_existing = false"
                )))
            } else {
                let sync_dir = work_dir.join("sync");
                let extracted = stage_and_decrypt_chain_with_hooks(
                    backend,
                    &task.source_worm_subdir,
                    manifests,
                    Some(manifest_dirs),
                    &plan,
                    archiver,
                    archive_password,
                    &sync_dir,
                    &stage_hooks,
                )
                .await
                .map_err(|e| match e {
                    RestoreError::Cancelled => PreCommitError::Cancelled,
                    other => PreCommitError::Failed(format!(
                        "Failed staging FULL chain for '{source_db}': {other}"
                    )),
                });
                if let Some(p) = progress {
                    p.clear_transfer_progress();
                }
                match extracted {
                    Err(e) => Err(e),
                    Ok(files) => match resolve_mssql_relocate_dirs(task, executor).await {
                        Err(e) => Err(PreCommitError::Failed(e)),
                        Ok((data_d, log_d)) => {
                            cached_dirs = Some((data_d.clone(), log_d.clone()));
                            let first_server_path = executor
                                .translate_mssql_backup_path(Path::new(&files[0].1), work_dir);
                            let lf_res = if full_step.logical_files.is_empty() {
                                executor.read_mssql_filelist(&first_server_path).await
                            } else {
                                Ok(full_step.logical_files.clone())
                            };
                            match lf_res {
                                Err(e) => Err(PreCommitError::Failed(e)),
                                Ok(logical_files) => {
                                    cached_logical_files = Some(logical_files.clone());
                                    let check_source_collision = !source_db
                                        .eq_ignore_ascii_case(target_db)
                                        && executor
                                            .query_mssql_db_state(source_db)
                                            .await
                                            .is_ok_and(|s| s != TargetDbState::NotFound);
                                    let reseed_moves = discover_added_step_files(
                                        target_db,
                                        &files,
                                        &plan.steps,
                                        logical_files.clone(),
                                        1,
                                        &data_d,
                                        &log_d,
                                        work_dir,
                                        executor,
                                    )
                                    .await
                                    .and_then(|(all_lf, dests, per_step)| {
                                        validate_mssql_disaster_relocated_moves(
                                            target_db,
                                            &all_lf,
                                            &data_d,
                                            &log_d,
                                            check_source_collision,
                                        )?;
                                        Ok((all_lf, dests, per_step))
                                    });
                                    match reseed_moves {
                                        Err(e) => Err(PreCommitError::Failed(e)),
                                        Ok((all_lf, dests, per_step)) => {
                                            if let Err(e) = check_mssql_target_volume_space(
                                                executor,
                                                &all_lf,
                                                &dests,
                                                &data_d,
                                                &log_d,
                                                if db_state != TargetDbState::NotFound {
                                                    Some(target_db)
                                                } else {
                                                    None
                                                },
                                            )
                                            .await
                                            {
                                                Err(PreCommitError::Failed(e))
                                            } else if !enter_restore_point_of_no_return(
                                                progress,
                                                "restoring_db",
                                                Some(target_db.to_string()),
                                            ) {
                                                Err(PreCommitError::Cancelled)
                                            } else {
                                                let mut step_err: Option<String> = None;
                                                if matches!(
                                                    db_state,
                                                    TargetDbState::Online | TargetDbState::Standby
                                                ) && let Err(e) = executor
                                                    .disconnect_mssql_sessions(target_db)
                                                    .await
                                                {
                                                    step_err = Some(e);
                                                }
                                                if step_err.is_none() {
                                                    let mut applied_lf = logical_files.clone();
                                                    for (idx, (kind, local_path)) in
                                                        files.iter().enumerate()
                                                    {
                                                        let is_first = idx == 0;
                                                        let is_last = idx + 1 == files.len();
                                                        let recovery = step_recovery_for_mode(
                                                            task.restore_mode,
                                                            is_last,
                                                            &data_d,
                                                            target_db,
                                                        );
                                                        let server_path = executor
                                                            .translate_mssql_backup_path(
                                                                Path::new(local_path),
                                                                work_dir,
                                                            );
                                                        let step_meta = &plan.steps[idx];
                                                        let use_checksum = step_meta
                                                            .has_backup_checksums
                                                            .unwrap_or(true);
                                                        let mut sql =
                                                            match build_mssql_restore_step_sql_with_checksum(
                                                                target_db,
                                                                *kind,
                                                                &server_path,
                                                                &recovery,
                                                                is_first && task.overwrite_existing,
                                                                use_checksum,
                                                                if is_first {
                                                                    logical_files.as_slice()
                                                                } else {
                                                                    &[]
                                                                },
                                                                Some(&data_d),
                                                                Some(&log_d),
                                                            ) {
                                                                Ok(s) => s,
                                                                Err(e) => {
                                                                    step_err = Some(e.to_string());
                                                                    break;
                                                                }
                                                            };
                                                        if !is_first && !per_step[idx].is_empty() {
                                                            match append_mssql_move_clauses(
                                                                &sql,
                                                                &per_step[idx],
                                                                &all_lf,
                                                                &dests,
                                                            ) {
                                                                Ok(updated) => sql = updated,
                                                                Err(e) => {
                                                                    step_err = Some(e);
                                                                    break;
                                                                }
                                                            }
                                                        }
                                                        if let Err(e) =
                                                            executor.execute_mssql_sql(&sql).await
                                                        {
                                                            step_err = Some(e);
                                                            break;
                                                        }
                                                        // Persist per-step LSN immediately (#113)!
                                                        applied_steps += 1;
                                                        cur_state.applied_full_guid =
                                                            Some(full_step.backup_set_guid.clone());
                                                        cur_state.applied_recovery_fork_id = Some(
                                                            full_step.recovery_fork_id.clone(),
                                                        );
                                                        cur_state.applied_last_lsn =
                                                            Some(step_meta.last_lsn.to_string());
                                                        cur_state.covered_until_utc =
                                                            Some(step_meta.backup_finish_utc);
                                                        cur_state.applied_restore_mode =
                                                            Some(if is_last {
                                                                task.restore_mode
                                                            } else {
                                                                RestoreMirrorMode::NoRecovery
                                                            });
                                                        cur_state.last_applied_steps =
                                                            applied_steps;
                                                        if !is_first {
                                                            for &fi in &per_step[idx] {
                                                                applied_lf.push(all_lf[fi].clone());
                                                            }
                                                        }
                                                        cur_state.applied_logical_files =
                                                            applied_lf.clone();
                                                        state_store.upsert(cur_state.clone());
                                                        save_standby_state_logged(
                                                            state_store,
                                                            data_dir,
                                                        );
                                                    }
                                                }
                                                match step_err {
                                                    Some(e) => Err(PreCommitError::Failed(e)),
                                                    None => {
                                                        reusable_full_chain = Some(files);
                                                        Ok(())
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                }
            }
        }
    };

    match sync_res {
        Err(PreCommitError::Cancelled) => {
            return make_cancelled();
        }
        Err(PreCommitError::Failed(err)) => {
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(err.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action,
                applied_steps,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(err),
            };
        }
        Ok(()) => {}
    }

    // Commit Spur 1 progress immediately so Spur 2 failures never lose standby LSN cursor,
    // without overwriting cursor on UpToDate or clearing an active CHECKDB corruption error (#55, #63).
    if sync_action != "up_to_date" {
        cur_state.applied_full_guid = Some(full_step.backup_set_guid.clone());
        cur_state.applied_recovery_fork_id = Some(full_step.recovery_fork_id.clone());
        cur_state.applied_last_lsn = Some(latest_step.last_lsn.to_string());
        cur_state.applied_backup_id = latest_backup_id;
        cur_state.covered_until_utc = Some(plan.covered_until_utc);
        cur_state.applied_restore_mode = Some(task.restore_mode);
    }
    cur_state.last_sync_utc = Some(now_utc);
    cur_state.last_applied_steps = applied_steps;
    if has_active_checkdb_failure(&cur_state, &full_step.backup_set_guid) {
        if cur_state.last_error.is_none() {
            cur_state.last_error = cur_state.last_checkdb_summary.clone();
        }
    } else {
        cur_state.last_error = None;
    }

    // Spur 1 is safely committed; release Point-of-No-Return protection before Spur 2 staging so
    // an operator can still cancel a separate CHECKDB download/extract before its DB commit starts.
    if let Some(p) = progress {
        p.set_protected_phase(None);
    }

    // Spur 2: Isolated nightly / post-FULL restore + DBCC CHECKDB (DATA_PURITY) + guaranteed DROP!
    let mut checkdb_ran = false;
    let mut checkdb_passed = None;
    let mut checkdb_summary = None;
    let mut final_error = None;

    if !progress.is_some_and(crate::JobProgressHandle::is_cancelled)
        && should_run_checkdb(
            task,
            prev_state.as_ref(),
            &full_step.backup_set_guid,
            force_verify,
            now_utc,
        )
    {
        let check_started = Instant::now();
        let check_db =
            build_safe_verification_db_name(target_db, DatabaseEngine::MsSql, "_DB2WORM_Check");
        let check_res: Result<(CheckDbReport, usize), PreCommitError> = async {
            let files = if let Some(reused) = reusable_full_chain {
                reused
            } else {
                let verify_dir = work_dir.join("verify");
                let staged = stage_and_decrypt_chain_with_hooks(
                    backend,
                    &task.source_worm_subdir,
                    manifests,
                    Some(manifest_dirs),
                    &plan,
                    archiver,
                    archive_password,
                    &verify_dir,
                    &stage_hooks,
                )
                .await;
                if let Some(p) = progress {
                    p.clear_transfer_progress();
                }
                staged.map_err(|e| match e {
                    RestoreError::Cancelled => PreCommitError::Cancelled,
                    other => PreCommitError::Failed(format!(
                        "Failed staging chain for CHECKDB on '{source_db}': {other}"
                    )),
                })?
            };
            let (data_d, log_d) = match cached_dirs {
                Some(pair) => pair,
                None => resolve_mssql_relocate_dirs(task, executor)
                    .await
                    .map_err(PreCommitError::Failed)?,
            };
            let first_server_path =
                executor.translate_mssql_backup_path(Path::new(&files[0].1), work_dir);
            let logical_files = match cached_logical_files {
                Some(lf) => lf,
                None if !full_step.logical_files.is_empty() => full_step.logical_files.clone(),
                None => executor
                    .read_mssql_filelist(&first_server_path)
                    .await
                    .map_err(PreCommitError::Failed)?,
            };
            let (check_all_lf, check_dests, check_per_step) = discover_added_step_files(
                &check_db,
                &files,
                &plan.steps,
                logical_files.clone(),
                1,
                &data_d,
                &log_d,
                work_dir,
                executor,
            )
            .await
            .map_err(PreCommitError::Failed)?;
            validate_mssql_relocated_moves(&check_db, &check_all_lf, &data_d, &log_d)
                .map_err(PreCommitError::Failed)?;
            check_mssql_target_volume_space(
                executor,
                &check_all_lf,
                &check_dests,
                &data_d,
                &log_d,
                Some(&check_db),
            )
            .await
            .map_err(PreCommitError::Failed)?;

            // POINT OF NO RETURN for Spur 2 CHECKDB restore/drop!
            if !enter_restore_point_of_no_return(progress, "checkdb", Some(check_db.clone())) {
                return Err(PreCommitError::Cancelled);
            }

            // Clean any leftover check DB from a prior hard crash before restoring (propagating errors, #114).
            if executor
                .query_mssql_db_state(&check_db)
                .await
                .map_err(PreCommitError::Failed)?
                != TargetDbState::NotFound
            {
                executor
                    .drop_mssql_database(&check_db)
                    .await
                    .map_err(PreCommitError::Failed)?;
            }

            let inner = async {
                for (idx, (kind, local_path)) in files.iter().enumerate() {
                    let is_first = idx == 0;
                    let is_last = idx + 1 == files.len();
                    let recovery = if is_last {
                        MsSqlStepRecovery::Recovery
                    } else {
                        MsSqlStepRecovery::NoRecovery
                    };
                    let server_path =
                        executor.translate_mssql_backup_path(Path::new(local_path), work_dir);
                    let use_checksum = plan.steps[idx].has_backup_checksums.unwrap_or(true);
                    let mut sql = build_mssql_restore_step_sql_with_checksum(
                        &check_db,
                        *kind,
                        &server_path,
                        &recovery,
                        false,
                        use_checksum,
                        if is_first {
                            logical_files.as_slice()
                        } else {
                            &[]
                        },
                        Some(&data_d),
                        Some(&log_d),
                    )
                    .map_err(|e| e.to_string())?;
                    if !is_first && !check_per_step[idx].is_empty() {
                        sql = append_mssql_move_clauses(
                            &sql,
                            &check_per_step[idx],
                            &check_all_lf,
                            &check_dests,
                        )?;
                    }
                    executor.execute_mssql_sql(&sql).await?;
                }
                executor.run_mssql_checkdb(&check_db).await
            }
            .await;

            // ALWAYS drop temporary verification DB whether restore/CHECKDB succeeded or failed!
            if let Err(drop_err) = executor.drop_mssql_database(&check_db).await {
                warn!(check_db = %check_db, error = %drop_err, "Failed dropping temporary CHECKDB database");
            }
            inner
                .map(|report| (report, files.len()))
                .map_err(PreCommitError::Failed)
        }
        .await;

        let duration_secs = check_started.elapsed().as_secs();
        let attempted_at = Utc::now();

        match check_res {
            Err(PreCommitError::Cancelled) => {
                // Operator cancelled Spur 2 before CHECKDB DB restore started:
                // preserve Spur 1 state cleanly without recording a fake CHECKDB failure.
                if sync_action == "up_to_date" {
                    state_store.upsert(cur_state);
                    save_standby_state_logged(state_store, data_dir);
                    return make_cancelled();
                }
            }
            Ok((report, files_restored)) => {
                checkdb_ran = true;
                cur_state.last_attempted_checkdb_full_guid =
                    Some(full_step.backup_set_guid.clone());
                cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                let passed = report.passed;
                let summary_text = if passed {
                    format!(
                        "Live MS SQL restore + DBCC CHECKDB (DATA_PURITY) passed for '{source_db}' via '{check_db}' ({files_restored} file(s), 0 errors) in {duration_secs}s"
                    )
                } else {
                    format!(
                        "DBCC CHECKDB CORRUPTION DETECTED on '{source_db}' ({} issue(s)): {}",
                        report.issues.len(),
                        report.summary
                    )
                };
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    plan.covered_until_utc,
                    duration_secs,
                    files_restored,
                    passed,
                    &summary_text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(passed);
                cur_state.last_checkdb_summary = Some(summary_text.clone());
                if passed {
                    cur_state.verified_full_guid = Some(full_step.backup_set_guid.clone());
                    cur_state.last_error = None;
                } else {
                    cur_state.last_error = Some(summary_text.clone());
                    final_error = Some(summary_text.clone());
                }
                checkdb_passed = Some(passed);
                checkdb_summary = Some(summary_text);
            }
            Err(PreCommitError::Failed(err)) => {
                checkdb_ran = true;
                cur_state.last_attempted_checkdb_full_guid =
                    Some(full_step.backup_set_guid.clone());
                cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                let summary_text = format!(
                    "Isolated restore / DBCC CHECKDB failed for '{source_db}' in {duration_secs}s: {err}"
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    plan.covered_until_utc,
                    duration_secs,
                    plan.steps.len(),
                    false,
                    &summary_text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(false);
                cur_state.last_checkdb_summary = Some(summary_text.clone());
                cur_state.last_error = Some(summary_text.clone());
                checkdb_passed = Some(false);
                checkdb_summary = Some(summary_text.clone());
                final_error = Some(summary_text);
            }
        }
    }

    state_store.upsert(cur_state);
    save_standby_state_logged(state_store, data_dir);

    StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action,
        applied_steps,
        covered_until_utc: Some(plan.covered_until_utc.to_rfc3339()),
        checkdb_ran,
        checkdb_passed,
        checkdb_summary,
        error: final_error,
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn execute_single_postgres_standby_db(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
) -> StandbyDbRunResult {
    execute_single_postgres_standby_db_with_progress(
        task,
        manifests,
        manifest_dirs,
        source_db,
        source_key,
        target_db,
        prev_state,
        state_store,
        data_dir,
        work_dir,
        backend,
        archiver,
        None,
        catalog,
        archive_password,
        executor,
        force_verify,
        now_utc,
        op_id,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_single_postgres_standby_db_with_progress(
    task: &RestoreMirrorTaskConfig,
    manifests: &[BackupManifest],
    manifest_dirs: &HashMap<BackupId, String>,
    source_db: &str,
    source_key: &str,
    target_db: &str,
    prev_state: Option<StandbyDbState>,
    state_store: &mut StandbyStateStore,
    data_dir: &Path,
    work_dir: &Path,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    force_verify: bool,
    now_utc: DateTime<Utc>,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> StandbyDbRunResult {
    let make_cancelled = || StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action: "cancelled".to_string(),
        applied_steps: 0,
        covered_until_utc: None,
        checkdb_ran: false,
        checkdb_passed: None,
        checkdb_summary: None,
        error: None,
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return make_cancelled();
    }
    let on_pid_cb = |pid: Option<u32>| {
        if let Some(p) = progress {
            p.set_active_pid(pid);
        }
    };
    let on_phase_cb = |phase: &str, detail: Option<String>| {
        if let Some(p) = progress {
            p.set_phase(phase, detail);
        }
    };
    let on_warn_cb = |msg: &str| {
        warn!(operation_id = %op_id, db = source_db, "{msg}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "standby.lzlab_repaired",
                msg.to_string(),
            ));
        }
    };
    let stage_hooks = RestoreStageHooks {
        cancel_flag: progress.map(|p| p.cancel_handle().cancel_flag()),
        cancel_notify: progress.map(|p| p.cancel_handle().cancel_notify()),
        on_pid: progress.map(|_| &on_pid_cb as RestorePidCallback<'_>),
        on_phase: progress.map(|_| &on_phase_cb as RestorePhaseCallback<'_>),
        transfer_progress: make_transfer_progress_cb(progress),
        lzlab,
        on_warning: Some(&on_warn_cb as RestoreWarningCallback<'_>),
        disk_floor_bytes: executor.volume_reserve_bytes(),
    };
    let mut cur_state = prev_state.clone().unwrap_or_else(|| {
        StandbyDbState::empty(
            &task.id,
            source_key,
            source_db,
            target_db,
            DatabaseEngine::PostgreSql,
        )
    });
    cur_state.target_database = target_db.to_string();

    if let Some(promoted_at) = cur_state.promoted_at_utc {
        let msg = format!(
            "Standby database '{target_db}' was promoted at {} (failover fence active); refusing automatic overwrite.",
            promoted_at.to_rfc3339()
        );
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(msg.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "refused_promoted".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(msg),
        };
    }

    let manifest = match select_latest_postgres_manifest(manifests, None) {
        Ok(m) => m,
        Err(err) => {
            let msg = format!("No PostgreSQL backup found for '{source_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let latest_id = manifest.backup_id.to_string();
    let target_changed = prev_state
        .as_ref()
        .is_some_and(|p| !p.target_database.trim().is_empty() && p.target_database != target_db);
    if target_changed {
        // Invalidate inherited restore cursor/CHECKDB fields before any failure path can persist
        // `cur_state` with the new `target_database`, so retries never falsely report `up_to_date` (#65).
        cur_state.applied_backup_id = None;
        cur_state.covered_until_utc = None;
        cur_state.verified_full_guid = None;
        cur_state.last_checkdb_utc = None;
        cur_state.last_checkdb_passed = None;
        cur_state.last_checkdb_summary = None;
        cur_state.last_attempted_checkdb_full_guid = None;
        cur_state.last_attempted_checkdb_utc = None;
    }
    let up_to_date = !target_changed
        && prev_state
            .as_ref()
            .is_some_and(|p| p.applied_backup_id.as_deref() == Some(latest_id.as_str()));
    if !target_changed
        && !up_to_date
        && let Some(prev_ts) = prev_state.as_ref().and_then(|p| p.covered_until_utc)
        && manifest.created_at_utc < prev_ts
    {
        let msg = format!(
            "Refusing PostgreSQL standby rollback for '{source_db}': latest visible dump ({}) is older than applied dump ({}) (#63)",
            manifest.created_at_utc.to_rfc3339(),
            prev_ts.to_rfc3339()
        );
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_error = Some(msg.clone());
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "error".to_string(),
            applied_steps: 0,
            covered_until_utc: None,
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: Some(msg),
        };
    }
    let verify_prev = (!target_changed).then_some(prev_state.as_ref()).flatten();
    let need_verify = should_run_checkdb(task, verify_prev, &latest_id, force_verify, now_utc);

    if up_to_date && !need_verify {
        cur_state.last_sync_utc = Some(now_utc);
        cur_state.last_applied_steps = 0;
        if has_active_checkdb_failure(&cur_state, &latest_id) {
            if cur_state.last_error.is_none() {
                cur_state.last_error = cur_state.last_checkdb_summary.clone();
            }
        } else {
            cur_state.last_error = None;
        }
        state_store.upsert(cur_state);
        save_standby_state_logged(state_store, data_dir);
        return StandbyDbRunResult {
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            sync_action: "up_to_date".to_string(),
            applied_steps: 0,
            covered_until_utc: Some(manifest.created_at_utc.to_rfc3339()),
            checkdb_ran: false,
            checkdb_passed: None,
            checkdb_summary: None,
            error: None,
        };
    }

    let dump_stage_res = stage_and_decrypt_postgres_dump_with_hooks(
        backend,
        &task.source_worm_subdir,
        manifest,
        Some(manifest_dirs),
        archiver,
        archive_password,
        work_dir,
        &stage_hooks,
    )
    .await;
    if let Some(p) = progress {
        p.clear_transfer_progress();
    }
    let dump_path = match dump_stage_res {
        Ok((dump, _)) => dump,
        Err(RestoreError::Cancelled) => return make_cancelled(),
        Err(err) => {
            let msg = format!("Failed staging PostgreSQL dump for '{source_db}': {err}");
            cur_state.last_sync_utc = Some(now_utc);
            cur_state.last_error = Some(msg.clone());
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return StandbyDbRunResult {
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                sync_action: "error".to_string(),
                applied_steps: 0,
                covered_until_utc: None,
                checkdb_ran: false,
                checkdb_passed: None,
                checkdb_summary: None,
                error: Some(msg),
            };
        }
    };

    let mut sync_action = "up_to_date".to_string();
    let mut applied_steps = 0usize;
    let mut checkdb_ran = false;
    let mut checkdb_passed = None;
    let mut checkdb_summary = None;
    let mut final_error = None;

    if !up_to_date {
        // POINT OF NO RETURN: lock out operator cancellation before pg_restore modifies target DB!
        if !enter_restore_point_of_no_return(progress, "restoring_db", Some(target_db.to_string()))
        {
            return make_cancelled();
        }
        sync_action = "pg_restore".to_string();
        let sync_started = Instant::now();
        match executor
            .restore_and_verify_postgres(
                target_db,
                Path::new(&dump_path),
                task.overwrite_existing,
                false,
            )
            .await
        {
            Err(err) => {
                let duration_secs = sync_started.elapsed().as_secs();
                cur_state.last_sync_utc = Some(now_utc);
                cur_state.last_error = Some(err.clone());
                if need_verify {
                    let attempted_at = Utc::now();
                    cur_state.last_attempted_checkdb_full_guid = Some(latest_id);
                    cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_passed = Some(false);
                    cur_state.last_checkdb_summary = Some(err.clone());
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        manifest.created_at_utc,
                        duration_secs,
                        1,
                        false,
                        &err,
                    );
                }
                state_store.upsert(cur_state);
                save_standby_state_logged(state_store, data_dir);
                return StandbyDbRunResult {
                    source_database: source_db.to_string(),
                    target_database: target_db.to_string(),
                    sync_action,
                    applied_steps: 0,
                    covered_until_utc: None,
                    checkdb_ran: need_verify,
                    checkdb_passed: need_verify.then_some(false),
                    checkdb_summary: need_verify.then(|| err.clone()),
                    error: Some(err),
                };
            }
            Ok(detail) => {
                let duration_secs = sync_started.elapsed().as_secs();
                applied_steps = 1;
                cur_state.applied_backup_id = Some(latest_id.clone());
                cur_state.covered_until_utc = Some(manifest.created_at_utc);
                // Live pg_restore + relation verification already validated this dump; avoid redundant double-restore (#113)!
                if need_verify {
                    checkdb_ran = true;
                    let attempted_at = Utc::now();
                    let text = format!(
                        "Live PostgreSQL standby restore verified for '{source_db}' into '{target_db}' in {duration_secs}s: {detail}"
                    );
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        manifest.created_at_utc,
                        duration_secs,
                        1,
                        true,
                        &text,
                    );
                    cur_state.last_attempted_checkdb_full_guid = Some(latest_id.clone());
                    cur_state.last_attempted_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_utc = Some(attempted_at);
                    cur_state.last_checkdb_passed = Some(true);
                    cur_state.last_checkdb_summary = Some(text.clone());
                    cur_state.verified_full_guid = Some(latest_id.clone());
                    checkdb_passed = Some(true);
                    checkdb_summary = Some(text);
                }
            }
        }
    }
    cur_state.last_sync_utc = Some(now_utc);
    cur_state.last_applied_steps = applied_steps;
    if has_active_checkdb_failure(&cur_state, &latest_id) {
        if cur_state.last_error.is_none() {
            cur_state.last_error = cur_state.last_checkdb_summary.clone();
        }
    } else {
        cur_state.last_error = None;
    }

    // Isolated re-verification (e.g. `force_verify = true` or scheduled nightly check while mirror is already up-to-date).
    if up_to_date && need_verify {
        let check_db = build_safe_verification_db_name(
            target_db,
            DatabaseEngine::PostgreSql,
            "_db2worm_check",
        );
        // POINT OF NO RETURN for isolated PostgreSQL restore check!
        if !enter_restore_point_of_no_return(progress, "checkdb", Some(check_db.clone())) {
            state_store.upsert(cur_state);
            save_standby_state_logged(state_store, data_dir);
            return make_cancelled();
        }
        checkdb_ran = true;
        let started = Instant::now();
        let res = executor
            .restore_and_verify_postgres(&check_db, Path::new(&dump_path), true, true)
            .await;
        let duration_secs = started.elapsed().as_secs();
        let attempted_at = Utc::now();
        cur_state.last_attempted_checkdb_full_guid = Some(latest_id.clone());
        cur_state.last_attempted_checkdb_utc = Some(attempted_at);
        match res {
            Ok(detail) => {
                let text = format!(
                    "Live PostgreSQL restore verified for '{source_db}' via '{check_db}' in {duration_secs}s: {detail}"
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    manifest.created_at_utc,
                    duration_secs,
                    1,
                    true,
                    &text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(true);
                cur_state.last_checkdb_summary = Some(text.clone());
                cur_state.verified_full_guid = Some(latest_id);
                cur_state.last_error = None;
                checkdb_passed = Some(true);
                checkdb_summary = Some(text);
            }
            Err(err) => {
                let text = format!(
                    "Isolated PostgreSQL restore check failed for '{source_db}' in {duration_secs}s: {err}"
                );
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    manifest.created_at_utc,
                    duration_secs,
                    1,
                    false,
                    &text,
                );
                cur_state.last_checkdb_utc = Some(attempted_at);
                cur_state.last_checkdb_passed = Some(false);
                cur_state.last_checkdb_summary = Some(text.clone());
                cur_state.last_error = Some(text.clone());
                checkdb_passed = Some(false);
                checkdb_summary = Some(text.clone());
                final_error = Some(text);
            }
        }
    }

    state_store.upsert(cur_state);
    save_standby_state_logged(state_store, data_dir);

    StandbyDbRunResult {
        source_database: source_db.to_string(),
        target_database: target_db.to_string(),
        sync_action,
        applied_steps,
        covered_until_utc: Some(manifest.created_at_utc.to_rfc3339()),
        checkdb_ran,
        checkdb_passed,
        checkdb_summary,
        error: final_error,
    }
}

fn step_recovery_for_mode(
    mode: RestoreMirrorMode,
    is_last: bool,
    data_dir: &str,
    target_db: &str,
) -> MsSqlStepRecovery {
    if !is_last {
        return MsSqlStepRecovery::NoRecovery;
    }
    match mode {
        RestoreMirrorMode::NoRecovery => MsSqlStepRecovery::NoRecovery,
        RestoreMirrorMode::Recovery => MsSqlStepRecovery::Recovery,
        RestoreMirrorMode::Standby => MsSqlStepRecovery::Standby {
            undo_file_path: build_standby_undo_path(data_dir, target_db),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn record_standby_restore_test(
    catalog: &Mutex<CatalogStore>,
    op_id: OperationId,
    database_name: &str,
    target_point_in_time_utc: DateTime<Utc>,
    duration_secs: u64,
    files_restored: usize,
    passed: bool,
    summary: &str,
) {
    // Mint a unique OperationId per database record so wildcard `*` standby tasks never overwrite
    // earlier databases' `RestoreTestRecord` rows (`operation_id` is PRIMARY KEY in SQLite, #113)!
    let record_op_id = OperationId::new();
    let rec = RestoreTestRecord {
        operation_id: record_op_id,
        database_name: database_name.to_string(),
        tested_at_utc: Utc::now(),
        target_point_in_time_utc,
        duration_secs,
        files_restored,
        checkdb_passed: passed,
        passed,
        summary: summary.to_string(),
    };
    if let Ok(cat) = catalog.lock() {
        let _ = cat.record_restore_test(&rec);
        let ev = if passed {
            AuditEvent::success(op_id, "standby.checkdb.passed", summary.to_string())
        } else {
            AuditEvent::failure(
                op_id,
                "standby.checkdb.failed",
                "E_CHECKDB_FAILED",
                summary.to_string(),
            )
        };
        let _ = cat.record_audit_event(&ev);
    }
}

/// Emergency Disaster-Recovery Failover: promotes MS SQL warm-standby database(s) from
/// `RESTORING` / `STANDBY` to read-write `ONLINE` (`RESTORE DATABASE [db] WITH RECOVERY`)
/// and persists a hard `promoted_at_utc` failover fence in `standby_state.json` so subsequent
/// scheduler polls can NEVER overwrite the promoted production database (#113).
pub async fn promote_standby_task_with_executor(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    data_dir: &Path,
    target_db_override: Option<&str>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
) -> StandbyPromoteSummary {
    let mut summary = StandbyPromoteSummary {
        operation_id: op_id,
        task_id: task.id.clone(),
        promoted_dbs: Vec::new(),
        failed_dbs: Vec::new(),
    };

    if target_conn.engine != DatabaseEngine::MsSql {
        summary.failed_dbs.push((
            task.id.clone(),
            "Emergency Promote (WITH RECOVERY) applies only to MS SQL warm-standby databases; PostgreSQL mirrors are already online."
                .to_string(),
        ));
        return summary;
    }

    let mut state_store = match StandbyStateStore::load_checked(data_dir) {
        Ok(store) => store,
        Err(err) => {
            summary.failed_dbs.push((
                task.id.clone(),
                format!(
                    "Refusing standby promote because standby_state.json could not be loaded (existing failover fences preserved): {err}"
                ),
            ));
            return summary;
        }
    };
    let targets: Vec<String> = if let Some(explicit) =
        target_db_override.map(str::trim).filter(|s| !s.is_empty())
    {
        vec![explicit.to_string()]
    } else {
        let from_state: Vec<String> = state_store
            .entries_for_task(&task.id)
            .into_iter()
            .map(|e| e.target_database.clone())
            .collect();
        if !from_state.is_empty() {
            from_state
        } else if task.source_database.trim() != "*" && !task.source_database.trim().is_empty() {
            if let Some(explicit_target) = task
                .target_database_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vec![explicit_target.to_string()]
            } else {
                vec![task.source_database.trim().to_string()]
            }
        } else {
            Vec::new()
        }
    };

    if targets.is_empty() {
        summary.failed_dbs.push((
            task.id.clone(),
            "No standby target databases found to promote. Run a sync first or specify a target database."
                .to_string(),
        ));
        return summary;
    }

    let mut state_dirty = false;
    let promoted_now = Utc::now();
    for db in targets {
        let mut mark_promoted = false;
        match executor.query_mssql_db_state(&db).await {
            Ok(TargetDbState::Online) => {
                summary.promoted_dbs.push(db.clone());
                mark_promoted = true;
            }
            Ok(TargetDbState::NotFound) => {
                summary.failed_dbs.push((
                    db.clone(),
                    format!("Cannot promote '{db}': database does not exist on target SQL Server"),
                ));
            }
            Ok(state) => {
                if state == TargetDbState::Standby
                    && let Err(err) = executor.disconnect_mssql_sessions(&db).await
                {
                    summary.failed_dbs.push((db, err));
                    continue;
                }
                if let Err(err) = executor.promote_mssql_database(&db).await {
                    summary.failed_dbs.push((db, err));
                    continue;
                }
                match executor.query_mssql_db_state(&db).await {
                    Ok(TargetDbState::Online) => {
                        summary.promoted_dbs.push(db.clone());
                        mark_promoted = true;
                    }
                    Ok(other) => summary.failed_dbs.push((
                        db.clone(),
                        format!(
                            "Promote executed for '{db}', but database state is still {other:?}"
                        ),
                    )),
                    Err(err) => summary.failed_dbs.push((db.clone(), err)),
                }
            }
            Err(err) => summary.failed_dbs.push((db.clone(), err)),
        }

        if mark_promoted {
            let prefix = format!("{}::", task.id.trim().to_ascii_lowercase());
            let mut matched_any = false;
            for (k, entry) in &mut state_store.entries {
                if k.starts_with(&prefix) && entry.target_database.eq_ignore_ascii_case(&db) {
                    entry.promoted_at_utc = Some(promoted_now);
                    entry.last_error = None;
                    matched_any = true;
                    state_dirty = true;
                }
            }
            if !matched_any {
                let mut fenced =
                    StandbyDbState::empty(&task.id, &db, &db, &db, DatabaseEngine::MsSql);
                fenced.promoted_at_utc = Some(promoted_now);
                state_store.upsert(fenced);
                state_dirty = true;
            }
        }
    }

    if state_dirty {
        save_standby_state_logged(&state_store, data_dir);
    }

    summary
}

/// Input specification for a guided one-time Disaster Recovery restore (Wizard 3).
#[derive(Debug, Clone)]
pub struct DisasterRestoreRequest {
    pub source_database: String,
    pub source_id: Option<String>,
    pub source_worm_subdir: String,
    pub target_database: String,
    pub stop_at_utc: Option<DateTime<Utc>>,
    pub allow_overwrite: bool,
    pub run_checkdb: bool,
    /// Optional target SQL Server directory override for `WITH MOVE` relocated `.mdf`/`.ldf` files.
    pub relocate_data_dir: Option<PathBuf>,
}

/// Measured outcome of a guided one-time Disaster Recovery restore.
#[derive(Debug, Clone, Serialize)]
pub struct DisasterRestoreOutcome {
    pub operation_id: OperationId,
    pub source_database: String,
    pub target_database: String,
    pub passed: bool,
    #[serde(default)]
    pub cancelled: bool,
    pub files_restored: usize,
    pub duration_secs: u64,
    pub covered_until_utc: Option<String>,
    pub checkdb_passed: Option<bool>,
    pub summary: String,
    pub error: Option<String>,
}

fn attach_mssql_stopat_clause(
    sql: &str,
    stop_at_utc: DateTime<Utc>,
    server_utc_offset_minutes: Option<i32>,
) -> String {
    let offset_mins = server_utc_offset_minutes.unwrap_or(0);
    let local_iso = chrono::FixedOffset::east_opt(offset_mins.saturating_mul(60))
        .map(|off| {
            stop_at_utc
                .with_timezone(&off)
                .format("%Y-%m-%dT%H:%M:%S")
                .to_string()
        })
        .unwrap_or_else(|| stop_at_utc.format("%Y-%m-%dT%H:%M:%S").to_string());
    let trimmed = sql.trim_end();
    if let Some(without_semi) = trimmed.strip_suffix(';') {
        format!("{without_semi}, STOPAT = '{local_iso}';")
    } else {
        format!("{trimmed}, STOPAT = '{local_iso}';")
    }
}

/// Executes a guided one-time Point-in-Time Disaster Recovery restore directly from WORM storage
/// onto `target_conn`, verifying SHA-256, enforcing overwrite protection (`allow_overwrite`),
/// relocating files via `WITH MOVE`, bringing the database ONLINE (`WITH RECOVERY`), running
/// `DBCC CHECKDB (DATA_PURITY)` on MS SQL (or keeping the verified PostgreSQL DB online), and
/// recording measured RTO & audit trails.
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_executor(
    req: &DisasterRestoreRequest,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
) -> DisasterRestoreOutcome {
    Box::pin(
        execute_one_time_disaster_restore_with_executor_and_progress(
            req,
            target_conn,
            backend,
            archiver,
            catalog,
            data_dir,
            archive_password,
            executor,
            op_id,
            None,
        ),
    )
    .await
}

/// Full one-time Disaster Recovery entrypoint with live phase/PID/staging progress and race-free
/// Point-of-No-Return cooperative cancellation (cancellable during reconstruction, download,
/// SHA-256 verification, and 7-Zip extraction; protected once session disconnect / `RESTORE` starts).
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_executor_and_progress(
    req: &DisasterRestoreRequest,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    Box::pin(execute_one_time_disaster_restore_with_executor_and_lzlab(
        req,
        target_conn,
        backend,
        archiver,
        None,
        catalog,
        data_dir,
        archive_password,
        executor,
        op_id,
        progress,
    ))
    .await
}

/// Same as [`execute_one_time_disaster_restore_with_executor_and_progress`], also accepting an
/// optional external LZLab 0.7.2 (CLI 3) adapter for automatic `.lzf`/`.lzr` repair and `.lzl` extraction.
#[allow(clippy::too_many_arguments)]
pub async fn execute_one_time_disaster_restore_with_executor_and_lzlab(
    req: &DisasterRestoreRequest,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    let _progress_guard = StandbyProgressScopeGuard(progress);
    let started = Instant::now();
    let make_cancelled = || {
        DisasterRestoreOutcome {
        operation_id: op_id,
        source_database: req.source_database.clone(),
        target_database: req.target_database.clone(),
        passed: false,
        cancelled: true,
        files_restored: 0,
        duration_secs: started.elapsed().as_secs(),
        covered_until_utc: None,
        checkdb_passed: None,
        summary: "Disaster restore cancelled by operator before database commit (temporary staging files cleaned).".to_string(),
        error: None,
    }
    };
    let fail = |msg: String| -> DisasterRestoreOutcome {
        let dur = started.elapsed().as_secs();
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "disaster_restore.failed",
                "E_DISASTER_RESTORE",
                msg.clone(),
            ));
        }
        DisasterRestoreOutcome {
            operation_id: op_id,
            source_database: req.source_database.clone(),
            target_database: req.target_database.clone(),
            passed: false,
            cancelled: false,
            files_restored: 0,
            duration_secs: dur,
            covered_until_utc: None,
            checkdb_passed: None,
            summary: msg.clone(),
            error: Some(msg),
        }
    };

    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return make_cancelled();
    }
    let on_pid_cb = |pid: Option<u32>| {
        if let Some(p) = progress {
            p.set_active_pid(pid);
        }
    };
    let on_phase_cb = |phase: &str, detail: Option<String>| {
        if let Some(p) = progress {
            p.set_phase(phase, detail);
        }
    };
    let on_warn_cb = |msg: &str| {
        warn!(operation_id = %op_id, db = %req.source_database, "{msg}");
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "disaster_restore.lzlab_repaired",
                msg.to_string(),
            ));
        }
    };
    let stage_hooks = RestoreStageHooks {
        cancel_flag: progress.map(|p| p.cancel_handle().cancel_flag()),
        cancel_notify: progress.map(|p| p.cancel_handle().cancel_notify()),
        on_pid: progress.map(|_| &on_pid_cb as RestorePidCallback<'_>),
        on_phase: progress.map(|_| &on_phase_cb as RestorePhaseCallback<'_>),
        transfer_progress: make_transfer_progress_cb(progress),
        lzlab,
        on_warning: Some(&on_warn_cb as RestoreWarningCallback<'_>),
        disk_floor_bytes: executor.volume_reserve_bytes(),
    };

    let source_db = req.source_database.trim();
    let target_db = req.target_database.trim();
    if source_db.is_empty() || target_db.is_empty() {
        return fail("Source and target database names must not be empty.".to_string());
    }
    let clean_subdir = match normalize_rel_path(&req.source_worm_subdir) {
        Ok(s) => s,
        Err(err) => return fail(format!("Invalid WORM subdir: {err}")),
    };
    if target_conn.engine == DatabaseEngine::MsSql
        && let Err(err) = quote_ident(target_db)
    {
        return fail(format!(
            "Invalid MS SQL target database name '{target_db}': {err}"
        ));
    }

    if let Some(p) = progress {
        p.set_phase("reconstructing", Some(clean_subdir.clone()));
    }
    let scan_report = match if let Some(p) = progress {
        tokio::select! {
            biased;
            () = p.wait_cancelled_while_unprotected() => return make_cancelled(),
            res = reconstruct_all_timelines_with_diagnostics(backend, &clean_subdir) => res,
        }
    } else {
        reconstruct_all_timelines_with_diagnostics(backend, &clean_subdir).await
    } {
        Ok(r) => r,
        Err(err) => {
            return fail(format!(
                "Failed to scan WORM storage '{clean_subdir}': {err}"
            ));
        }
    };
    if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
        return make_cancelled();
    }
    if let Some(storage_err) = scan_report.diagnostics.iter().find(|d| d.is_storage_error) {
        return fail(format!(
            "Transient/fatal WORM read error while scanning '{clean_subdir}': {} ({}); refusing disaster restore to prevent incomplete chain recovery",
            storage_err.rel_path, storage_err.reason
        ));
    }
    let timelines = scan_report.timelines;
    let matching_timelines: Vec<_> = timelines
        .into_iter()
        .filter(|t| {
            if t.engine != target_conn.engine
                || !db2worm_core::db_names_match(target_conn.engine, &t.database_name, source_db)
            {
                return false;
            }
            match req.source_id.as_deref().map(str::trim) {
                Some("") => t
                    .source_id
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(str::is_empty),
                Some(sid) => t.source_id.as_deref().map(str::trim).is_some_and(|tsid| {
                    db2worm_core::source_id_key(target_conn.engine, tsid)
                        == db2worm_core::source_id_key(target_conn.engine, sid)
                }),
                None => true,
            }
        })
        .collect();
    if matching_timelines.is_empty() {
        return fail(format!(
            "No {:?} backups found in WORM folder '{clean_subdir}' matching database '{source_db}'.",
            target_conn.engine
        ));
    }
    if matching_timelines.len() > 1 {
        let sources: Vec<String> = matching_timelines
            .iter()
            .map(|t| {
                t.source_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("[legacy/untagged]")
                    .to_string()
            })
            .collect();
        return fail(format!(
            "Ambiguous disaster restore: found {} {:?} timelines for '{source_db}' across multiple sources ({}). Select a specific source_id explicitly.",
            matching_timelines.len(),
            target_conn.engine,
            sources.join(", ")
        ));
    }
    let timeline = matching_timelines
        .into_iter()
        .next()
        .unwrap_or_else(|| unreachable!("matching_timelines verified non-empty above"));

    // When target SQL Server uses a shared `sql_server_staging_dir`, stage extracted files inside
    // `<data_dir>/staging/_disaster_*` so the remote mount exposes them to SQL Server (#114).
    let work_dir = if target_conn.sql_server_staging_dir.is_some() {
        data_dir.join("staging").join(format!("_disaster_{op_id}"))
    } else {
        data_dir
            .join("standby_work")
            .join(format!("disaster_{op_id}"))
    };
    if let Err(err) = std::fs::create_dir_all(&work_dir) {
        return fail(format!(
            "Failed creating disaster-restore working dir '{}': {err}",
            work_dir.display()
        ));
    }
    let _cleanup_guard = StandbyWorkGuard(work_dir.clone());
    if let Some(p) = progress {
        p.set_staging_dir(Some(work_dir.clone()));
    }

    let outcome = match target_conn.engine {
        DatabaseEngine::MsSql => {
            let plan = match build_mssql_plan_from_manifests(&timeline.manifests, req.stop_at_utc) {
                Ok(p) => p,
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "No valid MS SQL restore chain for '{source_db}': {err}"
                    ));
                }
            };

            let existing_state = match executor.query_mssql_db_state(target_db).await {
                Ok(s) => s,
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!("Failed querying target DB '{target_db}': {err}"));
                }
            };
            if existing_state != TargetDbState::NotFound && !req.allow_overwrite {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(format!(
                    "Target database '{target_db}' already exists ({existing_state:?}). Choose a new target name (e.g. '{source_db}_Recovered') or explicitly confirm overwrite."
                ));
            }

            // Resolve SQL Server relocation dirs and run preliminary collision + target volume
            // free-space checks from manifest `logical_files` BEFORE downloading 100+ GiB.
            let (data_d, log_d) = if let Some(ref reloc) = req.relocate_data_dir {
                let s = reloc.display().to_string();
                if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(
                        "relocate_data_dir must not contain newlines or NUL bytes".to_string(),
                    );
                }
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    match executor.query_mssql_default_dirs().await {
                        Ok(dirs) => dirs,
                        Err(err) => {
                            let _ = std::fs::remove_dir_all(&work_dir);
                            return fail(format!(
                                "Failed querying SQL Server default data/log paths: {err}"
                            ));
                        }
                    }
                } else {
                    (trimmed.to_string(), trimmed.to_string())
                }
            } else {
                match executor.query_mssql_default_dirs().await {
                    Ok(dirs) => dirs,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Failed querying SQL Server default data/log paths: {err}"
                        ));
                    }
                }
            };
            // Only reject equality with the historical source physical path when `source_db` is
            // ALSO present on this target SQL Server instance as a different DB (side-by-side
            // restore). On a clean replacement server (where `source_db` is NotFound), matching
            // the lost server's directory layout is valid and expected.
            let check_source_collision = if target_db.eq_ignore_ascii_case(source_db) {
                false
            } else {
                match executor.query_mssql_db_state(source_db).await {
                    Ok(TargetDbState::NotFound) => false,
                    Ok(_) => true,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Failed checking whether source DB '{source_db}' exists on target server: {err}"
                        ));
                    }
                }
            };
            if !plan.steps[0].logical_files.is_empty() {
                let mut pre_logical_files: Vec<MsSqlLogicalFile> = Vec::new();
                let mut pre_idx_by_name: HashMap<String, usize> = HashMap::new();
                for step in &plan.steps {
                    for lf in &step.logical_files {
                        let key = lf.logical_name.to_ascii_lowercase();
                        if let Some(&idx) = pre_idx_by_name.get(&key) {
                            if let Some(step_size) = lf.size_bytes {
                                let prev = pre_logical_files[idx].size_bytes.unwrap_or(0);
                                pre_logical_files[idx].size_bytes = Some(prev.max(step_size));
                            }
                        } else {
                            let idx = pre_logical_files.len();
                            pre_idx_by_name.insert(key, idx);
                            pre_logical_files.push(lf.clone());
                        }
                    }
                }
                let mut saw_primary_pre = false;
                let pre_dests: Vec<String> = pre_logical_files
                    .iter()
                    .enumerate()
                    .map(|(i, lf)| {
                        build_relocate_dest_path(
                            target_db,
                            i,
                            lf,
                            &data_d,
                            &log_d,
                            &mut saw_primary_pre,
                        )
                    })
                    .collect();
                if let Err(err) = validate_mssql_disaster_relocated_moves(
                    target_db,
                    &pre_logical_files,
                    &data_d,
                    &log_d,
                    check_source_collision,
                ) {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(err);
                }
                if let Err(err) = check_mssql_target_volume_space(
                    executor,
                    &pre_logical_files,
                    &pre_dests,
                    &data_d,
                    &log_d,
                    if req.allow_overwrite {
                        Some(target_db)
                    } else {
                        None
                    },
                )
                .await
                {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(err);
                }
            }
            if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                return make_cancelled();
            }

            let stage_res = stage_and_decrypt_chain_with_hooks(
                backend,
                &clean_subdir,
                &timeline.manifests,
                Some(&timeline.manifest_dirs),
                &plan,
                archiver,
                archive_password,
                &work_dir,
                &stage_hooks,
            )
            .await;
            if let Some(p) = progress {
                p.clear_transfer_progress();
            }
            let files = match stage_res {
                Ok(f) => f,
                Err(RestoreError::Cancelled) => return make_cancelled(),
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "Failed downloading/decrypting chain for '{source_db}': {err}"
                    ));
                }
            };
            if progress.is_some_and(crate::JobProgressHandle::is_cancelled) {
                return make_cancelled();
            }

            let first_server_path =
                executor.translate_mssql_backup_path(Path::new(&files[0].1), &work_dir);
            let full_step = &plan.steps[0];
            let base_logical_files = if !full_step.logical_files.is_empty() {
                full_step.logical_files.clone()
            } else {
                match executor.read_mssql_filelist(&first_server_path).await {
                    Ok(lf) => lf,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!("Failed reading RESTORE FILELISTONLY: {err}"));
                    }
                }
            };
            // Discover files added in subsequent DIFF/LOG steps AND track peak per-file size
            // across the full chain BEFORE touching the target DB or evaluating volume free space.
            let (all_logical_files, relocated_dests, per_step_new_indices) =
                match discover_added_step_files(
                    target_db,
                    &files,
                    &plan.steps,
                    base_logical_files,
                    1,
                    &data_d,
                    &log_d,
                    &work_dir,
                    executor,
                )
                .await
                {
                    Ok(v) => v,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(err);
                    }
                };
            if let Err(err) = validate_mssql_disaster_relocated_moves(
                target_db,
                &all_logical_files,
                &data_d,
                &log_d,
                check_source_collision,
            ) {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(err);
            }
            if let Err(err) = check_mssql_target_volume_space(
                executor,
                &all_logical_files,
                &relocated_dests,
                &data_d,
                &log_d,
                if req.allow_overwrite {
                    Some(target_db)
                } else {
                    None
                },
            )
            .await
            {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(err);
            }
            let full_file_count = all_logical_files
                .len()
                .saturating_sub(per_step_new_indices.iter().map(Vec::len).sum::<usize>());

            // POINT OF NO RETURN: atomically lock out operator cancellation right before
            // disconnecting target sessions or executing SQL Server RESTORE DATABASE!
            if !enter_restore_point_of_no_return(
                progress,
                "restoring_db",
                Some(target_db.to_string()),
            ) {
                return make_cancelled();
            }

            // Disconnect target sessions ONLY AFTER staging and validation succeed so clients
            // cannot reconnect during a long download/decrypt window.
            if existing_state != TargetDbState::NotFound
                && let Err(err) = executor.disconnect_mssql_sessions(target_db).await
            {
                let _ = std::fs::remove_dir_all(&work_dir);
                return fail(format!(
                    "Failed disconnecting sessions on '{target_db}' before overwrite: {err}"
                ));
            }

            // Select the exact step UTC offset bracketing `stop_at_utc` across DST transitions (#62).
            let offset_windows: Vec<(DateTime<Utc>, DateTime<Utc>, Option<i32>)> = plan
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
                db2worm_core::select_stopat_offset_minutes(&offset_windows, req.stop_at_utc, None);
            if dst_ambiguous {
                warn!(
                    target_db,
                    stop_at = ?req.stop_at_utc,
                    offset_mins = ?stopat_tz_offset,
                    "STOPAT falls between backup steps spanning a DST transition; verify local offset (#62)"
                );
            }

            let mut executed_steps = 0usize;
            for (idx, (kind, local_path)) in files.iter().enumerate() {
                let is_first = idx == 0;
                let is_last = idx + 1 == files.len();
                let is_pitr_log = req.stop_at_utc.is_some() && *kind == BackupKind::Log;
                // On live PITR, issue RECOVERY on every LOG step so SQL Server brings the DB ONLINE
                // as soon as the log containing STOPAT completes instead of failing with Msg 4338 on
                // subsequent logs that start after STOPAT (#62).
                let recovery = if is_last || is_pitr_log {
                    MsSqlStepRecovery::Recovery
                } else {
                    MsSqlStepRecovery::NoRecovery
                };
                let server_path =
                    executor.translate_mssql_backup_path(Path::new(local_path), &work_dir);
                let step_meta = &plan.steps[idx];
                let use_checksum = step_meta.has_backup_checksums.unwrap_or(true);
                let mut sql = match build_mssql_restore_step_sql_with_checksum(
                    target_db,
                    *kind,
                    &server_path,
                    &recovery,
                    is_first && req.allow_overwrite,
                    use_checksum,
                    if is_first {
                        &all_logical_files[..full_file_count]
                    } else {
                        &[]
                    },
                    Some(&data_d),
                    Some(&log_d),
                ) {
                    Ok(s) => s,
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!("Failed building RESTORE SQL: {err}"));
                    }
                };
                if !is_first && !per_step_new_indices[idx].is_empty() {
                    let mut move_parts = Vec::with_capacity(per_step_new_indices[idx].len());
                    for &file_idx in &per_step_new_indices[idx] {
                        let lf = &all_logical_files[file_idx];
                        let q_log = match quote_literal(&lf.logical_name) {
                            Ok(v) => v,
                            Err(err) => {
                                let _ = std::fs::remove_dir_all(&work_dir);
                                return fail(format!("Invalid logical file name: {err}"));
                            }
                        };
                        let q_dest = match quote_literal(&relocated_dests[file_idx]) {
                            Ok(v) => v,
                            Err(err) => {
                                let _ = std::fs::remove_dir_all(&work_dir);
                                return fail(format!("Invalid relocated path: {err}"));
                            }
                        };
                        move_parts.push(format!("MOVE {q_log} TO {q_dest}"));
                    }
                    let trimmed = sql.trim_end();
                    let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
                    sql = format!("{body}, {};", move_parts.join(", "));
                }
                if *kind == BackupKind::Log
                    && let Some(stop_utc) = req.stop_at_utc
                {
                    sql = attach_mssql_stopat_clause(&sql, stop_utc, stopat_tz_offset);
                }
                // For an ONLINE target overwrite, acquire SINGLE_USER atomically inside step 0's
                // batch so reconnecting clients cannot grab the DB before RESTORE WITH REPLACE.
                let atomic_single_user =
                    is_first && req.allow_overwrite && existing_state == TargetDbState::Online;
                if atomic_single_user
                    && let (Ok(q_db), Ok(q_lit)) =
                        (quote_ident(target_db), quote_literal(target_db))
                {
                    let inner = sql.trim_start_matches("USE [master];").trim_start();
                    sql = format!(
                        "USE [master]; IF DATABASEPROPERTYEX({q_lit}, 'Status') = 'ONLINE' ALTER DATABASE {q_db} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; {inner}"
                    );
                }
                if let Err(err) = executor.execute_mssql_sql(&sql).await {
                    if atomic_single_user
                        && let (Ok(q_db), Ok(q_lit)) =
                            (quote_ident(target_db), quote_literal(target_db))
                    {
                        let _ = executor
                            .execute_mssql_sql(&format!(
                                "USE [master]; IF DATABASEPROPERTYEX({q_lit}, 'UserAccess') = 'SINGLE_USER' ALTER DATABASE {q_db} SET MULTI_USER;"
                            ))
                            .await;
                    }
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "RESTORE step {}/{} ({kind:?}) failed for '{target_db}': {err}",
                        idx + 1,
                        files.len()
                    ));
                }
                executed_steps += 1;
                if is_pitr_log
                    && !is_last
                    && matches!(
                        executor.query_mssql_db_state(target_db).await,
                        Ok(TargetDbState::Online)
                    )
                {
                    break;
                }
            }

            // When PITR `STOPAT` was requested, verify SQL Server actually reached `ONLINE`.
            // If `STOPAT` lies past the final log backup's end timestamp, SQL Server applies the
            // log but leaves the DB in `RESTORING` (Msg 4338) waiting for a later log.
            if req.stop_at_utc.is_some() {
                match executor.query_mssql_db_state(target_db).await {
                    Ok(TargetDbState::Online) => {}
                    Ok(other_state) => {
                        let q_db =
                            quote_ident(target_db).unwrap_or_else(|_| format!("[{target_db}]"));
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "PITR STOPAT target was not reached by the available log backups: database '{target_db}' remains in {other_state:?} state (SQL Server Msg 4338). Provide a later log backup covering STOPAT or bring the database online manually with `RESTORE DATABASE {q_db} WITH RECOVERY;`."
                        ));
                    }
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Failed verifying ONLINE state after PITR STOPAT restore of '{target_db}': {err}"
                        ));
                    }
                }
            }

            let (checkdb_passed, checkdb_note) = if req.run_checkdb {
                if let Some(p) = progress {
                    p.set_phase("checkdb", Some(target_db.to_string()));
                }
                match executor.run_mssql_checkdb(target_db).await {
                    Ok(rep) => (Some(rep.passed), rep.summary),
                    Err(err) => {
                        let _ = std::fs::remove_dir_all(&work_dir);
                        return fail(format!(
                            "Database '{target_db}' restored ONLINE, but DBCC CHECKDB failed: {err}"
                        ));
                    }
                }
            } else {
                (None, "DBCC CHECKDB skipped by operator".to_string())
            };

            let dur = started.elapsed().as_secs();
            let passed = checkdb_passed.unwrap_or(true);
            let covered_iso = plan.covered_until_utc.to_rfc3339();
            let dst_note = if dst_ambiguous {
                " [WARNING: STOPAT spanned a DST transition — verify offset]"
            } else {
                ""
            };
            let summary_text = format!(
                "Disaster Recovery restored '{source_db}' -> '{target_db}' ({executed_steps} file(s), covered until {covered_iso}, RTO {dur}s): {checkdb_note}{dst_note}",
            );
            // Only record a verified restore-test entry when DBCC CHECKDB actually ran;
            // skipping CHECKDB restores the DB without claiming verified integrity.
            if let Some(chk_ok) = checkdb_passed {
                record_standby_restore_test(
                    catalog,
                    op_id,
                    source_db,
                    plan.covered_until_utc,
                    dur,
                    executed_steps,
                    chk_ok,
                    &summary_text,
                );
            }
            if let Ok(cat) = catalog.lock() {
                let ev = if passed {
                    AuditEvent::success(op_id, "disaster_restore.complete", summary_text.clone())
                } else {
                    AuditEvent::failure(
                        op_id,
                        "disaster_restore.corrupt",
                        "E_CHECKDB_CORRUPTION",
                        summary_text.clone(),
                    )
                };
                let _ = cat.record_audit_event(&ev);
            }
            DisasterRestoreOutcome {
                operation_id: op_id,
                source_database: source_db.to_string(),
                target_database: target_db.to_string(),
                passed,
                cancelled: false,
                files_restored: executed_steps,
                duration_secs: dur,
                covered_until_utc: Some(covered_iso),
                checkdb_passed,
                summary: summary_text.clone(),
                error: if passed { None } else { Some(summary_text) },
            }
        }
        DatabaseEngine::PostgreSql => {
            let manifest = match select_latest_postgres_manifest(
                &timeline.manifests,
                req.stop_at_utc,
            ) {
                Ok(m) => m,
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "No eligible PostgreSQL FULL dump found for '{source_db}' in WORM folder '{clean_subdir}': {err}"
                    ));
                }
            };
            let dump_path = match stage_and_decrypt_postgres_dump_with_hooks(
                backend,
                &clean_subdir,
                manifest,
                Some(&timeline.manifest_dirs),
                archiver,
                archive_password,
                &work_dir,
                &stage_hooks,
            )
            .await
            {
                Ok((p, _)) => p,
                Err(RestoreError::Cancelled) => return make_cancelled(),
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "Failed staging PostgreSQL dump for '{source_db}': {err}"
                    ));
                }
            };
            // POINT OF NO RETURN: atomically lock out operator cancellation right before pg_restore!
            if !enter_restore_point_of_no_return(
                progress,
                "restoring_db",
                Some(target_db.to_string()),
            ) {
                return make_cancelled();
            }
            match executor
                .restore_and_verify_postgres(
                    target_db,
                    Path::new(&dump_path),
                    req.allow_overwrite,
                    false,
                )
                .await
            {
                Ok(detail) => {
                    let dur = started.elapsed().as_secs();
                    let covered_iso = manifest.created_at_utc.to_rfc3339();
                    let summary_text = format!(
                        "Disaster Recovery restored PostgreSQL '{source_db}' -> '{target_db}' (dump {covered_iso}, RTO {dur}s): {detail}"
                    );
                    record_standby_restore_test(
                        catalog,
                        op_id,
                        source_db,
                        manifest.created_at_utc,
                        dur,
                        1,
                        true,
                        &summary_text,
                    );
                    if let Ok(cat) = catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            op_id,
                            "disaster_restore.complete",
                            summary_text.clone(),
                        ));
                    }
                    DisasterRestoreOutcome {
                        operation_id: op_id,
                        source_database: source_db.to_string(),
                        target_database: target_db.to_string(),
                        passed: true,
                        cancelled: false,
                        files_restored: 1,
                        duration_secs: dur,
                        covered_until_utc: Some(covered_iso),
                        checkdb_passed: Some(true),
                        summary: summary_text,
                        error: None,
                    }
                }
                Err(err) => {
                    let _ = std::fs::remove_dir_all(&work_dir);
                    return fail(format!(
                        "PostgreSQL restore failed for '{source_db}' -> '{target_db}': {err}"
                    ));
                }
            }
        }
    };

    let _ = std::fs::remove_dir_all(&work_dir);
    outcome
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use chrono::Utc;
    use db2worm_core::{
        BackupId, BackupKind, MANIFEST_SCHEMA_VERSION, MsSqlLsnMetadata, WormProtectionLevel,
    };
    use tempfile::tempdir;

    use super::*;

    fn sample_mssql_manifest() -> BackupManifest {
        let now = Utc::now();
        let id = BackupId::new();
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
            engine: DatabaseEngine::MsSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "eazy_full.7z".to_string(),
            archive_size_bytes: 1024,
            archive_sha256: "a".repeat(64),
            original_file_name: "eazy.bak".to_string(),
            original_size_bytes: 4096,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "00000000-0000-0000-0000-000000000001".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "00000000-0000-0000-0000-000000000002".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "1.0.0-rc.4".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
        }
    }

    #[tokio::test]
    async fn health_snapshot_custom_scripts_and_standby_plans_work() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            ..Default::default()
        };
        cfg.server.min_free_disk_gb = 0;
        let snap = collect_host_health_snapshot(&cfg);
        assert!(snap.disk_healthy);
        assert!(!snap.local_ip.is_empty());
        assert!(!snap.warnings.is_empty());

        cfg.server.min_free_disk_gb = u64::MAX / 2;
        let low_disk = collect_host_health_snapshot(&cfg);
        assert!(!low_disk.disk_healthy);

        // Script resolver across all extensions (#93)
        assert!(
            resolve_script_invocation("pre.cmd")
                .0
                .to_ascii_lowercase()
                .contains("cmd")
        );
        assert!(
            resolve_script_invocation("pre.bat")
                .0
                .to_ascii_lowercase()
                .contains("cmd")
        );
        assert!(resolve_script_invocation("pre.sh").0.ends_with("sh"));
        assert!(
            resolve_script_invocation("pre.ps1")
                .0
                .to_ascii_lowercase()
                .contains("p")
        );
        assert_eq!(
            resolve_script_invocation("/usr/local/bin/hook").0,
            "/usr/local/bin/hook"
        );
        assert!(is_sensitive_env_key("DB2WORM_7Z_PASSWORD"));
        assert!(is_sensitive_env_key("MY_SECRET_TOKEN"));
        assert!(is_sensitive_env_key("PGPASSWORD"));
        assert!(is_sensitive_env_key("AWS_SECRET_ACCESS_KEY"));
        assert!(is_sensitive_env_key("AZURE_CLIENT_ID"));
        assert!(is_sensitive_env_key("SMTP_PASS"));
        assert!(!is_sensitive_env_key("PATH"));

        // Safe bounded verification DB names (#114): <= 63B PG, <= 128 chars MS SQL, never equal to base_db!
        let long_pg = "a".repeat(63);
        let safe_pg =
            build_safe_verification_db_name(&long_pg, DatabaseEngine::PostgreSql, "_RestoreTest");
        assert!(safe_pg.len() <= 63);
        assert!(safe_pg.ends_with("_RestoreTest"));
        assert!(!safe_pg.eq_ignore_ascii_case(&long_pg));
        let safe_pg_chk = build_safe_verification_db_name(
            "tenant.prod.db",
            DatabaseEngine::PostgreSql,
            "_db2worm_check",
        );
        assert!(safe_pg_chk.len() <= 63);
        assert!(!safe_pg_chk.contains('.'));
        let long_ms = "m".repeat(128);
        let safe_ms =
            build_safe_verification_db_name(&long_ms, DatabaseEngine::MsSql, "_DB2WORM_Check");
        assert!(safe_ms.len() <= 128);
        assert!(safe_ms.ends_with("_DB2WORM_Check"));
        assert!(!safe_ms.eq_ignore_ascii_case(&long_ms));

        // Without DB2WORM_SCRIPTS_DIR opt-in, run_custom_os_script fails closed (#93)
        if configured_scripts_dir().is_none() {
            assert!(run_custom_os_script("ok.sh", 5).await.is_err());
        }

        // Confinement, metacharacter rejection, directory rejection & outside-root rejection (#93)
        assert!(validate_script_path_in_root("", dir.path()).is_err());
        assert!(validate_script_path_in_root("a&calc.cmd", dir.path()).is_err());
        assert!(validate_script_path_in_root("nonexistent_script_xyz.cmd", dir.path()).is_err());
        assert!(
            validate_script_path_in_root(&dir.path().display().to_string(), dir.path()).is_err()
        );
        let outside_dir = tempfile::tempdir().unwrap();
        let outside_file = outside_dir.path().join("outside.sh");
        std::fs::write(&outside_file, "echo nope\n").unwrap();
        assert!(
            validate_script_path_in_root(&outside_file.display().to_string(), dir.path()).is_err()
        );

        // Real tiny local OS script execution strictly confined to dir.path()
        #[cfg(windows)]
        let (script_file, script_body) = (dir.path().join("ok.cmd"), "@echo hello-hook\r\n");
        #[cfg(not(windows))]
        let (script_file, script_body) = (dir.path().join("ok.sh"), "#!/bin/sh\necho hello-hook\n");
        std::fs::write(&script_file, script_body).unwrap();
        let out = run_custom_os_script_in_dir(&script_file.display().to_string(), dir.path(), 15)
            .await
            .unwrap();
        assert!(out.contains("hello-hook"));
        // Relative path resolves under allowed_root cleanly
        let rel_name = script_file.file_name().unwrap().to_string_lossy();
        let out_rel = run_custom_os_script_in_dir(&rel_name, dir.path(), 15)
            .await
            .unwrap();
        assert!(out_rel.contains("hello-hook"));

        // Non-zero exit script surfaces error & non-dir root is rejected (#93)
        #[cfg(windows)]
        let (fail_file, fail_body) = (
            dir.path().join("fail.cmd"),
            "@echo boom 1>&2\r\n@exit /b 3\r\n",
        );
        #[cfg(not(windows))]
        let (fail_file, fail_body) = (
            dir.path().join("fail.sh"),
            "#!/bin/sh\necho boom >&2\nexit 3\n",
        );
        std::fs::write(&fail_file, fail_body).unwrap();
        assert!(
            run_custom_os_script_in_dir(&fail_file.display().to_string(), dir.path(), 15)
                .await
                .is_err()
        );
        assert!(validate_script_path_in_root("ok.sh", &script_file).is_err());
        #[cfg(unix)]
        {
            let link = dir.path().join("link.sh");
            std::os::unix::fs::symlink(&script_file, &link).unwrap();
            assert!(validate_script_path_in_root(&link.display().to_string(), dir.path()).is_err());
        }

        // Standby plans for MS SQL (NoRecovery, Standby, Recovery) & PostgreSQL
        let mssql_conn = DbmsConnectionConfig {
            id: "mirror-sql".to_string(),
            name: "Standby SQL Server".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.50".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let manifest = sample_mssql_manifest();
        let mut task = RestoreMirrorTaskConfig {
            id: "rt-mirror".to_string(),
            name: "ERP Standby".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "eazybusiness".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "mirror-sql".to_string(),
            target_database_name: Some("eazybusiness_Mirror".to_string()),
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: Some(PathBuf::from(r"D:\SQLData")),
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };

        let norec = build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
            .unwrap();
        assert!(norec.script_preview.contains("NORECOVERY"));
        assert!(!norec.script_preview.contains("DBCC CHECKDB"));
        assert!(norec.script_preview.contains("eazybusiness_Mirror"));

        // Preview MUST also succeed when overwrite_existing = false without emitting REPLACE (#113)!
        let mut no_overwrite_task = task.clone();
        no_overwrite_task.overwrite_existing = false;
        let no_overwrite_plan = build_standby_restore_plan(
            &no_overwrite_task,
            &mssql_conn,
            std::slice::from_ref(&manifest),
        )
        .unwrap();
        assert!(!no_overwrite_plan.script_preview.contains("REPLACE"));

        // Standby with single-quote in relocate_data_dir escapes safely & rejects newlines (#96)
        task.restore_mode = RestoreMirrorMode::Standby;
        task.relocate_data_dir = Some(PathBuf::from(r"D:\SQL'Data\"));
        let standby =
            build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
                .unwrap();
        assert!(
            standby
                .script_preview
                .contains(r"STANDBY = N'D:\SQL''Data\eazybusiness_Mirror_standby.undo'")
        );

        let mut bad_reloc = task.clone();
        bad_reloc.relocate_data_dir = Some(PathBuf::from("D:\\SQL\n!!whoami"));
        assert!(
            build_standby_restore_plan(&bad_reloc, &mssql_conn, std::slice::from_ref(&manifest))
                .is_err()
        );

        // Wildcard `*` ALWAYS uses deterministic prefix even with 1 DB, AND disambiguates same-name DBs from 2 servers (#113)!
        let mut second_manifest = manifest.clone();
        second_manifest.backup_id = BackupId::new();
        second_manifest.database_name = "mandant2".to_string();
        second_manifest.archive_file_name = "mandant2_full.7z".to_string();
        second_manifest.original_file_name = "mandant2.bak".to_string();
        let mut linux_multi = task.clone();
        linux_multi.source_database = "*".to_string();
        linux_multi.restore_mode = RestoreMirrorMode::Standby;
        linux_multi.relocate_data_dir = Some(PathBuf::from("/var/opt/mssql/standby/"));
        linux_multi.target_database_name = Some("Mirror".to_string());
        let single_wild =
            build_standby_restore_plan(&linux_multi, &mssql_conn, std::slice::from_ref(&manifest))
                .unwrap();
        assert_eq!(single_wild.target_database, "Mirror_eazybusiness");
        let multi_plan = build_standby_restore_plan(
            &linux_multi,
            &mssql_conn,
            &[manifest.clone(), second_manifest],
        )
        .unwrap();
        assert_eq!(multi_plan.step_count, 2);
        assert!(multi_plan.source_database.contains("eazybusiness"));
        assert!(multi_plan.source_database.contains("mandant2"));
        assert!(
            multi_plan
                .script_preview
                .contains("/var/opt/mssql/standby/Mirror_eazybusiness_standby.undo")
        );
        assert!(
            multi_plan
                .script_preview
                .contains("/var/tmp/db2worm-standby/")
        );
        // Two servers with identical DB name `erp` get distinct disambiguated standby targets (#113)
        let mut srv_a = manifest.clone();
        srv_a.database_name = "erp".to_string();
        srv_a.source_id = Some("mssql:srv-a:1433:-:erp".to_string());
        let mut srv_b = manifest.clone();
        srv_b.backup_id = BackupId::new();
        srv_b.database_name = "erp".to_string();
        srv_b.source_id = Some("mssql:srv-b:1433:-:erp".to_string());
        let mut collide_task = linux_multi.clone();
        collide_task.target_database_name = None;
        let collide_plan =
            build_standby_restore_plan(&collide_task, &mssql_conn, &[srv_a, srv_b]).unwrap();
        let collide_targets: Vec<&str> = collide_plan.target_database.split(", ").collect();
        assert_eq!(collide_targets.len(), 2);
        assert_ne!(collide_targets[0], collide_targets[1]);

        // Empty / mismatched manifests return clean errors
        assert!(build_standby_restore_plan(&task, &mssql_conn, &[]).is_err());
        let mut missing_db_task = task.clone();
        missing_db_task.source_database = "nonexistent".to_string();
        assert!(
            build_standby_restore_plan(
                &missing_db_task,
                &mssql_conn,
                std::slice::from_ref(&manifest)
            )
            .is_err()
        );

        task.restore_mode = RestoreMirrorMode::Recovery;
        task.relocate_data_dir = Some(PathBuf::from("  "));
        let rec = build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest))
            .unwrap();
        assert!(rec.script_preview.contains("RECOVERY"));
        assert!(rec.script_preview.contains("DBCC CHECKDB"));

        let mut pg_manifest = manifest;
        pg_manifest.engine = DatabaseEngine::PostgreSql;
        pg_manifest.database_name = "shopdb".to_string();
        pg_manifest.original_file_name = "shopdb_FULL.dump".to_string();
        pg_manifest.mssql_lsn = None;
        pg_manifest.pg_globals_status = Some(PgGlobalsStatus::Missing {
            reason: "permission denied".to_string(),
        });
        let pg_conn = DbmsConnectionConfig {
            id: "mirror-pg".to_string(),
            name: "Standby PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "10.0.0.51".to_string(),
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
        task.source_database = "shopdb".to_string();
        task.target_database_name = None;
        task.restore_mode = RestoreMirrorMode::NoRecovery;
        let pg_plan =
            build_standby_restore_plan(&task, &pg_conn, std::slice::from_ref(&pg_manifest))
                .unwrap();
        assert!(pg_plan.script_preview.contains("pg_restore"));
        assert!(!pg_plan.script_preview.contains("shopdb_globals.sql"));
        assert!(pg_plan.script_preview.contains("always finish online"));
        assert_eq!(pg_plan.target_database, "shopdb");

        pg_manifest.pg_globals_status = Some(PgGlobalsStatus::Included);
        task.restore_mode = RestoreMirrorMode::Recovery;
        let pg_with_globals = build_standby_restore_plan(&task, &pg_conn, &[pg_manifest]).unwrap();
        assert!(
            pg_with_globals
                .script_preview
                .contains("shopdb_globals.sql")
        );
    }

    struct MockStandbyExecutor {
        db_states: Mutex<BTreeMap<String, TargetDbState>>,
        executed_sql: Mutex<Vec<String>>,
        disconnected: Mutex<Vec<String>>,
        dropped: Mutex<Vec<String>>,
        promoted: Mutex<Vec<String>>,
        pg_calls: Mutex<Vec<(String, bool, bool)>>,
        inject_checkdb_corruption: Mutex<bool>,
        inject_checkdb_exec_err: Mutex<bool>,
        inject_pg_err: Mutex<bool>,
        fail_query_state: Mutex<bool>,
        keep_restoring_on_stopat_files: Mutex<Vec<String>>,
        volume_stats_override: Mutex<Option<Result<Vec<MsSqlVolumeInfo>, String>>>,
        db_file_allocations: Mutex<BTreeMap<String, Vec<MsSqlDbFileAllocation>>>,
    }

    impl MockStandbyExecutor {
        fn new() -> Self {
            Self {
                db_states: Mutex::new(BTreeMap::new()),
                executed_sql: Mutex::new(Vec::new()),
                disconnected: Mutex::new(Vec::new()),
                dropped: Mutex::new(Vec::new()),
                promoted: Mutex::new(Vec::new()),
                pg_calls: Mutex::new(Vec::new()),
                inject_checkdb_corruption: Mutex::new(false),
                inject_checkdb_exec_err: Mutex::new(false),
                inject_pg_err: Mutex::new(false),
                fail_query_state: Mutex::new(false),
                keep_restoring_on_stopat_files: Mutex::new(Vec::new()),
                volume_stats_override: Mutex::new(None),
                db_file_allocations: Mutex::new(BTreeMap::new()),
            }
        }
    }

    #[async_trait]
    impl StandbyTargetExecutor for MockStandbyExecutor {
        async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String> {
            if *self.fail_query_state.lock().unwrap() {
                return Err("simulated SQL connect timeout".to_string());
            }
            Ok(self
                .db_states
                .lock()
                .unwrap()
                .get(&db_name.to_ascii_lowercase())
                .cloned()
                .unwrap_or(TargetDbState::NotFound))
        }

        async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
            Ok((
                r"D:\SQLDefault\Data".to_string(),
                r"E:\SQLDefault\Log".to_string(),
            ))
        }

        async fn read_mssql_filelist(
            &self,
            _server_backup_path: &str,
        ) -> Result<Vec<MsSqlLogicalFile>, String> {
            Ok(vec![
                MsSqlLogicalFile {
                    logical_name: "eazy_Data".to_string(),
                    physical_name: r"C:\Old\eazy.mdf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: None,
                },
                MsSqlLogicalFile {
                    logical_name: "eazy_Log".to_string(),
                    physical_name: r"C:\Old\eazy_log.ldf".to_string(),
                    file_type: "L".to_string(),
                    size_bytes: None,
                },
            ])
        }

        async fn query_mssql_volume_stats(&self) -> Result<Vec<MsSqlVolumeInfo>, String> {
            if let Some(ref over) = *self.volume_stats_override.lock().unwrap() {
                return over.clone();
            }
            let cap = 500 * GIB;
            Ok(vec![
                MsSqlVolumeInfo {
                    volume_mount_point: r"D:\".to_string(),
                    available_bytes: cap,
                    total_bytes: cap,
                    is_linux_path_fallback: false,
                },
                MsSqlVolumeInfo {
                    volume_mount_point: r"E:\".to_string(),
                    available_bytes: cap,
                    total_bytes: cap,
                    is_linux_path_fallback: false,
                },
                MsSqlVolumeInfo {
                    volume_mount_point: r"C:\".to_string(),
                    available_bytes: cap,
                    total_bytes: cap,
                    is_linux_path_fallback: false,
                },
                MsSqlVolumeInfo {
                    volume_mount_point: "/var/opt/mssql/data".to_string(),
                    available_bytes: cap,
                    total_bytes: cap,
                    is_linux_path_fallback: true,
                },
            ])
        }

        async fn query_mssql_db_file_allocations(
            &self,
            db_name: &str,
        ) -> Result<Vec<MsSqlDbFileAllocation>, String> {
            Ok(self
                .db_file_allocations
                .lock()
                .unwrap()
                .get(&db_name.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default())
        }

        async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String> {
            self.disconnected.lock().unwrap().push(db_name.to_string());
            Ok(())
        }

        async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String> {
            self.executed_sql.lock().unwrap().push(sql.to_string());
            // Track simulated state transitions from executed RESTORE statements (skip leading `USE [master];`)
            let restore_slice = sql.find("RESTORE ").map(|i| &sql[i..]).unwrap_or(sql);
            if let Some(start) = restore_slice.find('[')
                && let Some(end) = restore_slice[start + 1..].find(']')
            {
                let db = restore_slice[start + 1..start + 1 + end].to_ascii_lowercase();
                let keep_restoring = sql.contains("RESTORE LOG")
                    && sql.contains("STOPAT =")
                    && self
                        .keep_restoring_on_stopat_files
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|needle| sql.contains(needle));
                let next_state = if keep_restoring {
                    TargetDbState::Restoring
                } else if sql.contains("WITH STANDBY") || sql.contains(", STANDBY =") {
                    TargetDbState::Standby
                } else if sql.contains("NORECOVERY") {
                    TargetDbState::Restoring
                } else {
                    TargetDbState::Online
                };
                self.db_states.lock().unwrap().insert(db, next_state);
            }
            Ok(())
        }

        async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String> {
            if *self.inject_checkdb_exec_err.lock().unwrap() {
                return Err("simulated CHECKDB transport failure".to_string());
            }
            if *self.inject_checkdb_corruption.lock().unwrap() {
                return Ok(CheckDbReport {
                    database_name: db_name.to_string(),
                    passed: false,
                    issues: vec![db2worm_db_mssql::CheckDbIssue {
                        error: 8939,
                        level: 16,
                        state: 98,
                        message: "Table error: Object ID 100, page (1:512) Test failed".to_string(),
                        repair_level: Some("repair_allow_data_loss".to_string()),
                    }],
                    summary: "Err 8939 (Lv 16): Table error: Object ID 100".to_string(),
                });
            }
            Ok(CheckDbReport {
                database_name: db_name.to_string(),
                passed: true,
                issues: Vec::new(),
                summary: format!("DBCC CHECKDB ({db_name}) completed with 0 errors."),
            })
        }

        async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String> {
            self.dropped.lock().unwrap().push(db_name.to_string());
            self.db_states
                .lock()
                .unwrap()
                .remove(&db_name.to_ascii_lowercase());
            Ok(())
        }

        async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String> {
            self.promoted.lock().unwrap().push(db_name.to_string());
            self.db_states
                .lock()
                .unwrap()
                .insert(db_name.to_ascii_lowercase(), TargetDbState::Online);
            Ok(())
        }

        async fn restore_and_verify_postgres(
            &self,
            target_db: &str,
            _dump_path: &Path,
            overwrite_existing: bool,
            drop_after: bool,
        ) -> Result<String, String> {
            self.pg_calls.lock().unwrap().push((
                target_db.to_string(),
                overwrite_existing,
                drop_after,
            ));
            if *self.inject_pg_err.lock().unwrap() {
                return Err("simulated pg_restore failure".to_string());
            }
            Ok(format!("pg_restore verified {target_db} (12 relations)"))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_test_archive(
        backend: &dyn StorageBackend,
        archiver: &SevenZipArchiver,
        subdir: &str,
        db_name: &str,
        engine: DatabaseEngine,
        kind: BackupKind,
        original_file_name: &str,
        payload: &[u8],
        pw: &SecretString,
        created_at: DateTime<Utc>,
        lsn: Option<MsSqlLsnMetadata>,
    ) -> BackupManifest {
        let tmp = tempdir().unwrap();
        let native_path = tmp.path().join(original_file_name);
        std::fs::write(&native_path, payload).unwrap();
        let backup_id = BackupId::new();
        let archive_name = format!(
            "{}_{}_{}.7z",
            sanitize_identifier(db_name),
            kind.as_str(),
            backup_id
        );
        let archive_path = tmp.path().join(&archive_name);
        let packed = archiver
            .compress_file(&native_path, &archive_path, Some(pw))
            .await
            .unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id,
            engine,
            database_name: db_name.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: created_at,
            created_at_epoch: created_at.timestamp(),
            archive_file_name: archive_name,
            archive_size_bytes: packed.archive_size_bytes,
            archive_sha256: packed.archive_sha256,
            original_file_name: original_file_name.to_string(),
            original_size_bytes: payload.len() as u64,
            encrypted: packed.encrypted,
            header_encrypted: packed.header_encrypted,
            compression_level: packed.compression_level,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: lsn,
            tool_version: "1.0.0-rc.4".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
        };
        db2worm_storage::upload_backup_atomic(backend, subdir, &archive_path, &manifest)
            .await
            .unwrap();
        manifest
    }

    #[test]
    fn incremental_planner_checkdb_policy_and_state_store_cover_all_branches() {
        use chrono::TimeZone;

        let dir = tempdir().unwrap();
        assert!(StandbyStateStore::load(dir.path()).entries.is_empty());

        let now = Utc.with_ymd_and_hms(2026, 12, 18, 3, 15, 0).unwrap();
        let step_full = BackupHeaderInfo {
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            first_lsn: 100,
            last_lsn: 200,
            checkpoint_lsn: 150,
            database_backup_lsn: 100,
            backup_set_guid: "guid-full-1".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            backup_start_utc: now,
            backup_finish_utc: now,
            is_damaged: false,
            file_path: "erp_full.7z".to_string(),
            server_utc_offset_minutes: None,
            logical_files: Vec::new(),
            has_backup_checksums: Some(true),
        };
        let step_diff = BackupHeaderInfo {
            backup_kind: BackupKind::Diff,
            first_lsn: 200,
            last_lsn: 300,
            differential_base_guid: Some("guid-full-1".to_string()),
            backup_set_guid: "guid-diff-1".to_string(),
            file_path: "erp_diff.7z".to_string(),
            ..step_full.clone()
        };
        let step_log = BackupHeaderInfo {
            backup_kind: BackupKind::Log,
            first_lsn: 300,
            last_lsn: 400,
            backup_set_guid: "guid-log-1".to_string(),
            file_path: "erp_log.7z".to_string(),
            ..step_full.clone()
        };

        let empty_plan = RestorePlan {
            database_name: "erp".to_string(),
            steps: Vec::new(),
            stop_at_utc: None,
            covered_until_utc: now,
        };
        assert_eq!(
            plan_incremental_standby_sync(
                &empty_plan,
                None,
                TargetDbState::NotFound,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::UpToDate
        );

        let full_chain = RestorePlan {
            database_name: "erp".to_string(),
            steps: vec![step_full.clone(), step_diff.clone(), step_log.clone()],
            stop_at_utc: None,
            covered_until_utc: now,
        };

        // Recovery mode re-seeds unless online + matching GUID + LSN
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                None,
                TargetDbState::Online,
                RestoreMirrorMode::Recovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        let mut st = StandbyDbState::empty("t1", "erp", "erp", "erp", DatabaseEngine::MsSql);
        st.applied_full_guid = Some("GUID-FULL-1".to_string()); // uppercase verifies case-insensitive match (#113)
        st.applied_recovery_fork_id = Some("FORK-1".to_string());
        st.applied_last_lsn = Some("400".to_string());
        st.covered_until_utc = Some(now);
        st.last_sync_utc = Some(now);
        st.last_applied_steps = 3;
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Online,
                RestoreMirrorMode::Recovery
            ),
            StandbySyncDecision::UpToDate
        );

        // NoRecovery / Standby state transitions & failover fence (#113)
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::NotFound,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        // Previously mirrored standby DB found ONLINE MUST refuse automatic overwrite (#113)!
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Online,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::RefusedPromotedOrOnline { .. }
        ));
        // Explicit `promoted_at_utc` fence refuses overwrite even in Recovery mode or when NotFound (#113)!
        let mut promoted_st = st.clone();
        promoted_st.promoted_at_utc = Some(now);
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&promoted_st),
                TargetDbState::Online,
                RestoreMirrorMode::Recovery
            ),
            StandbySyncDecision::RefusedPromotedOrOnline { .. }
        ));
        // Switching Restoring -> Standby with no new logs emits TransitionToStandby (#113)!
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::Standby
            ),
            StandbySyncDecision::TransitionToStandby
        );
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                None,
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::UpToDate
        );

        // Incremental LOG tail (LSN 300 -> 400)
        st.applied_last_lsn = Some("300".to_string());
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Standby,
                RestoreMirrorMode::Standby
            ),
            StandbySyncDecision::ApplyIncremental {
                steps: vec![step_log.clone()]
            }
        );

        // Incremental DIFF + LOG tail (LSN 200 -> 300..400)
        st.applied_last_lsn = Some("200".to_string());
        assert_eq!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::ApplyIncremental {
                steps: vec![step_diff.clone(), step_log.clone()]
            }
        );

        // LSN continuity gap triggers safe FullReseed
        let gapped_log = BackupHeaderInfo {
            first_lsn: 350,
            last_lsn: 450,
            ..step_log.clone()
        };
        let gapped_chain = RestorePlan {
            database_name: "erp".to_string(),
            steps: vec![step_full.clone(), gapped_log],
            stop_at_utc: None,
            covered_until_utc: now,
        };
        st.applied_last_lsn = Some("200".to_string());
        assert!(matches!(
            plan_incremental_standby_sync(
                &gapped_chain,
                Some(&st),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));

        // GUID / Fork / Missing-LSN mismatches trigger FullReseed
        let mut bad_guid = st.clone();
        bad_guid.applied_full_guid = Some("old-guid".to_string());
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&bad_guid),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        let mut bad_fork = st.clone();
        bad_fork.applied_recovery_fork_id = Some("other-fork".to_string());
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&bad_fork),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));
        let mut bad_lsn = st.clone();
        bad_lsn.applied_last_lsn = None;
        assert!(matches!(
            plan_incremental_standby_sync(
                &full_chain,
                Some(&bad_lsn),
                TargetDbState::Restoring,
                RestoreMirrorMode::NoRecovery
            ),
            StandbySyncDecision::FullReseed { .. }
        ));

        // should_run_checkdb & standby_task_is_due + StandbyStateStore persistence
        let mut task = RestoreMirrorTaskConfig {
            id: "t1".to_string(),
            name: "ERP Standby".to_string(),
            target_connection_id: "sql-b".to_string(),
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
            ..Default::default()
        };
        assert!(should_run_checkdb(&task, None, "guid-full-1", false, now));
        st.verified_full_guid = Some("guid-full-1".to_string());
        st.last_checkdb_utc = Some(now);
        assert!(!should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-1",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-1",
            true,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-2",
            false,
            now
        ));
        // Failed CHECKDB cooldown suppresses immediate 10-min re-loops on the same FULL (#113)!
        let mut failed_chk = st.clone();
        failed_chk.verified_full_guid = None;
        failed_chk.last_attempted_checkdb_full_guid = Some("guid-full-2".to_string());
        failed_chk.last_attempted_checkdb_utc = Some(now - chrono::Duration::minutes(10));
        assert!(!should_run_checkdb(
            &task,
            Some(&failed_chk),
            "guid-full-2",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&failed_chk),
            "guid-full-2",
            false,
            now + chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS)
        ));

        task.checkdb_hour_utc = Some(3);
        assert!(!should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-1",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&st),
            "guid-full-2",
            false,
            now
        ));
        // Scheduled checkdb_hour_utc suppresses repeat attempts on the same UTC day and retries next day (#113)!
        let mut failed_chk_day = st.clone();
        failed_chk_day.verified_full_guid = None;
        failed_chk_day.last_attempted_checkdb_full_guid = Some("guid-full-2".to_string());
        failed_chk_day.last_attempted_checkdb_utc = Some(now - chrono::Duration::minutes(10));
        assert!(!should_run_checkdb(
            &task,
            Some(&failed_chk_day),
            "guid-full-2",
            false,
            now
        ));
        assert!(should_run_checkdb(
            &task,
            Some(&failed_chk_day),
            "guid-full-2",
            false,
            now + chrono::Duration::days(1)
        ));
        let wrong_hour = Utc.with_ymd_and_hms(2026, 12, 18, 4, 0, 0).unwrap();
        assert!(!should_run_checkdb(
            &task,
            None,
            "guid-full-1",
            false,
            wrong_hour
        ));

        task.verify_checkdb = false;
        assert!(!should_run_checkdb(&task, None, "guid-full-1", false, now));
        assert!(should_run_checkdb(&task, None, "guid-full-1", true, now));

        // StateStore save + reload + due checks
        let mut store = StandbyStateStore::default();
        store.upsert(st.clone());
        store.save(dir.path()).unwrap();
        let loaded = StandbyStateStore::load(dir.path());
        assert_eq!(loaded.entries_for_task("t1").len(), 1);
        assert!(loaded.get("t1", "erp").is_some());

        task.enabled = false;
        assert!(!standby_task_is_due(&task, &loaded, None, now));
        task.enabled = true;
        assert!(!standby_task_is_due(&task, &loaded, None, now));
        let later = now + chrono::Duration::minutes(11);
        assert!(standby_task_is_due(&task, &loaded, None, later));
        assert!(!standby_task_is_due(
            &task,
            &loaded,
            Some(now + chrono::Duration::minutes(5)),
            later
        ));

        // Nightly checkdb hour triggers even with poll_interval_minutes = 0
        task.poll_interval_minutes = 0;
        task.verify_checkdb = true;
        task.checkdb_hour_utc = Some(3);
        let next_day = Utc.with_ymd_and_hms(2026, 12, 19, 3, 5, 0).unwrap();
        assert!(standby_task_is_due(&task, &loaded, None, next_day));
        assert!(!standby_task_is_due(
            &task,
            &loaded,
            Some(next_day - chrono::Duration::minutes(5)),
            next_day
        ));

        assert_eq!(
            build_standby_undo_path(r"D:\SQL\", "eazybusiness"),
            r"D:\SQL\eazybusiness_standby.undo"
        );
        assert_eq!(
            build_standby_undo_path("/var/opt/mssql/", "eazybusiness"),
            "/var/opt/mssql/eazybusiness_standby.undo"
        );
        assert_eq!(
            build_standby_undo_path("/", "erp"),
            format!(
                "/{}_standby.undo",
                db2worm_db_mssql::build_relocate_file_stem("erp")
            )
        );
        assert_ne!(
            build_standby_undo_path("/var/opt/mssql", "Sales.EU"),
            build_standby_undo_path("/var/opt/mssql", "Sales EU")
        );
    }

    #[tokio::test]
    async fn live_standby_sync_checkdb_corruption_and_failover_promote_work_e2e() {
        let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let pw = SecretString::new("StandbyTestPass#2026!".to_string());
        let executor = MockStandbyExecutor::new();

        let mssql_conn = DbmsConnectionConfig {
            id: "sql-b".to_string(),
            name: "Hotspare SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.50".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let mut task = RestoreMirrorTaskConfig {
            id: "rt-erp".to_string(),
            name: "ERP Hotspare".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "sql-b".to_string(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };

        // Empty WORM folder surfaces clear error
        let empty_run = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(!empty_run.failed_dbs.is_empty());

        // 1) Publish encrypted FULL -> FullReseed + automatic isolated DBCC CHECKDB PASS + DROP!
        let t0 = Utc::now() - chrono::Duration::minutes(30);
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            "eazybusiness_FULL.bak",
            b"MSSQL-FULL-PAYLOAD-BYTES",
            &pw,
            t0,
            Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-full-001".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;

        let run1 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run1.failed_dbs.is_empty(), "{:?}", run1.failed_dbs);
        assert_eq!(run1.succeeded_dbs, vec!["eazybusiness"]);
        assert_eq!(run1.results[0].sync_action, "full_reseed");
        assert_eq!(run1.results[0].applied_steps, 1);
        assert!(run1.results[0].checkdb_ran);
        assert_eq!(run1.results[0].checkdb_passed, Some(true));
        // Isolated check DB MUST have been dropped cleanly
        assert!(
            executor
                .dropped
                .lock()
                .unwrap()
                .contains(&"eazybusiness_DB2WORM_Check".to_string())
        );
        // Catalog MUST hold a real passing RestoreTestRecord!
        let tests = catalog.lock().unwrap().list_restore_tests(5).unwrap();
        assert_eq!(tests.len(), 1);
        assert!(tests[0].passed && tests[0].checkdb_passed);

        // 2) Immediate second run is UpToDate & skips redundant CHECKDB
        let run2 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run2.failed_dbs.is_empty());
        assert_eq!(run2.results[0].sync_action, "up_to_date");
        assert!(!run2.results[0].checkdb_ran);

        // 3) Publish incremental LOG (200..300) -> ONLY LOG applied incrementally, no re-seed!
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "eazybusiness_LOG.trn",
            b"MSSQL-LOG-1-BYTES",
            &pw,
            t0 + chrono::Duration::minutes(10),
            Some(MsSqlLsnMetadata {
                first_lsn: "200".to_string(),
                last_lsn: "300".to_string(),
                checkpoint_lsn: "250".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-log-001".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;
        task.restore_mode = RestoreMirrorMode::Standby;
        let run3 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run3.failed_dbs.is_empty(), "{:?}", run3.failed_dbs);
        assert_eq!(run3.results[0].sync_action, "incremental");
        assert_eq!(run3.results[0].applied_steps, 1);
        assert!(!run3.results[0].checkdb_ran);

        // 4) Next LOG onto STANDBY DB disconnects sessions before applying!
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "eazybusiness_LOG.trn",
            b"MSSQL-LOG-2-BYTES",
            &pw,
            t0 + chrono::Duration::minutes(20),
            Some(MsSqlLsnMetadata {
                first_lsn: "300".to_string(),
                last_lsn: "400".to_string(),
                checkpoint_lsn: "350".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-log-002".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;
        let run4 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run4.failed_dbs.is_empty(), "{:?}", run4.failed_dbs);
        assert_eq!(run4.results[0].sync_action, "incremental");
        assert!(
            executor
                .disconnected
                .lock()
                .unwrap()
                .contains(&"eazybusiness".to_string())
        );

        // 5) Inject DBCC CHECKDB corruption (Err 8939) + force_verify -> fails loudly AND drops check DB!
        *executor.inject_checkdb_corruption.lock().unwrap() = true;
        let drops_before = executor.dropped.lock().unwrap().len();
        let run5 = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert_eq!(run5.failed_dbs.len(), 1);
        assert!(run5.failed_dbs[0].1.contains("8939"));
        assert_eq!(run5.results[0].checkdb_passed, Some(false));
        assert!(executor.dropped.lock().unwrap().len() > drops_before);
        *executor.inject_checkdb_corruption.lock().unwrap() = false;

        // 5b) Inject CHECKDB transport error -> still drops check DB & records failed RestoreTestRecord
        *executor.inject_checkdb_exec_err.lock().unwrap() = true;
        let run5b = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert_eq!(run5b.failed_dbs.len(), 1);
        *executor.inject_checkdb_exec_err.lock().unwrap() = false;

        // 6) Emergency Failover Promote: STANDBY -> ONLINE!
        let promo = promote_standby_task_with_executor(
            &task,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(promo.failed_dbs.is_empty(), "{:?}", promo.failed_dbs);
        assert_eq!(promo.promoted_dbs, vec!["eazybusiness"]);
        // Second promote is idempotent on ONLINE DB
        let promo_again = promote_standby_task_with_executor(
            &task,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_again.promoted_dbs, vec!["eazybusiness"]);
        // Promoting a missing DB returns clean failure
        let promo_missing = promote_standby_task_with_executor(
            &task,
            &mssql_conn,
            &data_dir,
            Some("ghost_db"),
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_missing.failed_dbs.len(), 1);

        // 7) Promoted DB MUST refuse automatic sync even when overwrite_existing = true (#113 P0)!
        let refused_promoted = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(refused_promoted.failed_dbs.len(), 1);
        assert_eq!(refused_promoted.results[0].sync_action, "refused_promoted");
        assert!(refused_promoted.failed_dbs[0].1.contains("failover fence"));

        // Empty standby_state.json + ONLINE DB in NoRecovery/Standby MUST still refuse overwrite (#14)!
        let mut fresh_store = StandbyStateStore::load(&data_dir);
        fresh_store.entries.clear();
        fresh_store.save(&data_dir).unwrap();
        let refused_online_no_state = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(refused_online_no_state.failed_dbs.len(), 1);
        assert_eq!(
            refused_online_no_state.results[0].sync_action,
            "refused_promoted"
        );
        assert!(refused_online_no_state.failed_dbs[0].1.contains("ONLINE"));

        // Corrupt standby_state.json MUST fail closed on both sync and promote without overwriting file (#14)!
        let state_path = data_dir.join(STANDBY_STATE_FILE);
        std::fs::write(&state_path, "{corrupt-json").unwrap();
        let refused_corrupt_sync = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(refused_corrupt_sync.failed_dbs.len(), 1);
        assert!(
            refused_corrupt_sync.failed_dbs[0]
                .1
                .contains("standby_state.json")
        );
        let refused_corrupt_promote = promote_standby_task_with_executor(
            &task,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(refused_corrupt_promote.failed_dbs.len(), 1);
        assert!(
            refused_corrupt_promote.failed_dbs[0]
                .1
                .contains("standby_state.json")
        );
        assert_eq!(
            std::fs::read_to_string(&state_path).unwrap(),
            "{corrupt-json"
        );
        fresh_store.save(&data_dir).unwrap();

        // Test overwrite_existing = false against an existing RESTORING DB with empty state
        executor
            .db_states
            .lock()
            .unwrap()
            .insert("eazybusiness".to_string(), TargetDbState::Restoring);
        task.overwrite_existing = false;
        let blocked = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(blocked.failed_dbs.len(), 1);
        assert!(
            blocked.failed_dbs[0]
                .1
                .contains("overwrite_existing = false")
        );
        task.overwrite_existing = true;

        // 8) Broken LSN chain (gap 400 -> 900) alerts loudly with fallback hint
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "eazybusiness",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "eazybusiness_LOG.trn",
            b"MSSQL-LOG-GAP",
            &pw,
            t0 + chrono::Duration::minutes(25),
            Some(MsSqlLsnMetadata {
                first_lsn: "900".to_string(),
                last_lsn: "950".to_string(),
                checkpoint_lsn: "910".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-log-gap".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;
        let gap_run = execute_standby_task_with_executor(
            &task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(gap_run.failed_dbs.len(), 1);
        assert_eq!(gap_run.results[0].sync_action, "chain_error");
        assert!(gap_run.failed_dbs[0].1.contains("best intact fallback"));

        // 9) PostgreSQL standby sync + isolated drop_after verify + UpToDate + Promote rejection
        let pg_conn = DbmsConnectionConfig {
            id: "pg-b".to_string(),
            name: "Standby PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "10.0.0.51".to_string(),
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
        let pg_task = RestoreMirrorTaskConfig {
            id: "rt-pg".to_string(),
            name: "Shop PG Standby".to_string(),
            target_connection_id: "pg-b".to_string(),
            source_database: "shopdb".to_string(),
            ..Default::default()
        };
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "shopdb",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "shopdb_FULL.dump",
            b"PGDMP\x01\x0e\x00test-pg-custom-dump",
            &pw,
            t0,
            None,
        )
        .await;
        let pg_run1 = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(pg_run1.failed_dbs.is_empty(), "{:?}", pg_run1.failed_dbs);
        assert_eq!(pg_run1.results[0].sync_action, "pg_restore");
        assert_eq!(pg_run1.results[0].checkdb_passed, Some(true));
        let pg_calls = executor.pg_calls.lock().unwrap().clone();
        // Single live restore+verify avoids wasteful PG double-restore on initial sync (#113)!
        assert_eq!(pg_calls.len(), 1);
        assert_eq!(pg_calls[0], ("shopdb".to_string(), true, false));

        // Second PG run is UpToDate
        let pg_run2 = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_run2.results[0].sync_action, "up_to_date");

        // Forced re-verify on an up-to-date PG mirror runs isolated `_db2worm_check` with drop_after = true!
        let pg_force = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert!(pg_force.failed_dbs.is_empty(), "{:?}", pg_force.failed_dbs);
        assert!(pg_force.results[0].checkdb_ran);
        assert_eq!(
            executor.pg_calls.lock().unwrap().last().cloned(),
            Some(("shopdb_db2worm_check".to_string(), true, true))
        );

        // PG promote returns clear diagnostic
        let pg_promo = promote_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_promo.failed_dbs.len(), 1);

        // PG verify failure path records failed RestoreTestRecord
        *executor.inject_pg_err.lock().unwrap() = true;
        let pg_fail = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_fail.failed_dbs.len(), 1);
        assert_eq!(pg_fail.results[0].checkdb_passed, Some(false));
        *executor.inject_pg_err.lock().unwrap() = false;

        // PG promoted failover fence refuses automatic overwrite (#113, lines 2106-2126)
        {
            let mut st_pg = StandbyStateStore::load(&data_dir);
            if let Some(entry) = st_pg.get(&pg_task.id, "shopdb").cloned() {
                let mut fenced = entry;
                fenced.promoted_at_utc = Some(Utc::now());
                st_pg.upsert(fenced);
                st_pg.save(&data_dir).unwrap();
            }
        }
        let pg_fenced = execute_standby_task_with_executor(
            &pg_task,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_fenced.results[0].sync_action, "refused_promoted");
        assert_eq!(pg_fenced.failed_dbs.len(), 1);

        // PG wrong password staging error path (lines 2186-2202)
        let mut pg_task_wrong_pw = pg_task.clone();
        pg_task_wrong_pw.id = "rt-pg-badpw".to_string();
        let bad_pw = SecretString::new("WrongPassphrase!00");
        let pg_bad_pw = execute_standby_task_with_executor(
            &pg_task_wrong_pw,
            &pg_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&bad_pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_bad_pw.results[0].sync_action, "error");
        assert_eq!(pg_bad_pw.failed_dbs.len(), 1);

        // Query-state transport failure & promote-with-empty-state fallbacks
        *executor.fail_query_state.lock().unwrap() = true;
        let fresh_task = RestoreMirrorTaskConfig {
            id: "rt-fresh".to_string(),
            name: "Fresh".to_string(),
            target_connection_id: "sql-b".to_string(),
            source_database: "*".to_string(),
            restore_mode: RestoreMirrorMode::Recovery,
            ..Default::default()
        };
        let promo_empty = promote_standby_task_with_executor(
            &fresh_task,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_empty.failed_dbs.len(), 1);

        let mut named_fresh = fresh_task.clone();
        named_fresh.source_database = "eazybusiness".to_string();
        let promo_err = promote_standby_task_with_executor(
            &named_fresh,
            &mssql_conn,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert_eq!(promo_err.failed_dbs.len(), 1);

        let mut state_err_task = task.clone();
        state_err_task.source_database = "eazybusiness".to_string();
        let _ = execute_standby_task_with_executor(
            &state_err_task,
            &mssql_conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        *executor.fail_query_state.lock().unwrap() = false;

        // Recovery mode step helper check
        assert_eq!(
            step_recovery_for_mode(RestoreMirrorMode::Recovery, true, r"D:\SQL", "db"),
            MsSqlStepRecovery::Recovery
        );
        assert_eq!(
            step_recovery_for_mode(RestoreMirrorMode::Recovery, false, r"D:\SQL", "db"),
            MsSqlStepRecovery::NoRecovery
        );
    }

    #[tokio::test]
    async fn standby_wildcard_records_distinct_restore_tests_persists_partial_lsn_and_supports_raw_format()
     {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let executor = MockStandbyExecutor::new();

        // Publish TWO raw unarchived (`ArchiveFormat::None`) MS SQL FULL backups for two DBs — ZERO 7-Zip needed (#115)!
        let t0 = Utc::now() - chrono::Duration::minutes(30);
        for (db_name, guid) in [("db_alpha", "guid-alpha-1"), ("db_beta", "guid-beta-1")] {
            let tmp = tempdir().unwrap();
            let raw_file = tmp.path().join(format!("{db_name}_FULL.bak"));
            std::fs::write(&raw_file, b"RAW-MSSQL-FULL-PAYLOAD").unwrap();
            let (sha, sz) = db2worm_core::sha256_file(&raw_file).unwrap();
            let backup_id = BackupId::new();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id,
                engine: DatabaseEngine::MsSql,
                database_name: db_name.to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                created_at_utc: t0,
                created_at_epoch: t0.timestamp(),
                archive_file_name: format!("{db_name}_FULL_{backup_id}.bak"),
                archive_size_bytes: sz,
                archive_sha256: sha,
                original_file_name: format!("{db_name}_FULL.bak"),
                original_size_bytes: sz,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "200".to_string(),
                    checkpoint_lsn: "150".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: guid.to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-raw-1".to_string(),
                    is_damaged: false,
                    has_backup_checksums: Some(false),
                    ..Default::default()
                }),
                tool_version: "1.0.0-rc.4".to_string(),
                source_id: None,
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
            };
            db2worm_storage::upload_backup_atomic(&backend, "DB2WORM", &raw_file, &m)
                .await
                .unwrap();
        }

        let mssql_conn = DbmsConnectionConfig {
            id: "sql-raw".to_string(),
            name: "Raw Standby SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.55".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let task = RestoreMirrorTaskConfig {
            id: "rt-raw".to_string(),
            name: "Raw Wildcard Standby".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "sql-raw".to_string(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: true,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };

        // Run with `archiver = None`! Both DBs sync, CHECKDB runs with NO `CHECKSUM` (avoiding Msg 3187),
        // and BOTH DBs get distinct `RestoreTestRecord` rows in SQLite (#113, #115, #122)!
        let run = execute_standby_task_with_executor_opt(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run.failed_dbs.is_empty(), "{:?}", run.failed_dbs);
        assert_eq!(run.succeeded_dbs.len(), 2);
        let recorded = catalog.lock().unwrap().list_restore_tests(10).unwrap();
        assert_eq!(
            recorded.len(),
            2,
            "wildcard standby MUST store distinct RestoreTestRecord per DB (#113)"
        );
        assert!(
            executor
                .executed_sql
                .lock()
                .unwrap()
                .iter()
                .all(|sql| !sql.contains("CHECKSUM")),
            "backups with has_backup_checksums=false MUST omit WITH CHECKSUM"
        );

        // validate_mssql_relocated_moves fail-closed checks (#114)
        assert!(validate_mssql_relocated_moves("db_check", &[], r"D:\Data", r"D:\Log").is_err());
        let lf = vec![MsSqlLogicalFile {
            logical_name: "prod_Data".to_string(),
            physical_name: r"D:\Data\db_check_0.mdf".to_string(),
            file_type: "D".to_string(),
            size_bytes: None,
        }];
        assert!(validate_mssql_relocated_moves("db_check", &lf, "", r"D:\Log").is_err());
        assert!(
            validate_mssql_relocated_moves("db_check", &lf, r"D:\Data", r"D:\Log")
                .unwrap_err()
                .contains("collides with source physical path")
        );

        // Cover safe verification DB naming, disambiguation, state store corrupt load,
        // promoted-task scheduling fence, and TransitionToStandby / already-existing check DB guards.
        let long_pg = "a".repeat(70);
        let pg_check =
            build_safe_verification_db_name(&long_pg, DatabaseEngine::PostgreSql, "_DB2WORM_Check");
        assert!(pg_check.len() <= 63 && !pg_check.eq_ignore_ascii_case(&long_pg));
        let empty_suf = build_safe_verification_db_name("!!!", DatabaseEngine::MsSql, "");
        assert!(empty_suf.len() <= 128 && !empty_suf.is_empty());

        let disamb = disambiguate_standby_targets(
            DatabaseEngine::MsSql,
            true,
            None,
            &[
                ("srv1:erp".to_string(), "erp".to_string()),
                ("srv2:erp".to_string(), "erp".to_string()),
            ],
        );
        assert_eq!(disamb.len(), 2);
        assert_ne!(
            disamb[0].to_ascii_lowercase(),
            disamb[1].to_ascii_lowercase()
        );
        let prefixed = disambiguate_standby_targets(
            DatabaseEngine::MsSql,
            true,
            Some("mirror"),
            &[("srv1:erp".to_string(), "erp".to_string())],
        );
        assert_eq!(prefixed, vec!["mirror_erp".to_string()]);

        // Block 4 (#65): PG preserves distinct casing without hashing, normalizes prefix case
        // identically across preview/sync, and clamps >63-byte PG / >128-char MS SQL names while
        // keeping the `_{hash:06x}` suffix intact.
        let pg_distinct = disambiguate_standby_targets(
            DatabaseEngine::PostgreSql,
            true,
            None,
            &[
                ("postgres:srv1:5432:-:Shop".to_string(), "Shop".to_string()),
                ("postgres:srv1:5432:-:shop".to_string(), "shop".to_string()),
            ],
        );
        assert_eq!(pg_distinct, vec!["Shop".to_string(), "shop".to_string()]);

        let pg_upper_src = disambiguate_standby_targets(
            DatabaseEngine::PostgreSql,
            true,
            None,
            &[
                ("postgres:SRV1:5432:-:Shop".to_string(), "Shop".to_string()),
                ("postgres:SRV2:5432:-:Shop".to_string(), "Shop".to_string()),
            ],
        );
        let pg_lower_src = disambiguate_standby_targets(
            DatabaseEngine::PostgreSql,
            true,
            None,
            &[
                ("postgres:srv1:5432:-:Shop".to_string(), "Shop".to_string()),
                ("postgres:srv2:5432:-:Shop".to_string(), "Shop".to_string()),
            ],
        );
        assert_eq!(pg_upper_src, pg_lower_src);

        let long_pg_utf8 = format!("ä{}", "b".repeat(70));
        let clamped_pg = disambiguate_standby_targets(
            DatabaseEngine::PostgreSql,
            true,
            None,
            &[
                (
                    format!("postgres:s1:5432:-:{long_pg_utf8}"),
                    long_pg_utf8.clone(),
                ),
                (format!("postgres:s2:5432:-:{long_pg_utf8}"), long_pg_utf8),
            ],
        );
        assert!(clamped_pg[0].len() <= 63 && clamped_pg[1].len() <= 63);
        assert_ne!(clamped_pg[0], clamped_pg[1]);
        assert!(
            clamped_pg[0]
                .rsplit_once('_')
                .is_some_and(|(_, h)| h.len() == 6)
        );

        let long_ms = "m".repeat(140);
        let clamped_ms = disambiguate_standby_targets(
            DatabaseEngine::MsSql,
            true,
            None,
            &[
                (format!("mssql:s1:1433:-:{long_ms}"), long_ms.clone()),
                (format!("mssql:s2:1433:-:{long_ms}"), long_ms),
            ],
        );
        assert!(clamped_ms[0].chars().count() <= 128 && clamped_ms[1].chars().count() <= 128);
        assert_ne!(clamped_ms[0], clamped_ms[1]);
        assert!(
            clamped_ms[0]
                .rsplit_once('_')
                .is_some_and(|(_, h)| h.len() == 6)
        );

        let mut pg_case_store = StandbyStateStore::default();
        pg_case_store.upsert(StandbyDbState::empty(
            "t-pg",
            "postgres:srv1:5432:-:Shop",
            "Shop",
            "Shop",
            DatabaseEngine::PostgreSql,
        ));
        pg_case_store.upsert(StandbyDbState::empty(
            "t-pg",
            "postgres:srv1:5432:-:shop",
            "shop",
            "shop",
            DatabaseEngine::PostgreSql,
        ));
        assert_eq!(pg_case_store.entries_for_task("t-pg").len(), 2);
        assert_eq!(
            pg_case_store
                .get_for_engine(
                    DatabaseEngine::PostgreSql,
                    "t-pg",
                    "postgres:SRV1:5432:-:Shop"
                )
                .map(|s| s.source_database.as_str()),
            Some("Shop")
        );
        assert_eq!(
            pg_case_store
                .get_for_engine(
                    DatabaseEngine::PostgreSql,
                    "t-pg",
                    "postgres:srv1:5432:-:shop"
                )
                .map(|s| s.source_database.as_str()),
            Some("shop")
        );

        // Pre-upgrade lowercased PG key matches ONLY its exact-case source_key and migrates on upsert.
        let mut legacy_pg_store = StandbyStateStore::default();
        let legacy_key = StandbyStateStore::entry_key("t-mig", "postgres:srv1:5432:-:Shop");
        legacy_pg_store.entries.insert(
            legacy_key.clone(),
            StandbyDbState::empty(
                "t-mig",
                "postgres:srv1:5432:-:Shop",
                "Shop",
                "Shop",
                DatabaseEngine::PostgreSql,
            ),
        );
        assert!(
            legacy_pg_store
                .get_for_engine(
                    DatabaseEngine::PostgreSql,
                    "t-mig",
                    "postgres:srv1:5432:-:shop"
                )
                .is_none()
        );
        assert!(
            legacy_pg_store
                .get_for_engine(
                    DatabaseEngine::PostgreSql,
                    "t-mig",
                    "postgres:srv1:5432:-:Shop"
                )
                .is_some()
        );
        legacy_pg_store.upsert(StandbyDbState::empty(
            "t-mig",
            "postgres:srv1:5432:-:Shop",
            "Shop",
            "Shop",
            DatabaseEngine::PostgreSql,
        ));
        assert!(!legacy_pg_store.entries.contains_key(&legacy_key));
        assert_eq!(legacy_pg_store.entries_for_task("t-mig").len(), 1);

        // Upserting lowercase `shop` when legacy `Shop` occupies the lowercase key relocates `Shop`.
        let mut legacy_collision = StandbyStateStore::default();
        legacy_collision.entries.insert(
            legacy_key.clone(),
            StandbyDbState::empty(
                "t-mig",
                "postgres:srv1:5432:-:Shop",
                "Shop",
                "Shop",
                DatabaseEngine::PostgreSql,
            ),
        );
        legacy_collision.upsert(StandbyDbState::empty(
            "t-mig",
            "postgres:srv1:5432:-:shop",
            "shop",
            "shop",
            DatabaseEngine::PostgreSql,
        ));
        assert_eq!(legacy_collision.entries_for_task("t-mig").len(), 2);
        assert_eq!(
            legacy_collision
                .get_for_engine(
                    DatabaseEngine::PostgreSql,
                    "t-mig",
                    "postgres:srv1:5432:-:Shop"
                )
                .map(|s| s.source_database.as_str()),
            Some("Shop")
        );
        assert_eq!(
            legacy_collision
                .get_for_engine(
                    DatabaseEngine::PostgreSql,
                    "t-mig",
                    "postgres:srv1:5432:-:shop"
                )
                .map(|s| s.source_database.as_str()),
            Some("shop")
        );

        // Corrupt standby_state.json fails closed via load_checked; display loader returns empty (#14)
        let bad_dir = tempdir().unwrap();
        std::fs::write(bad_dir.path().join("standby_state.json"), "{corrupt").unwrap();
        assert!(StandbyStateStore::load_checked(bad_dir.path()).is_err());
        assert!(StandbyStateStore::load(bad_dir.path()).entries.is_empty());

        // Promoted standby entries pause automatic scheduling
        let now = Utc::now();
        let mut promoted_store = StandbyStateStore::default();
        let mut p_entry =
            StandbyDbState::empty(&task.id, "alpha", "alpha", "alpha", DatabaseEngine::MsSql);
        p_entry.promoted_at_utc = Some(now);
        promoted_store.upsert(p_entry);
        assert!(!standby_task_is_due(&task, &promoted_store, None, now));

        // Pinned checkdb_hour_utc & disabled task scheduling paths
        let mut disabled_task = task.clone();
        disabled_task.enabled = false;
        assert!(!standby_task_is_due(
            &disabled_task,
            &StandbyStateStore::default(),
            None,
            now
        ));
        let mut pinned_task = task.clone();
        pinned_task.poll_interval_minutes = 0;
        pinned_task.verify_checkdb = true;
        pinned_task.checkdb_hour_utc = Some(3);
        let t_0310 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 16, 3, 10, 0).unwrap();
        let empty_store = StandbyStateStore::default();
        assert!(standby_task_is_due(
            &pinned_task,
            &empty_store,
            None,
            t_0310
        ));
        assert!(!standby_task_is_due(
            &pinned_task,
            &empty_store,
            Some(t_0310 - chrono::Duration::minutes(5)),
            t_0310
        ));
        let mut checked_today_store = StandbyStateStore::default();
        let mut checked_entry = StandbyDbState::empty(
            &pinned_task.id,
            "db_alpha",
            "db_alpha",
            "db_alpha",
            DatabaseEngine::MsSql,
        );
        checked_entry.last_checkdb_utc = Some(t_0310 - chrono::Duration::minutes(5));
        checked_today_store.upsert(checked_entry);
        assert!(!standby_task_is_due(
            &pinned_task,
            &checked_today_store,
            None,
            t_0310
        ));

        // validate_mssql_relocated_moves happy path (distinct target paths)
        let ok_lf = vec![
            MsSqlLogicalFile {
                logical_name: "prod_Data".to_string(),
                physical_name: r"C:\OldData\prod.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            },
            MsSqlLogicalFile {
                logical_name: "prod_Log".to_string(),
                physical_name: r"C:\OldLog\prod_log.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: None,
            },
        ];
        assert!(
            validate_mssql_relocated_moves("db_check", &ok_lf, r"D:\NewData", r"E:\NewLog").is_ok()
        );

        // Explicitly relocated standby task exercises `task.relocate_data_dir = Some(...)`
        let mut reloc_task = task.clone();
        reloc_task.relocate_data_dir = Some(PathBuf::from(r"E:\StandbyReloc"));
        let (rd, rl) = resolve_mssql_relocate_dirs(&reloc_task, &executor)
            .await
            .unwrap();
        assert_eq!(rd, r"E:\StandbyReloc");
        assert_eq!(rl, r"E:\StandbyReloc");

        // Failed CHECKDB cooldown suppresses immediate retry and allows retry after cooldown expires
        let mut cd_entry =
            StandbyDbState::empty(&task.id, "beta", "beta", "beta", DatabaseEngine::MsSql);
        cd_entry.last_attempted_checkdb_full_guid = Some("guid-1".to_string());
        cd_entry.last_attempted_checkdb_utc = Some(now - chrono::Duration::minutes(10));
        assert!(!should_run_checkdb(
            &task,
            Some(&cd_entry),
            "guid-1",
            false,
            now
        ));
        cd_entry.last_attempted_checkdb_utc =
            Some(now - chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS + 1));
        assert!(should_run_checkdb(
            &task,
            Some(&cd_entry),
            "guid-1",
            false,
            now
        ));

        // TransitionToStandby live execution path (DB already Restoring, task switched to Standby)
        let mut standby_mode_task = task.clone();
        standby_mode_task.restore_mode = RestoreMirrorMode::Standby;
        standby_mode_task.verify_checkdb = false;
        let run_tr = execute_standby_task_with_executor_opt(
            &standby_mode_task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(run_tr.failed_dbs.is_empty(), "{:?}", run_tr.failed_dbs);

        // Leftover verification DB from a prior crash is cleanly dropped before CHECKDB (#114)
        let alpha_check =
            build_safe_verification_db_name("db_alpha", DatabaseEngine::MsSql, "_DB2WORM_Check");
        executor
            .db_states
            .lock()
            .unwrap()
            .insert(alpha_check.to_ascii_lowercase(), TargetDbState::Online);
        let run_cleanup = execute_standby_task_with_executor_opt(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            true,
            OperationId::new(),
        )
        .await;
        assert!(
            run_cleanup.failed_dbs.is_empty(),
            "{:?}",
            run_cleanup.failed_dbs
        );
        assert!(
            executor
                .dropped
                .lock()
                .unwrap()
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&alpha_check)),
            "stale check DB must be dropped before re-verifying"
        );

        // Previously mirrored target DB found ONLINE MUST refuse overwrite (`RefusedPromotedOrOnline`, #113)
        executor
            .db_states
            .lock()
            .unwrap()
            .insert("db_alpha".to_string(), TargetDbState::Online);
        let run_refused = execute_standby_task_with_executor_opt(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        assert!(
            run_refused
                .failed_dbs
                .iter()
                .any(|(db, _)| db.eq_ignore_ascii_case("db_alpha")),
            "online standby DB must refuse automatic overwrite: {:?}",
            run_refused.failed_dbs
        );

        // One-time Disaster Recovery: refuses overwrite when target exists & allow_overwrite=false,
        // succeeds with WITH MOVE + WITH RECOVERY + STOPAT + DBCC CHECKDB when restoring to a new DB!
        let dr_refused = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "db_alpha".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "db_alpha".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!dr_refused.passed);
        assert!(dr_refused.summary.contains("already exists"));

        let dr_ok = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "db_alpha".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "db_alpha_Recovered".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(dr_ok.passed, "disaster restore failed: {}", dr_ok.summary);
        assert_eq!(dr_ok.files_restored, 1);
        assert_eq!(dr_ok.checkdb_passed, Some(true));
        let stopat_sql = attach_mssql_stopat_clause(
            "USE [master]; RESTORE LOG [db] FROM DISK = N'a.trn' WITH RECOVERY, CHECKSUM;",
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 18, 9, 35, 0).unwrap(),
            Some(60),
        );
        assert!(stopat_sql.ends_with("STOPAT = '2026-12-18T10:35:00';"));
        let stopat_no_semi = attach_mssql_stopat_clause(
            "RESTORE LOG [db] FROM DISK = N'a.trn' WITH RECOVERY",
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 18, 9, 35, 0).unwrap(),
            None,
        );
        assert!(stopat_no_semi.ends_with("STOPAT = '2026-12-18T09:35:00';"));
    }

    #[tokio::test]
    async fn one_time_disaster_restore_covers_mssql_pitr_overwrite_checkdb_and_postgres_cutoffs() {
        let dir = tempdir().unwrap();
        let worm_root = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&worm_root).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_root).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("cat.sqlite")).unwrap());
        let executor = MockStandbyExecutor::new();

        let mssql_conn = DbmsConnectionConfig {
            id: "ms-dr".to_string(),
            name: "MS DR".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: false,
            username: Some("sa".to_string()),
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let pg_conn = DbmsConnectionConfig {
            id: "pg-dr".to_string(),
            name: "PG DR".to_string(),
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

        // 1) Input validation errors: empty DB names, invalid subdir traversal, invalid SQL ident, missing timeline
        let empty_res = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: " ".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "Target".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!empty_res.passed);

        let bad_sub = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "../escape".to_string(),
                target_database: "erp_rec".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!bad_sub.passed);

        let bad_ident = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "bad];DROP".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!bad_ident.passed);

        let missing_tl = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "nonexistent".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "nonexistent_rec".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!missing_tl.passed);

        // 2) Seed raw unarchived MS SQL FULL (empty logical_files -> exercises read_mssql_filelist fallback!) + LOG with DST offset +120
        let t0 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 3, 29, 0, 30, 0).unwrap();
        let t_log_start = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 3, 29, 1, 15, 0).unwrap();
        let t_log_finish = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 3, 29, 1, 16, 0).unwrap();

        let write_raw_manifest = |db: &str,
                                  tier: &str,
                                  fname: &str,
                                  bytes: &[u8],
                                  engine: DatabaseEngine,
                                  kind: BackupKind,
                                  created: DateTime<Utc>,
                                  lsn: Option<MsSqlLsnMetadata>| {
            let folder = worm_root.join("DB2WORM").join(db).join(tier);
            std::fs::create_dir_all(&folder).unwrap();
            let fpath = folder.join(fname);
            std::fs::write(&fpath, bytes).unwrap();
            let (sha, len) = db2worm_core::sha256_file(&fpath).unwrap();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: BackupId::new(),
                engine,
                database_name: db.to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: created,
                created_at_epoch: created.timestamp(),
                archive_file_name: fname.to_string(),
                archive_size_bytes: len,
                archive_sha256: sha,
                original_file_name: fname.to_string(),
                original_size_bytes: len,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 50_000_000_000,
                worm_level_at_upload: WormProtectionLevel::Standard,
                mssql_lsn: lsn,
                tool_version: "1.0.0-test".to_string(),
                source_id: None,
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
            };
            std::fs::write(
                folder.join(format!("{fname}.manifest.json")),
                serde_json::to_string_pretty(&m).unwrap(),
            )
            .unwrap();
        };

        write_raw_manifest(
            "erp",
            "FULL",
            "erp_full.bak",
            b"RAW-FULL",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            t0 + chrono::Duration::minutes(2),
            Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "0".to_string(),
                backup_set_guid: "full-guid-dr".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-dr".to_string(),
                is_damaged: false,
                backup_start_utc: Some(t0 - chrono::Duration::minutes(5)),
                backup_finish_utc: Some(t0),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(), // triggers read_mssql_filelist fallback!
                has_backup_checksums: Some(true),
            }),
        );
        write_raw_manifest(
            "erp",
            "LOG",
            "erp_log1.trn",
            b"RAW-LOG1",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            t_log_finish + chrono::Duration::minutes(2),
            Some(MsSqlLsnMetadata {
                first_lsn: "200".to_string(),
                last_lsn: "300".to_string(),
                checkpoint_lsn: "250".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "log1-guid-dr".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-dr".to_string(),
                is_damaged: false,
                backup_start_utc: Some(t_log_start),
                backup_finish_utc: Some(t_log_finish),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            }),
        );
        let t_log2_start = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 3, 29, 1, 25, 0).unwrap();
        let t_log2_finish =
            chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 3, 29, 1, 26, 0).unwrap();
        write_raw_manifest(
            "erp",
            "LOG",
            "erp_log2.trn",
            b"RAW-LOG2",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            t_log2_finish + chrono::Duration::minutes(2),
            Some(MsSqlLsnMetadata {
                first_lsn: "300".to_string(),
                last_lsn: "400".to_string(),
                checkpoint_lsn: "350".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "log2-guid-dr".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-dr".to_string(),
                is_damaged: false,
                backup_start_utc: Some(t_log2_start),
                backup_finish_utc: Some(t_log2_finish),
                server_utc_offset_minutes: Some(120),
                // Introduce a newly added secondary data file in LOG2 to prove mid-chain MOVE relocation!
                logical_files: vec![MsSqlLogicalFile {
                    logical_name: "eazy_Data2".to_string(),
                    physical_name: r"C:\Old\eazy_2.ndf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: None,
                }],
                has_backup_checksums: Some(true),
            }),
        );

        // 2a) Uncovered future timestamp fails plan resolution cleanly
        let future_fail = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "erp_future".to_string(),
                stop_at_utc: Some(t_log_finish + chrono::Duration::hours(3)),
                allow_overwrite: false,
                run_checkdb: false,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!future_fail.passed);

        // 2b) Existing target DB + allow_overwrite=true + STOPAT + run_checkdb=false
        // -> disconnects sessions, applies STOPAT with +120, stages under <data_dir>/staging/_disaster_*
        // when sql_server_staging_dir is set, AND does NOT record a bogus verified restore test!
        let mut remote_mssql_conn = mssql_conn.clone();
        remote_mssql_conn.sql_server_staging_dir = Some(PathBuf::from(r"\\sqlhost\staging"));
        executor
            .db_states
            .lock()
            .unwrap()
            .insert("erp_ow".to_string(), TargetDbState::Online);
        let rt_before = catalog
            .lock()
            .unwrap()
            .list_restore_tests(50)
            .unwrap()
            .len();
        executor
            .keep_restoring_on_stopat_files
            .lock()
            .unwrap()
            .push("erp_log1.trn".to_string());
        let ow_ok = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "erp_ow".to_string(),
                stop_at_utc: Some(t_log2_start),
                allow_overwrite: true,
                run_checkdb: false,
                relocate_data_dir: None,
            },
            &remote_mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        executor
            .keep_restoring_on_stopat_files
            .lock()
            .unwrap()
            .clear();
        assert!(ow_ok.passed, "overwrite PITR failed: {}", ow_ok.summary);
        assert_eq!(ow_ok.files_restored, 3);
        assert_eq!(ow_ok.checkdb_passed, None);
        assert_eq!(
            catalog
                .lock()
                .unwrap()
                .list_restore_tests(50)
                .unwrap()
                .len(),
            rt_before,
            "run_checkdb=false must NEVER write a verified restore-test record!"
        );
        assert!(
            executor
                .disconnected
                .lock()
                .unwrap()
                .contains(&"erp_ow".to_string())
        );
        // BOTH RESTORE LOG statements (non-final LOG1 AND final LOG2) MUST carry STOPAT = '2026-03-29T03:25:00'!
        let stopat_log_count = executor
            .executed_sql
            .lock()
            .unwrap()
            .iter()
            .filter(|s| s.contains("RESTORE LOG") && s.contains("STOPAT = '2026-03-29T03:25:00'"))
            .count();
        assert_eq!(
            stopat_log_count,
            2,
            "expected STOPAT on EVERY RESTORE LOG step, got: {:?}",
            executor.executed_sql.lock().unwrap()
        );
        assert!(
            executor
                .executed_sql
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.contains("staging") && s.contains("_disaster_")),
            "expected shared sql_server_staging_dir path under staging/_disaster_*, got: {:?}",
            executor.executed_sql.lock().unwrap()
        );
        // Step 0 ONLINE overwrite MUST acquire SINGLE_USER atomically inside the RESTORE batch,
        // and LOG2 MUST relocate its newly introduced `eazy_Data2` file via MOVE!
        assert!(
            executor
                .executed_sql
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.contains("SET SINGLE_USER WITH ROLLBACK IMMEDIATE")
                    && s.contains("RESTORE DATABASE [erp_ow]")),
            "expected atomic SINGLE_USER + RESTORE DATABASE on ONLINE overwrite: {:?}",
            executor.executed_sql.lock().unwrap()
        );
        assert!(
            executor
                .executed_sql
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.contains("RESTORE LOG") && s.contains("MOVE N'eazy_Data2' TO")),
            "expected MOVE clause for file introduced in LOG2: {:?}",
            executor.executed_sql.lock().unwrap()
        );

        // 2b-bis) Early-stop PITR: STOPAT satisfied inside LOG1 brings DB ONLINE and skips LOG2 (#62).
        executor.executed_sql.lock().unwrap().clear();
        let early_stop = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "erp_early".to_string(),
                stop_at_utc: Some(t_log_finish),
                allow_overwrite: false,
                run_checkdb: false,
                relocate_data_dir: None,
            },
            &remote_mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(
            early_stop.passed,
            "early PITR failed: {}",
            early_stop.summary
        );
        assert_eq!(early_stop.files_restored, 2);
        let early_sqls = executor.executed_sql.lock().unwrap().clone();
        assert!(
            early_sqls.iter().any(|s| s.contains("erp_log1.trn")),
            "expected LOG1 execution: {early_sqls:?}"
        );
        assert!(
            !early_sqls.iter().any(|s| s.contains("erp_log2.trn")),
            "expected early break before LOG2 once DB is ONLINE: {early_sqls:?}"
        );

        // 2c) CHECKDB corruption & CHECKDB execution error & query_state failure
        *executor.inject_checkdb_corruption.lock().unwrap() = true;
        let corrupt = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "erp_corrupt".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!corrupt.passed);
        assert_eq!(corrupt.checkdb_passed, Some(false));
        *executor.inject_checkdb_corruption.lock().unwrap() = false;

        *executor.inject_checkdb_exec_err.lock().unwrap() = true;
        let chk_err = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "erp_chkerr".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!chk_err.passed);
        *executor.inject_checkdb_exec_err.lock().unwrap() = false;

        *executor.fail_query_state.lock().unwrap() = true;
        let qs_err = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "erp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "erp_qserr".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!qs_err.passed);
        *executor.fail_query_state.lock().unwrap() = false;

        // 3) PostgreSQL Disaster Recovery: cutoff BEFORE every dump MUST reject WITHOUT calling executor!
        let pg_t1 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 18, 10, 0, 0).unwrap();
        write_raw_manifest(
            "shopdb",
            "FULL",
            "shopdb_full.dump",
            b"PGDMP-TEST-BYTES",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            pg_t1,
            None,
        );
        let pg_too_early = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "shopdb".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "shopdb_early".to_string(),
                stop_at_utc: Some(pg_t1 - chrono::Duration::hours(2)),
                allow_overwrite: true,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!pg_too_early.passed);
        assert!(
            executor.pg_calls.lock().unwrap().is_empty(),
            "PostgreSQL cutoff failure must NEVER touch or drop the target DB!"
        );

        // 3b) PostgreSQL happy path (drop_after = false!)
        let pg_ok = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "shopdb".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "shopdb_Recovered".to_string(),
                stop_at_utc: Some(pg_t1),
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(
            pg_ok.passed,
            "PG disaster restore failed: {}",
            pg_ok.summary
        );
        assert_eq!(pg_ok.files_restored, 1);
        assert_eq!(
            executor.pg_calls.lock().unwrap().as_slice(),
            &[("shopdb_Recovered".to_string(), false, false)]
        );

        // 3c) PostgreSQL executor error path
        *executor.inject_pg_err.lock().unwrap() = true;
        let pg_err = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "shopdb".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "shopdb_Err".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!pg_err.passed);
        *executor.inject_pg_err.lock().unwrap() = false;

        // 3d) Ambiguous multi-source timelines: second `shopdb` with distinct source_id ->
        // omitted `source_id: None` MUST be rejected, while `Some("")` selects legacy & `Some(id)` selects srv2!
        let pg_folder = worm_root.join("DB2WORM").join("shopdb").join("FULL");
        let srv2_dump = pg_folder.join("shopdb_srv2_full.dump");
        std::fs::write(&srv2_dump, b"PGDMP-SRV2-DATA").unwrap();
        let (s2_sha, s2_len) = db2worm_core::sha256_file(&srv2_dump).unwrap();
        let s2_time = pg_t1 + chrono::Duration::minutes(30);
        let s2_manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "shopdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: s2_time,
            created_at_epoch: s2_time.timestamp(),
            archive_file_name: "shopdb_srv2_full.dump".to_string(),
            archive_size_bytes: s2_len,
            archive_sha256: s2_sha,
            original_file_name: "shopdb_srv2_full.dump".to_string(),
            original_size_bytes: s2_len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 50_000_000_000,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-test".to_string(),
            source_id: Some("pg:srv2:5432::shopdb".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
        };
        std::fs::write(
            pg_folder.join("shopdb_srv2_full.dump.manifest.json"),
            serde_json::to_string_pretty(&s2_manifest).unwrap(),
        )
        .unwrap();

        let amb = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "shopdb".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "shopdb_amb".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(!amb.passed);
        assert!(amb.summary.contains("Ambiguous"), "{}", amb.summary);

        let legacy_explicit = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "shopdb".to_string(),
                source_id: Some(String::new()),
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "shopdb_legacy".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(legacy_explicit.passed, "{}", legacy_explicit.summary);
        assert_eq!(
            legacy_explicit.covered_until_utc.as_deref(),
            Some(pg_t1.to_rfc3339().as_str())
        );

        let srv2_explicit = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "shopdb".to_string(),
                source_id: Some("pg:srv2:5432::shopdb".to_string()),
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "shopdb_srv2".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(srv2_explicit.passed, "{}", srv2_explicit.summary);
        assert_eq!(
            srv2_explicit.covered_until_utc.as_deref(),
            Some(s2_time.to_rfc3339().as_str())
        );

        // 4) Clean replacement SQL Server with identical historical directory layout (`D:\SQLDefault\Data\clean_repl_0.mdf`)
        // MUST succeed when `clean_repl` does not exist on the replacement server!
        write_raw_manifest(
            "clean_repl",
            "FULL",
            "clean_repl_full.bak",
            b"RAW-CLEAN-REPL-FULL",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            t0,
            Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "0".to_string(),
                backup_set_guid: "clean-repl-guid".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-clean".to_string(),
                is_damaged: false,
                backup_start_utc: Some(t0 - chrono::Duration::minutes(5)),
                backup_finish_utc: Some(t0),
                server_utc_offset_minutes: Some(0),
                logical_files: vec![MsSqlLogicalFile {
                    logical_name: "clean_repl".to_string(),
                    physical_name: r"D:\SQLDefault\Data\clean_repl_0.mdf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: None,
                }],
                has_backup_checksums: Some(true),
            }),
        );
        let clean_repl_res = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "clean_repl".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "clean_repl".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: true,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            OperationId::new(),
        )
        .await;
        assert!(
            clean_repl_res.passed,
            "clean replacement server matching historical source path must succeed: {}",
            clean_repl_res.summary
        );
    }

    #[tokio::test]
    async fn standby_reseed_incremental_and_checkdb_emit_move_for_new_diff_ndf() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let storage_root = dir.path().join("nas");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&storage_root).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&storage_root).unwrap();
        let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
        let executor = MockStandbyExecutor::new();
        let t0 = Utc::now() - chrono::Duration::hours(1);

        let base_files = vec![
            MsSqlLogicalFile {
                logical_name: "erp_data".to_string(),
                physical_name: r"D:\SQL\erp.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            },
            MsSqlLogicalFile {
                logical_name: "erp_log".to_string(),
                physical_name: r"E:\SQL\erp.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: None,
            },
        ];
        let mut diff_files = base_files.clone();
        diff_files.push(MsSqlLogicalFile {
            logical_name: "erp_ndf2".to_string(),
            physical_name: r"F:\SQL\erp_2.ndf".to_string(),
            file_type: "D".to_string(),
            size_bytes: None,
        });

        let full_id = BackupId::new();
        let diff_id = BackupId::new();
        let make_m = |id: BackupId,
                      kind: BackupKind,
                      created: chrono::DateTime<Utc>,
                      first: &str,
                      last: &str,
                      guid: &str,
                      diff_base: Option<&str>,
                      lfs: Vec<MsSqlLogicalFile>| {
            let ext = kind.native_mssql_extension();
            let base = BackupManifest::build_base_name("erp_ndf", kind, created, id);
            let archive_name = format!("{base}.{ext}");
            let payload = format!("payload-{kind:?}-{id}");
            let tmp_f = dir.path().join(&archive_name);
            std::fs::write(&tmp_f, payload.as_bytes()).unwrap();
            let (sha, sz) = db2worm_core::sha256_file(&tmp_f).unwrap();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: id,
                engine: DatabaseEngine::MsSql,
                database_name: "erp_ndf".to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: created,
                created_at_epoch: created.timestamp(),
                archive_file_name: archive_name,
                archive_size_bytes: sz,
                archive_sha256: sha,
                original_file_name: format!("erp_ndf.{ext}"),
                original_size_bytes: sz,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: first.to_string(),
                    last_lsn: last.to_string(),
                    checkpoint_lsn: first.to_string(),
                    database_backup_lsn: if kind == BackupKind::Full {
                        "0".to_string()
                    } else {
                        "100".to_string()
                    },
                    backup_set_guid: guid.to_string(),
                    differential_base_guid: diff_base.map(str::to_string),
                    recovery_fork_id: "fork-ndf".to_string(),
                    is_damaged: false,
                    backup_start_utc: Some(created - chrono::Duration::minutes(1)),
                    backup_finish_utc: Some(created),
                    server_utc_offset_minutes: Some(0),
                    logical_files: lfs,
                    has_backup_checksums: Some(true),
                }),
                tool_version: "1.0.0".to_string(),
                source_id: None,
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
            };
            (m, tmp_f)
        };
        let (full_m, full_f) = make_m(
            full_id,
            BackupKind::Full,
            t0,
            "100",
            "200",
            "guid-full-ndf",
            None,
            base_files.clone(),
        );
        let (diff_m, diff_f) = make_m(
            diff_id,
            BackupKind::Diff,
            t0 + chrono::Duration::minutes(15),
            "200",
            "300",
            "guid-diff-ndf",
            Some("guid-full-ndf"),
            diff_files,
        );
        let upload_opts = db2worm_storage::UploadOptions {
            subfolder_per_database: true,
            ..Default::default()
        };
        db2worm_storage::upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &full_f,
            &full_m,
            &upload_opts,
        )
        .await
        .unwrap();
        db2worm_storage::upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &diff_f,
            &diff_m,
            &upload_opts,
        )
        .await
        .unwrap();

        let task = RestoreMirrorTaskConfig {
            id: "standby-ndf".to_string(),
            name: "Standby NDF test".to_string(),
            enabled: true,
            source_database: "erp_ndf".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "local-mssql".to_string(),
            target_database_name: Some("erp_ndf_Standby".to_string()),
            restore_mode: RestoreMirrorMode::NoRecovery,
            overwrite_existing: true,
            relocate_data_dir: Some(PathBuf::from(r"D:\SQLDefault\Data")),
            verify_checkdb: true,
            checkdb_hour_utc: None,
            ..Default::default()
        };
        let mut state_store = StandbyStateStore::default();
        let manifests = vec![full_m.clone(), diff_m.clone()];
        let manifest_dirs = std::collections::HashMap::from([
            (full_id, "DB2WORM/erp_ndf/FULL".to_string()),
            (diff_id, "DB2WORM/erp_ndf/DIFF".to_string()),
        ]);
        let work_dir = data_dir.join("work");
        std::fs::create_dir_all(&work_dir).unwrap();

        // 1) FullReseed + Spur 2 CHECKDB must both emit MOVE for `erp_ndf2` at index _2.ndf (#25).
        let res_reseed = execute_single_mssql_standby_db(
            &task,
            &manifests,
            &manifest_dirs,
            "erp_ndf",
            "erp_ndf",
            "erp_ndf_Standby",
            None,
            &mut state_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            true,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert!(res_reseed.error.is_none(), "{:?}", res_reseed.error);
        let sqls = executor.executed_sql.lock().unwrap().clone();
        assert!(
            sqls.iter().any(|s| s
                .contains("MOVE N'erp_ndf2' TO N'D:\\SQLDefault\\Data\\erp_ndf_Standby_2.ndf'")),
            "FullReseed missing MOVE for new DIFF .ndf: {sqls:?}"
        );
        assert!(
            sqls.iter().any(|s| s.contains(
                "MOVE N'erp_ndf2' TO N'D:\\SQLDefault\\Data\\erp_ndf_DB2WORM_Check_2.ndf'"
            ) || s.contains("MOVE N'erp_ndf2'")),
            "CHECKDB missing MOVE for new DIFF .ndf: {sqls:?}"
        );
        assert!(
            sqls.iter()
                .filter(|s| s.contains("MOVE N'erp_ndf2'"))
                .count()
                >= 2,
            "Expected MOVE N'erp_ndf2' in BOTH FullReseed and CHECKDB: {sqls:?}"
        );

        // 2) ApplyIncremental with a newly added `.ndf` in a LOG step must emit MOVE too (#25).
        executor.executed_sql.lock().unwrap().clear();
        let prev_after_reseed = state_store.get("standby-ndf", "erp_ndf").cloned();
        let log_id = BackupId::new();
        let mut log_files = base_files;
        log_files.push(MsSqlLogicalFile {
            logical_name: "erp_ndf2".to_string(),
            physical_name: r"F:\SQL\erp_2.ndf".to_string(),
            file_type: "D".to_string(),
            size_bytes: None,
        });
        log_files.push(MsSqlLogicalFile {
            logical_name: "erp_ndf3".to_string(),
            physical_name: r"F:\SQL\erp_3.ndf".to_string(),
            file_type: "D".to_string(),
            size_bytes: None,
        });
        let (log_m, log_f) = make_m(
            log_id,
            BackupKind::Log,
            t0 + chrono::Duration::minutes(30),
            "300",
            "400",
            "guid-log-ndf",
            None,
            log_files,
        );
        db2worm_storage::upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &log_f,
            &log_m,
            &upload_opts,
        )
        .await
        .unwrap();
        executor
            .db_states
            .lock()
            .unwrap()
            .insert("erp_ndf_standby".to_string(), TargetDbState::Restoring);
        let mut m2 = manifests;
        m2.push(log_m);
        let mut md2 = manifest_dirs;
        md2.insert(log_id, "DB2WORM/erp_ndf/LOG".to_string());
        let res_inc = execute_single_mssql_standby_db(
            &task,
            &m2,
            &md2,
            "erp_ndf",
            "erp_ndf",
            "erp_ndf_Standby",
            prev_after_reseed,
            &mut state_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            false,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert!(res_inc.error.is_none(), "{:?}", res_inc.error);
        assert_eq!(res_inc.sync_action, "incremental");
        let inc_sqls = executor.executed_sql.lock().unwrap().clone();
        assert!(
            inc_sqls.iter().any(|s| s
                .contains("MOVE N'erp_ndf3' TO N'D:\\SQLDefault\\Data\\erp_ndf_Standby_3.ndf'")),
            "ApplyIncremental missing MOVE for new LOG .ndf: {inc_sqls:?}"
        );
    }

    #[tokio::test]
    async fn standby_fails_closed_on_worm_read_error_lsn_regression_and_wildcard_promote() {
        use db2worm_storage::{LocalStorageBackend, RemoteEntry, StorageError};

        struct ErrReadBackend(LocalStorageBackend);
        #[async_trait]
        impl StorageBackend for ErrReadBackend {
            async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
                self.0.ensure_dir(d).await
            }
            async fn list_dir(&self, d: &str) -> Result<Vec<RemoteEntry>, StorageError> {
                if d.ends_with("/LOG") {
                    return Err(StorageError::Smb("transient reset".to_string()));
                }
                self.0.list_dir(d).await
            }
            async fn write_file_from_local(&self, l: &Path, r: &str) -> Result<u64, StorageError> {
                self.0.write_file_from_local(l, r).await
            }
            async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.0.write_bytes(r, d).await
            }
            async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
                self.0.read_bytes(r).await
            }
            async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
                self.0.file_size(r).await
            }
            async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
                self.0.rename_no_replace(f, t).await
            }
            async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
                self.0.overwrite_existing(r, d).await
            }
            async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
                self.0.delete_file(r).await
            }
        }

        let dir = tempdir().unwrap();
        let worm = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = LocalStorageBackend::new(&worm).unwrap();
        backend.ensure_dir("DB2WORM/App/FULL").await.unwrap();
        let err_backend = ErrReadBackend(backend);

        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("cat.db")).unwrap());
        let task = RestoreMirrorTaskConfig {
            id: "t-b3".to_string(),
            name: "Block3".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "c1".to_string(),
            target_database_name: Some("Standby".to_string()),
            restore_mode: RestoreMirrorMode::Standby,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: false,
            poll_interval_minutes: 10,
            verify_checkdb: false,
            checkdb_hour_utc: None,
        };
        let conn = DbmsConnectionConfig {
            id: "c1".to_string(),
            name: "ServerB".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: false,
            username: Some("sa".to_string()),
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let exec = MockStandbyExecutor::new();

        // 1. Transient WORM read error MUST fail closed (#63).
        let err_sum = execute_standby_task_with_executor_opt(
            &task,
            &conn,
            &err_backend,
            None,
            &catalog,
            &data_dir,
            None,
            &exec,
            false,
            OperationId::new(),
        )
        .await;
        assert_eq!(err_sum.failed_dbs.len(), 1);
        assert!(err_sum.failed_dbs[0].1.contains("WORM read error"));

        // 2. Wildcard + prefix promote without prior state MUST refuse literal prefix target (#70).
        let prom = promote_standby_task_with_executor(
            &task,
            &conn,
            &data_dir,
            None,
            &exec,
            OperationId::new(),
        )
        .await;
        assert!(prom.promoted_dbs.is_empty());
        assert_eq!(prom.failed_dbs.len(), 1);
        assert!(prom.failed_dbs[0].1.contains("No standby target databases"));
    }

    #[tokio::test]
    async fn legacy_incremental_move_fallback_and_checkdb_recovery_clear_last_error() {
        use db2worm_storage::LocalStorageBackend;

        let dir = tempdir().unwrap();
        let worm = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        let work_dir = dir.path().join("work");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&work_dir).unwrap();
        let backend = LocalStorageBackend::new(&worm).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("cat.db")).unwrap());
        let executor = MockStandbyExecutor::new();
        let t0 = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 4, 1, 1, 0, 0).unwrap();

        let make_raw = |db: &str,
                        id: BackupId,
                        kind: BackupKind,
                        created: chrono::DateTime<Utc>,
                        first: &str,
                        last: &str,
                        guid: &str,
                        lfs: Vec<MsSqlLogicalFile>| {
            let ext = kind.native_mssql_extension();
            let base = BackupManifest::build_base_name(db, kind, created, id);
            let archive_name = format!("{base}.{ext}");
            let tmp_f = dir.path().join(&archive_name);
            std::fs::write(&tmp_f, format!("payload-{db}-{kind:?}-{id}").as_bytes()).unwrap();
            let (sha, sz) = db2worm_core::sha256_file(&tmp_f).unwrap();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: id,
                engine: DatabaseEngine::MsSql,
                database_name: db.to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: created,
                created_at_epoch: created.timestamp(),
                archive_file_name: archive_name,
                archive_size_bytes: sz,
                archive_sha256: sha,
                original_file_name: format!("{db}.{ext}"),
                original_size_bytes: sz,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: first.to_string(),
                    last_lsn: last.to_string(),
                    checkpoint_lsn: first.to_string(),
                    database_backup_lsn: if kind == BackupKind::Full {
                        "0".to_string()
                    } else {
                        "100".to_string()
                    },
                    backup_set_guid: guid.to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-leg".to_string(),
                    is_damaged: false,
                    backup_start_utc: Some(created - chrono::Duration::minutes(1)),
                    backup_finish_utc: Some(created),
                    server_utc_offset_minutes: Some(0),
                    logical_files: lfs,
                    has_backup_checksums: Some(true),
                }),
                tool_version: "1.0.0".to_string(),
                source_id: None,
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
            };
            (m, tmp_f)
        };
        let upload_opts = db2worm_storage::UploadOptions::default();

        let task = RestoreMirrorTaskConfig {
            id: "t-leg".to_string(),
            name: "Legacy".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "legdb".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "c-leg".to_string(),
            target_database_name: Some("legdb_sb".to_string()),
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: false,
            poll_interval_minutes: 0,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };

        // 1) Legacy upgrade: manifests AND pre-upgrade state both lack logical_files ->
        // ApplyIncremental MUST skip MOVE discovery and emit NO MOVE on RESTORE LOG.
        let f1_id = BackupId::new();
        let l1_id = BackupId::new();
        let (f1, f1_p) = make_raw(
            "legdb",
            f1_id,
            BackupKind::Full,
            t0,
            "100",
            "200",
            "g-f1",
            vec![],
        );
        let (l1, l1_p) = make_raw(
            "legdb",
            l1_id,
            BackupKind::Log,
            t0 + chrono::Duration::minutes(10),
            "200",
            "300",
            "g-l1",
            vec![],
        );
        db2worm_storage::upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &f1_p,
            &f1,
            &upload_opts,
        )
        .await
        .unwrap();
        db2worm_storage::upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &l1_p,
            &l1,
            &upload_opts,
        )
        .await
        .unwrap();
        let mut manifests = vec![f1, l1];
        let mut dirs = HashMap::from([
            (f1_id, "DB2WORM/legdb/FULL".to_string()),
            (l1_id, "DB2WORM/legdb/LOG".to_string()),
        ]);
        let mut state_store = StandbyStateStore::default();
        let mut pre =
            StandbyDbState::empty("t-leg", "legdb", "legdb", "legdb_sb", DatabaseEngine::MsSql);
        pre.applied_full_guid = Some("g-f1".to_string());
        pre.applied_recovery_fork_id = Some("fork-leg".to_string());
        pre.applied_last_lsn = Some("200".to_string());
        pre.applied_restore_mode = Some(RestoreMirrorMode::NoRecovery);
        executor
            .db_states
            .lock()
            .unwrap()
            .insert("legdb_sb".to_string(), TargetDbState::Restoring);

        let mut leg_task = task.clone();
        leg_task.verify_checkdb = false;
        let res_leg = execute_single_mssql_standby_db(
            &leg_task,
            &manifests,
            &dirs,
            "legdb",
            "legdb",
            "legdb_sb",
            Some(pre),
            &mut state_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            false,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert!(res_leg.error.is_none(), "{:?}", res_leg.error);
        assert_eq!(res_leg.sync_action, "incremental");
        assert!(
            executor
                .executed_sql
                .lock()
                .unwrap()
                .iter()
                .all(|s| !s.contains("MOVE ")),
            "legacy empty seed must emit NO MOVE clauses on RESTORE LOG: {:?}",
            executor.executed_sql.lock().unwrap()
        );

        // 2) FullReseed on legacy FULL manifest (logical_files = []) seeds applied_logical_files,
        // and a subsequent ApplyIncremental with a newly added .ndf emits MOVE ONLY for that .ndf.
        executor.executed_sql.lock().unwrap().clear();
        state_store = StandbyStateStore::default();
        *executor.inject_checkdb_corruption.lock().unwrap() = true;
        let res_reseed = execute_single_mssql_standby_db(
            &task,
            &manifests,
            &dirs,
            "legdb",
            "legdb",
            "legdb_sb",
            None,
            &mut state_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            true,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert_eq!(res_reseed.sync_action, "full_reseed");
        assert_eq!(res_reseed.checkdb_passed, Some(false));
        let st_corrupt = state_store.get("t-leg", "legdb").cloned().unwrap();
        assert_eq!(st_corrupt.applied_logical_files.len(), 2);
        assert!(st_corrupt.last_error.is_some());

        // Retrying CHECKDB against the same FULL when healthy MUST clear last_error!
        *executor.inject_checkdb_corruption.lock().unwrap() = false;
        let res_recovered = execute_single_mssql_standby_db(
            &task,
            &manifests,
            &dirs,
            "legdb",
            "legdb",
            "legdb_sb",
            Some(st_corrupt),
            &mut state_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            true,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert_eq!(res_recovered.checkdb_passed, Some(true));
        let st_ok = state_store.get("t-leg", "legdb").cloned().unwrap();
        assert!(
            st_ok.last_error.is_none(),
            "expected passing CHECKDB retry to clear last_error, got {:?}",
            st_ok.last_error
        );

        let l2_id = BackupId::new();
        let (l2, l2_p) = make_raw(
            "legdb",
            l2_id,
            BackupKind::Log,
            t0 + chrono::Duration::minutes(20),
            "300",
            "400",
            "g-l2",
            vec![
                MsSqlLogicalFile {
                    logical_name: "eazy_Data".to_string(),
                    physical_name: r"C:\Old\eazy.mdf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: None,
                },
                MsSqlLogicalFile {
                    logical_name: "eazy_Log".to_string(),
                    physical_name: r"C:\Old\eazy_log.ldf".to_string(),
                    file_type: "L".to_string(),
                    size_bytes: None,
                },
                MsSqlLogicalFile {
                    logical_name: "eazy_Data2".to_string(),
                    physical_name: r"C:\Old\eazy_2.ndf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: None,
                },
            ],
        );
        db2worm_storage::upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &l2_p,
            &l2,
            &upload_opts,
        )
        .await
        .unwrap();
        manifests.push(l2);
        dirs.insert(l2_id, "DB2WORM/legdb/LOG".to_string());
        executor.executed_sql.lock().unwrap().clear();
        let res_l2 = execute_single_mssql_standby_db(
            &leg_task,
            &manifests,
            &dirs,
            "legdb",
            "legdb",
            "legdb_sb",
            Some(st_ok),
            &mut state_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            false,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert!(res_l2.error.is_none(), "{:?}", res_l2.error);
        let l2_sqls = executor.executed_sql.lock().unwrap().clone();
        assert!(
            l2_sqls.iter().any(|s| s.contains("MOVE N'eazy_Data2' TO")),
            "expected MOVE for new .ndf: {l2_sqls:?}"
        );
        assert!(
            l2_sqls
                .iter()
                .all(|s| !s.contains("MOVE N'eazy_Data' TO") && !s.contains("MOVE N'eazy_Log' TO")),
            "must NOT re-MOVE existing files: {l2_sqls:?}"
        );

        // 3) PostgreSQL isolated re-verification passing against same backup ID clears last_error!
        let pg_id = BackupId::new();
        let (pg_m, pg_p) = {
            let base = BackupManifest::build_base_name("pgrec", BackupKind::Full, t0, pg_id);
            let archive_name = format!("{base}.dump");
            let tmp_f = dir.path().join(&archive_name);
            std::fs::write(&tmp_f, b"PGDMP\x01\x0e\x00pgrec").unwrap();
            let (sha, sz) = db2worm_core::sha256_file(&tmp_f).unwrap();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: pg_id,
                engine: DatabaseEngine::PostgreSql,
                database_name: "pgrec".to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                created_at_utc: t0,
                created_at_epoch: t0.timestamp(),
                archive_file_name: archive_name,
                archive_size_bytes: sz,
                archive_sha256: sha,
                original_file_name: "pgrec.dump".to_string(),
                original_size_bytes: sz,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: None,
                tool_version: "1.0.0".to_string(),
                source_id: None,
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
            };
            (m, tmp_f)
        };
        db2worm_storage::upload_backup_atomic_with_options(
            &backend,
            "DB2WORM",
            &pg_p,
            &pg_m,
            &upload_opts,
        )
        .await
        .unwrap();
        let pg_task = RestoreMirrorTaskConfig {
            id: "t-pgrec".to_string(),
            name: "PgRec".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "pgrec".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "c-pg".to_string(),
            target_database_name: Some("pgrec_sb".to_string()),
            restore_mode: RestoreMirrorMode::Recovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: false,
            poll_interval_minutes: 0,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };
        let mut pg_store = StandbyStateStore::default();
        let mut pg_pre = StandbyDbState::empty(
            "t-pgrec",
            "pgrec",
            "pgrec",
            "pgrec_sb",
            DatabaseEngine::PostgreSql,
        );
        pg_pre.applied_backup_id = Some(pg_id.to_string());
        pg_pre.covered_until_utc = Some(t0);
        pg_pre.last_attempted_checkdb_full_guid = Some(pg_id.to_string());
        pg_pre.last_checkdb_passed = Some(false);
        pg_pre.last_checkdb_summary = Some("prior pg verify failed".to_string());
        pg_pre.last_error = Some("prior pg verify failed".to_string());
        let pg_dirs = HashMap::from([(pg_id, "DB2WORM/pgrec/FULL".to_string())]);
        let pg_ok = execute_single_postgres_standby_db(
            &pg_task,
            std::slice::from_ref(&pg_m),
            &pg_dirs,
            "pgrec",
            "pgrec",
            "pgrec_sb",
            Some(pg_pre),
            &mut pg_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            true,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_ok.checkdb_passed, Some(true));
        let pg_after = pg_store.get("t-pgrec", "pgrec").cloned().unwrap();
        assert!(
            pg_after.last_error.is_none(),
            "expected passing PG re-verify to clear last_error, got {:?}",
            pg_after.last_error
        );

        // Changing target DB invalidates inherited PG restore cursor even if attempt 1 fails (#65).
        *executor.inject_pg_err.lock().unwrap() = true;
        let pg_rename_fail = execute_single_postgres_standby_db(
            &pg_task,
            std::slice::from_ref(&pg_m),
            &pg_dirs,
            "pgrec",
            "pgrec",
            "pgrec_new",
            Some(pg_after),
            &mut pg_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            false,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert!(pg_rename_fail.error.is_some());
        let after_rename_fail = pg_store
            .get_for_engine(DatabaseEngine::PostgreSql, "t-pgrec", "pgrec")
            .cloned()
            .unwrap();
        assert_eq!(after_rename_fail.target_database, "pgrec_new");
        assert!(after_rename_fail.applied_backup_id.is_none());

        *executor.inject_pg_err.lock().unwrap() = false;
        let pg_rename_retry = execute_single_postgres_standby_db(
            &pg_task,
            &[pg_m],
            &pg_dirs,
            "pgrec",
            "pgrec",
            "pgrec_new",
            Some(after_rename_fail),
            &mut pg_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            false,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert!(
            pg_rename_retry.error.is_none(),
            "{:?}",
            pg_rename_retry.error
        );
        assert_eq!(pg_rename_retry.sync_action, "pg_restore");
        assert_eq!(pg_rename_retry.target_database, "pgrec_new");

        // 4) Coverage for validate_mssql_disaster_relocated_moves, has_active_checkdb_failure,
        // MS SQL LSN regression refusal, and PostgreSQL timestamp rollback refusal (#55, #63, #70).
        let sample_lf = vec![MsSqlLogicalFile {
            logical_name: "erp_d".to_string(),
            physical_name: r"D:\SQL\erp_sb_0.mdf".to_string(),
            file_type: "D".to_string(),
            size_bytes: None,
        }];
        assert!(
            validate_mssql_disaster_relocated_moves("erp_sb", &sample_lf, "", r"E:\L", true)
                .is_err()
        );
        assert!(
            validate_mssql_disaster_relocated_moves("erp_sb", &[], r"D:\SQL", r"E:\L", true)
                .is_err()
        );
        assert!(
            validate_mssql_disaster_relocated_moves(
                "erp_sb", &sample_lf, r"D:\SQL", r"E:\L", false
            )
            .is_ok()
        );
        assert!(
            validate_mssql_disaster_relocated_moves("erp_sb", &sample_lf, r"D:\SQL", r"E:\L", true)
                .is_err()
        );

        let mut chk_state =
            StandbyDbState::empty("t-chk", "erp", "erp", "erp_sb", DatabaseEngine::MsSql);
        chk_state.last_checkdb_passed = Some(false);
        chk_state.last_attempted_checkdb_full_guid = Some("guid-1".to_string());
        assert!(has_active_checkdb_failure(&chk_state, "GUID-1"));
        assert!(!has_active_checkdb_failure(&chk_state, "guid-2"));
        chk_state.last_checkdb_passed = Some(true);
        assert!(!has_active_checkdb_failure(&chk_state, "guid-1"));

        let mut reg_prev =
            StandbyDbState::empty("t-leg", "legdb", "legdb", "legdb_sb", DatabaseEngine::MsSql);
        reg_prev.applied_full_guid = Some("g-f1".to_string());
        reg_prev.applied_recovery_fork_id = Some("fork-leg".to_string());
        reg_prev.applied_last_lsn = Some("9999".to_string());
        let reg_res = execute_single_mssql_standby_db(
            &leg_task,
            &manifests,
            &dirs,
            "legdb",
            "legdb",
            "legdb_sb",
            Some(reg_prev),
            &mut state_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            false,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert_eq!(reg_res.sync_action, "error");
        assert!(
            reg_res
                .error
                .as_deref()
                .unwrap_or("")
                .contains("behind applied LSN")
        );

        let older_pg_id = BackupId::new();
        let older_ts = t0 - chrono::Duration::hours(2);
        let older_pg = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: older_pg_id,
            engine: DatabaseEngine::PostgreSql,
            database_name: "pgrec".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: older_ts,
            created_at_epoch: older_ts.timestamp(),
            archive_file_name: "pgrec_old.dump".to_string(),
            archive_size_bytes: 16,
            archive_sha256: "0".repeat(64),
            original_file_name: "pgrec_old.dump".to_string(),
            original_size_bytes: 16,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
        };
        let mut pg_rb_prev = StandbyDbState::empty(
            "t-pgrec",
            "pgrec",
            "pgrec",
            "pgrec_sb",
            DatabaseEngine::PostgreSql,
        );
        pg_rb_prev.applied_backup_id = Some(BackupId::new().to_string());
        pg_rb_prev.covered_until_utc = Some(t0);
        let pg_rb_res = execute_single_postgres_standby_db(
            &pg_task,
            &[older_pg],
            &HashMap::from([(older_pg_id, "DB2WORM/pgrec/FULL".to_string())]),
            "pgrec",
            "pgrec",
            "pgrec_sb",
            Some(pg_rb_prev),
            &mut pg_store,
            &data_dir,
            &work_dir,
            &backend,
            None,
            &catalog,
            None,
            &executor,
            false,
            Utc::now(),
            OperationId::new(),
        )
        .await;
        assert_eq!(pg_rb_res.sync_action, "error");
        assert!(
            pg_rb_res
                .error
                .as_deref()
                .unwrap_or("")
                .contains("rollback")
        );
    }

    #[test]
    fn restore_test_volume_space_and_ownership_registry_enforced() {
        // 1) Shared volume combines Data (141 GiB) + Log (105 GiB) + 20 GiB reserve = 266 GiB
        let files = vec![
            MsSqlLogicalFile {
                logical_name: "ProdData".to_string(),
                physical_name: r"D:\SQL\Prod.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: Some(141 * GIB),
            },
            MsSqlLogicalFile {
                logical_name: "ProdLog".to_string(),
                physical_name: r"D:\SQL\Prod_log.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: Some(105 * GIB),
            },
        ];
        let tight_volumes = vec![MsSqlVolumeInfo {
            volume_mount_point: r"D:\".to_string(),
            available_bytes: 250 * GIB,
            total_bytes: 500 * GIB,
            is_linux_path_fallback: false,
        }];
        let err = validate_mssql_restore_volume_space(
            &files,
            r"D:\SQLData",
            r"D:\SQLLog",
            &tight_volumes,
            20 * GIB,
        )
        .unwrap_err();
        assert!(err.contains("Insufficient free space"), "unexpected: {err}");
        assert!(err.contains(r"D:\"));

        // Separate data & log drives with ample space pass cleanly, respecting mount prefix boundaries.
        let split_volumes = vec![
            MsSqlVolumeInfo {
                volume_mount_point: r"D:\".to_string(),
                available_bytes: 200 * GIB,
                total_bytes: 400 * GIB,
                is_linux_path_fallback: false,
            },
            MsSqlVolumeInfo {
                volume_mount_point: r"E:\".to_string(),
                available_bytes: 150 * GIB,
                total_bytes: 300 * GIB,
                is_linux_path_fallback: false,
            },
            MsSqlVolumeInfo {
                volume_mount_point: r"D:\SQLData2\".to_string(),
                available_bytes: GIB,
                total_bytes: 10 * GIB,
                is_linux_path_fallback: false,
            },
        ];
        validate_mssql_restore_volume_space(
            &files,
            r"D:\SQLData",
            r"E:\SQLLog",
            &split_volumes,
            20 * GIB,
        )
        .expect("split volumes with sufficient free space must pass");

        // Linux longest-prefix mount match (`/var/opt/mssql` wins over `/` and does not match `/var/opt/mssql2`)
        let linux_vols = vec![
            MsSqlVolumeInfo {
                volume_mount_point: "/".to_string(),
                available_bytes: 500 * GIB,
                total_bytes: 1000 * GIB,
                is_linux_path_fallback: false,
            },
            MsSqlVolumeInfo {
                volume_mount_point: "/var/opt/mssql".to_string(),
                available_bytes: 50 * GIB,
                total_bytes: 100 * GIB,
                is_linux_path_fallback: false,
            },
        ];
        assert!(
            validate_mssql_restore_volume_space(
                &files,
                "/var/opt/mssql/data",
                "/var/opt/mssql/log",
                &linux_vols,
                10 * GIB,
            )
            .is_err()
        );
        // Linux SQL Server NULL `volume_mount_point` fallback (`is_linux_path_fallback = true`):
        // matches exact dir (`/var/opt/mssql/data`) and subdirectories (`/var/opt/mssql/data/restore`),
        // and REJECTS unverified separate mounts like `/mnt/restore` or sibling `/var/opt/mssql/log`
        // that have no existing SQL Server file reported by `sys.dm_os_volume_stats`.
        let linux_fallback_vols = vec![MsSqlVolumeInfo {
            volume_mount_point: "/var/opt/mssql/data".to_string(),
            available_bytes: 300 * GIB,
            total_bytes: 500 * GIB,
            is_linux_path_fallback: true,
        }];
        validate_mssql_restore_volume_space(
            &files,
            "/var/opt/mssql/data",
            "/var/opt/mssql/data/sub",
            &linux_fallback_vols,
            20 * GIB,
        )
        .expect("Linux SQL Server NULL-mount fallback must resolve exact dir and subdirectories");
        assert!(
            validate_mssql_restore_volume_space(
                &files,
                "/mnt/restore",
                "/var/opt/mssql/data",
                &linux_fallback_vols,
                20 * GIB,
            )
            .is_err(),
            "unverified Linux target directory `/mnt/restore` must fail closed instead of borrowing `/var/opt/mssql/data`"
        );
        assert!(
            validate_mssql_restore_volume_space(
                &files,
                "/var/opt/mssql/data",
                "/var/opt/mssql/log",
                &linux_fallback_vols,
                20 * GIB,
            )
            .is_err(),
            "sibling Linux dir `/var/opt/mssql/log` without a reported dm_os_volume_stats row must fail closed"
        );
        // Tight Linux fallback volume still rejects when combined Data+Log+reserve exceeds available.
        let linux_fallback_tight = vec![MsSqlVolumeInfo {
            volume_mount_point: "/var/opt/mssql/data".to_string(),
            available_bytes: 200 * GIB,
            total_bytes: 500 * GIB,
            is_linux_path_fallback: true,
        }];
        assert!(
            validate_mssql_restore_volume_space(
                &files,
                "/var/opt/mssql/data",
                "/var/opt/mssql/data",
                &linux_fallback_tight,
                20 * GIB,
            )
            .is_err()
        );
        // Two separate Linux fallback dirs (`/var/opt/mssql/data` and `/var/opt/mssql/log`) on the
        // SAME 500 GiB filesystem MUST aggregate data (141 GiB) + log (105 GiB) + 20 GiB reserve
        // against the single 200 GiB available space and REJECT before RESTORE!
        let linux_two_dirs_same_fs = vec![
            MsSqlVolumeInfo {
                volume_mount_point: "/var/opt/mssql/data".to_string(),
                available_bytes: 200 * GIB,
                total_bytes: 500 * GIB,
                is_linux_path_fallback: true,
            },
            MsSqlVolumeInfo {
                volume_mount_point: "/var/opt/mssql/log".to_string(),
                available_bytes: 200 * GIB,
                total_bytes: 500 * GIB,
                is_linux_path_fallback: true,
            },
        ];
        assert!(
            validate_mssql_restore_volume_space(
                &files,
                "/var/opt/mssql/data",
                "/var/opt/mssql/log",
                &linux_two_dirs_same_fs,
                20 * GIB,
            )
            .is_err(),
            "two Linux fallback dirs on the same filesystem must combine data + log allocations"
        );
        // Distinct Linux filesystems (different total_bytes) with ample space each pass cleanly.
        let linux_two_distinct_fs = vec![
            MsSqlVolumeInfo {
                volume_mount_point: "/var/opt/mssql/data".to_string(),
                available_bytes: 200 * GIB,
                total_bytes: 500 * GIB,
                is_linux_path_fallback: true,
            },
            MsSqlVolumeInfo {
                volume_mount_point: "/var/opt/mssql/log".to_string(),
                available_bytes: 200 * GIB,
                total_bytes: 300 * GIB,
                is_linux_path_fallback: true,
            },
        ];
        validate_mssql_restore_volume_space(
            &files,
            "/var/opt/mssql/data",
            "/var/opt/mssql/log",
            &linux_two_distinct_fs,
            20 * GIB,
        )
        .expect("distinct Linux filesystems with sufficient space each should pass");
        // Unmatched volume fails closed
        assert!(
            validate_mssql_restore_volume_space(
                &files,
                r"Z:\UnknownMount",
                r"Z:\UnknownMount",
                &split_volumes,
                0,
            )
            .is_err()
        );

        // Overwrite (`WITH REPLACE`) re-seed credits reusable target files at matching destination
        // paths so a 1 TiB standby on a volume with 500 GiB free succeeds, while growth past
        // available space or a brand-new destination path still fails closed!
        let large_files = vec![MsSqlLogicalFile {
            logical_name: "HugeData".to_string(),
            physical_name: r"C:\Old\Huge.mdf".to_string(),
            file_type: "D".to_string(),
            size_bytes: Some(1024 * GIB),
        }];
        let huge_vol = vec![MsSqlVolumeInfo {
            volume_mount_point: r"D:\".to_string(),
            available_bytes: 500 * GIB,
            total_bytes: 2048 * GIB,
            is_linux_path_fallback: false,
        }];
        let same_dests = vec![r"D:\SQL\Data\Huge.mdf".to_string()];
        let existing_same = vec![MsSqlDbFileAllocation {
            physical_name: r"d:/sql/data/huge.mdf".to_string(),
            size_bytes: 1024 * GIB,
        }];
        validate_mssql_restore_volume_space_with_existing(
            &large_files,
            &same_dests,
            r"D:\SQL\Data",
            r"D:\SQL\Log",
            &huge_vol,
            10 * GIB,
            &existing_same,
        )
        .expect(
            "unchanged 1 TiB overwrite onto same destination path must succeed with 500 GiB free",
        );

        // Growth exceeding remaining free space + reserve must still fail closed.
        let grown_files = vec![MsSqlLogicalFile {
            logical_name: "HugeData".to_string(),
            physical_name: r"C:\Old\Huge.mdf".to_string(),
            file_type: "D".to_string(),
            size_bytes: Some(1520 * GIB),
        }];
        assert!(
            validate_mssql_restore_volume_space_with_existing(
                &grown_files,
                &same_dests,
                r"D:\SQL\Data",
                r"D:\SQL\Log",
                &huge_vol,
                10 * GIB,
                &existing_same,
            )
            .is_err(),
            "496 GiB net growth + 10 GiB reserve exceeds 500 GiB free"
        );

        // Relocating to a DIFFERENT physical path retains the full-size requirement.
        let new_dests = vec![r"D:\SQL\Data\Huge_New.mdf".to_string()];
        assert!(
            validate_mssql_restore_volume_space_with_existing(
                &large_files,
                &new_dests,
                r"D:\SQL\Data",
                r"D:\SQL\Log",
                &huge_vol,
                10 * GIB,
                &existing_same,
            )
            .is_err(),
            "new destination path cannot reuse existing allocation"
        );

        // 2) Ownership registry round-trip + corrupt fail-closed
        let dir = tempfile::tempdir().unwrap();
        let mut store = RestoreTestOwnershipStore::load_checked(dir.path()).unwrap();
        let k = RestoreTestOwnershipStore::build_key(
            DatabaseEngine::MsSql,
            "127.0.0.1",
            Some(1433),
            None,
            "ERP_RestoreTest",
        );
        assert!(!store.is_owned(&k));
        store.record_owned(dir.path(), k.clone()).unwrap();
        let reloaded = RestoreTestOwnershipStore::load_checked(dir.path()).unwrap();
        assert!(reloaded.is_owned(&k));
        store.remove_owned(dir.path(), &k).unwrap();
        assert!(
            !RestoreTestOwnershipStore::load_checked(dir.path())
                .unwrap()
                .is_owned(&k)
        );
        std::fs::write(dir.path().join(OWNED_RESTORE_TEST_DBS_FILE), b"{corrupt").unwrap();
        assert!(RestoreTestOwnershipStore::load_checked(dir.path()).is_err());
    }

    #[tokio::test]
    async fn restore_and_standby_precommit_cancel_cleans_staging_and_leaves_target_untouched() {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let executor = MockStandbyExecutor::new();

        // Publish raw unarchived MS SQL FULL (works cleanly without requiring 7-Zip)
        let payload = b"MSSQL-RAW-FULL-FOR-PRECOMMIT-CANCEL";
        let t0 = Utc::now() - chrono::Duration::minutes(5);
        let full_id = BackupId::new();
        let fname = format!("CancelErp_FULL_{full_id}.bak");
        backend.ensure_dir("DB2WORM/CancelErp/FULL").await.unwrap();
        backend
            .write_bytes(&format!("DB2WORM/CancelErp/FULL/{fname}"), payload)
            .await
            .unwrap();
        let (sha, _) =
            db2worm_core::sha256_file(&worm_dir.join("DB2WORM/CancelErp/FULL").join(&fname))
                .unwrap();
        let manifest = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: full_id,
            engine: DatabaseEngine::MsSql,
            database_name: "CancelErp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: t0,
            created_at_epoch: t0.timestamp(),
            archive_file_name: fname.clone(),
            archive_size_bytes: payload.len() as u64,
            archive_sha256: sha,
            original_file_name: "CancelErp_FULL.bak".to_string(),
            original_size_bytes: payload.len() as u64,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 0,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-ponr-full".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-ponr".to_string(),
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
        };
        backend
            .write_bytes(
                &format!("DB2WORM/CancelErp/FULL/{}", manifest.manifest_file_name()),
                manifest.to_pretty_json().unwrap().as_bytes(),
            )
            .await
            .unwrap();

        let mssql_conn = DbmsConnectionConfig {
            id: "sql-dr".to_string(),
            name: "DR SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.51".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };

        // 1) One-Time Disaster Recovery cancelled BEFORE Point of No Return:
        //    ZERO SQL commands, ZERO disconnects, ZERO temp leftovers, ZERO disaster_restore.failed audit!
        let coord = crate::JobCoordinator::new();
        let dr_op = OperationId::new();
        let dr_cancel = crate::JobCancelHandle::new();
        dr_cancel.request_cancel();
        let dr_progress = coord.make_progress_handle(dr_op, dr_cancel);
        let req = DisasterRestoreRequest {
            source_worm_subdir: "DB2WORM".to_string(),
            source_database: "CancelErp".to_string(),
            source_id: None,
            target_database: "CancelErp_Recovered".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: true,
            relocate_data_dir: None,
        };
        let dr_out = execute_one_time_disaster_restore_with_executor_and_progress(
            &req,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            dr_op,
            Some(&dr_progress),
        )
        .await;
        assert!(dr_out.cancelled);
        assert!(!dr_out.passed);
        assert!(dr_out.error.is_none());
        assert!(executor.executed_sql.lock().unwrap().is_empty());
        assert!(executor.disconnected.lock().unwrap().is_empty());
        assert!(
            !data_dir
                .join("standby_work")
                .join(format!("disaster_{dr_op}"))
                .exists()
        );
        let events = catalog.lock().unwrap().list_audit_events(None, 20).unwrap();
        assert!(
            !events.iter().any(|e| e.action == "disaster_restore.failed"),
            "cancelled disaster restore must not log disaster_restore.failed"
        );

        // 2) Warm-Standby Sync cancelled BEFORE Point of No Return:
        //    ZERO SQL commands, ZERO failed_dbs, ZERO standby_state.json last_error poisoning!
        let sb_op = OperationId::new();
        let sb_cancel = crate::JobCancelHandle::new();
        sb_cancel.request_cancel();
        let sb_progress = coord.make_progress_handle(sb_op, sb_cancel);
        let task = RestoreMirrorTaskConfig {
            id: "rt-cancel".to_string(),
            name: "Cancelable Hotspare".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "*".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "sql-dr".to_string(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: false,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };
        let sb_out = execute_standby_task_with_executor_and_progress(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &executor,
            false,
            sb_op,
            Some(&sb_progress),
        )
        .await;
        assert!(sb_out.cancelled);
        assert_eq!(sb_out.alert_decision, "cancelled");
        assert!(sb_out.failed_dbs.is_empty());
        assert!(executor.executed_sql.lock().unwrap().is_empty());
        assert!(
            StandbyStateStore::load(&data_dir)
                .entries_for_task("rt-cancel")
                .is_empty()
        );
    }

    struct HookedStandbyExecutor<'a> {
        inner: &'a MockStandbyExecutor,
        assert_ponr_on_sql: Option<crate::JobCancelHandle>,
        cancel_on_query_dirs: Option<crate::JobCancelHandle>,
        cancel_on_filelist: Option<crate::JobCancelHandle>,
        assert_ponr_on_pg: Option<crate::JobCancelHandle>,
    }

    impl<'a> HookedStandbyExecutor<'a> {
        fn new(inner: &'a MockStandbyExecutor) -> Self {
            Self {
                inner,
                assert_ponr_on_sql: None,
                cancel_on_query_dirs: None,
                cancel_on_filelist: None,
                assert_ponr_on_pg: None,
            }
        }
    }

    #[async_trait]
    impl StandbyTargetExecutor for HookedStandbyExecutor<'_> {
        async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String> {
            self.inner.query_mssql_db_state(db_name).await
        }
        async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
            if let Some(ref handle) = self.cancel_on_query_dirs {
                handle
                    .try_request_cancel()
                    .expect("query_mssql_default_dirs must be pre-commit cancellable");
            }
            self.inner.query_mssql_default_dirs().await
        }
        async fn read_mssql_filelist(
            &self,
            server_backup_path: &str,
        ) -> Result<Vec<MsSqlLogicalFile>, String> {
            if let Some(ref handle) = self.cancel_on_filelist {
                handle
                    .try_request_cancel()
                    .expect("read_mssql_filelist must be pre-commit cancellable");
            }
            self.inner.read_mssql_filelist(server_backup_path).await
        }
        async fn query_mssql_volume_stats(&self) -> Result<Vec<MsSqlVolumeInfo>, String> {
            self.inner.query_mssql_volume_stats().await
        }
        async fn query_mssql_db_file_allocations(
            &self,
            db_name: &str,
        ) -> Result<Vec<MsSqlDbFileAllocation>, String> {
            self.inner.query_mssql_db_file_allocations(db_name).await
        }
        fn volume_reserve_bytes(&self) -> u64 {
            self.inner.volume_reserve_bytes()
        }
        async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String> {
            self.inner.disconnect_mssql_sessions(db_name).await
        }
        async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String> {
            if let Some(ref handle) = self.assert_ponr_on_sql {
                assert_eq!(
                    handle.try_request_cancel(),
                    Err(crate::ProtectedCancelPhase::RestoreCommitting),
                    "SQL RESTORE must run inside RestoreCommitting Point of No Return"
                );
            }
            self.inner.execute_mssql_sql(sql).await
        }
        async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String> {
            self.inner.run_mssql_checkdb(db_name).await
        }
        async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String> {
            self.inner.drop_mssql_database(db_name).await
        }
        async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String> {
            self.inner.promote_mssql_database(db_name).await
        }
        async fn restore_and_verify_postgres(
            &self,
            target_db: &str,
            dump_path: &Path,
            overwrite_existing: bool,
            drop_after: bool,
        ) -> Result<String, String> {
            if let Some(ref handle) = self.assert_ponr_on_pg {
                assert_eq!(
                    handle.try_request_cancel(),
                    Err(crate::ProtectedCancelPhase::RestoreCommitting),
                    "pg_restore must run inside RestoreCommitting Point of No Return"
                );
            }
            self.inner
                .restore_and_verify_postgres(target_db, dump_path, overwrite_existing, drop_after)
                .await
        }
    }

    struct CancelOnReadBackend<'a> {
        inner: &'a db2worm_storage::LocalStorageBackend,
        needle: String,
        cancel_handle: crate::JobCancelHandle,
    }

    #[async_trait]
    impl StorageBackend for CancelOnReadBackend<'_> {
        async fn ensure_dir(&self, rel_dir: &str) -> Result<(), db2worm_storage::StorageError> {
            self.inner.ensure_dir(rel_dir).await
        }
        async fn list_dir(
            &self,
            rel_dir: &str,
        ) -> Result<Vec<db2worm_storage::RemoteEntry>, db2worm_storage::StorageError> {
            self.inner.list_dir(rel_dir).await
        }
        async fn write_file_from_local(
            &self,
            local_path: &Path,
            rel_dest: &str,
        ) -> Result<u64, db2worm_storage::StorageError> {
            self.inner.write_file_from_local(local_path, rel_dest).await
        }
        async fn write_bytes(
            &self,
            rel_dest: &str,
            data: &[u8],
        ) -> Result<(), db2worm_storage::StorageError> {
            self.inner.write_bytes(rel_dest, data).await
        }
        async fn read_bytes(
            &self,
            rel_path: &str,
        ) -> Result<Vec<u8>, db2worm_storage::StorageError> {
            self.inner.read_bytes(rel_path).await
        }
        async fn read_file_to_local(
            &self,
            rel_path: &str,
            local_dest: &Path,
        ) -> Result<u64, db2worm_storage::StorageError> {
            let res = self.inner.read_file_to_local(rel_path, local_dest).await;
            if rel_path.contains(&self.needle) {
                self.cancel_handle
                    .try_request_cancel()
                    .expect("download stage must be pre-commit cancellable");
            }
            res
        }
        async fn file_size(
            &self,
            rel_path: &str,
        ) -> Result<Option<u64>, db2worm_storage::StorageError> {
            self.inner.file_size(rel_path).await
        }
        async fn rename_no_replace(
            &self,
            from_rel: &str,
            to_rel: &str,
        ) -> Result<(), db2worm_storage::StorageError> {
            self.inner.rename_no_replace(from_rel, to_rel).await
        }
        async fn overwrite_existing(
            &self,
            rel_path: &str,
            data: &[u8],
        ) -> Result<(), db2worm_storage::StorageError> {
            self.inner.overwrite_existing(rel_path, data).await
        }
        async fn delete_file(&self, rel_path: &str) -> Result<(), db2worm_storage::StorageError> {
            self.inner.delete_file(rel_path).await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_raw_test_backup(
        backend: &db2worm_storage::LocalStorageBackend,
        worm_dir: &Path,
        db_name: &str,
        engine: DatabaseEngine,
        kind: BackupKind,
        ext: &str,
        payload: &[u8],
        created_at: DateTime<Utc>,
        lsn: Option<MsSqlLsnMetadata>,
    ) -> BackupManifest {
        let id = BackupId::new();
        let fname = format!("{db_name}_{}_{id}.{ext}", kind.as_str());
        let dir_rel = format!("DB2WORM/{db_name}/{}", kind.as_str());
        backend.ensure_dir(&dir_rel).await.unwrap();
        backend
            .write_bytes(&format!("{dir_rel}/{fname}"), payload)
            .await
            .unwrap();
        let (sha, _) = db2worm_core::sha256_file(&worm_dir.join(&dir_rel).join(&fname)).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
            engine,
            database_name: db_name.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: created_at,
            created_at_epoch: created_at.timestamp(),
            archive_file_name: fname,
            archive_size_bytes: payload.len() as u64,
            archive_sha256: sha,
            original_file_name: format!("{db_name}_{}.{ext}", kind.as_str()),
            original_size_bytes: payload.len() as u64,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 0,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: lsn,
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
        };
        backend
            .write_bytes(
                &format!("{dir_rel}/{}", manifest.manifest_file_name()),
                manifest.to_pretty_json().unwrap().as_bytes(),
            )
            .await
            .unwrap();
        manifest
    }

    #[tokio::test]
    async fn disaster_restore_progress_happy_paths_and_pre_ponr_cancel() {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let t0 = Utc::now() - chrono::Duration::minutes(5);

        publish_raw_test_backup(
            &backend,
            &worm_dir,
            "DrErp",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            "bak",
            b"MSSQL-DR-PROGRESS-FULL",
            t0,
            Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-dr-prog-full".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-dr-prog".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;
        publish_raw_test_backup(
            &backend,
            &worm_dir,
            "DrPg",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "dump",
            b"PGDMP-DR-PROGRESS-FULL",
            t0,
            None,
        )
        .await;

        let mssql_conn = DbmsConnectionConfig {
            id: "sql-dr-prog".to_string(),
            name: "DR SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.61".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let pg_conn = DbmsConnectionConfig {
            id: "pg-dr-prog".to_string(),
            name: "DR PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            port: Some(5432),
            ..mssql_conn.clone()
        };
        let coord = crate::JobCoordinator::new();

        // 1) MS SQL DR happy path with Some(&progress): locks RestoreCommitting during SQL RESTORE!
        let mock_ok = MockStandbyExecutor::new();
        let op1 = OperationId::new();
        let cancel1 = crate::JobCancelHandle::new();
        let prog1 = coord.make_progress_handle(op1, cancel1.clone());
        let mut hooked_ok = HookedStandbyExecutor::new(&mock_ok);
        hooked_ok.assert_ponr_on_sql = Some(cancel1);
        let req_ms = DisasterRestoreRequest {
            source_worm_subdir: "DB2WORM".to_string(),
            source_database: "DrErp".to_string(),
            source_id: None,
            target_database: "DrErp_Recovered".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: true,
            relocate_data_dir: None,
        };
        let out1 = execute_one_time_disaster_restore_with_executor_and_progress(
            &req_ms,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked_ok,
            op1,
            Some(&prog1),
        )
        .await;
        assert!(out1.passed);
        assert!(!out1.cancelled);
        assert_eq!(out1.checkdb_passed, Some(true));
        assert_eq!(mock_ok.executed_sql.lock().unwrap().len(), 1);

        // 2) MS SQL DR cancelled right AFTER staging, right BEFORE enter_restore_point_of_no_return!
        let mock_cancel = MockStandbyExecutor::new();
        let op2 = OperationId::new();
        let cancel2 = crate::JobCancelHandle::new();
        let prog2 = coord.make_progress_handle(op2, cancel2.clone());
        let mut hooked_cancel = HookedStandbyExecutor::new(&mock_cancel);
        hooked_cancel.cancel_on_query_dirs = Some(cancel2);
        let out2 = execute_one_time_disaster_restore_with_executor_and_progress(
            &req_ms,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked_cancel,
            op2,
            Some(&prog2),
        )
        .await;
        assert!(out2.cancelled);
        assert!(!out2.passed);
        assert!(mock_cancel.executed_sql.lock().unwrap().is_empty());
        assert!(
            !data_dir
                .join("standby_work")
                .join(format!("disaster_{op2}"))
                .exists()
        );

        // 3) PostgreSQL DR happy path with Some(&progress) + mid-download cancel
        let mock_pg = MockStandbyExecutor::new();
        let op3 = OperationId::new();
        let cancel3 = crate::JobCancelHandle::new();
        let prog3 = coord.make_progress_handle(op3, cancel3.clone());
        let mut hooked_pg = HookedStandbyExecutor::new(&mock_pg);
        hooked_pg.assert_ponr_on_pg = Some(cancel3);
        let req_pg = DisasterRestoreRequest {
            source_worm_subdir: "DB2WORM".to_string(),
            source_database: "DrPg".to_string(),
            source_id: None,
            target_database: "drpg_recovered".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: true,
            relocate_data_dir: None,
        };
        let out3 = execute_one_time_disaster_restore_with_executor_and_progress(
            &req_pg,
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked_pg,
            op3,
            Some(&prog3),
        )
        .await;
        assert!(out3.passed);
        assert!(!out3.cancelled);
        assert_eq!(mock_pg.pg_calls.lock().unwrap().len(), 1);

        let mock_pg_cancel = MockStandbyExecutor::new();
        let op4 = OperationId::new();
        let cancel4 = crate::JobCancelHandle::new();
        let prog4 = coord.make_progress_handle(op4, cancel4.clone());
        let cancel_backend = CancelOnReadBackend {
            inner: &backend,
            needle: "DrPg_FULL_".to_string(),
            cancel_handle: cancel4,
        };
        let out4 = execute_one_time_disaster_restore_with_executor_and_progress(
            &req_pg,
            &pg_conn,
            &cancel_backend,
            None,
            &catalog,
            &data_dir,
            None,
            &mock_pg_cancel,
            op4,
            Some(&prog4),
        )
        .await;
        assert!(out4.cancelled);
        assert!(mock_pg_cancel.pg_calls.lock().unwrap().is_empty());
        assert!(
            !data_dir
                .join("standby_work")
                .join(format!("disaster_{op4}"))
                .exists()
        );
    }

    #[tokio::test]
    async fn standby_mssql_progress_spur1_commit_then_spur2_checkdb_cancel() {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let mock = MockStandbyExecutor::new();
        let t0 = Utc::now() - chrono::Duration::minutes(10);
        let t1 = Utc::now() - chrono::Duration::minutes(2);

        publish_raw_test_backup(
            &backend,
            &worm_dir,
            "ErpStandby",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            "bak",
            b"MSSQL-SB-FULL-PAYLOAD",
            t0,
            Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-sb-full".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-sb".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
        .await;

        let mssql_conn = DbmsConnectionConfig {
            id: "sql-sb-prog".to_string(),
            name: "Standby SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.62".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        let mut task = RestoreMirrorTaskConfig {
            id: "rt-sb-prog".to_string(),
            name: "MS SQL Standby Progress".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "ErpStandby".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "sql-sb-prog".to_string(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::NoRecovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: false,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };
        let coord = crate::JobCoordinator::new();

        // 1) Initial FullReseed + Spur 2 CHECKDB with Some(&progress)
        let op1 = OperationId::new();
        let cancel1 = crate::JobCancelHandle::new();
        let prog1 = coord.make_progress_handle(op1, cancel1.clone());
        let mut hooked1 = HookedStandbyExecutor::new(&mock);
        hooked1.assert_ponr_on_sql = Some(cancel1);
        let sum1 = execute_standby_task_with_executor_and_progress(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked1,
            false,
            op1,
            Some(&prog1),
        )
        .await;
        assert!(!sum1.cancelled);
        assert!(sum1.failed_dbs.is_empty());
        assert_eq!(sum1.succeeded_dbs, vec!["ErpStandby".to_string()]);
        assert!(sum1.results[0].checkdb_ran);
        assert_eq!(sum1.results[0].checkdb_passed, Some(true));

        // 2) Publish incremental LOG with embedded logical_files so Spur 1 commits WITHOUT calling
        //    read_mssql_filelist, releases Point of No Return, and Spur 2 CHECKDB cancels during
        //    read_mssql_filelist BEFORE touching `_DB2WORM_Check`!
        publish_raw_test_backup(
            &backend,
            &worm_dir,
            "ErpStandby",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "trn",
            b"MSSQL-SB-LOG-PAYLOAD",
            t1,
            Some(MsSqlLsnMetadata {
                first_lsn: "200".to_string(),
                last_lsn: "300".to_string(),
                checkpoint_lsn: "250".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-sb-log".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-sb".to_string(),
                is_damaged: false,
                logical_files: vec![
                    MsSqlLogicalFile {
                        logical_name: "eazy_Data".to_string(),
                        physical_name: r"C:\Old\eazy.mdf".to_string(),
                        file_type: "D".to_string(),
                        size_bytes: None,
                    },
                    MsSqlLogicalFile {
                        logical_name: "eazy_Log".to_string(),
                        physical_name: r"C:\Old\eazy_log.ldf".to_string(),
                        file_type: "L".to_string(),
                        size_bytes: None,
                    },
                ],
                ..Default::default()
            }),
        )
        .await;
        mock.executed_sql.lock().unwrap().clear();

        let op2 = OperationId::new();
        let cancel2 = crate::JobCancelHandle::new();
        let prog2 = coord.make_progress_handle(op2, cancel2.clone());
        let mut hooked2 = HookedStandbyExecutor::new(&mock);
        hooked2.assert_ponr_on_sql = Some(cancel2.clone());
        hooked2.cancel_on_filelist = Some(cancel2);
        let sum2 = execute_standby_task_with_executor_and_progress(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked2,
            true,
            op2,
            Some(&prog2),
        )
        .await;
        assert!(sum2.cancelled);
        assert_eq!(sum2.alert_decision, "cancelled");
        assert!(sum2.failed_dbs.is_empty());
        assert_eq!(sum2.results[0].sync_action, "incremental");
        assert!(!sum2.results[0].checkdb_ran);
        assert!(
            mock.executed_sql
                .lock()
                .unwrap()
                .iter()
                .all(|s| !s.contains("_DB2WORM_Check")),
            "Spur 2 CHECKDB must not restore check DB when cancelled after Spur 1"
        );
        let saved = StandbyStateStore::load(&data_dir);
        let entry = saved.get("rt-sb-prog", "ErpStandby").unwrap();
        assert_eq!(entry.applied_last_lsn.as_deref(), Some("300"));
        assert!(entry.last_error.is_none());

        // 3) UpToDate Spur 1 + Spur 2 CHECKDB cancelled before commit -> returns sync_action = cancelled
        let op3 = OperationId::new();
        let cancel3 = crate::JobCancelHandle::new();
        let prog3 = coord.make_progress_handle(op3, cancel3.clone());
        let mut hooked3 = HookedStandbyExecutor::new(&mock);
        hooked3.cancel_on_filelist = Some(cancel3);
        let sum3 = execute_standby_task_with_executor_and_progress(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked3,
            true,
            op3,
            Some(&prog3),
        )
        .await;
        assert!(sum3.cancelled);
        assert_eq!(sum3.results[0].sync_action, "cancelled");
        assert!(sum3.failed_dbs.is_empty());

        // 4) TransitionToStandby: cancelled right before PONR, then happy path entering PONR
        task.restore_mode = RestoreMirrorMode::Standby;
        task.verify_checkdb = false;
        mock.executed_sql.lock().unwrap().clear();

        let op4 = OperationId::new();
        let cancel4 = crate::JobCancelHandle::new();
        let prog4 = coord.make_progress_handle(op4, cancel4.clone());
        let mut hooked4 = HookedStandbyExecutor::new(&mock);
        hooked4.cancel_on_query_dirs = Some(cancel4);
        let sum4 = execute_standby_task_with_executor_and_progress(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked4,
            false,
            op4,
            Some(&prog4),
        )
        .await;
        assert!(sum4.cancelled);
        assert!(mock.executed_sql.lock().unwrap().is_empty());

        let op5 = OperationId::new();
        let cancel5 = crate::JobCancelHandle::new();
        let prog5 = coord.make_progress_handle(op5, cancel5.clone());
        let mut hooked5 = HookedStandbyExecutor::new(&mock);
        hooked5.assert_ponr_on_sql = Some(cancel5);
        let sum5 = execute_standby_task_with_executor_and_progress(
            &task,
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked5,
            false,
            op5,
            Some(&prog5),
        )
        .await;
        assert!(!sum5.cancelled);
        assert!(sum5.failed_dbs.is_empty());
        assert_eq!(sum5.results[0].sync_action, "mode_transition");
        assert!(
            mock.executed_sql
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.contains("WITH STANDBY"))
        );
    }

    #[tokio::test]
    async fn standby_postgres_progress_and_wildcard_between_dbs_cancel() {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
        let t0 = Utc::now() - chrono::Duration::minutes(5);

        publish_raw_test_backup(
            &backend,
            &worm_dir,
            "PgAlpha",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "dump",
            b"PGDMP-ALPHA-STANDBY",
            t0,
            None,
        )
        .await;
        publish_raw_test_backup(
            &backend,
            &worm_dir,
            "PgBeta",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "dump",
            b"PGDMP-BETA-STANDBY",
            t0,
            None,
        )
        .await;

        let pg_conn = DbmsConnectionConfig {
            id: "pg-sb-prog".to_string(),
            name: "Standby PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "10.0.0.63".to_string(),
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
        let coord = crate::JobCoordinator::new();

        // 1) Single-DB PG standby: initial sync under RestoreCommitting + isolated force_verify
        let single_task = RestoreMirrorTaskConfig {
            id: "rt-pg-prog".to_string(),
            name: "PG Standby".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: "PgAlpha".to_string(),
            source_worm_subdir: "DB2WORM".to_string(),
            target_connection_id: "pg-sb-prog".to_string(),
            target_database_name: None,
            restore_mode: RestoreMirrorMode::Recovery,
            relocate_data_dir: None,
            overwrite_existing: true,
            run_after_backup: false,
            poll_interval_minutes: 10,
            verify_checkdb: true,
            checkdb_hour_utc: None,
        };
        let mock1 = MockStandbyExecutor::new();
        let op1 = OperationId::new();
        let cancel1 = crate::JobCancelHandle::new();
        let prog1 = coord.make_progress_handle(op1, cancel1.clone());
        let mut hooked1 = HookedStandbyExecutor::new(&mock1);
        hooked1.assert_ponr_on_pg = Some(cancel1);
        let sum1 = execute_standby_task_with_executor_and_progress(
            &single_task,
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked1,
            false,
            op1,
            Some(&prog1),
        )
        .await;
        assert!(!sum1.cancelled);
        assert!(sum1.failed_dbs.is_empty());
        assert_eq!(sum1.succeeded_dbs, vec!["PgAlpha".to_string()]);

        // Up-to-date + force_verify cancelled during dump download before isolated check DB commit
        let mock2 = MockStandbyExecutor::new();
        let op2 = OperationId::new();
        let cancel2 = crate::JobCancelHandle::new();
        let prog2 = coord.make_progress_handle(op2, cancel2.clone());
        let cancel_backend2 = CancelOnReadBackend {
            inner: &backend,
            needle: "PgAlpha_FULL_".to_string(),
            cancel_handle: cancel2,
        };
        let sum2 = execute_standby_task_with_executor_and_progress(
            &single_task,
            &pg_conn,
            &cancel_backend2,
            None,
            &catalog,
            &data_dir,
            None,
            &mock2,
            true,
            op2,
            Some(&prog2),
        )
        .await;
        assert!(sum2.cancelled);
        assert!(mock2.pg_calls.lock().unwrap().is_empty());

        // Up-to-date + force_verify happy path executes isolated check DB under RestoreCommitting
        let op3 = OperationId::new();
        let cancel3 = crate::JobCancelHandle::new();
        let prog3 = coord.make_progress_handle(op3, cancel3.clone());
        let mut hooked3 = HookedStandbyExecutor::new(&mock2);
        hooked3.assert_ponr_on_pg = Some(cancel3);
        let sum3 = execute_standby_task_with_executor_and_progress(
            &single_task,
            &pg_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked3,
            true,
            op3,
            Some(&prog3),
        )
        .await;
        assert!(!sum3.cancelled);
        assert!(sum3.failed_dbs.is_empty());
        assert_eq!(mock2.pg_calls.lock().unwrap().len(), 1);
        assert!(mock2.pg_calls.lock().unwrap()[0].2);

        // 2) Wildcard `*` standby: DB 1 (PgAlpha) succeeds, DB 2 (PgBeta) cancels pre-commit!
        let wild_task = RestoreMirrorTaskConfig {
            id: "rt-pg-wild".to_string(),
            source_database: "*".to_string(),
            ..single_task
        };
        let mock_w = MockStandbyExecutor::new();
        let op_w = OperationId::new();
        let cancel_w = crate::JobCancelHandle::new();
        let prog_w = coord.make_progress_handle(op_w, cancel_w.clone());
        let mut hooked_w = HookedStandbyExecutor::new(&mock_w);
        hooked_w.assert_ponr_on_pg = Some(cancel_w.clone());
        let cancel_backend_w = CancelOnReadBackend {
            inner: &backend,
            needle: "PgBeta_FULL_".to_string(),
            cancel_handle: cancel_w,
        };
        let sum_w = execute_standby_task_with_executor_and_progress(
            &wild_task,
            &pg_conn,
            &cancel_backend_w,
            None,
            &catalog,
            &data_dir,
            None,
            &hooked_w,
            false,
            op_w,
            Some(&prog_w),
        )
        .await;
        assert!(sum_w.cancelled);
        assert_eq!(sum_w.alert_decision, "cancelled");
        assert!(sum_w.failed_dbs.is_empty());
        assert_eq!(sum_w.succeeded_dbs, vec!["PgAlpha".to_string()]);
        assert_eq!(mock_w.pg_calls.lock().unwrap().len(), 1);
        assert!(
            !data_dir
                .join("standby_work")
                .join(format!("{op_w}_PgBeta"))
                .exists()
        );
    }

    #[tokio::test]
    async fn disaster_restore_aborts_on_low_volume_space_and_detects_pitr_msg_4338() {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let backend = db2worm_storage::LocalStorageBackend::new(&worm_dir).unwrap();
        let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());

        let t0 = Utc::now() - chrono::Duration::minutes(20);
        let t1 = t0 + chrono::Duration::minutes(5);
        let full_lsn = MsSqlLsnMetadata {
            first_lsn: "100".to_string(),
            last_lsn: "200".to_string(),
            checkpoint_lsn: "150".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "guid-pitr-full".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-pitr".to_string(),
            is_damaged: false,
            logical_files: vec![
                MsSqlLogicalFile {
                    logical_name: "pitr_Data".to_string(),
                    physical_name: r"C:\Old\pitr.mdf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: Some(2 * GIB),
                },
                MsSqlLogicalFile {
                    logical_name: "pitr_Log".to_string(),
                    physical_name: r"C:\Old\pitr_log.ldf".to_string(),
                    file_type: "L".to_string(),
                    size_bytes: Some(GIB),
                },
            ],
            ..Default::default()
        };
        let log_lsn = MsSqlLsnMetadata {
            first_lsn: "150".to_string(),
            last_lsn: "300".to_string(),
            checkpoint_lsn: "150".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "guid-pitr-log1".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-pitr".to_string(),
            is_damaged: false,
            logical_files: vec![
                // File grew from 2 GiB (in FULL) to 3 GiB (by LOG step) — must be tracked!
                MsSqlLogicalFile {
                    logical_name: "pitr_Data".to_string(),
                    physical_name: r"C:\Old\pitr.mdf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: Some(3 * GIB),
                },
                MsSqlLogicalFile {
                    logical_name: "pitr_Log".to_string(),
                    physical_name: r"C:\Old\pitr_log.ldf".to_string(),
                    file_type: "L".to_string(),
                    size_bytes: Some(GIB),
                },
            ],
            ..Default::default()
        };
        publish_raw_test_backup(
            &backend,
            &worm_dir,
            "PitrErp",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            "bak",
            b"RAW-FULL-DATA",
            t0,
            Some(full_lsn),
        )
        .await;
        let log_manifest = publish_raw_test_backup(
            &backend,
            &worm_dir,
            "PitrErp",
            DatabaseEngine::MsSql,
            BackupKind::Log,
            "trn",
            b"RAW-LOG-DATA",
            t1,
            Some(log_lsn),
        )
        .await;
        let mssql_conn = DbmsConnectionConfig {
            id: "sql-dr".to_string(),
            name: "DR SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "10.0.0.51".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };

        // 1) Insufficient space on D:\ must abort BEFORE executing any RESTORE SQL!
        //    D:\ has 2.5 GiB free — fits the 2 GiB FULL alone, but MUST fail because LOG step
        //    grew `pitr_Data` to 3 GiB!
        let low_space_exec = MockStandbyExecutor::new();
        *low_space_exec.volume_stats_override.lock().unwrap() = Some(Ok(vec![
            MsSqlVolumeInfo {
                volume_mount_point: r"D:\".to_string(),
                available_bytes: 2 * GIB + 512 * 1024 * 1024,
                total_bytes: 10 * GIB,
                is_linux_path_fallback: false,
            },
            MsSqlVolumeInfo {
                volume_mount_point: r"E:\".to_string(),
                available_bytes: 50 * GIB,
                total_bytes: 50 * GIB,
                is_linux_path_fallback: false,
            },
        ]));
        let low_out = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "PitrErp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "PitrErp_LowSpace".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: false,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &low_space_exec,
            OperationId::new(),
        )
        .await;
        assert!(!low_out.passed);
        assert!(
            low_out.summary.contains("Insufficient free space")
                && low_out.summary.contains("3.00 GiB"),
            "expected chain-growth 3.00 GiB low-space summary, got: {}",
            low_out.summary
        );
        assert!(
            low_space_exec.executed_sql.lock().unwrap().is_empty(),
            "no RESTORE SQL must execute when pre-restore volume check fails"
        );

        // 1b) With `allow_overwrite = true` and matching existing 2 GiB target file allocation on D:\,
        //     only 1 GiB net growth is required -> passes with 2.5 GiB free on D:\!
        let mut saw_primary = false;
        let expected_data_dest = build_relocate_dest_path(
            "PitrErp_LowSpace",
            0,
            &MsSqlLogicalFile {
                logical_name: "pitr_Data".to_string(),
                physical_name: r"C:\Old\pitr.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: Some(3 * GIB),
            },
            r"D:\SQLDefault\Data",
            r"E:\SQLDefault\Log",
            &mut saw_primary,
        );
        low_space_exec.db_file_allocations.lock().unwrap().insert(
            "pitrerp_lowspace".to_string(),
            vec![MsSqlDbFileAllocation {
                physical_name: expected_data_dest,
                size_bytes: 2 * GIB,
            }],
        );
        let overwrite_out = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "PitrErp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "PitrErp_LowSpace".to_string(),
                stop_at_utc: None,
                allow_overwrite: true,
                run_checkdb: false,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &low_space_exec,
            OperationId::new(),
        )
        .await;
        assert!(
            overwrite_out.passed,
            "overwrite re-seed with reusable existing destination file should pass: {}",
            overwrite_out.summary
        );

        // 2) PITR STOPAT leaving target DB in Restoring must fail explicitly citing Msg 4338 & WITH RECOVERY
        let pitr_exec = MockStandbyExecutor::new();
        pitr_exec
            .keep_restoring_on_stopat_files
            .lock()
            .unwrap()
            .push(log_manifest.original_file_name.clone());
        let pitr_out = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "PitrErp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "PitrErp_PitrFail".to_string(),
                stop_at_utc: Some(t0 + chrono::Duration::minutes(2)),
                allow_overwrite: false,
                run_checkdb: false,
                relocate_data_dir: None,
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &pitr_exec,
            OperationId::new(),
        )
        .await;
        assert!(!pitr_out.passed);
        assert!(
            pitr_out.summary.contains("Msg 4338") && pitr_out.summary.contains("WITH RECOVERY"),
            "expected Msg 4338 + WITH RECOVERY guidance, got: {}",
            pitr_out.summary
        );

        // 3) Custom `relocate_data_dir`: rejects control characters, falls back when blank,
        //    and routes WITH MOVE to the explicit custom directory when provided!
        let bad_reloc = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "PitrErp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "PitrErp_RelocBad".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: false,
                relocate_data_dir: Some(PathBuf::from("E:\\Bad\nDir")),
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &low_space_exec,
            OperationId::new(),
        )
        .await;
        assert!(!bad_reloc.passed);
        assert!(bad_reloc.summary.contains("must not contain newlines"));

        let custom_reloc = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "PitrErp".to_string(),
                source_id: None,
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "PitrErp_CustomMove".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: false,
                relocate_data_dir: Some(PathBuf::from(r"E:\CustomMove")),
            },
            &mssql_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &low_space_exec,
            OperationId::new(),
        )
        .await;
        assert!(
            custom_reloc.passed,
            "custom relocate_data_dir onto roomy E:\\ volume must succeed: {}",
            custom_reloc.summary
        );
        assert!(
            low_space_exec
                .executed_sql
                .lock()
                .unwrap()
                .iter()
                .any(|sql| sql.contains(r"E:\CustomMove")),
            "expected RESTORE WITH MOVE to target E:\\CustomMove"
        );
    }
}
