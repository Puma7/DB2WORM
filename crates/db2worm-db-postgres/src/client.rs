use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use db2worm_core::{PgGlobalsStatus, SecretString};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tracing::{info, warn};

use crate::chain::{
    build_pg_staging_db_name, parse_pg_backup_manifest_wal_range, parse_pg_wal_segment_size_bytes,
    parse_pg_waldump_last_commit_utc,
};
use crate::error::PgError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgDatabaseInfo {
    pub name: String,
    pub size_bytes: u64,
    /// `false` when the database accepts no connections, or not from this user. It cannot be dumped.
    pub accepts_connections: bool,
}

pub const DEFAULT_POSTGRES_PORT: u16 = 5432;

const ALLOWED_SSL_MODES: &[&str] = &[
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-ca",
    "verify-full",
];

#[derive(Debug, Clone)]
pub struct PgConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<SecretString>,
    /// Defaults to `"require"` (blocks silent TLS downgrade, #48).
    pub ssl_mode: String,
    /// Optional custom CA certificate path passed via `PGSSLROOTCERT` (#89).
    pub ca_cert_path: Option<PathBuf>,
    pub pg_bin_dir: Option<PathBuf>,
    /// Upper timeout for PostgreSQL CLI commands before killing the child process (#60).
    pub command_timeout_secs: u64,
    /// Major version of the server, if known. Its own tools are preferred over those in `PATH`,
    /// because an older `pg_dump` refuses a newer server.
    pub server_major: Option<u32>,
}

impl PgConfig {
    #[must_use]
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: Option<SecretString>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            password,
            ssl_mode: "require".to_string(),
            ca_cert_path: None,
            pg_bin_dir: None,
            command_timeout_secs: db2worm_core::long_command_timeout_secs(),
            server_major: None,
        }
    }

    /// Sets how the connection is protected. With a CA certificate the server has to prove itself.
    #[must_use]
    pub fn with_tls(mut self, encrypt: bool, ca_cert_path: Option<PathBuf>) -> Self {
        self.ssl_mode = match (encrypt, &ca_cert_path) {
            (false, _) => "disable",
            (true, Some(_)) => "verify-ca",
            (true, None) => "require",
        }
        .to_string();
        self.ca_cert_path = ca_cert_path;
        self
    }

    #[must_use]
    pub fn with_command_timeout_secs(mut self, secs: u64) -> Self {
        self.command_timeout_secs = secs.max(1);
        self
    }

    pub fn validate(&self) -> Result<(), PgError> {
        if self.host.trim().is_empty()
            || self.host.starts_with('-')
            || self
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(PgError::InvalidConfig(format!(
                "invalid PostgreSQL host '{}'",
                self.host
            )));
        }
        if self.username.trim().is_empty()
            || self.username.starts_with('-')
            || self
                .username
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(PgError::InvalidConfig(format!(
                "invalid PostgreSQL username '{}'",
                self.username
            )));
        }
        if !ALLOWED_SSL_MODES.contains(&self.ssl_mode.as_str()) {
            return Err(PgError::InvalidConfig(format!(
                "unsupported PGSSLMODE '{}' (allowed: {})",
                self.ssl_mode,
                ALLOWED_SSL_MODES.join(", ")
            )));
        }
        Ok(())
    }

    #[must_use]
    pub fn resolve_tool(&self, tool: &str) -> PathBuf {
        self.resolve_tool_for_major(tool, self.server_major)
    }

    /// Resolves a PostgreSQL CLI binary, preferring an installed exact major-version match
    /// (`preferred_major`, e.g. `/usr/lib/postgresql/17/bin/pg_verifybackup` for a PG 17 server)
    /// when `pg_bin_dir` is unset so cross-major `pg_control` struct changes (e.g. PG 18 client
    /// verifying a PG 17 cluster) never cause false CRC failures.
    #[must_use]
    pub fn resolve_tool_for_major(&self, tool: &str, preferred_major: Option<u32>) -> PathBuf {
        let path_var = std::env::var_os("PATH");
        #[cfg(unix)]
        {
            self.resolve_tool_with_fallback(
                tool,
                preferred_major,
                path_var.as_deref(),
                &[Path::new("/usr/lib/postgresql")],
                &[Path::new("/usr")],
            )
        }
        #[cfg(not(unix))]
        {
            self.resolve_tool_with_fallback(tool, preferred_major, path_var.as_deref(), &[], &[])
        }
    }

    #[must_use]
    fn resolve_tool_with_fallback(
        &self,
        tool: &str,
        preferred_major: Option<u32>,
        path_var: Option<&std::ffi::OsStr>,
        debian_roots: &[&Path],
        rhel_roots: &[&Path],
    ) -> PathBuf {
        let exe = if cfg!(windows) && !tool.ends_with(".exe") {
            format!("{tool}.exe")
        } else {
            tool.to_string()
        };
        if let Some(dir) = &self.pg_bin_dir {
            return dir.join(exe);
        }
        if let Some(target_major) = preferred_major
            && let Some(exact) =
                find_versioned_pg_tool_in_roots(&exe, Some(target_major), debian_roots, rhel_roots)
        {
            return exact;
        }
        if !find_executable_in_path_list(&exe, path_var)
            && let Some(found) =
                find_versioned_pg_tool_in_roots(&exe, None, debian_roots, rhel_roots)
        {
            return found;
        }
        PathBuf::from(exe)
    }
}

fn find_executable_in_path_list(exe: &str, path_var: Option<&std::ffi::OsStr>) -> bool {
    path_var.is_some_and(|paths| std::env::split_paths(paths).any(|dir| dir.join(exe).is_file()))
}

/// Scans Debian/Ubuntu (`/usr/lib/postgresql/<ver>/bin/<exe>`) and RHEL/PGDG
/// (`/usr/pgsql-<ver>/bin/<exe>`) versioned directories. When `exact_major` is `Some(v)`, returns
/// ONLY a matching major version `v`; otherwise returns the highest installed major-version match.
fn find_versioned_pg_tool_in_roots(
    exe: &str,
    exact_major: Option<u32>,
    debian_roots: &[&Path],
    rhel_roots: &[&Path],
) -> Option<PathBuf> {
    let mut best: Option<(u32, PathBuf)> = None;
    let mut consider = |ver: u32, cand: PathBuf| {
        if let Some(req) = exact_major
            && ver != req
        {
            return;
        }
        if cand.is_file() && best.as_ref().is_none_or(|(best_ver, _)| ver > *best_ver) {
            best = Some((ver, cand));
        }
    };
    for root in debian_roots {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                if let Some(ver) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                {
                    consider(ver, entry.path().join("bin").join(exe));
                }
            }
        }
    }
    for root in rhel_roots {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                if let Some(ver) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.strip_prefix("pgsql-"))
                    .and_then(|raw| raw.parse::<u32>().ok())
                {
                    consider(ver, entry.path().join("bin").join(exe));
                }
            }
        }
    }
    best.map(|(_, path)| path)
}

/// Validates a PostgreSQL database name against libpq conninfo/URI hijacking (`=`, `://`),
/// option injection (leading `-`), backslashes, and control characters (#48). Spaces inside a name
/// are legal (`"my shop"`) and safe, because names are never passed through a shell or conninfo.
pub fn validate_pg_database_name(database: &str) -> Result<(), PgError> {
    if database.is_empty()
        || database.starts_with('-')
        || database.contains('=')
        || database.contains("://")
        || database.contains('\\')
        || database != database.trim()
        || database
            .chars()
            .any(|c| (c.is_whitespace() && c != ' ') || c.is_control())
    {
        return Err(PgError::InvalidConfig(format!(
            "unsafe PostgreSQL database name '{database}' (must not start with '-', contain '=', '://', '\\', leading or trailing spaces, tabs, or control chars)"
        )));
    }
    Ok(())
}

/// Builds `pg_dump` arguments using Custom format (`-Fc`) with `-Z 0` and `--` terminator (#48).
#[must_use]
pub fn build_pg_dump_args(cfg: &PgConfig, database: &str, output_file: &Path) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--format=custom".to_string(),
        "--compress=0".to_string(),
        "--file".to_string(),
        output_file.to_string_lossy().into_owned(),
        "--".to_string(),
        database.to_string(),
    ]
}

/// Builds `pg_dumpall --globals-only` arguments (roles, tablespaces, grants).
#[must_use]
pub fn build_pg_dumpall_globals_args(cfg: &PgConfig, output_file: &Path) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--globals-only".to_string(),
        "--file".to_string(),
        output_file.to_string_lossy().into_owned(),
    ]
}

/// Fallback `pg_dumpall --globals-only --no-role-passwords` arguments for restricted non-superuser roles (#72).
#[must_use]
pub fn build_pg_dumpall_globals_no_passwords_args(
    cfg: &PgConfig,
    output_file: &Path,
) -> Vec<String> {
    let mut args = build_pg_dumpall_globals_args(cfg, output_file);
    args.push("--no-role-passwords".to_string());
    args
}

/// Builds `pg_restore --file <null-device> -- <dump>` verification arguments so EVERY `TABLE DATA`
/// block is decoded and verified instead of only reading the TOC header (#48, #54).
#[must_use]
pub fn build_pg_restore_verify_args(dump_file: &Path) -> Vec<String> {
    let null_dev = if cfg!(windows) { "NUL" } else { "/dev/null" };
    vec![
        "--file".to_string(),
        null_dev.to_string(),
        "--".to_string(),
        dump_file.to_string_lossy().into_owned(),
    ]
}

/// Builds `pg_basebackup` arguments using `--format=tar` (avoiding same-host custom tablespace collisions, #54)
/// with SHA-256 manifest enabled (`--manifest-checksums=SHA256`).
#[must_use]
pub fn build_pg_basebackup_args(cfg: &PgConfig, output_dir: &Path) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--pgdata".to_string(),
        output_dir.to_string_lossy().into_owned(),
        "--format=tar".to_string(),
        "--wal-method=stream".to_string(),
        "--checkpoint=fast".to_string(),
        "--manifest-checksums=SHA256".to_string(),
    ]
}

/// The configuration with the version of the server, for choosing the matching tools. If the server
/// does not tell it, for example because `psql` is missing, the tools in `PATH` are used.
async fn with_server_major(cfg: &PgConfig) -> PgConfig {
    let mut cfg = cfg.clone();
    if cfg.server_major.is_none() && cfg.pg_bin_dir.is_none() {
        cfg.server_major = query_postgres_server_major_version(&cfg).await.ok();
    }
    cfg
}

/// Runs `pg_dump -Fc -Z 0` and immediately verifies all data blocks via `pg_restore --file <NUL|/dev/null>` (#54).
pub async fn dump_database_and_verify(
    cfg: &PgConfig,
    database: &str,
    output_file: &Path,
) -> Result<(), PgError> {
    cfg.validate()?;
    validate_pg_database_name(database)?;
    let cfg = &with_server_major(cfg).await;
    let dump_args = build_pg_dump_args(cfg, database, output_file);
    run_pg_command(cfg, "pg_dump", &dump_args, true).await?;

    let verify_args = build_pg_restore_verify_args(output_file);
    // Offline dump verification never needs `PGPASSWORD` (#54).
    run_pg_command(cfg, "pg_restore", &verify_args, false).await?;

    info!(database, output = %output_file.display(), "PostgreSQL dump created and data-block verified");
    Ok(())
}

/// Runs `pg_dumpall --globals-only` to preserve cluster roles and tablespaces.
pub async fn dump_globals(cfg: &PgConfig, output_file: &Path) -> Result<(), PgError> {
    cfg.validate()?;
    let args = build_pg_dumpall_globals_args(cfg, output_file);
    run_pg_command(cfg, "pg_dumpall", &args, true).await?;
    info!(output = %output_file.display(), "PostgreSQL cluster globals exported");
    Ok(())
}

/// Exports cluster globals, falling back to `--no-role-passwords` for restricted backup roles
/// and returning an explicit `PgGlobalsStatus` for manifest & UI visibility (#72).
pub async fn dump_globals_with_fallback(
    cfg: &PgConfig,
    output_file: &Path,
) -> Result<PgGlobalsStatus, PgError> {
    cfg.validate()?;
    let full_args = build_pg_dumpall_globals_args(cfg, output_file);
    match run_pg_command(cfg, "pg_dumpall", &full_args, true).await {
        Ok(()) => {
            info!(output = %output_file.display(), "PostgreSQL cluster globals exported (full)");
            Ok(PgGlobalsStatus::Included)
        }
        Err(err @ (PgError::ToolNotFound(_) | PgError::Timeout { .. })) => Err(err),
        Err(first_err) => {
            warn!(error = %first_err, "Full pg_dumpall --globals-only failed; retrying with --no-role-passwords");
            let fallback_args = build_pg_dumpall_globals_no_passwords_args(cfg, output_file);
            match run_pg_command(cfg, "pg_dumpall", &fallback_args, true).await {
                Ok(()) => {
                    info!(output = %output_file.display(), "PostgreSQL cluster globals exported (--no-role-passwords)");
                    Ok(PgGlobalsStatus::IncludedNoRolePasswords)
                }
                Err(second_err) => {
                    let _ = tokio::fs::remove_file(output_file).await;
                    Ok(PgGlobalsStatus::Missing {
                        reason: format!("{first_err}; fallback failed: {second_err}"),
                    })
                }
            }
        }
    }
}

/// Runs `pg_basebackup` with SHA-256 manifest and immediately verifies via offline `pg_verifybackup`.
/// Prefers client binaries matching the server's major version (avoiding PG 18 `pg_verifybackup`
/// `pg_control` struct mismatch against PG 13-17 clusters), passes `--format=t --no-parse-wal` on
/// PG 18+, and gracefully validates `backup_manifest` when PG 13-17 reports tar format unsupported (#122).
pub async fn run_basebackup_and_verify(cfg: &PgConfig, output_dir: &Path) -> Result<(), PgError> {
    cfg.validate()?;
    let server_major = query_postgres_server_major_version(cfg).await.ok();
    let basebackup_bin = cfg.resolve_tool_for_major("pg_basebackup", server_major);
    let args = build_pg_basebackup_args(cfg, output_dir);
    run_pg_command_bin(cfg, &basebackup_bin, "pg_basebackup", &args, true).await?;

    let manifest_path = output_dir.join("backup_manifest");
    validate_pg_backup_manifest_head_tail(&manifest_path).await?;

    // Always run `pg_verifybackup` (preferring the server-matched major version) so PostgreSQL
    // 13-17 validates the full JSON manifest & checksum natively and PG 18 verifies tar members
    // end-to-end while streaming stderr line-by-line in O(1) RAM (#71).
    let verify_bin = cfg.resolve_tool_for_major("pg_verifybackup", server_major);
    let pg_major = check_pg_binary_version(&verify_bin, "pg_verifybackup")
        .await
        .ok()
        .and_then(|v| parse_pg_major_version(&v));
    run_pg_verifybackup_tar_compat(cfg, &verify_bin, output_dir, pg_major).await?;
    info!(
        output = %output_dir.display(),
        server_major = ?server_major,
        verify_major = ?pg_major,
        "PostgreSQL base backup created and verified"
    );
    Ok(())
}

/// Builds `psql` arguments to list non-template databases with their sizes on disk.
#[must_use]
pub fn build_psql_discover_args(cfg: &PgConfig) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        "postgres".to_string(),
        "--tuples-only".to_string(),
        "--no-align".to_string(),
        "--field-separator".to_string(),
        "|".to_string(),
        "--command".to_string(),
        "SELECT datname, CASE WHEN has_database_privilege(datname, 'CONNECT') THEN COALESCE(pg_database_size(datname), 0) ELSE 0 END, datallowconn AND has_database_privilege(datname, 'CONNECT') FROM pg_database WHERE datistemplate = false ORDER BY datname;".to_string(),
    ]
}

/// Parses pipe-delimited `psql --tuples-only --no-align` database discovery output.
#[must_use]
pub fn parse_psql_discover_output(stdout: &str) -> Vec<PgDatabaseInfo> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Split from the right so database names containing `|` still parse with exact sizes.
        let (trimmed, accepts_connections) = match trimmed.rsplit_once('|') {
            Some((rest, "t")) => (rest, true),
            Some((rest, "f")) => (rest, false),
            _ => (trimmed, true),
        };
        let (raw_name, raw_size) = match trimmed.rsplit_once('|') {
            Some((n, s)) => (n, Some(s)),
            None => (trimmed, None),
        };
        let name = raw_name.trim();
        if name.is_empty() {
            continue;
        }
        let size_bytes = raw_size
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        out.push(PgDatabaseInfo {
            name: name.to_string(),
            size_bytes,
            accepts_connections,
        });
    }
    out
}

/// Measuring many large databases takes longer than other questions to the server.
const DISCOVER_TIMEOUT_SECS: u64 = 120;

/// Connects to PostgreSQL via `psql` and lists all non-template databases.
pub async fn discover_postgres_databases(cfg: &PgConfig) -> Result<Vec<PgDatabaseInfo>, PgError> {
    cfg.validate()?;
    let args = build_psql_discover_args(cfg);
    let limit = cfg.command_timeout_secs.min(DISCOVER_TIMEOUT_SECS);
    let stdout = run_pg_command_capture_within(cfg, "psql", &args, limit).await?;
    Ok(parse_psql_discover_output(&stdout))
}

/// Builds `psql` arguments to query total accessible PostgreSQL cluster size across `pg_database`
/// (guarding `pg_database_size` with `pg_read_all_stats` / `has_database_privilege` so restricted
/// backup roles never fail with `permission denied` on `template0`).
#[must_use]
pub fn build_psql_cluster_size_args(cfg: &PgConfig) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        "postgres".to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "--tuples-only".to_string(),
        "--no-align".to_string(),
        "--command".to_string(),
        "SELECT COALESCE(SUM(CASE WHEN pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER') OR has_database_privilege(oid, 'CONNECT') THEN COALESCE(pg_database_size(oid), 0) ELSE 0 END), 0)::bigint FROM pg_database;".to_string(),
    ]
}

/// Parses `psql` single-scalar cluster byte size output.
#[must_use]
pub fn parse_pg_cluster_size_bytes(stdout: &str) -> Option<u64> {
    stdout
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        })
        .and_then(|val| val.parse::<u64>().ok())
}

/// Queries the PostgreSQL cluster's total accessible database footprint in bytes for cluster-wide
/// `pg_basebackup` staging DiskGuard budgeting.
pub async fn query_postgres_cluster_size_bytes(cfg: &PgConfig) -> Result<u64, PgError> {
    cfg.validate()?;
    let args = build_psql_cluster_size_args(cfg);
    let stdout = run_pg_command_capture(cfg, "psql", &args).await?;
    parse_pg_cluster_size_bytes(&stdout).ok_or_else(|| {
        PgError::InvalidConfig(format!(
            "unexpected PostgreSQL cluster size output '{}'",
            stdout.trim()
        ))
    })
}

async fn run_pg_command_capture(
    cfg: &PgConfig,
    tool: &str,
    args: &[String],
) -> Result<String, PgError> {
    // Short questions to the server.
    run_pg_command_capture_within(cfg, tool, args, cfg.command_timeout_secs.min(15)).await
}

async fn run_pg_command_capture_within(
    cfg: &PgConfig,
    tool: &str,
    args: &[String],
    timeout_secs: u64,
) -> Result<String, PgError> {
    let bin = cfg.resolve_tool(tool);
    let mut cmd = Command::new(&bin);
    cmd.args(args)
        .env("PGSSLMODE", &cfg.ssl_mode)
        .env("LC_ALL", "C")
        .env("LC_MESSAGES", "C")
        .env("LANGUAGE", "C")
        .env_remove("PGPASSWORD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(ca) = &cfg.ca_cert_path {
        cmd.env("PGSSLROOTCERT", ca);
    }
    if let Some(secret) = &cfg.password
        && !secret.is_empty()
    {
        cmd.env("PGPASSWORD", secret.expose());
    }
    let timeout_secs = timeout_secs.max(1);
    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| PgError::Timeout {
            tool: tool.to_string(),
            timeout_secs,
        })?
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                PgError::ToolNotFound(bin.display().to_string())
            } else {
                PgError::Io(err)
            }
        })?;
    if !output.status.success() {
        return Err(PgError::CommandFailed {
            tool: tool.to_string(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Parses PostgreSQL's `SHOW server_version_num;` output (e.g. `170002` -> `17`).
#[must_use]
pub fn parse_pg_server_major_version(stdout: &str) -> Option<u32> {
    let raw = stdout
        .lines()
        .find_map(|line| {
            let trimmed = line.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        })?
        .parse::<u32>()
        .ok()?;
    let major = raw / 10_000;
    (major > 0).then_some(major)
}

/// Queries the connected PostgreSQL server's major version (`SHOW server_version_num;`).
pub async fn query_postgres_server_major_version(cfg: &PgConfig) -> Result<u32, PgError> {
    cfg.validate()?;
    let args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        "postgres".to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "--tuples-only".to_string(),
        "--no-align".to_string(),
        "--command".to_string(),
        "SHOW server_version_num;".to_string(),
    ];
    let stdout = run_pg_command_capture(cfg, "psql", &args).await?;
    parse_pg_server_major_version(&stdout).ok_or_else(|| {
        PgError::InvalidConfig(format!(
            "unexpected PostgreSQL server_version_num output '{}'",
            stdout.trim()
        ))
    })
}

/// SQL shows the unsigned number as a signed `bigint`, so it can come with a minus sign.
fn parse_system_identifier(stdout: &str) -> Option<u64> {
    let raw = stdout.trim();
    raw.parse()
        .ok()
        .or_else(|| raw.parse::<i64>().ok().map(i64::cast_unsigned))
}

/// Queries the cluster's unique `system_identifier`, which changes with every `initdb`.
pub async fn query_postgres_system_identifier(cfg: &PgConfig) -> Result<u64, PgError> {
    cfg.validate()?;
    let args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        "postgres".to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "--tuples-only".to_string(),
        "--no-align".to_string(),
        "--command".to_string(),
        "SELECT system_identifier FROM pg_control_system();".to_string(),
    ];
    let stdout = run_pg_command_capture(cfg, "psql", &args).await?;
    parse_system_identifier(&stdout).ok_or_else(|| {
        PgError::InvalidConfig(format!(
            "unexpected PostgreSQL system_identifier output '{}'",
            stdout.trim()
        ))
    })
}

/// What the server says about its WAL archiving (`archive_command`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgArchiverState {
    /// `archive_mode = off`: no WAL is archived.
    Off,
    /// The latest attempt succeeded, or nothing was archived yet.
    Working,
    /// The latest attempt failed. PostgreSQL retries and keeps all WAL in `pg_wal` until it works.
    Failing { wal_file: String, failed_count: u64 },
}

const PG_ARCHIVER_SQL: &str = "SELECT current_setting('archive_mode'), COALESCE(last_failed_time > last_archived_time, last_failed_time IS NOT NULL), failed_count, last_failed_wal FROM pg_stat_archiver;";

/// Parses `mode|failing|count|wal file`.
#[must_use]
pub fn parse_pg_archiver_state(stdout: &str) -> Option<PgArchiverState> {
    let mut fields = stdout.lines().find(|l| !l.trim().is_empty())?.split('|');
    let (mode, failing) = (fields.next()?.trim(), fields.next()?.trim());
    let failed_count = fields.next()?.trim().parse().ok()?;
    if mode == "off" {
        return Some(PgArchiverState::Off);
    }
    Some(match failing {
        "t" => PgArchiverState::Failing {
            wal_file: fields.next()?.trim().to_string(),
            failed_count,
        },
        "f" => PgArchiverState::Working,
        _ => return None,
    })
}

/// Reads `pg_stat_archiver`, which every login may see.
pub async fn query_postgres_archiver_state(cfg: &PgConfig) -> Result<PgArchiverState, PgError> {
    cfg.validate()?;
    let mut args = build_psql_discover_args(cfg);
    args.pop();
    args.push(PG_ARCHIVER_SQL.to_string());
    let stdout = run_pg_command_capture(cfg, "psql", &args).await?;
    parse_pg_archiver_state(&stdout).ok_or_else(|| {
        PgError::InvalidConfig(format!(
            "unexpected pg_stat_archiver output '{}'",
            stdout.trim()
        ))
    })
}

/// Checks that a PostgreSQL client binary (e.g. `pg_dump`, `pg_restore`) is installed and returns its version line (#64).
pub async fn check_pg_tool_version(cfg: &PgConfig, tool: &str) -> Result<String, PgError> {
    let bin = cfg.resolve_tool(tool);
    check_pg_binary_version(&bin, tool).await
}

async fn check_pg_binary_version(bin: &Path, tool: &str) -> Result<String, PgError> {
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(bin)
            .arg("--version")
            .env("LC_ALL", "C")
            .env("LC_MESSAGES", "C")
            .env("LANGUAGE", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| PgError::Timeout {
        tool: tool.to_string(),
        timeout_secs: 10,
    })?
    .map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PgError::ToolNotFound(bin.display().to_string())
        } else {
            PgError::Io(err)
        }
    })?;
    if !output.status.success() {
        return Err(PgError::CommandFailed {
            tool: tool.to_string(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// Whether a live restore replays object owners and GRANTs from the dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgOwnership {
    /// Restore owners and privileges. Every referenced role must exist on the target.
    Keep,
    /// `--no-owner --no-privileges`: everything belongs to the restoring role (#122).
    Skip,
}

/// Builds `pg_restore --exit-on-error [...] --dbname <target_db> -- <dump>` arguments for live
/// restores.
#[must_use]
pub fn build_pg_restore_live_args(
    cfg: &PgConfig,
    target_db: &str,
    dump_file: &Path,
    ownership: PgOwnership,
) -> Vec<String> {
    let mut args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--exit-on-error".to_string(),
    ];
    if ownership == PgOwnership::Skip {
        args.push("--no-owner".to_string());
        args.push("--no-privileges".to_string());
    }
    args.extend([
        "--dbname".to_string(),
        target_db.to_string(),
        "--".to_string(),
        dump_file.to_string_lossy().into_owned(),
    ]);
    args
}

/// Database-level properties recorded in a dump: `CREATE DATABASE` options (template, encoding,
/// locale) and the owner, both as SQL text generated and quoted by `pg_restore`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgDumpDatabaseDefinition {
    pub create_options: Option<String>,
    pub owner: Option<String>,
}

/// Parses `pg_restore --create --schema-only` output. Anything that does not look exactly like the
/// statements `pg_restore` generates is ignored, so no foreign SQL can slip through.
#[must_use]
pub fn parse_pg_dump_database_definition(sql: &str) -> PgDumpDatabaseDefinition {
    let mut definition = PgDumpDatabaseDefinition::default();
    for line in sql.lines() {
        let Some(statement) = line.strip_suffix(';') else {
            continue;
        };
        if statement.starts_with("CREATE DATABASE ")
            && let Some(pos) = statement.rfind(" WITH TEMPLATE = template0")
        {
            definition.create_options =
                portable_create_options(&statement[pos + " WITH TEMPLATE = template0".len()..]);
        } else if statement.starts_with("ALTER DATABASE ")
            && let Some((_, owner)) = statement.rsplit_once(" OWNER TO ")
            && is_sql_identifier(owner)
        {
            definition.owner = Some(owner.to_string());
        }
    }
    definition
}

/// Encoding and locale from a generated `CREATE DATABASE`. Options that only fit the old server,
/// such as `TABLESPACE`, are left out. `None` if the text is not what `pg_dump` writes.
fn portable_create_options(options: &str) -> Option<String> {
    const PORTABLE: [&str; 8] = [
        "ENCODING",
        "LOCALE_PROVIDER",
        "LOCALE",
        "LC_COLLATE",
        "LC_CTYPE",
        "ICU_LOCALE",
        "ICU_RULES",
        "BUILTIN_LOCALE",
    ];
    let mut kept = "TEMPLATE = template0".to_string();
    let mut rest = options.trim_start();
    while !rest.is_empty() {
        let (key, after_key) = rest.split_once(" = ")?;
        let end = match after_key.strip_prefix('\'') {
            Some(quoted) => {
                let mut chars = quoted.char_indices().peekable();
                loop {
                    match chars.next()? {
                        (_, '\'') if chars.next_if(|(_, c)| *c == '\'').is_some() => {}
                        (at, '\'') => break at + 2,
                        (_, c) if c == '\\' || c.is_control() => return None,
                        _ => {}
                    }
                }
            }
            None => after_key.find(' ').unwrap_or(after_key.len()),
        };
        let (value, tail) = after_key.split_at(end);
        if !value.starts_with('\'') && !is_sql_identifier(value) {
            return None;
        }
        if !tail.is_empty() && !tail.starts_with(' ') {
            return None;
        }
        if PORTABLE.contains(&key) {
            kept.push_str(&format!(" {key} = {value}"));
        }
        rest = tail.trim_start();
    }
    Some(kept)
}

/// `true` for one name as `pg_dump` writes it: plain lower case, or in double quotes.
fn is_sql_identifier(raw: &str) -> bool {
    match raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        Some(quoted) => {
            !quoted.is_empty()
                && !quoted.replace("\"\"", "").contains('"')
                && !quoted.chars().any(char::is_control)
        }
        None => {
            !raw.is_empty()
                && !raw.starts_with(|c: char| c.is_ascii_digit())
                && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
    }
}

async fn read_pg_dump_database_definition(
    cfg: &PgConfig,
    dump_file: &Path,
) -> PgDumpDatabaseDefinition {
    // `--table` with a name that matches nothing limits the output to the database itself.
    let args = [
        "--create",
        "--schema-only",
        "--table=__db2worm_none__",
        "--file=-",
        "--",
    ]
    .iter()
    .map(ToString::to_string)
    .chain([dump_file.to_string_lossy().into_owned()])
    .collect::<Vec<_>>();
    match run_pg_command_capture_within(cfg, "pg_restore", &args, cfg.command_timeout_secs).await {
        Ok(sql) => parse_pg_dump_database_definition(&sql),
        Err(err) => {
            warn!(error = %err, "Could not read database encoding and locale from the dump; using target defaults");
            PgDumpDatabaseDefinition::default()
        }
    }
}

/// Creates an empty database with the encoding and locale of the dumped one. `template0` keeps
/// local additions to `template1` from colliding with restored objects. Returns `false` when the
/// target server does not support the source locale and its defaults were used instead.
async fn create_database_for_restore(
    cfg: &PgConfig,
    quoted_ident: &str,
    definition: &PgDumpDatabaseDefinition,
) -> Result<bool, PgError> {
    if let Some(options) = &definition.create_options {
        match run_psql_admin_sql(
            cfg,
            &format!("CREATE DATABASE {quoted_ident} WITH {options};"),
        )
        .await
        {
            Ok(()) => return Ok(true),
            Err(err) => warn!(
                error = %err,
                options = %options,
                "Target server rejected the source database encoding/locale; retrying with its defaults"
            ),
        }
    }
    run_psql_admin_sql(
        cfg,
        &format!("CREATE DATABASE {quoted_ident} WITH TEMPLATE = template0;"),
    )
    .await?;
    Ok(false)
}

/// True when owners or GRANTs cannot be replayed because of the roles on the target server.
#[must_use]
pub fn is_pg_role_error(err: &PgError) -> bool {
    let PgError::CommandFailed { stderr, .. } = err else {
        return false;
    };
    let text = stderr.to_ascii_lowercase();
    (text.contains("role \"") && text.contains("\" does not exist"))
        || text.contains("must be able to set role")
        || text.contains("must be member of role")
        || text.contains("must be owner of")
        || text.contains("must be superuser")
        || text.contains("permission denied")
}

async fn drop_database_force(
    cfg: &PgConfig,
    target_db: &str,
    quoted_ident: &str,
) -> Result<(), PgError> {
    let run_admin = |sql: String| async move {
        let args = vec![
            "--host".to_string(),
            cfg.host.clone(),
            "--port".to_string(),
            cfg.port.to_string(),
            "--username".to_string(),
            cfg.username.clone(),
            "--no-password".to_string(),
            "--dbname".to_string(),
            "postgres".to_string(),
            "-v".to_string(),
            "ON_ERROR_STOP=1".to_string(),
            "-v".to_string(),
            "VERBOSITY=verbose".to_string(),
            "-c".to_string(),
            sql,
        ];
        run_pg_command(cfg, "psql", &args, true).await
    };

    let drop_force = format!("DROP DATABASE IF EXISTS {quoted_ident} WITH (FORCE);");
    match run_admin(drop_force).await {
        Ok(()) => return Ok(()),
        Err(err) if is_missing_drop_force_syntax_error(&err) => {
            // PostgreSQL 12 lacks `DROP DATABASE ... WITH (FORCE)`: terminate backends first, then drop (#114, #36).
        }
        Err(err) => return Err(err),
    }
    let escaped_lit = target_db.replace('\'', "''");
    let _ = run_admin(format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = '{escaped_lit}' AND pid <> pg_backend_pid();"
    ))
    .await;
    run_admin(format!("DROP DATABASE IF EXISTS {quoted_ident};")).await
}

/// Drops the database of an interrupted restore check, if it carries DB2WORM's restore-test marker.
pub async fn drop_postgres_check_database(cfg: &PgConfig, check_db: &str) -> Result<(), PgError> {
    cfg.validate()?;
    validate_pg_database_name(check_db)?;
    if query_postgres_db_ownership(cfg, check_db).await? != PgTargetDbOwnership::ManagedRestoreTest
    {
        return Ok(());
    }
    let quoted = format!("\"{}\"", check_db.replace('"', "\"\""));
    drop_database_force(cfg, check_db, &quoted).await
}

fn parse_pg_major_version(version_line: &str) -> Option<u32> {
    let tail = version_line
        .split_once("(PostgreSQL)")
        .map_or(version_line, |(_, rest)| rest);
    for token in tail.split_whitespace() {
        let digits: String = token.chars().take_while(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            return digits.parse::<u32>().ok();
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PgVerifyLineClass {
    TarOnDisk,
    InManifestNotOnDisk,
    Other,
}

fn classify_pg_verifybackup_line(lower_trimmed: &str) -> PgVerifyLineClass {
    if lower_trimmed.contains("checksum")
        || lower_trimmed.contains("could not open")
        || lower_trimmed.contains("could not parse")
        || lower_trimmed.contains("size mismatch")
        || lower_trimmed.contains("corrupt")
        || lower_trimmed.contains("does not match")
        || lower_trimmed.contains("invalid")
        || lower_trimmed.contains("permission denied")
        || lower_trimmed.contains("unrecognized")
    {
        return PgVerifyLineClass::Other;
    }
    let is_on_disk_not_in_manifest = lower_trimmed
        .contains("is present on disk but not in the manifest")
        || lower_trimmed.contains("is present on disk, but not in the manifest");
    let is_in_manifest_not_on_disk = lower_trimmed
        .contains("is present in the manifest but not on disk")
        || lower_trimmed.contains("is present in the manifest, but not on disk");
    let is_tar_entry = lower_trimmed.contains(".tar\"")
        || lower_trimmed.contains(".tar.gz\"")
        || lower_trimmed.contains(".tar.zst\"")
        || lower_trimmed.contains(".tar.lz4\"")
        || lower_trimmed.contains(".tar'")
        || lower_trimmed.contains(".tar.gz'")
        || lower_trimmed.contains(".tar.zst'")
        || lower_trimmed.contains(".tar.lz4'")
        || lower_trimmed.contains("base.tar")
        || lower_trimmed.contains("pg_wal.tar");
    if is_on_disk_not_in_manifest && is_tar_entry {
        PgVerifyLineClass::TarOnDisk
    } else if is_in_manifest_not_on_disk {
        PgVerifyLineClass::InManifestNotOnDisk
    } else {
        PgVerifyLineClass::Other
    }
}

/// Builds `pg_verifybackup` arguments for tar-format `pg_basebackup` directories:
/// PostgreSQL 18+ supports native tar verification via `--format=t --no-parse-wal`, whereas
/// PostgreSQL 13-17 does not recognize `--format=t` and must omit it.
#[must_use]
pub fn build_pg_verifybackup_args(output_dir: &Path, pg_major: Option<u32>) -> Vec<String> {
    let mut args = Vec::with_capacity(4);
    if pg_major.is_some_and(|v| v >= 18) {
        args.push("--format=t".to_string());
    }
    args.push("--no-parse-wal".to_string());
    args.push("--".to_string());
    args.push(output_dir.to_string_lossy().into_owned());
    args
}

/// Runs `pg_verifybackup` (`--format=t --no-parse-wal` on PG 18+, `--no-parse-wal` on PG 13-17)
/// while streaming `stderr` line-by-line in bounded O(1) memory: on PG 13-17 every single line is
/// classified so `fatal:` / checksum / manifest errors are NEVER dropped or truncated even on
/// clusters with 100k+ files (#71).
async fn run_pg_verifybackup_tar_compat(
    cfg: &PgConfig,
    bin: &Path,
    output_dir: &Path,
    pg_major: Option<u32>,
) -> Result<(), PgError> {
    use tokio::io::AsyncReadExt as _;

    let mut cmd = Command::new(bin);
    cmd.args(build_pg_verifybackup_args(output_dir, pg_major))
        .env("PGSSLMODE", &cfg.ssl_mode)
        .env("LC_ALL", "C")
        .env("LC_MESSAGES", "C")
        .env("LANGUAGE", "C")
        .env_remove("PGPASSWORD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(ca) = &cfg.ca_cert_path {
        cmd.env("PGSSLROOTCERT", ca);
    }

    let timeout_secs = cfg.command_timeout_secs.max(1);
    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PgError::ToolNotFound(bin.display().to_string())
        } else {
            PgError::Io(err)
        }
    })?;
    let stderr_pipe = child.stderr.take();
    let allow_tar_fallback = pg_major.is_none_or(|v| v < 18);
    let scan_task = tokio::spawn(async move {
        const MAX_LINE_BYTES: usize = 16 * 1024;
        let mut saw_tar_on_disk = false;
        let mut saw_explicit_error_or_fatal = false;
        let mut saw_non_tar_explicit = false;
        let mut saw_non_tar_any = false;
        let mut line_buf: Vec<u8> = Vec::new();
        let mut line_overflow = false;
        let mut retained_other = String::new();
        let mut retained_sample = String::new();
        let mut other_truncated = false;
        let mut sample_truncated = false;

        let mut process_line = |raw_line: &[u8], overflow: bool| {
            if overflow {
                saw_non_tar_any = true;
                saw_non_tar_explicit = true;
                other_truncated = true;
                return;
            }
            let text = String::from_utf8_lossy(raw_line);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return;
            }
            if retained_sample.len() < MAX_PG_STDERR_BYTES {
                if !retained_sample.is_empty() {
                    retained_sample.push('\n');
                }
                let avail = MAX_PG_STDERR_BYTES.saturating_sub(retained_sample.len());
                retained_sample.push_str(&truncate_stderr(trimmed, avail));
            } else {
                sample_truncated = true;
            }
            let lower = trimmed.to_ascii_lowercase();
            let is_explicit = lower.contains("error:") || lower.contains("fatal:");
            if is_explicit {
                saw_explicit_error_or_fatal = true;
            }
            match classify_pg_verifybackup_line(&lower) {
                PgVerifyLineClass::TarOnDisk => saw_tar_on_disk = true,
                PgVerifyLineClass::InManifestNotOnDisk => {}
                PgVerifyLineClass::Other => {
                    saw_non_tar_any = true;
                    if is_explicit {
                        saw_non_tar_explicit = true;
                    }
                    if retained_other.len() < MAX_PG_STDERR_BYTES {
                        if !retained_other.is_empty() {
                            retained_other.push('\n');
                        }
                        let avail = MAX_PG_STDERR_BYTES.saturating_sub(retained_other.len());
                        retained_other.push_str(&truncate_stderr(trimmed, avail));
                    } else {
                        other_truncated = true;
                    }
                }
            }
        };

        if let Some(mut reader) = stderr_pipe {
            let mut chunk = [0u8; 8192];
            while let Ok(n) = reader.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let mut slice = &chunk[..n];
                while let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                    let part = &slice[..pos];
                    if !line_overflow && line_buf.len() + part.len() <= MAX_LINE_BYTES {
                        line_buf.extend_from_slice(part);
                    } else {
                        line_overflow = true;
                    }
                    process_line(&line_buf, line_overflow);
                    line_buf.clear();
                    line_overflow = false;
                    slice = &slice[pos + 1..];
                }
                if !slice.is_empty() {
                    if !line_overflow && line_buf.len() + slice.len() <= MAX_LINE_BYTES {
                        line_buf.extend_from_slice(slice);
                    } else {
                        line_overflow = true;
                    }
                }
            }
            if !line_buf.is_empty() || line_overflow {
                process_line(&line_buf, line_overflow);
            }
        }
        let ignorable = allow_tar_fallback
            && saw_tar_on_disk
            && if saw_explicit_error_or_fatal {
                !saw_non_tar_explicit
            } else {
                !saw_non_tar_any
            };
        let err_text = if !retained_other.is_empty() {
            if other_truncated {
                format!("{retained_other}...[truncated]")
            } else {
                retained_other
            }
        } else if sample_truncated {
            format!("{retained_sample}...[truncated]")
        } else {
            retained_sample
        };
        (ignorable, err_text)
    });

    let status = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait())
        .await
        .map_err(|_| {
            scan_task.abort();
            PgError::Timeout {
                tool: "pg_verifybackup".to_string(),
                timeout_secs,
            }
        })?
        .map_err(PgError::Io)?;
    let (ignorable, stderr) = scan_task.await.unwrap_or((false, String::new()));
    if !status.success() {
        if ignorable {
            warn!(
                output = %output_dir.display(),
                pg_major = ?pg_major,
                stderr = %truncate_stderr(&stderr, 512),
                "pg_verifybackup verified backup_manifest but does not support tar archives on this PostgreSQL version"
            );
            return Ok(());
        }
        return Err(PgError::CommandFailed {
            tool: "pg_verifybackup".to_string(),
            code: status.code(),
            stderr,
        });
    }
    Ok(())
}

/// Returns true ONLY for the real PostgreSQL 13-17 `pg_verifybackup` failure mode where tar-format
/// base backup archives (`base.tar`, `pg_wal.tar`, etc.) are reported as present on disk but not in
/// `backup_manifest`, alongside manifest entries residing inside those archives. PostgreSQL 18+
/// supports tar verification natively, so all errors fail (#22).
#[cfg_attr(not(test), allow(dead_code))]
fn should_ignore_pg_verifybackup_tar_error(stderr: &str, pg_major: Option<u32>) -> bool {
    if pg_major.is_some_and(|v| v >= 18) {
        return false;
    }
    let error_lines: Vec<String> = {
        let all: Vec<String> = stderr
            .lines()
            .map(|l| l.trim().to_ascii_lowercase())
            .filter(|l| !l.is_empty())
            .collect();
        let explicit: Vec<String> = all
            .iter()
            .filter(|l| l.contains("error:") || l.contains("fatal:"))
            .cloned()
            .collect();
        if explicit.is_empty() { all } else { explicit }
    };
    if error_lines.is_empty() {
        return false;
    }
    let mut saw_tar_on_disk = false;
    for line in &error_lines {
        match classify_pg_verifybackup_line(line) {
            PgVerifyLineClass::TarOnDisk => saw_tar_on_disk = true,
            PgVerifyLineClass::InManifestNotOnDisk => {}
            PgVerifyLineClass::Other => return false,
        }
    }
    saw_tar_on_disk
}

fn is_missing_drop_force_syntax_error(err: &PgError) -> bool {
    let PgError::CommandFailed { stderr, .. } = err else {
        return false;
    };
    let lower = stderr.to_ascii_lowercase();
    (lower.contains("42601") && (lower.contains("with") || lower.contains("force")))
        || (lower.contains("syntax error") && (lower.contains("with") || lower.contains("force")))
        || (lower.contains("force")
            && (lower.contains("unrecognized")
                || lower.contains("not supported")
                || lower.contains("invalid")))
}

/// Comment marker stamped onto temporary DB2WORM PostgreSQL restore-test databases so DB2WORM
/// never drops a foreign `<db>_RestoreTest` database.
pub const PG_RESTORE_TEST_COMMENT_MARKER: &str = "DB2WORM_MANAGED_RESTORE_TEST";

/// Comment marker stamped onto a live PostgreSQL Hotspare database immediately BEFORE renaming it
/// to `<target>_db2worm_old`. Because PostgreSQL tracks database comments by OID (`pg_shdescription`),
/// the displaced snapshot inherits this marker atomically across `ALTER DATABASE RENAME`, allowing
/// crash recovery on the next run to restore `<target>_db2worm_old` back to `<target>` if a crash
/// occurred between the two rename statements.
pub const PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER: &str = "DB2WORM_MANAGED_HOTSPARE_OLD";

/// Ownership status of a candidate PostgreSQL verification database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgTargetDbOwnership {
    NotFound,
    ManagedRestoreTest,
    Foreign,
}

/// Ownership state of a PostgreSQL database slot inspected during crash-recoverable Hotspare cutover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgHotspareSlotState {
    NotFound,
    ManagedStage,
    ManagedSwapOld,
    OtherExisting,
}

/// Recovery and cleanup actions required before creating a fresh PostgreSQL Hotspare staging DB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PgHotsparePreSwapPlan {
    /// A previous swap crashed after `RENAME target -> old` and before `RENAME stage -> target`:
    /// immediately rename `old_db` back to `target_db` so live availability is restored first.
    pub recover_old_to_target: bool,
    /// Safely drop a leftover DB2WORM-managed `old_db` after a completed swap.
    pub drop_old_db: bool,
    /// Safely drop a leftover DB2WORM-managed `stage_db` from an interrupted staging run.
    pub drop_stage_db: bool,
}

/// Parses `psql -t -A` output from `query_postgres_db_ownership` (`""` -> `NotFound`,
/// `PG_RESTORE_TEST_COMMENT_MARKER` -> `ManagedRestoreTest`, anything else -> `Foreign`).
#[must_use]
pub fn parse_pg_target_db_ownership(stdout: &str) -> PgTargetDbOwnership {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        PgTargetDbOwnership::NotFound
    } else if trimmed == PG_RESTORE_TEST_COMMENT_MARKER {
        PgTargetDbOwnership::ManagedRestoreTest
    } else {
        PgTargetDbOwnership::Foreign
    }
}

/// Parses `psql -t -A` output for Hotspare swap slots, distinguishing staging DBs, displaced
/// mid-swap live DBs (`PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER`), and foreign databases.
#[must_use]
pub fn parse_pg_hotspare_slot_state(stdout: &str) -> PgHotspareSlotState {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        PgHotspareSlotState::NotFound
    } else if trimmed == PG_RESTORE_TEST_COMMENT_MARKER
        || parse_mark_behind(trimmed, PG_RESTORE_TEST_COMMENT_MARKER).is_some()
    {
        PgHotspareSlotState::ManagedStage
    } else if trimmed == PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER
        || parse_mark_behind(trimmed, PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER).is_some()
    {
        PgHotspareSlotState::ManagedSwapOld
    } else {
        PgHotspareSlotState::OtherExisting
    }
}

/// Computes the fail-closed pre-swap recovery/cleanup plan for a PostgreSQL Hotspare sync.
/// Refuses to touch any foreign `stage_db` or `old_db` lacking DB2WORM's ownership comments.
pub fn plan_pg_hotspare_pre_swap(
    target: PgHotspareSlotState,
    stage: PgHotspareSlotState,
    old: PgHotspareSlotState,
    stage_db: &str,
    old_db: &str,
) -> Result<PgHotsparePreSwapPlan, PgError> {
    let drop_stage_db = match stage {
        PgHotspareSlotState::NotFound => false,
        PgHotspareSlotState::ManagedStage => true,
        PgHotspareSlotState::ManagedSwapOld | PgHotspareSlotState::OtherExisting => {
            return Err(PgError::InvalidConfig(format!(
                "Refusing PostgreSQL atomic staging swap: database '{stage_db}' already exists without DB2WORM staging ownership marker"
            )));
        }
    };
    let (recover_old_to_target, drop_old_db) = match old {
        PgHotspareSlotState::NotFound => (false, false),
        PgHotspareSlotState::ManagedSwapOld => {
            if target == PgHotspareSlotState::NotFound {
                (true, false)
            } else {
                (false, true)
            }
        }
        PgHotspareSlotState::ManagedStage => (false, true),
        PgHotspareSlotState::OtherExisting => {
            return Err(PgError::InvalidConfig(format!(
                "Refusing PostgreSQL atomic staging swap: database '{old_db}' already exists without DB2WORM ownership marker"
            )));
        }
    };
    Ok(PgHotsparePreSwapPlan {
        recover_old_to_target,
        drop_old_db,
        drop_stage_db,
    })
}

async fn query_postgres_db_comment_raw(cfg: &PgConfig, target_db: &str) -> Result<String, PgError> {
    cfg.validate()?;
    validate_pg_database_name(target_db)?;
    let escaped_lit = target_db.replace('\'', "''");
    let sql = format!(
        "SELECT COALESCE(NULLIF(shobj_description(oid, 'pg_database'), ''), 'FOREIGN') \
         FROM pg_database WHERE datname = '{escaped_lit}';"
    );
    let args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        "postgres".to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "-t".to_string(),
        "-A".to_string(),
        "-c".to_string(),
        sql,
    ];
    run_pg_command_capture(cfg, "psql", &args).await
}

/// Queries whether `target_db` exists on PostgreSQL and whether its database comment carries
/// DB2WORM's `DB2WORM_MANAGED_RESTORE_TEST` ownership marker.
pub async fn query_postgres_db_ownership(
    cfg: &PgConfig,
    target_db: &str,
) -> Result<PgTargetDbOwnership, PgError> {
    let stdout = query_postgres_db_comment_raw(cfg, target_db).await?;
    Ok(parse_pg_target_db_ownership(&stdout))
}

/// Prefix of the comment on a hotspare that DB2WORM keeps in sync. A [`PgWriteMark`] taken right
/// after the last sync follows it.
pub const PG_HOTSPARE_LIVE_COMMENT_MARKER: &str = "DB2WORM_MANAGED_HOTSPARE";

/// State of a hotspare target database before the next sync replaces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgHotspareStatus {
    NotFound,
    /// Created by DB2WORM. `written` means rows changed since the last sync, or that it cannot be
    /// ruled out because the server lost its statistics.
    Managed {
        written: bool,
    },
    Foreign,
}

/// Row-change counter of a database and the state it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgWriteMark {
    pub writes: u64,
    /// Reset times of the statistics and a fingerprint of the schema. Only compared as a whole.
    pub state: String,
}

impl PgWriteMark {
    /// Reads `writes=<count> stats=<state>`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (writes, state) = text.trim().strip_prefix("writes=")?.split_once(" stats=")?;
        Some(Self {
            writes: writes.parse().ok()?,
            state: state.to_string(),
        })
    }
}

impl std::fmt::Display for PgWriteMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "writes={} stats={}", self.writes, self.state)
    }
}

fn parse_mark_behind(comment: &str, marker: &str) -> Option<PgWriteMark> {
    PgWriteMark::parse(comment.trim().strip_prefix(marker)?.strip_prefix(' ')?)
}

/// Returns the write mark from the comment of a DB2WORM hotspare, also of one in the middle of a swap.
#[must_use]
pub fn parse_pg_hotspare_write_mark(comment: &str) -> Option<PgWriteMark> {
    [
        PG_HOTSPARE_LIVE_COMMENT_MARKER,
        PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER,
        PG_RESTORE_TEST_COMMENT_MARKER,
    ]
    .iter()
    .find_map(|marker| parse_mark_behind(comment, marker))
}

fn live_hotspare_comment(mark: &PgWriteMark) -> String {
    format!("{PG_HOTSPARE_LIVE_COMMENT_MARKER} {mark}")
}

/// Reads a [`PgWriteMark`]. Autovacuum, analyze and temporary tables do not change it.
///
/// - `writes`: rows changed in permanent tables and in the system catalogs of this database, except the
///   catalogs that temporary tables or analyze also write to.
/// - `stats`: a crash resets the server-wide time, `pg_stat_reset()` the time of the database.
/// - `schema`: row versions of permanent objects in the catalogs that `writes` leaves out, and the
///   settings, owner and GRANTs of the database. A TRUNCATE writes a new `pg_class` row version. Also
///   the current value of each sequence, because `nextval()` changes neither catalog nor row counters.
const PG_WRITE_MARK_SQL: &str = "\
WITH kept AS (SELECT oid, xmin FROM pg_class WHERE oid >= 16384 AND relpersistence <> 't'),
versions AS (
  SELECT concat('c', oid, ':', xmin) AS v FROM kept
  UNION ALL SELECT concat('a', attrelid, '.', attnum, ':', a.xmin)
    FROM pg_attribute a JOIN kept ON kept.oid = attrelid
  UNION ALL SELECT concat('d', d.oid, ':', d.xmin) FROM pg_attrdef d JOIN kept ON kept.oid = adrelid
  UNION ALL SELECT concat('i', indexrelid, ':', i.xmin)
    FROM pg_index i JOIN kept ON kept.oid = indexrelid
  UNION ALL SELECT concat('s', seqrelid, ':', s.xmin, ':',
    CASE WHEN has_sequence_privilege(seqrelid, 'SELECT') THEN query_to_xml(
      format('SELECT last_value, is_called FROM %s', seqrelid::regclass), true, true, '')::text END)
    FROM pg_sequence s JOIN kept ON kept.oid = seqrelid
  UNION ALL SELECT concat('k', oid, ':', xmin) FROM pg_constraint WHERE oid >= 16384
    AND (conrelid = 0 OR conrelid IN (SELECT oid FROM kept))
  UNION ALL SELECT concat('t', oid, ':', xmin) FROM pg_type WHERE oid >= 16384
    AND typnamespace IN (SELECT oid FROM pg_namespace WHERE nspname !~ '^pg_temp_')
  UNION ALL SELECT concat('n', oid, ':', xmin) FROM pg_namespace
    WHERE nspname !~ '^pg_(toast_)?temp_'
  UNION ALL SELECT concat('o', setrole, ':', setconfig) FROM pg_db_role_setting
    WHERE setdatabase = (SELECT oid FROM pg_database WHERE datname = current_database())
  UNION ALL SELECT concat('b', datdba, ':', datacl) FROM pg_database
    WHERE datname = current_database()
)
SELECT CASE WHEN current_setting('track_counts')::boolean THEN concat(
  'writes=', (SELECT COALESCE(sum(n_tup_ins + n_tup_upd + n_tup_del), 0)::bigint
    FROM pg_stat_all_tables WHERE relid IN (SELECT oid FROM kept)
    OR relid IN (SELECT oid FROM pg_class WHERE relnamespace = 'pg_catalog'::regnamespace
      AND NOT relisshared AND relname NOT IN ('pg_class', 'pg_attribute', 'pg_attrdef', 'pg_index',
      'pg_sequence', 'pg_constraint', 'pg_type', 'pg_namespace', 'pg_depend', 'pg_inherits',
      'pg_statistic', 'pg_statistic_ext_data'))),
  ' stats=', COALESCE((SELECT extract(epoch FROM stats_reset)::text FROM pg_stat_bgwriter), '-'),
  '/', COALESCE((SELECT extract(epoch FROM stats_reset)::text FROM pg_stat_database
    WHERE datname = current_database()), '-'),
  ' schema=', (SELECT md5(string_agg(v, ',' ORDER BY v)) FROM versions)
) ELSE 'track_counts=off' END;";

async fn query_pg_write_mark(cfg: &PgConfig, target_db: &str) -> Result<PgWriteMark, PgError> {
    cfg.validate()?;
    validate_pg_database_name(target_db)?;
    let args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        target_db.to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "-t".to_string(),
        "-A".to_string(),
        "-c".to_string(),
        PG_WRITE_MARK_SQL.to_string(),
    ];
    let stdout = run_pg_command_capture(cfg, "psql", &args).await?;
    if stdout.trim() == "track_counts=off" {
        return Err(PgError::InvalidConfig(
            "The PostgreSQL target server has track_counts = off, so writes to a hotspare cannot be detected. Next step: set track_counts = on (the default) on the target server and sync again."
                .to_string(),
        ));
    }
    PgWriteMark::parse(&stdout).ok_or_else(|| {
        PgError::InvalidConfig(format!(
            "Unexpected write counter '{}' for database '{target_db}'",
            stdout.trim()
        ))
    })
}

/// Queries whether `target_db` exists, was created by DB2WORM and was written to since the last sync.
pub async fn query_postgres_hotspare(
    cfg: &PgConfig,
    target_db: &str,
) -> Result<PgHotspareStatus, PgError> {
    let comment = query_postgres_db_comment_raw(cfg, target_db).await?;
    if let Some(synced) = parse_pg_hotspare_write_mark(&comment) {
        // Another epoch lost earlier writes, so only an equal mark proves an untouched mirror.
        let written = query_pg_write_mark(cfg, target_db).await? != synced;
        return Ok(PgHotspareStatus::Managed { written });
    }
    Ok(
        if parse_pg_hotspare_slot_state(&comment) == PgHotspareSlotState::NotFound {
            PgHotspareStatus::NotFound
        } else {
            PgHotspareStatus::Foreign
        },
    )
}

/// Reads the write mark once finished sessions have reported their statistics (a short delay).
async fn query_settled_pg_write_mark(cfg: &PgConfig, db: &str) -> Result<PgWriteMark, PgError> {
    let mut mark = query_pg_write_mark(cfg, db).await?;
    for _ in 0..10 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let now = query_pg_write_mark(cfg, db).await?;
        if now == mark {
            break;
        }
        mark = now;
    }
    Ok(mark)
}

/// Removes the hotspare mark of a promoted database. Other comments stay untouched.
pub async fn release_postgres_hotspare(cfg: &PgConfig, target_db: &str) -> Result<(), PgError> {
    let comment = query_postgres_db_comment_raw(cfg, target_db).await?;
    if parse_pg_hotspare_write_mark(&comment).is_none() {
        return Ok(());
    }
    set_pg_database_comment(cfg, target_db, None).await
}

async fn set_pg_database_comment(
    cfg: &PgConfig,
    target_db: &str,
    comment: Option<&str>,
) -> Result<(), PgError> {
    let ident = target_db.replace('"', "\"\"");
    let value = comment.map_or_else(
        || "NULL".to_string(),
        |c| format!("'{}'", c.replace('\'', "''")),
    );
    run_psql_admin_sql(cfg, &format!("COMMENT ON DATABASE \"{ident}\" IS {value};")).await
}

async fn query_postgres_hotspare_slot_state(
    cfg: &PgConfig,
    target_db: &str,
) -> Result<PgHotspareSlotState, PgError> {
    let stdout = query_postgres_db_comment_raw(cfg, target_db).await?;
    Ok(parse_pg_hotspare_slot_state(&stdout))
}

async fn run_psql_admin_sql(cfg: &PgConfig, sql: &str) -> Result<(), PgError> {
    let args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        "postgres".to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "-v".to_string(),
        "VERBOSITY=verbose".to_string(),
        "-c".to_string(),
        sql.to_string(),
    ];
    run_pg_command(cfg, "psql", &args, true).await
}

async fn terminate_pg_database_sessions(cfg: &PgConfig, db_name: &str) {
    let escaped_lit = db_name.replace('\'', "''");
    let _ = run_psql_admin_sql(
        cfg,
        &format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = '{escaped_lit}' AND pid <> pg_backend_pid();"
        ),
    )
    .await;
}

/// Verifies a restored PostgreSQL database via `SELECT count(*) FROM pg_class` and, when the
/// optional `amcheck` extension is installed and executable by the connected role, runs
/// `bt_index_check` on every valid user B-tree index.
async fn verify_restored_postgres_database(
    cfg: &PgConfig,
    db_name: &str,
) -> Result<&'static str, PgError> {
    let check_args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        db_name.to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "-t".to_string(),
        "-A".to_string(),
        "-c".to_string(),
        "SELECT count(*) FROM pg_class;".to_string(),
    ];
    run_pg_command(cfg, "psql", &check_args, true).await?;

    // Optional best-effort `amcheck` B-tree verification when the extension is present in the restored DB.
    let ext_args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        db_name.to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "-t".to_string(),
        "-A".to_string(),
        "-c".to_string(),
        "SELECT n.nspname FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace WHERE e.extname = 'amcheck' LIMIT 1;".to_string(),
    ];
    let amcheck_schema = run_pg_command_capture(cfg, "psql", &ext_args)
        .await
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(schema) = amcheck_schema {
        let q_schema = format!("\"{}\"", schema.replace('"', "\"\""));
        let amcheck_sql = format!(
            "SELECT count(*) FROM (\
             SELECT {q_schema}.bt_index_check(c.oid) \
             FROM pg_class c \
             JOIN pg_index i ON i.indexrelid = c.oid \
             JOIN pg_class h ON h.oid = i.indrelid \
             JOIN pg_am a ON a.oid = c.relam \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE a.amname = 'btree' AND i.indisvalid AND i.indisready \
             AND c.relkind = 'i' AND c.relpersistence <> 't' AND h.relispopulated \
             AND n.nspname NOT IN ('pg_catalog','information_schema')\
             ) t;"
        );
        let amcheck_args = vec![
            "--host".to_string(),
            cfg.host.clone(),
            "--port".to_string(),
            cfg.port.to_string(),
            "--username".to_string(),
            cfg.username.clone(),
            "--no-password".to_string(),
            "--dbname".to_string(),
            db_name.to_string(),
            "-v".to_string(),
            "ON_ERROR_STOP=1".to_string(),
            "-v".to_string(),
            "VERBOSITY=verbose".to_string(),
            "-t".to_string(),
            "-A".to_string(),
            "-c".to_string(),
            amcheck_sql,
        ];
        match run_pg_command(cfg, "psql", &amcheck_args, true).await {
            Ok(()) => return Ok("pg_class + amcheck bt_index_check verified"),
            Err(PgError::CommandFailed { ref stderr, .. })
                if stderr.contains("42501")
                    || stderr.to_ascii_lowercase().contains("permission denied")
                    || stderr.to_ascii_lowercase().contains("must be superuser") =>
            {
                warn!(
                    db = db_name,
                    "PostgreSQL amcheck extension is installed but role lacks bt_index_check execute privilege; continuing with pg_class verification"
                );
                return Ok("pg_class verified (amcheck skipped: insufficient privilege)");
            }
            Err(PgError::CommandFailed { stderr, .. }) if reports_corruption(&stderr) => {
                return Err(PgError::Corrupted(stderr));
            }
            Err(err) => return Err(err),
        }
    }
    Ok("pg_class integrity check passed")
}

/// SQLSTATE class `XX`: `data_corrupted` or `index_corrupted`, as printed with verbose messages.
fn reports_corruption(stderr: &str) -> bool {
    stderr.contains("XX001") || stderr.contains("XX002")
}

/// Creates the staging database and marks it as owned by DB2WORM, so an interrupted run can be
/// cleaned up safely.
async fn create_marked_stage_database(
    cfg: &PgConfig,
    stage_db: &str,
    quoted_stage: &str,
    definition: &PgDumpDatabaseDefinition,
) -> Result<bool, PgError> {
    let locale_kept = create_database_for_restore(cfg, quoted_stage, definition).await?;
    if let Err(err) = run_psql_admin_sql(
        cfg,
        &format!("COMMENT ON DATABASE {quoted_stage} IS '{PG_RESTORE_TEST_COMMENT_MARKER}';"),
    )
    .await
    {
        let _ = drop_database_force(cfg, stage_db, quoted_stage).await;
        return Err(err);
    }
    Ok(locale_kept)
}

/// Purpose of a PostgreSQL restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgRestorePurpose {
    /// Restore, verify and drop the database again.
    Test,
    /// Restore a database for production use (disaster restore).
    Live,
    /// Refresh a hotspare. It gets a [`PgWriteMark`], and a changed mirror is not replaced.
    Hotspare,
}

/// Restores a PostgreSQL Custom-format dump live into `target_db`, runs catalog (`pg_class`) +
/// optional `amcheck` verification, and either:
/// - for [`PgRestorePurpose::Test`]: restores into `target_db`, stamps
///   `DB2WORM_MANAGED_RESTORE_TEST`, verifies, and drops `target_db`;
/// - otherwise (Hotspare Mirror / Disaster Restore): restores and verifies into an isolated
///   `<target>_db2worm_stage` database first, then performs an atomic `ALTER DATABASE RENAME` swap so an existing live Hotspare stays 100% online if `pg_restore` or verification fails!
///
/// NEVER drops a pre-existing database when `overwrite_existing = false` (#114).
pub async fn restore_database_and_verify(
    cfg: &PgConfig,
    target_db: &str,
    dump_file: &Path,
    overwrite_existing: bool,
    purpose: PgRestorePurpose,
) -> Result<String, PgError> {
    cfg.validate()?;
    validate_pg_database_name(target_db)?;
    let quoted_target = format!("\"{}\"", target_db.replace('"', "\"\""));

    if purpose == PgRestorePurpose::Test {
        if overwrite_existing {
            drop_database_force(cfg, target_db, &quoted_target).await?;
        }
        let definition = read_pg_dump_database_definition(cfg, dump_file).await;
        create_database_for_restore(cfg, &quoted_target, &definition).await?;
        // Stamp ownership comment best-effort right after creation so crash recovery knows DB2WORM owns it.
        let _ = run_psql_admin_sql(
            cfg,
            &format!("COMMENT ON DATABASE {quoted_target} IS '{PG_RESTORE_TEST_COMMENT_MARKER}';"),
        )
        .await;

        let restore_args = build_pg_restore_live_args(cfg, target_db, dump_file, PgOwnership::Skip);
        let restore_res = run_pg_command(cfg, "pg_restore", &restore_args, true).await;
        let verify_res = if restore_res.is_ok() {
            verify_restored_postgres_database(cfg, target_db).await
        } else {
            Ok("")
        };
        let drop_res = drop_database_force(cfg, target_db, &quoted_target).await;

        restore_res?;
        let verify_note = verify_res?;
        drop_res?;
        return Ok(format!(
            "pg_restore --exit-on-error + {verify_note} on '{target_db}'"
        ));
    }

    if purpose == PgRestorePurpose::Hotspare {
        // Fails within a second instead of after the restore when writes cannot be tracked.
        query_pg_write_mark(cfg, "postgres").await?;
    }

    // Atomic Staging-DB Swap path: live `target_db` is never dropped
    // until the replacement dump has been 100% restored and verified inside `stage_db`!
    let stage_db = build_pg_staging_db_name(target_db, "_db2worm_stage");
    let old_db = build_pg_staging_db_name(target_db, "_db2worm_old");
    let quoted_stage = format!("\"{}\"", stage_db.replace('"', "\"\""));
    let quoted_old = format!("\"{}\"", old_db.replace('"', "\"\""));

    let initial_target_state = query_postgres_hotspare_slot_state(cfg, target_db).await?;
    let stage_state = query_postgres_hotspare_slot_state(cfg, &stage_db).await?;
    let old_comment = query_postgres_db_comment_raw(cfg, &old_db).await?;
    let old_state = parse_pg_hotspare_slot_state(&old_comment);
    let pre_swap = plan_pg_hotspare_pre_swap(
        initial_target_state,
        stage_state,
        old_state,
        &stage_db,
        &old_db,
    )?;

    if pre_swap.recover_old_to_target {
        terminate_pg_database_sessions(cfg, &old_db).await;
        run_psql_admin_sql(
            cfg,
            &format!("ALTER DATABASE {quoted_old} RENAME TO {quoted_target};"),
        )
        .await?;
        // The mark also reveals writes from before the interruption.
        let mark = parse_pg_hotspare_write_mark(&old_comment);
        set_pg_database_comment(
            cfg,
            target_db,
            mark.as_ref().map(live_hotspare_comment).as_deref(),
        )
        .await?;
        warn!(
            target_db = %target_db,
            old_db = %old_db,
            "Recovered interrupted PostgreSQL Hotspare swap by renaming preserved snapshot back to live target"
        );
    }

    if !overwrite_existing
        && (initial_target_state != PgHotspareSlotState::NotFound || pre_swap.recover_old_to_target)
    {
        return Err(PgError::InvalidConfig(format!(
            "Target PostgreSQL database '{target_db}' already exists and overwrite_existing = false"
        )));
    }

    if pre_swap.drop_stage_db {
        drop_database_force(cfg, &stage_db, &quoted_stage).await?;
    }
    if pre_swap.drop_old_db {
        drop_database_force(cfg, &old_db, &quoted_old).await?;
    }

    let definition = read_pg_dump_database_definition(cfg, dump_file).await;
    create_marked_stage_database(cfg, &stage_db, &quoted_stage, &definition).await?;

    // Dry-run the schema with owners and GRANTs first: it fails within seconds when a role is
    // missing, instead of after hours of loading data.
    let mut probe_args = build_pg_restore_live_args(cfg, &stage_db, dump_file, PgOwnership::Keep);
    probe_args.insert(0, "--schema-only".to_string());
    let probe_res = run_pg_command(cfg, "pg_restore", &probe_args, true).await;
    drop_database_force(cfg, &stage_db, &quoted_stage).await?;
    let warn_skipped_ownership = |err: &PgError| {
        warn!(
            target_db = %target_db,
            error = %err,
            "Restoring without owners and GRANTs because the target server lacks a role or privilege. Next step: create the roles (see the globals.sql of the backup) and sync again, or grant access manually"
        );
    };
    let mut ownership = match probe_res {
        Ok(()) => PgOwnership::Keep,
        Err(err) if is_pg_role_error(&err) => {
            warn_skipped_ownership(&err);
            PgOwnership::Skip
        }
        Err(err) => return Err(err),
    };
    let locale_kept = loop {
        let locale_kept =
            create_marked_stage_database(cfg, &stage_db, &quoted_stage, &definition).await?;
        let restore_args = build_pg_restore_live_args(cfg, &stage_db, dump_file, ownership);
        let Err(err) = run_pg_command(cfg, "pg_restore", &restore_args, true).await else {
            break locale_kept;
        };
        let drop_res = drop_database_force(cfg, &stage_db, &quoted_stage).await;
        // Owners and GRANTs of large objects are data entries, so the schema probe misses them.
        if ownership == PgOwnership::Skip || !is_pg_role_error(&err) {
            return Err(err);
        }
        drop_res?;
        warn_skipped_ownership(&err);
        ownership = PgOwnership::Skip;
    };
    if ownership == PgOwnership::Keep
        && let Some(owner) = &definition.owner
        && let Err(err) = run_psql_admin_sql(
            cfg,
            &format!("ALTER DATABASE {quoted_stage} OWNER TO {owner};"),
        )
        .await
    {
        warn!(target_db = %target_db, error = %err, "Could not restore the database owner");
    }

    let verify_note = match verify_restored_postgres_database(cfg, &stage_db).await {
        Ok(note) => note,
        Err(err) => {
            let _ = drop_database_force(cfg, &stage_db, &quoted_stage).await;
            return Err(err);
        }
    };

    // Crash-recoverable cutover: stamp `PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER` onto `target_db`
    // BEFORE renaming `target -> old` so `old_db` atomically inherits the recovery marker the
    // instant the rename commits (zero unmarked race window if the daemon crashes mid-swap).
    terminate_pg_database_sessions(cfg, &stage_db).await;
    let mut staged_mark = None;
    if purpose == PgRestorePurpose::Hotspare {
        // Marked before it goes live, so a hotspare never lacks its write protection.
        let marked = match query_settled_pg_write_mark(cfg, &stage_db).await {
            Ok(mark) => {
                staged_mark = Some(mark.clone());
                let staged = format!("{PG_RESTORE_TEST_COMMENT_MARKER} {mark}");
                set_pg_database_comment(cfg, &stage_db, Some(&staged)).await
            }
            Err(err) => Err(err),
        };
        if let Err(err) = marked {
            let _ = drop_database_force(cfg, &stage_db, &quoted_stage).await;
            return Err(err);
        }
    }
    let current_comment = query_postgres_db_comment_raw(cfg, target_db).await?;
    // Keeps the hotspare mark when the swap fails and the previous database stays live.
    let kept_mark = parse_pg_hotspare_write_mark(&current_comment);
    let kept_comment = kept_mark.as_ref().map(live_hotspare_comment);
    if parse_pg_hotspare_slot_state(&current_comment) != PgHotspareSlotState::NotFound {
        if !overwrite_existing {
            let _ = drop_database_force(cfg, &stage_db, &quoted_stage).await;
            return Err(PgError::InvalidConfig(format!(
                "Target PostgreSQL database '{target_db}' appeared before swap while overwrite_existing = false"
            )));
        }
        let old_marker = kept_mark.as_ref().map_or_else(
            || PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER.to_string(),
            |mark| format!("{PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER} {mark}"),
        );
        if let Err(err) = set_pg_database_comment(cfg, target_db, Some(&old_marker)).await {
            let _ = drop_database_force(cfg, &stage_db, &quoted_stage).await;
            return Err(err);
        }
        terminate_pg_database_sessions(cfg, target_db).await;
        if let Err(err) = run_psql_admin_sql(
            cfg,
            &format!("ALTER DATABASE {quoted_target} RENAME TO {quoted_old};"),
        )
        .await
        {
            let _ = set_pg_database_comment(cfg, target_db, kept_comment.as_deref()).await;
            let _ = drop_database_force(cfg, &stage_db, &quoted_stage).await;
            return Err(err);
        }
        // Applications cannot reach the renamed database, so this check cannot miss a write.
        let unchanged = match &kept_mark {
            Some(mark) if purpose == PgRestorePurpose::Hotspare => {
                query_settled_pg_write_mark(cfg, &old_db)
                    .await
                    .and_then(|now| {
                        if now == *mark {
                            return Ok(());
                        }
                        Err(PgError::InvalidConfig(format!(
                            "Hotspare database '{target_db}' was changed while the sync was running, so an application may be using it; it was not replaced. Next step: after a failover, press Emergency Failover for this task. If the changes are not needed, drop the database and the next sync rebuilds it."
                        )))
                    })
            }
            _ => Ok(()),
        };
        let swapped = match unchanged {
            Ok(()) => {
                run_psql_admin_sql(
                    cfg,
                    &format!("ALTER DATABASE {quoted_stage} RENAME TO {quoted_target};"),
                )
                .await
            }
            Err(err) => Err(err),
        };
        if let Err(err) = swapped {
            // Roll back previous live database immediately so Hotspare remains online!
            let _ = run_psql_admin_sql(
                cfg,
                &format!("ALTER DATABASE {quoted_old} RENAME TO {quoted_target};"),
            )
            .await;
            let _ = set_pg_database_comment(cfg, target_db, kept_comment.as_deref()).await;
            let _ = drop_database_force(cfg, &stage_db, &quoted_stage).await;
            return Err(err);
        }
        if let Err(err) = drop_database_force(cfg, &old_db, &quoted_old).await {
            warn!(
                old_db = %old_db,
                error = %err,
                "Live PostgreSQL atomic swap succeeded, but dropping previous snapshot failed (will be cleaned up on next sync)"
            );
        }
    } else {
        if let Err(err) = run_psql_admin_sql(
            cfg,
            &format!("ALTER DATABASE {quoted_stage} RENAME TO {quoted_target};"),
        )
        .await
        {
            let _ = drop_database_force(cfg, &stage_db, &quoted_stage).await;
            return Err(err);
        }
    }
    // Replace the staging marker of the new live database. The mark works behind either marker.
    let live_comment = staged_mark.as_ref().map(live_hotspare_comment);
    if let Err(err) = set_pg_database_comment(cfg, target_db, live_comment.as_deref()).await {
        warn!(target_db = %target_db, error = %err, "Could not replace the staging marker of the restored database");
    }

    let ownership_note = match ownership {
        PgOwnership::Keep => "",
        PgOwnership::Skip => {
            " (WARNING: owners and GRANTs not restored, roles are missing on the target server)"
        }
    };
    let locale_note = if locale_kept {
        ""
    } else {
        " (WARNING: source encoding/locale not available, target defaults used)"
    };
    Ok(format!(
        "pg_restore --exit-on-error + atomic staging swap + {verify_note} on '{target_db}'{ownership_note}{locale_note}"
    ))
}

/// Queries the connected PostgreSQL cluster's `wal_segment_size` in bytes from `pg_settings`
/// (supports non-default 1 MiB..=1 GiB clusters such as 64 MiB WAL segments).
pub async fn query_postgres_wal_segment_size(cfg: &PgConfig) -> Result<u64, PgError> {
    cfg.validate()?;
    let args = vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--dbname".to_string(),
        "postgres".to_string(),
        "-v".to_string(),
        "ON_ERROR_STOP=1".to_string(),
        "-t".to_string(),
        "-A".to_string(),
        "-c".to_string(),
        "SELECT setting::bigint FROM pg_settings WHERE name = 'wal_segment_size';".to_string(),
    ];
    let stdout = run_pg_command_capture(cfg, "psql", &args).await?;
    parse_pg_wal_segment_size_bytes(&stdout).ok_or_else(|| {
        PgError::InvalidConfig(format!(
            "unexpected PostgreSQL wal_segment_size value '{}'",
            stdout.trim()
        ))
    })
}

/// Reads the trailing 64 KiB window of a PostgreSQL 13+ `backup_manifest` file in O(1) RAM and
/// extracts `(timeline_id, start_wal, stop_wal)` from its `"WAL-Ranges"` section.
pub async fn extract_pg_backup_manifest_wal_range_from_file(
    manifest_path: &Path,
    wal_segsize_bytes: u64,
) -> Result<(u32, String, String), PgError> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    const TAIL_WINDOW_BYTES: usize = 64 * 1024;

    let mut file = tokio::fs::File::open(manifest_path).await?;
    let file_len = file.metadata().await?.len();
    let read_len = (file_len as usize).min(TAIL_WINDOW_BYTES);
    let seek_pos = file_len.saturating_sub(read_len as u64);
    file.seek(std::io::SeekFrom::Start(seek_pos)).await?;
    let mut tail_buf = vec![0u8; read_len];
    file.read_exact(&mut tail_buf).await?;
    let tail_str = String::from_utf8_lossy(&tail_buf);
    parse_pg_backup_manifest_wal_range(&tail_str, wal_segsize_bytes)
}

/// Lists all installed Debian/Ubuntu (`/usr/lib/postgresql/<ver>/bin/<exe>`) and RHEL/PGDG
/// (`/usr/pgsql-<ver>/bin/<exe>`) tool binaries sorted descending by PostgreSQL major version.
#[cfg(unix)]
fn list_versioned_pg_tools(exe: &str) -> Vec<PathBuf> {
    let mut found: Vec<(u32, PathBuf)> = Vec::new();
    for root in [Path::new("/usr/lib/postgresql")] {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                if let Some(ver) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                {
                    let cand = entry.path().join("bin").join(exe);
                    if cand.is_file() {
                        found.push((ver, cand));
                    }
                }
            }
        }
    }
    for root in [Path::new("/usr")] {
        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                if let Some(ver) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.strip_prefix("pgsql-"))
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    let cand = entry.path().join("bin").join(exe);
                    if cand.is_file() {
                        found.push((ver, cand));
                    }
                }
            }
        }
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.0));
    found.into_iter().map(|(_, p)| p).collect()
}

/// Result of reading the commit records of one WAL segment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PgWalCommitScan {
    /// The whole segment was read. `false` when `pg_waldump` is missing, failed or timed out.
    pub inspected: bool,
    pub last_commit_utc: Option<DateTime<Utc>>,
}

async fn run_pg_waldump_once(bin: &Path, wal_path: &Path) -> PgWalCommitScan {
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    let mut cmd = Command::new(bin);
    cmd.args([
        "-r".to_string(),
        "Transaction".to_string(),
        wal_path.to_string_lossy().into_owned(),
    ])
    .env("LC_ALL", "C")
    .env("LC_MESSAGES", "C")
    .env("LANGUAGE", "C")
    .env("TZ", "UTC")
    .env_remove("PGPASSWORD")
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .kill_on_drop(true);

    let Ok(mut child) = cmd.spawn() else {
        return PgWalCommitScan::default();
    };
    let Some(stdout) = child.stdout.take() else {
        return PgWalCommitScan::default();
    };
    let scan_fut = async move {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut latest: Option<DateTime<Utc>> = None;
        while let Ok(n) = reader.read_line(&mut line).await {
            if n == 0 {
                break;
            }
            if let Some(ts) = parse_pg_waldump_last_commit_utc(&line) {
                latest = Some(match latest {
                    Some(prev) => prev.max(ts),
                    None => ts,
                });
            }
            line.clear();
        }
        PgWalCommitScan {
            inspected: child.wait().await.is_ok_and(|s| s.success()),
            last_commit_utc: latest,
        }
    };
    tokio::time::timeout(Duration::from_secs(15), scan_fut)
        .await
        .unwrap_or_default()
}

/// Best-effort extracts the latest verified transaction `COMMIT` UTC timestamp from a PostgreSQL
/// WAL segment using `pg_waldump -r Transaction` streamed line-by-line in O(1) RAM.
/// When `cfg.pg_bin_dir` is unset and the default `pg_waldump` exits non-zero (e.g. XLP_MAGIC
/// cross-major mismatch on a multi-version PostgreSQL host), probes installed versioned
/// `pg_waldump` binaries cleanly until one succeeds.
pub async fn extract_pg_wal_last_commit_utc(cfg: &PgConfig, wal_path: &Path) -> PgWalCommitScan {
    let primary = cfg.resolve_tool("pg_waldump");
    let scan = run_pg_waldump_once(&primary, wal_path).await;
    if scan.inspected || scan.last_commit_utc.is_some() {
        return scan;
    }
    #[cfg(unix)]
    if cfg.pg_bin_dir.is_none() {
        for cand in list_versioned_pg_tools("pg_waldump") {
            if cand == primary {
                continue;
            }
            let scan = run_pg_waldump_once(&cand, wal_path).await;
            if scan.inspected || scan.last_commit_utc.is_some() {
                return scan;
            }
        }
    }
    PgWalCommitScan::default()
}

/// Validates PostgreSQL `backup_manifest` header & trailing checksum by reading only the first
/// and last 4 KiB so clusters with hundreds of thousands of relations never load a 100+ MiB
/// manifest file into RAM.
async fn validate_pg_backup_manifest_head_tail(manifest_path: &Path) -> Result<(), PgError> {
    use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
    const WINDOW_BYTES: usize = 4096;

    let mut file = tokio::fs::File::open(manifest_path).await?;
    let file_len = file.metadata().await?.len();
    let head_len = (file_len as usize).min(WINDOW_BYTES);
    let mut head_buf = vec![0u8; head_len];
    file.read_exact(&mut head_buf).await?;

    let tail_buf = if file_len <= WINDOW_BYTES as u64 {
        head_buf.clone()
    } else {
        let seek_pos = file_len.saturating_sub(WINDOW_BYTES as u64);
        file.seek(std::io::SeekFrom::Start(seek_pos)).await?;
        let mut buf = vec![0u8; WINDOW_BYTES];
        file.read_exact(&mut buf).await?;
        buf
    };

    // Use lossy decoding so a multi-byte UTF-8 filename split across the 4 KiB window boundary
    // only replaces the 1–3 boundary bytes instead of discarding the whole ASCII manifest window.
    let head = String::from_utf8_lossy(&head_buf);
    let tail = String::from_utf8_lossy(&tail_buf);
    if !(head.trim_start().starts_with('{')
        && tail.trim_end().ends_with('}')
        && head.contains("\"PostgreSQL-Backup-Manifest-Version\"")
        && tail.contains("\"Manifest-Checksum\""))
    {
        return Err(PgError::CommandFailed {
            tool: "pg_verifybackup".to_string(),
            code: None,
            stderr: "backup_manifest is missing required PostgreSQL manifest structure/checksum"
                .to_string(),
        });
    }
    Ok(())
}

const MAX_PG_STDERR_BYTES: usize = 64 * 1024;

fn truncate_stderr(raw: &str, max_bytes: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &trimmed[..end])
}

async fn run_pg_command(
    cfg: &PgConfig,
    tool: &str,
    args: &[String],
    include_password: bool,
) -> Result<(), PgError> {
    let bin = cfg.resolve_tool(tool);
    run_pg_command_bin(cfg, &bin, tool, args, include_password).await
}

async fn run_pg_command_bin(
    cfg: &PgConfig,
    bin: &Path,
    tool: &str,
    args: &[String],
    include_password: bool,
) -> Result<(), PgError> {
    use tokio::io::AsyncReadExt as _;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env("PGSSLMODE", &cfg.ssl_mode)
        .env("LC_ALL", "C")
        .env("LC_MESSAGES", "C")
        .env("LANGUAGE", "C")
        .env_remove("PGPASSWORD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(ca) = &cfg.ca_cert_path {
        cmd.env("PGSSLROOTCERT", ca);
    }

    // Pass password ONLY via process environment for network commands (never on CLI arguments or offline verify, #54).
    if include_password
        && let Some(secret) = &cfg.password
        && !secret.is_empty()
    {
        cmd.env("PGPASSWORD", secret.expose());
    }

    let timeout_secs = cfg.command_timeout_secs.max(1);
    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PgError::ToolNotFound(bin.display().to_string())
        } else {
            PgError::Io(err)
        }
    })?;
    let stderr_pipe = child.stderr.take();
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let mut truncated = false;
        if let Some(mut reader) = stderr_pipe {
            let mut chunk = [0u8; 4096];
            while let Ok(n) = reader.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                let remaining = MAX_PG_STDERR_BYTES.saturating_sub(buf.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    buf.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
        let mut text = String::from_utf8_lossy(&buf).trim().to_string();
        if truncated {
            text.push_str("...[truncated]");
        }
        text
    });

    let status = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait())
        .await
        .map_err(|_| {
            stderr_task.abort();
            PgError::Timeout {
                tool: tool.to_string(),
                timeout_secs,
            }
        })?
        .map_err(PgError::Io)?;
    let stderr = stderr_task.await.unwrap_or_default();

    if !status.success() {
        return Err(PgError::CommandFailed {
            tool: tool.to_string(),
            code: status.code(),
            stderr,
        });
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod client_tests {
    use super::*;

    #[tokio::test]
    async fn head_tail_manifest_validator_handles_multibyte_utf8_across_4kib_boundary() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_path = dir.path().join("backup_manifest");
        // Place a 3-byte UTF-8 sequence (`€`) straddling byte 4096 and byte `len - 4096`.
        let prefix = r#"{ "PostgreSQL-Backup-Manifest-Version": 1, "Files": [ "#;
        let pad_len = 4095 - prefix.len();
        let mut content = String::from(prefix);
        content.push_str(&"a".repeat(pad_len));
        content.push_str("€€€");
        content.push_str(&"b".repeat(5000));
        content.push_str("€€€");
        content.push_str(&"c".repeat(4000));
        content.push_str(r#" ], "Manifest-Checksum": "abcdef0123456789" }"#);
        std::fs::write(&manifest_path, content.as_bytes()).unwrap();

        validate_pg_backup_manifest_head_tail(&manifest_path)
            .await
            .unwrap();

        let bad_path = dir.path().join("bad_manifest");
        std::fs::write(&bad_path, b"not a json manifest").unwrap();
        assert!(
            validate_pg_backup_manifest_head_tail(&bad_path)
                .await
                .is_err()
        );
    }

    #[test]
    fn only_corruption_codes_count_as_damage() {
        assert!(reports_corruption(
            "ERROR:  XX002: item order invariant violated for index \"a\""
        ));
        assert!(reports_corruption("ERROR:  XX001: invalid page in block 3"));
        assert!(!reports_corruption("FATAL:  57P01: terminating connection"));
    }

    #[test]
    fn archiver_state_tells_failing_from_working_and_off() {
        let wal = "000000010000000000000007";
        assert_eq!(
            parse_pg_archiver_state(&format!("\non|t|12|{wal}\n")),
            Some(PgArchiverState::Failing {
                wal_file: wal.to_string(),
                failed_count: 12
            })
        );
        // Repaired: an older failure stays in the statistics.
        assert_eq!(
            parse_pg_archiver_state(&format!("always|f|12|{wal}\n")),
            Some(PgArchiverState::Working)
        );
        assert_eq!(
            parse_pg_archiver_state("on|f|0|\n"),
            Some(PgArchiverState::Working)
        );
        assert_eq!(
            parse_pg_archiver_state("off|f|0|\n"),
            Some(PgArchiverState::Off)
        );
        for bad in ["", "on|t", "on||0|", "on|t|x|a"] {
            assert_eq!(parse_pg_archiver_state(bad), None, "{bad}");
        }
    }

    #[test]
    fn pg_verifybackup_tar_error_filter_and_drop_force_detection_fail_closed() {
        assert_eq!(
            parse_pg_major_version("pg_verifybackup (PostgreSQL) 18.1"),
            Some(18)
        );
        assert_eq!(
            parse_pg_major_version("pg_verifybackup (PostgreSQL) 16.4 (Ubuntu 16.4-1)"),
            Some(16)
        );
        assert_eq!(parse_pg_major_version("unknown"), None);

        let pg16_tar_err = "pg_verifybackup: error: \"base.tar\" is present on disk, but not in the manifest\n\
             pg_verifybackup: error: \"pg_wal.tar\" is present on disk, but not in the manifest";
        assert!(should_ignore_pg_verifybackup_tar_error(
            pg16_tar_err,
            Some(16)
        ));
        // Real upstream PostgreSQL 17 output (no comma, plus manifest entries archived inside base.tar).
        let pg17_real_err = "pg_verifybackup: error: \"base.tar\" is present on disk but not in the manifest\n\
             pg_verifybackup: error: \"pg_wal.tar\" is present on disk but not in the manifest\n\
             pg_verifybackup: error: \"global/pg_control\" is present in the manifest but not on disk\n\
             pg_verifybackup: error: \"base/1/1259\" is present in the manifest but not on disk";
        assert!(should_ignore_pg_verifybackup_tar_error(
            pg17_real_err,
            Some(17)
        ));
        assert!(!should_ignore_pg_verifybackup_tar_error(
            pg17_real_err,
            Some(18)
        ));
        // Missing manifest files WITHOUT any tar archive present must still fail loudly.
        assert!(!should_ignore_pg_verifybackup_tar_error(
            "pg_verifybackup: error: \"global/pg_control\" is present in the manifest but not on disk",
            Some(17)
        ));
        assert!(should_ignore_pg_verifybackup_tar_error(pg16_tar_err, None));
        assert!(!should_ignore_pg_verifybackup_tar_error(
            pg16_tar_err,
            Some(18)
        ));

        for real_err in [
            "pg_verifybackup: error: checksum mismatch for file \"base.tar\"",
            "pg_verifybackup: error: could not open file \"pg_wal.tar\": Permission denied",
            "pg_verifybackup: error: \"extra.dat\" is present on disk, but not in the manifest",
            "pg_verifybackup: error: unrecognized option '--target'",
            "pg_verifybackup: error: cannot verify restart point",
            "",
        ] {
            assert!(
                !should_ignore_pg_verifybackup_tar_error(real_err, Some(16)),
                "must NOT swallow: {real_err}"
            );
            assert!(
                !should_ignore_pg_verifybackup_tar_error(real_err, Some(18)),
                "must NOT swallow on PG 18: {real_err}"
            );
        }

        // Mixed tar line + real corruption / fatal line must fail loudly (#71).
        let mixed = format!(
            "{pg16_tar_err}\npg_verifybackup: error: checksum mismatch for file \"base/1/1259\""
        );
        assert!(!should_ignore_pg_verifybackup_tar_error(&mixed, Some(16)));
        let mixed_fatal = format!(
            "{pg16_tar_err}\npg_verifybackup: fatal: could not read manifest: unexpected EOF"
        );
        assert!(!should_ignore_pg_verifybackup_tar_error(
            &mixed_fatal,
            Some(16)
        ));

        assert!(is_missing_drop_force_syntax_error(
            &PgError::CommandFailed {
                tool: "psql".to_string(),
                code: Some(1),
                stderr: "ERROR:  42601: Syntaxfehler bei »WITH«".to_string(),
            }
        ));
        assert_eq!(truncate_stderr("  ok  ", 10), "ok");
        assert!(truncate_stderr("abcdefghij", 4).starts_with("abcd...[truncated]"));
        assert!(truncate_stderr("äöü", 3).ends_with("...[truncated]"));
        assert!(is_missing_drop_force_syntax_error(
            &PgError::CommandFailed {
                tool: "psql".to_string(),
                code: Some(1),
                stderr: "ERROR:  syntax error at or near \"WITH\"".to_string(),
            }
        ));
        assert!(is_missing_drop_force_syntax_error(
            &PgError::CommandFailed {
                tool: "psql".to_string(),
                code: Some(1),
                stderr: "ERROR:  unrecognized option \"force\"".to_string(),
            }
        ));
        assert!(!is_missing_drop_force_syntax_error(&PgError::Timeout {
            tool: "psql".to_string(),
            timeout_secs: 60,
        }));
        assert!(!is_missing_drop_force_syntax_error(
            &PgError::CommandFailed {
                tool: "psql".to_string(),
                code: Some(2),
                stderr: "psql: error: password authentication failed".to_string(),
            }
        ));

        // Database names containing `|` parse cleanly via rsplit_once, and backslashes are rejected.
        let parsed = parse_psql_discover_output("erp|v2|4096\nsimple|1024\nno_size\n");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "erp|v2");
        assert_eq!(parsed[0].size_bytes, 4096);
        assert_eq!(parsed[1].name, "simple");
        assert_eq!(parsed[1].size_bytes, 1024);
        assert_eq!(parsed[2].name, "no_size");
        assert_eq!(parsed[2].size_bytes, 0);
        assert!(validate_pg_database_name(r"bad\name").is_err());

        // `build_pg_verifybackup_args` enables `--format=t` strictly for PG 18+
        let out_dir = Path::new("/tmp/pg-base");
        assert_eq!(
            build_pg_verifybackup_args(out_dir, None),
            vec!["--no-parse-wal", "--", "/tmp/pg-base"]
        );
        assert_eq!(
            build_pg_verifybackup_args(out_dir, Some(17)),
            vec!["--no-parse-wal", "--", "/tmp/pg-base"]
        );
        assert_eq!(
            build_pg_verifybackup_args(out_dir, Some(18)),
            vec!["--format=t", "--no-parse-wal", "--", "/tmp/pg-base"]
        );
        assert_eq!(
            build_pg_verifybackup_args(out_dir, Some(19)),
            vec!["--format=t", "--no-parse-wal", "--", "/tmp/pg-base"]
        );

        // Cluster-size SQL args & scalar parser
        let pg_cfg = PgConfig::new("127.0.0.1", 5432, "postgres", None);
        let size_args = build_psql_cluster_size_args(&pg_cfg);
        assert!(
            size_args
                .iter()
                .any(|a| a.contains("pg_database_size(oid)"))
        );
        assert!(size_args.iter().any(|a| a.contains("pg_read_all_stats")));
        assert_eq!(
            parse_pg_cluster_size_bytes("  1073741824 \n"),
            Some(1_073_741_824)
        );
        assert_eq!(parse_pg_cluster_size_bytes("0\n"), Some(0));
        assert_eq!(parse_pg_cluster_size_bytes(""), None);
        assert_eq!(parse_pg_cluster_size_bytes("-5"), None);
        assert_eq!(parse_pg_cluster_size_bytes("abc"), None);
        assert_eq!(parse_pg_server_major_version("170002\n"), Some(17));
        assert_eq!(parse_pg_server_major_version(" 180007 "), Some(18));
        assert_eq!(parse_pg_server_major_version("9999"), None);
        assert_eq!(parse_pg_server_major_version(""), None);

        // Versioned PostgreSQL tool discovery fallback (Debian/Ubuntu & RHEL PGDG)
        let dir = tempfile::tempdir().unwrap();
        let path_bin = dir.path().join("path_bin");
        let deb_root = dir.path().join("deb_pg");
        let rhel_root = dir.path().join("rhel_usr");
        let exe = if cfg!(windows) {
            "pg_verifybackup.exe"
        } else {
            "pg_verifybackup"
        };
        std::fs::create_dir_all(&path_bin).unwrap();
        std::fs::create_dir_all(deb_root.join("16").join("bin")).unwrap();
        std::fs::create_dir_all(deb_root.join("18").join("bin")).unwrap();
        std::fs::create_dir_all(deb_root.join("non_num").join("bin")).unwrap();
        std::fs::create_dir_all(rhel_root.join("pgsql-17").join("bin")).unwrap();
        std::fs::write(deb_root.join("16").join("bin").join(exe), b"").unwrap();
        std::fs::write(deb_root.join("18").join("bin").join(exe), b"").unwrap();
        std::fs::write(deb_root.join("non_num").join("bin").join(exe), b"").unwrap();
        std::fs::write(rhel_root.join("pgsql-17").join("bin").join(exe), b"").unwrap();

        // When not in PATH, selects highest numeric version across Debian & RHEL roots (18 > 17 > 16)
        let resolved_deb = pg_cfg.resolve_tool_with_fallback(
            "pg_verifybackup",
            None,
            Some(path_bin.as_os_str()),
            &[deb_root.as_path()],
            &[rhel_root.as_path()],
        );
        assert_eq!(resolved_deb, deb_root.join("18").join("bin").join(exe));

        // Preferred exact server major version wins over higher installed versions & PATH!
        let resolved_exact_16 = pg_cfg.resolve_tool_with_fallback(
            "pg_verifybackup",
            Some(16),
            Some(path_bin.as_os_str()),
            &[deb_root.as_path()],
            &[rhel_root.as_path()],
        );
        assert_eq!(resolved_exact_16, deb_root.join("16").join("bin").join(exe));

        let resolved_exact_17_rhel = pg_cfg.resolve_tool_with_fallback(
            "pg_verifybackup",
            Some(17),
            Some(path_bin.as_os_str()),
            &[deb_root.as_path()],
            &[rhel_root.as_path()],
        );
        assert_eq!(
            resolved_exact_17_rhel,
            rhel_root.join("pgsql-17").join("bin").join(exe)
        );

        // When Debian root lacks the tool, falls back to RHEL `/usr/pgsql-<ver>/bin/<exe>`
        let resolved_rhel = pg_cfg.resolve_tool_with_fallback(
            "pg_verifybackup",
            None,
            None,
            &[],
            &[rhel_root.as_path()],
        );
        assert_eq!(
            resolved_rhel,
            rhel_root.join("pgsql-17").join("bin").join(exe)
        );

        // When present in PATH and no exact major version requested (or unavailable), PATH wins
        std::fs::write(path_bin.join(exe), b"").unwrap();
        let resolved_path = pg_cfg.resolve_tool_with_fallback(
            "pg_verifybackup",
            Some(15),
            Some(path_bin.as_os_str()),
            &[deb_root.as_path()],
            &[rhel_root.as_path()],
        );
        assert_eq!(resolved_path, PathBuf::from(exe));

        // Exact major match still wins over PATH so PG 18 on PATH never mis-verifies a PG 16 backup
        let resolved_exact_over_path = pg_cfg.resolve_tool_with_fallback(
            "pg_verifybackup",
            Some(16),
            Some(path_bin.as_os_str()),
            &[deb_root.as_path()],
            &[rhel_root.as_path()],
        );
        assert_eq!(
            resolved_exact_over_path,
            deb_root.join("16").join("bin").join(exe)
        );

        // Explicit `pg_bin_dir` always takes highest precedence
        let mut explicit_cfg = pg_cfg.clone();
        explicit_cfg.pg_bin_dir = Some(dir.path().join("custom_bin"));
        assert_eq!(
            explicit_cfg.resolve_tool_with_fallback(
                "pg_verifybackup",
                Some(16),
                Some(path_bin.as_os_str()),
                &[deb_root.as_path()],
                &[rhel_root.as_path()],
            ),
            dir.path().join("custom_bin").join(exe)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn databases_without_connections_are_marked() {
        let found = parse_psql_discover_output("shop|10|t\nrdsadmin|0|f\na|b|5|t\n");
        let summary: Vec<_> = found
            .iter()
            .map(|d| (d.name.as_str(), d.size_bytes, d.accepts_connections))
            .collect();
        assert_eq!(
            summary,
            [("shop", 10, true), ("rdsadmin", 0, false), ("a|b", 5, true)]
        );
    }

    #[test]
    fn a_system_identifier_can_be_shown_as_a_negative_number() {
        assert_eq!(
            parse_system_identifier(" 7300000000000000000\n"),
            Some(7_300_000_000_000_000_000)
        );
        assert_eq!(parse_system_identifier("-1"), Some(u64::MAX));
        assert_eq!(parse_system_identifier("x"), None);
    }

    #[test]
    fn only_portable_database_options_are_taken_over() {
        let of = |tail: &str| {
            parse_pg_dump_database_definition(&format!(
                "CREATE DATABASE shop WITH TEMPLATE = template0{tail};"
            ))
            .create_options
        };
        assert_eq!(
            of(" ENCODING = 'UTF8' LOCALE_PROVIDER = libc LOCALE = 'de_DE.UTF-8' TABLESPACE = fast IS_TEMPLATE = true").as_deref(),
            Some("TEMPLATE = template0 ENCODING = 'UTF8' LOCALE_PROVIDER = libc LOCALE = 'de_DE.UTF-8'")
        );
        for locale in [
            "Norwegian (Bokmål)_Norway.1252",
            "Chinese (Simplified)_China.936",
            "it''s",
        ] {
            let expected = format!("TEMPLATE = template0 LOCALE = '{locale}'");
            assert_eq!(of(&format!(" LOCALE = '{locale}'")), Some(expected));
        }
        for unsafe_tail in [
            " LOCALE = 'a",
            " LOCALE = 'a'x",
            " ENCODING = a;b",
            " LOCALE = 'a\\'",
        ] {
            assert_eq!(of(unsafe_tail), None, "{unsafe_tail}");
        }
    }

    #[test]
    fn an_owner_has_to_be_one_name() {
        let of = |owner: &str| {
            parse_pg_dump_database_definition(&format!("ALTER DATABASE shop OWNER TO {owner};"))
                .owner
        };
        for owner in ["shop_owner", "\"Shop Owner\"", "\"a\"\"b\""] {
            assert_eq!(of(owner).as_deref(), Some(owner));
        }
        for owner in ["a b", "a; DROP TABLE x", "\"a\"b\"", "\"\"", "1a"] {
            assert_eq!(of(owner), None, "{owner}");
        }
    }

    #[test]
    fn a_ca_certificate_is_always_checked() {
        let mode = |encrypt, ca: Option<&str>| {
            PgConfig::new("db", 5432, "postgres", None)
                .with_tls(encrypt, ca.map(PathBuf::from))
                .ssl_mode
        };
        assert_eq!(mode(true, Some("/ca.pem")), "verify-ca");
        assert_eq!(mode(true, None), "require");
        assert_eq!(mode(false, Some("/ca.pem")), "disable");
    }
}
