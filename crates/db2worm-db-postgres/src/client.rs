use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use db2worm_core::{PgGlobalsStatus, SecretString};
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tracing::{info, warn};

use crate::error::PgError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgDatabaseInfo {
    pub name: String,
    pub size_bytes: u64,
}

pub const DEFAULT_POSTGRES_PORT: u16 = 5432;
pub const DEFAULT_PG_COMMAND_TIMEOUT_SECS: u64 = 14_400;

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
            command_timeout_secs: DEFAULT_PG_COMMAND_TIMEOUT_SECS,
        }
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
        let exe = if cfg!(windows) && !tool.ends_with(".exe") {
            format!("{tool}.exe")
        } else {
            tool.to_string()
        };
        if let Some(dir) = &self.pg_bin_dir {
            return dir.join(exe);
        }
        PathBuf::from(exe)
    }
}

/// Validates a PostgreSQL database name against libpq conninfo/URI hijacking (`=`, `://`),
/// option injection (leading `-`), whitespace, and control characters (#48).
pub fn validate_pg_database_name(database: &str) -> Result<(), PgError> {
    if database.is_empty()
        || database.starts_with('-')
        || database.contains('=')
        || database.contains("://")
        || database
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(PgError::InvalidConfig(format!(
            "unsafe PostgreSQL database name '{database}' (must not start with '-', contain '=', '://', whitespace, or control chars)"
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

/// Runs `pg_dump -Fc -Z 0` and immediately verifies all data blocks via `pg_restore --file <NUL|/dev/null>` (#54).
pub async fn dump_database_and_verify(
    cfg: &PgConfig,
    database: &str,
    output_file: &Path,
) -> Result<(), PgError> {
    cfg.validate()?;
    validate_pg_database_name(database)?;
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
/// Passes `--no-parse-wal` (required for PG 18 tar archives) and gracefully validates `backup_manifest`
/// JSON when PG 13-17 `pg_verifybackup` reports tar format unsupported (#122).
pub async fn run_basebackup_and_verify(cfg: &PgConfig, output_dir: &Path) -> Result<(), PgError> {
    cfg.validate()?;
    let args = build_pg_basebackup_args(cfg, output_dir);
    run_pg_command(cfg, "pg_basebackup", &args, true).await?;

    let manifest_path = output_dir.join("backup_manifest");
    validate_pg_backup_manifest_head_tail(&manifest_path).await?;

    // Check `pg_verifybackup` major version BEFORE invoking it on `--format=tar` so PG 13-17
    // never allocates tens of MB of expected tar-format stderr lines (#71).
    let pg_major = check_pg_tool_version(cfg, "pg_verifybackup")
        .await
        .ok()
        .and_then(|v| parse_pg_major_version(&v));
    if pg_major.is_some_and(|v| v < 18) {
        warn!(
            output = %output_dir.display(),
            pg_major = ?pg_major,
            "Skipping pg_verifybackup on tar-format base backup (requires PostgreSQL 18+); backup_manifest JSON validated"
        );
    } else {
        let verify_res = run_pg_command(
            cfg,
            "pg_verifybackup",
            &[
                "--no-parse-wal".to_string(),
                "--".to_string(),
                output_dir.to_string_lossy().into_owned(),
            ],
            false,
        )
        .await;
        if let Err(PgError::CommandFailed { ref stderr, .. }) = verify_res {
            if should_ignore_pg_verifybackup_tar_error(stderr, pg_major) {
                warn!(
                    output = %output_dir.display(),
                    pg_major = ?pg_major,
                    stderr = %truncate_stderr(stderr, 512),
                    "pg_verifybackup does not support tar-format base backups on this PostgreSQL client version; backup_manifest JSON validated"
                );
            } else {
                return verify_res;
            }
        } else {
            verify_res?;
        }
    }
    info!(output = %output_dir.display(), "PostgreSQL base backup created and verified");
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
        "SELECT datname, CASE WHEN has_database_privilege(datname, 'CONNECT') THEN COALESCE(pg_database_size(datname), 0) ELSE 0 END FROM pg_database WHERE datistemplate = false ORDER BY datname;".to_string(),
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
        let mut parts = trimmed.splitn(2, '|');
        let name = parts.next().unwrap_or_default().trim();
        if name.is_empty() {
            continue;
        }
        let size_bytes = parts
            .next()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        out.push(PgDatabaseInfo {
            name: name.to_string(),
            size_bytes,
        });
    }
    out
}

/// Connects to PostgreSQL via `psql` and lists all non-template databases (with 15s timeout).
pub async fn discover_postgres_databases(cfg: &PgConfig) -> Result<Vec<PgDatabaseInfo>, PgError> {
    cfg.validate()?;
    let args = build_psql_discover_args(cfg);
    let bin = cfg.resolve_tool("psql");
    let mut cmd = Command::new(&bin);
    cmd.args(&args)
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
    let timeout_secs = cfg.command_timeout_secs.clamp(1, 15);
    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
        .await
        .map_err(|_| PgError::Timeout {
            tool: "psql".to_string(),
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
            tool: "psql".to_string(),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(parse_psql_discover_output(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Checks that a PostgreSQL client binary (e.g. `pg_dump`, `pg_restore`) is installed and returns its version line (#64).
pub async fn check_pg_tool_version(cfg: &PgConfig, tool: &str) -> Result<String, PgError> {
    let bin = cfg.resolve_tool(tool);
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(&bin)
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

/// Builds `pg_restore --exit-on-error --no-owner --no-privileges --dbname <target_db> -- <dump>`
/// arguments for live restore verification (prevents role-grant failures when `globals.sql` is skipped, #122).
#[must_use]
pub fn build_pg_restore_live_args(
    cfg: &PgConfig,
    target_db: &str,
    dump_file: &Path,
) -> Vec<String> {
    vec![
        "--host".to_string(),
        cfg.host.clone(),
        "--port".to_string(),
        cfg.port.to_string(),
        "--username".to_string(),
        cfg.username.clone(),
        "--no-password".to_string(),
        "--exit-on-error".to_string(),
        "--no-owner".to_string(),
        "--no-privileges".to_string(),
        "--dbname".to_string(),
        target_db.to_string(),
        "--".to_string(),
        dump_file.to_string_lossy().into_owned(),
    ]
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

/// Returns true ONLY for the real PostgreSQL 13-17 `pg_verifybackup` failure mode where tar-format
/// base backup archives (`base.tar`, `pg_wal.tar`, etc.) are reported as present on disk but not in
/// `backup_manifest`, alongside manifest entries residing inside those archives. PostgreSQL 18+
/// supports tar verification natively, so all errors fail (#22).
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
        if line.contains("checksum")
            || line.contains("could not open")
            || line.contains("could not parse")
            || line.contains("size mismatch")
            || line.contains("corrupt")
            || line.contains("does not match")
            || line.contains("invalid")
            || line.contains("permission denied")
            || line.contains("unrecognized")
        {
            return false;
        }
        let is_on_disk_not_in_manifest = line
            .contains("is present on disk but not in the manifest")
            || line.contains("is present on disk, but not in the manifest");
        let is_in_manifest_not_on_disk = line
            .contains("is present in the manifest but not on disk")
            || line.contains("is present in the manifest, but not on disk");
        let is_tar_entry = line.contains(".tar\"")
            || line.contains(".tar.gz\"")
            || line.contains(".tar.zst\"")
            || line.contains(".tar.lz4\"")
            || line.contains(".tar'")
            || line.contains(".tar.gz'")
            || line.contains(".tar.zst'")
            || line.contains(".tar.lz4'")
            || line.contains("base.tar")
            || line.contains("pg_wal.tar");
        if is_on_disk_not_in_manifest && is_tar_entry {
            saw_tar_on_disk = true;
        } else if is_in_manifest_not_on_disk {
            // Expected for archived files inside `base.tar` when `base.tar` is also reported.
        } else {
            return false;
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

/// Restores a PostgreSQL Custom-format dump live into `target_db`, runs a catalog integrity sanity
/// query (`SELECT count(*) FROM pg_class`), and cleanly drops `target_db` when `drop_after = true`.
/// NEVER drops a pre-existing database when `overwrite_existing = false` (#114).
pub async fn restore_database_and_verify(
    cfg: &PgConfig,
    target_db: &str,
    dump_file: &Path,
    overwrite_existing: bool,
    drop_after: bool,
) -> Result<String, PgError> {
    cfg.validate()?;
    validate_pg_database_name(target_db)?;
    let quoted_ident = format!("\"{}\"", target_db.replace('"', "\"\""));

    let run_psql_admin = |sql: String| async move {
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

    if overwrite_existing {
        drop_database_force(cfg, target_db, &quoted_ident).await?;
    }
    run_psql_admin(format!("CREATE DATABASE {quoted_ident};")).await?;

    let restore_args = build_pg_restore_live_args(cfg, target_db, dump_file);
    let restore_res = run_pg_command(cfg, "pg_restore", &restore_args, true).await;

    let verify_res = if restore_res.is_ok() {
        let check_args = vec![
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
            "SELECT count(*) FROM pg_class;".to_string(),
        ];
        run_pg_command(cfg, "psql", &check_args, true).await
    } else {
        Ok(())
    };

    let drop_res = if drop_after {
        drop_database_force(cfg, target_db, &quoted_ident).await
    } else {
        Ok(())
    };

    restore_res?;
    verify_res?;
    drop_res?;
    Ok(format!(
        "pg_restore --exit-on-error + pg_class integrity check passed on '{target_db}'"
    ))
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
    use tokio::io::AsyncReadExt as _;

    let bin = cfg.resolve_tool(tool);
    let mut cmd = Command::new(&bin);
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
    }
}
