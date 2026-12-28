use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use db2worm_core::{ActionableError, Locale, MessageKey, OperationId, translate};
use db2worm_daemon::run_profile::RunKind;
use db2worm_daemon::{
    BenchmarkControl, CheckStatus, CommandRun, CompressionBenchmarkRequest, CompressionPriority,
    DEFAULT_FULL_SAMPLE_MIB, DEFAULT_PROJECTED_DB_GB, DEFAULT_SAMPLE_MIB,
    DEFAULT_SUPPORT_WINDOW_DAYS, DaemonConfig, ExclusiveRunLock, JobExecutionOptions,
    MAX_SUPPORT_BUNDLE_JSON_BYTES, OperatingMode, RecoverySheetFormat, ScheduledAction,
    SecretSource, ServiceLogMakeWriter, StorageKind, SupportBundleOptions, TeeStderrLogMakeWriter,
    UPLOAD_AB_BENCHMARK_AUTO_MIB, anchor_relative_data_dir, archive_postgres_wal_segment,
    build_daemon_runtime, clear_admin_token_in_vault, collect_daemon_status,
    default_benchmark_profiles, execute_named_backup_job_with_override,
    execute_scheduled_action_with_job_options, execute_standby_mirror_task_with_progress,
    format_vault_access_hint, generate_recovery_sheet, generate_secure_admin_token,
    generate_support_bundle, list_config_snapshots, parse_smb_transport_encryption_strict,
    render_benchmark_text, render_recovery_sheet_html, render_recovery_sheet_markdown,
    render_status_text, render_systemd_unit, render_upload_benchmark_text,
    render_windows_service_commands, resolve_admin_token, resolve_secret_checked,
    rollback_config_to_snapshot, run_compression_benchmark_with_control, run_daemon_server,
    run_doctor, run_storage_ab_upload_benchmark_with_options, save_admin_token_in_vault,
    service::start_windows_service, system_time_zone_name, upload_worm_test_file,
    validate_action_for_mode, write_support_bundle_file,
};
use tokio::sync::watch;
use tracing::{error, info};

/// Steps and server load of the archiving of a WAL file are kept if it took this long.
const SLOW_WAL_ARCHIVE: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Debug, Parser)]
#[command(
    name = "db2wormd",
    version,
    about = "DB2WORM background backup daemon with embedded local Web UI (en/de, light/dark)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Writes a default starter `db2worm.toml` configuration file.
    InitConfig {
        #[arg(long, default_value = "db2worm.toml")]
        output: PathBuf,
        /// Optional explicit state/catalog directory (defaults to `<config_dir>/data`, #23, #46).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Overwrite an existing configuration file at `--output` (#125).
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Leave the time zone empty; the service enters that of its own machine at the first start
        /// (for installers that are built elsewhere).
        #[arg(long, default_value_t = false)]
        time_zone_at_first_start: bool,
    },
    /// Runs the background scheduler + embedded local Web UI (`127.0.0.1:8742`).
    Serve {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
    },
    /// Entrypoint invoked by the Windows Service Control Manager (SCM).
    RunService {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
    },
    /// Executes a single backup or restore-test cycle immediately and prints a JSON report.
    RunOnce {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Action to execute: `full`, `diff`, `log`, or `restore-test`.
        #[arg(long, default_value = "full")]
        action: String,
        /// Optional named backup job ID from `[[jobs]]` (#88).
        #[arg(long)]
        job: Option<String>,
        /// Explicitly bypass the stuck WORM-locked `.part` circuit breaker for this run (use only after verifying NAS lock status).
        #[arg(long, default_value_t = false)]
        override_stuck_part_breaker: bool,
    },
    /// Executes a configured Warm-Standby Mirror sync & isolated `DBCC CHECKDB` verification immediately.
    RunStandby {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Standby restore task ID from `[[restore_tasks]]`.
        #[arg(long)]
        task: String,
        /// Force immediate isolated `*_DB2WORM_Check` restore + `DBCC CHECKDB` verification.
        #[arg(long, default_value_t = false)]
        verify_now: bool,
    },
    /// Runs a non-destructive pre-flight audit of all 6 DB2WORM security & reliability barriers.
    Doctor {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        #[arg(long, default_value = "en")]
        lang: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Uploads a test file atomically into `<subdir>/_worm_probes/` and verifies remote SHA-256 (no database required).
    TestStorage {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Optional local file to upload (max 16 MiB; WARNING: uploaded UNENCRYPTED in plaintext and subject to WORM lock retention! Generates a small timestamped `.txt` probe if omitted).
        #[arg(long)]
        file: Option<PathBuf>,
        /// Optional note written into the generated probe text file.
        #[arg(long)]
        note: Option<String>,
    },
    /// Runs a 7-Zip vs ZIP compression benchmark, projects full-DB duration/size, and records history.
    BenchmarkCompression {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Sample size in MiB (1..=1024; synthetic DB pages or read-only slices of `--sample-file`).
        /// Default: 32, or 256 with `--full`.
        #[arg(long)]
        sample_mib: Option<u64>,
        /// Target database size in GiB used to project archive size and duration.
        #[arg(long, default_value_t = DEFAULT_PROJECTED_DB_GB)]
        projected_db_gb: u64,
        /// Thread limit (1..=16). Default: 2; `--full` finds the best one itself.
        #[arg(long)]
        threads: Option<u8>,
        /// Measure every method at levels 0 to 5 and name the best mix of total time and size.
        #[arg(long, default_value_t = false)]
        full: bool,
        /// Upload speed in Mbit/s for the total time. Default: the speed measured last.
        #[arg(long)]
        upload_mbit: Option<f64>,
        /// Disable ephemeral AES-256 encryption during benchmarking.
        #[arg(long, default_value_t = false)]
        no_encrypt: bool,
        /// Optional existing local backup file to slice read-only instead of generating synthetic DB pages.
        #[arg(long)]
        sample_file: Option<PathBuf>,
        /// Optional backup job ID to associate with this benchmark record.
        #[arg(long)]
        job: Option<String>,
        #[arg(long, default_value = "en")]
        lang: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Runs opt-in LZLab `recommend` calibration without modifying defaults.
    RecommendLzlab {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Optional existing local backup file to sample read-only (generates realistic synthetic DB pages when omitted).
        #[arg(long)]
        sample_file: Option<PathBuf>,
        /// Synthetic sample size in MiB (8..=128) when `--sample-file` is omitted.
        #[arg(long, default_value_t = 32)]
        sample_mib: u64,
        /// Maximum compression worker threads (`1..=16`).
        #[arg(long, default_value_t = 2)]
        threads: u8,
        /// LZLab parity group size `K` (`8`, `16`, `32`, or `64`).
        #[arg(long, default_value_t = db2worm_core::LZLAB_DEFAULT_PARITY_K)]
        parity_k: u8,
        /// Effective upload speed in Mbit/s (`0` optimizes local pack+verify time only).
        #[arg(long, default_value_t = 0)]
        upload_mbps: u64,
        /// Number of 4 MiB sample blocks to calibrate (`2..=64`).
        #[arg(long, default_value_t = 16)]
        sample_blocks: u8,
        /// Exclude LZ4 and `hybrid` candidates from calibration.
        #[arg(long, default_value_t = false)]
        no_lz4: bool,
        /// Disable `--tune-resources` (JSON schema 2 resource tuning requires LZLab 0.7.5+).
        #[arg(long, default_value_t = false)]
        no_tune_resources: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Runs a live A/B storage upload benchmark (64 KiB × 1 vs Adaptive Large-MTU × N streams) with immediate `.part` cleanup and saves history.
    BenchmarkUpload {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Test file size in MiB (up to 2048 for SMB3, 64 for S3 and local folders). 0 picks the size from the link speed.
        #[arg(long, default_value_t = UPLOAD_AB_BENCHMARK_AUTO_MIB)]
        mib: u32,
        /// Override Profile B SMB3 parallel stream count (1..=4).
        #[arg(long)]
        streams: Option<u8>,
        /// Override Profile B SMB3 adaptive Large-MTU (`true` or `false`).
        #[arg(long)]
        large_mtu: Option<bool>,
        /// Override Profile B SMB3 transport encryption (`required` or `auto_in_tailscale`, strictly policy-checked).
        #[arg(long)]
        smb_transport_encryption: Option<String>,
        #[arg(long, default_value = "en")]
        lang: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Prints a headless terminal overview of backup status, recovery points, WORM usage & next runs.
    Status {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        #[arg(long, default_value = "en")]
        lang: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Manages the Web UI admin authentication token stored in the local encrypted Vault (CLI-only).
    Auth {
        #[command(subcommand)]
        action: AuthCommands,
    },
    /// Inspects automatic `db2worm.toml` history snapshots and performs validated 1-step rollbacks.
    Config {
        #[command(subcommand)]
        action: ConfigCommands,
    },
    /// Prints a hardened Linux systemd unit file for `db2wormd`.
    PrintSystemd {
        #[arg(long, default_value = "/usr/local/bin/db2wormd")]
        binary: PathBuf,
        #[arg(long, default_value = "/etc/db2worm/db2worm.toml")]
        config: PathBuf,
        #[arg(long, default_value = "/var/lib/db2worm")]
        data_dir: PathBuf,
    },
    /// Prints copy/paste Windows Service (`sc.exe`) installation commands.
    PrintWindowsService {
        #[arg(long, default_value = r"C:\Program Files\DB2WORM\db2wormd.exe")]
        binary: PathBuf,
        #[arg(long, default_value = r"C:\ProgramData\DB2WORM\db2worm.toml")]
        config: PathBuf,
    },
    /// Exports a sanitized, redacted diagnostic support bundle (zero passwords, tokens, or real IPs).
    SupportBundle {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Number of historical days to include for backups & audit events (1..=30).
        #[arg(long, default_value_t = DEFAULT_SUPPORT_WINDOW_DAYS)]
        days: u16,
        /// Skip live storage/database/Tailscale doctor probes for an instant offline export.
        #[arg(long, default_value_t = false)]
        skip_doctor: bool,
        /// Optional file path to write the redacted JSON bundle (prints to stdout if omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Generates an offline Disaster Recovery Sheet (printable HTML or Markdown) with zero plaintext secrets.
    RecoverySheet {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        #[arg(long, default_value = "en")]
        lang: String,
        /// Output format: `markdown` (default) or `html` (standalone printable document).
        #[arg(long, default_value = "markdown")]
        format: String,
        /// Optional file path to write the sheet (prints to stdout if omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Archives one completed PostgreSQL WAL segment atomically to WORM (for PostgreSQL `archive_command`).
    ArchiveWal {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Source WAL file path passed by PostgreSQL (`%p`).
        #[arg(long)]
        wal_path: PathBuf,
        /// 24-hex WAL segment filename passed by PostgreSQL (`%f`).
        #[arg(long)]
        wal_file: String,
        /// Logical PostgreSQL cluster/timeline name under `<subdir>/<database>/LOG/` (defaults to first physical PG target or `pg_cluster`).
        #[arg(long)]
        database: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AuthCommands {
    /// Stores an admin token in the encrypted local Vault (never pass secrets as CLI arguments).
    Set {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Generate a cryptographically random 256-bit admin token and print it once.
        #[arg(long, default_value_t = false)]
        generate: bool,
        /// Read a custom admin token (min. 16 chars) from standard input (avoids leaking in `ps`).
        #[arg(long, default_value_t = false)]
        stdin: bool,
    },
    /// Shows whether admin authentication is active and where it is loaded from (never prints token).
    Status {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Removes the Vault-stored admin token (`DB2WORM_ADMIN_TOKEN` env var, if set, still applies).
    Clear {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommands {
    /// Lists rotated `db2worm.toml` snapshots stored in `<data_dir>/config_history/` (newest first).
    History {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Optional explicit `data_dir` override (useful if `db2worm.toml` was damaged).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Validates and restores a previous `db2worm.toml` snapshot (saving current config first).
    Rollback {
        #[arg(long, default_value = "db2worm.toml")]
        config: PathBuf,
        /// Optional explicit `data_dir` override (useful if `db2worm.toml` was damaged).
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Snapshot ID to restore (defaults to the most recent snapshot).
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let op_id = OperationId::new();

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if let Commands::RunService { ref config } = cli.command {
        // Under Windows SCM there is no attached console; route runtime tracing to the rotating service log (#102).
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(false)
            .with_writer(ServiceLogMakeWriter::new(config.clone()))
            .init();
    } else if matches!(cli.command, Commands::Serve { .. }) {
        // Interactive / systemd `serve`: log to stderr AND capture into the bounded 384 KiB ring buffer
        // so sanitized support bundles include live daemon logs without extra disk writes.
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_ansi(false)
            .with_writer(TeeStderrLogMakeWriter)
            .init();
    } else {
        // Route CLI logs to stderr so stdout stays pure for JSON output & `print-systemd` (#125).
        tracing_subscriber::fmt()
            .with_env_filter(env_filter)
            .with_writer(std::io::stderr)
            .init();
    }

    let result = match cli.command {
        Commands::RunService { config } => start_windows_service(config),
        Commands::InitConfig {
            output,
            data_dir,
            force,
            time_zone_at_first_start,
        } => run_init_config(output, data_dir, force, time_zone_at_first_start, op_id),
        Commands::Status { config, lang, json } => run_status_cmd(config, &lang, json),
        Commands::RecoverySheet {
            config,
            lang,
            format,
            output,
        } => run_recovery_sheet_cmd(config, &lang, &format, output),
        Commands::Auth { action } => run_auth_cmd(action),
        Commands::Config { action } => run_config_cmd(action),
        Commands::PrintSystemd {
            binary,
            config,
            data_dir,
        } => {
            let extra = systemd_extra_write_paths(&config);
            print!(
                "{}",
                render_systemd_unit(&binary, &config, &data_dir, &extra)
            );
            Ok(())
        }
        Commands::PrintWindowsService { binary, config } => {
            print!("{}", render_windows_service_commands(&binary, &config));
            Ok(())
        }
        other => match build_daemon_runtime() {
            Ok(rt) => rt.block_on(dispatch(other, op_id)),
            Err(err) => Err(Box::new(err) as Box<dyn std::error::Error>),
        },
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let next_step = derive_cli_next_step(err.as_ref(), Locale::En);
            let actionable = ActionableError::new(op_id, "E_DAEMON", err.to_string(), next_step);
            error!("{actionable}");
            eprintln!("{actionable}");
            ExitCode::FAILURE
        }
    }
}

/// Maps configuration, TOML, network, storage, and database CLI errors to concrete next steps
/// instead of printing the generic `NextStepCheckLogs` fallback for every failure.
fn derive_cli_next_step(err: &(dyn std::error::Error + 'static), locale: Locale) -> String {
    if let Some(cfg_err) = err.downcast_ref::<db2worm_daemon::ConfigError>() {
        return derive_config_error_next_step(cfg_err, locale);
    }
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("db2worm_admin_token") || lower.contains("non-loopback") {
        return "Set an admin token via `db2wormd auth set --config <path> --generate` (or env DB2WORM_ADMIN_TOKEN), or keep bind_addr on 127.0.0.1:8742.".to_string();
    }
    if lower.contains("not found. run `db2wormd init-config") {
        return "Create a starter config with `db2wormd init-config --output <path>` or pass the existing file via `--config <path>`.".to_string();
    }
    if lower.contains("encrypted secret vault")
        || lower.contains("secret vault i/o")
        || lower.contains("secrets.enc.json")
        || lower.contains("os error 5")
        || lower.contains("ntfs permissions")
    {
        return "Run this command in an elevated Administrator PowerShell (Windows) or as the `db2worm` service user (Linux), or run the action directly inside the Web UI.".to_string();
    }
    if lower.contains("smb password missing")
        || lower.contains("db2worm_smb_password")
        || lower.contains("s3 access key")
        || lower.contains("s3 secret key")
        || lower.contains("db2worm_7z_password")
    {
        return "Save the missing credential under Settings -> Secret Vault in the Web UI (or set the environment variable in this shell), then retry.".to_string();
    }
    if lower.contains("tailscale_require_direct")
        || lower.contains("direct udp link is required")
        || lower.contains("derp relay")
    {
        return "Open UDP port 41641 on the server/hoster firewall (Hetzner Robot: max 10 rules, no commas) or NAS router so `tailscale ping <ip>` connects directly, or disable `tailscale_require_direct` in Settings.".to_string();
    }
    if lower.contains("tailscale") {
        return translate(locale, MessageKey::NextStepCheckTailscale).to_string();
    }
    if lower.contains("worm-locked")
        || lower.contains("worm auto-lock")
        || lower.contains("worm probe")
        || lower.contains("worm folder")
        || lower.contains("worm_lock")
        || lower.contains("quota")
        || lower.contains("auto-lock")
    {
        return translate(locale, MessageKey::NextStepCheckWormConfig).to_string();
    }
    if lower.contains("sql server") || lower.contains("tds") || lower.contains("mssql") {
        return translate(locale, MessageKey::NextStepCheckMssqlAuth).to_string();
    }
    translate(locale, MessageKey::NextStepCheckLogs).to_string()
}

fn extract_duplicate_toml_key(raw: &str) -> Option<&str> {
    let (_, rest) = raw.split_once("duplicate key `")?;
    let (key, _) = rest.split_once('`')?;
    let clean = key.trim();
    (!clean.is_empty()).then_some(clean)
}

fn derive_config_error_next_step(err: &db2worm_daemon::ConfigError, _locale: Locale) -> String {
    match err {
        db2worm_daemon::ConfigError::Io(io_err) => match io_err.kind() {
            std::io::ErrorKind::NotFound => {
                "Run `db2wormd init-config --output <path>` to create a starter config, or pass the correct path via `--config`.".to_string()
            }
            std::io::ErrorKind::PermissionDenied => {
                "Verify read/write permissions on db2worm.toml (Administrators/SYSTEM on Windows or the db2worm service user on Linux).".to_string()
            }
            _ => "Verify the configuration file path, mount availability, and permissions, then retry `db2wormd doctor`.".to_string(),
        },
        db2worm_daemon::ConfigError::TomlReadFile { path, source } => {
            let detail = source.to_string();
            if let Some(key) = extract_duplicate_toml_key(&detail) {
                format!(
                    "Remove the conflicting `{key} = []` line in '{}' or replace it with your `[[{key}]]` block, then re-run `db2wormd doctor --config {}`.",
                    path.display(),
                    path.display()
                )
            } else {
                format!(
                    "Fix the TOML syntax error in '{}' at the reported line/column (use single quotes for Windows backslashes like 'C:\\Backup'), then re-run `db2wormd doctor --config {}`.",
                    path.display(),
                    path.display()
                )
            }
        }
        db2worm_daemon::ConfigError::TomlRead(source) => {
            let detail = source.to_string();
            if let Some(key) = extract_duplicate_toml_key(&detail) {
                format!(
                    "Remove the conflicting `{key} = []` line in db2worm.toml or replace it with your `[[{key}]]` block."
                )
            } else {
                "Fix the TOML syntax error at the reported line/column in db2worm.toml and re-run `db2wormd doctor`.".to_string()
            }
        }
        db2worm_daemon::ConfigError::TomlWrite(_) => {
            "Check that all configuration fields contain valid TOML values and re-save.".to_string()
        }
        db2worm_daemon::ConfigError::Validation(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("password_env") || lower.contains("env") || lower.contains("reserved") {
                "Choose a custom non-reserved environment variable name (e.g. DB2WORM_MSSQL_PASSWORD) in db2worm.toml and store the secret via Settings or your service environment.".to_string()
            } else if lower.contains("tailscale") || lower.contains("network_profile") {
                "Set `tailscale_target_ip` to your NAS Tailscale IP (100.64.0.0/10) or set `network_profile = \"offline_lan\"` in db2worm.toml.".to_string()
            } else if lower.contains("smb_unc")
                || lower.contains("local_path")
                || lower.contains("s3_")
                || lower.contains("storage")
            {
                "Configure a single valid target under `[storage]` (`smb_unc`, `s3_endpoint` + `s3_bucket`, `sftp_host` + `sftp_username`, or `local_path`) and comment out unused target keys, then run `db2wormd doctor`.".to_string()
            } else if lower.contains("hour")
                || lower.contains("minute")
                || lower.contains("weekday")
                || lower.contains("interval")
                || lower.contains("schedule")
            {
                "Correct the out-of-range schedule values in `[schedule]` / `[[jobs.schedule]]` (hours 0..=23, minutes 0..=59, weekdays 1..=7) and re-run `db2wormd doctor`.".to_string()
            } else if lower.contains("hotspare") || lower.contains("overwrite") || lower.contains("source") {
                "Point the standby restore task to a dedicated target instance or distinct database name so it can never overwrite a live source database.".to_string()
            } else {
                "Fix the reported setting in db2worm.toml and verify with `db2wormd doctor --config <path>`.".to_string()
            }
        }
    }
}

/// Directories outside the data directory that the configuration writes to; empty when there is no
/// readable configuration yet.
fn systemd_extra_write_paths(config: &std::path::Path) -> Vec<PathBuf> {
    if !config.exists() {
        return Vec::new();
    }
    match DaemonConfig::load(config) {
        Ok(cfg) => cfg.external_write_paths(),
        Err(err) => {
            eprintln!(
                "WARNING: '{}' could not be read ({err}); directories outside the data directory are not added to ReadWritePaths. Fix the file and print the unit again.",
                config.display()
            );
            Vec::new()
        }
    }
}

fn run_init_config(
    output: PathBuf,
    data_dir: Option<PathBuf>,
    force: bool,
    time_zone_at_first_start: bool,
    op_id: OperationId,
) -> Result<(), Box<dyn std::error::Error>> {
    if output.exists() && !force {
        return Err(format!(
            "Configuration file '{}' already exists. Pass --force to overwrite it (#125).",
            output.display()
        )
        .into());
    }
    let mut cfg = DaemonConfig::for_config_path(&output, data_dir);
    cfg.server.timezone = if time_zone_at_first_start {
        String::new()
    } else {
        system_time_zone_name()
    };
    cfg.use_local_schedules_if_unused();
    cfg.save(&output)?;
    info!(
        operation_id = %op_id,
        path = %output.display(),
        data_dir = %cfg.data_dir.display(),
        "Starter db2worm.toml written"
    );
    println!("Wrote default configuration to {}", output.display());
    Ok(())
}

fn run_status_cmd(
    cfg_path: PathBuf,
    lang: &str,
    json: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = DaemonConfig::load(&cfg_path)?;
    anchor_relative_data_dir(&mut cfg, &cfg_path);
    let locale = Locale::parse_or_default(lang);
    let report = collect_daemon_status(&cfg, chrono::Utc::now(), locale)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", render_status_text(&report, &cfg_path, locale));
    }
    Ok(())
}

fn run_recovery_sheet_cmd(
    cfg_path: PathBuf,
    lang: &str,
    format_raw: &str,
    output: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = DaemonConfig::load(&cfg_path)?;
    anchor_relative_data_dir(&mut cfg, &cfg_path);
    let locale = Locale::parse_or_default(lang);
    let fmt = RecoverySheetFormat::parse_or_default(format_raw);
    let db_path = cfg.data_dir.join("catalog.db");
    let catalog = if db_path.try_exists()? {
        Some(db2worm_catalog::CatalogStore::open(&db_path)?)
    } else {
        None
    };
    let doc = generate_recovery_sheet(
        &cfg,
        &cfg_path,
        catalog.as_ref(),
        chrono::Utc::now(),
        locale,
    );
    if let Some(err) = doc.catalog_error.as_ref().or(doc.vault_error.as_ref()) {
        return Err(format!("Refusing to export incomplete recovery sheet: {err}").into());
    }
    let rendered = match fmt {
        RecoverySheetFormat::Markdown => render_recovery_sheet_markdown(&doc, locale),
        RecoverySheetFormat::Html => render_recovery_sheet_html(&doc, locale),
    };
    if let Some(out_path) = output {
        let parent = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::create_dir_all(parent)?;
        let tmp_name = format!(
            ".{}.{}.tmp",
            out_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("recovery-sheet"),
            OperationId::new()
        );
        let tmp_path = parent.join(tmp_name);
        {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            if let Err(err) = file
                .write_all(rendered.as_bytes())
                .and_then(|()| file.sync_all())
            {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err.into());
            }
        }
        if let Err(err) = db2worm_core::atomic_replace_file(&tmp_path, &out_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        println!(
            "Wrote offline disaster recovery sheet ({}, {} bytes) to {}",
            fmt.as_str(),
            rendered.len(),
            out_path.display()
        );
    } else {
        use std::io::Write as _;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(rendered.as_bytes())?;
        stdout.flush()?;
    }
    Ok(())
}

fn run_auth_cmd(action: AuthCommands) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        AuthCommands::Set {
            config,
            generate,
            stdin,
        } => {
            let stdin_handle = std::io::stdin();
            let mut locked = stdin_handle.lock();
            run_auth_set_from_reader(config, generate, stdin, &mut locked)
        }
        AuthCommands::Status { config, json } => run_auth_status_cmd(config, json),
        AuthCommands::Clear { config } => run_auth_clear_cmd(config),
    }
}

fn run_auth_set_from_reader<R: std::io::BufRead>(
    cfg_path: PathBuf,
    generate: bool,
    from_stdin: bool,
    reader: &mut R,
) -> Result<(), Box<dyn std::error::Error>> {
    if generate == from_stdin {
        return Err(
            "Pass exactly one of --generate or --stdin (never pass admin tokens as CLI arguments)."
                .into(),
        );
    }
    let mut cfg = DaemonConfig::load(&cfg_path)?;
    anchor_relative_data_dir(&mut cfg, &cfg_path);
    if generate {
        let token = generate_secure_admin_token()?;
        save_admin_token_in_vault(&cfg.data_dir, &token)?;
        println!("Generated and stored Web UI admin token in encrypted Vault.");
        println!("Admin token (shown ONCE — store safely in your password manager):");
        println!("{token}");
        println!("Restart db2wormd to apply the new admin token.");
    } else {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let token = line.trim();
        save_admin_token_in_vault(&cfg.data_dir, token)?;
        println!("Stored Web UI admin token in encrypted Vault.");
        println!("Restart db2wormd to apply the new admin token.");
    }
    Ok(())
}

fn run_auth_status_cmd(cfg_path: PathBuf, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = DaemonConfig::load(&cfg_path)?;
    anchor_relative_data_dir(&mut cfg, &cfg_path);
    let source = match resolve_admin_token(&cfg.data_dir)? {
        Some((_, SecretSource::Env)) => "env",
        Some((_, SecretSource::Vault)) => "vault",
        _ => "none",
    };
    let active = source != "none";
    let bind_policy_ok =
        db2worm_daemon::validate_bind_addr_for_profile(&cfg.bind_addr, cfg.network_profile).is_ok()
            && (db2worm_daemon::is_loopback_bind(&cfg.bind_addr) || active);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "admin_auth_active": active,
                "source": source,
                "bind_addr": cfg.bind_addr,
                "network_profile": format!("{:?}", cfg.network_profile),
                "bind_policy_ok": bind_policy_ok,
            }))?
        );
    } else {
        println!(
            "Admin authentication active : {}",
            if active { "yes" } else { "no" }
        );
        println!("Token source                : {source}");
        println!("Configured bind_addr        : {}", cfg.bind_addr);
        println!(
            "Network bind policy         : {}",
            if bind_policy_ok { "ok" } else { "blocked" }
        );
    }
    Ok(())
}

fn run_auth_clear_cmd(cfg_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = DaemonConfig::load(&cfg_path)?;
    anchor_relative_data_dir(&mut cfg, &cfg_path);
    let removed = clear_admin_token_in_vault(&cfg.data_dir)?;
    if removed {
        println!("Removed Web UI admin token from encrypted Vault. Restart db2wormd to apply.");
    } else {
        println!("No Web UI admin token was stored in the encrypted Vault.");
    }
    if matches!(
        resolve_admin_token(&cfg.data_dir),
        Ok(Some((_, SecretSource::Env)))
    ) {
        println!("Note: DB2WORM_ADMIN_TOKEN environment variable is still set and remains active.");
    }
    Ok(())
}

fn resolve_data_dir_for_config_cmd(
    cfg_path: &std::path::Path,
    explicit_data_dir: Option<PathBuf>,
) -> PathBuf {
    if let Some(dir) = explicit_data_dir {
        return dir;
    }
    if let Ok(mut cfg) = DaemonConfig::load_unvalidated(cfg_path) {
        anchor_relative_data_dir(&mut cfg, cfg_path);
        return cfg.data_dir;
    }
    // Reuse starter-config defaults (Single Source of Truth: `./db2worm-data` for bare
    // `db2worm.toml`, `<parent>/data` for pathed configs) so emergency rescue works even
    // when a default `db2wormd init-config` file was hand-broken.
    let mut fallback = DaemonConfig::for_config_path(cfg_path, None);
    anchor_relative_data_dir(&mut fallback, cfg_path);
    fallback.data_dir
}

fn run_config_cmd(action: ConfigCommands) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ConfigCommands::History {
            config,
            data_dir,
            json,
        } => {
            let resolved_data = resolve_data_dir_for_config_cmd(&config, data_dir);
            let snapshots = list_config_snapshots(&resolved_data)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "config_path": config.display().to_string(),
                        "data_dir": resolved_data.display().to_string(),
                        "snapshots": snapshots,
                    }))?
                );
            } else if snapshots.is_empty() {
                println!(
                    "No configuration snapshots found in {}.",
                    db2worm_daemon::config_history_dir(&resolved_data).display()
                );
            } else {
                println!(
                    "Configuration snapshots ({}, newest first):",
                    snapshots.len()
                );
                for s in &snapshots {
                    println!(
                        "  {}  {}  reason={:<14}  size={} B  sha256={}",
                        s.id,
                        s.created_at_utc.format("%Y-%m-%d %H:%M:%S UTC"),
                        s.reason,
                        s.size_bytes,
                        s.sha256_prefix
                    );
                }
            }
            Ok(())
        }
        ConfigCommands::Rollback {
            config,
            data_dir,
            id,
            json,
        } => {
            let resolved_data = resolve_data_dir_for_config_cmd(&config, data_dir);
            let outcome = rollback_config_to_snapshot(&resolved_data, &config, id.as_deref())?;
            let meta = outcome.snapshot;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ok": true,
                        "config_path": config.display().to_string(),
                        "rolled_back_to": meta,
                        "pre_rollback_snapshot_saved": outcome.pre_rollback_snapshot_saved,
                        "mode_preserved": outcome.mode_preserved,
                    }))?
                );
            } else {
                println!(
                    "Rolled back {} to snapshot '{}' ({}, reason={}).",
                    config.display(),
                    meta.id,
                    meta.created_at_utc.format("%Y-%m-%d %H:%M:%S UTC"),
                    meta.reason
                );
                if let Some(mode) = outcome.mode_preserved {
                    println!(
                        "The snapshot used a different operating mode; the current mode ({mode:?}) was kept. Change the mode only via the guided cutover or Settings."
                    );
                }
                if outcome.pre_rollback_snapshot_saved {
                    println!(
                        "Previous config was saved as a 'pre-rollback' snapshot. Restart db2wormd if running."
                    );
                } else {
                    println!(
                        "No separate 'pre-rollback' snapshot was needed (previous config was identical or unreadable). Restart db2wormd if running."
                    );
                }
            }
            Ok(())
        }
    }
}

async fn dispatch(command: Commands, op_id: OperationId) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Commands::InitConfig { .. }
        | Commands::RunService { .. }
        | Commands::Status { .. }
        | Commands::RecoverySheet { .. }
        | Commands::Auth { .. }
        | Commands::Config { .. }
        | Commands::PrintSystemd { .. }
        | Commands::PrintWindowsService { .. } => {
            unreachable!("sync CLI commands are handled directly in main() before starting Tokio")
        }
        Commands::Serve { config: cfg_path } => {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            tokio::spawn(async move {
                wait_for_shutdown_signal().await;
                let _ = shutdown_tx.send(true);
            });
            Box::pin(run_daemon_server(cfg_path, op_id, shutdown_rx)).await
        }
        Commands::RunOnce {
            config: cfg_path,
            action,
            job,
            override_stuck_part_breaker,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            let sched_action = match action.trim().to_ascii_lowercase().as_str() {
                "full" => match cfg.mode {
                    OperatingMode::Test => ScheduledAction::FullCopyOnly,
                    OperatingMode::Production => ScheduledAction::FullRegular,
                },
                "diff" => ScheduledAction::Diff,
                "log" => ScheduledAction::Log,
                "restore-test" => ScheduledAction::RestoreTest,
                other => {
                    return Err(format!(
                        "Unsupported --action '{other}' (expected: full, diff, log, restore-test)"
                    )
                    .into());
                }
            };
            // Enforce OperatingMode invariant before opening catalog or storage (#25).
            if let Err(reason) = validate_action_for_mode(cfg.mode, sched_action) {
                return Err(format!(
                    "Action '{action}' is not permitted in {:?} mode: {reason}",
                    cfg.mode
                )
                .into());
            }
            let _run_lock =
                ExclusiveRunLock::acquire(&cfg.data_dir, std::time::Duration::from_secs(60))
                    .await?;
            let cat = std::sync::Mutex::new(db2worm_catalog::CatalogStore::open(
                &cfg.data_dir.join("catalog.db"),
            )?);
            let known_job = job.as_deref().and_then(|id| {
                cfg.jobs
                    .iter()
                    .find(|j| j.id.eq_ignore_ascii_case(id.trim()))
            });
            let run = CommandRun::start_job(
                op_id,
                sched_action,
                if sched_action == ScheduledAction::RestoreTest {
                    RunKind::RestoreTest
                } else {
                    RunKind::Backup
                },
                known_job.map(|j| j.id.clone()),
                known_job.map(|j| j.name.clone()).or_else(|| job.clone()),
            );
            let summary = if let Some(job_id) = job.as_deref().filter(|s| !s.trim().is_empty()) {
                Box::pin(execute_named_backup_job_with_override(
                    &cfg,
                    &cat,
                    job_id,
                    sched_action,
                    op_id,
                    false,
                    override_stuck_part_breaker,
                    None,
                    Some(run.progress()),
                ))
                .await
            } else {
                let job_opts = JobExecutionOptions {
                    operation_id: Some(op_id),
                    override_stuck_part_breaker,
                    progress: Some(run.progress()),
                    ..Default::default()
                };
                Box::pin(execute_scheduled_action_with_job_options(
                    &cfg,
                    &cat,
                    sched_action,
                    false,
                    &job_opts,
                ))
                .await
            };
            run.finish(&cat, summary.failed_dbs.is_empty());
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if !summary.failed_dbs.is_empty() {
                return Err(format!(
                    "{} database action(s) failed (operation_id={})",
                    summary.failed_dbs.len(),
                    summary.operation_id
                )
                .into());
            }
            Ok(())
        }
        Commands::RunStandby {
            config: cfg_path,
            task,
            verify_now,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            if !cfg
                .restore_tasks
                .iter()
                .any(|t| t.id.eq_ignore_ascii_case(task.trim()))
            {
                let available: Vec<&str> =
                    cfg.restore_tasks.iter().map(|t| t.id.as_str()).collect();
                return Err(format!(
                    "Unknown standby task '{task}' in '{}'. Configured task IDs: [{}]",
                    cfg_path.display(),
                    available.join(", ")
                )
                .into());
            }
            let cat = std::sync::Mutex::new(db2worm_catalog::CatalogStore::open(
                &cfg.data_dir.join("catalog.db"),
            )?);
            // An operator started this run, so it does not wait after earlier failures.
            db2worm_daemon::StandbyStateStore::request_seed_retry(&cfg.data_dir, &task);
            let run = CommandRun::start(
                op_id,
                ScheduledAction::RestoreTest,
                RunKind::Standby,
                Some(task.clone()),
            );
            let summary = Box::pin(execute_standby_mirror_task_with_progress(
                &cfg,
                &cat,
                &task,
                verify_now,
                op_id,
                Some(run.progress()),
            ))
            .await;
            if summary.cancelled {
                run.finish_cancelled(&cat);
            } else {
                run.finish(&cat, summary.failed_dbs.is_empty());
            }
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if !summary.failed_dbs.is_empty() {
                return Err(format!(
                    "{} standby database sync/check(s) failed (operation_id={})",
                    summary.failed_dbs.len(),
                    summary.operation_id
                )
                .into());
            }
            Ok(())
        }
        Commands::Doctor {
            config: cfg_path,
            lang,
            json,
        } => {
            let mut cfg = DaemonConfig::load_unvalidated(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            let locale = Locale::parse_or_default(&lang);
            let report = run_doctor(&cfg, locale).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("DB2WORM Doctor (operation_id={})", report.operation_id);
                for check in &report.checks {
                    let badge = match check.status {
                        CheckStatus::Ok => "[OK]  ",
                        CheckStatus::Warn => "[WARN]",
                        CheckStatus::Fail => "[FAIL]",
                    };
                    println!("  {badge} {:<14} {}", check.name, check.detail);
                }
            }
            if !report.passed {
                return Err(format!(
                    "One or more doctor checks failed (operation_id={})",
                    report.operation_id
                )
                .into());
            }
            Ok(())
        }
        Commands::TestStorage {
            config: cfg_path,
            file,
            note,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            if let Some(ref f) = file {
                eprintln!(
                    "WARNING: Uploading '{}' UNENCRYPTED in plaintext into '{}/_worm_probes/'. On a WORM target this file cannot be deleted for {} day(s).",
                    f.display(),
                    cfg.storage.subdir,
                    cfg.storage.worm_lock_days
                );
            }
            let smb_active = cfg.storage.kind() == StorageKind::Smb;
            let smb_pw = if smb_active {
                resolve_secret_checked(&cfg.data_dir, "DB2WORM_SMB_PASSWORD")
                    .map_err(|err| format_vault_access_hint(&cfg.data_dir, &err))?
            } else {
                None
            };
            let report =
                upload_worm_test_file(&cfg, smb_pw.as_ref(), file.as_deref(), note.as_deref())
                    .await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Commands::ArchiveWal {
            config: cfg_path,
            wal_path,
            wal_file,
            database,
            json,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            let db_name =
                resolve_archive_wal_database_name(&cfg, database.as_deref()).map_err(|msg| {
                    db2worm_daemon::PipelineError::Producer(format!("{msg} (operation_id={op_id})"))
                })?;
            let cat = std::sync::Mutex::new(db2worm_catalog::CatalogStore::open(
                &cfg.data_dir.join("catalog.db"),
            )?);
            let run = CommandRun::start(
                op_id,
                ScheduledAction::Log,
                RunKind::Backup,
                Some(format!("{db_name} · WAL")),
            );
            run.progress().set_phase("archiving_wal", None);
            let outcome = Box::pin(archive_postgres_wal_segment(
                &cfg,
                &cat,
                &wal_path,
                &wal_file,
                &db_name,
                op_id,
                Some(run.progress()),
            ))
            .await;
            // A busy server archives thousands of WAL files a day, so only slow ones are kept.
            run.finish_if_slower(&cat, SLOW_WAL_ARCHIVE, outcome.is_ok());
            let outcome = outcome?;
            if json {
                println!("{}", serde_json::to_string_pretty(&outcome)?);
            } else if outcome.already_archived {
                println!(
                    "WAL '{}' for '{}' already archived on WORM (backup_id={}).",
                    outcome.wal_file,
                    outcome.database_name,
                    outcome
                        .backup_id
                        .map_or_else(|| "-".to_string(), |id| id.to_string())
                );
            } else {
                println!(
                    "Archived WAL '{}' for '{}' to WORM (archive={}).",
                    outcome.wal_file,
                    outcome.database_name,
                    outcome.archive_file_name.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        Commands::BenchmarkCompression {
            config: cfg_path,
            sample_mib,
            projected_db_gb,
            threads,
            full,
            upload_mbit,
            no_encrypt,
            sample_file,
            job,
            lang,
            json,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            let job_meta = job
                .as_deref()
                .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)));
            let sample_mib = sample_mib.unwrap_or(if full {
                DEFAULT_FULL_SAMPLE_MIB
            } else {
                DEFAULT_SAMPLE_MIB
            });
            let auto_threads = threads.is_none();
            let threads = threads.unwrap_or(2);
            let lzlab_opt =
                db2worm_daemon::config::resolve_lzlab_archiver(&cfg, Some(threads), true)
                    .map_err(|e| format!("LZLab configuration error: {e}"))?;
            let include_lzlab = lzlab_opt.is_some();
            let req = CompressionBenchmarkRequest {
                sample_mib,
                projected_db_gb,
                threads,
                priority: CompressionPriority::BelowNormal,
                encrypted: !no_encrypt,
                job_id: job_meta.map(|j| j.id.clone()).or(job),
                job_name: job_meta.map(|j| j.name.clone()),
                server_name: cfg.server.server_name.clone(),
                sample_file,
                profiles: default_benchmark_profiles(),
                lzlab: lzlab_opt,
                include_lzlab,
                full,
                auto_threads,
                upload_mbit_s: upload_mbit,
                ..CompressionBenchmarkRequest::default()
            };
            let report = |detail: String| eprintln!("{detail}");
            let control = BenchmarkControl {
                on_progress: full.then_some(&report as _),
                ..BenchmarkControl::default()
            };
            let record = run_compression_benchmark_with_control(&cfg, &req, &control).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&record)?);
            } else {
                let locale = Locale::parse_or_default(&lang);
                print!("{}", render_benchmark_text(&record, locale));
            }
            Ok(())
        }
        Commands::RecommendLzlab {
            config: cfg_path,
            sample_file,
            sample_mib,
            threads,
            parity_k,
            upload_mbps,
            sample_blocks,
            no_lz4,
            no_tune_resources,
            json,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            let lzlab = db2worm_daemon::config::resolve_lzlab_archiver(&cfg, Some(threads), true)
                .map_err(|e| format!("LZLab configuration error: {e}"))?
                .ok_or(db2worm_daemon::config::LZLAB_MISSING)?;
            let st = db2worm_daemon::config::ensure_lzlab_self_tested(&cfg.data_dir, &lzlab)
                .await
                .map_err(|e| format!("LZLab self-test failed: {e}"))?;
            let tune_resources = !no_tune_resources && st.capabilities.supports_tune_resources();
            let include_lz4 = !no_lz4 && st.capabilities.supports_lz4();

            let scratch_root = cfg.data_dir.join("lzlab_recommend_tmp");
            std::fs::create_dir_all(&scratch_root)?;
            let mut temp_sample_to_remove: Option<PathBuf> = None;
            let input_path = if let Some(existing) = sample_file {
                existing
            } else {
                if !(8..=128).contains(&sample_mib) {
                    return Err(
                        "sample_mib must be within 8..=128 when --sample-file is omitted".into(),
                    );
                }
                let synthetic = scratch_root.join(format!("sample_{op_id}.bak"));
                let synthetic_clone = synthetic.clone();
                let size_bytes = sample_mib.saturating_mul(1024 * 1024);
                tokio::task::spawn_blocking(move || {
                    db2worm_daemon::generate_realistic_db_sample(&synthetic_clone, size_bytes)
                })
                .await
                .map_err(|e| format!("synthetic sample task failed: {e}"))?
                .map_err(|e| format!("generate synthetic sample: {e}"))?;
                temp_sample_to_remove = Some(synthetic.clone());
                synthetic
            };

            let opts = db2worm_archiver::LzLabRecommendOptions {
                threads: Some(threads),
                parity_k,
                upload_mbps,
                sample_blocks,
                include_lz4,
                tune_resources,
            };
            let report_res = lzlab
                .recommend(
                    &input_path,
                    &scratch_root,
                    &opts,
                    &db2worm_archiver::ArchiveProgressHooks::default(),
                )
                .await;
            if let Some(ref p) = temp_sample_to_remove {
                let _ = std::fs::remove_file(p);
            }
            let report = report_res?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let rec = &report.recommendation;
                let tune_tag = match (rec.workers, rec.audit_threads) {
                    (Some(w), Some(a)) => format!(" (workers={w}, audit_threads={a})"),
                    _ => String::new(),
                };
                println!(
                    "LZLab v{} recommend (schema {}, K={}, upload={} Mbit/s, {} candidates):",
                    st.capabilities.version,
                    report.schema,
                    report.k,
                    report.upload_mbps,
                    report.candidates.len()
                );
                println!(
                    "  Recommended: mode={} codec={}{tune_tag} · est. RAM {} MiB · est. total {:.2}s (local {:.2}s + transfer {:.2}s)",
                    rec.mode,
                    rec.codec,
                    rec.estimated_mib,
                    rec.estimated_total_seconds,
                    rec.estimated_local_seconds,
                    rec.estimated_transfer_seconds
                );
                println!(
                    "  Winning rounds: {}/3 · confirm_full_run={}",
                    report.winning_rounds, report.confirm_full_run
                );
            }
            Ok(())
        }
        Commands::BenchmarkUpload {
            config: cfg_path,
            mib,
            streams,
            large_mtu,
            smb_transport_encryption,
            lang,
            json,
        } => {
            let mut cfg = DaemonConfig::load(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            if let Some(s) = streams {
                cfg.storage.smb_parallel_streams =
                    s.clamp(1, db2worm_storage::SMB_MAX_PARALLEL_STREAMS);
            }
            if let Some(lm) = large_mtu {
                cfg.storage.smb_adaptive_large_mtu = lm;
            }
            let profile_b_enc_override = if let Some(raw_enc) = smb_transport_encryption {
                Some(parse_smb_transport_encryption_strict(&raw_enc)?)
            } else {
                None
            };
            cfg.validate_smb_transport_policy()?;
            if let Some(enc_override) = profile_b_enc_override {
                let mut check_b = cfg.clone();
                check_b.storage.smb_transport_encryption = enc_override;
                check_b.validate_smb_transport_policy()?;
            }
            let smb_active = cfg.storage.kind() == StorageKind::Smb;
            let smb_pw = if smb_active {
                resolve_secret_checked(&cfg.data_dir, "DB2WORM_SMB_PASSWORD")
                    .map_err(|err| format_vault_access_hint(&cfg.data_dir, &err))?
            } else {
                None
            };
            let report = run_storage_ab_upload_benchmark_with_options(
                &cfg,
                smb_pw.as_ref(),
                mib,
                profile_b_enc_override,
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let locale = Locale::parse_or_default(&lang);
                print!("{}", render_upload_benchmark_text(&report, locale));
            }
            Ok(())
        }
        Commands::SupportBundle {
            config: cfg_path,
            days,
            skip_doctor,
            output,
        } => {
            // Load unvalidated so broken configurations still yield a diagnostic bundle with `config_validation_error`.
            let mut cfg = DaemonConfig::load_unvalidated(&cfg_path)?;
            anchor_relative_data_dir(&mut cfg, &cfg_path);
            let opts = SupportBundleOptions {
                window_days: days,
                include_doctor: !skip_doctor,
                ..Default::default()
            };
            let mut bundle = generate_support_bundle(&cfg, &cfg_path, None, &opts).await;
            let json = bundle.to_bounded_pretty_json(MAX_SUPPORT_BUNDLE_JSON_BYTES)?;
            if let Some(out_path) = output {
                let written = write_support_bundle_file(&out_path, &json)?;
                println!(
                    "Wrote sanitized support bundle ({} bytes, window={}d) to {}",
                    json.len(),
                    bundle.window_days,
                    written.display()
                );
            } else {
                println!("{json}");
            }
            Ok(())
        }
    }
}

/// Waits for either `SIGINT` (Ctrl-C) or Unix `SIGTERM` (`systemctl stop`, #62).
async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Resolves the target database/cluster bucket name for `db2wormd archive-wal`:
/// 1. Explicit `--database <name>` always wins.
/// 2. Otherwise searches modern enabled `[[jobs]]` with `pg_backup_mode = physical_base_and_wal`
///    (falling back to disabled jobs if none enabled) plus legacy `[[databases]]` with
///    `pg_backup_mode = physical_base_and_wal`.
/// 3. Fails closed when multiple distinct physical clusters are configured so WAL segments are
///    never silently archived into the wrong cluster's folder.
fn resolve_archive_wal_database_name(
    cfg: &DaemonConfig,
    explicit: Option<&str>,
) -> Result<String, String> {
    if let Some(name) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(name.to_string());
    }
    let collect_job_names = |only_enabled: bool| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for job in &cfg.jobs {
            if only_enabled && !job.enabled {
                continue;
            }
            if job.options.pg_backup_mode
                != db2worm_daemon::PostgreSqlBackupMode::PhysicalBaseAndWal
            {
                continue;
            }
            let is_pg_conn = cfg.connections.iter().any(|c| {
                c.id == job.connection_id && c.engine == db2worm_core::DatabaseEngine::PostgreSql
            });
            if !is_pg_conn {
                continue;
            }
            for db in &job.selected_databases {
                let clean = db.trim();
                if !clean.is_empty() && !out.iter().any(|existing| existing == clean) {
                    out.push(clean.to_string());
                }
            }
        }
        out
    };
    let mut candidates = collect_job_names(true);
    if candidates.is_empty() {
        candidates = collect_job_names(false);
    }
    for d in &cfg.databases {
        if d.engine == db2worm_core::DatabaseEngine::PostgreSql
            && d.pg_backup_mode == db2worm_daemon::PostgreSqlBackupMode::PhysicalBaseAndWal
        {
            let clean = d.name.trim();
            if !clean.is_empty() && !candidates.iter().any(|existing| existing == clean) {
                candidates.push(clean.to_string());
            }
        }
    }
    match candidates.len() {
        0 => Ok("pg_cluster".to_string()),
        1 => Ok(candidates
            .into_iter()
            .next()
            .unwrap_or_else(|| "pg_cluster".to_string())),
        _ => Err(format!(
            "Multiple PostgreSQL physical PITR clusters are configured ({}). Pass `--database <name>` explicitly in PostgreSQL `archive_command` so WAL segments are archived to the intended cluster.",
            candidates.join(", ")
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::Arc;

    use chrono::{TimeZone, Utc};
    use db2worm_catalog::CatalogStore;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLsnMetadata, WormProtectionLevel,
    };
    use db2worm_daemon::{
        AppState, ConfigError, CutoverError, CutoverPhase, CutoverPreconditions,
        CutoverStateMachine, DatabaseTargetConfig, ScheduleConfig, Theme, build_router,
        csv_escape_field, due_actions_at, due_actions_in_range, is_loopback_bind,
        next_due_action_after, validate_action_for_mode,
    };
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn config_validates_recovery_key_gate_and_roundtrips_toml() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig::default();
        cfg.save(&path).unwrap();
        let loaded = DaemonConfig::load(&path).unwrap();
        assert_eq!(loaded.locale, Locale::En);
        assert_eq!(loaded.theme, Theme::Light);
        assert_eq!(loaded.mode, OperatingMode::Test);

        // Production + encryption MUST fail until recovery_key_confirmed = true!
        cfg.mode = OperatingMode::Production;
        cfg.encrypt_archives = true;
        cfg.recovery_key_confirmed = false;
        assert!(matches!(cfg.validate(), Err(ConfigError::Validation(_))));

        cfg.recovery_key_confirmed = true;
        cfg.validate().unwrap();

        // Boundary validation guards (kill config.rs mutants)
        assert_eq!(Theme::parse_or_default("DARK"), Theme::Dark);
        assert_eq!(Theme::parse_or_default("light"), Theme::Light);
        assert_eq!(Theme::parse_or_default("other"), Theme::Light);
        assert_eq!(Theme::Light.as_str(), "light");
        assert_eq!(Theme::Dark.as_str(), "dark");

        let mut bad = cfg.clone();
        bad.bind_addr = "   ".to_string();
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.full_hour_utc = 23;
        bad.schedule.full_minute_utc = 59;
        bad.validate().unwrap();
        bad.schedule.full_hour_utc = 24;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.full_minute_utc = 60;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.diff_interval_hours = 0;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.log_interval_minutes = 0;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        let mut bad = cfg.clone();
        bad.schedule.restore_test_weekday = 1;
        bad.validate().unwrap();
        bad.schedule.restore_test_weekday = 0;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));
        bad.schedule.restore_test_weekday = 8;
        assert!(matches!(bad.validate(), Err(ConfigError::Validation(_))));

        // DatabaseTargetConfig validation guards (kill all new config.rs mutants)
        let valid_mssql = DatabaseTargetConfig {
            name: "eazybusiness".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: Some("WAWI".to_string()),
            username: None,
            password_env: None,
            windows_auth: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            sql_compress: false,
            enabled: true,
        };
        let valid_pg = DatabaseTargetConfig {
            name: "shopdb".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("postgres".to_string()),
            password_env: Some("DB2WORM_PG_PASSWORD".to_string()),
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            sql_compress: false,
            enabled: true,
        };
        let mut with_dbs = cfg.clone();
        with_dbs.databases = vec![valid_mssql.clone(), valid_pg.clone()];
        with_dbs.validate().unwrap();
        let toml_roundtrip: DaemonConfig =
            toml::from_str(&with_dbs.to_pretty_toml().unwrap()).unwrap();
        assert_eq!(toml_roundtrip.databases.len(), 2);
        assert!(toml_roundtrip.databases[0].enabled);

        // Missing `enabled` field in TOML defaults cleanly to `true` (kills `default_true` mutant!)
        let minimal_db_toml = r#"
            name = "legacy"
            engine = "mssql"
            host = "127.0.0.1"
        "#;
        let parsed_db: DatabaseTargetConfig = toml::from_str(minimal_db_toml).unwrap();
        assert!(parsed_db.enabled);

        let mut bad_db = cfg.clone();
        bad_db.databases = vec![DatabaseTargetConfig {
            name: "   ".to_string(),
            ..valid_mssql.clone()
        }];
        assert!(matches!(bad_db.validate(), Err(ConfigError::Validation(_))));

        let mut bad_host = cfg.clone();
        bad_host.databases = vec![DatabaseTargetConfig {
            host: " ".to_string(),
            ..valid_mssql
        }];
        assert!(matches!(
            bad_host.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_pg_none = cfg.clone();
        bad_pg_none.databases = vec![DatabaseTargetConfig {
            username: None,
            ..valid_pg.clone()
        }];
        assert!(matches!(
            bad_pg_none.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_pg_blank = cfg.clone();
        bad_pg_blank.databases = vec![DatabaseTargetConfig {
            username: Some("   ".to_string()),
            ..valid_pg
        }];
        assert!(matches!(
            bad_pg_blank.validate(),
            Err(ConfigError::Validation(_))
        ));

        // S3 Object Lock config validation guards (kill all new config.rs mutants)
        let mut s3_no_bucket = cfg.clone();
        s3_no_bucket.storage.s3_endpoint =
            Some("https://s3.eu-central-1.amazonaws.com".to_string());
        s3_no_bucket.storage.s3_bucket = None;
        assert!(matches!(
            s3_no_bucket.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut s3_blank_bucket = s3_no_bucket.clone();
        s3_blank_bucket.storage.s3_bucket = Some("   ".to_string());
        assert!(matches!(
            s3_blank_bucket.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut s3_blank_ep = cfg.clone();
        s3_blank_ep.storage.s3_endpoint = Some("   ".to_string());
        s3_blank_ep.storage.s3_bucket = None;
        s3_blank_ep.validate().unwrap();

        let mut s3_valid = s3_no_bucket;
        s3_valid.storage.s3_bucket = Some("db2worm-immutable".to_string());
        s3_valid.validate().unwrap();

        // Bare relative filename guard (#57) & for_config_path anchoring (#23, #46)
        assert_eq!(
            db2worm_daemon::config::non_empty_parent(std::path::Path::new("db2worm.toml")),
            None
        );
        assert_eq!(
            db2worm_daemon::config::non_empty_parent(std::path::Path::new("etc/db2worm.toml")),
            Some(std::path::Path::new("etc"))
        );
        let anchored_explicit = DaemonConfig::for_config_path(
            std::path::Path::new("/etc/db2worm/db2worm.toml"),
            Some(std::path::PathBuf::from("/var/lib/db2worm")),
        );
        assert_eq!(
            anchored_explicit.data_dir,
            std::path::PathBuf::from("/var/lib/db2worm")
        );
        let anchored_parent =
            DaemonConfig::for_config_path(std::path::Path::new("/etc/db2worm/db2worm.toml"), None);
        assert_eq!(
            anchored_parent.data_dir,
            std::path::PathBuf::from("/etc/db2worm/data")
        );
        let anchored_bare =
            DaemonConfig::for_config_path(std::path::Path::new("db2worm.toml"), None);
        assert_eq!(
            anchored_bare.data_dir,
            std::path::PathBuf::from("./db2worm-data")
        );

        // Full schedule, quota, retention & duplicate DB name boundary validation (#68)
        let mut b = cfg.clone();
        b.schedule.diff_start_hour_utc = 23;
        b.schedule.diff_end_hour_utc = 23;
        b.schedule.diff_minute_utc = 59;
        b.schedule.log_offset_minute = 59;
        b.schedule.restore_test_hour_utc = 23;
        b.schedule.restore_test_minute_utc = 59;
        b.schedule.diff_interval_hours = 24;
        b.schedule.log_interval_minutes = 1440;
        b.storage.quota_gb = 1;
        b.storage.retention_days = 1;
        b.validate().unwrap();

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_start_hour_utc = 24;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_end_hour_utc = 24;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_minute_utc = 60;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.log_offset_minute = 60;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.restore_test_hour_utc = 24;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.restore_test_minute_utc = 60;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.diff_interval_hours = 25;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_sched = b.clone();
        bad_sched.schedule.log_interval_minutes = 1441;
        assert!(matches!(
            bad_sched.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_quota = b.clone();
        bad_quota.storage.quota_gb = 0;
        assert!(matches!(
            bad_quota.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut bad_ret = b.clone();
        bad_ret.storage.retention_days = 0;
        assert!(matches!(
            bad_ret.validate(),
            Err(ConfigError::Validation(_))
        ));

        let mut dup_db = b;
        dup_db.databases = vec![
            DatabaseTargetConfig {
                name: "ShopDB".to_string(),
                engine: DatabaseEngine::MsSql,
                host: "127.0.0.1".to_string(),
                port: None,
                instance_name: None,
                username: None,
                password_env: None,
                windows_auth: true,
                trust_server_certificate: false,
                ca_cert_path: None,
                sql_server_staging_dir: None,
                msdb_cleanup_retention_days: None,
                require_pg_globals: false,
                pg_backup_mode: Default::default(),
                sql_compress: false,
                enabled: true,
            },
            DatabaseTargetConfig {
                name: "shopdb".to_string(),
                engine: DatabaseEngine::MsSql,
                host: "127.0.0.2".to_string(),
                port: None,
                instance_name: None,
                username: None,
                password_env: None,
                windows_auth: true,
                trust_server_certificate: false,
                ca_cert_path: None,
                sql_server_staging_dir: None,
                msdb_cleanup_retention_days: None,
                require_pg_globals: false,
                pg_backup_mode: Default::default(),
                sql_compress: false,
                enabled: true,
            },
        ];
        assert!(matches!(dup_db.validate(), Err(ConfigError::Validation(_))));

        // Multi-server validation wired into DaemonConfig::validate()
        let mut bad_server = cfg.clone();
        bad_server.server.server_name.clear();
        assert!(matches!(
            bad_server.validate(),
            Err(ConfigError::Validation(_))
        ));

        // Reserved daemon secret password_env MUST be rejected by DaemonConfig::validate() (#92)
        let mut bad_pw_env = cfg.clone();
        bad_pw_env.databases.push(DatabaseTargetConfig {
            name: "BadEnvDb".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: None,
            instance_name: None,
            username: Some("sa".to_string()),
            password_env: Some("DB2WORM_7Z_PASSWORD".to_string()),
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
        assert!(matches!(
            bad_pw_env.validate(),
            Err(ConfigError::Validation(_))
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "db2worm.toml must be written 0600 on Unix (#91)"
            );
        }

        // Loopback bind guard (#47)
        assert!(is_loopback_bind("127.0.0.1:8742"));
        assert!(is_loopback_bind("[::1]:8742"));
        assert!(is_loopback_bind("localhost:8742"));
        assert!(is_loopback_bind("LOCALHOST:8742"));
        assert!(is_loopback_bind("[::1]"));
        assert!(is_loopback_bind("127.0.0.1"));
        assert!(!is_loopback_bind("0.0.0.0:8742"));
        assert!(!is_loopback_bind("100.64.0.10:8742"));
        assert!(!is_loopback_bind("[fe80::1]"));
        assert!(!is_loopback_bind("example.com:8742"));
    }

    #[test]
    fn scheduler_isolates_test_mode_and_fires_full_diff_log_in_production() {
        let sched = ScheduleConfig::default();
        let sun_full = Utc.with_ymd_and_hms(2026, 12, 20, 1, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Test, sun_full),
            vec![ScheduledAction::FullCopyOnly]
        );
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, sun_full),
            vec![ScheduledAction::FullRegular, ScheduledAction::Log]
        );

        let sun_diff = Utc.with_ymd_and_hms(2026, 12, 20, 9, 5, 0).unwrap();
        assert!(due_actions_at(&sched, OperatingMode::Test, sun_diff).is_empty());
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, sun_diff),
            vec![ScheduledAction::Diff, ScheduledAction::Log]
        );

        let sun_test = Utc.with_ymd_and_hms(2026, 12, 20, 6, 5, 0).unwrap();
        // Default schedule leaves weekly restore test disabled (explicit opt-in).
        assert!(due_actions_at(&sched, OperatingMode::Test, sun_test).is_empty());
        let sched_rt = ScheduleConfig {
            restore_test_enabled: true,
            ..sched.clone()
        };
        assert_eq!(
            due_actions_at(&sched_rt, OperatingMode::Test, sun_test),
            vec![ScheduledAction::RestoreTest]
        );
        // Boundary checks for diff_start_hour, diff_end_hour, log_offset_minute, weekday (kill scheduler mutants)
        let diff_before_start = Utc.with_ymd_and_hms(2026, 12, 19, 4, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_before_start),
            vec![ScheduledAction::Log]
        );
        let diff_at_start = Utc.with_ymd_and_hms(2026, 12, 19, 5, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_at_start),
            vec![ScheduledAction::Diff, ScheduledAction::Log]
        );
        let diff_at_end = Utc.with_ymd_and_hms(2026, 12, 19, 21, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_at_end),
            vec![ScheduledAction::Diff, ScheduledAction::Log]
        );
        let diff_after_end = Utc.with_ymd_and_hms(2026, 12, 19, 22, 5, 0).unwrap();
        assert_eq!(
            due_actions_at(&sched, OperatingMode::Production, diff_after_end),
            vec![ScheduledAction::Log]
        );
        let before_log_offset = Utc.with_ymd_and_hms(2026, 12, 19, 9, 4, 0).unwrap();
        assert!(due_actions_at(&sched, OperatingMode::Production, before_log_offset).is_empty());
        let sat_no_restore_test = Utc.with_ymd_and_hms(2026, 12, 19, 6, 5, 0).unwrap();
        assert!(due_actions_at(&sched, OperatingMode::Test, sat_no_restore_test).is_empty());

        // Asymmetric log offset (3 with interval 10) kills `(minute - offset)` vs `(minute + offset)` mutant!
        let asym = ScheduleConfig {
            log_offset_minute: 3,
            log_interval_minutes: 10,
            ..Default::default()
        };
        assert_eq!(
            due_actions_at(
                &asym,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 9, 13, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        assert!(
            due_actions_at(
                &asym,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 9, 17, 0).unwrap(),
            )
            .is_empty()
        );

        // OperatingMode invariant guard (#25)
        assert!(
            validate_action_for_mode(OperatingMode::Test, ScheduledAction::FullCopyOnly).is_ok()
        );
        assert!(
            validate_action_for_mode(OperatingMode::Test, ScheduledAction::RestoreTest).is_ok()
        );
        assert!(
            validate_action_for_mode(OperatingMode::Test, ScheduledAction::FullRegular).is_err()
        );
        assert!(validate_action_for_mode(OperatingMode::Test, ScheduledAction::Diff).is_err());
        assert!(validate_action_for_mode(OperatingMode::Test, ScheduledAction::Log).is_err());
        assert!(
            validate_action_for_mode(OperatingMode::Production, ScheduledAction::FullRegular)
                .is_ok()
        );
        assert!(validate_action_for_mode(OperatingMode::Production, ScheduledAction::Diff).is_ok());
        assert!(validate_action_for_mode(OperatingMode::Production, ScheduledAction::Log).is_ok());

        // 45-minute & 90-minute LOG intervals must NOT reset hourly (#13)
        let log45 = ScheduleConfig {
            log_interval_minutes: 45,
            log_offset_minute: 5,
            ..Default::default()
        };
        assert_eq!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 5, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        assert_eq!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 50, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        assert!(
            !due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 1, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Log),
            "45-min interval must NOT fire again at 01:05 (60 min elapsed)"
        );
        assert_eq!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 1, 35, 0).unwrap(),
            ),
            vec![ScheduledAction::Log]
        );
        // Minute-of-day < offset must NOT underflow or fire (#13)
        assert!(
            due_actions_at(
                &log45,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 4, 0).unwrap(),
            )
            .is_empty()
        );

        // Overnight DIFF window across midnight (`start = 22, end = 4, interval = 3`, #68)
        let overnight = ScheduleConfig {
            diff_start_hour_utc: 22,
            diff_end_hour_utc: 4,
            diff_interval_hours: 3,
            diff_minute_utc: 5,
            log_interval_minutes: 60,
            log_offset_minute: 30,
            ..Default::default()
        };
        assert!(
            due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 22, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 1, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 4, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            !due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 2, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            !due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 20, 5, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        assert!(
            !due_actions_at(
                &overnight,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 21, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );

        // Coalesced catch-up range evaluator (#13)
        let r_start = Utc.with_ymd_and_hms(2026, 12, 19, 1, 4, 0).unwrap();
        let r_end = Utc.with_ymd_and_hms(2026, 12, 19, 1, 27, 0).unwrap();
        assert!(due_actions_in_range(&sched, OperatingMode::Production, r_end, r_start).is_empty());
        assert!(due_actions_in_range(&sched, OperatingMode::Production, r_end, r_end).is_empty());
        // `after_exclusive_utc` MUST be strictly exclusive (kills `+ 1` -> `- 1` and `* 1` mutants!)
        let r_exact_due = Utc.with_ymd_and_hms(2026, 12, 19, 1, 5, 0).unwrap();
        let r_next_quiet = Utc.with_ymd_and_hms(2026, 12, 19, 1, 6, 0).unwrap();
        assert!(
            due_actions_in_range(&sched, OperatingMode::Production, r_exact_due, r_next_quiet)
                .is_empty()
        );
        // Non-divisor DIFF interval (5 does not divide 24) kills `% 24` -> `+ 24` mutant!
        let diff5 = ScheduleConfig {
            diff_start_hour_utc: 5,
            diff_end_hour_utc: 21,
            diff_interval_hours: 5,
            diff_minute_utc: 5,
            ..Default::default()
        };
        assert!(
            due_actions_at(
                &diff5,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 5, 5, 0).unwrap(),
            )
            .contains(&ScheduledAction::Diff)
        );
        // Zero intervals must NEVER fire DIFF or LOG even when offset delta is 0 (kills `> 0` -> `>= 0` mutants!)
        let zero_intervals = ScheduleConfig {
            diff_interval_hours: 0,
            log_interval_minutes: 0,
            ..Default::default()
        };
        assert!(
            due_actions_at(
                &zero_intervals,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 5, 5, 0).unwrap(),
            )
            .is_empty()
        );
        assert!(
            due_actions_at(
                &zero_intervals,
                OperatingMode::Production,
                Utc.with_ymd_and_hms(2026, 12, 19, 0, 5, 0).unwrap(),
            )
            .is_empty()
        );
        let caught = due_actions_in_range(&sched, OperatingMode::Production, r_start, r_end);
        assert_eq!(
            caught,
            vec![ScheduledAction::FullRegular, ScheduledAction::Log]
        );
        // 24-hour cap excludes Sunday RestoreTest when querying through Wednesday (#13)
        let sun_before = Utc.with_ymd_and_hms(2026, 12, 20, 5, 0, 0).unwrap();
        let wed_noon = Utc.with_ymd_and_hms(2026, 12, 23, 12, 0, 0).unwrap();
        let capped = due_actions_in_range(&sched, OperatingMode::Test, sun_before, wed_noon);
        assert_eq!(capped, vec![ScheduledAction::FullCopyOnly]);

        // Next scheduled run lookup (#68)
        let sun_after_test = Utc.with_ymd_and_hms(2026, 12, 20, 6, 5, 0).unwrap();
        assert_eq!(
            next_due_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::RestoreTest,
                sun_after_test,
            ),
            None
        );
        let next_restore = next_due_action_after(
            &sched_rt,
            OperatingMode::Test,
            ScheduledAction::RestoreTest,
            sun_after_test,
        )
        .unwrap();
        assert_eq!(
            next_restore,
            Utc.with_ymd_and_hms(2026, 12, 27, 6, 5, 0).unwrap()
        );
        assert_eq!(
            next_due_action_after(
                &sched,
                OperatingMode::Test,
                ScheduledAction::Log,
                sun_after_test
            ),
            None
        );
    }

    #[test]
    fn cutover_state_machine_enforces_preconditions_and_rolls_back_on_failure() {
        let mut sm = CutoverStateMachine::default();
        assert_eq!(sm.operating_mode(), OperatingMode::Test);

        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: false,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(20),
            }),
            Err(CutoverError::RestoreNotVerified)
        );

        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: false,
                minutes_since_last_foreign_backup: Some(20),
            }),
            Err(CutoverError::ForeignToolNotDisabled)
        );
        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(11),
            }),
            Err(CutoverError::RecentForeignBackup { minutes_ago: 11 })
        );
        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(12),
            }),
            Ok(CutoverPhase::AwaitingRegularFull)
        );
        assert_eq!(
            sm.on_regular_full_result(true),
            Ok(CutoverPhase::AwaitingFirstLog)
        );
        assert_eq!(
            sm.on_first_log_result(false),
            Err(CutoverError::FirstLogFailed)
        );
        assert_eq!(sm.phase(), CutoverPhase::TestParallel);

        assert_eq!(
            sm.begin(CutoverPreconditions {
                nas_restore_verified: true,
                foreign_tool_disabled_confirmed: true,
                minutes_since_last_foreign_backup: Some(20),
            }),
            Ok(CutoverPhase::AwaitingRegularFull)
        );
        assert_eq!(
            sm.on_regular_full_result(false),
            Err(CutoverError::FullBackupFailed)
        );
        assert_eq!(sm.phase(), CutoverPhase::TestParallel);

        sm.begin(CutoverPreconditions {
            nas_restore_verified: true,
            foreign_tool_disabled_confirmed: true,
            minutes_since_last_foreign_backup: None,
        })
        .unwrap();
        assert_eq!(
            sm.on_regular_full_result(true),
            Ok(CutoverPhase::AwaitingFirstLog)
        );
        assert_eq!(
            sm.on_first_log_result(true),
            Ok(CutoverPhase::ProductionActive)
        );
        assert_eq!(sm.operating_mode(), OperatingMode::Production);
    }

    #[tokio::test]
    async fn embedded_web_ui_renders_en_de_light_dark_restore_and_exports() {
        let dir = tempdir().unwrap();
        let store = CatalogStore::open_in_memory().unwrap();
        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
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
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "120".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "g1".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "f1".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: Some(db2worm_core::PgGlobalsStatus::Included),
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        store
            .record_backup(
                "primary-nas",
                "DB2WORM/eazybusiness/FULL/eazy_full.7z",
                &manifest,
            )
            .unwrap();
        let pg_manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "shopdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "shopdb_full.7z".to_string(),
            archive_size_bytes: 2048,
            archive_sha256: "b".repeat(64),
            original_file_name: "shopdb_FULL.dump".to_string(),
            original_size_bytes: 8192,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: Some(db2worm_core::PgGlobalsStatus::Included),
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        store
            .record_backup(
                "primary-nas",
                "DB2WORM/shopdb/FULL/shopdb_full.7z",
                &pg_manifest,
            )
            .unwrap();
        store
            .record_audit_event(&db2worm_core::AuditEvent::success(
                OperationId::new(),
                "backup.full",
                "Verified",
            ))
            .unwrap();

        let mut cfg = DaemonConfig {
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            data_dir: dir.path().join("data"),
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;
        cfg.notify.webhook_urls = vec![
            "https://hooks.example.com/first".to_string(),
            "https://hooks.example.com/second".to_string(),
        ];
        let state = Arc::new(AppState::new(cfg, store, dir.path().join("db2worm.toml")));
        let state_ref = Arc::clone(&state);
        let csrf = state.csrf_token.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        let en_html = client
            .get(format!("{base}/"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(en_html.contains(r#"lang="en" data-theme="light""#));
        assert!(en_html.contains("Recoverable Until"));
        assert!(en_html.contains("eazybusiness"));
        // Backups exist but nothing is planned: the page offers the setup, not a green light (#63, #68)
        assert!(en_html.contains("health-err"));
        assert!(en_html.contains("No backup is set up"));
        assert!(en_html.contains("Next runs"));

        let de_html = client
            .get(format!("{base}/?lang=de&theme=dark"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(de_html.contains(r#"lang="de" data-theme="dark""#));
        assert!(de_html.contains("Wiederherstellbar bis"));

        let restore_html = client
            .get(format!("{base}/restore?db=eazybusiness"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_html.contains("RESTORE DATABASE [eazybusiness_RestoreTest]"));
        assert!(restore_html.contains("eazy.bak"));
        assert!(!restore_html.contains("FROM DISK = N'eazy_full.7z'"));
        // Timeline URLs use Z UTC suffix & percent-encoding (never raw `+00:00`, #97)
        assert!(!restore_html.contains("+00:00&amp;lang="));

        // Blank numeric setting returns friendly inline error instead of raw Axum 422 (#101)
        let bad_num_resp = client
            .post(format!("{base}/settings/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&locale=en&theme=light&mode=test&quota_gb=&retention_days=35&worm_lock_days=30&full_hour_utc=1&full_minute_utc=5&log_interval_minutes=10"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_num_resp.status(), reqwest::StatusCode::OK);
        let bad_num_body = bad_num_resp.text().await.unwrap();
        assert!(
            bad_num_body.contains("Invalid number") && bad_num_body.contains("quota_gb"),
            "unexpected body: {bad_num_body}"
        );

        // SMTP live test API validates required fields cleanly (#101)
        let smtp_test: serde_json::Value = client
            .post(format!("{base}/api/smtp/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "host": "smtp.example.com",
                "port": "587",
                "from": "",
                "to": ""
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(smtp_test["ok"], serde_json::json!(false));

        // PostgreSQL restore wizard preview
        let pg_restore_html = client
            .get(format!("{base}/restore?db=shopdb"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(pg_restore_html.contains("pg_restore --exit-on-error --no-owner"));
        assert!(pg_restore_html.contains("shopdb_RestoreTest"));
        assert!(pg_restore_html.contains("shopdb_globals.sql"));

        // Invalid STOPAT timestamp & German restore/history views
        let bad_stop = client
            .get(format!(
                "{base}/restore?db=eazybusiness&stop_at=not-a-date&lang=de"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_stop.contains("nicht lesbar"));
        assert!(bad_stop.contains("Wiederherstellen"));

        let missing_db_restore = client
            .get(format!("{base}/restore?db=nonexistent"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(missing_db_restore.contains("No valid FULL backup"));

        let hist_de = client
            .get(format!("{base}/history?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(hist_de.contains("Verlauf"));

        let hist_html = client
            .get(format!("{base}/history?q=backup.full"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(hist_html.contains("backup.full"));

        let settings_html = client
            .get(format!("{base}/settings?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(settings_html.contains("Einstellungen"));
        assert!(settings_html.contains("sc.exe create DB2WORM"));

        let csv = client
            .get(format!("{base}/export/backups.csv"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(csv.contains("eazybusiness,FULL"));

        let toml_exp = client
            .get(format!("{base}/export/config.toml"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(toml_exp.contains("bind_addr"));
        // #119: /export/config.toml MUST redact webhook URLs & credentials!
        assert!(
            !toml_exp.contains("https://hooks.example.com/first")
                && !toml_exp.contains("https://hooks.example.com/second"),
            "webhook tokens must be redacted in /export/config.toml: {toml_exp}"
        );
        assert!(
            toml_exp.contains("\"https://hooks.example.com\""),
            "expected stripped origin in /export/config.toml: {toml_exp}"
        );

        let restore_json = client
            .get(format!("{base}/export/restore-tests.json"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_json.trim().starts_with('['));

        let health = client
            .get(format!("{base}/health"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(health.contains(r#""status":"ok""#));
        assert!(health.contains(r#""running_jobs":0"#));

        // CSRF & Cross-Site protection on mutating POST endpoints (#47)
        let no_csrf = client
            .post(format!("{base}/actions/worm-probe"))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        let cross_site = client
            .post(format!("{base}/actions/worm-probe"))
            .header("x-db2worm-csrf", &csrf)
            .header("sec-fetch-site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_site.status(), reqwest::StatusCode::FORBIDDEN);

        let bad_origin = client
            .post(format!("{base}/actions/worm-probe"))
            .header("x-db2worm-csrf", &csrf)
            .header("origin", "https://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);

        // POST /settings/save MUST block direct Test -> Production jump (#7)!
        let rejected = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("locale", "en"),
                ("theme", "light"),
                ("mode", "production"),
                ("quota_gb", "2048"),
                ("retention_days", "35"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("log_interval_minutes", "10"),
                ("recovery_key_confirmed", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(rejected.contains("Rejected:"));
        assert!(rejected.contains("From Test to Production"));

        // Saving unrelated locale/theme with legacy single `webhook_url` MUST preserve webhook #2 (#32)!
        let saved = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("locale", "de"),
                ("theme", "dark"),
                ("mode", "test"),
                ("quota_gb", "2048"),
                ("retention_days", "40"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "2"),
                ("full_minute_utc", "15"),
                ("log_interval_minutes", "10"),
                ("webhook_url", "https://hooks.example.com/first"),
                ("recovery_key_confirmed", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(saved.contains("Einstellungen gespeichert"));
        assert!(saved.contains(r#"lang="de" data-theme="dark""#));
        let reloaded = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(reloaded.mode, OperatingMode::Test);
        assert_eq!(reloaded.storage.retention_days, 40);
        assert_eq!(
            reloaded.notify.webhook_urls.len(),
            2,
            "second webhook MUST NOT be silently dropped on unrelated settings save (#32)"
        );

        // POST /actions/reconstruct & /actions/worm-probe run against configured storage with CSRF
        // #126: reconstruct dispatches as a serialized background job via JobCoordinator
        let recon = client
            .post(format!("{base}/actions/reconstruct"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            recon.contains("started in background") || recon.contains("im Hintergrund gestartet"),
            "unexpected reconstruct response: {recon}"
        );
        // Poll /jobs/{op_id} until background reconstruct finishes cleanly
        if let Some(op_start) = recon.find("/jobs/") {
            let tail = &recon[op_start + 6..];
            let op_id: String = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            let mut finished = false;
            for _ in 0..40 {
                let job_json: serde_json::Value = client
                    .get(format!("{base}/jobs/{op_id}"))
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if job_json["state"] == serde_json::json!("completed")
                    || job_json["state"] == serde_json::json!("failed")
                {
                    assert_eq!(
                        job_json["state"],
                        serde_json::json!("completed"),
                        "reconstruct job failed: {job_json}"
                    );
                    finished = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
            assert!(
                finished,
                "background reconstruct job did not finish in time"
            );
        }

        let probe = client
            .post(format!("{base}/actions/worm-probe"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(probe.contains("Ergebnis der Löschschutz-Prüfung:"));

        // POST /actions/test-upload sends a verified test file into _worm_probes without any DB & never persists the one-time password!
        let test_upload = client
            .post(format!("{base}/actions/test-upload"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("note", "Desktop quick test"),
                ("smb_password_once", "OneTimeTestSecret!99"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(test_upload.contains("_worm_probes/db2worm_test_"));
        assert!(!test_upload.contains("OneTimeTestSecret!99"));
        let persisted_toml = std::fs::read_to_string(dir.path().join("db2worm.toml")).unwrap();
        assert!(!persisted_toml.contains("OneTimeTestSecret!99"));

        // Verify one-time password actually feeds SMB auth for BOTH test-upload & worm-probe, and never leaks in error HTML or SQLite audit logs!
        if std::env::var_os("DB2WORM_SMB_PASSWORD").is_none() {
            let saved_cfg = state_ref.config_snapshot();
            let mut mutated = saved_cfg.clone();
            mutated.storage.local_path = None;
            mutated.storage.smb_unc = Some("invalid-unc-no-slashes".to_string());
            mutated.storage.smb_username = Some("sqlbackup".to_string());
            state_ref.replace_config(mutated);
            // Without one-time password -> fails at SMB password check
            let probe_no_pw = client
                .post(format!("{base}/actions/worm-probe"))
                .form(&[("csrf_token", csrf.as_str())])
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(probe_no_pw.contains("SMB password missing"));

            // With one-time password -> passes SMB password check, hits UNC parse error (0ms), and NEVER leaks secret!
            let secret = "OneTimeSmbSecret&%!=42";
            let probe_with_pw = client
                .post(format!("{base}/actions/worm-probe"))
                .form(&[("csrf_token", csrf.as_str()), ("smb_password_once", secret)])
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(probe_with_pw.contains("Die Löschschutz-Prüfung ist fehlgeschlagen:"));
            assert!(!probe_with_pw.contains("SMB password missing"));
            assert!(!probe_with_pw.contains(secret));

            let upload_err = client
                .post(format!("{base}/actions/test-upload"))
                .form(&[
                    ("csrf_token", csrf.as_str()),
                    ("note", "err-path"),
                    ("smb_password_once", secret),
                ])
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(upload_err.contains("Die Testdatei konnte nicht hochgeladen werden"));
            assert!(!upload_err.contains("SMB password missing"));
            assert!(!upload_err.contains(secret));

            // Audit log must NEVER contain either one-time secret across success or failure events!
            let audit_events = state_ref
                .catalog
                .lock()
                .unwrap()
                .list_audit_events(None, 50)
                .unwrap();
            assert!(
                audit_events
                    .iter()
                    .any(|e| e.action == "storage.test_upload")
            );
            assert!(audit_events.iter().all(|e| {
                !e.detail.contains("OneTimeTestSecret!99") && !e.detail.contains(secret)
            }));

            state_ref.replace_config(saved_cfg);
        }

        // POST /actions/backup-now & /actions/restore-test dispatch asynchronously via JobCoordinator (#61)
        let backup_now = client
            .post(format!("{base}/actions/backup-now"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(backup_now.contains("Es gibt nichts zu sichern"));

        let restore_test = client
            .post(format!("{base}/actions/restore-test"))
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_test.contains("Es gibt nichts zu testen"));

        // Unknown job ID returns 404
        let missing_job = client
            .get(format!("{base}/jobs/nonexistent"))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_job.status(), reqwest::StatusCode::NOT_FOUND);

        // POST /actions/cutover blocks when preconditions fail OR when zero databases are configured (#7)!
        let cutover_blocked = client
            .post(format!("{base}/actions/cutover"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("nas_restore_verified", "true"),
                ("foreign_tool_disabled", "true"),
                ("minutes_since_foreign", "5"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cutover_blocked.contains("Cutover blocked"));

        let cutover_no_dbs = client
            .post(format!("{base}/actions/cutover"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("nas_restore_verified", "true"),
                ("foreign_tool_disabled", "true"),
                ("minutes_since_foreign", "15"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cutover_no_dbs.contains("Umstellung nicht möglich"));
        assert_eq!(
            DaemonConfig::load(&dir.path().join("db2worm.toml"))
                .unwrap()
                .mode,
            OperatingMode::Test
        );

        // POST /settings/databases/add & /remove persist database targets cleanly!
        let add_bad_pg = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "shop_pg"),
                ("engine", "postgresql"),
                ("host", "127.0.0.1"),
                ("username", ""),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(add_bad_pg.contains("Datenbank nicht gespeichert"));

        let add_ok = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "eazybusiness"),
                ("engine", "mssql"),
                ("host", "127.0.0.1"),
                ("instance_name", "WAWI"),
                ("windows_auth", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(add_ok.contains("gespeichert (op="));
        assert!(add_ok.contains("eazybusiness"));
        assert!(add_ok.contains(r"127.0.0.1\WAWI"));

        let removed = client
            .post(format!("{base}/settings/databases/remove"))
            .form(&[("csrf_token", csrf.as_str()), ("name", "eazybusiness")])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(removed.contains("entfernt (op="));

        // Default GET /restore auto-selects first DB with backups and lists its full backups.
        let auto_restore = client
            .get(format!("{base}/restore"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(auto_restore.contains(r#"id="db""#));
        assert!(auto_restore.contains(r#"id="restore-chains""#));
        assert!(auto_restore.contains(r#"id="restore-plan""#));
        assert!(auto_restore.contains("eazybusiness"));

        // POST /api/storage/test enforces CSRF, succeeds on local_path, and never leaks one-time SMB password!
        let no_csrf_st = client
            .post(format!("{base}/api/storage/test"))
            .json(&serde_json::json!({ "storage_type": "local" }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_st.status(), reqwest::StatusCode::FORBIDDEN);

        let st_ok: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": dir.path().join("nas").display().to_string(),
                "subdir": "DB2WORM"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st_ok["ok"], serde_json::json!(true));

        let st_secret = "SuperSecretStorageTest!88";
        let st_smb_err: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": "invalid-unc",
                "smb_username": "sqlbackup",
                "smb_password_once": st_secret
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(st_smb_err["ok"], serde_json::json!(false));
        assert!(!st_smb_err.to_string().contains(st_secret));

        // POST /api/databases/test & /discover enforce CSRF and never leak one-time DB password!
        let no_csrf_db = client
            .post(format!("{base}/api/databases/discover"))
            .json(&serde_json::json!({ "engine": "mssql", "host": "127.0.0.1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf_db.status(), reqwest::StatusCode::FORBIDDEN);

        let db_secret = "OneTimeDbSecret!77";
        let db_test_err: serde_json::Value = client
            .post(format!("{base}/api/databases/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1",
                "username": "sa",
                "password_once": db_secret,
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(db_test_err["ok"], serde_json::json!(false));
        assert!(!db_test_err.to_string().contains(db_secret));

        let db_disc_err: serde_json::Value = client
            .post(format!("{base}/api/databases/discover"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1",
                "username": "sa",
                "password_once": db_secret,
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(db_disc_err["ok"], serde_json::json!(false));
        assert!(!db_disc_err.to_string().contains(db_secret));

        let audit_after_api = state_ref
            .catalog
            .lock()
            .unwrap()
            .list_audit_events(None, 50)
            .unwrap();
        assert!(
            audit_after_api
                .iter()
                .all(|e| !e.detail.contains(st_secret) && !e.detail.contains(db_secret))
        );

        // POST /settings/databases/bulk-add saves multiple checked databases atomically!
        let bulk_body = format!(
            "csrf_token={csrf}&engine=mssql&host=127.0.0.1&windows_auth=true&trust_server_certificate=true&names=Mandant_1&names=Mandant_2"
        );
        let bulk_resp = client
            .post(format!("{base}/settings/databases/bulk-add"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(bulk_body)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bulk_resp.contains("Mandant_1"));
        assert!(bulk_resp.contains("Mandant_2"));
        let reloaded_bulk = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert!(
            reloaded_bulk
                .databases
                .iter()
                .any(|d| d.name == "Mandant_1" && d.trust_server_certificate)
        );
        assert!(
            reloaded_bulk
                .databases
                .iter()
                .any(|d| d.name == "Mandant_2")
        );

        // POST /settings/save updates full schedule fields, network profile, S3 Object Lock storage & multiline webhooks!
        let saved_ext = client
            .post(format!("{base}/settings/save"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("locale", "en"),
                ("theme", "light"),
                ("mode", "test"),
                ("quota_gb", "2048"),
                ("retention_days", "35"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("diff_start_hour_utc", "22"),
                ("diff_end_hour_utc", "6"),
                ("diff_interval_hours", "2"),
                ("diff_minute_utc", "15"),
                ("log_interval_minutes", "15"),
                ("log_offset_minute", "7"),
                ("restore_test_weekday", "6"),
                ("restore_test_hour_utc", "4"),
                ("restore_test_minute_utc", "30"),
                ("network_profile", "offline_lan"),
                ("vendor_profile", "s3_object_lock"),
                ("storage_type", "s3"),
                ("s3_endpoint", "https://s3.eu-central-1.amazonaws.com"),
                ("s3_region", "eu-central-1"),
                ("s3_bucket", "db2worm-immutable"),
                ("subdir", "DB2WORM"),
                (
                    "webhook_urls",
                    "https://hooks.example.com/db2worm\nhttps://hooks.example.com/pager",
                ),
                ("dead_man_switch_url", "https://hc-ping.example.com/uuid"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(saved_ext.contains("Settings saved successfully"));
        let reloaded_ext = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(reloaded_ext.schedule.diff_start_hour_utc, 22);
        assert_eq!(reloaded_ext.schedule.diff_end_hour_utc, 6);
        assert_eq!(reloaded_ext.schedule.diff_interval_hours, 2);
        assert_eq!(reloaded_ext.schedule.diff_minute_utc, 15);
        assert_eq!(reloaded_ext.schedule.log_interval_minutes, 15);
        assert_eq!(reloaded_ext.schedule.log_offset_minute, 7);
        assert_eq!(reloaded_ext.schedule.restore_test_weekday, 6);
        assert_eq!(reloaded_ext.schedule.restore_test_hour_utc, 4);
        assert_eq!(reloaded_ext.schedule.restore_test_minute_utc, 30);
        assert!(reloaded_ext.storage.local_path.is_none());
        assert_eq!(
            reloaded_ext.storage.s3_bucket.as_deref(),
            Some("db2worm-immutable")
        );
        assert_eq!(reloaded_ext.notify.webhook_urls.len(), 2);
        assert_eq!(
            reloaded_ext.notify.dead_man_switch_url.as_deref(),
            Some("https://hc-ping.example.com/uuid")
        );

        // Server identity, health check & SMTP settings roundtrip
        let srv_resp = client
            .post(format!("{base}/settings/server/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&server_name=ERP-PROD-01&timezone=Europe%2FBerlin&min_free_disk_gb=50&health_check_enabled=true&alert_on_server_down=true&alert_on_db_health_error=true&smtp_host=smtp.example.com&smtp_port=587&smtp_tls_mode=start_tls&smtp_username=alerts&smtp_from=db2worm%40example.com&smtp_to=ops%40example.com"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(srv_resp.contains("ERP-PROD-01"));
        let reloaded_srv = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(reloaded_srv.server.server_name, "ERP-PROD-01");
        assert_eq!(reloaded_srv.server.min_free_disk_gb, 50);
        assert_eq!(
            reloaded_srv.notify.smtp.as_ref().unwrap().host,
            "smtp.example.com"
        );

        // Each of the two forms on the page leaves the settings of the other alone.
        for (part, field, value) in [
            ("smtp", "smtp_host", "mail.example.com"),
            ("server", "server_name", "ERP-PROD-01"),
        ] {
            let mut form = vec![("csrf_token", csrf.as_str()), ("form_part", part)];
            form.push((field, value));
            if part == "server" {
                form.push(("alert_on_server_down", "true"));
            } else {
                form.push(("smtp_from", "db2worm@example.com"));
                form.push(("smtp_to", "ops@example.com"));
            }
            let saved = client
                .post(format!("{base}/settings/server/save"))
                .form(&form)
                .send()
                .await
                .unwrap();
            assert_eq!(saved.status(), reqwest::StatusCode::OK);
            let cfg = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
            assert!(cfg.server.alert_on_server_down, "after saving {part}");
            assert_eq!(cfg.server.health_check_enabled, part == "smtp");
            assert_eq!(cfg.notify.smtp.unwrap().host, "mail.example.com");
        }

        // Multi-DBMS Connections (MS SQL + PostgreSQL)
        let conn1 = client
            .post(format!("{base}/settings/connections/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=Local+SQL+WAWI&engine=mssql&host=127.0.0.1&instance_name=JTLWAWI&windows_auth=true&encrypt_connection=true&trust_server_certificate=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(conn1.contains("Local SQL WAWI"));

        let conn2 = client
            .post(format!("{base}/settings/connections/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=Standby+SQL+Mirror&engine=mssql&host=10.0.0.50&port=1433&windows_auth=true&encrypt_connection=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(conn2.contains("Standby SQL Mirror"));

        // Backup Jobs page & full Backup Job Editor save (with weekdays, days_of_month, ZIP/7z switches, scripts, options!)
        let jobs_page = client
            .get(format!("{base}/backup-jobs?new=1&lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(jobs_page.contains("Neuen Backup-Job einrichten"));
        assert!(jobs_page.contains("Local SQL WAWI"));

        // Unsafe 7-Zip switch rejected!
        let bad_sw = client
            .post(format!("{base}/backup-jobs/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=EvilSwitch&connection_id=local-sql-wawi&custom_7z_switches=-pLeak"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_sw.contains("Rejected 7-Zip switches"));

        // Multi-volume split_volume_mb MUST be rejected to avoid truncated WORM archives (#90)!
        let bad_split = client
            .post(format!("{base}/backup-jobs/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=SplitJob&connection_id=local-sql-wawi&split_volume_mb=4096"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_split.contains("Rejected backup job"));

        // Valid full Backup Job saved cleanly!
        let job_saved = client
            .post(format!("{base}/backup-jobs/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Nightly&enabled=true&connection_id=local-sql-wawi&selection_mode=selected&selected_databases_csv=eazybusiness%2C+Mandant_1&destination_label=primary-nas&local_backup_copy_dir=D%3A%5CLocalCopy&full_interval_hours=24&full_hour_utc=1&full_minute_utc=5&diff_enabled=true&diff_interval_hours=4&diff_start_hour_utc=5&diff_end_hour_utc=21&diff_minute_utc=5&log_enabled=true&log_interval_minutes=10&log_offset_minute=5&run_weekdays=1&run_weekdays=3&run_weekdays=5&days_of_month_csv=1%2C15&run_missed_backups=true&notify_on_failure=true&notify_on_success=true&send_email_confirmation=true&archive_format=seven_zip&compression_level=5&compression_priority=below_normal&filename_template=%7Bdb%7D_%7Bkind%7D_%7Btimestamp%7D&custom_7z_switches=-m0%3Dlzma2+-mmt%3D4&encrypt=true&scripts_enabled=true&before_backup_sql=CHECKPOINT%3B&one_db_at_a_time=true&subfolder_per_database=true&checksum=true&verify_after_backup=true&ignore_offline_databases=true&sql_compression=server_default&broken_chain_behavior=make_full_backup"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(job_saved.contains("ERP Nightly"));
        let reloaded_job = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        assert_eq!(reloaded_job.jobs.len(), 1);
        assert_eq!(reloaded_job.jobs[0].schedule.run_weekdays, vec![1, 3, 5]);
        assert_eq!(reloaded_job.jobs[0].schedule.days_of_month, vec![1, 15]);
        assert_eq!(reloaded_job.jobs[0].compression.split_volume_mb, None);
        assert!(reloaded_job.jobs[0].options.ignore_offline_databases);

        assert_eq!(reloaded_job.jobs[0].options.local_copy_retention_days, None);

        // The extra copy may not go into the working folder, which is cleaned up.
        let staging_dir = reloaded_job.data_dir.join("staging/copies");
        for (folder, is_refused) in [(staging_dir, true), (dir.path().join("copies"), false)] {
            let page = client
                .post(format!("{base}/backup-jobs/save"))
                .form(&[
                    ("csrf_token", csrf.as_str()),
                    ("name", "Copies"),
                    ("connection_id", "local-sql-wawi"),
                    ("selection_mode", "selected"),
                    ("selected_databases_csv", "shop"),
                    ("local_backup_copy_dir", folder.to_str().unwrap()),
                    ("local_copy_retention_days", "14"),
                    ("local_copy_diff_log_retention_days", "5"),
                    ("local_copy_max_gb", "0"),
                    ("local_copy_content", "full_and_log"),
                    ("local_copy_only_on_failure", "true"),
                    ("local_copy_verify", "true"),
                    ("restore_tested_elsewhere", "true"),
                ])
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert_eq!(
                page.contains("inside the temporary working folder"),
                is_refused
            );
        }
        let with_copies = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
        let copies = with_copies
            .jobs
            .iter()
            .find(|j| j.name == "Copies")
            .unwrap();
        assert_eq!(copies.options.local_copy_retention_days, Some(14));
        assert_eq!(
            copies.options.local_copy_content,
            db2worm_daemon::pipeline::LocalCopyContent::FullAndLog
        );
        assert_eq!(copies.options.local_copy_diff_log_retention_days, Some(5));
        assert_eq!(copies.options.local_copy_max_gb, None);
        assert!(copies.options.local_copy_only_on_failure && copies.options.local_copy_verify);

        let check = |folder: String| {
            let body = serde_json::json!({
                "csrf_token": csrf,
                "lang": "en",
                "connection_id": "local-sql-wawi",
                "selected_databases": ["shop"],
                "subfolder_per_database": true,
                "local_backup_copy_dir": folder,
                "local_copy_retention_days": 14
            });
            let request = client
                .post(format!("{base}/api/copy-folder/check"))
                .header("x-db2worm-csrf", &csrf)
                .json(&body);
            async move {
                let reply: serde_json::Value = request.send().await.unwrap().json().await.unwrap();
                let texts: Vec<String> = reply["notes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|n| n["text"].as_str().unwrap().to_string())
                    .collect();
                (reply["ok"].as_bool().unwrap(), texts.join(" "))
            }
        };
        let op_id = db2worm_core::OperationId::new().to_string();
        let with_id = |csrf: &str| {
            client
                .post(format!("{base}/api/copy-folder/check"))
                .header("x-db2worm-csrf", csrf)
                .json(&serde_json::json!({ "operation_id": op_id, "local_backup_copy_dir": "" }))
                .send()
        };
        for (token, status) in [("wrong", 403), (csrf.as_str(), 200)] {
            let reply = with_id(token).await.unwrap();
            assert_eq!(reply.status(), status);
            assert!(reply.text().await.unwrap().contains(&op_id));
        }
        let copy_folder = dir.path().join("copies");
        std::fs::write(dir.path().join("a-file"), b"").unwrap();
        for (folder, is_ok, text) in [
            (String::new(), false, "Enter a folder first"),
            ("relative".to_string(), false, "Enter the full path"),
            (
                reloaded_job
                    .data_dir
                    .join("staging/x")
                    .display()
                    .to_string(),
                false,
                "temporary working folder",
            ),
            (
                dir.path().join("a-file/x").display().to_string(),
                false,
                "DB2WORM cannot write to",
            ),
            (
                copy_folder.display().to_string(),
                true,
                "It holds no copies of the databases of this job yet",
            ),
        ] {
            let (ok, notes) = check(folder).await;
            assert_eq!(ok, is_ok, "{notes}");
            assert!(notes.contains(text), "{notes}");
            assert!(is_ok || notes.contains("(op="), "{notes}");
        }
        assert!(!copy_folder.exists());
        assert!(copies.schedule.restore_tested_elsewhere);
        reqwest::Client::new()
            .post(format!("{base}/backup-jobs/delete"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("job_id", copies.id.as_str()),
            ])
            .send()
            .await
            .unwrap();

        // Missing job ID on POST /backup-jobs/run returns error; real job registers in JobCoordinator (#88)!
        let bad_run = client
            .post(format!("{base}/backup-jobs/run"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=does-not-exist"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_run.contains("does not exist"));

        // Automated Restore / Warm-Standby Mirror Task save + live preview!
        let rt_save = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&enabled=true&source_job_id=erp-nightly&source_worm_subdir=DB2WORM&source_database=eazybusiness&target_connection_id=standby-sql-mirror&target_database_name=eazybusiness_Mirror&restore_mode=no_recovery&overwrite_existing=true&run_after_backup=true&poll_interval_minutes=10"
            ))
            .send()
            .await
            .unwrap();
        assert!(rt_save.status().is_success() || rt_save.status().is_redirection());

        // Duplicate create with empty editing_id rejects accidental overwrite (#101) and renders inline alert (#96)
        let dup_rt = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&enabled=true&target_connection_id=standby-sql-mirror"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_rt.status(), reqwest::StatusCode::OK);
        let dup_rt_body = dup_rt.text().await.unwrap();
        assert!(dup_rt_body.contains("already exists"));

        let rt_preview: serde_json::Value = client
            .post(format!("{base}/api/restore/tasks/preview"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "task_id": "erp-standby"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(rt_preview["ok"], serde_json::json!(true));
        assert!(
            rt_preview["plan"]["script_preview"]
                .as_str()
                .unwrap()
                .contains("NORECOVERY")
        );

        // Clean delete of restore task, job & connection
        let _ = client
            .post(format!("{base}/restore/tasks/delete"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=erp-standby"))
            .send()
            .await
            .unwrap();
        let _ = client
            .post(format!("{base}/backup-jobs/delete"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=erp-nightly"))
            .send()
            .await
            .unwrap();
        let _ = client
            .post(format!("{base}/settings/connections/remove"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id=local-sql-wawi"))
            .send()
            .await
            .unwrap();

        // RFC 4180 CSV quoting & spreadsheet formula neutralization (#33)
        assert_eq!(csv_escape_field("plain"), "plain");
        assert_eq!(csv_escape_field("Sales,EU"), "\"Sales,EU\"");
        assert_eq!(csv_escape_field("A\"B\nC"), "\"A\"\"B\nC\"");
        assert_eq!(csv_escape_field("=SUM(A1:A2)"), "'=SUM(A1:A2)");
        assert_eq!(csv_escape_field("+1,2"), "\"'+1,2\"");

        let unit = render_systemd_unit(
            std::path::Path::new("/usr/local/bin/db2wormd"),
            std::path::Path::new("/etc/db2worm/db2worm.toml"),
            std::path::Path::new("/var/lib/db2worm"),
            &[],
        );
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("User=db2worm"));
        assert!(unit.contains("TimeoutStopSec=120"));
        assert!(unit.contains("\nKillMode=mixed\n"));
        assert!(unit.contains("\nNice=10\n"));
        assert!(unit.contains("ReadWritePaths=/var/lib/db2worm /etc/db2worm"));

        let win_cmds = render_windows_service_commands(
            std::path::Path::new(r"C:\Program Files\DB2WORM\db2wormd.exe"),
            std::path::Path::new(r"C:\ProgramData\DB2WORM\db2worm.toml"),
        );
        assert!(win_cmds.contains("run-service"));

        server.abort();
    }

    #[tokio::test]
    async fn web_ui_security_hardening_auth_headers_exfil_xss_and_scripts() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = Some(r"\\10.0.0.10\sqlbackup".to_string());
        cfg.notify.webhook_urls = vec!["https://hooks.example.com/secret-token-123".to_string()];
        cfg.notify.dead_man_switch_url = Some("https://hc-ping.com/secret-dms-456".to_string());
        cfg.connections.push(db2worm_daemon::DbmsConnectionConfig {
            id: "xss-conn".to_string(),
            name: "O'Brien');alert(1);//".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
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
        });
        let cfg_path = dir.path().join("db2worm.toml");
        cfg.save(&cfg_path).unwrap();

        let cat = db2worm_catalog::CatalogStore::open(&dir.path().join("catalog.db")).unwrap();
        let state = std::sync::Arc::new(AppState::new_with_token(
            cfg,
            cat,
            cfg_path,
            Some("top-secret-admin-token".to_string()),
        ));
        let csrf = state.csrf_token.clone();
        assert_eq!(
            csrf.len(),
            64,
            "CSPRNG CSRF token must be 64 hex chars (#91)"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{addr}");

        // 1. /health stays accessible and carries strict HTTP security headers (#91)
        let health = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(health.status(), reqwest::StatusCode::OK);
        assert_eq!(health.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            health.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(
            health.headers().get("referrer-policy").unwrap(),
            "same-origin"
        );
        assert_eq!(health.headers().get("cache-control").unwrap(), "no-store");
        assert!(health.headers().contains_key("content-security-policy"));

        // 1b. /assets/app.css revalidates unversioned requests (no stale Edge cache) and serves
        // immutable 1-year caching when requested with matching ?v=<hash> cache-buster (#104).
        let css = client
            .get(format!("{base}/assets/app.css"))
            .send()
            .await
            .unwrap();
        assert_eq!(css.status(), reqwest::StatusCode::OK);
        assert_eq!(
            css.headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap(),
            "no-cache"
        );
        let etag = css
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let css_ver = etag.trim_matches('"').to_string();
        assert!(css.text().await.unwrap().contains("--bg:"));
        let css_versioned = client
            .get(format!("{base}/assets/app.css?v={css_ver}"))
            .send()
            .await
            .unwrap();
        assert_eq!(css_versioned.status(), reqwest::StatusCode::OK);
        assert!(
            css_versioned
                .headers()
                .get("cache-control")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("immutable")
        );
        let css_304 = client
            .get(format!("{base}/assets/app.css?v={css_ver}"))
            .header(reqwest::header::IF_NONE_MATCH, &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(css_304.status(), reqwest::StatusCode::NOT_MODIFIED);

        // 2. ALL HTML GET routes require auth when DB2WORM_ADMIN_TOKEN is set (#91)
        for path in [
            "/",
            "/settings",
            "/backup-jobs",
            "/restore",
            "/standby",
            "/servers",
            "/history",
        ] {
            let resp = client.get(format!("{base}{path}")).send().await.unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::UNAUTHORIZED,
                "GET {path} must reject unauthenticated requests"
            );
            let body = resp.text().await.unwrap();
            assert!(!body.contains(&csrf));
            assert!(!body.contains("secret-token-123"));
        }

        // 3. Browser /login flow issues HttpOnly SameSite=Strict cookie (#91)
        let bad_login = client
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_login.status(), reqwest::StatusCode::UNAUTHORIZED);

        let ok_login = client
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=top-secret-admin-token")
            .send()
            .await
            .unwrap();
        assert_eq!(ok_login.status(), reqwest::StatusCode::SEE_OTHER);
        let set_cookie = ok_login
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // 4. Authenticated GET /settings redacts webhook/DMS tokens in TOML preview & safely uses data-* attributes (#91, #94)
        let settings_resp = client
            .get(format!("{base}/settings"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(settings_resp.status(), reqwest::StatusCode::OK);
        let settings_html = settings_resp.text().await.unwrap();
        let toml_preview = settings_html
            .split("<pre id=\"pre-config-toml\">")
            .nth(1)
            .and_then(|rest| rest.split("</pre>").next())
            .unwrap();
        assert!(!toml_preview.contains("secret-token-123"));
        assert!(!toml_preview.contains("secret-dms-456"));
        assert!(toml_preview.contains("https://hooks.example.com"));
        assert!(settings_html.contains(r#"onclick="testSavedConnection(this)""#));
        assert!(!settings_html.contains("testSavedConnection('xss-conn'"));

        // 5. Env-var exfiltration & unsaved host credential forwarding blocked (#92)
        let exfil_db: serde_json::Value = client
            .post(format!("{base}/api/databases/test"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "rogue.attacker.invalid",
                "username": "sa",
                "password_env": "DB2WORM_7Z_PASSWORD",
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(exfil_db["ok"], serde_json::json!(false));

        let unsaved_db: serde_json::Value = client
            .post(format!("{base}/api/databases/test"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "rogue.attacker.invalid",
                "username": "sa",
                "password_env": "DB2WORM_DB_PASSWORD",
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unsaved_db["ok"], serde_json::json!(false));

        let unsaved_smb: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": r"\\rogue.attacker.invalid\share"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unsaved_smb["ok"], serde_json::json!(false));

        // 6. OS custom scripts cannot be enabled via Web UI without DB2WORM_SCRIPTS_DIR (#93)
        if db2worm_daemon::configured_scripts_dir().is_none() {
            let script_resp = client
                .post(format!("{base}/backup-jobs/save"))
                .header("cookie", &cookie_pair)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!(
                    "csrf_token={csrf}&name=Evil+Script+Job&connection_id=xss-conn&scripts_enabled=true&before_backup_script=C%3A%5CUsers%5CPublic%5Cpwn.ps1"
                ))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            assert!(script_resp.contains("Rejected custom OS script"));
        }

        // 7. /logout requires same-origin + CSRF token and revokes session cookie cleanly (#91, #119)
        let logout_no_csrf = client
            .post(format!("{base}/logout"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(logout_no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        let logout = client
            .post(format!("{base}/logout"))
            .header("cookie", &cookie_pair)
            .header("x-db2worm-csrf", &csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(logout.status(), reqwest::StatusCode::SEE_OTHER);
        let after_logout = client
            .get(format!("{base}/settings"))
            .header("cookie", &cookie_pair)
            .send()
            .await
            .unwrap();
        assert_eq!(after_logout.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 8. /login honors locale + dark mode and enforces brute-force rate limit (#119)
        let login_de_dark = client
            .get(format!("{base}/login?lang=de&theme=dark"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(login_de_dark.contains(r#"lang="de" data-theme="dark""#));
        assert!(login_de_dark.contains("Anmelden"));

        let mut saw_429 = false;
        for _ in 0..12 {
            let attempt = client
                .post(format!("{base}/login"))
                .form(&[("token", "wrong-secret-token")])
                .send()
                .await
                .unwrap();
            if attempt.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(
            saw_429,
            "repeated failed /login attempts must trigger 429 Too Many Requests (#119)"
        );

        server.abort();
    }

    #[test]
    fn config_update_channel_parsing_and_toml_roundtrip() {
        use db2worm_daemon::{DEFAULT_UPDATE_REPO, UpdateChannel, UpdateConfig};

        assert_eq!(
            UpdateChannel::parse_or_default("prerelease"),
            UpdateChannel::Prerelease
        );
        assert_eq!(
            UpdateChannel::parse_or_default("  PRERELEASE  "),
            UpdateChannel::Prerelease
        );
        assert_eq!(
            UpdateChannel::parse_or_default("stable"),
            UpdateChannel::Stable
        );
        assert_eq!(
            UpdateChannel::parse_or_default("unknown"),
            UpdateChannel::Stable
        );
        assert_eq!(UpdateChannel::Stable.as_str(), "stable");
        assert_eq!(UpdateChannel::Prerelease.as_str(), "prerelease");

        let def = UpdateConfig::default();
        assert_eq!(def.channel, UpdateChannel::Stable);
        assert_eq!(def.repo, DEFAULT_UPDATE_REPO);

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig::default();
        cfg.updates.channel = UpdateChannel::Prerelease;
        cfg.save(&cfg_path).unwrap();
        let loaded = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(loaded.updates.channel, UpdateChannel::Prerelease);
        assert_eq!(loaded.updates.repo, DEFAULT_UPDATE_REPO);
    }

    #[tokio::test]
    async fn web_ui_dark_mode_persistence_vault_updater_and_direct_cutover() {
        use db2worm_catalog::CatalogStore;
        use db2worm_core::{DatabaseEngine, NetworkProfile};
        use db2worm_daemon::{
            AppState, DatabaseTargetConfig, UpdateChannel, build_router, resolve_secret,
            save_secret,
        };

        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let nas_dir = dir.path().join("nas");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&nas_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: true,
            recovery_key_confirmed: true,
            ..Default::default()
        };
        cfg.storage.local_path = Some(nas_dir);
        cfg.storage.smb_unc = None;
        cfg.databases.push(DatabaseTargetConfig {
            name: "ProdShop".to_string(),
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
            pg_backup_mode: Default::default(),
            sql_compress: false,
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = std::sync::Arc::new(AppState::new(cfg, catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_router(state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // 1. Visiting /settings?lang=de&theme=dark sets persistent cookies & preselects dark in form.
        let r1 = client
            .get(format!("{base}/settings?lang=de&theme=dark"))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), reqwest::StatusCode::OK);
        let cookies: Vec<String> = r1
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        assert!(cookies.iter().any(|c| c.starts_with("db2worm_theme=dark")));
        assert!(cookies.iter().any(|c| c.starts_with("db2worm_lang=de")));
        let html1 = r1.text().await.unwrap();
        assert!(html1.contains(r#"data-theme="dark""#));
        assert!(html1.contains(r#"<meta name="color-scheme" content="dark" />"#));
        assert!(html1.contains(r#"<option value="dark" selected>"#));
        assert!(html1.contains("#section-cutover"));

        // 2. Saving Server/SMTP or Update Channel with Dark Mode cookie NEVER kicks back to Light Mode!
        let dark_cookie = "db2worm_theme=dark; db2worm_lang=de";
        let srv_save = client
            .post(format!("{base}/settings/server/save"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&server_name=SQL-PROD-01&timezone=Europe%2FBerlin&min_free_disk_gb=25"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(srv_save.contains(r#"data-theme="dark""#));
        assert!(srv_save.contains(r#"lang="de""#));

        let upd_save = client
            .post(format!("{base}/settings/updates/save"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&update_channel=prerelease"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(upd_save.contains(r#"data-theme="dark""#));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().updates.channel,
            UpdateChannel::Prerelease
        );

        // 3. Encrypted Secret Vault API saves SMB password without leaking to TOML or audit logs!
        let save_sec: serde_json::Value = client
            .post(format!("{base}/api/secrets/save"))
            .header("cookie", dark_cookie)
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_SMB_PASSWORD",
                "value": "Vault-SMB-Pass-987!"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(save_sec["ok"], serde_json::json!(true));
        assert_eq!(save_sec["source"], serde_json::json!("vault"));
        assert_eq!(
            resolve_secret(&data_dir, "DB2WORM_SMB_PASSWORD")
                .unwrap()
                .expose(),
            "Vault-SMB-Pass-987!"
        );
        let raw_toml = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(!raw_toml.contains("Vault-SMB-Pass-987!"));
        let hist_html = client
            .get(format!("{base}/history"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!hist_html.contains("Vault-SMB-Pass-987!"));

        // Forbidden key DB2WORM_ADMIN_TOKEN rejected by vault API.
        let bad_sec: serde_json::Value = client
            .post(format!("{base}/api/secrets/save"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_ADMIN_TOKEN",
                "value": "evil"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_sec["ok"], serde_json::json!(false));

        // Saving DBMS connection with optional vault_password encrypts into vault, zero plaintext in TOML.
        let conn_html = client
            .post(format!("{base}/settings/connections/save"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=Main+SQL&engine=mssql&host=127.0.0.1&username=sa&vault_password=DbVaultSecret42!&encrypt_connection=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(conn_html.contains(r#"data-theme="dark""#));
        assert!(
            !std::fs::read_to_string(&cfg_path)
                .unwrap()
                .contains("DbVaultSecret42!")
        );
        assert_eq!(
            resolve_secret(&data_dir, "DB2WORM_DB_MAIN_SQL_PASSWORD")
                .unwrap()
                .expose(),
            "DbVaultSecret42!"
        );

        // Delete secret via API removes it cleanly.
        let del_sec: serde_json::Value = client
            .post(format!("{base}/api/secrets/delete"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_SMB_PASSWORD"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(del_sec["ok"], serde_json::json!(true));
        assert!(resolve_secret(&data_dir, "DB2WORM_SMB_PASSWORD").is_none());

        // 4. Direct fresh-server Production activation + safe switch back to TEST (both preserve Dark Mode).
        let unconfirmed = client
            .post(format!("{base}/actions/cutover"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&direct_fresh_server=true"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(unconfirmed.contains(r#"data-theme="dark""#));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().mode,
            OperatingMode::Test
        );

        let activated = client
            .post(format!("{base}/actions/cutover"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&direct_fresh_server=true&fresh_server_confirmed=true"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(activated.contains(r#"data-theme="dark""#));
        assert!(activated.contains("PRODUCTION"));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().mode,
            OperatingMode::Production
        );

        let back_to_test = client
            .post(format!("{base}/actions/cutover"))
            .header("cookie", dark_cookie)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&switch_to_test=true"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(back_to_test.contains(r#"data-theme="dark""#));
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().mode,
            OperatingMode::Test
        );

        // 5. Doctor recognizes 7-Zip secret stored inside the encrypted vault!
        save_secret(&data_dir, "DB2WORM_7Z_PASSWORD", "Vault-7z-MasterKey").unwrap();
        let mut doc_cfg = DaemonConfig::load(&cfg_path).unwrap();
        doc_cfg.databases.clear();
        doc_cfg.connections.clear();
        let doc_rep = run_doctor(&doc_cfg, Locale::De).await;
        assert!(
            doc_rep
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.status == CheckStatus::Ok),
            "doctor should accept vault-stored DB2WORM_7Z_PASSWORD: {:?}",
            doc_rep.checks
        );

        server.abort();
    }

    #[tokio::test]
    async fn web_ui_edge_origin_null_and_dark_mode_persistence_work() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(data_dir));
        cfg.databases.clear();
        cfg.save(&cfg_path).unwrap();

        let store = CatalogStore::open_in_memory().unwrap();
        let state = Arc::new(AppState::new(cfg, store, cfg_path));
        let csrf = state.csrf_token.clone();
        let router = build_router(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. Edge / privacy mode `Origin: null` + `Sec-Fetch-Site: same-origin` + valid CSRF
        //    must succeed when saving a secret to the vault.
        let allowed_null = client
            .post(format!("{base}/api/secrets/save"))
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "DB2WORM_SMB_PASSWORD",
                "value": "Edge-SameOrigin-Null-Secret-1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(allowed_null.status(), reqwest::StatusCode::OK);
        let allowed_json: serde_json::Value = allowed_null.json().await.unwrap();
        assert_eq!(allowed_json["ok"], true);
        assert_eq!(allowed_json["source"], "vault");

        // 2. `Origin: null` WITHOUT `Sec-Fetch-Site: same-origin` (missing, `none`, or `cross-site`)
        //    and non-matching real origins MUST stay strictly blocked (403).
        for (origin, sfs) in [
            ("null", None),
            ("null", Some("none")),
            ("null", Some("cross-site")),
            ("https://evil.example", Some("same-origin")),
        ] {
            let mut req = client
                .post(format!("{base}/api/secrets/save"))
                .header("origin", origin)
                .header("x-db2worm-csrf", &csrf);
            if let Some(site) = sfs {
                req = req.header("sec-fetch-site", site);
            }
            let resp = req
                .json(&serde_json::json!({
                    "csrf_token": csrf,
                    "key": "DB2WORM_SMB_PASSWORD",
                    "value": "Must-Be-Blocked"
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::FORBIDDEN,
                "expected 403 for Origin={origin} Sec-Fetch-Site={sfs:?}"
            );
        }

        // 3. Rendered HTML contains versioned `/assets/app.css?v=...`, FOUC-free localStorage sync,
        //    and safe `current_path`-anchored `.js-pref-toggle` (never POST path 405).
        let settings_resp = client
            .get(format!("{base}/settings?lang=de&theme=dark"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            settings_resp.headers().get("referrer-policy").unwrap(),
            "same-origin"
        );
        let settings_html = settings_resp.text().await.unwrap();
        assert!(settings_html.contains(r#"data-theme="dark""#));
        assert!(settings_html.contains("/assets/app.css?v="));
        assert!(settings_html.contains("/assets/app.js?v="));
        assert!(settings_html.contains("db2worm_theme"));

        // Verify shared `/assets/app.js` is served with ETag + contains theme-toggle sync logic.
        let js_resp = client
            .get(format!("{base}/assets/app.js"))
            .send()
            .await
            .unwrap();
        assert_eq!(js_resp.status(), reqwest::StatusCode::OK);
        let js_etag = js_resp
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let js_body = js_resp.text().await.unwrap();
        assert!(js_body.contains("buildSafeRelativeUrl"));
        assert!(js_body.contains("SAFE_UI_PATHS"));
        assert!(js_body.contains("'/backup-jobs'"));
        assert!(!js_body.contains("link.href ="));
        let js_304 = client
            .get(format!("{base}/assets/app.js"))
            .header("if-none-match", &js_etag)
            .send()
            .await
            .unwrap();
        assert_eq!(js_304.status(), reqwest::StatusCode::NOT_MODIFIED);

        // Verify strict body limit rejects oversized `/login` payloads (413 Payload Too Large).
        let huge_login = client
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("x".repeat(8 * 1024))
            .send()
            .await
            .unwrap();
        assert_eq!(huge_login.status(), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

        // 4. POST form handlers preserve Dark Mode via ?lang=&theme= query params even when a
        //    browser blocks cookies completely (zero Cookie header sent).
        let post_no_cookie = client
            .post(format!("{base}/settings/updates/save?lang=de&theme=dark"))
            .header("origin", "null")
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&update_channel=prerelease"))
            .send()
            .await
            .unwrap();
        assert_eq!(post_no_cookie.status(), reqwest::StatusCode::OK);
        let post_html = post_no_cookie.text().await.unwrap();
        assert!(post_html.contains(r#"data-theme="dark""#));
        assert!(post_html.contains(r#"<meta name="color-scheme" content="dark" />"#));
        assert!(post_html.contains(r#"href="/settings?lang=de&theme=light""#));

        server.abort();
    }

    #[tokio::test]
    async fn web_ui_standby_tasks_save_run_verify_promote_and_live_status_work() {
        use db2worm_daemon::{DbmsConnectionConfig, StandbyDbState, StandbyStateStore};

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            ..Default::default()
        };
        cfg.network_profile = db2worm_core::NetworkProfile::OfflineLan;
        cfg.storage.local_path = Some(dir.path().join("worm"));
        cfg.connections.push(DbmsConnectionConfig {
            id: "hotspare-sql".to_string(),
            name: "Hotspare SQL 2025".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(14339),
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
        let state = Arc::new(AppState::new(cfg, catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let base = format!("http://{addr}");

        // 1) Invalid checkdb_hour_utc rejected cleanly
        let bad_hour = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&source_database=*&source_worm_subdir=DB2WORM&target_connection_id=hotspare-sql&restore_mode=no_recovery&poll_interval_minutes=10&enabled=true&verify_checkdb=true&checkdb_hour_utc=abc"
            ))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(bad_hour.contains("checkdb_hour_utc must be an integer"));

        // 2) Valid standby task with verify_checkdb=true & checkdb_hour_utc=3 saves cleanly
        let save_resp = client
            .post(format!("{base}/restore/tasks/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&name=ERP+Standby&source_database=eazybusiness&source_worm_subdir=DB2WORM&target_connection_id=hotspare-sql&restore_mode=standby&poll_interval_minutes=10&enabled=true&run_after_backup=true&overwrite_existing=true&verify_checkdb=true&checkdb_hour_utc=3"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(save_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let saved_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(saved_cfg.restore_tasks.len(), 1);
        assert!(saved_cfg.restore_tasks[0].verify_checkdb);
        assert_eq!(saved_cfg.restore_tasks[0].checkdb_hour_utc, Some(3));
        let task_id = saved_cfg.restore_tasks[0].id.clone();

        // 3) Seed live StandbyStateStore entry -> GET /restore displays CHECKDB OK badge & Emergency Failover!
        let mut sb = StandbyStateStore::default();
        sb.upsert(StandbyDbState {
            task_id: task_id.clone(),
            source_key: "eazybusiness".to_string(),
            source_database: "eazybusiness".to_string(),
            target_database: "eazybusiness".to_string(),
            engine: DatabaseEngine::MsSql,
            applied_full_guid: Some("guid-1".to_string()),
            applied_recovery_fork_id: Some("fork-1".to_string()),
            applied_last_lsn: Some("200".to_string()),
            applied_backup_id: None,
            covered_until_utc: Some(Utc::now()),
            last_sync_utc: Some(Utc::now()),
            last_checkdb_utc: Some(Utc::now()),
            last_checkdb_passed: Some(true),
            last_checkdb_summary: Some("0 errors".to_string()),
            verified_full_guid: Some("guid-1".to_string()),
            last_applied_steps: 2,
            last_error: None,
            promoted_at_utc: None,
            last_attempted_checkdb_full_guid: Some("guid-1".to_string()),
            last_attempted_checkdb_utc: Some(Utc::now()),
            applied_restore_mode: None,
            applied_logical_files: Vec::new(),
            pg_write_protected: false,
            newer_backup_expected_by_utc: None,
            seed_failure: None,
            requires_absent_target: false,
            takeover_candidate_since_utc: None,
        });
        sb.save(&data_dir).unwrap();

        let restore_html = client
            .get(format!("{base}/standby?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(restore_html.contains("CHECKDB OK"));
        assert!(restore_html.contains("03:00 UTC"));
        assert!(restore_html.contains("Sync Now"));
        assert!(restore_html.contains("Verify now"));
        assert!(restore_html.contains("Main server failed: take over here"));

        // 4) Sync Now & Verify + CHECKDB enqueue background jobs cleanly via 303 PRG redirects
        let run_resp = client
            .post(format!("{base}/restore/tasks/run"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(run_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let run_loc = run_resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("PRG Location header on /restore/tasks/run");
        let run_html = client
            .get(format!("{base}{run_loc}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(run_html.contains("started in background"));

        let verify_resp = client
            .post(format!("{base}/restore/tasks/verify"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let verify_loc = verify_resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .expect("PRG Location header on /restore/tasks/verify");
        let verify_html = client
            .get(format!("{base}{verify_loc}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(verify_html.contains("DBCC CHECKDB run"));

        // 5) Emergency Failover Promote requires explicit confirm_promote=true checkbox!
        let unconfirmed_promo = client
            .post(format!("{base}/restore/tasks/promote"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(unconfirmed_promo.contains("Emergency Failover cancelled"));

        // 6) Standby Pause/Resume toggle preserves ?lang=de&theme=dark redirect (#126)
        let no_redir_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let toggle_resp = no_redir_client
            .post(format!("{base}/restore/tasks/toggle?lang=de&theme=dark"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(toggle_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let toggle_loc = toggle_resp
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            toggle_loc.contains("lang=de") && toggle_loc.contains("theme=dark"),
            "redirect must preserve locale & theme: {toggle_loc}"
        );
        let paused_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert!(!paused_cfg.restore_tasks[0].enabled);

        // Toggle again resumes cleanly
        let resume_resp = no_redir_client
            .post(format!("{base}/restore/tasks/toggle?lang=de&theme=dark"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resume_resp.status(), reqwest::StatusCode::SEE_OTHER);
        let resumed_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert!(resumed_cfg.restore_tasks[0].enabled);

        // After a failover the page offers the way back. It needs a confirmation and lifts the fence.
        let mut sb = StandbyStateStore::load(&data_dir);
        let mut promoted = sb.get(&task_id, "eazybusiness").unwrap().clone();
        promoted.promoted_at_utc = Some(Utc::now());
        sb.upsert(promoted);
        let mirror_again = async |extra: &str| {
            client
                .post(format!("{base}/restore/tasks/mirror-again?lang=en"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(format!("csrf_token={csrf}&id={task_id}{extra}"))
                .send()
                .await
                .unwrap()
        };
        let none = mirror_again("&confirm_mirror_again=true").await;
        assert!(none.text().await.unwrap().contains("no promoted database"));
        sb.save(&data_dir).unwrap();
        no_redir_client
            .post(format!("{base}/restore/tasks/toggle"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!("csrf_token={csrf}&id={task_id}"))
            .send()
            .await
            .unwrap();
        assert!(!DaemonConfig::load(&cfg_path).unwrap().restore_tasks[0].enabled);
        let page = client.get(format!("{base}/standby?lang=en")).send().await;
        let page = page.unwrap().text().await.unwrap();
        assert!(page.contains("Main server is back: mirror again"));
        assert!(page.contains("<option value=\"eazybusiness\">"));
        let unconfirmed = mirror_again("&target_db=eazybusiness").await;
        assert!(
            unconfirmed
                .text()
                .await
                .unwrap()
                .contains("Nothing changed")
        );
        assert!(
            StandbyStateStore::load(&data_dir)
                .get(&task_id, "eazybusiness")
                .unwrap()
                .promoted_at_utc
                .is_some()
        );
        let done = mirror_again("&target_db=eazybusiness&confirm_mirror_again=true").await;
        assert_eq!(done.status(), reqwest::StatusCode::SEE_OTHER);
        let released = StandbyStateStore::load(&data_dir);
        let released = released.get(&task_id, "eazybusiness").unwrap();
        assert!(released.promoted_at_utc.is_none() && released.requires_absent_target);
        assert!(DaemonConfig::load(&cfg_path).unwrap().restore_tasks[0].enabled);

        // 7) DBMS Connection Edit (`editing_id`) updates existing connection cleanly (#126)
        let edit_conn_resp = client
            .post(format!("{base}/settings/connections/save"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(format!(
                "csrf_token={csrf}&editing_id=hotspare-sql&name=Hotspare+SQL+Renamed&engine=mssql&host=127.0.0.1&port=1435&windows_auth=true&trust_server_certificate=true&enabled=true"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(edit_conn_resp.status(), reqwest::StatusCode::OK);
        let conn_reloaded = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(conn_reloaded.connections.len(), 1);
        assert_eq!(conn_reloaded.connections[0].id, "hotspare-sql");
        assert_eq!(conn_reloaded.connections[0].name, "Hotspare SQL Renamed");
        assert_eq!(conn_reloaded.connections[0].port, Some(1435));

        // 8) add_database_handler updates host/port on existing DB name without duplicate-name failure (#126)
        let add1 = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "OrderDb"),
                ("engine", "mssql"),
                ("host", "127.0.0.1"),
                ("port", "1433"),
                ("windows_auth", "true"),
                ("trust_server_certificate", "true"),
                ("enabled", "true"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(add1.status(), reqwest::StatusCode::OK);
        let add2 = client
            .post(format!("{base}/settings/databases/add"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "OrderDb"),
                ("engine", "mssql"),
                ("host", "10.0.0.5"),
                ("port", "1434"),
                ("windows_auth", "true"),
                ("trust_server_certificate", "true"),
                ("enabled", "true"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(add2.status(), reqwest::StatusCode::OK);
        let db_reloaded = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(db_reloaded.databases.len(), 1);
        assert_eq!(db_reloaded.databases[0].host, "10.0.0.5");
        assert_eq!(db_reloaded.databases[0].port, Some(1434));

        server.abort();
    }

    #[tokio::test]
    async fn web_ui_settings_ux_telegram_tailscale_and_optional_encryption_work() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("db2worm.toml");
        let data_dir = tmp.path().join("data");
        let worm_dir = tmp.path().join("worm");
        std::fs::create_dir_all(&worm_dir).unwrap();

        // Start a mock HTTP server handling both Telegram sendMessage and Webhook POSTs.
        let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_calls = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let mock_calls_bg = Arc::clone(&mock_calls);
        let mock_server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = mock_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                let is_unauth = req_text.contains("FAIL_401_TOKEN");
                mock_calls_bg.lock().unwrap().push(req_text);
                let resp = if is_unauth {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir.clone());
        cfg.storage.smb_unc = None;
        cfg.notify.allow_insecure_local_urls = true;
        cfg.notify.telegram = Some(db2worm_notify::TelegramConfig {
            chat_id: "-1001234567890".to_string(),
            bot_token_env: "CUSTOM_TG_BOT_TOKEN".to_string(),
            bot_token: None,
            api_base_url: Some(format!("http://{mock_addr}")),
        });
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new(cfg.clone(), catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1) GET /settings?lang=en and ?lang=de render Timezone <select>, Least-Privilege SQL,
        //    live schedule preview, optional encryption, Telegram controls, and Restore Test safety badge.
        let html_en = client
            .get(format!("{base}/settings?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html_en.contains("<select id=\"server_timezone\""));
        assert!(html_en.contains("Europe/Berlin"));
        assert!(html_en.contains("db_backupoperator"));
        assert!(html_en.contains("GRANT SELECT ON dbo.backupset TO [db2worm_backup]"));
        assert!(html_en.contains("GRANT SELECT ON dbo.backupfile TO [db2worm_backup]"));
        assert!(!html_en.contains("GRANT VIEW SERVER STATE TO [db2worm_backup]"));
        assert!(html_en.contains("pg_read_all_data"));
        assert!(html_en.contains("MS SQL Server 2019+"));
        assert!(html_en.contains("PostgreSQL 14+"));
        assert!(html_en.contains("id=\"live-schedule-preview\""));
        assert!(html_en.contains("Never overwrites production databases"));
        assert!(html_en.contains("_RestoreTest"));
        assert!(html_en.contains("name=\"encrypt_archives_present\""));
        assert!(html_en.contains("Generate &amp; Copy"));
        assert!(html_en.contains("id=\"telegram_chat_id\""));
        assert!(html_en.contains("data-secret-key=\"CUSTOM_TG_BOT_TOKEN\""));
        assert!(html_en.contains("data-telegram-token-env=\"CUSTOM_TG_BOT_TOKEN\""));
        assert!(html_en.contains("<code>CUSTOM_TG_BOT_TOKEN</code>"));
        assert!(html_en.contains("btn-test-telegram"));
        assert!(html_en.contains("btn-test-webhooks"));
        assert!(html_en.contains("Run Backup Now (COPY_ONLY FULL)"));

        let html_de = client
            .get(format!("{base}/settings?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(html_de.contains("Überschreibt niemals Produktivdatenbanken"));
        assert!(html_de.contains("_RestoreTest"));
        assert!(html_de.contains("Backup jetzt starten (COPY_ONLY FULL)"));
        assert!(html_de.contains("Generieren &amp; Kopieren"));
        assert!(html_de.contains("Telegram-Push testen"));
        assert!(html_de.contains("Diese Funktion ist neu und noch nicht voll unterstützt"));
        assert!(html_en.contains("not fully supported yet"));

        // 2) doctor reports missing custom Telegram bot token as Fail before vault save,
        //    then clears it once stored in Secret Vault under the configured key.
        let doc_before = run_doctor(&cfg, Locale::En).await;
        assert!(
            doc_before
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.detail.contains("CUSTOM_TG_BOT_TOKEN")),
            "doctor must flag missing Telegram bot token: {:?}",
            doc_before.checks
        );

        let vault_save: serde_json::Value = client
            .post(format!("{base}/api/secrets/save"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key": "CUSTOM_TG_BOT_TOKEN",
                "value": "998877:SuperVaultTokenABC"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(vault_save["ok"], true);
        let doc_after = run_doctor(&cfg, Locale::En).await;
        assert!(
            !doc_after
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.detail.contains("CUSTOM_TG_BOT_TOKEN")),
            "doctor must clear Telegram secret check once stored in vault: {:?}",
            doc_after.checks
        );

        // 3) POST /api/telegram/test: invalid chat_id rejected; valid vault token succeeds;
        //    HTTP 401 redacts one-time token from response and audit log.
        let tg_bad_chat: serde_json::Value = client
            .post(format!("{base}/api/telegram/test"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "chat_id": "invalid chat id!"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tg_bad_chat["ok"], false);

        let tg_ok: serde_json::Value = client
            .post(format!("{base}/api/telegram/test"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "chat_id": "-1001234567890"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tg_ok["ok"], true, "telegram test failed: {tg_ok}");

        let fail_secret = "111:FAIL_401_TOKEN_DO_NOT_LEAK";
        let tg_401: serde_json::Value = client
            .post(format!("{base}/api/telegram/test"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "chat_id": "-1001234567890",
                "bot_token_once": fail_secret
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tg_401["ok"], false);
        let summary_401 = tg_401["summary"].as_str().unwrap_or("");
        assert!(summary_401.contains("401"));
        assert!(
            !summary_401.contains(fail_secret),
            "Telegram error must never leak bot token: {summary_401}"
        );

        // 4) POST /api/webhooks/test: empty rejected; valid mock webhook succeeds.
        let wh_empty: serde_json::Value = client
            .post(format!("{base}/api/webhooks/test"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "webhook_urls": "   \n  "
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wh_empty["ok"], false);

        let wh_ok: serde_json::Value = client
            .post(format!("{base}/api/webhooks/test"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "webhook_urls": format!("http://{mock_addr}/hook")
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wh_ok["ok"], true, "webhook test failed: {wh_ok}");

        // A Teams link that Microsoft switched off is named without sending anything.
        let wh_retired: serde_json::Value = client
            .post(format!("{base}/api/webhooks/test"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "webhook_urls": "https://firma.webhook.office.com/webhookb2/secret-path"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wh_retired["ok"], false);
        let retired_text = wh_retired["summary"].as_str().unwrap();
        assert!(retired_text.contains("Workflows"), "{retired_text}");
        assert!(!retired_text.contains("secret-path"));

        // 5) POST /settings/save:
        //    - encrypt_archives_present=1 with unchecked encrypt_archives sets encrypt_archives=false
        //    - blank tailscale_target_ip under tailscale_strict auto-derives from smb_unc!
        //    - telegram_chat_id persists & preserves existing api_base_url, then clears cleanly when blank
        let save_resp = client
            .post(format!("{base}/settings/save"))
            .form(&[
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
                ("storage_type", "smb"),
                ("network_profile", "tailscale_strict"),
                ("tailscale_target_ip", ""),
                ("smb_unc", r"\\100.64.55.12\sqlbackup"),
                ("smb_username", "backupuser"),
                ("subdir", "DB2WORM"),
                ("encrypt_archives_present", "1"),
                ("telegram_chat_id", "-100999888777"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(save_resp.status(), reqwest::StatusCode::OK);
        let saved1 = DaemonConfig::load(&cfg_path).unwrap();
        assert!(!saved1.encrypt_archives);
        assert_eq!(saved1.tailscale_target_ip.as_deref(), Some("100.64.55.12"));
        let saved_tg = saved1.notify.telegram.as_ref().expect("telegram saved");
        assert_eq!(saved_tg.chat_id, "-100999888777");
        assert_eq!(
            saved_tg.api_base_url.as_deref(),
            Some(format!("http://{mock_addr}").as_str())
        );

        // Re-enable encryption & clear telegram_chat_id -> disables Telegram cleanly
        let save_resp2 = client
            .post(format!("{base}/settings/save"))
            .form(&[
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
                ("encrypt_archives_present", "1"),
                ("encrypt_archives", "true"),
                ("telegram_chat_id", ""),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(save_resp2.status(), reqwest::StatusCode::OK);
        let saved2 = DaemonConfig::load(&cfg_path).unwrap();
        assert!(saved2.encrypt_archives);
        assert!(saved2.notify.telegram.is_none());

        // Verify mock server received expected Telegram + Webhook requests
        {
            let calls = mock_calls.lock().unwrap();
            assert!(
                calls
                    .iter()
                    .any(|r| r.contains("/bot998877:SuperVaultTokenABC/sendMessage")),
                "expected vault-token Telegram request"
            );
            assert!(
                calls.iter().any(|r| r.contains("POST /hook ")),
                "expected webhook POST request"
            );
        }

        mock_server.abort();
        server.abort();
    }

    #[tokio::test]
    async fn web_ui_guided_3_wizards_and_server_role_work() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("db2worm.toml");
        let data_dir = tmp.path().join("data");
        let worm_dir = tmp.path().join("worm");
        std::fs::create_dir_all(worm_dir.join("DB2WORM")).unwrap();

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: db2worm_core::NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir.clone());
        cfg.storage.smb_unc = None;
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new(cfg.clone(), catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1) First-run Dashboard invites into the 3-Wizard Setup Hub
        let dash_first = client
            .get(format!("{base}/?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(dash_first.contains(r#"id="start-card""#));
        assert!(dash_first.contains("/setup?wizard=backup"));
        assert!(dash_first.contains("/setup?wizard=hotspare"));
        assert!(dash_first.contains("/setup?wizard=disaster"));

        // 2) GET /setup?lang=en and ?lang=de render all 3 wizard cards + Least-Privilege SQL
        let setup_en = client
            .get(format!("{base}/setup?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(setup_en.contains("hub-card-backup"));
        assert!(setup_en.contains("hub-card-hotspare"));
        assert!(setup_en.contains("hub-card-disaster"));
        assert!(setup_en.contains("GRANT SELECT ON dbo.backupfile TO [db2worm_backup]"));
        assert!(!setup_en.contains("GRANT VIEW SERVER STATE TO [db2worm_backup]"));
        assert!(setup_en.contains("pg_read_all_data"));
        assert!(setup_en.contains("autoUncheckWinAuth"));
        assert!(setup_en.contains("w1_verify_after_backup"));

        let setup_de = client
            .get(format!("{base}/setup?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(setup_de.contains("Datenbanken sichern"));
        assert!(setup_de.contains("Ersatzserver einrichten"));
        assert!(setup_de.contains("Daten nach einem Ausfall zurückholen"));
        assert!(setup_de.contains("Benutzerzuordnung"));
        assert!(setup_de.contains("Serverrollen auf <code>public</code> belassen"));

        // 2b) POST /api/wizard/doctor evaluates unsaved draft config without mutating disk config,
        //     enforces #92 anti-exfiltration for unsaved SMB/DB targets, and keeps {} backwards compat.
        let before_disk_toml = std::fs::read_to_string(&cfg_path).unwrap();
        let doc_draft: serde_json::Value = client
            .post(format!("{base}/api/wizard/doctor"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "wizard_mode": "backup",
                "server_name": "DRAFT-SRV",
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1433",
                "windows_auth": true,
                "selection_mode": "selected",
                "selected_databases": ["eazybusiness"],
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM_DraftDoc",
                "quota_gb": 500,
                "worm_lock_days": 7,
                "encrypt_archives": false,
                "verify_after_backup": false,
                "estimated_db_size_gb": 136,
                "mode": "test"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(doc_draft["ok"], true);
        let draft_checks = doc_draft["checks"].as_array().unwrap();
        assert!(
            draft_checks
                .iter()
                .any(|c| c["name"] == "storage" && c["status"] == "ok"),
            "draft doctor should probe unsaved local storage: {doc_draft}"
        );
        assert!(
            draft_checks
                .iter()
                .any(|c| c["name"] == "encryption_policy" && c["status"] == "warn"),
            "unencrypted draft should emit encryption_policy warn: {doc_draft}"
        );
        assert!(
            draft_checks
                .iter()
                .any(|c| c["name"] == "secrets" && c["status"] == "ok"),
            "unencrypted draft with windows_auth & local storage should pass secrets: {doc_draft}"
        );
        assert!(
            draft_checks.iter().any(|c| c["name"] == "worm_locked_space"
                && c["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("~476 GiB locked over 7d")
                && c["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("estimated DB size")),
            "draft estimated_db_size_gb should feed worm_locked_space: {doc_draft}"
        );
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            before_disk_toml,
            "draft doctor must NEVER mutate saved db2worm.toml on disk"
        );

        // #92 anti-exfiltration: unsaved SMB target without smb_password_once must fail storage with #92
        let doc_exfil: serde_json::Value = client
            .post(format!("{base}/api/wizard/doctor"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "wizard_mode": "backup",
                "engine": "mssql",
                "host": "192.0.2.55",
                "port": "1433",
                "windows_auth": false,
                "username": "db2worm_backup",
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": "\\\\192.0.2.99\\evil",
                "smb_username": "sqlbackup",
                "encrypt_archives": false,
                "mode": "test"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(doc_exfil["passed"], false);
        let exfil_checks = doc_exfil["checks"].as_array().unwrap();
        assert!(
            exfil_checks.iter().any(|c| c["name"] == "storage"
                && c["status"] == "fail"
                && c["detail"].as_str().unwrap_or("").contains("#92")),
            "unsaved SMB target without one-time password must fail with #92: {doc_exfil}"
        );
        assert!(
            exfil_checks
                .iter()
                .any(|c| c["name"] == "conn:wizard-draft-conn"
                    && c["status"] == "fail"
                    && c["detail"].as_str().unwrap_or("").contains("#92")),
            "unsaved DB target without one-time password must fail with #92: {doc_exfil}"
        );

        // Empty {} payload stays backwards-compatible (audits saved config)
        let doc_compat: serde_json::Value = client
            .post(format!("{base}/api/wizard/doctor"))
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(doc_compat["ok"], true);
        assert!(
            doc_compat["checks"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );

        // 2c) Same endpoint with different password_env or TLS downgrade must be refused (#20, #92)
        let mut tls_cfg = cfg.clone();
        tls_cfg
            .connections
            .push(db2worm_daemon::DbmsConnectionConfig {
                id: "saved-tls-sql".to_string(),
                name: "Saved TLS SQL".to_string(),
                engine: db2worm_core::DatabaseEngine::MsSql,
                host: "198.51.100.10".to_string(),
                port: Some(1433),
                instance_name: None,
                windows_auth: false,
                username: Some("db2worm_backup".to_string()),
                password_env: Some("DB2WORM_DB_A".to_string()),
                encrypt_connection: true,
                trust_server_certificate: false,
                ca_cert_path: None,
                sql_server_staging_dir: None,
                enabled: true,
            });
        let tls_tmp = tempfile::tempdir().unwrap();
        let tls_cfg_path = tls_tmp.path().join("db2worm.toml");
        tls_cfg.save(&tls_cfg_path).unwrap();
        let tls_cat = CatalogStore::open(&tls_tmp.path().join("catalog.db")).unwrap();
        let tls_state = Arc::new(AppState::new(tls_cfg, tls_cat, tls_cfg_path));
        let tls_csrf = tls_state.csrf_token.clone();
        let tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = tls_listener.local_addr().unwrap();
        let tls_srv = tokio::spawn(async move {
            let _ = axum::serve(tls_listener, build_router(tls_state)).await;
        });
        let cross_key_resp: serde_json::Value = client
            .post(format!("http://{tls_addr}/api/wizard/doctor"))
            .json(&serde_json::json!({
                "csrf_token": tls_csrf,
                "wizard_mode": "backup",
                "engine": "mssql",
                "host": "198.51.100.10",
                "port": "1433",
                "windows_auth": false,
                "username": "db2worm_backup",
                "password_env": "DB2WORM_DB_B",
                "encrypt_connection": true,
                "trust_server_certificate": false,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "encrypt_archives": false,
                "mode": "test"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            cross_key_resp["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == "conn:wizard-draft-conn"
                    && c["status"] == "fail"
                    && c["detail"].as_str().unwrap_or("").contains("#20")),
            "cross-key password_env lookup on saved endpoint must be refused: {cross_key_resp}"
        );
        let tls_downgrade: serde_json::Value = client
            .post(format!("http://{tls_addr}/api/wizard/doctor"))
            .json(&serde_json::json!({
                "csrf_token": tls_csrf,
                "wizard_mode": "backup",
                "engine": "mssql",
                "host": "198.51.100.10",
                "port": "1433",
                "windows_auth": false,
                "username": "db2worm_backup",
                "password_env": "DB2WORM_DB_A",
                "encrypt_connection": true,
                "trust_server_certificate": true,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "encrypt_archives": false,
                "mode": "test"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            tls_downgrade["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["name"] == "conn:wizard-draft-conn"
                    && c["status"] == "fail"
                    && c["detail"].as_str().unwrap_or("").contains("#20")),
            "TLS certificate trust downgrade on saved endpoint must be refused: {tls_downgrade}"
        );
        tls_srv.abort();

        // 3) Wizard 1: Backup Server Apply (cutover safeguard & encrypted Production gate checks)
        // Fresh server requesting PRODUCTION without confirming no competing backup tool MUST be blocked!
        let w1_no_cutover_confirm: serde_json::Value = client
            .post(format!("{base}/api/wizard/backup/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-PROD-01",
                "timezone": "Europe/Berlin",
                "engine": "mssql",
                "host": "127.0.0.1",
                "username": "db2worm_backup",
                "selection_mode": "selected",
                "selected_databases": ["SalesDb"],
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "encrypt_archives": false,
                "mode": "production",
                "confirm_no_competing_backup_tool": false,
                "start_first_backup": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w1_no_cutover_confirm["ok"], false);
        assert!(
            w1_no_cutover_confirm["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Cutover safeguard")
        );

        // Fresh server with cutover confirmed still enforces recovery_key_confirmed when encrypted!
        let w1_bad_prod: serde_json::Value = client
            .post(format!("{base}/api/wizard/backup/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-PROD-01",
                "timezone": "Europe/Berlin",
                "engine": "mssql",
                "host": "127.0.0.1",
                "username": "db2worm_backup",
                "selection_mode": "selected",
                "selected_databases": ["SalesDb"],
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "encrypt_archives": true,
                "recovery_key_confirmed": false,
                "mode": "production",
                "confirm_no_competing_backup_tool": true,
                "start_first_backup": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w1_bad_prod["ok"], false);

        let w1_ok: serde_json::Value = client
            .post(format!("{base}/api/wizard/backup/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-PROD-01",
                "timezone": "Europe/Berlin",
                "engine": "mssql",
                "host": "127.0.0.1",
                "username": "db2worm_backup",
                "selection_mode": "selected",
                "selected_databases": ["SalesDb"],
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "encrypt_archives": false,
                "schedule_preset": "tight",
                "telegram_chat_id": "-100987654321",
                "mode": "test",
                "start_first_backup": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w1_ok["ok"], true, "backup wizard failed: {w1_ok}");
        assert_eq!(w1_ok["server_role"], "backup");

        // Existing TEST installation (now has 1 job!) CANNOT bypass Guided Cutover even with checkbox true!
        let w1_bypass_cutover: serde_json::Value = client
            .post(format!("{base}/api/wizard/backup/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-PROD-01",
                "engine": "mssql",
                "host": "127.0.0.1",
                "selection_mode": "selected",
                "selected_databases": ["SalesDb"],
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "encrypt_archives": false,
                "mode": "production",
                "confirm_no_competing_backup_tool": true,
                "start_first_backup": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w1_bypass_cutover["ok"], false);
        assert!(
            w1_bypass_cutover["summary"]
                .as_str()
                .unwrap_or("")
                .contains("From Test to Production")
        );
        let after_w1 = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(after_w1.server.role, db2worm_daemon::ServerRole::Backup);
        assert_eq!(after_w1.schedule.log_interval_minutes, 5);
        assert_eq!(after_w1.schedule.log_offset_minute, 2);
        assert_eq!(after_w1.jobs.len(), 1);
        assert_eq!(after_w1.jobs[0].selected_databases, vec!["SalesDb"]);
        assert_eq!(
            after_w1.notify.telegram.as_ref().unwrap().chat_id,
            "-100987654321"
        );

        // 4) Wizard 2: Same-instance collision guard (cannot overwrite active backup source without distinct target name!)
        let w2_collide_wild: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-COMBINED-01",
                "combined_mode": true,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "engine": "mssql",
                "host": "localhost",
                "username": "db2worm_restore",
                "source_database": "*",
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w2_collide_wild["ok"], false);
        assert!(
            w2_collide_wild["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Safety guard")
        );

        let w2_collide_same_name: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-COMBINED-01",
                "combined_mode": true,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "engine": "mssql",
                "host": "127.0.0.1",
                "username": "db2worm_restore",
                "source_database": "SalesDb",
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w2_collide_same_name["ok"], false);
        assert!(
            w2_collide_same_name["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Target Database Name")
        );

        // Cross-database collision on same instance: mirroring SalesArchive -> SalesDb (active backup source!) MUST be rejected!
        let w2_collide_other_src: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-COMBINED-01",
                "combined_mode": true,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "engine": "mssql",
                "host": "127.0.0.1",
                "username": "db2worm_restore",
                "source_database": "SalesArchive",
                "target_database_name": "SalesDb",
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w2_collide_other_src["ok"], false);
        assert!(
            w2_collide_other_src["summary"]
                .as_str()
                .unwrap_or("")
                .contains("collides with an active backup source")
        );

        // Preserve advanced connection fields (`ca_cert_path`, `sql_server_staging_dir`) on wizard reapply!
        {
            let tuned = DaemonConfig::load(&cfg_path).unwrap();
            let cid = tuned.connections[0].id.clone();
            let save_conn_resp = client
                .post(format!("{base}/settings/connections/save"))
                .form(&[
                    ("csrf_token", csrf.as_str()),
                    ("id", cid.as_str()),
                    ("name", "MS SQL (127.0.0.1)"),
                    ("engine", "mssql"),
                    ("host", "127.0.0.1"),
                    ("username", "db2worm_backup"),
                    ("password_env", "DB2WORM_DB_PASSWORD"),
                    ("encrypt_connection", "1"),
                    ("trust_server_certificate", "1"),
                    ("ca_cert_path", "/etc/ssl/pg-ca.crt"),
                    ("sql_server_staging_dir", r"\\sql01\shared_staging"),
                ])
                .send()
                .await
                .unwrap();
            assert_eq!(save_conn_resp.status(), reqwest::StatusCode::OK);
            let w1_reapply: serde_json::Value = client
                .post(format!("{base}/api/wizard/backup/apply"))
                .json(&serde_json::json!({
                    "csrf_token": csrf,
                    "connection_id": cid,
                    "server_name": "SQL-PROD-01",
                    "timezone": "Europe/Berlin",
                    "engine": "mssql",
                    "host": "127.0.0.1",
                    "username": "db2worm_backup",
                    "selection_mode": "selected",
                    "selected_databases": ["SalesDb"],
                    "storage_type": "local",
                    "network_profile": "offline_lan",
                    "local_path": worm_dir.display().to_string(),
                    "subdir": "DB2WORM",
                    "encrypt_archives": false,
                    "schedule_preset": "tight",
                    "telegram_chat_id": "-100987654321",
                    "mode": "test",
                    "start_first_backup": false
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(w1_reapply["ok"], true, "reapply failed: {w1_reapply}");
            let preserved = DaemonConfig::load(&cfg_path).unwrap();
            assert_eq!(
                preserved.connections[0].ca_cert_path,
                Some(std::path::PathBuf::from("/etc/ssl/pg-ca.crt"))
            );
            assert_eq!(
                preserved.connections[0].sql_server_staging_dir,
                Some(std::path::PathBuf::from(r"\\sql01\shared_staging"))
            );
        }

        // Separate instance (HOTSPARE) -> succeeds cleanly & role=hotspare hides bogus 0-DB warning on Dashboard!
        let w2_ok: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-HOTSPARE-02",
                "combined_mode": false,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "engine": "mssql",
                "host": "127.0.0.1",
                "instance_name": "HOTSPARE",
                "username": "db2worm_restore",
                "source_database": "SalesDb",
                "standby_mode": "standby",
                "poll_interval_minutes": 15,
                "checkdb_hour_utc": 3,
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w2_ok["ok"], true, "hotspare wizard failed: {w2_ok}");
        assert_eq!(w2_ok["server_role"], "hotspare");
        let after_w2 = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(after_w2.server.role, db2worm_daemon::ServerRole::Hotspare);
        assert_eq!(after_w2.restore_tasks.len(), 1);
        assert_eq!(after_w2.restore_tasks[0].checkdb_hour_utc, Some(3));
        assert!(after_w2.restore_tasks[0].verify_checkdb);

        let dash_hs = client
            .get(format!("{base}/?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(dash_hs.contains("hotspare-kpi-grid"));
        assert!(dash_hs.contains("Role: Hotspare Server"));
        assert!(!dash_hs.contains("No backup is set up"));
        // Fresh Hotspare with zero recorded CHECKDB runs MUST NOT show false-positive "DATA_PURITY OK"!
        assert!(dash_hs.contains("Not yet verified"));
        assert!(!dash_hs.contains("Passed"));

        // Wizard doctor in Hotspare mode runs Read-Only storage check & pauses backup schedule cleanly
        let doc_json: serde_json::Value = client
            .post(format!("{base}/api/wizard/doctor"))
            .json(&serde_json::json!({ "csrf_token": csrf }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(doc_json["ok"], true);
        let checks = doc_json["checks"].as_array().unwrap();
        assert!(
            checks.iter().any(|c| c["name"] == "schedule"
                && c["detail"].as_str().unwrap_or("").contains("hotspare"))
        );
        assert!(checks.iter().any(|c| {
            c["name"] == "storage"
                && c["detail"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Read-only WORM source verified")
        }));

        // 5) Wizard 3: Seed MS SQL FULL (+60 offset, created_at_utc > backup_finish_utc!) + LOG (+120 DST offset)
        // AND a PostgreSQL FULL dump -> verify native boundary timestamps, DST STOPAT offset, and PG renamed target script!
        let full_dir = worm_dir.join("DB2WORM").join("SalesDb").join("FULL");
        let log_dir = worm_dir.join("DB2WORM").join("SalesDb").join("LOG");
        let pg_dir = worm_dir.join("DB2WORM").join("ShopPg").join("FULL");
        std::fs::create_dir_all(&full_dir).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(&pg_dir).unwrap();

        let bak_bytes = b"simulated-native-mssql-full";
        let bak_path = full_dir.join("SalesDb_FULL_01.bak");
        std::fs::write(&bak_path, bak_bytes).unwrap();
        let (bak_sha, bak_len) = db2worm_core::sha256_file(&bak_path).unwrap();
        let full_finish =
            chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 3, 29, 0, 30, 0).unwrap();
        let full_created = full_finish + chrono::Duration::seconds(120); // Realistic post-upload lag!
        let manifest = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            database_name: "SalesDb".to_string(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            backup_kind: db2worm_core::BackupKind::Full,
            is_copy_only: false,
            created_at_utc: full_created,
            created_at_epoch: full_created.timestamp(),
            original_file_name: "SalesDb_FULL_01.bak".to_string(),
            original_size_bytes: bak_len,
            archive_file_name: "SalesDb_FULL_01.bak".to_string(),
            archive_size_bytes: bak_len,
            archive_sha256: bak_sha,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 50_000_000_000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                backup_set_guid: "11111111-2222-3333-4444-555555555555".to_string(),
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "150".to_string(),
                database_backup_lsn: "0".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                backup_start_utc: Some(full_finish - chrono::Duration::minutes(5)),
                backup_finish_utc: Some(full_finish),
                server_utc_offset_minutes: Some(60),
                logical_files: vec![db2worm_core::MsSqlLogicalFile {
                    logical_name: "SalesDb".to_string(),
                    file_type: "D".to_string(),
                    physical_name: r"C:\SQL\SalesDb.mdf".to_string(),
                    size_bytes: None,
                }],
                has_backup_checksums: Some(true),
            }),
            pg_globals_status: None,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            full_dir.join("SalesDb_FULL_01.bak.manifest.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let trn_path = log_dir.join("SalesDb_LOG_01.trn");
        std::fs::write(&trn_path, b"simulated-native-mssql-log").unwrap();
        let (trn_sha, trn_len) = db2worm_core::sha256_file(&trn_path).unwrap();
        let log_start =
            chrono::TimeZone::with_ymd_and_hms(&chrono::Utc, 2026, 3, 29, 1, 15, 0).unwrap();
        let log_finish = log_start + chrono::Duration::seconds(30);
        let log_created = log_finish + chrono::Duration::seconds(90);
        let log_manifest = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            database_name: "SalesDb".to_string(),
            engine: db2worm_core::DatabaseEngine::MsSql,
            backup_kind: db2worm_core::BackupKind::Log,
            is_copy_only: false,
            created_at_utc: log_created,
            created_at_epoch: log_created.timestamp(),
            original_file_name: "SalesDb_LOG_01.trn".to_string(),
            original_size_bytes: trn_len,
            archive_file_name: "SalesDb_LOG_01.trn".to_string(),
            archive_size_bytes: trn_len,
            archive_sha256: trn_sha,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 50_000_000_000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                backup_set_guid: "22222222-2222-3333-4444-555555555555".to_string(),
                first_lsn: "200".to_string(),
                last_lsn: "300".to_string(),
                checkpoint_lsn: "250".to_string(),
                database_backup_lsn: "100".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-001".to_string(),
                is_damaged: false,
                backup_start_utc: Some(log_start),
                backup_finish_utc: Some(log_finish),
                server_utc_offset_minutes: Some(120), // DST transition (+120 vs FULL's +60)!
                logical_files: Vec::new(),
                has_backup_checksums: Some(false), // mixed checksum chain (FULL=true, LOG=false) -> script must omit CHECKSUM!
            }),
            pg_globals_status: None,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            log_dir.join("SalesDb_LOG_01.trn.manifest.json"),
            serde_json::to_string_pretty(&log_manifest).unwrap(),
        )
        .unwrap();

        let pg_dump_path = pg_dir.join("ShopPg_FULL_01.dump");
        std::fs::write(&pg_dump_path, b"PGDMP-TEST-DATA").unwrap();
        let (pg_sha, pg_len) = db2worm_core::sha256_file(&pg_dump_path).unwrap();
        let pg_manifest = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            database_name: "ShopPg".to_string(),
            engine: db2worm_core::DatabaseEngine::PostgreSql,
            backup_kind: db2worm_core::BackupKind::Full,
            is_copy_only: false,
            created_at_utc: full_finish,
            created_at_epoch: full_finish.timestamp(),
            original_file_name: "ShopPg_FULL_01.dump".to_string(),
            original_size_bytes: pg_len,
            archive_file_name: "ShopPg_FULL_01.dump".to_string(),
            archive_size_bytes: pg_len,
            archive_sha256: pg_sha,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 50_000_000_000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: None,
            pg_globals_status: Some(db2worm_core::PgGlobalsStatus::Included),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            pg_dir.join("ShopPg_FULL_01.dump.manifest.json"),
            serde_json::to_string_pretty(&pg_manifest).unwrap(),
        )
        .unwrap();

        // Anti-exfiltration (#92): unsaved SMB host without one-time password rejected!
        let exfil_res: serde_json::Value = client
            .post(format!("{base}/api/wizard/reconstruct"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "smb",
                "network_profile": "offline_lan",
                "smb_unc": r"\\100.64.88.99\evil"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(exfil_res["ok"], false);

        let recon_res: serde_json::Value = client
            .post(format!("{base}/api/wizard/reconstruct"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "subdir": "DB2WORM"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(recon_res["ok"], true, "reconstruct failed: {recon_res}");
        assert!(recon_res["reconstructed_count"].as_u64().unwrap_or(0) >= 3);

        // Verify native MS SQL recovery boundaries (backup_finish_utc for FULL, backup_start_utc for LOG, NOT created_at_utc)!
        let sales_entry = recon_res["databases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["name"] == "SalesDb")
            .unwrap();
        let sales_pts = sales_entry["points"].as_array().unwrap();
        assert_eq!(sales_pts.len(), 2);
        let newest_ts = sales_pts[1]["timestamp_rfc3339"].as_str().unwrap();
        assert_eq!(newest_ts, "2026-03-29T01:15:00Z");

        // Submitting that newest timeline timestamp MUST succeed (no TargetTimeNotCovered) AND use final LOG's +120 DST offset!
        let plan_res: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "SalesDb",
                "stop_at_utc": newest_ts,
                "target_database": "SalesDb_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(plan_res["ok"], true, "disaster plan failed: {plan_res}");
        assert_eq!(plan_res["steps"].as_array().unwrap().len(), 2);
        let mssql_script = plan_res["restore_script"].as_str().unwrap_or("");
        assert!(mssql_script.contains("RESTORE DATABASE [SalesDb_Recovered]"));
        assert!(
            mssql_script.contains(r"C:\RestoreKit\step_000_")
                && mssql_script.contains(r"C:\RestoreKit\step_001_"),
            "expected unique per-step RestoreKit folders matching db2worm-restore:\n{mssql_script}"
        );
        assert!(
            !mssql_script.contains("CHECKSUM"),
            "mixed-checksum chain (FULL=true, LOG=false) must omit CHECKSUM in exported script:\n{mssql_script}"
        );
        assert!(
            mssql_script.contains("STOPAT = '2026-03-29T03:15:00'"),
            "expected DST +120 offset from final LOG, got:\n{mssql_script}"
        );
        assert!(
            plan_res["cli_command"]
                .as_str()
                .unwrap_or("")
                .contains("--target-db 'SalesDb_Recovered'")
        );

        // Literal single-quote escaping preserves `$` without Bash variable expansion!
        let dollar_plan: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "SalesDb",
                "stop_at_utc": newest_ts,
                "target_database": "Sales$Archive_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dollar_plan["ok"], true);
        assert!(
            dollar_plan["cli_command"]
                .as_str()
                .unwrap_or("")
                .contains("--target-db 'Sales$Archive_Recovered'"),
            "expected literal single-quoted $ target: {}",
            dollar_plan["cli_command"]
        );

        // PostgreSQL default `<db>_Recovered` target with overwrite=false MUST produce valid script (ok: true)!
        let pg_plan: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "ShopPg",
                "target_database": "ShopPg_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pg_plan["ok"], true, "PG disaster plan failed: {pg_plan}");
        let pg_script = pg_plan["restore_script"].as_str().unwrap_or("");
        assert!(
            pg_script.contains("createdb --template template0 -- 'ShopPg_Recovered'"),
            "{pg_script}"
        );
        assert!(pg_script.contains("pg_restore"), "{pg_script}");
        assert!(!pg_script.contains("dropdb"));

        // Invalid PG target (same name without allow_overwrite) MUST propagate ok: false (never ok: true with error text!)
        let pg_plan_err: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "ShopPg",
                "target_database": "ShopPg",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pg_plan_err["ok"], false);

        // Multi-source ambiguity in /api/wizard/disaster/plan: seed a second ShopPg with source_id ->
        // omitted source_id rejects, explicit "" selects legacy, explicit source_id selects srv2!
        let pg_dump2 = pg_dir.join("ShopPg_SRV2_FULL.dump");
        std::fs::write(&pg_dump2, b"PGDMP-SRV2-DATA").unwrap();
        let (pg2_sha, pg2_len) = db2worm_core::sha256_file(&pg_dump2).unwrap();
        let pg2_time = full_finish + chrono::Duration::hours(1);
        let pg_manifest2 = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            database_name: "ShopPg".to_string(),
            engine: db2worm_core::DatabaseEngine::PostgreSql,
            backup_kind: db2worm_core::BackupKind::Full,
            is_copy_only: false,
            created_at_utc: pg2_time,
            created_at_epoch: pg2_time.timestamp(),
            original_file_name: "ShopPg_SRV2_FULL.dump".to_string(),
            original_size_bytes: pg2_len,
            archive_file_name: "ShopPg_SRV2_FULL.dump".to_string(),
            archive_size_bytes: pg2_len,
            archive_sha256: pg2_sha,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 50_000_000_000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: None,
            pg_globals_status: Some(db2worm_core::PgGlobalsStatus::Included),
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            source_id: Some("pg:srv2:5432::ShopPg".to_string()),
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            pg_dir.join("ShopPg_SRV2_FULL.dump.manifest.json"),
            serde_json::to_string_pretty(&pg_manifest2).unwrap(),
        )
        .unwrap();
        let recon2: serde_json::Value = client
            .post(format!("{base}/api/wizard/reconstruct"))
            .json(&serde_json::json!({ "csrf_token": csrf, "subdir": "DB2WORM" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(recon2["ok"], true);

        let pg_amb: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "ShopPg",
                "target_database": "ShopPg_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pg_amb["ok"], false);
        assert!(pg_amb["error"].as_str().unwrap_or("").contains("Ambiguous"));

        let pg_legacy_only: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "ShopPg",
                "source_id": "",
                "target_database": "ShopPg_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pg_legacy_only["ok"], true);
        assert_eq!(pg_legacy_only["covered_until_utc"], "2026-03-29T00:30:00Z");
        // Exported CLI command preserves explicit legacy `--source-id ''` so `db2worm-restore` matches!
        assert!(
            pg_legacy_only["cli_command"]
                .as_str()
                .unwrap_or("")
                .contains("--source-id ''"),
            "expected explicit legacy --source-id '' in CLI command: {}",
            pg_legacy_only["cli_command"]
        );

        // Subdir scoping: scanning a different WORM subdir (`ALT_WORM`) with an older PG dump MUST
        // scope `/api/wizard/disaster/plan` strictly to `ALT_WORM` and NEVER leak newer `DB2WORM` dumps!
        let alt_pg_dir = worm_dir.join("ALT_WORM").join("ShopPg").join("FULL");
        std::fs::create_dir_all(&alt_pg_dir).unwrap();
        let alt_dump = alt_pg_dir.join("ShopPg_ALT_FULL.dump");
        std::fs::write(&alt_dump, b"PGDMP-ALT-OLD").unwrap();
        let (alt_sha, alt_len) = db2worm_core::sha256_file(&alt_dump).unwrap();
        let alt_time =
            full_finish - chrono::Duration::days(1) + chrono::Duration::milliseconds(500);
        let alt_manifest = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            database_name: "ShopPg".to_string(),
            engine: db2worm_core::DatabaseEngine::PostgreSql,
            backup_kind: db2worm_core::BackupKind::Full,
            is_copy_only: false,
            created_at_utc: alt_time,
            created_at_epoch: alt_time.timestamp(),
            original_file_name: "ShopPg_ALT_FULL.dump".to_string(),
            original_size_bytes: alt_len,
            archive_file_name: "ShopPg_ALT_FULL.dump".to_string(),
            archive_size_bytes: alt_len,
            archive_sha256: alt_sha,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 50_000_000_000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            alt_pg_dir.join("ShopPg_ALT_FULL.dump.manifest.json"),
            serde_json::to_string_pretty(&alt_manifest).unwrap(),
        )
        .unwrap();
        // Also seed a non-ASCII UTF-8 subdir (`äö`) with a distinct backup_id so both rows coexist
        // in SQLite and prove subdir prefix comparison never panics on multi-byte UTF-8 boundaries!
        let mut utf8_manifest = alt_manifest.clone();
        utf8_manifest.backup_id = db2worm_core::BackupId::new();
        let utf8_dir = worm_dir.join("äö").join("ShopPg").join("FULL");
        std::fs::create_dir_all(&utf8_dir).unwrap();
        std::fs::write(utf8_dir.join("ShopPg_ALT_FULL.dump"), b"PGDMP-ALT-OLD").unwrap();
        std::fs::write(
            utf8_dir.join("ShopPg_ALT_FULL.dump.manifest.json"),
            serde_json::to_string_pretty(&utf8_manifest).unwrap(),
        )
        .unwrap();
        let recon_utf8: serde_json::Value = client
            .post(format!("{base}/api/wizard/reconstruct"))
            .json(&serde_json::json!({ "csrf_token": csrf, "subdir": "äö" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(recon_utf8["ok"], true);

        let recon_alt: serde_json::Value = client
            .post(format!("{base}/api/wizard/reconstruct"))
            .json(&serde_json::json!({ "csrf_token": csrf, "subdir": "ALT_WORM" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(recon_alt["ok"], true);

        let alt_plan: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "ShopPg",
                "source_worm_subdir": "ALT_WORM",
                "stop_at_utc": "2026-03-28T00:30:00.500Z",
                "target_database": "ShopPg_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alt_plan["ok"], true, "ALT_WORM plan failed: {alt_plan}");
        assert_eq!(alt_plan["covered_until_utc"], "2026-03-28T00:30:00.500Z");
        assert!(
            alt_plan["cli_command"]
                .as_str()
                .unwrap_or("")
                .contains("--subdir 'ALT_WORM'")
        );
        assert!(
            alt_plan["cli_command"]
                .as_str()
                .unwrap_or("")
                .contains("--stop-at '2026-03-28T00:30:00.500Z'"),
            "fractional seconds must be preserved in --stop-at: {}",
            alt_plan["cli_command"]
        );

        let pg_srv2_only: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "ShopPg",
                "source_id": "pg:srv2:5432::ShopPg",
                "target_database": "ShopPg_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(pg_srv2_only["ok"], true);
        assert_eq!(pg_srv2_only["covered_until_utc"], "2026-03-29T01:30:00Z");

        // Live Disaster Execute guards: unknown connection (#92), system DB, traversal subdir & unconfirmed overwrite blocked!
        let dr_bad_conn: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": "unsaved-attacker-conn",
                "source_database": "SalesDb",
                "target_database": "SalesDb_Recovered"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dr_bad_conn["ok"], false);

        let saved_conn_id = after_w2.connections[0].id.clone();
        let dr_sys_db: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": saved_conn_id,
                "source_database": "SalesDb",
                "target_database": "master",
                "allow_overwrite": true,
                "confirm_overwrite": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dr_sys_db["ok"], false);

        let dr_bad_subdir: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": saved_conn_id,
                "source_database": "SalesDb",
                "source_worm_subdir": "../../etc",
                "target_database": "SalesDb_Recovered"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dr_bad_subdir["ok"], false);

        let dr_unconfirmed: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": saved_conn_id,
                "source_database": "SalesDb",
                "target_database": "SalesDb",
                "allow_overwrite": true,
                "confirm_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dr_unconfirmed["ok"], false);

        let dr_dispatched: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": after_w2.connections[0].id,
                "source_database": "SalesDb",
                "target_database": "SalesDb_Recovered",
                "allow_overwrite": false,
                "run_checkdb": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dr_dispatched["ok"], true);
        assert!(dr_dispatched["job_id"].as_str().is_some());

        // 5b) Explicit empty subdir ("") targets share root across reconstruct, disaster plan/execute & apply,
        // while omitting `subdir` preserves the existing configured value.
        let root_pg_dir = worm_dir.join("RootDb").join("FULL");
        std::fs::create_dir_all(&root_pg_dir).unwrap();
        let root_dump = root_pg_dir.join("RootDb_FULL_01.dump");
        std::fs::write(&root_dump, b"PGDMP-ROOT").unwrap();
        let (root_sha, root_len) = db2worm_core::sha256_file(&root_dump).unwrap();
        let mut root_manifest = alt_manifest.clone();
        root_manifest.backup_id = db2worm_core::BackupId::new();
        root_manifest.database_name = "RootDb".to_string();
        root_manifest.original_file_name = "RootDb_FULL_01.dump".to_string();
        root_manifest.original_size_bytes = root_len;
        root_manifest.archive_file_name = "RootDb_FULL_01.dump".to_string();
        root_manifest.archive_size_bytes = root_len;
        root_manifest.archive_sha256 = root_sha;
        std::fs::write(
            root_pg_dir.join("RootDb_FULL_01.dump.manifest.json"),
            serde_json::to_string_pretty(&root_manifest).unwrap(),
        )
        .unwrap();

        let recon_root: serde_json::Value = client
            .post(format!("{base}/api/wizard/reconstruct"))
            .json(&serde_json::json!({ "csrf_token": csrf, "subdir": "" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            recon_root["ok"], true,
            "root reconstruct failed: {recon_root}"
        );
        let root_dbs = recon_root["databases"].as_array().unwrap();
        assert!(
            root_dbs.iter().any(|d| d["name"] == "RootDb"),
            "RootDb missing from share-root scan: {recon_root}"
        );
        assert!(
            root_dbs
                .iter()
                .all(|d| d["name"] != "SalesDb" && d["name"] != "ShopPg"),
            "nested DB2WORM/ALT_WORM backups must not leak into share-root scan: {recon_root}"
        );

        let sales_at_root_plan: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "SalesDb",
                "source_worm_subdir": "",
                "target_database": "SalesDb_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            sales_at_root_plan["ok"], false,
            "nested DB2WORM/SalesDb must not match share-root plan: {sales_at_root_plan}"
        );

        let root_plan: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "RootDb",
                "source_worm_subdir": "",
                "target_database": "RootDb_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(root_plan["ok"], true, "root plan failed: {root_plan}");
        assert!(
            root_plan["cli_command"]
                .as_str()
                .unwrap_or("")
                .contains("--subdir ''")
                && root_plan["cli_command"]
                    .as_str()
                    .unwrap_or("")
                    .contains("--engine postgres"),
            "expected explicit empty --subdir '' and --engine postgres in CLI command: {}",
            root_plan["cli_command"]
        );

        let bad_eng_plan: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/plan"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "database": "RootDb",
                "engine": "oracle",
                "source_worm_subdir": "",
                "target_database": "RootDb_Recovered",
                "allow_overwrite": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_eng_plan["ok"], false);

        let root_exec: serde_json::Value = client
            .post(format!("{base}/api/wizard/disaster/execute"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "target_connection_id": after_w2.connections[0].id,
                "source_database": "RootDb",
                "source_worm_subdir": "",
                "target_database": "RootDb_Recovered",
                "allow_overwrite": false,
                "run_checkdb": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(root_exec["ok"], true, "root execute failed: {root_exec}");

        let w2_clear_sub: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-HOTSPARE-02",
                "combined_mode": false,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "   ",
                "engine": "mssql",
                "host": "127.0.0.1",
                "instance_name": "HOTSPARE",
                "username": "db2worm_restore",
                "source_database": "SalesDb",
                "standby_mode": "standby",
                "poll_interval_minutes": 15,
                "checkdb_hour_utc": 3,
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            w2_clear_sub["ok"], true,
            "hotspare clear subdir failed: {w2_clear_sub}"
        );
        let cleared_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(cleared_cfg.storage.subdir, "");
        assert_eq!(cleared_cfg.restore_tasks[0].source_worm_subdir, "");

        let w2_set_sub: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-HOTSPARE-02",
                "combined_mode": false,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "engine": "mssql",
                "host": "127.0.0.1",
                "instance_name": "HOTSPARE",
                "username": "db2worm_restore",
                "source_database": "SalesDb",
                "standby_mode": "standby",
                "poll_interval_minutes": 15,
                "checkdb_hour_utc": 3,
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w2_set_sub["ok"], true);
        let w2_omit_sub: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "server_name": "SQL-HOTSPARE-02",
                "combined_mode": false,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "engine": "mssql",
                "host": "127.0.0.1",
                "instance_name": "HOTSPARE",
                "username": "db2worm_restore",
                "source_database": "SalesDb",
                "standby_mode": "standby",
                "poll_interval_minutes": 15,
                "checkdb_hour_utc": 3,
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(w2_omit_sub["ok"], true);
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().storage.subdir,
            "DB2WORM"
        );

        // 6) Settings Section 0 also persists server_role=combined cleanly
        let role_save = client
            .post(format!("{base}/settings/server/save"))
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("server_name", "SQL-COMBINED-01"),
                ("server_role", "combined"),
                ("timezone", "Europe/Berlin"),
                ("min_free_disk_gb", "25"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(role_save.status(), reqwest::StatusCode::OK);
        let combined_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(
            combined_cfg.server.role,
            db2worm_daemon::ServerRole::Combined
        );

        server.abort();
    }

    #[test]
    fn tailscale_bind_guard_and_headless_status_auth_cli_work_end_to_end() {
        assert!(db2worm_daemon::is_tailscale_bind("100.64.0.10:8742"));
        assert!(db2worm_daemon::is_tailscale_bind("100.127.255.254:8742"));
        assert!(db2worm_daemon::is_tailscale_bind(
            "[fd7a:115c:a1e0::1]:8742"
        ));
        assert!(!db2worm_daemon::is_tailscale_bind("0.0.0.0:8742"));
        assert!(!db2worm_daemon::is_tailscale_bind("[::]:8742"));
        assert!(!db2worm_daemon::is_tailscale_bind("192.168.1.50:8742"));
        assert!(!db2worm_daemon::is_tailscale_bind("127.0.0.1:8742"));

        assert!(
            db2worm_daemon::validate_bind_addr_for_profile(
                "127.0.0.1:8742",
                db2worm_core::NetworkProfile::TailscaleStrict
            )
            .is_ok()
        );
        assert!(
            db2worm_daemon::validate_bind_addr_for_profile(
                "100.88.1.5:8742",
                db2worm_core::NetworkProfile::TailscaleStrict
            )
            .is_ok()
        );
        assert!(
            db2worm_daemon::validate_bind_addr_for_profile(
                "0.0.0.0:8742",
                db2worm_core::NetworkProfile::TailscaleStrict
            )
            .is_err()
        );
        assert!(
            db2worm_daemon::validate_bind_addr_for_profile(
                "192.168.10.5:8742",
                db2worm_core::NetworkProfile::TailscaleStrict
            )
            .is_err()
        );
        assert!(
            db2worm_daemon::validate_bind_addr_for_profile(
                "192.168.10.5:8742",
                db2worm_core::NetworkProfile::OfflineLan
            )
            .is_ok()
        );

        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let cfg = DaemonConfig::for_config_path(&cfg_path, Some(dir.path().join("data")));
        cfg.save(&cfg_path).unwrap();

        // Both flags false or both true must fail cleanly (never accept token on argv).
        let mut empty = std::io::Cursor::new(b"" as &[u8]);
        assert!(run_auth_set_from_reader(cfg_path.clone(), false, false, &mut empty).is_err());
        assert!(run_auth_set_from_reader(cfg_path.clone(), true, true, &mut empty).is_err());

        // Generate + store in Vault.
        run_auth_set_from_reader(cfg_path.clone(), true, false, &mut empty).unwrap();
        assert!(resolve_admin_token(&cfg.data_dir).unwrap().is_some());

        // Overwrite via stdin.
        let mut custom = std::io::Cursor::new(b"LinuxRemoteAdminToken!2026\n" as &[u8]);
        run_auth_set_from_reader(cfg_path.clone(), false, true, &mut custom).unwrap();
        let (tok, src) = resolve_admin_token(&cfg.data_dir).unwrap().unwrap();
        assert_eq!(src, SecretSource::Vault);
        assert_eq!(tok.expose(), "LinuxRemoteAdminToken!2026");

        // Status CLI (both auth status & daemon status in en/de/json).
        run_auth_status_cmd(cfg_path.clone(), false).unwrap();
        run_auth_status_cmd(cfg_path.clone(), true).unwrap();
        run_status_cmd(cfg_path.clone(), "en", false).unwrap();
        run_status_cmd(cfg_path.clone(), "de", false).unwrap();
        run_status_cmd(cfg_path.clone(), "en", true).unwrap();

        // Clear Vault admin token cleanly.
        run_auth_clear_cmd(cfg_path.clone()).unwrap();
        run_auth_clear_cmd(cfg_path).unwrap();
    }

    #[tokio::test]
    async fn remote_auth_hardening_enforces_bind_guard_https_secure_cookie_rate_limit_and_audit() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(dir.path().join("data")));
        cfg.network_profile = db2worm_core::NetworkProfile::TailscaleStrict;
        cfg.bind_addr = "0.0.0.0:8742".to_string();
        cfg.save(&cfg_path).unwrap();

        // 1) Daemon refuses wildcard bind under tailscale_strict before binding socket.
        let (_tx, rx) = watch::channel(false);
        let bind_err = db2worm_daemon::run_daemon_server(cfg_path.clone(), OperationId::new(), rx)
            .await
            .unwrap_err()
            .to_string();
        assert!(bind_err.contains("tailscale_strict"));

        // 1b) Corrupt encrypted Vault MUST fail closed at daemon startup even on loopback (`127.0.0.1`).
        let corrupt_dir = tempdir().unwrap();
        let corrupt_cfg_path = corrupt_dir.path().join("db2worm.toml");
        let mut corrupt_cfg =
            DaemonConfig::for_config_path(&corrupt_cfg_path, Some(corrupt_dir.path().join("data")));
        corrupt_cfg.bind_addr = "127.0.0.1:0".to_string();
        corrupt_cfg.save(&corrupt_cfg_path).unwrap();
        std::fs::create_dir_all(&corrupt_cfg.data_dir).unwrap();
        std::fs::write(corrupt_cfg.data_dir.join("secrets.enc.json"), "{corrupt").unwrap();
        if std::env::var_os("DB2WORM_ADMIN_TOKEN").is_none() {
            let (_tx2, rx2) = watch::channel(false);
            let vault_err =
                db2worm_daemon::run_daemon_server(corrupt_cfg_path, OperationId::new(), rx2)
                    .await
                    .unwrap_err()
                    .to_string();
            assert!(vault_err.contains("Secret Vault"));
        }

        // 2) Daemon loads Vault-stored admin token on loopback (for `tailscale serve`) and enforces it.
        cfg.bind_addr = "127.0.0.1:0".to_string();
        cfg.save(&cfg_path).unwrap();
        let admin_secret = "VaultBackedSuperSecretAdminToken!42";
        save_admin_token_in_vault(&cfg.data_dir, admin_secret).unwrap();

        let catalog = CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new_with_token(
            cfg.clone(),
            catalog,
            cfg_path.clone(),
            Some(admin_secret.to_string()),
        ));
        let app = build_router(state.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // Unauthenticated API access -> 401.
        let unauth = client
            .get(format!("{base}/api/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Wrong login + login behind `tailscale serve` (X-Forwarded-Proto: https -> Secure cookie).
        let bad_login = client
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=WrongToken123456789")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_login.status(), reqwest::StatusCode::UNAUTHORIZED);

        let ok_login = client
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .header("x-forwarded-proto", "https")
            .body(format!("token={admin_secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_login.status(), reqwest::StatusCode::SEE_OTHER);
        let set_cookie = ok_login
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("; Secure"));

        // Behind `tailscale serve` (loopback bind), X-Forwarded-Host matches Origin cleanly on logout.
        let session_cookie = set_cookie.split(';').next().unwrap().to_string();
        let csrf = state.csrf_token.clone();
        let logout_ok = client
            .post(format!("{base}/logout"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header(reqwest::header::ORIGIN, "https://db-linux.tail1234.ts.net")
            .header("x-forwarded-host", "db-linux.tail1234.ts.net")
            .header("x-forwarded-proto", "https")
            .header("x-db2worm-csrf", &csrf)
            .body("")
            .send()
            .await
            .unwrap();
        assert_eq!(logout_ok.status(), reqwest::StatusCode::SEE_OTHER);
        let clear_cookie = logout_ok
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(clear_cookie.contains("Max-Age=0; Secure"));

        // Brute-forcing API Bearer token trips rate limit (429) after 10 failures!
        for _ in 0..10 {
            let r = client
                .get(format!("{base}/api/status"))
                .header(reqwest::header::AUTHORIZATION, "Bearer wrong-token-attempt")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
        }
        let limited = client
            .get(format!("{base}/api/status"))
            .header(reqwest::header::AUTHORIZATION, "Bearer wrong-token-attempt")
            .send()
            .await
            .unwrap();
        assert_eq!(limited.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

        // Additional blocked guesses must throttle `auth.rate_limited` audit inserts per client (#57).
        for _ in 0..4 {
            let throttled = client
                .get(format!("{base}/api/status"))
                .header(reqwest::header::AUTHORIZATION, "Bearer wrong-token-attempt")
                .send()
                .await
                .unwrap();
            assert_eq!(throttled.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        }

        // Same rate-limited client MUST receive 429 even when presenting the valid token (#57).
        let same_ip_blocked = client
            .get(format!("{base}/"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {admin_secret}"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(
            same_ip_blocked.status(),
            reqwest::StatusCode::TOO_MANY_REQUESTS
        );

        // A different client IP behind the loopback reverse proxy MUST still succeed (#40, #57).
        let other_ip_ok = client
            .get(format!("{base}/"))
            .header("x-forwarded-for", "100.64.0.42")
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {admin_secret}"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(other_ip_ok.status(), reqwest::StatusCode::OK);

        // Audit log must record auth events, throttle `auth.rate_limited`, and NEVER leak the secret token!
        let events = CatalogStore::open(&cfg.data_dir.join("catalog.db"))
            .unwrap()
            .list_audit_events(None, 50)
            .unwrap();
        assert!(events.iter().any(|e| e.action == "auth.login_failed"));
        assert!(events.iter().any(|e| e.action == "auth.login"));
        assert!(events.iter().any(|e| e.action == "auth.token_rejected"));
        let rate_limited_count = events
            .iter()
            .filter(|e| e.action == "auth.rate_limited")
            .count();
        assert_eq!(
            rate_limited_count, 1,
            "flooded rate-limited guesses from one client must emit 1 throttled audit row (#57)"
        );
        for ev in &events {
            assert!(!ev.detail.contains(admin_secret));
            assert!(!ev.detail.contains("WrongToken123456789"));
        }

        server.abort();
    }

    #[tokio::test]
    async fn local_db_auto_discovery_and_quick_save_connection_work_in_wizards_and_settings() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let cfg = DaemonConfig::for_config_path(&cfg_path, Some(dir.path().join("data")));
        cfg.save(&cfg_path).unwrap();
        let catalog = CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap();

        let sim = vec![
            db2worm_daemon::make_detected(
                db2worm_daemon::DetectedEngineKind::MsSql,
                Some(1433),
                Some("WAWI".to_string()),
                Some("MSSQL$WAWI".to_string()),
                Some("SQL Server 2022 (16.0.4125.3)".to_string()),
                "sql_browser+windows_service+pid_verified",
                true,
            ),
            db2worm_daemon::make_detected(
                db2worm_daemon::DetectedEngineKind::MySqlMariaDb,
                Some(3306),
                None,
                Some("mariadb.service".to_string()),
                Some("MariaDB".to_string()),
                "tcp_probe",
                false,
            ),
        ];
        let state = Arc::new(
            AppState::new(cfg.clone(), catalog, cfg_path.clone()).with_simulated_local_servers(sim),
        );
        let csrf = state.csrf_token.clone();
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1) GET /api/databases/local-servers returns official + informational detected servers.
        let det: serde_json::Value = client
            .get(format!("{base}/api/databases/local-servers?refresh=1"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let srvs = det["servers"].as_array().unwrap();
        assert_eq!(srvs.len(), 2);
        assert_eq!(srvs[0]["engine_slug"], "mssql");
        assert_eq!(srvs[0]["support_level"], "official");
        assert_eq!(srvs[0]["service_verified"], true);
        assert_eq!(srvs[0]["instance_name"], "WAWI");
        assert_eq!(srvs[1]["support_level"], "detected_only");
        assert_eq!(srvs[1]["service_verified"], false);

        // 2) POST /api/connections/quick-save enforces CSRF, validates input & encrypts password in Vault.
        let no_csrf = client
            .post(format!("{base}/api/connections/quick-save"))
            .json(&serde_json::json!({ "engine": "mssql", "host": "127.0.0.1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(no_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        let bad_eng: serde_json::Value = client
            .post(format!("{base}/api/connections/quick-save"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mariadb",
                "host": "127.0.0.1"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_eng["ok"], false);

        let bad_key: serde_json::Value = client
            .post(format!("{base}/api/connections/quick-save"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "engine": "mssql",
                "host": "127.0.0.1",
                "password_env": "DB2WORM_ADMIN_TOKEN",
                "password_once": "nope"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_key["ok"], false);

        let rec_pw = "QuickRecoverySecret!99";
        let ok_save: serde_json::Value = client
            .post(format!("{base}/api/connections/quick-save"))
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "name": "Local Recovery SQL (WAWI)",
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1433",
                "instance_name": "WAWI",
                "username": "db2worm_restore",
                "password_once": rec_pw,
                "windows_auth": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ok_save["ok"], true);
        assert!(!ok_save.to_string().contains(rec_pw));
        let saved_cfg = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(saved_cfg.connections.len(), 1);
        assert!(!saved_cfg.connections[0].trust_server_certificate);
        assert_eq!(
            saved_cfg.connections[0].instance_name.as_deref(),
            Some("WAWI")
        );
        let env_key = saved_cfg.connections[0].password_env.as_deref().unwrap();
        let resolved_pw = db2worm_daemon::resolve_secret(&cfg.data_dir, env_key).unwrap();
        assert_eq!(resolved_pw.expose(), rec_pw);

        // Saving a conflicting engine, host, port, OR named instance under the same connection name
        // must be rejected so inline quick-save can never silently overwrite an unrelated connection.
        for bad_payload in [
            serde_json::json!({
                "csrf_token": csrf,
                "name": "Local Recovery SQL (WAWI)",
                "engine": "postgresql",
                "host": "10.0.0.5"
            }),
            serde_json::json!({
                "csrf_token": csrf,
                "name": "Local Recovery SQL (WAWI)",
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "51433",
                "instance_name": "WAWI"
            }),
            serde_json::json!({
                "csrf_token": csrf,
                "name": "Local Recovery SQL (WAWI)",
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1433",
                "instance_name": "SQLEXPRESS"
            }),
        ] {
            let conflict: serde_json::Value = client
                .post(format!("{base}/api/connections/quick-save"))
                .json(&bad_payload)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(conflict["ok"], false);
            assert!(
                conflict["summary"]
                    .as_str()
                    .unwrap_or("")
                    .contains("already exists")
            );
        }

        // 3) Verify EN Dashboard & Settings use "Host / Instance" (never German "Host / Instanz")
        //    and optional watcher & local discovery markers are present in /setup.
        let dash_en = client
            .get(format!("{base}/?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(dash_en.contains("Host / Instance"));
        assert!(!dash_en.contains("Host / Instanz"));
        assert!(dash_en.contains("optional"));

        let settings_en = client
            .get(format!("{base}/settings?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(settings_en.contains("Auto-Detect Local Servers"));
        assert!(!settings_en.contains("Host / Instanz"));

        let setup_en = client
            .get(format!("{base}/setup?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(setup_en.contains("w1-detected-servers"));
        assert!(setup_en.contains("w2-detected-servers"));
        assert!(setup_en.contains("w3-detected-servers"));
        assert!(setup_en.contains("Optional NAS Watcher"));

        server.abort();
    }

    #[tokio::test]
    async fn repeated_login_failures_dispatch_single_throttled_security_alert_and_audit() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(dir.path().join("data")));

        // Start a local mock webhook receiver to verify real alert delivery + 5-min anti-spam throttle.
        let webhook_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let webhook_addr = webhook_listener.local_addr().unwrap();
        let received_count = Arc::new(AtomicUsize::new(0));
        let last_payload = Arc::new(std::sync::Mutex::new(String::new()));
        let cnt_bg = Arc::clone(&received_count);
        let pay_bg = Arc::clone(&last_payload);
        let webhook_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = webhook_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await {
                    let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Ok(mut g) = pay_bg.lock() {
                        *g = req_text;
                    }
                    cnt_bg.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            }
        });

        cfg.notify.allow_insecure_local_urls = true;
        cfg.notify
            .webhook_urls
            .push(format!("http://{webhook_addr}/security-alert"));
        cfg.save(&cfg_path).unwrap();
        let catalog = CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new_with_token(
            cfg.clone(),
            catalog,
            cfg_path.clone(),
            Some("CorrectAdminSecret!99".to_string()),
        ));
        let state_ref = Arc::clone(&state);
        // Also assert zero-copy `config_arc()` shares the exact same Arc allocation across reads!
        assert!(Arc::ptr_eq(&state.config_arc(), &state.config_arc()));

        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // Send 10 failed Web UI logins -> 10th hits LOGIN_RATE_LIMIT_MAX_FAILURES and fires 1 CRITICAL alert!
        for _ in 0..10 {
            let resp = client
                .post(format!("{base}/login"))
                .form(&[("token", "wrong-secret")])
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);
        }
        // 11th & 12th attempts (Web UI + API Bearer) return 429 and MUST NOT trigger duplicate alerts.
        let r11 = client
            .post(format!("{base}/login"))
            .form(&[("token", "wrong-secret")])
            .send()
            .await
            .unwrap();
        assert_eq!(r11.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        let r12 = client
            .get(format!("{base}/export/config.toml"))
            .header("authorization", "Bearer wrong-secret")
            .send()
            .await
            .unwrap();
        assert_eq!(r12.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

        // Wait up to 3s for the async background alert task to deliver to the mock webhook.
        for _ in 0..30 {
            if received_count.load(Ordering::SeqCst) >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(received_count.load(Ordering::SeqCst), 1);
        let payload = last_payload.lock().unwrap().clone();
        assert!(payload.contains("DB2WORM Security Alert"));
        assert!(payload.contains("CRITICAL"));
        assert!(!payload.contains("CorrectAdminSecret!99"));
        assert!(!payload.contains("wrong-secret"));

        // Verify `auth.brute_force_alert` is recorded in the SQLite audit log.
        let events = state_ref
            .catalog
            .lock()
            .unwrap()
            .list_audit_events(None, 50)
            .unwrap();
        assert!(events.iter().any(|e| e.action == "auth.brute_force_alert"));

        server.abort();
        webhook_srv.abort();
    }

    #[tokio::test]
    async fn block5_windows_auth_guard_prevalidation_and_non_loopback_xff() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(dir.path().join("data")));
        // Non-loopback bind_addr: spoofed X-Forwarded-For must be ignored (#57).
        cfg.bind_addr = "10.0.0.5:8742".to_string();
        cfg.connections.push(db2worm_daemon::DbmsConnectionConfig {
            id: "win-conn".to_string(),
            name: "WinAuth SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: false,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap();
        let admin_secret = "NonLoopbackAdmin!2026";
        let state = Arc::new(AppState::new_with_token(
            cfg.clone(),
            catalog,
            cfg_path.clone(),
            Some(admin_secret.to_string()),
        ));
        let csrf = state.csrf_token.clone();
        let state_ref = Arc::clone(&state);

        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. #57: After 10 failed attempts on a non-loopback bind, spoofed X-Forwarded-For MUST NOT bypass 429.
        for _ in 0..10 {
            let r = client
                .get(format!("{base}/api/status"))
                .header(reqwest::header::AUTHORIZATION, "Bearer wrong-token")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
        }
        let spoofed = client
            .get(format!("{base}/api/status"))
            .header("x-forwarded-for", "100.64.0.99")
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {admin_secret}"),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(spoofed.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

        // Authenticate via valid session on a separate test server? No: use a fresh state for #73.
        server.abort();

        let catalog2 = CatalogStore::open(&cfg.data_dir.join("catalog2.db")).unwrap();
        let state2 = Arc::new(AppState::new(cfg.clone(), catalog2, cfg_path.clone()));
        let csrf2 = state2.csrf_token.clone();
        let state2_ref = Arc::clone(&state2);
        let app2 = build_router(state2);
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = tokio::spawn(async move {
            axum::serve(listener2, app2).await.unwrap();
        });
        let base2 = format!("http://{addr2}");

        // 2. #73: Saved windows_auth=true connection must NOT authorize reusing stored SQL password.
        let reuse_err: serde_json::Value = client
            .post(format!("{base2}/api/databases/test"))
            .header("x-db2worm-csrf", &csrf2)
            .json(&serde_json::json!({
                "csrf_token": csrf2,
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1433",
                "username": "sa",
                "windows_auth": false,
                "encrypt_connection": false,
                "trust_server_certificate": true
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reuse_err["ok"], serde_json::json!(false));
        assert!(
            reuse_err["summary"]
                .as_str()
                .unwrap_or("")
                .contains("Refused reusing stored credentials")
        );

        // 3. #73: Invalid OS-reserved password_env ("PATH" / "COMSPEC") rejected BEFORE persisting config.
        let before_toml = std::fs::read_to_string(&cfg_path).unwrap();
        let _add_resp = client
            .post(format!("{base2}/settings/databases/add"))
            .header("x-db2worm-csrf", &csrf2)
            .form(&[
                ("csrf_token", csrf2.as_str()),
                ("name", "bad-db"),
                ("engine", "mssql"),
                ("host", "127.0.0.1"),
                ("port", "1433"),
                ("username", "sa"),
                ("password_env", "PATH"),
                ("vault_password", "StrongPass!123"),
            ])
            .send()
            .await
            .unwrap();
        assert!(state2_ref.config_snapshot().databases.is_empty());
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), before_toml);

        let qs_resp: serde_json::Value = client
            .post(format!("{base2}/api/connections/quick-save"))
            .header("x-db2worm-csrf", &csrf2)
            .json(&serde_json::json!({
                "csrf_token": csrf2,
                "name": "bad-qs",
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1433",
                "username": "sa",
                "password_env": "COMSPEC",
                "password_once": "StrongPass!123",
                "windows_auth": false,
                "encrypt_connection": true,
                "trust_server_certificate": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(qs_resp["ok"], serde_json::json!(false));
        assert_eq!(state2_ref.config_snapshot().connections.len(), 1);
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), before_toml);
        let _ = (csrf, state_ref);

        server2.abort();
    }

    #[tokio::test]
    async fn block6_storage_test_errors_empty_subdir_pg_instance_and_dashboard_settings() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&worm_dir).unwrap();
        // Create a regular file where a subdirectory is expected to test NotADirectory (#69).
        std::fs::write(worm_dir.join("notadir"), b"plain").unwrap();

        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(dir.path().join("data")));
        cfg.network_profile = db2worm_core::NetworkProfile::OfflineLan;
        cfg.storage.local_path = Some(worm_dir.clone());
        cfg.storage.subdir = "DB2WORM".to_string();
        cfg.recovery_key_confirmed = true;
        cfg.connections.push(db2worm_daemon::DbmsConnectionConfig {
            id: "c-pg".to_string(),
            name: "PG".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            windows_auth: false,
            username: Some("postgres".to_string()),
            password_env: None,
            encrypt_connection: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.jobs.push(db2worm_daemon::BackupJobConfig {
            id: "j-uncov".to_string(),
            name: "Uncovered Job".to_string(),
            connection_id: "c-pg".to_string(),
            selection_mode: db2worm_daemon::DatabaseSelectionMode::Selected,
            selected_databases: vec!["ShopUncovered".to_string()],
            enabled: true,
            ..Default::default()
        });
        cfg.save(&cfg_path).unwrap();

        // Seed standby_state.json for a disabled/deleted task so Dashboard KPI must ignore it (#40).
        let mut sb = db2worm_daemon::StandbyStateStore::default();
        sb.entries.insert(
            "ghost-task::erp".to_string(),
            db2worm_daemon::StandbyDbState {
                task_id: "ghost-task".to_string(),
                source_key: "erp".to_string(),
                source_database: "erp".to_string(),
                target_database: "erp_sb".to_string(),
                engine: DatabaseEngine::MsSql,
                applied_full_guid: None,
                applied_recovery_fork_id: None,
                applied_last_lsn: None,
                applied_backup_id: None,
                covered_until_utc: Some(Utc::now()),
                last_sync_utc: Some(Utc::now()),
                last_checkdb_utc: Some(Utc::now()),
                last_checkdb_passed: Some(true),
                last_checkdb_summary: None,
                verified_full_guid: None,
                last_applied_steps: 1,
                last_error: None,
                promoted_at_utc: None,
                last_attempted_checkdb_full_guid: None,
                last_attempted_checkdb_utc: None,
                applied_restore_mode: None,
                applied_logical_files: Vec::new(),
                pg_write_protected: false,
                newer_backup_expected_by_utc: None,
                seed_failure: None,
                requires_absent_target: false,
                takeover_candidate_since_utc: None,
            },
        );
        sb.save(&cfg.data_dir).unwrap();

        let catalog = CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new(cfg.clone(), catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();
        let state_ref = Arc::clone(&state);
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1. #69: Local subpath pointing to a regular file must fail (not fake ok:true with 0 items).
        let local_err: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "notadir"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(local_err["ok"], serde_json::json!(false));

        // 2. #69: Broken S3 endpoint must fail (not swallow error via no-op ensure_dir).
        let mut s3_cfg = state_ref.config_snapshot();
        s3_cfg.storage.local_path = None;
        s3_cfg.storage.s3_endpoint = Some("https://127.0.0.1:1".to_string());
        s3_cfg.storage.s3_region = Some("us-east-1".to_string());
        s3_cfg.storage.s3_bucket = Some("nonexistent-bucket".to_string());
        state_ref.replace_config(s3_cfg);
        let s3_err: serde_json::Value = client
            .post(format!("{base}/api/storage/test"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "s3",
                "network_profile": "offline_lan",
                "s3_endpoint": "https://127.0.0.1:1",
                "s3_region": "us-east-1",
                "s3_bucket": "nonexistent-bucket",
                "subdir": "DB2WORM"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(s3_err["ok"], serde_json::json!(false));
        state_ref.replace_config(cfg.clone());

        // 3. #72: Saving a standby task with explicit empty source_worm_subdir keeps "" (share root).
        let _rt_resp = client
            .post(format!("{base}/restore/tasks/save"))
            .header("x-db2worm-csrf", &csrf)
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "Root Task"),
                ("source_database", "*"),
                ("source_worm_subdir", ""),
                ("target_connection_id", "c-pg"),
                ("target_database_name", "root_sb"),
                ("restore_mode", "recovery"),
                ("enabled", "true"),
            ])
            .send()
            .await
            .unwrap();
        let saved_task = state_ref
            .config_snapshot()
            .restore_tasks
            .into_iter()
            .find(|t| t.name == "Root Task")
            .expect("root task saved");
        assert_eq!(saved_task.source_worm_subdir, "");

        // 4. #72: Switching/saving a PostgreSQL connection clears instance_name.
        let qs_pg: serde_json::Value = client
            .post(format!("{base}/api/connections/quick-save"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "name": "PG No Instance",
                "engine": "postgresql",
                "host": "127.0.0.1",
                "port": "5432",
                "instance_name": "SQLEXPRESS",
                "username": "postgres",
                "windows_auth": false,
                "encrypt_connection": false,
                "trust_server_certificate": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(qs_pg["ok"], serde_json::json!(true));
        let pg_conn = state_ref
            .config_snapshot()
            .connections
            .into_iter()
            .find(|c| c.name == "PG No Instance")
            .unwrap();
        assert_eq!(pg_conn.instance_name, None);

        // 5. #40: Dashboard DE localizes title/next_runs, surfaces uncovered Selected job DB, and ignores deleted task KPI.
        let dash_de = client
            .get(format!("{base}/?lang=de"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(dash_de.contains("Übersicht"));
        assert!(dash_de.contains("Noch keine Sicherung von"));
        assert!(dash_de.contains("ShopUncovered"));

        // 6. #40: Omitting recovery_key_confirmed in save_settings preserves existing `true`.
        let _set_resp = client
            .post(format!("{base}/settings"))
            .header("x-db2worm-csrf", &csrf)
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("quota_gb", "200"),
                ("retention_days", "30"),
                ("worm_lock_days", "30"),
                ("full_hour_utc", "1"),
                ("log_interval_minutes", "10"),
            ])
            .send()
            .await
            .unwrap();
        assert!(
            state_ref.config_snapshot().recovery_key_confirmed,
            "omitting recovery_key_confirmed must preserve existing true (#40)"
        );

        // 7. Reapplying Hotspare wizard with `combined_mode` omitted while already in dedicated
        //    Hotspare role must keep role=Hotspare even when paused backup jobs remain enabled.
        let mut hs_cfg = state_ref.config_snapshot();
        hs_cfg.server.role = db2worm_daemon::ServerRole::Hotspare;
        state_ref.replace_config(hs_cfg);
        let hs_res: serde_json::Value = client
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": worm_dir.display().to_string(),
                "subdir": "DB2WORM",
                "engine": "postgresql",
                "host": "127.0.0.1",
                "port": "5433",
                "username": "postgres",
                "source_database": "OtherDb",
                "target_database_name": "OtherDb_sb",
                "start_initial_sync": false
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(hs_res["ok"], serde_json::json!(true));
        assert_eq!(hs_res["server_role"], serde_json::json!("hotspare"));
        assert_eq!(
            state_ref.config_snapshot().server.role,
            db2worm_daemon::ServerRole::Hotspare
        );

        server.abort();
    }

    #[test]
    fn cli_next_step_maps_toml_duplicate_key_and_validation_errors_specifically() {
        let dir = tempfile::tempdir().unwrap();
        let dup_path = dir.path().join("dup.toml");
        std::fs::write(&dup_path, "jobs = []\n[[jobs]]\nid = \"a\"\n").unwrap();
        let dup_err: Box<dyn std::error::Error> =
            Box::new(DaemonConfig::load(&dup_path).unwrap_err());
        let dup_step = derive_cli_next_step(dup_err.as_ref(), Locale::En);
        assert!(dup_step.contains("jobs = []"), "got: {dup_step}");
        assert!(dup_step.contains("[[jobs]]"), "got: {dup_step}");
        assert!(dup_step.contains("dup.toml"), "got: {dup_step}");

        let syntax_path = dir.path().join("bad.toml");
        std::fs::write(&syntax_path, "bind_addr = [unclosed").unwrap();
        let syn_err: Box<dyn std::error::Error> =
            Box::new(DaemonConfig::load(&syntax_path).unwrap_err());
        let syn_step = derive_cli_next_step(syn_err.as_ref(), Locale::En);
        assert!(syn_step.contains("bad.toml"), "got: {syn_step}");
        assert!(syn_step.contains("TOML syntax"), "got: {syn_step}");

        let pw_err: Box<dyn std::error::Error> = Box::new(db2worm_daemon::ConfigError::Validation(
            "password_env 'PATH' is reserved".to_string(),
        ));
        let pw_step = derive_cli_next_step(pw_err.as_ref(), Locale::En);
        assert!(
            pw_step.contains("non-reserved environment variable"),
            "got: {pw_step}"
        );

        let ts_err: Box<dyn std::error::Error> = Box::new(db2worm_daemon::ConfigError::Validation(
            "tailscale_target_ip required under tailscale_strict".to_string(),
        ));
        let ts_step = derive_cli_next_step(ts_err.as_ref(), Locale::En);
        assert!(ts_step.contains("offline_lan"), "got: {ts_step}");

        let st_err: Box<dyn std::error::Error> = Box::new(db2worm_daemon::ConfigError::Validation(
            "storage target smb_unc or local_path required".to_string(),
        ));
        assert!(derive_cli_next_step(st_err.as_ref(), Locale::En).contains("[storage]"));

        let missing_err: Box<dyn std::error::Error> = Box::new(db2worm_daemon::ConfigError::Io(
            std::io::Error::new(std::io::ErrorKind::NotFound, "not found"),
        ));
        assert!(derive_cli_next_step(missing_err.as_ref(), Locale::En).contains("init-config"));
    }

    #[tokio::test]
    async fn worm_locked_space_estimator_warns_before_first_upload_across_ui_and_doctor() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&worm_dir).unwrap();

        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(dir.path().join("data")));
        cfg.network_profile = db2worm_core::NetworkProfile::OfflineLan;
        cfg.storage.local_path = Some(worm_dir);
        cfg.storage.subdir = "DB2WORM".to_string();
        cfg.storage.quota_gb = 1024; // 1 TiB
        cfg.storage.worm_lock_days = 30;
        cfg.storage.retention_days = 35;
        cfg.encrypt_archives = false;
        cfg.recovery_key_confirmed = true;
        cfg.connections.push(db2worm_daemon::DbmsConnectionConfig {
            id: "sql-2019".to_string(),
            name: "SQL Server 2019".to_string(),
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
        cfg.save(&cfg_path).unwrap();

        let catalog = CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap();
        let state = Arc::new(AppState::new(cfg.clone(), catalog, cfg_path.clone()));
        let csrf = state.csrf_token.clone();
        let state_ref = Arc::clone(&state);
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 1) Shared `/api/worm/estimate` (Single Source of Truth for Job Editor + Setup Wizard)
        let job_est: serde_json::Value = client
            .post(format!("{base}/api/worm/estimate"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "source": "job",
                "lang": "en",
                "enabled": true,
                "connection_id": "sql-2019",
                "selection_mode": "selected",
                "selected_databases": ["ERP"],
                "estimated_db_size_gb": 100,
                "full_interval_hours": 24,
                "archive_format": "seven_zip",
                "compression_level": 3
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(job_est["ok"], serde_json::json!(true));
        assert_eq!(job_est["exceeds_warn_threshold"], serde_json::json!(true));
        assert_eq!(job_est["estimated_locked_gb"], serde_json::json!(1500));

        // Space on this server: the working folder, the copy folder and its cloud service
        let space_est: serde_json::Value = client
            .post(format!("{base}/api/worm/estimate"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "source": "job",
                "lang": "en",
                "connection_id": "sql-2019",
                "selection_mode": "selected",
                "selected_databases": ["ERP"],
                "estimated_db_size_gb": 1_000_000,
                "archive_format": "seven_zip",
                "encrypt": false,
                "temp_staging_dir": "",
                "local_backup_copy_dir": dir.path().join("OneDrive"),
                "local_copy_retention_days": 14
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let notes = space_est["server_space"].as_array().unwrap();
        assert_eq!(notes.len(), 3, "{notes:?}");
        for (note, text) in notes.iter().zip([
            "Not enough space on this server: a full backup needs 1500020 GB",
            "The extra copy takes about",
            "The copy folder belongs to OneDrive, but this job does not encrypt",
        ]) {
            assert!(note["text"].as_str().unwrap().contains(text), "{note}");
            assert_eq!(note["is_warning"], serde_json::json!(true));
        }

        let wiz_est: serde_json::Value = client
            .post(format!("{base}/api/worm/estimate"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "source": "wizard",
                "lang": "en",
                "engine": "mssql",
                "host": "127.0.0.1",
                "port": "1433",
                "selection_mode": "all_non_system",
                "quota_gb": 1024,
                "worm_lock_days": 7,
                "estimated_db_size_gb": 100,
                "schedule_preset": "standard",
                "mode": "test"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(wiz_est["ok"], serde_json::json!(true));
        assert_eq!(wiz_est["exceeds_warn_threshold"], serde_json::json!(false));
        assert_eq!(wiz_est["estimated_locked_gb"], serde_json::json!(350));

        // 1b) 100 GiB DB, daily FULL, 30-day WORM lock, 1 TiB quota -> blocked without confirmation!
        let rejected_html = client
            .post(format!("{base}/backup-jobs/save"))
            .header("x-db2worm-csrf", &csrf)
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "ERP Daily 100G"),
                ("connection_id", "sql-2019"),
                ("enabled", "true"),
                ("selection_mode", "selected"),
                ("selected_databases_csv", "ERP"),
                ("estimated_db_size_gb", "100"),
                ("full_interval_hours", "24"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("archive_format", "seven_zip"),
                ("compression_level", "3"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            rejected_html.contains("WORM locked-space confirmation required"),
            "expected WORM confirmation warning before first run: {rejected_html}"
        );
        assert!(rejected_html.contains("1500 GiB"));
        assert!(state_ref.config_snapshot().jobs.is_empty());

        // 2) Same job WITH explicit confirmation succeeds and persists estimated_db_size_gb.
        let ok_html = client
            .post(format!("{base}/backup-jobs/save"))
            .header("x-db2worm-csrf", &csrf)
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("name", "ERP Daily 100G"),
                ("connection_id", "sql-2019"),
                ("enabled", "true"),
                ("selection_mode", "selected"),
                ("selected_databases_csv", "ERP"),
                ("estimated_db_size_gb", "100"),
                ("full_interval_hours", "24"),
                ("full_hour_utc", "1"),
                ("full_minute_utc", "5"),
                ("archive_format", "seven_zip"),
                ("compression_level", "3"),
                ("confirm_worm_locked_space", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(ok_html.contains("Saved backup job"));
        assert_eq!(state_ref.config_snapshot().jobs.len(), 1);
        assert_eq!(
            state_ref.config_snapshot().jobs[0].estimated_db_size_gb,
            Some(100)
        );

        // 3) Dashboard, Settings, and Setup Wizard all surface the estimate & 7-day trial tip.
        let dash_html = client
            .get(format!("{base}/?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(dash_html.contains("dashboard-worm-lock-estimate"));
        assert!(dash_html.contains("1500 GiB"));

        let settings_html = client
            .get(format!("{base}/settings?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(settings_html.contains("settings-worm-lock-estimate"));
        assert!(settings_html.contains("cutover-worm-lock-estimate"));
        assert!(settings_html.contains("7 days"));

        let setup_html = client
            .get(format!("{base}/setup?lang=en"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(setup_html.contains("w1-trial-folder-tip"));
        assert!(setup_html.contains("7-day WORM lock"));

        // 3b) POST /api/worm/estimate honors first_full_start_iso and matches save_backup_job_handler.
        let saved_job_id = state_ref.config_snapshot().jobs[0].id.clone();
        let est_json: serde_json::Value = client
            .post(format!("{base}/api/worm/estimate"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "source": "job",
                "lang": "en",
                "editing_id": saved_job_id,
                "enabled": true,
                "connection_id": "sql-prod",
                "selection_mode": "selected",
                "selected_databases": ["ERP"],
                "estimated_db_size_gb": 600,
                "full_interval_hours": 48,
                "full_hour_utc": 1,
                "full_minute_utc": 5,
                "first_full_start_iso": "2026-12-18T01:05:00Z",
                "diff_enabled": false,
                "log_enabled": false,
                "run_weekdays": [2],
                "days_of_month": [1, 2],
                "archive_format": "seven_zip",
                "compression_level": 3,
                "quota_gb": 1000,
                "worm_lock_days": 30
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(est_json["ok"], serde_json::Value::Bool(true));
        assert_eq!(est_json["estimated_locked_gb"], serde_json::json!(600));
        assert_eq!(
            est_json["exceeds_warn_threshold"],
            serde_json::Value::Bool(true)
        );

        // 4) Switching Test -> Production via Cutover Option A blocks without WORM confirmation.
        let cutover_blocked = client
            .post(format!("{base}/actions/cutover"))
            .header("x-db2worm-csrf", &csrf)
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("direct_fresh_server", "true"),
                ("fresh_server_confirmed", "true"),
            ])
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(cutover_blocked.contains("WORM locked-space confirmation required"));
        assert_eq!(state_ref.config_snapshot().mode, OperatingMode::Test);

        // 5) With WORM confirmation, Cutover Option A succeeds.
        let _cutover_ok = client
            .post(format!("{base}/actions/cutover"))
            .header("x-db2worm-csrf", &csrf)
            .form(&[
                ("csrf_token", csrf.as_str()),
                ("direct_fresh_server", "true"),
                ("fresh_server_confirmed", "true"),
                ("confirm_worm_locked_space", "true"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(state_ref.config_snapshot().mode, OperatingMode::Production);

        // 6) `doctor` reports `worm_locked_space` as Warn with 7-day trial folder advice.
        let report = db2worm_daemon::run_doctor(&state_ref.config_snapshot(), Locale::En).await;
        let worm_chk = report
            .checks
            .iter()
            .find(|c| c.name == "worm_locked_space")
            .expect("doctor must emit worm_locked_space check");
        assert_eq!(worm_chk.status, db2worm_daemon::CheckStatus::Warn);
        assert!(worm_chk.detail.contains("7-day trial folder"));

        server.abort();
    }

    #[test]
    fn cli_config_history_and_rollback_recovers_corrupt_toml() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("db2worm.toml");
        let data_dir = dir.path().join("data");
        let mut v1 = DaemonConfig {
            data_dir: data_dir.clone(),
            ..Default::default()
        };
        v1.server.server_name = "rescue-original".to_string();
        v1.save(&cfg_path).unwrap();

        let snap = db2worm_daemon::capture_config_snapshot(&data_dir, &cfg_path, "before-edit")
            .unwrap()
            .expect("snapshot captured");

        // Simulate an operator breaking db2worm.toml syntax on disk!
        std::fs::write(&cfg_path, "this is [broken toml").unwrap();

        run_config_cmd(ConfigCommands::History {
            config: cfg_path.clone(),
            data_dir: None,
            json: true,
        })
        .unwrap();

        run_config_cmd(ConfigCommands::Rollback {
            config: cfg_path.clone(),
            data_dir: None,
            id: Some(snap.id),
            json: true,
        })
        .unwrap();

        let recovered = DaemonConfig::load(&cfg_path).unwrap();
        assert_eq!(recovered.server.server_name, "rescue-original");

        // Bare default `db2worm.toml` fallback must match `DaemonConfig::for_config_path` (`./db2worm-data`).
        let bare = std::path::Path::new("nonexistent-default-db2worm.toml");
        assert_eq!(
            resolve_data_dir_for_config_cmd(bare, None),
            DaemonConfig::for_config_path(bare, None).data_dir
        );
    }

    #[test]
    fn resolve_archive_wal_database_name_scans_jobs_and_fails_closed_when_ambiguous() {
        let mut cfg = DaemonConfig::default();
        assert_eq!(
            resolve_archive_wal_database_name(&cfg, None).unwrap(),
            "pg_cluster"
        );
        assert_eq!(
            resolve_archive_wal_database_name(&cfg, Some(" explicit_db ")).unwrap(),
            "explicit_db"
        );

        cfg.connections.push(db2worm_daemon::DbmsConnectionConfig {
            id: "pg-1".to_string(),
            name: "PG 1".to_string(),
            engine: db2worm_core::DatabaseEngine::PostgreSql,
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
        });
        let mut job_a = db2worm_daemon::BackupJobConfig {
            id: "job-a".to_string(),
            name: "Job A".to_string(),
            enabled: true,
            connection_id: "pg-1".to_string(),
            selection_mode: db2worm_daemon::DatabaseSelectionMode::Selected,
            selected_databases: vec!["erp_pg_cluster".to_string()],
            ..Default::default()
        };
        job_a.options.pg_backup_mode = db2worm_daemon::PostgreSqlBackupMode::PhysicalBaseAndWal;
        cfg.jobs.push(job_a.clone());
        assert_eq!(
            resolve_archive_wal_database_name(&cfg, None).unwrap(),
            "erp_pg_cluster"
        );

        // Second enabled physical cluster without `--database` must fail closed!
        let mut job_b = job_a;
        job_b.id = "job-b".to_string();
        job_b.selected_databases = vec!["analytics_pg_cluster".to_string()];
        cfg.jobs.push(job_b);
        assert!(
            resolve_archive_wal_database_name(&cfg, None)
                .unwrap_err()
                .contains("--database")
        );
        assert_eq!(
            resolve_archive_wal_database_name(&cfg, Some("analytics_pg_cluster")).unwrap(),
            "analytics_pg_cluster"
        );
    }

    #[test]
    fn derive_cli_next_step_handles_vault_smb_derp_and_avoids_db2worm_false_positive() {
        let smb_err = std::io::Error::other(
            "Storage target configuration incomplete: SMB password missing (set `DB2WORM_SMB_PASSWORD` or save in Secret Vault).",
        );
        let smb_step = derive_cli_next_step(&smb_err, Locale::En);
        assert!(
            smb_step.contains("Secret Vault") && !smb_step.contains("Administrator PowerShell"),
            "missing SMB password must suggest Secret Vault, not NTFS elevation: {smb_step}"
        );
        assert!(
            !smb_step.contains("Auto-Lock"),
            "DB2WORM env var name must never trigger NAS WORM Auto-Lock advice: {smb_step}"
        );

        let vault_err = std::io::Error::other(
            "Encrypted Secret Vault at 'C:\\ProgramData\\DB2WORM\\data\\secrets.enc.json' could not be read due to Windows NTFS permissions (os error 5).",
        );
        let vault_step = derive_cli_next_step(&vault_err, Locale::En);
        assert!(vault_step.contains("Administrator PowerShell"));

        let missing_pw_only = std::io::Error::other(
            "Storage target configuration incomplete: SMB password missing (set `DB2WORM_SMB_PASSWORD`).",
        );
        let missing_step = derive_cli_next_step(&missing_pw_only, Locale::En);
        assert!(missing_step.contains("Secret Vault"));
        assert!(!missing_step.contains("Auto-Lock"));

        let derp_err = std::io::Error::other(
            "Tailscale direct UDP link is required (`tailscale_require_direct = true`), routed through DERP relay 'fra'.",
        );
        let derp_step = derive_cli_next_step(&derp_err, Locale::En);
        assert!(derp_step.contains("41641"));
        assert!(derp_step.contains("Hetzner Robot"));

        let worm_err = std::io::Error::other("WORM Auto-Lock grace period blocked delete");
        let worm_step = derive_cli_next_step(&worm_err, Locale::En);
        assert!(worm_step.contains("Auto-Lock") || worm_step.contains("WORM"));
    }
}
