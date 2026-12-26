use std::path::PathBuf;
use std::process::ExitCode;

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use db2worm_archiver::{
    ArchiveProgressHooks, LzLabArchiver, LzLabConfig, SevenZipArchiver, SevenZipConfig,
    find_pinned_lzlab_binary,
};
use db2worm_core::file_index::restorable_file_backups;
use db2worm_core::{
    ActionableError, ArchiveCodec, BackupManifest, DatabaseEngine, FILE_BACKUP_DIR, Locale,
    MessageKey, OperationId, SecretString, translate,
};
use db2worm_restore::files::{FileRestoreRequest, restore_files};
use db2worm_restore::{
    MsSqlRecoveryClause, MsSqlRestoreScriptOptions, PgRestoreStrategy, RestoreError,
    RestoreStageHooks, build_mssql_best_reachable_from_manifests, build_mssql_plan_from_manifests,
    estimate_required_extract_bytes, generate_mssql_restore_script_with_options,
    generate_postgres_pitr_restore_script,
    generate_postgres_restore_powershell_script_with_options,
    generate_postgres_restore_script_with_options, is_raw_unarchived_manifest,
    postgres_logical_fallback_warning, reconstruct_all_timelines_with_diagnostics,
    select_pg_timeline_history_manifests, select_postgres_best_reachable_strategy,
    select_postgres_restore_strategy, stage_and_decrypt_chain_with_hooks,
    stage_and_decrypt_postgres_dump_with_hooks, stage_and_decrypt_postgres_pitr_chain_with_hooks,
    validate_pg_target_db,
};
#[cfg(test)]
use db2worm_restore::{
    select_latest_postgres_manifest, stage_and_decrypt_chain_with_options,
    stage_and_decrypt_postgres_dump_with_options,
};
use db2worm_storage::{
    DEFAULT_S3_MULTIPART_PART_BYTES, LocalStorageBackend, S3Config, S3ObjectLockBackend,
    SftpConfig, SftpStorageBackend, Smb3Config, Smb3StorageBackend, StorageBackend, StorageError,
    join_rel,
};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "db2worm-restore",
    version,
    about = "DB2WORM portable disaster-recovery tool (works without original server or SQLite catalog)"
)]
struct Cli {
    #[arg(long, global = true, default_value = "en")]
    lang: String,
    #[arg(long, global = true)]
    local_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    smb_unc: Option<String>,
    #[arg(long, global = true)]
    smb_user: Option<String>,
    /// File containing SMB password (or set env `DB2WORM_SMB_PASSWORD`; plaintext CLI flag removed for security, #48).
    #[arg(long, global = true)]
    smb_password_file: Option<PathBuf>,
    /// Connect to a share without SMB3 encryption. Only for a Tailscale address (100.64.0.0/10 or
    /// fd7a:115c:a1e0::/48) in --smb-unc, where Tailscale already encrypts the connection.
    #[arg(long, global = true)]
    smb_allow_unencrypted_in_tailscale: bool,
    #[arg(long, global = true)]
    s3_endpoint: Option<String>,
    #[arg(long, global = true, default_value = "us-east-1")]
    s3_region: String,
    #[arg(long, global = true)]
    s3_bucket: Option<String>,
    #[arg(long, global = true, env = "DB2WORM_S3_ACCESS_KEY")]
    s3_access_key: Option<String>,
    /// File containing S3 secret key (or set env `DB2WORM_S3_SECRET_KEY`; plaintext CLI flag removed, #48).
    #[arg(long, global = true)]
    s3_secret_key_file: Option<PathBuf>,
    /// Optional custom PEM CA certificate bundle for private-CA HTTPS S3 endpoints.
    #[arg(long, global = true, env = "DB2WORM_S3_CA_CERT")]
    s3_ca_cert: Option<PathBuf>,
    /// SFTP server (beta): name or IP address.
    #[arg(long, global = true)]
    sftp_host: Option<String>,
    #[arg(long, global = true, default_value_t = db2worm_storage::DEFAULT_SFTP_PORT)]
    sftp_port: u16,
    #[arg(long, global = true)]
    sftp_user: Option<String>,
    /// Folder on the SFTP server that holds `--subdir`. Without it, the folder after the login.
    #[arg(long, global = true, default_value = "")]
    sftp_path: String,
    /// Fingerprint of the server key (`SHA256:...`). Without it nothing is sent and the error names
    /// the key that the server shows.
    #[arg(long, global = true)]
    sftp_host_key: Option<String>,
    /// File containing the SFTP password, or the passphrase of an encrypted key (or set env `DB2WORM_SFTP_PASSWORD`).
    #[arg(long, global = true)]
    sftp_password_file: Option<PathBuf>,
    /// File containing the private key, Ed25519 or ECDSA (or set env `DB2WORM_SFTP_PRIVATE_KEY`).
    #[arg(long, global = true)]
    sftp_key_file: Option<PathBuf>,
    #[arg(long, global = true, default_value = "DB2WORM")]
    subdir: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Scans the NAS and prints all reconstructed databases, recoverable timestamps, and diagnostics.
    Scan,
    /// Verifies SHA-256, decrypts required `.7z` files, and generates a safe restore script.
    Prepare {
        #[arg(long)]
        database: String,
        /// Optional database engine filter (`mssql` or `postgres`) to disambiguate same-name legacy manifests (#36).
        #[arg(long)]
        engine: Option<String>,
        /// Optional source server/connection identifier to disambiguate duplicate database names across servers (#103).
        #[arg(long)]
        source_id: Option<String>,
        #[arg(long)]
        target_db: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_overwrite: bool,
        #[arg(long)]
        stop_at: Option<String>,
        /// Explicitly prepare up to the latest consistent reachable recovery point when a later LSN gap exists (#66).
        #[arg(long, default_value_t = false)]
        latest_reachable: bool,
        /// Optional override for SQL Server local timezone offset in minutes from UTC for `STOPAT` (#41).
        #[arg(long)]
        server_tz_offset: Option<i32>,
        /// Optional target directory on the SQL Server host for `WITH MOVE` relocated files (#41).
        #[arg(long)]
        relocate_data_dir: Option<String>,
        #[arg(long)]
        output_dir: PathBuf,
        /// File containing the 7-Zip passphrase (or set env `DB2WORM_7Z_PASSWORD`; plaintext CLI flag removed, #48).
        /// Repeat it with earlier passwords when the archive password was changed since the FULL backup.
        #[arg(long)]
        archive_password_file: Vec<PathBuf>,
        /// Optional path to `lzlab` for auto-repairing `.lzf`/`.lzr` and unpacking `.lzl`.
        #[arg(long)]
        lzlab_bin: Option<PathBuf>,
        /// Optional expected 64-char hex SHA-256 digest of the `lzlab` program.
        #[arg(long)]
        lzlab_sha256: Option<String>,
        /// Optional parallel decode worker count (`1..=8`) passed as `--decode-threads` on LZLab 0.7.5+.
        #[arg(long)]
        lzlab_decode_threads: Option<u8>,
    },
    /// Lists and restores backups of files and folders (Beta). Without `--job` it only lists them.
    Files {
        /// Job id as shown in the list, e.g. `images-and-receipts`.
        #[arg(long)]
        job: Option<String>,
        /// New or empty folder for the files. Existing files are never changed.
        #[arg(long, requires = "job")]
        output_dir: Option<PathBuf>,
        /// One backup from the list instead of the newest one.
        #[arg(long, conflicts_with = "until")]
        backup_id: Option<String>,
        /// Newest backup up to this time, e.g. `2026-12-23T18:00:00+01:00`.
        #[arg(long)]
        until: Option<String>,
        /// Only this file or folder, with its path on the original server.
        #[arg(long)]
        only: Option<String>,
        /// File containing the archive password (or set env `DB2WORM_7Z_PASSWORD`).
        /// Repeat it with earlier passwords when the archive password was changed since the FULL backup.
        #[arg(long)]
        archive_password_file: Vec<PathBuf>,
        /// Optional path to `lzlab` for repairs and for unpacking `.lzl`.
        #[arg(long)]
        lzlab_bin: Option<PathBuf>,
        /// Optional expected 64-char hex SHA-256 digest of the `lzlab` program.
        #[arg(long)]
        lzlab_sha256: Option<String>,
    },
    /// Offline standalone parity repair of a damaged `.7z`/`.zip`/`.lzl` copy using its `.lzf`/`.lzr` sidecar.
    Repair {
        /// Path to the damaged archive copy (`.7z`, `.zip`, `.lzl`, or raw backup).
        #[arg(long)]
        archive: PathBuf,
        /// Path to the matching LZLab parity sidecar (`.lzf` or `.lzr`). Auto-detected from `--manifest` / sibling `<archive>.manifest.json` when omitted.
        #[arg(long)]
        sidecar: Option<PathBuf>,
        /// New output path for the byte-verified repaired archive (must not exist yet).
        #[arg(long)]
        output: PathBuf,
        /// Expected 64-char hex SHA-256 digest of the intact archive (auto-loaded from `--manifest` or sibling `<archive>.manifest.json` when omitted).
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Optional path to `.manifest.json` to auto-populate `expected_sha256` and recovery sidecar filename.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Sidecar format override (`lzf` for external archives, `lzl` for `.lzl` + `.lzr`; auto-detected from extension if omitted).
        #[arg(long)]
        format: Option<String>,
        /// Optional path to `lzlab` (auto-discovered next to executable or on PATH if omitted).
        #[arg(long)]
        lzlab_bin: Option<PathBuf>,
        /// Optional expected 64-char hex SHA-256 digest of the `lzlab` program.
        #[arg(long)]
        lzlab_sha256: Option<String>,
    },
    /// Read-only offline damage & repairability triage of an archive + `.lzf`/`.lzr` sidecar via LZLab `assess` / `assess-file`.
    Assess {
        /// Path to the archive copy (`.7z`, `.zip`, `.lzl`, or raw backup).
        #[arg(long)]
        archive: PathBuf,
        /// Path to the matching LZLab parity sidecar (`.lzf` or `.lzr`). Auto-detected from `--manifest` / sibling `<archive>.manifest.json` when omitted.
        #[arg(long)]
        sidecar: Option<PathBuf>,
        /// Expected 64-char hex SHA-256 digest of the intact archive (auto-loaded from `--manifest` or sibling `<archive>.manifest.json` when omitted).
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Optional path to `.manifest.json` to auto-populate `expected_sha256` and recovery sidecar filename.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Sidecar format override (`lzf` for external archives, `lzl` for `.lzl` + `.lzr`; auto-detected from extension if omitted).
        #[arg(long)]
        format: Option<String>,
        /// Optional path to `lzlab` (auto-discovered next to executable or on PATH if omitted).
        #[arg(long)]
        lzlab_bin: Option<PathBuf>,
        /// Optional expected 64-char hex SHA-256 digest of the `lzlab` program.
        #[arg(long)]
        lzlab_sha256: Option<String>,
        /// Print full machine-readable JSON verdict from `lzlab assess`/`assess-file`.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

fn load_secret(
    file_path: Option<&PathBuf>,
    env_name: &str,
) -> Result<Option<SecretString>, Box<dyn std::error::Error>> {
    if let Some(path) = file_path {
        const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
        let meta = std::fs::metadata(path)?;
        if meta.len() > MAX_SECRET_FILE_BYTES {
            return Err(format!(
                "Secret file '{}' exceeds {MAX_SECRET_FILE_BYTES}-byte safety limit",
                path.display()
            )
            .into());
        }
        let raw = std::fs::read_to_string(path)?;
        let trimmed = raw.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            return Err(format!("Secret file '{}' is empty", path.display()).into());
        }
        return Ok(Some(SecretString::new(trimmed.to_string())));
    }
    if let Ok(raw) = std::env::var(env_name)
        && !raw.trim().is_empty()
    {
        return Ok(Some(SecretString::new(raw)));
    }
    Ok(None)
}

/// The current archive password and the earlier ones.
fn load_archive_passwords(
    files: &[PathBuf],
) -> Result<(Option<SecretString>, Vec<SecretString>), Box<dyn std::error::Error>> {
    let current = load_secret(files.first(), "DB2WORM_7Z_PASSWORD")?;
    let previous = files
        .iter()
        .skip(1)
        .filter_map(|path| load_secret(Some(path), "").transpose())
        .collect::<Result<Vec<_>, _>>()?;
    Ok((current, previous))
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let locale = Locale::parse_or_default(&cli.lang);
    let op_id = OperationId::new();

    match run(cli, op_id).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let actionable = ActionableError::new(
                op_id,
                "E_RESTORE",
                err.to_string(),
                translate(locale, MessageKey::NextStepCheckLogs),
            );
            error!("{actionable}");
            eprintln!("{actionable}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli, op_id: OperationId) -> Result<(), Box<dyn std::error::Error>> {
    if let Commands::Repair {
        archive,
        sidecar,
        output,
        expected_sha256,
        manifest,
        format,
        lzlab_bin,
        lzlab_sha256,
    } = cli.command
    {
        return run_offline_repair(
            archive,
            sidecar,
            output,
            expected_sha256,
            manifest,
            format,
            lzlab_bin,
            lzlab_sha256,
            op_id,
        )
        .await;
    }
    if let Commands::Assess {
        archive,
        sidecar,
        expected_sha256,
        manifest,
        format,
        lzlab_bin,
        lzlab_sha256,
        json,
    } = cli.command
    {
        return run_offline_assess(
            archive,
            sidecar,
            expected_sha256,
            manifest,
            format,
            lzlab_bin,
            lzlab_sha256,
            json,
            op_id,
        )
        .await;
    }

    let backend: Box<dyn StorageBackend> = if let Some(dir) = cli.local_dir {
        Box::new(LocalStorageBackend::new(dir)?)
    } else if let Some(endpoint) = cli.s3_endpoint {
        let bucket = cli
            .s3_bucket
            .ok_or("--s3-bucket is required with --s3-endpoint")?;
        let access_key = cli
            .s3_access_key
            .ok_or("--s3-access-key or DB2WORM_S3_ACCESS_KEY is required")?;
        let secret_key = load_secret(cli.s3_secret_key_file.as_ref(), "DB2WORM_S3_SECRET_KEY")?
            .ok_or("DB2WORM_S3_SECRET_KEY env var or --s3-secret-key-file is required")?;
        Box::new(S3ObjectLockBackend::new(S3Config {
            endpoint,
            region: cli.s3_region,
            bucket,
            prefix: String::new(),
            access_key_id: access_key,
            secret_access_key: secret_key,
            object_lock_mode: None,
            retention_days: 0,
            allow_insecure_http: false,
            multipart_part_size_bytes: DEFAULT_S3_MULTIPART_PART_BYTES,
            ca_cert_path: cli.s3_ca_cert,
            outage_tolerance_secs: db2worm_storage::DEFAULT_OUTAGE_TOLERANCE_SECS,
        })?)
    } else if let Some(host) = cli.sftp_host {
        let username = cli
            .sftp_user
            .ok_or("--sftp-user is required with --sftp-host")?;
        let password = load_secret(cli.sftp_password_file.as_ref(), "DB2WORM_SFTP_PASSWORD")?;
        let private_key = load_secret(cli.sftp_key_file.as_ref(), "DB2WORM_SFTP_PRIVATE_KEY")?;
        if cli.sftp_host_key.is_some() && password.is_none() && private_key.is_none() {
            return Err("--sftp-password-file, --sftp-key-file, DB2WORM_SFTP_PASSWORD or DB2WORM_SFTP_PRIVATE_KEY is required".into());
        }
        Box::new(
            SftpStorageBackend::connect(&SftpConfig {
                host,
                port: cli.sftp_port,
                username,
                base_path: cli.sftp_path,
                password,
                private_key,
                host_key: cli.sftp_host_key,
                outage_tolerance_secs: db2worm_storage::DEFAULT_OUTAGE_TOLERANCE_SECS,
            })
            .await?,
        )
    } else if let Some(unc) = cli.smb_unc {
        let user = cli
            .smb_user
            .ok_or("--smb-user is required with --smb-unc")?;
        let pass = load_secret(cli.smb_password_file.as_ref(), "DB2WORM_SMB_PASSWORD")?
            .ok_or("DB2WORM_SMB_PASSWORD env var or --smb-password-file is required")?;
        let mut config = Smb3Config::new(unc, user, pass);
        if cli.smb_allow_unencrypted_in_tailscale {
            if !is_tailscale_unc(&config.unc_share) {
                return Err("--smb-allow-unencrypted-in-tailscale needs the Tailscale IP address of the NAS in --smb-unc, for example \\\\100.64.0.10\\share".into());
            }
            config.require_encryption = false;
        }
        Box::new(Smb3StorageBackend::connect(&config).await?)
    } else {
        return Err("Specify --local-dir, --s3-endpoint, --sftp-host, or --smb-unc".into());
    };

    let files_subdir = join_rel(cli.subdir.trim_matches(['/', '\\']), FILE_BACKUP_DIR);
    if let Commands::Files {
        job,
        output_dir,
        backup_id,
        until,
        only,
        archive_password_file,
        lzlab_bin,
        lzlab_sha256,
    } = cli.command
    {
        let (password, previous_passwords) = load_archive_passwords(&archive_password_file)?;
        return run_files(
            backend.as_ref(),
            &files_subdir,
            FilesArgs {
                job,
                output_dir,
                backup_id,
                until,
                only,
                password,
                previous_passwords,
                lzlab: build_optional_lzlab_archiver(lzlab_bin, lzlab_sha256, None)?,
            },
            op_id,
        )
        .await;
    }

    let report = reconstruct_all_timelines_with_diagnostics(backend.as_ref(), &cli.subdir).await?;
    for diag in &report.diagnostics {
        warn!(path = %diag.rel_path, reason = %diag.reason, "Manifest diagnostic");
    }

    match cli.command {
        Commands::Scan => {
            info!(
                operation_id = %op_id,
                databases = report.timelines.len(),
                diagnostics = report.diagnostics.len(),
                "Reconstructed timelines"
            );
            for tl in &report.timelines {
                let source_suffix = tl
                    .source_id
                    .as_deref()
                    .map(|sid| format!(" [source={sid}]"))
                    .unwrap_or_default();
                let extra = match (&tl.chain_limitation, &tl.latest_pg_globals_status) {
                    (Some(lim), _) => format!(" | WARNING: {lim}"),
                    (_, Some(g)) => format!(" | pg_globals={g:?}"),
                    _ => String::new(),
                };
                let codec_suffix = summarize_timeline_codec_and_parity(&tl.manifests);
                println!(
                    "- {}{} ({:?}) | backups={} | latest_uploaded={} | recoverable_until={}{}{}",
                    tl.database_name,
                    source_suffix,
                    tl.engine,
                    tl.manifests.len(),
                    tl.latest_uploaded_utc
                        .map_or_else(|| "none".to_string(), |t| t.to_rfc3339()),
                    tl.recoverable_until_utc
                        .map_or_else(|| "NONE (no intact base)".to_string(), |t| t.to_rfc3339()),
                    codec_suffix,
                    extra
                );
            }
            if backend
                .list_dir(&files_subdir)
                .await
                .is_ok_and(|jobs| !jobs.is_empty())
            {
                println!(
                    "\nThere are also backups of files and folders. List them with: db2worm-restore files"
                );
            }
            if !report.diagnostics.is_empty() {
                println!("\nDiagnostics ({}):", report.diagnostics.len());
                for d in &report.diagnostics {
                    println!("  ! {}: {}", d.rel_path, d.reason);
                }
            }
            Ok(())
        }
        Commands::Prepare {
            database,
            engine,
            source_id,
            target_db,
            allow_overwrite,
            stop_at,
            latest_reachable,
            server_tz_offset,
            relocate_data_dir,
            output_dir,
            archive_password_file,
            lzlab_bin,
            lzlab_sha256,
            lzlab_decode_threads,
        } => {
            let engine_filter = match engine.as_deref() {
                Some(raw) => Some(parse_engine_filter(raw)?),
                None => None,
            };
            let matching: Vec<_> = report
                .timelines
                .iter()
                .filter(|t| {
                    if let Some(eng) = engine_filter
                        && t.engine != eng
                    {
                        return false;
                    }
                    let db_matches = match t.engine {
                        DatabaseEngine::MsSql => t.database_name.eq_ignore_ascii_case(&database),
                        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
                            t.database_name == database
                        }
                    };
                    if !db_matches {
                        return false;
                    }
                    match source_id.as_deref().map(str::trim) {
                        None => true,
                        Some("") => t
                            .source_id
                            .as_deref()
                            .map(str::trim)
                            .is_none_or(str::is_empty),
                        Some(sid) => match t.engine {
                            DatabaseEngine::MsSql => t
                                .source_id
                                .as_deref()
                                .map(str::trim)
                                .is_some_and(|ts| ts.eq_ignore_ascii_case(sid)),
                            DatabaseEngine::PostgreSql | DatabaseEngine::Files => t
                                .source_id
                                .as_deref()
                                .map(str::trim)
                                .is_some_and(|ts| ts == sid),
                        },
                    }
                })
                .collect();
            let tl = match matching.as_slice() {
                [] => return Err(RestoreError::NoManifestsFound(database.clone()).into()),
                [only] => *only,
                many => {
                    let choices = many
                        .iter()
                        .map(|t| {
                            format!(
                                "{:?}:{}",
                                t.engine,
                                t.source_id.as_deref().unwrap_or("<none>")
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(format!(
                        "Multiple timelines matched database '{database}' (matches: {choices}). Pass --engine <mssql|postgres> and/or --source-id <id> to disambiguate."
                    )
                    .into());
                }
            };

            let stop_utc: Option<DateTime<Utc>> = match stop_at {
                Some(raw) => Some(DateTime::parse_from_rfc3339(&raw)?.with_timezone(&Utc)),
                None => None,
            };

            // Without an answer for every manifest, a newer backup may exist that nobody would miss.
            if let Some(unread) = report.diagnostics.iter().find(|d| d.is_storage_error)
                && !latest_reachable
            {
                return Err(format!(
                    "The storage could not be read completely ('{}': {}), so newer backups may be missing from this restore. Next step: check the connection to the storage and run the command again, or add --latest-reachable to restore from the backups that could be read.",
                    unread.rel_path, unread.reason
                )
                .into());
            }
            // SQL Server resolves a relative path in the script against its own directory.
            let output_dir = std::path::absolute(&output_dir)?;
            let (pw, previous_passwords) = load_archive_passwords(&archive_password_file)?;
            let dest_db = target_db.unwrap_or_else(|| format!("{}_RestoreTest", tl.database_name));
            let is_system_dest = matches!(
                dest_db.to_ascii_lowercase().as_str(),
                "master" | "model" | "msdb" | "tempdb" | "postgres" | "template0" | "template1"
            );
            // Allow renamed non-system targets (such as `<db>_Recovered`) without requiring
            // destructive `--allow-overwrite`, while still blocking unrenamed overwrites and system DBs.
            let renamed_safe_target =
                !dest_db.eq_ignore_ascii_case(&tl.database_name) && !is_system_dest;

            let lzlab_archiver =
                build_optional_lzlab_archiver(lzlab_bin, lzlab_sha256, lzlab_decode_threads)?;
            let on_warn = |msg: &str| {
                warn!(operation_id = %op_id, "{msg}");
                eprintln!("WARNING: {msg}");
            };
            let stage_hooks = RestoreStageHooks {
                lzlab: lzlab_archiver.as_ref(),
                on_warning: Some(&on_warn),
                previous_passwords: &previous_passwords,
                ..Default::default()
            };

            if tl.engine == DatabaseEngine::PostgreSql {
                let pg_strategy = if latest_reachable {
                    let (strat, lim) =
                        select_postgres_best_reachable_strategy(&tl.manifests, stop_utc)?;
                    if let Some(ref lim) = lim {
                        warn!(operation_id = %op_id, "{lim}");
                        eprintln!("WARNING: {lim}");
                    }
                    strat
                } else {
                    let strat = select_postgres_restore_strategy(&tl.manifests, stop_utc)?;
                    if let PgRestoreStrategy::LogicalDump(chosen) = &strat
                        && let Some(warning) =
                            postgres_logical_fallback_warning(&tl.manifests, stop_utc, chosen)
                    {
                        warn!(operation_id = %op_id, "{warning}");
                        eprintln!("WARNING: {warning}");
                    }
                    strat
                };
                match pg_strategy {
                    PgRestoreStrategy::PhysicalPitr(plan) => {
                        let history_manifests = select_pg_timeline_history_manifests(
                            &tl.manifests,
                            plan.base_backup.system_identifier,
                        );
                        let mut selected_manifests: Vec<&_> = tl
                            .manifests
                            .iter()
                            .filter(|m| {
                                m.archive_file_name == plan.base_backup.path
                                    || plan
                                        .wal_segments
                                        .iter()
                                        .any(|w| w.path == m.archive_file_name)
                            })
                            .collect();
                        for (_, hm) in &history_manifests {
                            selected_manifests.push(*hm);
                        }
                        let needs_7z = selected_manifests.iter().any(|m| {
                            m.effective_codec() != ArchiveCodec::LzLabV1
                                && !is_raw_unarchived_manifest(m)
                        });
                        let archiver = if needs_7z {
                            let cap = estimate_required_extract_bytes(&selected_manifests)
                                .saturating_mul(2)
                                .max(256 * 1024 * 1024);
                            Some(SevenZipArchiver::new(
                                SevenZipConfig::discover()?.with_max_extract_bytes(cap),
                            )?)
                        } else {
                            None
                        };
                        let kit = stage_and_decrypt_postgres_pitr_chain_with_hooks(
                            backend.as_ref(),
                            &cli.subdir,
                            &tl.manifests,
                            Some(&tl.manifest_dirs),
                            &plan,
                            archiver.as_ref(),
                            pw.as_ref(),
                            &output_dir,
                            &stage_hooks,
                        )
                        .await?;
                        let sh_res = generate_postgres_pitr_restore_script(
                            &kit.base_tar_path,
                            &kit.wal_archive_dir,
                            plan.base_backup.timeline_id,
                            plan.target_utc,
                            &kit.tablespace_tars,
                            false,
                        );
                        let ps_res = generate_postgres_pitr_restore_script(
                            &kit.base_tar_path,
                            &kit.wal_archive_dir,
                            plan.base_backup.timeline_id,
                            plan.target_utc,
                            &kit.tablespace_tars,
                            true,
                        );
                        let sh_path = output_dir.join("restore-pitr.sh");
                        let ps_path = output_dir.join("restore-pitr.ps1");
                        let mut written_scripts: Vec<String> = Vec::new();
                        if cfg!(windows) {
                            let ps_script = ps_res?;
                            write_windows_script(&ps_path, &ps_script)?;
                            written_scripts.push(ps_path.display().to_string());
                            match sh_res {
                                Ok(sh_script) => {
                                    std::fs::write(&sh_path, &sh_script)?;
                                    written_scripts.push(sh_path.display().to_string());
                                }
                                Err(err) => {
                                    warn!(
                                        operation_id = %op_id,
                                        error = %err,
                                        "Skipped alternate POSIX restore-pitr.sh due to path compatibility constraints"
                                    );
                                }
                            }
                        } else {
                            let sh_script = sh_res?;
                            std::fs::write(&sh_path, &sh_script)?;
                            written_scripts.push(sh_path.display().to_string());
                            match ps_res {
                                Ok(ps_script) => {
                                    write_windows_script(&ps_path, &ps_script)?;
                                    written_scripts.push(ps_path.display().to_string());
                                }
                                Err(err) => {
                                    warn!(
                                        operation_id = %op_id,
                                        error = %err,
                                        "Skipped alternate Windows restore-pitr.ps1 because canonical Unix path contains cmd.exe metacharacters"
                                    );
                                }
                            }
                        }
                        info!(
                            operation_id = %op_id,
                            wal_files = kit.wal_files_staged,
                            history_files = kit.history_files_staged,
                            tablespaces = kit.tablespace_tars.len(),
                            scripts = %written_scripts.join(", "),
                            "PostgreSQL physical PITR restore kit prepared"
                        );
                        println!(
                            "PostgreSQL physical PITR kit prepared ({} WAL segment(s), {} history file(s), {} tablespace(s)): {} and {}",
                            kit.wal_files_staged,
                            kit.history_files_staged,
                            kit.tablespace_tars.len(),
                            kit.recovery_signal_path,
                            written_scripts.join(", ")
                        );
                        print_covered_until(plan.target_utc.unwrap_or(plan.covered_until_utc));
                    }
                    PgRestoreStrategy::LogicalDump(manifest) => {
                        // Before the download, which can take hours.
                        validate_pg_target_db(&dest_db, allow_overwrite, renamed_safe_target)?;
                        let needs_7z = manifest.effective_codec() != ArchiveCodec::LzLabV1
                            && !is_raw_unarchived_manifest(manifest);
                        let archiver = if !needs_7z {
                            None
                        } else {
                            let cap =
                                estimate_required_extract_bytes(&[manifest]).max(64 * 1024 * 1024);
                            Some(SevenZipArchiver::new(
                                SevenZipConfig::discover()?.with_max_extract_bytes(cap),
                            )?)
                        };
                        let (dump_path, globals_path) = stage_and_decrypt_postgres_dump_with_hooks(
                            backend.as_ref(),
                            &cli.subdir,
                            manifest,
                            Some(&tl.manifest_dirs),
                            archiver.as_ref(),
                            pw.as_ref(),
                            &output_dir,
                            &stage_hooks,
                        )
                        .await?;
                        let sh_script = generate_postgres_restore_script_with_options(
                            &dest_db,
                            allow_overwrite,
                            renamed_safe_target,
                            &dump_path,
                            globals_path.as_deref(),
                        )?;
                        let ps_script = generate_postgres_restore_powershell_script_with_options(
                            &dest_db,
                            allow_overwrite,
                            renamed_safe_target,
                            &dump_path,
                            globals_path.as_deref(),
                        )?;
                        let sh_path = output_dir.join("restore.sh");
                        let ps_path = output_dir.join("restore.ps1");
                        std::fs::write(&sh_path, &sh_script)?;
                        write_windows_script(&ps_path, &ps_script)?;
                        info!(operation_id = %op_id, sh = %sh_path.display(), ps1 = %ps_path.display(), "PostgreSQL restore kit prepared");
                        println!(
                            "Restore scripts written to: {} and {}",
                            sh_path.display(),
                            ps_path.display()
                        );
                        print_covered_until(manifest.created_at_utc);
                    }
                }
            } else {
                let (plan, effective_stop) = if latest_reachable {
                    let best = build_mssql_best_reachable_from_manifests(&tl.manifests, stop_utc)?;
                    if let Some(ref lim) = best.limitation {
                        warn!(operation_id = %op_id, "{lim}");
                        eprintln!("WARNING: {lim}");
                    }
                    let stop = best.plan.stop_at_utc;
                    (best.plan, stop)
                } else {
                    let plan = build_mssql_plan_from_manifests(&tl.manifests, stop_utc)?;
                    (plan, stop_utc)
                };

                let selected_manifests: Vec<&_> = plan
                    .steps
                    .iter()
                    .filter_map(|s| {
                        tl.manifests
                            .iter()
                            .find(|m| m.archive_file_name == s.file_path)
                    })
                    .collect();
                let needs_7z = selected_manifests.iter().any(|m| {
                    m.effective_codec() != ArchiveCodec::LzLabV1 && !is_raw_unarchived_manifest(m)
                });
                let archiver = if needs_7z {
                    let cap =
                        estimate_required_extract_bytes(&selected_manifests).max(64 * 1024 * 1024);
                    Some(SevenZipArchiver::new(
                        SevenZipConfig::discover()?.with_max_extract_bytes(cap),
                    )?)
                } else {
                    None
                };

                let extracted = stage_and_decrypt_chain_with_hooks(
                    backend.as_ref(),
                    &cli.subdir,
                    &tl.manifests,
                    Some(&tl.manifest_dirs),
                    &plan,
                    archiver.as_ref(),
                    pw.as_ref(),
                    &output_dir,
                    &stage_hooks,
                )
                .await?;

                let first_full = plan.steps.first();
                // Preserve per-step file membership so files introduced after FULL emit MOVE on
                // their introducing DIFF/LOG step instead of failing on the FULL statement.
                let per_step_logical_files: Vec<Vec<_>> =
                    plan.steps.iter().map(|s| s.logical_files.clone()).collect();
                let first_logical_files = first_full
                    .map(|s| s.logical_files.as_slice())
                    .unwrap_or(&[]);
                // Pick the UTC offset from the backup step bracketing `effective_stop` so DST
                // transitions never shift `STOPAT` by ±1h (#23).
                let (tz_offset, dst_ambiguous) =
                    select_stopat_offset_minutes(&plan.steps, effective_stop, server_tz_offset);
                if dst_ambiguous {
                    warn!(
                        operation_id = %op_id,
                        stop_at = ?effective_stop,
                        offset_minutes = ?tz_offset,
                        "Target STOPAT sits between backup steps spanning a DST transition; verify local STOPAT with --server-tz-offset"
                    );
                }
                let use_checksum = plan
                    .steps
                    .iter()
                    .all(|s| s.has_backup_checksums.unwrap_or(true));

                let mut script = generate_mssql_restore_script_with_options(
                    &dest_db,
                    &extracted,
                    &MsSqlRestoreScriptOptions {
                        allow_overwrite,
                        stop_at_utc: effective_stop,
                        server_utc_offset_minutes: tz_offset,
                        logical_files: first_logical_files,
                        per_step_logical_files: &per_step_logical_files,
                        relocate_data_dir: relocate_data_dir.as_deref(),
                        recovery_clause: MsSqlRecoveryClause::Recovery,
                        use_checksum,
                        skip_restore_test_suffix_guard: renamed_safe_target,
                    },
                )?;
                if dst_ambiguous {
                    script.insert_str(
                        0,
                        "-- WARNING: target timestamp falls between backup steps spanning a DST transition; verify local STOPAT or re-run with --server-tz-offset.\n",
                    );
                }
                let script_path = output_dir.join("restore.sql");
                write_windows_script(&script_path, &script)?;
                info!(operation_id = %op_id, script = %script_path.display(), "Restore kit prepared");
                println!("Restore script written to: {}", script_path.display());
                print_covered_until(effective_stop.unwrap_or(plan.covered_until_utc));
                if cfg!(unix) {
                    println!("{}", mssql_access_hint(&output_dir));
                    if script.contains(r"TO N'C:\SQLRestore\") {
                        println!(
                            "The script places the database files in C:\\SQLRestore. For SQL Server on Linux, run this command again with --relocate-data-dir /var/opt/mssql/data"
                        );
                    }
                }
            }
            Ok(())
        }
        Commands::Repair { .. } | Commands::Assess { .. } | Commands::Files { .. } => {
            unreachable!("handled before storage backend connection")
        }
    }
}

/// Writes a script that Windows PowerShell 5.1 or `sqlcmd` reads. Without a byte order mark they
/// take UTF-8 for the local code page and break names such as `Müller`.
fn write_windows_script(path: &std::path::Path, script: &str) -> std::io::Result<()> {
    if script.is_ascii() {
        std::fs::write(path, script)
    } else {
        std::fs::write(path, format!("\u{feff}{script}"))
    }
}

struct FilesArgs {
    job: Option<String>,
    output_dir: Option<PathBuf>,
    backup_id: Option<String>,
    until: Option<String>,
    only: Option<String>,
    password: Option<SecretString>,
    previous_passwords: Vec<SecretString>,
    lzlab: Option<LzLabArchiver>,
}

/// Lists the file backups, or restores one of them.
async fn run_files(
    backend: &dyn StorageBackend,
    subdir: &str,
    args: FilesArgs,
    op_id: OperationId,
) -> Result<(), Box<dyn std::error::Error>> {
    let report = match reconstruct_all_timelines_with_diagnostics(backend, subdir).await {
        Err(RestoreError::Storage(StorageError::NotFound(_))) => None,
        report => Some(report?).filter(|r| !r.timelines.is_empty() || !r.diagnostics.is_empty()),
    }
    .ok_or_else(|| {
        format!("There are no backups of files in '{subdir}'. Next step: check --subdir and the storage path")
    })?;
    for diag in &report.diagnostics {
        warn!(path = %diag.rel_path, reason = %diag.reason, "Manifest diagnostic");
    }
    let Some(job) = args.job else {
        for timeline in &report.timelines {
            println!(
                "- {} [{}]",
                timeline.database_name,
                timeline.source_id.as_deref().unwrap_or("unknown server")
            );
            for backup in restorable_file_backups(&timeline.manifests) {
                println!(
                    "    {} | {} | {}",
                    backup.created_at_utc.to_rfc3339(),
                    backup.backup_kind.as_str(),
                    backup.backup_id
                );
            }
        }
        println!("Restore with: files --job <name> --output-dir <new folder>");
        return Ok(());
    };
    let output_dir = args
        .output_dir
        .ok_or("--output-dir is missing. Next step: name a new or empty folder for the files")?;
    let until = args
        .until
        .map(|raw| DateTime::parse_from_rfc3339(&raw).map(|t| t.with_timezone(&Utc)))
        .transpose()?;
    if args.backup_id.is_none()
        && let Some(unread) = report.diagnostics.iter().find(|d| d.is_storage_error)
    {
        return Err(format!(
            "The storage could not be read completely ('{}': {}), so a newer backup may exist. Next step: run the command again, or choose a backup with --backup-id",
            unread.rel_path, unread.reason
        )
        .into());
    }
    let is_wanted = |backup: &BackupManifest| match args.backup_id.as_deref() {
        Some(id) => backup.backup_id.to_string().eq_ignore_ascii_case(id.trim()),
        None => until.is_none_or(|t| backup.created_at_utc <= t),
    };
    let mut choices = report
        .timelines
        .iter()
        .filter(|t| t.database_name == job)
        .filter_map(|t| {
            let backup = restorable_file_backups(&t.manifests)
                .into_iter()
                .find(|m| is_wanted(m))?;
            Some((t, backup.backup_id))
        });
    let (timeline, backup_id) = choices.next().ok_or_else(|| {
        format!("No matching backup of '{job}'. Next step: run `files` without --job to list all backups")
    })?;
    if choices.next().is_some() {
        return Err(format!(
            "Several servers have a job '{job}'. Next step: run `files` without --job and choose one backup with --backup-id"
        )
        .into());
    }
    let on_warn = |msg: &str| {
        warn!(operation_id = %op_id, "{msg}");
        eprintln!("WARNING: {msg}");
    };
    let hooks = RestoreStageHooks {
        lzlab: args.lzlab.as_ref(),
        on_warning: Some(&on_warn),
        previous_passwords: &args.previous_passwords,
        ..Default::default()
    };
    let output_dir = std::path::absolute(&output_dir)?;
    // Beside the target, because it needs as much space.
    let mut work_name = output_dir.file_name().unwrap_or_default().to_os_string();
    work_name.push(format!(".db2worm-{op_id}"));
    let work_dir = output_dir.with_file_name(work_name);
    let request = FileRestoreRequest {
        backup_id: Some(backup_id),
        target_dir: &output_dir,
        work_dir: &work_dir,
        only: args.only.as_deref(),
    };
    let result = restore_files(
        backend,
        subdir,
        timeline,
        request,
        args.password.as_ref(),
        &hooks,
    )
    .await;
    let _ = std::fs::remove_dir_all(&work_dir);
    let restored = result?;
    println!(
        "Restored {} file(s) into {}",
        restored.files,
        output_dir.display()
    );
    if restored.failed.is_empty() {
        return Ok(());
    }
    for (path, reason) in &restored.failed {
        eprintln!("NOT RESTORED: {path}: {reason}");
    }
    Err(format!(
        "{} file(s) could not be written, see the list above. Next step: restore again into another folder or drive",
        restored.failed.len()
    )
    .into())
}

fn print_covered_until(until: DateTime<Utc>) {
    println!(
        "Covered until: {} UTC (changes after this time are not in this restore)",
        until.format("%Y-%m-%d %H:%M:%S")
    );
}

/// The staged files are private to the current user, but SQL Server opens them itself.
fn mssql_access_hint(output_dir: &std::path::Path) -> String {
    let dir = format!(
        "'{}'",
        output_dir.display().to_string().replace('\'', r"'\''")
    );
    format!(
        "SQL Server opens the backup files itself, on Linux as the user 'mssql'. If restore.sql fails with \"Operating system error 2\" (file not found) or \"5\" (access is denied), run: sudo chown -R mssql {dir}/step_* && sudo chmod o+x {dir}"
    )
}

fn build_optional_lzlab_archiver(
    lzlab_bin: Option<PathBuf>,
    lzlab_sha256: Option<String>,
    lzlab_decode_threads: Option<u8>,
) -> Result<Option<LzLabArchiver>, Box<dyn std::error::Error>> {
    let resolved = match lzlab_bin {
        Some(p) => Some(p),
        None => find_pinned_lzlab_binary(lzlab_sha256.as_deref()),
    };
    let Some(bin) = resolved else {
        if lzlab_sha256.is_some() {
            return Err(
                "--lzlab-sha256 was set, but no lzlab binary was found (pass --lzlab-bin)".into(),
            );
        }
        if lzlab_decode_threads.is_some() {
            return Err(
                "--lzlab-decode-threads was set, but no lzlab binary was found (pass --lzlab-bin)"
                    .into(),
            );
        }
        return Ok(None);
    };
    let mut cfg = LzLabConfig::new(bin);
    if let Some(sha) = lzlab_sha256 {
        cfg = cfg.with_expected_sha256(sha);
    }
    if let Some(dt) = lzlab_decode_threads {
        cfg = cfg.with_decode_threads(dt);
    }
    Ok(Some(LzLabArchiver::new(cfg)?))
}

#[allow(clippy::too_many_arguments)]
fn summarize_timeline_codec_and_parity(manifests: &[db2worm_core::BackupManifest]) -> String {
    let latest = manifests.iter().max_by_key(|m| m.created_at_utc);
    let Some(m) = latest else {
        return String::new();
    };
    let has_lzl = manifests
        .iter()
        .any(|x| x.effective_codec() == ArchiveCodec::LzLabV1);
    let parity_count = manifests
        .iter()
        .filter(|x| x.recovery_sidecar.is_some())
        .count();
    if !has_lzl && parity_count == 0 {
        return String::new();
    }
    let codec_tag = match m.effective_codec() {
        ArchiveCodec::LzLabV1 => "lzl",
        ArchiveCodec::SevenZip => "7z",
        ArchiveCodec::Zip => "zip",
        ArchiveCodec::None => "raw",
    };
    match m.recovery_sidecar.as_ref() {
        Some(sc) => format!(
            " | codec={codec_tag}+{} (K={}, {parity_count}/{} protected)",
            sc.format.as_str(),
            sc.parity_k,
            manifests.len()
        ),
        None => format!(
            " | codec={codec_tag} ({parity_count}/{} parity-protected)",
            manifests.len()
        ),
    }
}

fn resolve_offline_lzlab_inputs(
    archive: &std::path::Path,
    sidecar: Option<PathBuf>,
    expected_sha256: Option<String>,
    manifest_opt: Option<PathBuf>,
) -> Result<(PathBuf, String), Box<dyn std::error::Error>> {
    let manifest_path = match manifest_opt {
        Some(p) => Some(p),
        None if sidecar.is_none() || expected_sha256.is_none() => {
            let mut candidate = archive.as_os_str().to_os_string();
            candidate.push(db2worm_core::MANIFEST_FILE_SUFFIX);
            let path = PathBuf::from(candidate);
            path.is_file().then_some(path)
        }
        None => None,
    };
    let parsed_manifest = match manifest_path {
        Some(ref mp) => {
            let raw = std::fs::read_to_string(mp)
                .map_err(|e| format!("Failed to read manifest '{}': {e}", mp.display()))?;
            let m = db2worm_core::BackupManifest::from_json(&raw)
                .map_err(|e| format!("Invalid manifest '{}': {e}", mp.display()))?;
            Some(m)
        }
        None => None,
    };

    let resolved_sha = match expected_sha256
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(sha) => sha,
        None => parsed_manifest
            .as_ref()
            .map(|m| m.archive_sha256.clone())
            .ok_or(
                "Missing --expected-sha256 (and no --manifest or sibling <archive>.manifest.json found)",
            )?,
    };

    let resolved_sidecar = match sidecar {
        Some(sc) => sc,
        None => {
            let sc_meta = parsed_manifest
                .as_ref()
                .and_then(|m| m.recovery_sidecar.as_ref())
                .ok_or(
                    "Missing --sidecar (and no recovery_sidecar entry found in --manifest or sibling <archive>.manifest.json)",
                )?;
            archive
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(
                    || PathBuf::from(&sc_meta.file_name),
                    |d| d.join(&sc_meta.file_name),
                )
        }
    };

    Ok((resolved_sidecar, resolved_sha))
}

#[allow(clippy::too_many_arguments)]
async fn run_offline_repair(
    archive: PathBuf,
    sidecar: Option<PathBuf>,
    output: PathBuf,
    expected_sha256: Option<String>,
    manifest: Option<PathBuf>,
    format: Option<String>,
    lzlab_bin: Option<PathBuf>,
    lzlab_sha256: Option<String>,
    op_id: OperationId,
) -> Result<(), Box<dyn std::error::Error>> {
    if output.exists() {
        return Err(format!(
            "Output path '{}' already exists; pass a new non-existent output path",
            output.display()
        )
        .into());
    }
    let (resolved_sidecar, resolved_sha) =
        resolve_offline_lzlab_inputs(&archive, sidecar, expected_sha256, manifest)?;
    let lzlab = build_optional_lzlab_archiver(lzlab_bin, lzlab_sha256, None)?
        .ok_or("LZLab was not found; it ships with DB2WORM next to db2worm-restore. Pass --lzlab-bin <PATH> to use another copy")?;
    let is_lzl = match format.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        Some(ref f) if f == "lzf" || f == "lzrf01" => false,
        Some(ref f) if ["lzl", "lzr", "lzlr01", "lzlr02"].contains(&f.as_str()) => true,
        Some(other) => {
            return Err(format!("Unsupported --format '{other}' (expected 'lzf' or 'lzl')").into());
        }
        None => resolved_sidecar
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lzr")),
    };
    let hooks = ArchiveProgressHooks::default();
    let outcome = if is_lzl {
        lzlab
            .repair_archive(&archive, &resolved_sidecar, &output, &resolved_sha, &hooks)
            .await?
    } else {
        lzlab
            .repair_file(&archive, &resolved_sidecar, &output, &resolved_sha, &hooks)
            .await?
    };
    info!(
        operation_id = %op_id,
        output = %outcome.repaired_path.display(),
        bytes = outcome.repaired_size_bytes,
        sha256 = %outcome.repaired_sha256,
        duration_ms = outcome.duration_ms,
        "Offline LZLab parity repair succeeded"
    );
    println!(
        "Repaired archive written to: {} ({} bytes, sha256={})",
        outcome.repaired_path.display(),
        outcome.repaired_size_bytes,
        outcome.repaired_sha256
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_offline_assess(
    archive: PathBuf,
    sidecar: Option<PathBuf>,
    expected_sha256: Option<String>,
    manifest: Option<PathBuf>,
    format: Option<String>,
    lzlab_bin: Option<PathBuf>,
    lzlab_sha256: Option<String>,
    json: bool,
    op_id: OperationId,
) -> Result<(), Box<dyn std::error::Error>> {
    let (resolved_sidecar, resolved_sha) =
        resolve_offline_lzlab_inputs(&archive, sidecar, expected_sha256, manifest)?;
    let lzlab = build_optional_lzlab_archiver(lzlab_bin, lzlab_sha256, None)?
        .ok_or("LZLab was not found; it ships with DB2WORM next to db2worm-restore. Pass --lzlab-bin <PATH> to use another copy")?;
    let is_lzl = match format.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        Some(ref f) if f == "lzf" || f == "lzrf01" => false,
        Some(ref f) if ["lzl", "lzr", "lzlr01", "lzlr02"].contains(&f.as_str()) => true,
        Some(other) => {
            return Err(format!("Unsupported --format '{other}' (expected 'lzf' or 'lzl')").into());
        }
        None => resolved_sidecar
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lzr")),
    };
    let hooks = ArchiveProgressHooks::default();
    let report = if is_lzl {
        lzlab
            .assess_archive(&archive, &resolved_sidecar, &resolved_sha, &hooks)
            .await?
    } else {
        lzlab
            .assess_file(&archive, &resolved_sidecar, &resolved_sha, &hooks)
            .await?
    };
    info!(
        operation_id = %op_id,
        exit_class = %report.exit_class,
        repairable = ?report.repairable,
        archive_groups_bad = report.archive_groups_bad.len(),
        sidecar_groups_bad = report.sidecar_groups_bad.len(),
        "Offline LZLab damage assessment completed"
    );
    if json {
        println!("{}", report.to_pretty_json()?);
    } else {
        println!(
            "LZLab Assess Verdict: class={} | repairable={:?} | archive_length_ok={:?} | sidecar_length_ok={:?} | hash_ok={} | archive_groups_bad={} | sidecar_groups_bad={} | exit_code={:?}",
            report.exit_class,
            report.repairable,
            report.archive_length_ok,
            report.sidecar_length_ok,
            report.file_sha256_ok,
            report.archive_groups_bad.len(),
            report.sidecar_groups_bad.len(),
            report.exit_code
        );
    }
    Ok(())
}

fn parse_engine_filter(raw: &str) -> Result<DatabaseEngine, Box<dyn std::error::Error>> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mssql" | "sqlserver" | "sql-server" => Ok(DatabaseEngine::MsSql),
        "postgres" | "postgresql" | "pg" => Ok(DatabaseEngine::PostgreSql),
        other => Err(format!(
            "Unsupported --engine value '{other}' (expected 'mssql' or 'postgres')"
        )
        .into()),
    }
}

/// `true` when the server of a UNC path is given as an address inside Tailscale.
fn is_tailscale_unc(unc: &str) -> bool {
    let host = unc
        .trim()
        .trim_start_matches(['\\', '/'])
        .split(['\\', '/'])
        .next()
        .unwrap_or_default();
    host.trim_matches(['[', ']'])
        .parse()
        .is_ok_and(db2worm_tailscale::is_tailscale_ip)
}

/// Selects the SQL Server UTC offset for `STOPAT` from the backup step bracketing `stop_at_utc`
/// instead of blindly using `last_step`, flagging ambiguous transitions spanning any DST change (#23).
fn select_stopat_offset_minutes(
    steps: &[db2worm_db_mssql::BackupHeaderInfo],
    stop_at_utc: Option<DateTime<Utc>>,
    cli_override: Option<i32>,
) -> (Option<i32>, bool) {
    let windows: Vec<_> = steps
        .iter()
        .map(|s| {
            (
                s.backup_start_utc,
                s.backup_finish_utc,
                s.server_utc_offset_minutes,
            )
        })
        .collect();
    db2worm_core::select_stopat_offset_minutes(&windows, stop_at_utc, cli_override)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::{Duration, TimeZone, Utc};
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLogicalFile, MsSqlLsnMetadata, PgGlobalsStatus, WormProtectionLevel,
    };
    use db2worm_restore::{
        generate_mssql_restore_script, generate_postgres_restore_powershell_script,
        generate_postgres_restore_script, reconstruct_all_timelines, stage_and_decrypt_chain,
        stage_and_decrypt_postgres_dump,
    };
    use db2worm_storage::{LocalStorageBackend, upload_backup_atomic};
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn files_are_listed_and_restored_without_the_old_server() {
        use db2worm_core::file_index::{
            EntryKind, FileIndex, INDEX_ENTRY, INDEX_VERSION, IndexEntry,
        };
        use db2worm_core::sha256_file;

        let dir = tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path().join("nas")).unwrap();
        let store =
            |server: &str, kind: BackupKind, age_days, base, files: &[(&str, &str, bool)]| {
                let created = Utc::now() - Duration::days(age_days);
                let id = BackupId::new();
                let folder = dir
                    .path()
                    .join("nas/DB2WORM/_files/images")
                    .join(kind.as_str());
                std::fs::create_dir_all(&folder).unwrap();
                let name = format!("{id}.tar");
                let index = FileIndex {
                    version: INDEX_VERSION,
                    job_name: "Images".to_string(),
                    created_at_utc: created,
                    base_backup_id: base,
                    folders: vec!["/srv/images".to_string()],
                    entries: files
                        .iter()
                        .map(|(path, content, is_in_base)| IndexEntry {
                            path: (*path).to_string(),
                            kind: EntryKind::File,
                            size: content.len() as u64,
                            mtime_ns: 1,
                            mode: None,
                            is_in_base: *is_in_base,
                            sha256: None,
                        })
                        .collect(),
                };
                let index = serde_json::to_string(&index).unwrap();
                let archive = folder.join(&name);
                let mut tar = tar::Builder::new(std::fs::File::create(&archive).unwrap());
                let inside = files
                    .iter()
                    .filter(|(_, _, is_in_base)| !is_in_base)
                    .map(|(path, content, _)| (*path, *content))
                    .chain([(INDEX_ENTRY, index.as_str())]);
                for (path, content) in inside {
                    let mut header = tar::Header::new_gnu();
                    header.set_size(content.len() as u64);
                    header.set_mode(0o644);
                    tar.append_data(&mut header, path, content.as_bytes())
                        .unwrap();
                }
                tar.finish().unwrap();
                drop(tar);
                let (sha, size) = sha256_file(&archive).unwrap();
                let manifest = BackupManifest {
                    schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
                    backup_id: id,
                    engine: DatabaseEngine::Files,
                    database_name: "images".to_string(),
                    backup_kind: kind,
                    is_copy_only: false,
                    created_at_utc: created,
                    created_at_epoch: created.timestamp(),
                    archive_file_name: name.clone(),
                    archive_size_bytes: size,
                    archive_sha256: sha.clone(),
                    original_file_name: name,
                    original_size_bytes: size,
                    encrypted: false,
                    header_encrypted: false,
                    compression_level: 0,
                    server_free_bytes: GIB,
                    worm_level_at_upload: WormProtectionLevel::Standard,
                    mssql_lsn: None,
                    tool_version: "test".to_string(),
                    source_id: Some(format!("files:{server}:images")),
                    pg_globals_status: None,
                    archive_codec: Some(ArchiveCodec::None),
                    original_sha256: Some(sha),
                    recovery_sidecar: None,
                    lzlab_variant: None,
                    worm_lock_until_utc: None,
                    pg_pitr: None,
                };
                let path = folder.join(manifest.manifest_file_name());
                std::fs::write(path, manifest.to_pretty_json().unwrap()).unwrap();
                id
            };
        let run = async |args: FilesArgs| {
            run_files(&backend, "DB2WORM/_files", args, OperationId::new())
                .await
                .map_err(|err| err.to_string())
        };
        let args = |out: &str| FilesArgs {
            job: Some("images".to_string()),
            output_dir: Some(dir.path().join(out)),
            backup_id: None,
            until: None,
            only: None,
            password: None,
            previous_passwords: Vec::new(),
            lzlab: None,
        };
        assert!(run(args("none")).await.unwrap_err().contains("--subdir"));

        let full = store(
            "srv1",
            BackupKind::Full,
            3,
            None,
            &[("srv/images/a", "old", false), ("srv/images/b", "b", false)],
        );
        store(
            "srv1",
            BackupKind::Diff,
            1,
            Some(full),
            &[
                ("srv/images/a", "newer", false),
                ("srv/images/b", "b", true),
            ],
        );
        let list = FilesArgs {
            job: None,
            output_dir: None,
            ..args("")
        };
        run(list).await.unwrap();
        run(args("newest")).await.unwrap();
        let read = |path: &str| std::fs::read_to_string(dir.path().join(path)).unwrap();
        assert_eq!(read("newest/srv/images/a"), "newer");
        assert_eq!(read("newest/srv/images/b"), "b");
        assert!(run(args("newest")).await.unwrap_err().contains("not empty"));

        let earlier = FilesArgs {
            until: Some((Utc::now() - Duration::days(2)).to_rfc3339()),
            only: Some("/srv/images/a".to_string()),
            ..args("earlier")
        };
        run(earlier).await.unwrap();
        assert_eq!(read("earlier/srv/images/a"), "old");
        assert!(!dir.path().join("earlier/srv/images/b").exists());
        let unknown = FilesArgs {
            only: Some("/srv/other".to_string()),
            ..args("unknown")
        };
        assert!(
            run(unknown)
                .await
                .unwrap_err()
                .contains("not part of this backup")
        );

        store(
            "srv2",
            BackupKind::Full,
            0,
            None,
            &[("srv/images/a", "2", false)],
        );
        assert!(run(args("both")).await.unwrap_err().contains("--backup-id"));
        let chosen = FilesArgs {
            backup_id: Some(full.to_string()),
            ..args("chosen")
        };
        run(chosen).await.unwrap();
        assert_eq!(read("chosen/srv/images/a"), "old");
        let left = std::fs::read_dir(dir.path()).unwrap().flatten();
        assert!(
            !left
                .into_iter()
                .any(|e| e.file_name().to_string_lossy().contains("db2worm-"))
        );
    }

    #[test]
    fn scripts_for_windows_get_a_byte_order_mark_for_umlauts() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("restore.sql");
        write_windows_script(&path, "RESTORE DATABASE [Shop]").unwrap();
        assert!(std::fs::read(&path).unwrap().starts_with(b"RESTORE"));
        write_windows_script(&path, "RESTORE DATABASE [Müller]").unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"\xEF\xBB\xBFRESTORE"));
    }

    #[test]
    fn only_tailscale_addresses_may_go_without_smb_encryption() {
        assert!(is_tailscale_unc(r"\\100.64.0.10\backup\worm"));
        assert!(is_tailscale_unc("//[fd7a:115c:a1e0::1]/backup"));
        for unc in [
            r"\\192.168.1.10\backup",
            r"\\nas\backup",
            r"\\100.128.0.1\backup",
            "",
        ] {
            assert!(!is_tailscale_unc(unc), "{unc}");
        }
    }

    #[test]
    fn restore_scripts_enforce_move_replace_local_tz_stopat_and_block_injections() {
        let steps = vec![
            (
                BackupKind::Full,
                r"C:\Restore\step_000\full.bak".to_string(),
            ),
            (BackupKind::Log, r"C:\Restore\step_001\log1.trn".to_string()),
        ];
        // Empty steps & unsafe target name rejected (#41)
        assert!(matches!(
            generate_mssql_restore_script("eazybusiness_RestoreTest", false, &[], None),
            Err(RestoreError::NoManifestsFound(_))
        ));
        assert!(matches!(
            generate_mssql_restore_script("eazybusiness", false, &steps, None),
            Err(RestoreError::UnsafeTargetName(_))
        ));
        // sqlcmd `!!` newline OS command injection rejected (#48)
        assert!(
            generate_mssql_restore_script("db\n!!whoami_RestoreTest", false, &steps, None).is_err()
        );

        let stop = Utc.with_ymd_and_hms(2026, 7, 16, 11, 42, 0).unwrap();
        let logical_files = vec![
            MsSqlLogicalFile {
                logical_name: "eazybusiness".to_string(),
                physical_name: r"D:\SQL\eazybusiness.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            },
            MsSqlLogicalFile {
                logical_name: "eazybusiness_log".to_string(),
                physical_name: r"E:\Logs\eazybusiness_log.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: None,
            },
        ];
        let sql = generate_mssql_restore_script_with_options(
            "eazybusiness_RestoreTest",
            &steps,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: false,
                stop_at_utc: Some(stop),
                // CEST = UTC+2 (+120 min) -> 11:42 UTC must emit local STOPAT '13:42:00' (#41)!
                server_utc_offset_minutes: Some(120),
                logical_files: &logical_files,
                relocate_data_dir: Some(r"F:\RestoreTemp"),
                recovery_clause: MsSqlRecoveryClause::Recovery,
                use_checksum: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(sql.contains("RESTORE DATABASE [eazybusiness_RestoreTest]"));
        assert!(
            sql.contains(
                r"MOVE N'eazybusiness' TO N'F:\RestoreTemp\eazybusiness_RestoreTest_0.mdf'"
            )
        );
        assert!(sql.contains(
            r"MOVE N'eazybusiness_log' TO N'F:\RestoreTemp\eazybusiness_RestoreTest_1.ldf'"
        ));
        assert!(!sql.contains("REPLACE"));
        assert!(sql.contains("STOPAT = '2026-07-16T13:42:00'"));
        assert!(sql.contains("2026-07-16T11:42:00+00:00 UTC"));
        assert!(sql.contains("WITH RECOVERY;"));
        assert!(sql.contains("DBCC CHECKDB (N'eazybusiness_RestoreTest')"));

        // Linux WITH MOVE separator + NoRecovery omits DBCC CHECKDB + Standby quotes path safely (#96, #103)
        let linux_norec = generate_mssql_restore_script_with_options(
            "eazybusiness_RestoreTest",
            &steps,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: true,
                stop_at_utc: None,
                server_utc_offset_minutes: None,
                logical_files: &logical_files,
                relocate_data_dir: Some("/var/opt/mssql/restore/"),
                recovery_clause: MsSqlRecoveryClause::NoRecovery,
                use_checksum: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(linux_norec.contains(
            "MOVE N'eazybusiness' TO N'/var/opt/mssql/restore/eazybusiness_RestoreTest_0.mdf'"
        ));
        assert!(linux_norec.contains(
            "MOVE N'eazybusiness_log' TO N'/var/opt/mssql/restore/eazybusiness_RestoreTest_1.ldf'"
        ));
        assert!(!linux_norec.contains("WITH RECOVERY;"));
        assert!(!linux_norec.contains("DBCC CHECKDB"));

        let standby_sql = generate_mssql_restore_script_with_options(
            "eazybusiness_RestoreTest",
            &steps,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: true,
                stop_at_utc: None,
                server_utc_offset_minutes: None,
                logical_files: &[],
                relocate_data_dir: None,
                recovery_clause: MsSqlRecoveryClause::Standby {
                    undo_file_path: r"D:\Standby\o'brien.tuf".to_string(),
                },
                use_checksum: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(standby_sql.contains(r"WITH STANDBY = N'D:\Standby\o''brien.tuf';"));
        assert!(!standby_sql.contains("CHECKSUM"));
        assert!(standby_sql.contains("DBCC CHECKDB"));

        // Overwrite allowed emits REPLACE (#41)
        let steps_no_stop = vec![
            (BackupKind::Full, r"C:\Restore\full.bak".to_string()),
            (BackupKind::Diff, r"C:\Restore\diff.bak".to_string()),
            (BackupKind::Log, r"C:\Restore\log1.trn".to_string()),
        ];
        let sql_full =
            generate_mssql_restore_script("eazybusiness", true, &steps_no_stop, None).unwrap();
        assert!(sql_full.contains("REPLACE"));
        assert!(sql_full.contains("RESTORE LOG [eazybusiness]"));

        // Post-FULL added file MUST emit MOVE on its introducing DIFF/LOG step, NEVER on the FULL statement!
        let per_step = vec![
            vec![
                MsSqlLogicalFile {
                    logical_name: "eazy_Data".to_string(),
                    physical_name: r"C:\SQL\eazy.mdf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: None,
                },
                MsSqlLogicalFile {
                    logical_name: "eazy_Log".to_string(),
                    physical_name: r"C:\SQL\eazy_log.ldf".to_string(),
                    file_type: "L".to_string(),
                    size_bytes: None,
                },
            ],
            vec![MsSqlLogicalFile {
                logical_name: "eazy_Data2".to_string(),
                physical_name: r"C:\SQL\eazy_2.ndf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            }],
            vec![MsSqlLogicalFile {
                logical_name: "eazy_Data3".to_string(),
                physical_name: r"C:\SQL\eazy_3.ndf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            }],
        ];
        let sql_per_step = generate_mssql_restore_script_with_options(
            "eazybusiness_Recovered",
            &steps_no_stop,
            &MsSqlRestoreScriptOptions {
                allow_overwrite: false,
                logical_files: &per_step[0],
                per_step_logical_files: &per_step,
                skip_restore_test_suffix_guard: true,
                ..Default::default()
            },
        )
        .unwrap();
        let full_line = sql_per_step
            .lines()
            .find(|l| l.contains("full.bak"))
            .unwrap();
        let diff_line = sql_per_step
            .lines()
            .find(|l| l.contains("diff.bak"))
            .unwrap();
        let log_line = sql_per_step
            .lines()
            .find(|l| l.contains("log1.trn"))
            .unwrap();
        assert!(full_line.contains("MOVE N'eazy_Data' TO"));
        assert!(!full_line.contains("eazy_Data2"));
        assert!(!full_line.contains("eazy_Data3"));
        assert!(diff_line.contains("MOVE N'eazy_Data2' TO"));
        assert!(log_line.contains("MOVE N'eazy_Data3' TO"));
        assert!(!sql_full.contains("STOPAT"));

        // PostgreSQL script injection, fail-fast createdb, and PowerShell `.ps1` checks (#38, #48, #54)
        for bad_target in ["shop;rm -rf /", "-evil_RestoreTest", ""] {
            assert!(matches!(
                generate_postgres_restore_script(bad_target, true, "/tmp/a.dump", None),
                Err(RestoreError::InvalidTargetName(_))
            ));
        }
        // Newline comment breakout in globals path MUST be rejected (#48)!
        assert!(matches!(
            generate_postgres_restore_script(
                "shopdb_RestoreTest",
                false,
                "/tmp/a.dump",
                Some("/tmp/g.sql\nrm -rf /")
            ),
            Err(RestoreError::InvalidTargetName(_))
        ));
        assert!(matches!(
            generate_postgres_restore_script("shopdb", false, "/tmp/a.dump", None),
            Err(RestoreError::UnsafeTargetName(_))
        ));

        let sh = generate_postgres_restore_script(
            "shopdb_RestoreTest",
            false,
            "/tmp/shop's.dump",
            Some("/tmp/shop_globals.sql"),
        )
        .unwrap();
        assert!(sh.contains("pg_restore --file /dev/null -- '/tmp/shop'\"'\"'s.dump'"));
        assert!(sh.contains("createdb --template template0 -- 'shopdb_RestoreTest'\n"));
        assert!(!sh.contains("|| true"));
        assert!(!sh.contains("dropdb"));
        assert!(sh.contains(
            "pg_restore --exit-on-error --no-owner --no-privileges --dbname 'shopdb_RestoreTest' --"
        ));

        let sh_ow = generate_postgres_restore_script("shopdb", true, "/tmp/a.dump", None).unwrap();
        assert!(sh_ow.contains("dropdb --if-exists -- 'shopdb'"));

        let ps = generate_postgres_restore_powershell_script(
            "shopdb_RestoreTest",
            false,
            r"C:\Restore\shop.dump",
            Some(r"C:\Restore\shop_globals.sql"),
        )
        .unwrap();
        assert!(ps.contains("pg_restore.exe --file NUL --"));
        assert!(ps.contains("createdb.exe --template template0 -- 'shopdb_RestoreTest'"));
        assert!(ps.contains("pg_restore.exe --exit-on-error"));

        let ps_rec = generate_postgres_restore_powershell_script_with_options(
            "shopdb_Recovered",
            false,
            true,
            r"C:\Restore\shop.dump",
            None,
        )
        .unwrap();
        assert!(ps_rec.contains("createdb.exe --template template0 -- 'shopdb_Recovered'"));
        assert!(!ps_rec.contains("dropdb.exe"));
    }

    #[tokio::test]
    async fn portable_restore_handles_multi_log_same_filename_underscore_dbs_collisions_and_corrupt_manifests()
     {
        let Ok(arch_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(arch_cfg).unwrap();
        let tmp = tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let nas = tmp.path().join("nas");
        let out = tmp.path().join("restore_out");
        std::fs::create_dir_all(&staging).unwrap();
        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        let pw = SecretString::new("DisasterRecoveryKey!2026");
        let now = Utc::now();

        // 1) Multi-LOG with IDENTICAL producer inner filename (`_ERP_LOG.trn`) on underscore-prefixed DB `_ERP` (#6, #11)!
        let pack_step = |step_sub: &str, inner_name: &str, bytes: &[u8], out_7z: &str| {
            let sdir = staging.join(step_sub);
            std::fs::create_dir_all(&sdir).unwrap();
            let raw = sdir.join(inner_name);
            std::fs::write(&raw, bytes).unwrap();
            let arch = sdir.join(out_7z);
            (raw, arch)
        };

        let (raw_f, arch_f) = pack_step("f", "_ERP_FULL.bak", b"FULL_PAYLOAD_100", "erp_full.7z");
        let pf = archiver
            .compress_file(&raw_f, &arch_f, Some(&pw))
            .await
            .unwrap();
        let (raw_l1, arch_l1) = pack_step("l1", "_ERP_LOG.trn", b"LOG1_PAYLOAD_150", "erp_log1.7z");
        let pl1 = archiver
            .compress_file(&raw_l1, &arch_l1, Some(&pw))
            .await
            .unwrap();
        let (raw_l2, arch_l2) = pack_step(
            "l2",
            "_ERP_LOG.trn",
            b"LOG2_PAYLOAD_200_LONGER",
            "erp_log2.7z",
        );
        let pl2 = archiver
            .compress_file(&raw_l2, &arch_l2, Some(&pw))
            .await
            .unwrap();

        let mk_m = |db: &str,
                    kind: BackupKind,
                    arch: &str,
                    orig: &str,
                    p: &db2worm_archiver::ArchiveResult,
                    t: DateTime<Utc>,
                    first: &str,
                    last: &str,
                    guid: &str| BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: t,
            created_at_epoch: t.timestamp(),
            archive_file_name: arch.to_string(),
            archive_size_bytes: p.archive_size_bytes,
            archive_sha256: p.archive_sha256.clone(),
            original_file_name: orig.to_string(),
            original_size_bytes: p.original_size_bytes,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: first.to_string(),
                last_lsn: last.to_string(),
                checkpoint_lsn: first.to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: guid.to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                backup_start_utc: Some(t),
                backup_finish_utc: Some(t),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            }),
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };

        let mf = mk_m(
            "_ERP",
            BackupKind::Full,
            "erp_full.7z",
            "_ERP_FULL.bak",
            &pf,
            now - Duration::minutes(30),
            "100",
            "120",
            "g-f",
        );
        let ml1 = mk_m(
            "_ERP",
            BackupKind::Log,
            "erp_log1.7z",
            "_ERP_LOG.trn",
            &pl1,
            now - Duration::minutes(20),
            "120",
            "150",
            "g-l1",
        );
        let ml2 = mk_m(
            "_ERP",
            BackupKind::Log,
            "erp_log2.7z",
            "_ERP_LOG.trn",
            &pl2,
            now - Duration::minutes(10),
            "150",
            "200",
            "g-l2",
        );

        std::fs::create_dir_all(nas.join("DB2WORM").join("_probe")).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_f, &mf)
            .await
            .unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_l1, &ml1)
            .await
            .unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_l2, &ml2)
            .await
            .unwrap();

        // 2) Normalized name collision (`Sales.EU` & `Sales EU` both land in `Sales_EU/FULL`, #14)!
        let m_s1 = mk_m(
            "Sales.EU",
            BackupKind::Full,
            "s_dot.7z",
            "_ERP_FULL.bak",
            &pf,
            now - Duration::minutes(15),
            "100",
            "120",
            "g-s1",
        );
        let m_s2 = mk_m(
            "Sales EU",
            BackupKind::Full,
            "s_spc.7z",
            "_ERP_FULL.bak",
            &pf,
            now - Duration::minutes(5),
            "100",
            "120",
            "g-s2",
        );
        upload_backup_atomic(&backend, "DB2WORM", &arch_f, &m_s1)
            .await
            .unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &arch_f, &m_s2)
            .await
            .unwrap();

        // 3) LOG-only database (`OrphanLog`) has NO FULL -> `recoverable_until_utc` MUST be `None` (#9)!
        let m_orphan = mk_m(
            "OrphanLog",
            BackupKind::Log,
            "orphan.7z",
            "_ERP_LOG.trn",
            &pl1,
            now,
            "150",
            "200",
            "g-o",
        );
        upload_backup_atomic(&backend, "DB2WORM", &arch_l1, &m_orphan)
            .await
            .unwrap();

        // 4) Corrupt/truncated manifest in `BrokenDB/FULL` MUST NOT block healthy timelines (#15)!
        let broken_dir = nas.join("DB2WORM").join("BrokenDB").join("FULL");
        std::fs::create_dir_all(&broken_dir).unwrap();
        std::fs::write(broken_dir.join("bad.7z.manifest.json"), b"{truncated").unwrap();

        let report = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(report.diagnostics.len(), 1);
        assert!(report.diagnostics[0].rel_path.contains("BrokenDB"));

        // Must find all 4 distinct timelines: `_ERP`, `OrphanLog`, `Sales EU`, `Sales.EU`!
        let names: Vec<&str> = report
            .timelines
            .iter()
            .map(|t| t.database_name.as_str())
            .collect();
        assert_eq!(names, vec!["OrphanLog", "Sales EU", "Sales.EU", "_ERP"]);

        // OrphanLog has latest_uploaded_utc = Some, recoverable_until_utc = None (#9)
        let orphan_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "OrphanLog")
            .unwrap();
        assert!(orphan_tl.latest_uploaded_utc.is_some());
        assert!(orphan_tl.recoverable_until_utc.is_none());

        // `_ERP` multi-log extraction preserves BOTH distinct LOG payloads in separate directories (#6)!
        let erp_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "_ERP")
            .unwrap();
        let plan = build_mssql_plan_from_manifests(&erp_tl.manifests, None).unwrap();
        assert_eq!(plan.steps.len(), 3);
        let extracted = stage_and_decrypt_chain(
            &backend,
            "DB2WORM",
            &erp_tl.manifests,
            &plan,
            &archiver,
            Some(&pw),
            &out,
        )
        .await
        .unwrap();
        assert_eq!(extracted.len(), 3);
        assert_ne!(extracted[1].1, extracted[2].1);
        assert_eq!(std::fs::read(&extracted[1].1).unwrap(), b"LOG1_PAYLOAD_150");
        assert_eq!(
            std::fs::read(&extracted[2].1).unwrap(),
            b"LOG2_PAYLOAD_200_LONGER"
        );
        // Temporary `_archives` folder must be cleaned up after extraction (#54, #65)!
        assert!(!out.join("_archives").exists());

        // DiskGuard pre-check fails BEFORE downloading when estimated size exceeds free space (#65)!
        let mut huge_manifests = erp_tl.manifests.clone();
        huge_manifests[0].original_size_bytes = u64::MAX / 2;
        assert!(estimate_required_extract_bytes(&[&huge_manifests[0]]) >= u64::MAX / 2);
        let disk_err = stage_and_decrypt_chain(
            &backend,
            "DB2WORM",
            &huge_manifests,
            &plan,
            &archiver,
            Some(&pw),
            &tmp.path().join("too_big"),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            disk_err,
            RestoreError::Core(db2worm_core::CoreError::InsufficientDiskSpace { .. })
        ));

        // Tampered hash MUST trigger ChecksumMismatch!
        let mut tampered_manifests = erp_tl.manifests.clone();
        tampered_manifests[0].archive_sha256 = "0".repeat(64);
        assert!(matches!(
            stage_and_decrypt_chain(
                &backend,
                "DB2WORM",
                &tampered_manifests,
                &plan,
                &archiver,
                Some(&pw),
                &tmp.path().join("restore_bad"),
            )
            .await,
            Err(RestoreError::ChecksumMismatch(_))
        ));
    }

    #[tokio::test]
    async fn portable_postgres_restore_verifies_decrypts_globals_and_avoids_stale_sidecars() {
        let Ok(arch_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(arch_cfg).unwrap();
        let tmp = tempdir().unwrap();
        let staging = tmp.path().join("staging");
        let nas = tmp.path().join("nas");
        let out = tmp.path().join("pg_out");
        std::fs::create_dir_all(&staging).unwrap();

        let pw = SecretString::new("PgRestoreKey!2026");
        let raw_dump = staging.join("shopdb_FULL.dump");
        let raw_globals = staging.join("shopdb_globals.sql");
        std::fs::write(&raw_dump, b"PGDMP_CUSTOM_FORMAT_BYTES".repeat(64)).unwrap();
        std::fs::write(&raw_globals, b"CREATE ROLE shop_app;\n").unwrap();

        let packed_path = staging.join("shopdb_full.7z");
        let packed = archiver
            .compress_files(&raw_dump, &[raw_globals], &packed_path, Some(&pw))
            .await
            .unwrap();
        let dump_only_size = std::fs::metadata(&raw_dump).unwrap().len();

        let now = Utc::now();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "shopdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "shopdb_full.7z".to_string(),
            archive_size_bytes: packed.archive_size_bytes,
            archive_sha256: packed.archive_sha256,
            original_file_name: "shopdb_FULL.dump".to_string(),
            original_size_bytes: dump_only_size,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: Some(PgGlobalsStatus::Included),
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };

        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &packed_path, &manifest)
            .await
            .unwrap();

        let timelines = reconstruct_all_timelines(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(timelines.len(), 1);
        assert_eq!(
            timelines[0].latest_pg_globals_status,
            Some(PgGlobalsStatus::Included)
        );
        let selected = select_latest_postgres_manifest(&timelines[0].manifests, None).unwrap();
        assert_eq!(selected.database_name, "shopdb");
        assert!(matches!(
            select_latest_postgres_manifest(
                &timelines[0].manifests,
                Some(now - chrono::Duration::hours(1))
            ),
            Err(RestoreError::NoManifestsFound(_))
        ));

        let (dump_path, globals_path) = stage_and_decrypt_postgres_dump(
            &backend,
            "DB2WORM",
            selected,
            &archiver,
            Some(&pw),
            &out,
        )
        .await
        .unwrap();
        assert!(std::path::Path::new(&dump_path).is_file());
        assert!(
            globals_path
                .as_deref()
                .is_some_and(|p| std::path::Path::new(p).is_file())
        );

        let mut bad_manifest = selected.clone();
        bad_manifest.archive_sha256 = "f".repeat(64);
        assert!(matches!(
            stage_and_decrypt_postgres_dump(
                &backend,
                "DB2WORM",
                &bad_manifest,
                &archiver,
                Some(&pw),
                &tmp.path().join("pg_bad"),
            )
            .await,
            Err(RestoreError::ChecksumMismatch(_))
        ));
    }

    #[tokio::test]
    async fn raw_unarchived_and_flat_layout_restore_works_without_seven_zip() {
        // Regression test for #115: ArchiveFormat::None raw `.bak`/`.dump` AND flat `<root>/FULL` layout
        // must reconstruct and stage completely WITHOUT 7-Zip!
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let backend = LocalStorageBackend::new(&nas).unwrap();
        let now = Utc::now();

        let flat_full = nas.join("DB2WORM").join("FULL");
        std::fs::create_dir_all(&flat_full).unwrap();
        let raw_bak = flat_full.join("flatdb_FULL_raw.bak");
        std::fs::write(&raw_bak, b"RAW_MSSQL_NATIVE_BACKUP_BYTES").unwrap();
        let (bak_sha, bak_len) = db2worm_core::sha256_file(&raw_bak).unwrap();
        let raw_mssql_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "flatdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "flatdb_FULL_raw.bak".to_string(),
            archive_size_bytes: bak_len,
            archive_sha256: bak_sha,
            original_file_name: "flatdb_FULL.bak".to_string(),
            original_size_bytes: bak_len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "120".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "g-raw-flat".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-raw".to_string(),
                is_damaged: false,
                backup_start_utc: Some(now),
                backup_finish_utc: Some(now),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(),
                has_backup_checksums: Some(false),
            }),
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            flat_full.join(raw_mssql_m.manifest_file_name()),
            raw_mssql_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        assert!(is_raw_unarchived_manifest(&raw_mssql_m));

        let raw_dump = flat_full.join("flatpg_FULL_raw.dump");
        std::fs::write(&raw_dump, b"PGDMP_RAW_UNARCHIVED").unwrap();
        let (dump_sha, dump_len) = db2worm_core::sha256_file(&raw_dump).unwrap();
        let raw_pg_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "flatpg".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "flatpg_FULL_raw.dump".to_string(),
            archive_size_bytes: dump_len,
            archive_sha256: dump_sha,
            original_file_name: "flatpg_FULL.dump".to_string(),
            original_size_bytes: dump_len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: None,
            pg_globals_status: Some(PgGlobalsStatus::Skipped),
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            flat_full.join(raw_pg_m.manifest_file_name()),
            raw_pg_m.to_pretty_json().unwrap(),
        )
        .unwrap();

        let report = reconstruct_all_timelines_with_diagnostics(&backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(report.timelines.len(), 2);

        let ms_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "flatdb")
            .unwrap();
        let plan = build_mssql_plan_from_manifests(&ms_tl.manifests, None).unwrap();
        assert_eq!(plan.steps[0].has_backup_checksums, Some(false));
        let staged = stage_and_decrypt_chain_with_options(
            &backend,
            "DB2WORM",
            &ms_tl.manifests,
            Some(&ms_tl.manifest_dirs),
            &plan,
            None,
            None,
            &tmp.path().join("ms_raw_out"),
        )
        .await
        .unwrap();
        assert_eq!(staged.len(), 1);
        assert_eq!(
            std::fs::read(&staged[0].1).unwrap(),
            b"RAW_MSSQL_NATIVE_BACKUP_BYTES"
        );

        let pg_tl = report
            .timelines
            .iter()
            .find(|t| t.database_name == "flatpg")
            .unwrap();
        let (pg_staged, pg_globals) = stage_and_decrypt_postgres_dump_with_options(
            &backend,
            "DB2WORM",
            &pg_tl.manifests[0],
            Some(&pg_tl.manifest_dirs),
            None,
            None,
            &tmp.path().join("pg_raw_out"),
        )
        .await
        .unwrap();
        assert!(pg_globals.is_none());
        assert_eq!(std::fs::read(&pg_staged).unwrap(), b"PGDMP_RAW_UNARCHIVED");

        // Mid-chain checksum mismatch triggers RestoreCleanupGuard and removes temporary dirs.
        let mut tampered_m = ms_tl.manifests[0].clone();
        tampered_m.archive_sha256 = "0".repeat(64);
        let fail_out = tmp.path().join("ms_fail_cleanup");
        let err = stage_and_decrypt_chain_with_options(
            &backend,
            "DB2WORM",
            &[tampered_m],
            Some(&ms_tl.manifest_dirs),
            &plan,
            None,
            None,
            &fail_out,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            db2worm_restore::RestoreError::ChecksumMismatch(_)
        ));
        assert!(
            !fail_out.join("_archives").exists(),
            "RestoreCleanupGuard must remove _archives on mid-chain error"
        );

        let mut tampered_pg = pg_tl.manifests[0].clone();
        tampered_pg.archive_sha256 = "0".repeat(64);
        let pg_fail_out = tmp.path().join("pg_fail_cleanup");
        let pg_err = stage_and_decrypt_postgres_dump_with_options(
            &backend,
            "DB2WORM",
            &tampered_pg,
            Some(&pg_tl.manifest_dirs),
            None,
            None,
            &pg_fail_out,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            pg_err,
            db2worm_restore::RestoreError::ChecksumMismatch(_)
        ));
        assert!(!pg_fail_out.join("_archives").exists());

        // Pre-existing step directories from a prior successful prepare MUST NOT be deleted
        // when a repeated run fails on the same output directory.
        let retry_out = tmp.path().join("ms_raw_out");
        let existing_step = std::path::Path::new(&staged[0].1);
        assert!(existing_step.is_file());
        let mut bad_size_m = ms_tl.manifests[0].clone();
        bad_size_m.original_size_bytes = 999_999;
        let _ = stage_and_decrypt_chain_with_options(
            &backend,
            "DB2WORM",
            &[bad_size_m],
            Some(&ms_tl.manifest_dirs),
            &plan,
            None,
            None,
            &retry_out,
        )
        .await
        .unwrap_err();
        assert!(
            existing_step.is_file(),
            "failed retry must not delete pre-existing verified step directory"
        );
    }

    #[test]
    fn stopat_dst_bracketing_engine_filter_and_relocate_root_work() {
        assert_eq!(parse_engine_filter("mssql").unwrap(), DatabaseEngine::MsSql);
        assert_eq!(
            parse_engine_filter("PostgreSQL").unwrap(),
            DatabaseEngine::PostgreSql
        );
        assert!(parse_engine_filter("oracle").is_err());

        let mk_hdr = |start_h: u32, start_m: u32, fin_h: u32, fin_m: u32, off: i32| {
            db2worm_db_mssql::BackupHeaderInfo {
                file_path: format!("s_{start_h}_{start_m}.trn"),
                database_name: "db".to_string(),
                backup_kind: BackupKind::Log,
                is_copy_only: false,
                is_damaged: false,
                first_lsn: 1,
                last_lsn: 2,
                checkpoint_lsn: 1,
                database_backup_lsn: 1,
                backup_set_guid: "g".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "f".to_string(),
                backup_start_utc: Utc
                    .with_ymd_and_hms(2026, 10, 25, start_h, start_m, 0)
                    .unwrap(),
                backup_finish_utc: Utc.with_ymd_and_hms(2026, 10, 25, fin_h, fin_m, 0).unwrap(),
                server_utc_offset_minutes: Some(off),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            }
        };
        let steps = vec![mk_hdr(0, 40, 0, 50, 120), mk_hdr(1, 10, 1, 20, 60)];
        // CLI override wins unconditionally.
        assert_eq!(
            select_stopat_offset_minutes(
                &steps,
                Some(Utc.with_ymd_and_hms(2026, 10, 25, 1, 0, 0).unwrap()),
                Some(180)
            ),
            (Some(180), false)
        );
        // Exact bracketing step selects its offset without ambiguity.
        assert_eq!(
            select_stopat_offset_minutes(
                &steps,
                Some(Utc.with_ymd_and_hms(2026, 10, 25, 0, 45, 0).unwrap()),
                None
            ),
            (Some(120), false)
        );
        // Gap spanning fall-back (+120 -> +60) flags DST ambiguity while returning pre-transition offset.
        assert_eq!(
            select_stopat_offset_minutes(
                &steps,
                Some(Utc.with_ymd_and_hms(2026, 10, 25, 1, 0, 0).unwrap()),
                None
            ),
            (Some(120), true)
        );
        // Gap spanning spring-forward (+60 -> +120) must also flag DST ambiguity.
        let spring_steps = vec![
            db2worm_db_mssql::BackupHeaderInfo {
                backup_start_utc: Utc.with_ymd_and_hms(2026, 3, 29, 0, 40, 0).unwrap(),
                backup_finish_utc: Utc.with_ymd_and_hms(2026, 3, 29, 0, 50, 0).unwrap(),
                server_utc_offset_minutes: Some(60),
                ..steps[0].clone()
            },
            db2worm_db_mssql::BackupHeaderInfo {
                backup_start_utc: Utc.with_ymd_and_hms(2026, 3, 29, 1, 20, 0).unwrap(),
                backup_finish_utc: Utc.with_ymd_and_hms(2026, 3, 29, 1, 30, 0).unwrap(),
                server_utc_offset_minutes: Some(120),
                ..steps[1].clone()
            },
        ];
        assert_eq!(
            select_stopat_offset_minutes(
                &spring_steps,
                Some(Utc.with_ymd_and_hms(2026, 3, 29, 1, 10, 0).unwrap()),
                None
            ),
            (Some(60), true)
        );
        assert_eq!(
            select_stopat_offset_minutes(
                &spring_steps,
                Some(Utc.with_ymd_and_hms(2026, 3, 29, 1, 10, 0).unwrap()),
                Some(120)
            ),
            (Some(120), false)
        );
        // No STOPAT falls back to last step.
        assert_eq!(
            select_stopat_offset_minutes(&steps, None, None),
            (Some(60), false)
        );

        let lf = vec![MsSqlLogicalFile {
            logical_name: "db".to_string(),
            physical_name: "/var/opt/mssql/data/db.mdf".to_string(),
            file_type: "D".to_string(),
            size_bytes: None,
        }];
        let root_sql = generate_mssql_restore_script_with_options(
            "db_RestoreTest",
            &[(BackupKind::Full, "/backups/full.bak".to_string())],
            &MsSqlRestoreScriptOptions {
                allow_overwrite: false,
                relocate_data_dir: Some("/"),
                logical_files: &lf,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(root_sql.contains("TO N'/db_RestoreTest_0.mdf'"));
        assert!(!root_sql.contains("\\db_RestoreTest_0.mdf"));

        // In-place overwrite without explicit relocate_data_dir must NOT force C:\SQLRestore WITH MOVE (#36).
        let inplace_sql = generate_mssql_restore_script_with_options(
            "db",
            &[(BackupKind::Full, r"C:\backups\full.bak".to_string())],
            &MsSqlRestoreScriptOptions {
                allow_overwrite: true,
                relocate_data_dir: None,
                logical_files: &lf,
                skip_restore_test_suffix_guard: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!inplace_sql.contains(r"C:\SQLRestore"));
        assert!(!inplace_sql.contains("MOVE N'"));
    }

    #[tokio::test]
    async fn offline_repair_subcommand_repairs_damaged_lzf_and_lzl() {
        use db2worm_archiver::lzlab::mock_lzlab;
        use db2worm_core::{LzLabProfile, sha256_file};
        use tempfile::tempdir;

        let bin = mock_lzlab::build_mock_lzlab_binary();
        let lzlab = LzLabArchiver::new(LzLabConfig::new(bin.clone())).unwrap();
        let dir = tempdir().unwrap();

        // 1. Offline `.lzf` repair
        let orig = dir.path().join("db.7z");
        let bytes = b"OFFLINE-REPAIR-7Z-BYTES-123456".repeat(16);
        std::fs::write(&orig, &bytes).unwrap();
        let (sha, _) = sha256_file(&orig).unwrap();
        let lzf = dir.path().join("db.7z.lzf");
        lzlab
            .protect_file(&orig, &lzf, 32, &sha, &ArchiveProgressHooks::default())
            .await
            .unwrap();
        let damaged = dir.path().join("db_damaged.7z");
        let mut bad = bytes.clone();
        bad[5] ^= 0xFF;
        std::fs::write(&damaged, &bad).unwrap();
        let fixed = dir.path().join("db_fixed.7z");
        run_offline_repair(
            damaged.clone(),
            Some(lzf.clone()),
            fixed.clone(),
            Some(sha.clone()),
            None,
            None,
            Some(bin.clone()),
            None,
            OperationId::new(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&fixed).unwrap(), bytes);

        // 1b. Read-only offline `assess` + sibling `.manifest.json` auto-resolution (omitting --sidecar and --expected-sha256)
        let assess_manifest = BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "Shop".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: Utc::now(),
            created_at_epoch: Utc::now().timestamp(),
            archive_file_name: "db_damaged.7z".to_string(),
            archive_size_bytes: bytes.len() as u64,
            archive_sha256: sha.clone(),
            original_file_name: "db.bak".to_string(),
            original_size_bytes: bytes.len() as u64,
            encrypted: true,
            header_encrypted: true,
            compression_level: 1,
            server_free_bytes: 0,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.20".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: Some(ArchiveCodec::SevenZip),
            original_sha256: None,
            recovery_sidecar: Some(db2worm_core::RecoverySidecarMetadata {
                file_name: "db.7z.lzf".to_string(),
                size_bytes: std::fs::metadata(&lzf).unwrap().len(),
                sha256: sha256_file(&lzf).unwrap().0,
                format: db2worm_core::RecoverySidecarFormat::Lzrf01,
                parity_k: 32,
                tool_version: "0.7.2".to_string(),
                tool_sha256: None,
                status: db2worm_core::RecoveryProtectionStatus::Verified,
            }),
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        let sibling_manifest_path = dir.path().join("db_damaged.7z.manifest.json");
        std::fs::write(
            &sibling_manifest_path,
            assess_manifest.to_pretty_json().unwrap(),
        )
        .unwrap();
        run_offline_assess(
            damaged.clone(),
            None,
            None,
            None,
            None,
            Some(bin.clone()),
            None,
            true,
            OperationId::new(),
        )
        .await
        .unwrap();
        let fixed_from_manifest = dir.path().join("db_fixed_auto.7z");
        run_offline_repair(
            damaged,
            None,
            fixed_from_manifest.clone(),
            None,
            Some(sibling_manifest_path),
            None,
            Some(bin.clone()),
            None,
            OperationId::new(),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read(&fixed_from_manifest).unwrap(), bytes);

        // 2. Offline `.lzl` + `.lzr` repair
        let src = dir.path().join("raw.bak");
        std::fs::write(&src, &bytes).unwrap();
        let lzl = dir.path().join("raw.lzl");
        let lzr = dir.path().join("raw.lzr");
        let packed = lzlab
            .pack_verified(
                &src,
                &lzl,
                &lzr,
                LzLabProfile::Compact,
                2,
                32,
                &ArchiveProgressHooks::default(),
            )
            .await
            .unwrap();
        let damaged_lzl = dir.path().join("raw_damaged.lzl");
        let mut bad_lzl = std::fs::read(&lzl).unwrap();
        bad_lzl[85] ^= 0xFF;
        std::fs::write(&damaged_lzl, &bad_lzl).unwrap();
        let fixed_lzl = dir.path().join("raw_fixed.lzl");
        run_offline_repair(
            damaged_lzl.clone(),
            Some(lzr.clone()),
            fixed_lzl.clone(),
            Some(packed.archive_sha256.clone()),
            None,
            Some("lzl".to_string()),
            Some(bin.clone()),
            None,
            OperationId::new(),
        )
        .await
        .unwrap();
        assert_eq!(sha256_file(&fixed_lzl).unwrap().0, packed.archive_sha256);
        run_offline_assess(
            damaged_lzl,
            Some(lzr),
            Some(packed.archive_sha256),
            None,
            Some("lzl".to_string()),
            Some(bin),
            None,
            false,
            OperationId::new(),
        )
        .await
        .unwrap();
    }

    fn mssql_full_manifest(name: &str, file: &str, created: DateTime<Utc>) -> BackupManifest {
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: name.to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: file.to_string(),
            archive_size_bytes: 0,
            archive_sha256: String::new(),
            original_file_name: format!("{name}_FULL.bak"),
            original_size_bytes: 0,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "120".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "g-full".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork".to_string(),
                is_damaged: false,
                backup_start_utc: Some(created),
                backup_finish_utc: Some(created),
                server_utc_offset_minutes: Some(60),
                logical_files: Vec::new(),
                has_backup_checksums: Some(false),
            }),
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        }
    }

    async fn prepare(nas: &std::path::Path, database: &str, extra: &[&str]) -> Result<(), String> {
        let mut args = vec![
            "db2worm-restore",
            "--local-dir",
            nas.to_str().unwrap(),
            "prepare",
            "--database",
            database,
        ];
        args.extend(extra);
        run(Cli::try_parse_from(args).unwrap(), OperationId::new())
            .await
            .map_err(|err| err.to_string())
    }

    #[tokio::test]
    async fn prepare_stops_when_the_storage_could_not_be_read_completely() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let full_dir = nas.join("DB2WORM/shop/FULL");
        std::fs::create_dir_all(&full_dir).unwrap();
        let archive = full_dir.join("shop_FULL_raw.bak");
        std::fs::write(&archive, b"RAW_MSSQL_NATIVE_BACKUP_BYTES").unwrap();
        let (sha, len) = db2worm_core::sha256_file(&archive).unwrap();
        let mut manifest = mssql_full_manifest("shop", "shop_FULL_raw.bak", Utc::now());
        manifest.archive_sha256 = sha;
        manifest.archive_size_bytes = len;
        manifest.original_size_bytes = len;
        std::fs::write(
            full_dir.join(manifest.manifest_file_name()),
            manifest.to_pretty_json().unwrap(),
        )
        .unwrap();
        // A file in place of the LOG folder makes listing it fail with something else than NotFound.
        let unreadable = nas.join("DB2WORM/shop/LOG");
        std::fs::write(&unreadable, b"").unwrap();

        let out = tmp.path().join("out");
        let out_arg = ["--output-dir", out.to_str().unwrap()];
        let err = prepare(&nas, "shop", &out_arg).await.unwrap_err();
        assert!(err.contains("--latest-reachable"), "{err}");
        assert!(!out.exists());

        prepare(
            &nas,
            "shop",
            &[&out_arg[..], &["--latest-reachable"]].concat(),
        )
        .await
        .unwrap();
        assert!(out.join("restore.sql").is_file());

        // SQL Server resolves relative paths against its own directory, so the script has none.
        std::fs::remove_file(&unreadable).unwrap();
        let relative_dir = tempfile::Builder::new()
            .prefix("restore-kit-")
            .tempdir_in(".")
            .unwrap();
        let relative = std::path::Path::new(relative_dir.path().file_name().unwrap());
        prepare(&nas, "shop", &["--output-dir", relative.to_str().unwrap()])
            .await
            .unwrap();
        let script = std::fs::read_to_string(relative.join("restore.sql")).unwrap();
        let absolute = std::path::absolute(relative).unwrap();
        assert!(
            script.contains(&format!("DISK = N'{}", absolute.display())),
            "{script}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prepare_reads_a_backup_from_an_sftp_server() {
        let Some(server) = db2worm_storage::openssh_test_server::OpenSshServer::start() else {
            return;
        };
        let tmp = tempdir().unwrap();
        let archive = tmp.path().join("shop_FULL_raw.bak");
        std::fs::write(&archive, b"RAW_MSSQL_NATIVE_BACKUP_BYTES").unwrap();
        let (sha, len) = db2worm_core::sha256_file(&archive).unwrap();
        let mut manifest = mssql_full_manifest("shop", "shop_FULL_raw.bak", Utc::now());
        manifest.archive_sha256 = sha;
        manifest.archive_size_bytes = len;
        manifest.original_size_bytes = len;
        let backend = SftpStorageBackend::connect(&server.config()).await.unwrap();
        db2worm_storage::upload_backup_atomic(&backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap();

        // Copied from an editor or a password manager, the last line break is often missing.
        let key_file = tmp.path().join("key");
        std::fs::write(&key_file, server.private_key.trim_end()).unwrap();
        let out = tmp.path().join("out");
        let (port, folder) = (server.port.to_string(), server.data_dir());
        let restore = async |extra: &[&str]| {
            let mut args = vec![
                "db2worm-restore",
                "--sftp-host",
                "127.0.0.1",
                "--sftp-port",
                &port,
                "--sftp-user",
                &server.username,
                "--sftp-path",
                folder.to_str().unwrap(),
            ];
            args.extend(extra);
            args.extend(["prepare", "--database", "shop", "--output-dir"]);
            args.push(out.to_str().unwrap());
            run(Cli::try_parse_from(args).unwrap(), OperationId::new())
                .await
                .map_err(|err| err.to_string())
        };
        let key_arg = ["--sftp-key-file", key_file.to_str().unwrap()];
        let err = restore(&key_arg).await.unwrap_err();
        assert!(err.contains(&server.host_key), "{err}");
        let host_key_arg = ["--sftp-host-key", server.host_key.as_str()];
        let err = restore(&host_key_arg).await.unwrap_err();
        assert!(err.contains("--sftp-key-file"), "{err}");
        restore(&[key_arg, host_key_arg].concat()).await.unwrap();
        assert!(out.join("restore.sql").is_file());
    }

    #[tokio::test]
    async fn prepare_opens_older_archives_with_a_previous_password() {
        let Ok(arch_cfg) = SevenZipConfig::discover() else {
            if std::env::var_os("CI").is_some() {
                panic!("7-Zip binary must be installed in CI");
            }
            return;
        };
        let archiver = SevenZipArchiver::new(arch_cfg).unwrap();
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let raw = tmp.path().join("shop_FULL.bak");
        std::fs::write(&raw, b"MSSQL_NATIVE_BACKUP_BYTES".repeat(64)).unwrap();
        let packed_path = tmp.path().join("shop_full.7z");
        let old_password = SecretString::new("OldArchiveKey!2025".to_string());
        let packed = archiver
            .compress_files(&raw, &[], &packed_path, Some(&old_password))
            .await
            .unwrap();
        let mut manifest = mssql_full_manifest("shop", "shop_full.7z", Utc::now());
        manifest.archive_sha256 = packed.archive_sha256;
        manifest.archive_size_bytes = packed.archive_size_bytes;
        manifest.original_size_bytes = std::fs::metadata(&raw).unwrap().len();
        manifest.encrypted = true;
        manifest.header_encrypted = true;
        let backend = LocalStorageBackend::new_simulated_worm(&nas).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &packed_path, &manifest)
            .await
            .unwrap();

        let (new_file, old_file) = (tmp.path().join("new.txt"), tmp.path().join("old.txt"));
        std::fs::write(&new_file, "NewArchiveKey!2026\n").unwrap();
        std::fs::write(&old_file, "OldArchiveKey!2025\n").unwrap();
        let out = tmp.path().join("out");
        let current = [
            "--output-dir",
            out.to_str().unwrap(),
            "--archive-password-file",
            new_file.to_str().unwrap(),
        ];
        assert!(prepare(&nas, "shop", &current).await.is_err());
        let both = [
            &current[..],
            &["--archive-password-file", old_file.to_str().unwrap()],
        ]
        .concat();
        prepare(&nas, "shop", &both).await.unwrap();
        assert!(out.join("restore.sql").is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_existing_output_dir_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let full_dir = nas.join("DB2WORM/shop/FULL");
        std::fs::create_dir_all(&full_dir).unwrap();
        let archive = full_dir.join("shop_FULL_raw.bak");
        std::fs::write(&archive, b"RAW").unwrap();
        let (sha, len) = db2worm_core::sha256_file(&archive).unwrap();
        let mut manifest = mssql_full_manifest("shop", "shop_FULL_raw.bak", Utc::now());
        manifest.archive_sha256 = sha;
        manifest.archive_size_bytes = len;
        manifest.original_size_bytes = len;
        std::fs::write(
            full_dir.join(manifest.manifest_file_name()),
            manifest.to_pretty_json().unwrap(),
        )
        .unwrap();
        let mode =
            |dir: &std::path::Path| std::fs::metadata(dir).unwrap().permissions().mode() & 0o7777;

        let shared = tmp.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        prepare(&nas, "shop", &["--output-dir", shared.to_str().unwrap()])
            .await
            .unwrap();
        assert_eq!(mode(&shared), 0o1777);
        let step_dir = shared.join(format!("step_000_{}", manifest.backup_id));
        assert_eq!(mode(&step_dir), 0o700);

        let created = tmp.path().join("created");
        prepare(&nas, "shop", &["--output-dir", created.to_str().unwrap()])
            .await
            .unwrap();
        assert_eq!(mode(&created), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn the_access_hint_quotes_the_output_dir_for_the_shell() {
        let hint = mssql_access_hint(std::path::Path::new("/srv/it's here"));
        assert!(
            hint.contains(r"chown -R mssql '/srv/it'\''s here'/step_*"),
            "{hint}"
        );
    }
}
