use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use chrono::{DateTime, Utc};
use db2worm_catalog::CatalogStore;
use db2worm_core::{
    DatabaseEngine, Locale, NetworkProfile, SecretString, db_name_key, db_names_match,
    source_id_key,
};
use db2worm_notify::DEFAULT_TELEGRAM_BOT_TOKEN_ENV;
use db2worm_storage::NasVendorProfile;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::config::{
    DaemonConfig, OperatingMode, PostgreSqlBackupMode, SFTP_PASSWORD_KEY, SFTP_PRIVATE_KEY_KEY,
    StorageKind,
};
use crate::jobs::DatabaseSelectionMode;
use crate::local_time::DisplayClock;
use crate::secrets::{SecretSource, SecretVault};

/// Domain separator for offline key verification fingerprints (never reveals plaintext).
const KEY_CHECK_DOMAIN: &[u8] = b"db2worm-key-check-v1:";

/// Output format for the offline Disaster Recovery Sheet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverySheetFormat {
    Markdown,
    Html,
}

impl RecoverySheetFormat {
    #[must_use]
    pub fn parse_or_default(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("html") {
            Self::Html
        } else {
            Self::Markdown
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Markdown => "markdown",
            Self::Html => "html",
        }
    }

    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Markdown => "md",
            Self::Html => "html",
        }
    }
}

/// Computes a deterministic 12-hex-character (48-bit) domain-separated SHA-256 verification
/// fingerprint for a secret so operators can confirm they pulled the matching key from their
/// offline password manager / physical safe during a bare-metal recovery without ever printing
/// or exporting plaintext secret material.
#[must_use]
pub fn compute_key_check_fingerprint(value: &SecretString) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_CHECK_DOMAIN);
    hasher.update(value.expose().as_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..6]).to_ascii_uppercase()
}

/// Builds a POSIX single-quoted `db2worm-restore ... prepare` command ready for bare-metal
/// disaster recovery or restore-script previews (Single Source of Truth shared across Web UI,
/// Wizards, and the offline Disaster Recovery Sheet).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn build_restore_prepare_cli_command(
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
    let cli_quote = |raw: &str| {
        let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
        format!("'{}'", clean.replace('\'', "'\"'\"'"))
    };
    let storage_cli_flag = if let Some(ref p) = cfg.storage.local_path {
        format!("--local-dir {}", cli_quote(&p.display().to_string()))
    } else if let Some(ep) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .filter(|ep| !ep.trim().is_empty())
    {
        let region = cfg
            .storage
            .s3_region
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("us-east-1");
        let ca_flag = cfg
            .storage
            .s3_ca_cert_path
            .as_ref()
            .map(|p| p.display().to_string())
            .filter(|s| !s.trim().is_empty())
            .map(|s| format!(" --s3-ca-cert {}", cli_quote(&s)))
            .unwrap_or_default();
        format!(
            "--s3-endpoint {} --s3-region {} --s3-bucket {}{ca_flag}",
            cli_quote(ep),
            cli_quote(region),
            cli_quote(cfg.storage.s3_bucket.as_deref().unwrap_or_default())
        )
    } else if cfg.storage.kind() == StorageKind::Sftp {
        let storage = &cfg.storage;
        let text = |value: &Option<String>| cli_quote(value.as_deref().unwrap_or_default().trim());
        let folder = match storage.sftp_path.as_deref() {
            Some(path) if !path.trim().is_empty() => {
                format!(" --sftp-path {}", text(&storage.sftp_path))
            }
            _ => String::new(),
        };
        format!(
            "--sftp-host {} --sftp-port {} --sftp-user {}{folder} --sftp-host-key {}",
            text(&storage.sftp_host),
            storage.sftp_port_or_default(),
            text(&storage.sftp_username),
            text(&storage.sftp_host_key),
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
    let include_lzlab = chain_uses_lzlab || cfg.uses_lzlab();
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
        if let Some(dt) = cfg.lzlab.decode_threads {
            lzlab_flags.push_str(&format!(" --lzlab-decode-threads {dt}"));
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

#[derive(Debug, Clone, Serialize)]
pub struct KeyCheckEntry {
    pub key_name: String,
    pub purpose: String,
    pub source: SecretSource,
    pub verification_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoverySheetDatabase {
    pub database_name: String,
    pub engine: DatabaseEngine,
    pub source_id: Option<String>,
    pub backup_count: usize,
    pub latest_full_utc: Option<DateTime<Utc>>,
    pub recoverable_until_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_until_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub pg_physical_pitr: bool,
    pub worm_level: String,
    pub prepare_command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoverySheetDocument {
    pub generated_at_utc: DateTime<Utc>,
    pub tool_version: String,
    pub server_name: String,
    pub server_role: String,
    pub mode: String,
    pub timezone: String,
    pub network_profile: String,
    pub tailscale_target_ip: Option<String>,
    pub config_path_display: String,
    pub storage_backend_kind: String,
    pub storage_endpoint_summary: String,
    pub storage_subdir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_ca_cert_path: Option<String>,
    pub vendor_profile: String,
    pub retention_days: u32,
    pub worm_lock_days: u32,
    pub quota_gb: u64,
    pub encrypt_archives: bool,
    pub recovery_key_confirmed: bool,
    #[serde(default)]
    pub has_pg_physical_pitr: bool,
    pub lzlab_in_use: bool,
    pub lzlab_binary_path: Option<String>,
    pub lzlab_expected_sha256: Option<String>,
    pub alert_channels_summary: Vec<String>,
    pub key_checks: Vec<KeyCheckEntry>,
    pub databases: Vec<RecoverySheetDatabase>,
    /// Populated when an existing catalog failed to query database summaries so callers never
    /// silently mistake a corrupt/unreadable catalog for an empty backup history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_error: Option<String>,
    /// Why the saved secrets could not be read. The sheet would call every one of them missing.
    pub vault_error: Option<String>,
}

#[must_use]
pub fn default_recovery_sheet_filename(
    now_utc: DateTime<Utc>,
    format: RecoverySheetFormat,
) -> String {
    format!(
        "db2worm-recovery-sheet-{}.{}",
        now_utc.format("%Y%m%d-%H%MZ"),
        format.extension()
    )
}

fn vendor_profile_label(profile: NasVendorProfile) -> &'static str {
    match profile {
        NasVendorProfile::SynologyWriteOnce => "Synology WriteOnce (SMB WORM)",
        NasVendorProfile::UbiquitiUniFiEnas => "Ubiquiti UniFi ENAS",
        NasVendorProfile::UbiquitiUniFiUnas => "Ubiquiti UniFi UNAS",
        NasVendorProfile::TrueNas => "TrueNAS (ZFS / SMB WORM)",
        NasVendorProfile::S3ObjectLock => "S3 Object Lock (WORM)",
        NasVendorProfile::GenericSmb => "Generic SMB",
        NasVendorProfile::LocalUsbOffline => "Local / Offline USB",
        NasVendorProfile::Sftp => "SFTP (Beta, no deletion protection)",
    }
}

/// Generates a structured, zero-plaintext-secret Offline Disaster Recovery Sheet document.
#[must_use]
pub fn generate_recovery_sheet(
    cfg: &DaemonConfig,
    config_path: &Path,
    catalog: Option<&CatalogStore>,
    now_utc: DateTime<Utc>,
    locale: Locale,
) -> RecoverySheetDocument {
    generate_recovery_sheet_with_env(cfg, config_path, catalog, now_utc, locale, |k| {
        std::env::var(k).ok()
    })
}

/// Deterministic variant of [`generate_recovery_sheet`] accepting a custom environment lookup.
#[must_use]
pub fn generate_recovery_sheet_with_env<F>(
    cfg: &DaemonConfig,
    config_path: &Path,
    catalog: Option<&CatalogStore>,
    now_utc: DateTime<Utc>,
    locale: Locale,
    env_lookup: F,
) -> RecoverySheetDocument
where
    F: Fn(&str) -> Option<String>,
{
    let is_de = locale == Locale::De;
    let (vault, vault_error) = match SecretVault::load(&cfg.data_dir) {
        Ok(vault) => (vault, None),
        Err(err) => (
            SecretVault::default(),
            Some(crate::secrets::format_vault_access_hint(
                &cfg.data_dir,
                &err,
            )),
        ),
    };

    let resolve_entry = |key_name: &str, purpose: &str| -> KeyCheckEntry {
        // Reuse exact runtime env-case-fallback + vault resolution semantics (Single Source of Truth).
        let (source, secret) = vault.resolve_with_source(key_name, &env_lookup);
        KeyCheckEntry {
            key_name: key_name.to_string(),
            purpose: purpose.to_string(),
            source,
            verification_fingerprint: secret.as_ref().map(compute_key_check_fingerprint),
        }
    };

    let (storage_backend_kind, storage_endpoint_summary) =
        if let Some(ref p) = cfg.storage.local_path {
            ("Local".to_string(), p.display().to_string())
        } else if let Some(ep) = cfg
            .storage
            .s3_endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let region = cfg
                .storage
                .s3_region
                .as_deref()
                .filter(|r| !r.trim().is_empty())
                .unwrap_or("us-east-1");
            let bucket = cfg.storage.s3_bucket.as_deref().unwrap_or("-");
            let lock_mode = cfg
                .storage
                .s3_object_lock_mode
                .map_or("auto/none", |m| m.as_header_value());
            (
                "S3".to_string(),
                format!("{ep} · bucket={bucket} · region={region} · lock={lock_mode}"),
            )
        } else if cfg.storage.kind() == StorageKind::Sftp {
            (
                "SFTP".to_string(),
                format!(
                    "{} · host key={}",
                    cfg.storage.sftp_address(),
                    cfg.storage.sftp_host_key.as_deref().unwrap_or("-")
                ),
            )
        } else if let Some(unc) = cfg
            .storage
            .smb_unc
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let auth_state = if cfg
                .storage
                .smb_username
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
            {
                "configured"
            } else {
                "unset"
            };
            (
                "SMB".to_string(),
                format!(
                    "{unc} · auth={auth_state} · enc={}",
                    cfg.storage.smb_transport_encryption.as_str()
                ),
            )
        } else {
            ("Unconfigured".to_string(), "-".to_string())
        };

    // Collect key verification fingerprints (ZERO plaintext values!).
    let mut key_checks = Vec::new();
    let mut seen_keys = BTreeSet::new();
    if seen_keys.insert("DB2WORM_7Z_PASSWORD".to_string()) {
        key_checks.push(resolve_entry(
            "DB2WORM_7Z_PASSWORD",
            if is_de {
                "Archiv-Verschlüsselungsschlüssel (AES-256, 7-Zip und LZLab)"
            } else {
                "Archive encryption key (AES-256, 7-Zip and LZLab)"
            },
        ));
    }
    // Deduplicate by exact trimmed name (case-sensitive) so Linux jobs using distinct
    // `archive_key` vs `ARCHIVE_KEY` env vars both retain their own verification fingerprint.
    for job in &cfg.jobs {
        let env_name = job.compression.password_env.trim();
        if !env_name.is_empty() && seen_keys.insert(env_name.to_string()) {
            key_checks.push(resolve_entry(
                env_name,
                if is_de {
                    "Job-spezifischer Archiv-Schlüssel"
                } else {
                    "Job-specific archive encryption key"
                },
            ));
        }
    }
    for key in crate::secrets::previous_archive_password_keys(&vault) {
        if seen_keys.insert(key.clone()) {
            key_checks.push(resolve_entry(
                &key,
                if is_de {
                    "Früherer Archiv-Schlüssel für ältere Backups: `db2worm-restore prepare` als weitere `--archive-password-file` übergeben"
                } else {
                    "Earlier archive key for older backups: pass it to `db2worm-restore prepare` as another `--archive-password-file`"
                },
            ));
        }
    }
    if storage_backend_kind == "SMB" && seen_keys.insert("DB2WORM_SMB_PASSWORD".to_string()) {
        key_checks.push(resolve_entry(
            "DB2WORM_SMB_PASSWORD",
            if is_de {
                "SMB/NAS-Zugangspasswort"
            } else {
                "SMB/NAS storage credential"
            },
        ));
    } else if storage_backend_kind == "SFTP" {
        for (key, purpose_de, purpose_en) in [
            (
                SFTP_PASSWORD_KEY,
                "SFTP-Passwort (oder Passwort des privaten Schlüssels)",
                "SFTP password (or passphrase of the private key)",
            ),
            (
                SFTP_PRIVATE_KEY_KEY,
                "Privater Schlüssel für SFTP: als Datei an `--sftp-key-file` übergeben",
                "Private key for SFTP: pass it as a file with `--sftp-key-file`",
            ),
        ] {
            // One of the two is enough, so only name what is in use.
            let entry = resolve_entry(key, if is_de { purpose_de } else { purpose_en });
            if entry.verification_fingerprint.is_some() && seen_keys.insert(key.to_string()) {
                key_checks.push(entry);
            }
        }
    } else if storage_backend_kind == "S3" {
        // Match exact runtime defaults in `pipeline::open_configured_storage_with_s3_override`.
        let ak_env = cfg
            .storage
            .s3_access_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_ACCESS_KEY");
        let sk_env = cfg
            .storage
            .s3_secret_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_SECRET_KEY");
        if seen_keys.insert(ak_env.to_string()) {
            key_checks.push(resolve_entry(ak_env, "S3 Access Key ID"));
        }
        if seen_keys.insert(sk_env.to_string()) {
            key_checks.push(resolve_entry(sk_env, "S3 Secret Access Key"));
        }
    }

    // Collect redacted alert channel summaries (never leak webhook tokens or SMTP passwords).
    let mut alert_channels_summary = Vec::new();
    if let Some(ref smtp) = cfg.notify.smtp {
        alert_channels_summary.push(format!(
            "SMTP: {}:{} (recipients={})",
            smtp.host,
            smtp.port,
            smtp.to.len()
        ));
    }
    if let Some(ref tg) = cfg.notify.telegram {
        let env_name = if tg.bot_token_env.trim().is_empty() {
            DEFAULT_TELEGRAM_BOT_TOKEN_ENV
        } else {
            tg.bot_token_env.trim()
        };
        alert_channels_summary.push(format!(
            "Telegram: chat_id configured (token_env={env_name}, redacted)"
        ));
    }
    if !cfg.notify.webhook_urls.is_empty() {
        alert_channels_summary.push(format!(
            "Webhooks: {} endpoint(s) configured (URLs redacted)",
            cfg.notify.webhook_urls.len()
        ));
    }
    if cfg
        .notify
        .dead_man_switch_url
        .as_deref()
        .is_some_and(|u| !u.trim().is_empty())
    {
        alert_channels_summary.push("Dead-Man's-Switch: configured (URL redacted)".to_string());
    }

    // Build per-database recovery entries from catalog summaries + configured targets.
    let mut db_entries: BTreeMap<(String, String), RecoverySheetDatabase> = BTreeMap::new();
    let default_out_dir = |engine: DatabaseEngine| match engine {
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => "./restore-kit",
        DatabaseEngine::MsSql => r"C:\DB2WORM-Restore",
    };

    let mut catalog_error = None;
    if let Some(store) = catalog {
        match store.database_summaries() {
            Ok(summaries) => {
                for mut s in summaries {
                    s.worm_level = cfg.storage.shown_worm_level(s.worm_level);
                    let source_id = s
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|v| !v.is_empty())
                        .map(str::to_string);
                    let target_db = format!("{}_RestoreTest", s.database_name);
                    let prepare_command = build_restore_prepare_cli_command(
                        cfg,
                        &cfg.storage.subdir,
                        &s.database_name,
                        s.engine == DatabaseEngine::PostgreSql,
                        Some(source_id.as_deref().unwrap_or("")),
                        &target_db,
                        false,
                        None,
                        default_out_dir(s.engine),
                        cfg.uses_lzlab(),
                    );
                    let key = (
                        format!("{:?}", s.engine),
                        format!(
                            "{}::{}",
                            db_name_key(s.engine, &s.database_name),
                            source_id
                                .as_deref()
                                .map(|sid| source_id_key(s.engine, sid))
                                .unwrap_or_default()
                        ),
                    );
                    db_entries.insert(
                        key,
                        RecoverySheetDatabase {
                            database_name: s.database_name,
                            engine: s.engine,
                            source_id,
                            backup_count: s.backup_count,
                            latest_full_utc: s.latest_full_utc,
                            recoverable_until_utc: s.recoverable_until_utc,
                            worm_lock_until_utc: s.worm_lock_until_utc,
                            pg_physical_pitr: s.pg_physical_pitr,
                            worm_level: s.worm_level.label(locale).to_string(),
                            prepare_command,
                        },
                    );
                }
            }
            Err(err) => {
                catalog_error = Some(format!("Catalog database_summaries query failed: {err}"));
            }
        }
    }

    for db in cfg.databases.iter().filter(|d| d.enabled) {
        let eng_key = format!("{:?}", db.engine);
        let already_present = db_entries.values().any(|e| {
            e.engine == db.engine && db_names_match(db.engine, &e.database_name, &db.name)
        });
        if !already_present {
            let target_db = format!("{}_RestoreTest", db.name);
            let prepare_command = build_restore_prepare_cli_command(
                cfg,
                &cfg.storage.subdir,
                &db.name,
                db.engine == DatabaseEngine::PostgreSql,
                None,
                &target_db,
                false,
                None,
                default_out_dir(db.engine),
                cfg.uses_lzlab(),
            );
            db_entries.insert(
                (eng_key, db_name_key(db.engine, &db.name)),
                RecoverySheetDatabase {
                    database_name: db.name.clone(),
                    engine: db.engine,
                    source_id: None,
                    backup_count: 0,
                    latest_full_utc: None,
                    recoverable_until_utc: None,
                    worm_lock_until_utc: None,
                    pg_physical_pitr: db.engine == DatabaseEngine::PostgreSql
                        && db.pg_backup_mode == PostgreSqlBackupMode::PhysicalBaseAndWal,
                    worm_level: if is_de {
                        "Konfiguriert (noch kein Backup)"
                    } else {
                        "Configured (no backup yet)"
                    }
                    .to_string(),
                    prepare_command,
                },
            );
        }
    }

    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        let engine = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))
            .map_or(DatabaseEngine::MsSql, |c| c.engine);
        if job.selection_mode == DatabaseSelectionMode::Selected {
            for name in &job.selected_databases {
                let already_present = db_entries
                    .values()
                    .any(|e| e.engine == engine && db_names_match(engine, &e.database_name, name));
                if !already_present {
                    let target_db = format!("{name}_RestoreTest");
                    let prepare_command = build_restore_prepare_cli_command(
                        cfg,
                        &cfg.storage.subdir,
                        name,
                        engine == DatabaseEngine::PostgreSql,
                        None,
                        &target_db,
                        false,
                        None,
                        default_out_dir(engine),
                        cfg.uses_lzlab(),
                    );
                    db_entries.insert(
                        (format!("{engine:?}"), db_name_key(engine, name)),
                        RecoverySheetDatabase {
                            database_name: name.clone(),
                            engine,
                            source_id: None,
                            backup_count: 0,
                            latest_full_utc: None,
                            recoverable_until_utc: None,
                            worm_lock_until_utc: None,
                            pg_physical_pitr: engine == DatabaseEngine::PostgreSql
                                && job.options.pg_backup_mode
                                    == PostgreSqlBackupMode::PhysicalBaseAndWal,
                            worm_level: if is_de {
                                "Im Job geplant"
                            } else {
                                "Scheduled in job"
                            }
                            .to_string(),
                            prepare_command,
                        },
                    );
                }
            }
        }
    }

    let databases: Vec<RecoverySheetDatabase> = db_entries.into_values().collect();
    let has_pg_physical_pitr = databases.iter().any(|d| d.pg_physical_pitr)
        || cfg.jobs.iter().any(|j| {
            j.enabled && j.options.pg_backup_mode == PostgreSqlBackupMode::PhysicalBaseAndWal
        })
        || cfg.databases.iter().any(|d| {
            d.enabled
                && d.engine == DatabaseEngine::PostgreSql
                && d.pg_backup_mode == PostgreSqlBackupMode::PhysicalBaseAndWal
        });
    let s3_ca_cert_path = cfg
        .storage
        .s3_ca_cert_path
        .as_ref()
        .map(|p| p.display().to_string())
        .filter(|s| !s.trim().is_empty());

    RecoverySheetDocument {
        generated_at_utc: now_utc,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        server_name: cfg.server.server_name.clone(),
        server_role: cfg.server.role.as_str().to_string(),
        mode: match cfg.mode {
            OperatingMode::Test => "TEST",
            OperatingMode::Production => "PRODUCTION",
        }
        .to_string(),
        timezone: cfg.server.timezone.clone(),
        network_profile: match cfg.network_profile {
            NetworkProfile::TailscaleStrict => "tailscale_strict",
            NetworkProfile::OfflineLan => "offline_lan",
        }
        .to_string(),
        tailscale_target_ip: cfg
            .tailscale_target_ip
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        config_path_display: config_path.display().to_string(),
        storage_backend_kind,
        storage_endpoint_summary,
        storage_subdir: cfg.storage.subdir.clone(),
        s3_ca_cert_path,
        vendor_profile: vendor_profile_label(cfg.storage.vendor_profile).to_string(),
        retention_days: cfg.storage.retention_days,
        worm_lock_days: cfg.storage.worm_lock_days,
        quota_gb: cfg.storage.quota_gb,
        encrypt_archives: cfg.encrypt_archives,
        recovery_key_confirmed: cfg.recovery_key_confirmed,
        has_pg_physical_pitr,
        lzlab_in_use: cfg.uses_lzlab(),
        lzlab_binary_path: cfg
            .lzlab
            .binary_path
            .as_ref()
            .map(|p| p.display().to_string()),
        lzlab_expected_sha256: cfg.lzlab.expected_sha256.clone(),
        alert_channels_summary,
        key_checks,
        databases,
        catalog_error,
        vault_error,
    }
}

fn fmt_opt_ts(clock: &DisplayClock, ts: Option<DateTime<Utc>>) -> String {
    ts.map_or_else(|| "-".to_string(), |d| clock.minute(d))
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders the Offline Disaster Recovery Sheet as clean, self-contained Markdown.
#[must_use]
pub fn render_recovery_sheet_markdown(doc: &RecoverySheetDocument, locale: Locale) -> String {
    let clock = DisplayClock::for_zone(&doc.timezone, locale);
    let is_de = locale == Locale::De;
    let mut out = String::with_capacity(4096);

    let _ = writeln!(
        out,
        "# DB2WORM — {}",
        if is_de {
            "Offline Disaster-Recovery-Notfallblatt"
        } else {
            "Offline Disaster Recovery Sheet"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> **{}:** {}",
        if is_de {
            "SICHERHEITSHINWEIS"
        } else {
            "SECURITY NOTICE"
        },
        if is_de {
            "Dieses Notfallblatt enthält bewusst KEINE Klartext-Passwörter oder API-Tokens. Hinterlege die eigentlichen Geheimnisse separat im Passwort-Tresor / physischen Safe und prüfe sie im Notfall gegen die 12-stelligen Key-Check-Fingerprints unten."
        } else {
            "This recovery sheet intentionally contains ZERO plaintext passwords or API tokens. Store actual secrets separately in your password manager / physical safe and confirm them against the 12-hex key-check fingerprints below."
        }
    );
    let _ = writeln!(out);
    if let Some(ref cat_err) = doc.catalog_error {
        let _ = writeln!(
            out,
            "> **{}:** {} (`{}`)",
            if is_de {
                "WARNUNG — KATALOG UNVOLLSTÄNDIG"
            } else {
                "WARNING — CATALOG INCOMPLETE"
            },
            if is_de {
                "Die lokale Katalog-Datenbank konnte nicht gelesen werden; die unten stehende Inventarliste ist möglicherweise unvollständig."
            } else {
                "The local catalog database could not be read; the inventory below may be incomplete."
            },
            cat_err
        );
        let _ = writeln!(out);
    }

    let _ = writeln!(
        out,
        "## 1. {}",
        if is_de {
            "System- & Speicher-Koordinaten"
        } else {
            "System & WORM Storage Coordinates"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| {} | {} |",
        if is_de { "Feld" } else { "Field" },
        if is_de { "Wert" } else { "Value" }
    );
    let _ = writeln!(out, "| --- | --- |");
    let _ = writeln!(
        out,
        "| {} | `{}` |",
        if is_de { "Erstellt" } else { "Generated" },
        clock.second(doc.generated_at_utc)
    );
    let _ = writeln!(out, "| DB2WORM Version | `v{}` |", doc.tool_version);
    let _ = writeln!(
        out,
        "| Server | `{}` (Role: `{}`, Mode: `{}`, TZ: `{}`) |",
        doc.server_name, doc.server_role, doc.mode, doc.timezone
    );
    let _ = writeln!(
        out,
        "| {} | `{}`{} |",
        if is_de {
            "Netzwerkprofil"
        } else {
            "Network Profile"
        },
        doc.network_profile,
        doc.tailscale_target_ip
            .as_deref()
            .map_or_else(String::new, |ip| format!(" (Tailscale Target: `{ip}`)"))
    );
    let _ = writeln!(
        out,
        "| {} | `{}` — `{}` |",
        if is_de {
            "Speicherziel"
        } else {
            "Storage Backend"
        },
        doc.storage_backend_kind,
        doc.storage_endpoint_summary
    );
    let _ = writeln!(out, "| WORM Subdir | `{}` |", doc.storage_subdir);
    if let Some(ref ca) = doc.s3_ca_cert_path {
        let _ = writeln!(
            out,
            "| {} | `{}` |",
            if is_de {
                "S3 CA-Zertifikat (PEM)"
            } else {
                "S3 Custom CA Bundle (PEM)"
            },
            ca
        );
    }
    let _ = writeln!(
        out,
        "| {} | {} |",
        if is_de {
            "WORM-Profil"
        } else {
            "Vendor Profile"
        },
        doc.vendor_profile
    );
    let _ = writeln!(
        out,
        "| Retention / WORM Lock / Quota | `{}d` / `{}d` / `{} GiB` |",
        doc.retention_days, doc.worm_lock_days, doc.quota_gb
    );
    let _ = writeln!(
        out,
        "| {} | `{}` (Recovery Key Confirmed: `{}`) |",
        if is_de {
            "Archiv-Verschlüsselung"
        } else {
            "Archive Encryption"
        },
        doc.encrypt_archives,
        doc.recovery_key_confirmed
    );
    if doc.lzlab_in_use || doc.lzlab_binary_path.is_some() {
        let _ = writeln!(
            out,
            "| LZLab | in use=`{}`, bin=`{}`, sha256=`{}` |",
            doc.lzlab_in_use,
            doc.lzlab_binary_path.as_deref().unwrap_or("-"),
            doc.lzlab_expected_sha256.as_deref().unwrap_or("-")
        );
    }
    let _ = writeln!(
        out,
        "| {} | `{}` |",
        if is_de {
            "Konfigurationspfad"
        } else {
            "Config Path"
        },
        doc.config_path_display
    );
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "## 2. {}",
        if is_de {
            "Schlüssel-Prüfsummen (Kein Klartext)"
        } else {
            "Secret Key-Check Fingerprints (Zero Plaintext)"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{}",
        if is_de {
            "Berechnung: erste 12 Hex-Zeichen von `SHA-256(\"db2worm-key-check-v1:\" || SECRET)`."
        } else {
            "Formula: first 12 uppercase hex chars of `SHA-256(\"db2worm-key-check-v1:\" || SECRET)`."
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Key / Env Var | {} | {} | Key-Check Fingerprint |",
        if is_de { "Zweck" } else { "Purpose" },
        if is_de { "Quelle" } else { "Source" }
    );
    let _ = writeln!(out, "| --- | --- | --- | --- |");
    for entry in &doc.key_checks {
        let fp = entry
            .verification_fingerprint
            .as_deref()
            .unwrap_or("NOT SET");
        let _ = writeln!(
            out,
            "| `{}` | {} | `{}` | `{}` |",
            entry.key_name,
            entry.purpose,
            entry.source.as_str(),
            fp
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(
        out,
        "## 3. {}",
        if is_de {
            "Datenbanken & fertige Bare-Metal-Restore-Befehle"
        } else {
            "Databases & Copy-Ready Bare-Metal Restore Commands"
        }
    );
    let _ = writeln!(out);
    if doc.databases.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            if is_de {
                "_Noch keine Datenbanken im Katalog oder in der Konfiguration hinterlegt. Nutze im Notfall `db2worm-restore ... scan` auf dem WORM-Ordner._"
            } else {
                "_No databases recorded in catalog or config yet. In an emergency, run `db2worm-restore ... scan` against the WORM folder._"
            }
        );
        let _ = writeln!(out);
    } else {
        let _ = writeln!(
            out,
            "| {} | Engine | Backups | {} | {} | WORM | {} |",
            if is_de { "Datenbank" } else { "Database" },
            if is_de { "Letztes FULL" } else { "Latest FULL" },
            if is_de {
                "Wiederherstellbar bis"
            } else {
                "Recoverable Until"
            },
            if is_de {
                "WORM-Sperre bis"
            } else {
                "WORM Lock Until"
            }
        );
        let _ = writeln!(out, "| --- | --- | ---: | --- | --- | --- | --- |");
        for db in &doc.databases {
            let engine_label = if db.pg_physical_pitr {
                format!("{:?} (Physical PITR)", db.engine)
            } else {
                format!("{:?}", db.engine)
            };
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | {} | {} | {} | {} |",
                db.database_name,
                engine_label,
                db.backup_count,
                fmt_opt_ts(&clock, db.latest_full_utc),
                fmt_opt_ts(&clock, db.recoverable_until_utc),
                db.worm_level,
                fmt_opt_ts(&clock, db.worm_lock_until_utc)
            );
        }
        let _ = writeln!(out);
        for db in &doc.databases {
            let _ = writeln!(out, "### `{}` ({:?})", db.database_name, db.engine);
            let _ = writeln!(out, "```sh");
            let _ = writeln!(out, "{}", db.prepare_command);
            let _ = writeln!(out, "```");
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(
        out,
        "## 4. {}",
        if is_de {
            "Bare-Metal-Notfall-Checkliste (Ohne Server A)"
        } else {
            "Bare-Metal Emergency Checklist (Zero Server A Dependency)"
        }
    );
    let _ = writeln!(out);
    if is_de {
        let _ = writeln!(
            out,
            "1. **Neue Maschine absichern:** Sauberes Ziel-OS + SQL Server / PostgreSQL + `7z` (und falls genutzt signiertes `lzlab`) + `db2worm-restore` bereitstellen."
        );
        let _ = writeln!(
            out,
            "2. **WORM-Zugang herstellen:** Tailscale / isoliertes LAN verbinden und ausschließlich die Speicher-Zugangsdaten aus dem Offline-Tresor als Umgebungsvariablen setzen (`DB2WORM_SMB_PASSWORD` oder S3-Keys + `DB2WORM_7Z_PASSWORD`)."
        );
        let _ = writeln!(
            out,
            "3. **Kette direkt vom WORM-Speicher rekonstruieren:** Oben stehenden `db2worm-restore ... prepare`-Befehl ausführen (liest `.manifest.json` direkt vom WORM-Speicher, prüft SHA-256, entpackt & generiert fertiges `restore.sql` / `restore.sh`)."
        );
        let _ = writeln!(
            out,
            "4. **Verifizierung vor Produktiv-Umschaltung:** Zuerst in `*_RestoreTest` einspielen, `DBCC CHECKDB (DATA_PURITY)` bzw. PostgreSQL-Konsistenz prüfen und danach kontrolliert mit `--allow-overwrite` auf den Zielnamen wiederherstellen."
        );
        let _ = writeln!(
            out,
            "5. **Nachkontrolle:** Nach erfolgreichem Go-Live neuen `db2wormd` einrichten, Katalog per `Reconstruct` neu aufbauen und WORM-Probe ausführen."
        );
        if let Some(ref ca) = doc.s3_ca_cert_path {
            let _ = writeln!(
                out,
                "6. **Eigenes S3-CA-Zertifikat (PEM):** Kopiere das PEM-Zertifikatsbündel (`{ca}`) auf das neue Zielsystem und übergebe `--s3-ca-cert <pfad>` (oder `DB2WORM_S3_CA_CERT`) an `db2worm-restore`."
            );
        }
        if doc.has_pg_physical_pitr {
            let _ = writeln!(
                out,
                "- **PostgreSQL Physisches PITR (`pg_basebackup` + WAL):** `db2worm-restore ... prepare --engine postgres --database <cluster> [--stop-at <UTC>] --output-dir ./restore-kit` erstellt `basebackup/`, `wal_archive/`, `recovery.signal`, `postgresql.auto.conf.pitr` sowie `restore-pitr.sh` / `restore-pitr.ps1` (inkl. kanonischer absoluter Pfade und aller `<oid>.tar`-Tablespaces). Stoppe PostgreSQL, setze `PGDATA` (unter Windows `$env:PGDATA`) auf einen **noch nicht existierenden** Zielpfad (das Skript legt ihn selbst an und lehnt vorhandene Ordner ab), führe das erzeugte `restore-pitr`-Skript aus und richte nach dem Go-Live `archive_command` (`db2wormd archive-wal`) wieder ein."
            );
        }
    } else {
        let _ = writeln!(
            out,
            "1. **Provision clean target host:** Install target OS, SQL Server / PostgreSQL, `7z` (plus pinned `lzlab` if used), and the standalone `db2worm-restore` binary."
        );
        let _ = writeln!(
            out,
            "2. **Connect WORM storage:** Join Tailscale / isolated LAN and export credentials from your offline password vault (`DB2WORM_SMB_PASSWORD` or S3 keys + `DB2WORM_7Z_PASSWORD`)."
        );
        let _ = writeln!(
            out,
            "3. **Reconstruct directly from WORM manifests:** Run the `db2worm-restore ... prepare` command above (no SQLite catalog required; verifies SHA-256, decrypts, and writes `restore.sql` / `restore.sh`)."
        );
        let _ = writeln!(
            out,
            "4. **Verify before cutover:** Restore into `*_RestoreTest` first, run `DBCC CHECKDB (DATA_PURITY)` or PostgreSQL integrity checks, then re-run with `--allow-overwrite` for production cutover."
        );
        let _ = writeln!(
            out,
            "5. **Post-recovery hardening:** Re-deploy `db2wormd`, rebuild the local catalog via NAS reconstruct, and run a WORM probe."
        );
        if let Some(ref ca) = doc.s3_ca_cert_path {
            let _ = writeln!(
                out,
                "6. **Custom S3 CA Bundle (PEM):** Copy your private/corporate PEM CA bundle (`{ca}`) onto the replacement host and pass `--s3-ca-cert <path>` (or `DB2WORM_S3_CA_CERT`) to `db2worm-restore`."
            );
        }
        if doc.has_pg_physical_pitr {
            let _ = writeln!(
                out,
                "- **PostgreSQL Physical PITR (`pg_basebackup` + WAL):** `db2worm-restore ... prepare --engine postgres --database <cluster> [--stop-at <UTC>] --output-dir ./restore-kit` stages `basebackup/`, `wal_archive/`, `recovery.signal`, `postgresql.auto.conf.pitr`, and `restore-pitr.sh` / `restore-pitr.ps1` (with canonical absolute paths and all discovered `<oid>.tar` tablespaces). Stop PostgreSQL, explicitly set `PGDATA` (`$env:PGDATA` on Windows) to a **nonexistent** target directory path (let the script create it — existing directories are rejected), execute the generated `restore-pitr` script, and re-enable `archive_command` (`db2wormd archive-wal`) after cutover."
            );
        }
    }
    let _ = writeln!(out);

    if !doc.alert_channels_summary.is_empty() {
        let _ = writeln!(
            out,
            "## 5. {}",
            if is_de {
                "Alarmierungskanäle (redigiert)"
            } else {
                "Configured Alert Channels (Redacted)"
            }
        );
        let _ = writeln!(out);
        for line in &doc.alert_channels_summary {
            let _ = writeln!(out, "- {line}");
        }
    }

    out
}

/// Renders the Offline Disaster Recovery Sheet as a standalone, CSP-friendly, printable HTML5
/// document (zero inline JavaScript, WCAG AA contrast, print-ready `@media print` stylesheet).
#[must_use]
pub fn render_recovery_sheet_html(doc: &RecoverySheetDocument, locale: Locale) -> String {
    let clock = DisplayClock::for_zone(&doc.timezone, locale);
    let is_de = locale == Locale::De;
    let lang = locale.code();
    let title = if is_de {
        "DB2WORM — Offline Disaster-Recovery-Notfallblatt"
    } else {
        "DB2WORM — Offline Disaster Recovery Sheet"
    };
    let mut out = String::with_capacity(8192);
    let _ = write!(
        out,
        r#"<!doctype html>
<html lang="{lang}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="color-scheme" content="light dark" />
<title>{title}</title>
<style>
:root {{
  --bg: #ffffff;
  --surface: #f8fafc;
  --text: #0f172a;
  --muted: #475569;
  --border: #cbd5e1;
  --accent: #0f766e;
  --warn-bg: #fffbeb;
  --warn-border: #d97706;
  --warn-text: #92400e;
  --code-bg: #f1f5f9;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #0f172a;
    --surface: #1e293b;
    --text: #f1f5f9;
    --muted: #cbd5e1;
    --border: #475569;
    --accent: #2dd4bf;
    --warn-bg: #451a03;
    --warn-border: #f59e0b;
    --warn-text: #fde68a;
    --code-bg: #020617;
  }}
}}
* {{ box-sizing: border-box; }}
body {{
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  margin: 0 auto;
  max-width: 960px;
  padding: 24px 20px 48px;
  line-height: 1.5;
}}
header {{ border-bottom: 2px solid var(--accent); padding-bottom: 12px; margin-bottom: 18px; }}
h1 {{ margin: 0 0 4px; font-size: 1.5rem; }}
h2 {{ margin: 24px 0 10px; font-size: 1.15rem; color: var(--accent); break-after: avoid; }}
h3 {{ margin: 14px 0 6px; font-size: 0.98rem; }}
.meta {{ color: var(--muted); font-size: 0.88rem; }}
.notice {{
  background: var(--warn-bg);
  color: var(--warn-text);
  border: 1.5px solid var(--warn-border);
  border-radius: 8px;
  padding: 12px 14px;
  margin-bottom: 18px;
  font-size: 0.9rem;
}}
.table-wrap {{ overflow-x: auto; }}
table {{ width: 100%; border-collapse: collapse; margin: 8px 0 14px; font-size: 0.88rem; }}
caption {{ text-align: left; font-weight: 600; margin-bottom: 6px; color: var(--muted); }}
th, td {{ border: 1px solid var(--border); padding: 7px 10px; text-align: left; vertical-align: top; }}
th {{ background: var(--surface); font-weight: 700; }}
code {{ font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 0.84rem; }}
pre {{
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 10px 12px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
  font-size: 0.82rem;
  break-inside: avoid;
}}
ol {{ padding-left: 20px; }}
li {{ margin-bottom: 6px; }}
@media print {{
  :root {{ --bg: #ffffff; --surface: #f8fafc; --text: #000000; --muted: #334155; --border: #94a3b8; --accent: #0f766e; --code-bg: #f8fafc; }}
  body {{ max-width: none; padding: 0; font-size: 10.5pt; }}
  section {{ break-inside: avoid; }}
}}
@media (forced-colors: active) {{
  .notice, pre, th, td {{ border: 1px solid CanvasText; }}
}}
</style>
</head>
<body>
<header>
  <h1>{title}</h1>
  <div class="meta">{} · v{} · {} ({} / {})</div>
</header>
<div class="notice" role="note">
  <strong>{}</strong> {}
</div>
"#,
        html_escape(&clock.second(doc.generated_at_utc)),
        html_escape(&doc.tool_version),
        html_escape(&doc.server_name),
        html_escape(&doc.server_role),
        html_escape(&doc.mode),
        if is_de {
            "SICHERHEITSHINWEIS:"
        } else {
            "SECURITY NOTICE:"
        },
        if is_de {
            "Dieses Notfallblatt enthält bewusst KEINE Klartext-Passwörter oder API-Tokens. Vergleiche Schlüssel aus deinem Offline-Tresor im Notfall gegen die 12-stelligen Key-Check-Fingerprints."
        } else {
            "This sheet intentionally contains ZERO plaintext passwords or API tokens. Verify secrets from your offline vault against the 12-hex key-check fingerprints below."
        }
    );
    if let Some(ref cat_err) = doc.catalog_error {
        let _ = writeln!(
            out,
            "<div class=\"notice\" role=\"alert\"><strong>{}</strong> {} <code>{}</code></div>",
            if is_de {
                "WARNUNG — KATALOG UNVOLLSTÄNDIG:"
            } else {
                "WARNING — CATALOG INCOMPLETE:"
            },
            if is_de {
                "Die lokale Katalog-Datenbank konnte nicht gelesen werden; die Inventarliste ist möglicherweise unvollständig."
            } else {
                "The local catalog database could not be read; the inventory below may be incomplete."
            },
            html_escape(cat_err)
        );
    }

    let _ = write!(
        out,
        r#"<section>
<h2>1. {}</h2>
<div class="table-wrap" tabindex="0" role="region" aria-label="{}">
<table>
<caption>{}</caption>
<thead><tr><th scope="col">{}</th><th scope="col">{}</th></tr></thead>
<tbody>
<tr><th scope="row">Server</th><td><code>{}</code> ({} · {} · TZ: {})</td></tr>
<tr><th scope="row">{}</th><td><code>{}</code>{}</td></tr>
<tr><th scope="row">{}</th><td><code>{}</code> — <code>{}</code></td></tr>
<tr><th scope="row">WORM Subdir</th><td><code>{}</code></td></tr>
{}<tr><th scope="row">{}</th><td>{}</td></tr>
<tr><th scope="row">Retention / WORM Lock / Quota</th><td><code>{}d</code> / <code>{}d</code> / <code>{} GiB</code></td></tr>
<tr><th scope="row">{}</th><td><code>{}</code> (Recovery Key Confirmed: <code>{}</code>)</td></tr>
{}<tr><th scope="row">{}</th><td><code>{}</code></td></tr>
</tbody>
</table>
</div>
</section>
"#,
        if is_de {
            "System- &amp; Speicher-Koordinaten"
        } else {
            "System &amp; WORM Storage Coordinates"
        },
        if is_de {
            "System- und Speicher-Koordinaten"
        } else {
            "System and WORM Storage Coordinates"
        },
        if is_de {
            "Konfigurationsübersicht"
        } else {
            "Configuration Overview"
        },
        if is_de { "Feld" } else { "Field" },
        if is_de { "Wert" } else { "Value" },
        html_escape(&doc.server_name),
        html_escape(&doc.server_role),
        html_escape(&doc.mode),
        html_escape(&doc.timezone),
        if is_de {
            "Netzwerkprofil"
        } else {
            "Network Profile"
        },
        html_escape(&doc.network_profile),
        doc.tailscale_target_ip
            .as_deref()
            .map_or_else(String::new, |ip| format!(
                " · Tailscale Target: <code>{}</code>",
                html_escape(ip)
            )),
        if is_de {
            "Speicherziel"
        } else {
            "Storage Backend"
        },
        html_escape(&doc.storage_backend_kind),
        html_escape(&doc.storage_endpoint_summary),
        html_escape(&doc.storage_subdir),
        doc.s3_ca_cert_path
            .as_deref()
            .map_or_else(String::new, |ca| {
                format!(
                    "<tr><th scope=\"row\">{}</th><td><code>{}</code></td></tr>\n",
                    if is_de {
                        "S3 CA-Zertifikat (PEM)"
                    } else {
                        "S3 Custom CA Bundle (PEM)"
                    },
                    html_escape(ca)
                )
            }),
        if is_de {
            "WORM-Profil"
        } else {
            "Vendor Profile"
        },
        html_escape(&doc.vendor_profile),
        doc.retention_days,
        doc.worm_lock_days,
        doc.quota_gb,
        if is_de {
            "Archiv-Verschlüsselung"
        } else {
            "Archive Encryption"
        },
        doc.encrypt_archives,
        doc.recovery_key_confirmed,
        if doc.lzlab_in_use || doc.lzlab_binary_path.is_some() {
            format!(
                "<tr><th scope=\"row\">LZLab</th><td>in use=<code>{}</code>, bin=<code>{}</code>, sha256=<code>{}</code></td></tr>\n",
                doc.lzlab_in_use,
                html_escape(doc.lzlab_binary_path.as_deref().unwrap_or("-")),
                html_escape(doc.lzlab_expected_sha256.as_deref().unwrap_or("-")),
            )
        } else {
            String::new()
        },
        if is_de {
            "Konfigurationspfad"
        } else {
            "Config Path"
        },
        html_escape(&doc.config_path_display),
    );

    let _ = write!(
        out,
        r#"<section>
<h2>2. {}</h2>
<div class="table-wrap" tabindex="0" role="region" aria-label="{}">
<table>
<caption>{}</caption>
<thead><tr><th scope="col">Key / Env Var</th><th scope="col">{}</th><th scope="col">{}</th><th scope="col">Key-Check Fingerprint</th></tr></thead>
<tbody>
"#,
        if is_de {
            "Schlüssel-Prüfsummen (Kein Klartext)"
        } else {
            "Secret Key-Check Fingerprints (Zero Plaintext)"
        },
        if is_de {
            "Schlüssel-Prüfsummen"
        } else {
            "Secret Key-Check Fingerprints"
        },
        if is_de {
            "Erste 12 Hex-Zeichen von SHA-256(\"db2worm-key-check-v1:\" || SECRET)"
        } else {
            "First 12 uppercase hex chars of SHA-256(\"db2worm-key-check-v1:\" || SECRET)"
        },
        if is_de { "Zweck" } else { "Purpose" },
        if is_de { "Quelle" } else { "Source" },
    );
    for entry in &doc.key_checks {
        let fp = entry
            .verification_fingerprint
            .as_deref()
            .unwrap_or("NOT SET");
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td></tr>",
            html_escape(&entry.key_name),
            html_escape(&entry.purpose),
            html_escape(entry.source.as_str()),
            html_escape(fp),
        );
    }
    let _ = writeln!(out, "</tbody></table></div></section>");

    let _ = write!(
        out,
        "<section><h2>3. {}</h2>",
        if is_de {
            "Datenbanken &amp; fertige Bare-Metal-Restore-Befehle"
        } else {
            "Databases &amp; Copy-Ready Bare-Metal Restore Commands"
        }
    );
    if doc.databases.is_empty() {
        let _ = writeln!(
            out,
            "<p>{}</p>",
            if is_de {
                "Noch keine Datenbanken im Katalog oder in der Konfiguration hinterlegt. Nutze im Notfall <code>db2worm-restore ... scan</code> auf dem WORM-Ordner."
            } else {
                "No databases recorded in catalog or config yet. In an emergency, run <code>db2worm-restore ... scan</code> against the WORM folder."
            }
        );
    } else {
        let _ = write!(
            out,
            r#"<div class="table-wrap" tabindex="0" role="region" aria-label="{}"><table>
<caption>{}</caption>
<thead><tr><th scope="col">{}</th><th scope="col">Engine</th><th scope="col">Backups</th><th scope="col">{}</th><th scope="col">{}</th><th scope="col">WORM</th><th scope="col">{}</th></tr></thead>
<tbody>"#,
            if is_de {
                "Datenbank-Übersicht"
            } else {
                "Database Summary"
            },
            if is_de {
                "Katalogisierte und geplante Datenbanken"
            } else {
                "Cataloged and Scheduled Databases"
            },
            if is_de { "Datenbank" } else { "Database" },
            if is_de { "Letztes FULL" } else { "Latest FULL" },
            if is_de {
                "Wiederherstellbar bis"
            } else {
                "Recoverable Until"
            },
            if is_de {
                "WORM-Sperre bis"
            } else {
                "WORM Lock Until"
            },
        );
        for db in &doc.databases {
            let engine_label = if db.pg_physical_pitr {
                format!("{:?} (Physical PITR)", db.engine)
            } else {
                format!("{:?}", db.engine)
            };
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&db.database_name),
                html_escape(&engine_label),
                db.backup_count,
                html_escape(&fmt_opt_ts(&clock, db.latest_full_utc)),
                html_escape(&fmt_opt_ts(&clock, db.recoverable_until_utc)),
                html_escape(&db.worm_level),
                html_escape(&fmt_opt_ts(&clock, db.worm_lock_until_utc)),
            );
        }
        let _ = writeln!(out, "</tbody></table></div>");
        for db in &doc.databases {
            let _ = writeln!(
                out,
                "<h3><code>{}</code> ({:?})</h3><pre>{}</pre>",
                html_escape(&db.database_name),
                db.engine,
                html_escape(&db.prepare_command),
            );
        }
    }
    let _ = writeln!(out, "</section>");

    let _ = write!(
        out,
        "<section><h2>4. {}</h2><ol>",
        if is_de {
            "Bare-Metal-Notfall-Checkliste (Ohne Server A)"
        } else {
            "Bare-Metal Emergency Checklist (Zero Server A Dependency)"
        }
    );
    let steps: &[&str] = if is_de {
        &[
            "Sauberes Ziel-OS, SQL Server / PostgreSQL, 7-Zip (und falls genutzt signiertes LZLab) sowie <code>db2worm-restore</code> bereitstellen.",
            "Tailscale / isoliertes LAN verbinden und Speicher- &amp; Archiv-Passwörter aus dem Offline-Tresor als Umgebungsvariablen exportieren (gegen obige Key-Check-Fingerprints prüfen).",
            "Obigen <code>db2worm-restore ... prepare</code>-Befehl ausführen (liest <code>.manifest.json</code> direkt vom WORM-Speicher, verifiziert SHA-256 und erzeugt <code>restore.sql</code> / <code>restore.sh</code>).",
            "Zuerst in <code>*_RestoreTest</code> wiederherstellen, <code>DBCC CHECKDB (DATA_PURITY)</code> bzw. PostgreSQL-Konsistenz prüfen und danach kontrolliert mit <code>--allow-overwrite</code> umschalten.",
            "Nach Go-Live <code>db2wormd</code> neu anbinden, Katalog vom WORM-Speicher rekonstruieren und WORM-Probe ausführen.",
        ]
    } else {
        &[
            "Provision clean target OS, SQL Server / PostgreSQL, 7-Zip (plus pinned LZLab if used), and the standalone <code>db2worm-restore</code> binary.",
            "Join Tailscale / isolated LAN and export storage &amp; archive credentials from your offline password vault (confirm against the key-check fingerprints above).",
            "Run the <code>db2worm-restore ... prepare</code> command above (reads <code>.manifest.json</code> directly from WORM storage, verifies SHA-256, and writes <code>restore.sql</code> / <code>restore.sh</code>).",
            "Restore into <code>*_RestoreTest</code> first, run <code>DBCC CHECKDB (DATA_PURITY)</code> or PostgreSQL checks, then re-run with <code>--allow-overwrite</code> for cutover.",
            "After cutover, deploy <code>db2wormd</code>, reconstruct the catalog from WORM manifests, and run a WORM probe.",
        ]
    };
    for step in steps {
        let _ = writeln!(out, "<li>{step}</li>");
    }
    if let Some(ref ca) = doc.s3_ca_cert_path {
        let _ = writeln!(
            out,
            "<li>{} <code>{}</code> {}</li>",
            if is_de {
                "Eigenes S3-CA-Zertifikat (PEM):"
            } else {
                "Custom S3 CA Bundle (PEM):"
            },
            html_escape(ca),
            if is_de {
                "auf das Zielsystem kopieren und per <code>--s3-ca-cert</code> (oder <code>DB2WORM_S3_CA_CERT</code>) an <code>db2worm-restore</code> übergeben."
            } else {
                "— copy onto the replacement host and pass via <code>--s3-ca-cert</code> (or <code>DB2WORM_S3_CA_CERT</code>) to <code>db2worm-restore</code>."
            }
        );
    }
    let _ = writeln!(out, "</ol>");
    if doc.has_pg_physical_pitr {
        let _ = writeln!(
            out,
            "<div class=\"notice\" role=\"note\"><strong>{}</strong> {}</div>",
            if is_de {
                "PostgreSQL Physisches PITR (pg_basebackup + WAL):"
            } else {
                "PostgreSQL Physical PITR (pg_basebackup + WAL):"
            },
            if is_de {
                "Führe <code>db2worm-restore ... prepare --engine postgres --database &lt;cluster&gt; [--stop-at &lt;UTC&gt;] --output-dir ./restore-kit</code> aus, prüfe das erzeugte <code>restore-pitr.sh</code> / <code>restore-pitr.ps1</code> (inkl. <code>basebackup/</code>, <code>wal_archive/</code>, kanonischer Pfade und aller <code>&lt;oid&gt;.tar</code>-Tablespaces), setze <code>PGDATA</code> (unter Windows <code>$env:PGDATA</code>) explizit auf einen <strong>noch nicht existierenden</strong> Zielpfad (das Skript legt ihn selbst an und lehnt bestehende Ordner ab), führe das Skript aus und aktiviere nach dem Go-Live <code>archive_command</code> (<code>db2wormd archive-wal</code>) wieder."
            } else {
                "Run <code>db2worm-restore ... prepare --engine postgres --database &lt;cluster&gt; [--stop-at &lt;UTC&gt;] --output-dir ./restore-kit</code>, inspect the generated <code>restore-pitr.sh</code> / <code>restore-pitr.ps1</code> (containing <code>basebackup/</code>, <code>wal_archive/</code>, canonical absolute paths, and all <code>&lt;oid&gt;.tar</code> tablespaces), explicitly set <code>PGDATA</code> (<code>$env:PGDATA</code> on Windows) to a <strong>nonexistent</strong> target path (let the script create it — existing directories are rejected), run the script, and re-enable <code>archive_command</code> (<code>db2wormd archive-wal</code>) after cutover."
            }
        );
    }
    let _ = writeln!(out, "</section>");

    if !doc.alert_channels_summary.is_empty() {
        let _ = write!(
            out,
            "<section><h2>5. {}</h2><ul>",
            if is_de {
                "Alarmierungskanäle (redigiert)"
            } else {
                "Configured Alert Channels (Redacted)"
            }
        );
        for line in &doc.alert_channels_summary {
            let _ = writeln!(out, "<li>{}</li>", html_escape(line));
        }
        let _ = writeln!(out, "</ul></section>");
    }

    let _ = writeln!(out, "</body></html>");
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;

    use chrono::TimeZone;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, GIB, MANIFEST_SCHEMA_VERSION, WormProtectionLevel,
    };
    use db2worm_notify::{SmtpConfig, SmtpTlsMode, TelegramConfig};
    use db2worm_storage::S3ObjectLockMode;

    use super::*;
    use crate::config::DatabaseTargetConfig;
    use crate::jobs::{BackupJobConfig, DbmsConnectionConfig};
    use crate::secrets::{replace_archive_password, save_secret};

    #[test]
    fn key_check_fingerprint_is_deterministic_12_hex_and_never_plaintext() {
        let val = SecretString::new("UltraSecretArchivePass#2026!".to_string());
        let fp1 = compute_key_check_fingerprint(&val);
        let fp2 = compute_key_check_fingerprint(&val);
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 12);
        assert!(
            fp1.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        );
        assert!(!fp1.contains("Ultra"));

        let other = SecretString::new("DifferentPass#2026!".to_string());
        assert_ne!(fp1, compute_key_check_fingerprint(&other));

        assert_eq!(
            RecoverySheetFormat::parse_or_default("HTML"),
            RecoverySheetFormat::Html
        );
        assert_eq!(
            RecoverySheetFormat::parse_or_default("md"),
            RecoverySheetFormat::Markdown
        );
        assert_eq!(RecoverySheetFormat::Html.as_str(), "html");
        assert_eq!(RecoverySheetFormat::Markdown.as_str(), "markdown");
        let now = Utc.with_ymd_and_hms(2026, 12, 21, 8, 30, 0).unwrap();
        assert_eq!(
            default_recovery_sheet_filename(now, RecoverySheetFormat::Html),
            "db2worm-recovery-sheet-20261221-0830Z.html"
        );
        assert_eq!(
            default_recovery_sheet_filename(now, RecoverySheetFormat::Markdown),
            "db2worm-recovery-sheet-20261221-0830Z.md"
        );
    }

    #[test]
    fn recovery_sheet_redacts_secrets_escapes_html_and_covers_all_storage_modes() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        save_secret(&data_dir, "DB2WORM_SMB_PASSWORD", "SmbVaultSecret999!").unwrap();
        for password in ["ReplacedArchivePass#2025!", "CurrentArchivePass#2026!"] {
            replace_archive_password(&data_dir, "DB2WORM_ROTATED_KEY", password).unwrap();
        }

        let store = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let now = Utc.with_ymd_and_hms(2026, 12, 21, 9, 0, 0).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "erp_<script>alert(1)</script>".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now - chrono::Duration::hours(1),
            created_at_epoch: (now - chrono::Duration::hours(1)).timestamp(),
            archive_file_name: "erp.7z".to_string(),
            archive_size_bytes: GIB,
            archive_sha256: "b".repeat(64),
            original_file_name: "erp.bak".to_string(),
            original_size_bytes: 2 * GIB,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 50 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.21".to_string(),
            source_id: Some("mssql:sql01:1433:-:erp".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        store
            .record_backup("nas", "DB2WORM/erp/FULL/erp.7z", &manifest)
            .unwrap();
        // Also store a legacy (source_id = None) manifest for the exact same DB so the recovery
        // sheet must explicitly emit `--source-id ''` to disambiguate the legacy timeline.
        let mut legacy_manifest = manifest.clone();
        legacy_manifest.backup_id = BackupId::new();
        legacy_manifest.source_id = None;
        legacy_manifest.archive_file_name = "erp_legacy.7z".to_string();
        store
            .record_backup("nas", "DB2WORM/erp/FULL/erp_legacy.7z", &legacy_manifest)
            .unwrap();

        let mut cfg = DaemonConfig {
            data_dir,
            mode: OperatingMode::Production,
            recovery_key_confirmed: true,
            ..Default::default()
        };
        cfg.server.server_name = "Prod-<SQL>&01".to_string();
        cfg.storage.smb_unc = Some(r"\\100.64.0.10\worm".to_string());
        cfg.storage.smb_username = Some("db2worm".to_string());
        cfg.lzlab.binary_path = Some(PathBuf::from("/usr/local/bin/lzlab"));
        cfg.lzlab.expected_sha256 = Some("c".repeat(64));
        cfg.notify.webhook_urls = vec!["https://hooks.example.com/secret-token-xyz".to_string()];
        cfg.notify.dead_man_switch_url = Some("https://hc-ping.com/secret-uuid-123".to_string());
        cfg.notify.smtp = Some(SmtpConfig {
            host: "mail.example.com".to_string(),
            port: 587,
            username: "alerts@example.com".to_string(),
            password: Some(SecretString::new("SmtpSecretShouldNeverLeak".to_string())),
            from: "alerts@example.com".to_string(),
            to: vec!["dba@example.com".to_string()],
            tls_mode: SmtpTlsMode::StartTls,
        });
        cfg.notify.telegram = Some(TelegramConfig {
            bot_token_env: String::new(),
            bot_token: None,
            chat_id: "-100999888".to_string(),
            api_base_url: None,
        });
        // Two case-distinct PostgreSQL databases (`Sales` and `sales`) must BOTH be preserved!
        for pg_name in ["Sales", "sales"] {
            cfg.databases.push(DatabaseTargetConfig {
                name: pg_name.to_string(),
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
                pg_backup_mode: Default::default(),
                sql_compress: false,
                enabled: true,
            });
        }
        cfg.connections.push(DbmsConnectionConfig {
            id: "pg1".to_string(),
            name: "PG Local".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("postgres".to_string()),
            password_env: None,
            windows_auth: false,
            encrypt_connection: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        let mut job = BackupJobConfig {
            id: "j1".to_string(),
            connection_id: "pg1".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["analytics".to_string()],
            ..Default::default()
        };
        job.compression.password_env = "db2worm_job_key".to_string();
        cfg.jobs.push(job);
        let mut missing_job = BackupJobConfig {
            id: "j2".to_string(),
            connection_id: "pg1".to_string(),
            ..Default::default()
        };
        missing_job.compression.password_env = "DB2WORM_MISSING_KEY".to_string();
        cfg.jobs.push(missing_job);
        // Case-distinct lowercase variant of default key MUST NOT be dropped by deduplication!
        let mut lower_default_job = BackupJobConfig {
            id: "j3".to_string(),
            connection_id: "pg1".to_string(),
            ..Default::default()
        };
        lower_default_job.compression.password_env = "db2worm_7z_password".to_string();
        cfg.jobs.push(lower_default_job);

        // Preserve leading/trailing whitespace in env secret bytes (exact parity with backup runtime)
        // AND verify lowercase configured secret name matches uppercase env var fallback while
        // distinct lowercase env var values stay separate from uppercase ones.
        let env_secret = "  Env7zMasterSecret#2026!  ";
        let lower_env_secret = "Lower7zJobSecret#2026!";
        let job_env_secret = "MixedCaseJobSecret!2026";
        let expected_fp = compute_key_check_fingerprint(&SecretString::new(env_secret.to_string()));
        let expected_lower_fp =
            compute_key_check_fingerprint(&SecretString::new(lower_env_secret.to_string()));
        let expected_job_fp =
            compute_key_check_fingerprint(&SecretString::new(job_env_secret.to_string()));
        let doc = generate_recovery_sheet_with_env(
            &cfg,
            Path::new("/etc/db2worm/db2worm.toml"),
            Some(&store),
            now,
            Locale::De,
            |k| match k {
                "DB2WORM_7Z_PASSWORD" => Some(env_secret.to_string()),
                "db2worm_7z_password" => Some(lower_env_secret.to_string()),
                "DB2WORM_JOB_KEY" => Some(job_env_secret.to_string()),
                _ => None,
            },
        );
        assert_eq!(doc.storage_backend_kind, "SMB");
        assert_eq!(doc.databases.len(), 5);
        let legacy_entry = doc
            .databases
            .iter()
            .find(|d| d.database_name.starts_with("erp_") && d.source_id.is_none())
            .expect("legacy erp timeline present");
        assert!(legacy_entry.prepare_command.contains("--source-id ''"));
        let tagged_entry = doc
            .databases
            .iter()
            .find(|d| d.source_id.as_deref() == Some("mssql:sql01:1433:-:erp"))
            .expect("source-tagged erp timeline present");
        assert!(
            tagged_entry
                .prepare_command
                .contains("--source-id 'mssql:sql01:1433:-:erp'")
        );
        assert!(doc.databases.iter().any(|d| d.database_name == "Sales"));
        assert!(doc.databases.iter().any(|d| d.database_name == "sales"));
        assert!(doc.key_checks.iter().any(|k| {
            k.key_name == "DB2WORM_7Z_PASSWORD"
                && k.source == SecretSource::Env
                && k.verification_fingerprint.as_deref() == Some(expected_fp.as_str())
        }));
        let replaced_fp = compute_key_check_fingerprint(&SecretString::new(
            "ReplacedArchivePass#2025!".to_string(),
        ));
        assert!(doc.key_checks.iter().any(|k| {
            k.key_name == "DB2WORM_ROTATED_KEY_PREVIOUS_1"
                && k.verification_fingerprint.as_deref() == Some(replaced_fp.as_str())
        }));
        assert!(doc.key_checks.iter().any(|k| {
            k.key_name == "db2worm_7z_password"
                && k.source == SecretSource::Env
                && k.verification_fingerprint.as_deref() == Some(expected_lower_fp.as_str())
        }));
        assert!(doc.key_checks.iter().any(|k| {
            k.key_name == "db2worm_job_key"
                && k.source == SecretSource::Env
                && k.verification_fingerprint.as_deref() == Some(expected_job_fp.as_str())
        }));
        assert!(doc.key_checks.iter().any(|k| {
            k.key_name == "DB2WORM_SMB_PASSWORD"
                && k.source == SecretSource::Vault
                && k.verification_fingerprint.is_some()
        }));
        assert!(
            doc.key_checks
                .iter()
                .any(|k| k.key_name == "DB2WORM_MISSING_KEY" && k.source == SecretSource::Missing)
        );

        let md_de = render_recovery_sheet_markdown(&doc, Locale::De);
        let md_en = render_recovery_sheet_markdown(&doc, Locale::En);
        let html_de = render_recovery_sheet_html(&doc, Locale::De);
        let html_en = render_recovery_sheet_html(&doc, Locale::En);

        for rendered in [&md_de, &md_en, &html_de, &html_en] {
            assert!(!rendered.contains("Env7zMasterSecret"));
            assert!(!rendered.contains("Lower7zJobSecret"));
            assert!(!rendered.contains("MixedCaseJobSecret"));
            assert!(!rendered.contains("SmbVaultSecret999!"));
            assert!(!rendered.contains("SmtpSecretShouldNeverLeak"));
            assert!(!rendered.contains("secret-token-xyz"));
            assert!(!rendered.contains("secret-uuid-123"));
            assert!(rendered.contains(&expected_fp));
            assert!(rendered.contains(&expected_lower_fp));
            assert!(rendered.contains(&expected_job_fp));
            assert!(rendered.contains("LZLab"));
            assert!(rendered.contains("--lzlab-bin"));
            assert!(rendered.contains("--lzlab-sha256"));
            assert!(rendered.contains("db2worm-restore"));
        }
        // XSS escaping check in HTML output
        assert!(!html_de.contains("<script>alert(1)</script>"));
        assert!(html_de.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html_de.contains("Prod-&lt;SQL&gt;&amp;01"));

        // S3 + Local + Empty catalog branches (matching runtime DB2WORM_S3_* defaults)
        let mut s3_cfg = DaemonConfig {
            data_dir: dir.path().join("empty_data"),
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        s3_cfg.storage.smb_unc = None;
        s3_cfg.storage.s3_endpoint = Some("https://s3.internal:9000".to_string());
        s3_cfg.storage.s3_bucket = Some("worm-bucket".to_string());
        s3_cfg.storage.s3_region = Some("eu-central-1".to_string());
        s3_cfg.storage.s3_object_lock_mode = Some(S3ObjectLockMode::Compliance);
        s3_cfg.storage.vendor_profile = NasVendorProfile::S3ObjectLock;
        let s3_doc = generate_recovery_sheet_with_env(
            &s3_cfg,
            Path::new("db2worm.toml"),
            None,
            now,
            Locale::En,
            |_| None,
        );
        assert_eq!(s3_doc.storage_backend_kind, "S3");
        assert!(
            s3_doc
                .key_checks
                .iter()
                .any(|k| k.key_name == "DB2WORM_S3_ACCESS_KEY")
        );
        assert!(
            s3_doc
                .key_checks
                .iter()
                .any(|k| k.key_name == "DB2WORM_S3_SECRET_KEY")
        );
        assert!(render_recovery_sheet_markdown(&s3_doc, Locale::En).contains("scan"));
        assert!(render_recovery_sheet_html(&s3_doc, Locale::En).contains("scan"));

        let mut local_cfg = DaemonConfig {
            data_dir: dir.path().join("local_data"),
            ..Default::default()
        };
        local_cfg.storage.smb_unc = None;
        local_cfg.storage.local_path = Some(PathBuf::from("/mnt/worm"));
        local_cfg.storage.vendor_profile = NasVendorProfile::LocalUsbOffline;
        let local_doc =
            generate_recovery_sheet(&local_cfg, Path::new("db2worm.toml"), None, now, Locale::En);
        assert_eq!(local_doc.storage_backend_kind, "Local");

        let mut unconf = DaemonConfig {
            data_dir: dir.path().join("unconf_data"),
            ..Default::default()
        };
        unconf.storage.smb_unc = None;
        unconf.storage.vendor_profile = NasVendorProfile::TrueNas;
        let unconf_doc = generate_recovery_sheet_with_env(
            &unconf,
            Path::new("db2worm.toml"),
            None,
            now,
            Locale::En,
            |_| None,
        );
        assert_eq!(unconf_doc.storage_backend_kind, "Unconfigured");

        // Cover remaining vendor profile labels & build_restore_prepare_cli_command options
        for vp in [
            NasVendorProfile::UbiquitiUniFiEnas,
            NasVendorProfile::UbiquitiUniFiUnas,
            NasVendorProfile::GenericSmb,
        ] {
            assert!(!vendor_profile_label(vp).is_empty());
        }
        let cmd_local = build_restore_prepare_cli_command(
            &local_cfg,
            "DB2WORM",
            "db1",
            false,
            Some(""),
            "db1_new",
            true,
            Some(now),
            "/tmp/out",
            false,
        );
        assert!(cmd_local.contains("--local-dir"));
        assert!(cmd_local.contains("--source-id ''"));
        assert!(cmd_local.contains("--allow-overwrite"));
        assert!(cmd_local.contains("--stop-at"));
        s3_cfg.storage.s3_ca_cert_path = Some(PathBuf::from("/etc/ssl/s3-ca.pem"));
        let cmd_s3 = build_restore_prepare_cli_command(
            &s3_cfg, "DB2WORM", "db1", true, None, "db1_new", false, None, "/tmp/out", false,
        );
        assert!(cmd_s3.contains("--s3-endpoint"));
        assert!(cmd_s3.contains("--s3-ca-cert '/etc/ssl/s3-ca.pem'"));
        assert!(cmd_s3.contains("--engine postgres"));

        // Explicit catalog_error warning rendering in both Markdown & HTML (escaped)
        let mut degraded = doc;
        degraded.catalog_error = Some("sqlite <corrupt>".to_string());
        assert!(
            render_recovery_sheet_markdown(&degraded, Locale::De).contains("KATALOG UNVOLLSTÄNDIG")
        );
        assert!(
            render_recovery_sheet_markdown(&degraded, Locale::En).contains("CATALOG INCOMPLETE")
        );
        let deg_html = render_recovery_sheet_html(&degraded, Locale::En);
        assert!(deg_html.contains("CATALOG INCOMPLETE"));
        assert!(deg_html.contains("sqlite &lt;corrupt&gt;"));
        assert!(
            render_recovery_sheet_html(&degraded, Locale::De).contains("KATALOG UNVOLLSTÄNDIG")
        );

        // S3 custom CA cert + PostgreSQL physical PITR + per-DB exact worm_lock_until_utc rendering
        let mut pitr_s3_cfg = s3_cfg.clone();
        pitr_s3_cfg.storage.s3_ca_cert_path = Some(PathBuf::from("/etc/db2worm/certs/corp-ca.pem"));
        pitr_s3_cfg.databases.push(DatabaseTargetConfig {
            name: "pg_cluster".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("db2worm_backup".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: PostgreSqlBackupMode::PhysicalBaseAndWal,
            sql_compress: false,
            enabled: true,
        });
        let mut pitr_doc = generate_recovery_sheet_with_env(
            &pitr_s3_cfg,
            Path::new("/etc/db2worm/db2worm.toml"),
            None,
            now,
            Locale::En,
            |_| None,
        );
        assert_eq!(
            pitr_doc.s3_ca_cert_path.as_deref(),
            Some("/etc/db2worm/certs/corp-ca.pem")
        );
        assert!(pitr_doc.has_pg_physical_pitr);
        pitr_doc.databases[0].worm_lock_until_utc = Some(now + chrono::Duration::days(30));
        for rendered in [
            render_recovery_sheet_markdown(&pitr_doc, Locale::En),
            render_recovery_sheet_markdown(&pitr_doc, Locale::De),
            render_recovery_sheet_html(&pitr_doc, Locale::En),
            render_recovery_sheet_html(&pitr_doc, Locale::De),
        ] {
            assert!(rendered.contains("/etc/db2worm/certs/corp-ca.pem"));
            assert!(rendered.contains("restore-pitr.sh"));
            assert!(rendered.contains("archive-wal"));
            assert!(rendered.contains("PostgreSql (Physical PITR)"));
            assert!(rendered.contains("2027-01-20 09:00 UTC"));
        }
    }
}
