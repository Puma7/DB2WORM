use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use db2worm_archiver::{
    MIN_SAFE_SEVEN_ZIP_VERSION, SevenZipArchiver, SevenZipConfig, is_known_vulnerable_version,
};
use db2worm_core::{
    BackupKind, DatabaseEngine, DiskGuardConfig, GIB, Locale, OperationId, SecretString,
    check_available_space, required_staging_bytes,
};
use db2worm_db_mssql::{MsSqlAuth, MsSqlClient, MsSqlConfig, evaluate_database_readiness};
use db2worm_db_postgres::{
    DEFAULT_POSTGRES_PORT, PgArchiverState, PgConfig, PgError, check_pg_tool_version,
    discover_postgres_databases, query_postgres_archiver_state,
};
use db2worm_storage::{join_rel, normalize_rel_path};
use serde::Serialize;

use crate::benchmark::CompressionBenchmarkStore;
use crate::config::{
    DaemonConfig, DatabaseTargetConfig, OperatingMode, RemoteVerifyMode, SFTP_PASSWORD_KEY,
    SFTP_PRIVATE_KEY_KEY, SmbTransportEncryption, StorageKind,
};
use crate::coverage::{KnownDatabases, server_key, unsaved_databases, watched_connections};
use crate::executor::{
    RestoreTestTargetKind, describe_restore_test_target, format_restore_test_target_label,
};
use crate::jobs::{
    DatabaseSelectionMode, DbmsConnectionConfig, ServerRole, estimate_daemon_worm_locked_space,
    format_worm_locked_space_summary,
};
use crate::pipeline::{
    check_network_gate, effective_smb_require_encryption, open_configured_storage_interactive,
};
use crate::schedule_clock::next_run;
use crate::scheduler::ScheduledAction;
use crate::secrets::{ADMIN_TOKEN_VAULT_KEY, SecretVault, vault_file_path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub operation_id: OperationId,
    pub passed: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Optional transient overrides for running `doctor` against an unsaved wizard draft configuration
/// without writing secrets to disk or exposing stored vault/env credentials to unsaved endpoints (#92).
#[derive(Debug, Default, Clone)]
pub struct DoctorRunOptions {
    /// Transient in-memory one-time secrets supplied by an interactive wizard draft (never persisted).
    pub secret_overrides: HashMap<String, SecretString>,
    /// Canonical secret keys that must NOT fall back to stored Secret Vault or process env (#92).
    pub blocked_stored_keys: HashSet<String>,
    /// When set, fails `storage` immediately without opening storage (e.g. unsaved SMB/S3 target).
    pub storage_exfil_block_reason: Option<String>,
    /// When set, fails live DB checks immediately without connecting (e.g. unsaved DB target).
    pub db_exfil_block_reason: Option<String>,
}

struct EffectiveSecrets {
    vault: SecretVault,
    overrides: HashMap<String, SecretString>,
    blocked: HashSet<String>,
}

impl EffectiveSecrets {
    fn new(vault: SecretVault, options: &DoctorRunOptions) -> Self {
        let overrides = options
            .secret_overrides
            .iter()
            .filter_map(|(k, v)| {
                let ck = k.trim().to_ascii_uppercase();
                // Preserve leading/trailing whitespace in secret values while rejecting blank strings.
                (!ck.is_empty()
                    && !v.expose().trim().is_empty()
                    && !ck.eq_ignore_ascii_case(ADMIN_TOKEN_VAULT_KEY))
                .then(|| (ck, v.clone()))
            })
            .collect();
        let blocked = options
            .blocked_stored_keys
            .iter()
            .map(|k| k.trim().to_ascii_uppercase())
            .filter(|k| !k.is_empty())
            .collect();
        Self {
            vault,
            overrides,
            blocked,
        }
    }

    /// Only what was typed for this check.
    fn typed(&self, key: &str) -> Option<&SecretString> {
        self.overrides.get(&key.trim().to_ascii_uppercase())
    }

    fn resolve(&self, key: &str) -> Option<SecretString> {
        let trimmed = key.trim();
        let canonical = trimmed.to_ascii_uppercase();
        if canonical.is_empty() || canonical.eq_ignore_ascii_case(ADMIN_TOKEN_VAULT_KEY) {
            return None;
        }
        if let Some(ov) = self.overrides.get(&canonical) {
            return Some(ov.clone());
        }
        if self.blocked.contains(&canonical) {
            return None;
        }
        // Pass original trimmed spelling so case-sensitive Unix env vars (e.g. `erp_password`) resolve first.
        self.vault.resolve(trimmed)
    }

    fn is_configured(&self, key: &str) -> bool {
        self.resolve(key).is_some()
    }

    fn admin_token(&self) -> Option<SecretString> {
        self.vault.admin_token()
    }
}

fn format_storage_telemetry(t: &db2worm_storage::StorageTransferTelemetry) -> String {
    let mut parts = vec![t.protocol.clone()];
    if let Some(ref d) = t.dialect {
        parts.push(d.clone());
    }
    if let Some(ref c) = t.encryption_cipher {
        parts.push(c.clone());
    }
    if let Some(lmtu) = t.large_mtu {
        parts.push(format!("large_mtu={}", if lmtu { "on" } else { "off" }));
    }
    if t.effective_chunk_bytes > 0 {
        parts.push(format!("chunk={}KiB", t.effective_chunk_bytes / 1024));
    }
    if t.active_streams > 0 {
        parts.push(format!("streams={}", t.active_streams));
    }
    format!(", transport={}", parts.join("/"))
}

/// Runs a comprehensive pre-flight audit of all DB2WORM security & reliability barriers
/// (config, next scheduled runs, 7-Zip CVE check, network gate, staging DiskGuard, storage read/write probe,
/// required secrets, and live per-database reachability/privileges) without ever printing secret values (#64, #68, #70).
pub async fn run_doctor(cfg: &DaemonConfig, locale: Locale) -> DoctorReport {
    run_doctor_with_options(cfg, locale, &DoctorRunOptions::default()).await
}

/// Same as [`run_doctor`], additionally supporting transient wizard-draft overrides and anti-exfiltration guards (#92).
pub async fn run_doctor_with_options(
    cfg: &DaemonConfig,
    locale: Locale,
    options: &DoctorRunOptions,
) -> DoctorReport {
    let op_id = OperationId::new();
    let now = Utc::now();
    let clock = cfg.display_clock(locale);
    let mut checks = Vec::new();

    // 0. Load SecretVault once up front off Tokio workers so corruption surfaces explicitly as Fail (#74, #125)
    let dd_vault = cfg.data_dir.clone();
    let (vault_exists, vault_res) = tokio::task::spawn_blocking(move || {
        let exists = vault_file_path(&dd_vault).exists();
        (exists, SecretVault::load(&dd_vault))
    })
    .await
    .unwrap_or_else(|e| {
        (
            false,
            Err(crate::secrets::VaultError::Io(std::io::Error::other(
                format!("vault load task panicked: {e}"),
            ))),
        )
    });
    let vault_snapshot = match vault_res {
        Ok(v) => {
            if vault_exists {
                checks.push(DoctorCheck {
                    name: "secret_vault".to_string(),
                    status: CheckStatus::Ok,
                    detail: format!(
                        "Encrypted Secret Vault verified ({} stored key(s))",
                        v.keys().len()
                    ),
                });
            }
            v
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "secret_vault".to_string(),
                status: CheckStatus::Fail,
                detail: crate::secrets::format_vault_access_hint(&cfg.data_dir, &err),
            });
            SecretVault::default()
        }
    };
    let secrets = EffectiveSecrets::new(vault_snapshot, options);

    // 1. Config, role, legacy databases, multi-server jobs & standby restore tasks (#102, #125)
    let is_hotspare = cfg.server.role == ServerRole::Hotspare;
    let enabled_legacy_dbs = cfg.databases.iter().filter(|d| d.enabled).count();
    let enabled_jobs = cfg.jobs.iter().filter(|j| j.enabled).count();
    let enabled_file_jobs = cfg.file_jobs.iter().filter(|j| j.enabled).count();
    let enabled_restore_tasks = cfg.restore_tasks.iter().filter(|t| t.enabled).count();
    match cfg.validate() {
        Ok(()) if is_hotspare && enabled_restore_tasks == 0 => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "Valid (role=hotspare, {:?} mode), but 0 enabled [[restore_tasks]] configured yet",
                cfg.mode
            ),
        }),
        Ok(())
            if enabled_legacy_dbs > 0
                || enabled_jobs > 0
                || enabled_file_jobs > 0
                || enabled_restore_tasks > 0 =>
        {
            checks.push(DoctorCheck {
                name: "config".to_string(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Valid (role={}, {:?} mode, {} enabled database(s), {} enabled job(s), {} file job(s), {} restore task(s), {} connection(s))",
                    cfg.server.role.as_str(),
                    cfg.mode,
                    enabled_legacy_dbs,
                    enabled_jobs,
                    enabled_file_jobs,
                    enabled_restore_tasks,
                    cfg.connections.iter().filter(|c| c.enabled).count()
                ),
            });
        }
        Ok(()) => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Warn,
            detail: format!(
                "Valid (role={}, {:?} mode), but 0 enabled databases under [[databases]], 0 enabled jobs under [[jobs]] or [[file_jobs]], and 0 enabled [[restore_tasks]]",
                cfg.server.role.as_str(),
                cfg.mode
            ),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "config".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    if crate::local_time::parse_time_zone(&cfg.server.timezone).is_none() {
        checks.push(DoctorCheck {
            name: "time_zone".to_string(),
            status: CheckStatus::Warn,
            detail: match locale {
                Locale::De => format!(
                    "Zeitzone '{}' ist unbekannt, deshalb gilt UTC. Bitte unter Einstellungen > System eine Zeitzone wie Europe/Berlin wählen.",
                    cfg.server.timezone
                ),
                Locale::En => format!(
                    "Unknown time zone '{}', so UTC is used. Choose a time zone such as Europe/Berlin under Settings > System.",
                    cfg.server.timezone
                ),
            },
        });
    }

    // 1b. Schedule preview showing next planned run per tier (#68, #102)
    let full_action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    if is_hotspare {
        checks.push(DoctorCheck {
            name: "schedule".to_string(),
            status: CheckStatus::Ok,
            detail: format!(
                "Backup schedule paused (server_role = hotspare; running {enabled_restore_tasks} enabled warm-standby / CHECKDB task(s))"
            ),
        });
    } else {
        let fmt_next = |act: ScheduledAction| -> String {
            next_run(&cfg.schedule, cfg.mode, act, cfg.schedule_clock(), now)
                .map_or_else(|| "none".to_string(), |t| clock.minute(t))
        };
        let next_full = fmt_next(full_action);
        let next_diff = fmt_next(ScheduledAction::Diff);
        let next_log = fmt_next(ScheduledAction::Log);
        let next_rt = fmt_next(ScheduledAction::RestoreTest);
        checks.push(DoctorCheck {
            name: "schedule".to_string(),
            status: if next_full == "none"
                || (cfg.mode == OperatingMode::Production && next_log == "none")
            {
                CheckStatus::Fail
            } else {
                CheckStatus::Ok
            },
            detail: format!(
                "Next runs — FULL: {next_full}, DIFF: {next_diff}, LOG: {next_log}, RestoreTest: {next_rt}"
            ),
        });
    }

    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        let fmt_job_next = |act: ScheduledAction| -> String {
            job.next_run(cfg, act, now)
                .map_or_else(|| "none".to_string(), |t| clock.minute(t))
        };
        let jf = fmt_job_next(full_action);
        let jd = fmt_job_next(ScheduledAction::Diff);
        let jl = fmt_job_next(ScheduledAction::Log);
        let jrt = fmt_job_next(ScheduledAction::RestoreTest);
        let rt_target =
            format_restore_test_target_label(&describe_restore_test_target(cfg, Some(job)), locale);
        let conn_enabled = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))
            .is_some_and(|c| c.enabled);
        let status = if !conn_enabled
            || jf == "none"
            || (cfg.mode == OperatingMode::Production
                && job.schedule.log_enabled
                && job.takes_diff_and_log(cfg)
                && jl == "none")
        {
            CheckStatus::Fail
        } else {
            CheckStatus::Ok
        };
        let conn_note = if conn_enabled {
            String::new()
        } else {
            format!(" [connection '{}' missing or disabled]", job.connection_id)
        };
        checks.push(DoctorCheck {
            name: format!("job:{}", job.id),
            status,
            detail: format!(
                "Next runs — FULL: {jf}, DIFF: {jd}, LOG: {jl}, RestoreTest: {jrt} ({rt_target}){conn_note}"
            ),
        });
    }

    for job in cfg.file_jobs.iter().filter(|j| j.enabled && !is_hotspare) {
        let next = crate::file_jobs::next_run(job, cfg, now);
        checks.push(DoctorCheck {
            name: format!("file_job:{}", job.id),
            status: if next.is_some() {
                CheckStatus::Ok
            } else {
                CheckStatus::Fail
            },
            detail: format!(
                "Next run: {}",
                next.map_or_else(|| "none".to_string(), |t| clock.minute(t))
            ),
        });
    }

    // 1c. Automated Restore-Test target & safety summary (explicit opt-in; never silent prod fallback)
    if !is_hotspare {
        let rt_targets: Vec<RestoreTestTargetKind> = if enabled_jobs > 0 {
            cfg.jobs
                .iter()
                .filter(|j| j.enabled)
                .map(|j| describe_restore_test_target(cfg, Some(j)))
                .collect()
        } else {
            vec![describe_restore_test_target(cfg, None)]
        };
        let (rt_status, rt_detail) = if let Some(RestoreTestTargetKind::SourceServerExplicit(
            name,
        )) = rt_targets
            .iter()
            .find(|k| matches!(k, RestoreTestTargetKind::SourceServerExplicit(_)))
        {
            (
                CheckStatus::Warn,
                format!(
                    "Automated restore test explicitly enabled on source server '{name}' (verify free data/log volume space + DBCC CHECKDB load; pre-restore volume & ownership guards active)"
                ),
            )
        } else if let Some(RestoreTestTargetKind::DedicatedStandby(name)) = rt_targets
            .iter()
            .find(|k| matches!(k, RestoreTestTargetKind::DedicatedStandby(_)))
        {
            (
                CheckStatus::Ok,
                format!("Automated restore tests offloaded to dedicated standby '{name}'"),
            )
        } else if rt_targets
            .iter()
            .any(|k| matches!(k, RestoreTestTargetKind::ArchiveOnly))
        {
            (
                CheckStatus::Warn,
                "Weekly restore test enabled without a dedicated standby server — runs archive verification only (source database server protected)".to_string(),
            )
        } else {
            (
                CheckStatus::Ok,
                "Weekly live restore test disabled (opt-in; archive verification only until enabled or a dedicated standby server is configured)".to_string(),
            )
        };
        checks.push(DoctorCheck {
            name: "restore_test".to_string(),
            status: rt_status,
            detail: rt_detail,
        });
    }

    // 2. Official 7-Zip binary hash readout, optional pin verification & CVE check offloaded from Tokio runtime (#29, #73, #102)
    match SevenZipConfig::discover().and_then(SevenZipArchiver::new) {
        Ok(archiver) => {
            let bin = archiver.config().binary_path.clone();
            let pin_configured = archiver.config().expected_sha256.is_some();
            let pin_label = if pin_configured {
                "pin=verified"
            } else {
                "pin=not configured"
            };
            let verify_archiver = archiver.clone();
            let verify_res =
                tokio::task::spawn_blocking(move || verify_archiver.verify_binary()).await;
            match verify_res {
                Ok(Ok(sha)) => {
                    let ver = archiver.detect_version().await.ok().flatten();
                    if let Some((maj, min)) = ver
                        && is_known_vulnerable_version((maj, min))
                    {
                        checks.push(DoctorCheck {
                            name: "seven_zip".to_string(),
                            status: CheckStatus::Warn,
                            detail: format!(
                                "{} v{maj}.{min:02} (sha256={}, {pin_label}) is older than {}.{:02} (affected by 7-Zip CVEs; upgrade recommended)",
                                bin.display(),
                                &sha[..16],
                                MIN_SAFE_SEVEN_ZIP_VERSION.0,
                                MIN_SAFE_SEVEN_ZIP_VERSION.1,
                            ),
                        });
                    } else {
                        let ver_label = ver.map_or_else(
                            || "version unknown".to_string(),
                            |(maj, min)| format!("v{maj}.{min:02}"),
                        );
                        checks.push(DoctorCheck {
                            name: "seven_zip".to_string(),
                            status: CheckStatus::Ok,
                            detail: format!(
                                "{} ({ver_label}, sha256={}, {pin_label})",
                                bin.display(),
                                &sha[..16]
                            ),
                        });
                    }
                }
                Ok(Err(err)) => checks.push(DoctorCheck {
                    name: "seven_zip".to_string(),
                    status: CheckStatus::Fail,
                    detail: err.to_string(),
                }),
                Err(err) => checks.push(DoctorCheck {
                    name: "seven_zip".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!("7-Zip verification task failed: {err}"),
                }),
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "seven_zip".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 2b. LZLab: contract, SHA-256 pin, codecs, SIMD & self-test. A server that only restores has
    // no LZLab job of its own, so the bundled program is checked everywhere it is found.
    let lzlab_problem = if cfg.uses_lzlab() {
        CheckStatus::Fail
    } else {
        CheckStatus::Warn
    };
    match crate::config::resolve_lzlab_archiver(cfg, None, true) {
        Ok(Some(lz)) => match lz.run_self_test().await {
            Ok(report) => {
                let has_pin = cfg
                    .lzlab
                    .expected_sha256
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let has_unencrypted_lzl_job = cfg.jobs.iter().any(|j| {
                    j.enabled
                        && j.compression.format == crate::jobs::ArchiveFormat::LzLab
                        && !j.compression.encrypt
                }) || cfg.file_jobs.iter().any(|j| {
                    j.enabled && j.format == crate::jobs::ArchiveFormat::LzLab && !j.encrypt
                });
                let mut fatal_errors = Vec::new();
                for j in cfg.jobs.iter().filter(|j| {
                    j.enabled && j.compression.format == crate::jobs::ArchiveFormat::LzLab
                }) {
                    if j.compression.encrypt && !report.capabilities.supports_encryption() {
                        fatal_errors.push(format!(
                            "job '{}' is encrypted, but lzlab {} cannot encrypt (needs 0.9.0)",
                            j.name, report.capabilities.version
                        ));
                    }
                    if j.compression.lzlab_codec == db2worm_core::LzLabCodec::Lz4
                        && !report.capabilities.supports_lz4()
                    {
                        fatal_errors.push(format!(
                            "job '{}' requests LZ4, but lzlab binary does not advertise LZ4 methods [0,6,7,8]",
                            j.name
                        ));
                    } else if j.compression.lzlab_codec == db2worm_core::LzLabCodec::ZstdFast1
                        && !report.capabilities.supports_fast1()
                    {
                        fatal_errors.push(format!(
                            "job '{}' requests Zstd Fast 1, but lzlab binary does not advertise fast1",
                            j.name
                        ));
                    }
                    if j.compression.lzlab_profile == db2worm_core::LzLabProfile::Adaptive
                        && !report.capabilities.supports_adaptive()
                    {
                        fatal_errors.push(format!(
                            "job '{}' requests 'adaptive' profile, which LZLab does not support in this version (found v{})",
                            j.name, report.capabilities.version
                        ));
                    }
                    if j.compression.lzlab_profile == db2worm_core::LzLabProfile::Hybrid
                        && !report.capabilities.supports_hybrid()
                    {
                        fatal_errors.push(format!(
                            "job '{}' requests 'hybrid' profile, which LZLab does not support in this version (found v{})",
                            j.name, report.capabilities.version
                        ));
                    }
                    if (j.compression.lzlab_profile == db2worm_core::LzLabProfile::Plain
                        && !report.capabilities.supports_plain())
                        || (j.compression.lzlab_profile == db2worm_core::LzLabProfile::Utf16
                            && !report.capabilities.supports_utf16())
                    {
                        fatal_errors.push(format!(
                            "job '{}' requests '{}' profile, which needs LZLab 0.9.0+ (found v{})",
                            j.name,
                            j.compression.lzlab_profile.as_str(),
                            report.capabilities.version
                        ));
                    }
                }
                for j in cfg.file_jobs.iter().filter(|j| {
                    j.enabled && j.format == crate::jobs::ArchiveFormat::LzLab && j.encrypt
                }) {
                    if !report.capabilities.supports_encryption() {
                        fatal_errors.push(format!(
                            "file job '{}' is encrypted, but lzlab {} cannot encrypt (needs 0.9.0)",
                            j.name, report.capabilities.version
                        ));
                    }
                }
                if let Some(req_audit) = cfg.lzlab.audit_threads
                    && req_audit > report.capabilities.effective_max_audit_threads()
                {
                    fatal_errors.push(format!(
                        "lzlab.audit_threads={req_audit} exceeds binary max_audit_threads={}",
                        report.capabilities.effective_max_audit_threads()
                    ));
                }
                if let Some(req_decode) = cfg.lzlab.decode_threads
                    && req_decode > report.capabilities.effective_max_decode_threads()
                {
                    fatal_errors.push(format!(
                        "lzlab.decode_threads={req_decode} exceeds binary max_decode_threads={}",
                        report.capabilities.effective_max_decode_threads()
                    ));
                }
                let mut notes = Vec::new();
                if !has_pin && !db2worm_archiver::is_bundled_lzlab(&lz.config().binary_path) {
                    notes.push("expected_sha256 not pinned yet".to_string());
                }
                if report.capabilities.fallback {
                    notes.push(
                        "LZLAB_SIMD/LZLAB_PARITY override fell back to auto-detected CPU kernel"
                            .to_string(),
                    );
                }
                if has_unencrypted_lzl_job {
                    notes.push("a job stores unencrypted .lzl archives".to_string());
                }
                let status = if !fatal_errors.is_empty() {
                    CheckStatus::Fail
                } else if notes.is_empty() {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                };
                let mut suffix = String::new();
                if !fatal_errors.is_empty() {
                    suffix.push_str(&format!(" — ERROR: {}", fatal_errors.join("; ")));
                }
                if !notes.is_empty() {
                    suffix.push_str(&format!(" — WARNING: {}", notes.join("; ")));
                }
                checks.push(DoctorCheck {
                    name: "lzlab".to_string(),
                    status,
                    detail: format!(
                        "LZLab v{} (CLI {}) verified via self-test ({} ms, codecs: {}, features: {}, SIMD: {}, sha256={}…){suffix}",
                        report.capabilities.version,
                        report.capabilities.cli,
                        report.duration_ms,
                        report.capabilities.codecs_summary(),
                        report.capabilities.features_summary(),
                        report.capabilities.simd_summary(),
                        report.binary_sha256.chars().take(16).collect::<String>(),
                    ),
                });
            }
            Err(err) => checks.push(DoctorCheck {
                name: "lzlab".to_string(),
                status: lzlab_problem,
                detail: format!("LZLab self-test / contract check failed: {err}"),
            }),
        },
        Ok(None) => checks.push(DoctorCheck {
            name: "lzlab".to_string(),
            status: lzlab_problem,
            detail: crate::config::LZLAB_MISSING.to_string(),
        }),
        Err(err) => checks.push(DoctorCheck {
            name: "lzlab".to_string(),
            status: lzlab_problem,
            detail: err,
        }),
    }

    // 3. Network Pre-Flight Gate (TailscaleStrict or OfflineLan) — surfaces warnings & Direct-UDP status (#70)
    let direct_guard_tag = if cfg.tailscale_require_direct {
        ", require_direct=on"
    } else {
        ""
    };
    let network_gate_ok = match check_network_gate(cfg).await {
        Ok(report) if report.warnings.is_empty() => {
            let link_suffix = report
                .target_link_mode
                .as_ref()
                .map(|m| format!(" — {}", m.summary_label()))
                .unwrap_or_default();
            checks.push(DoctorCheck {
                name: "network_gate".to_string(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Passed ({:?}{direct_guard_tag}{link_suffix})",
                    cfg.network_profile
                ),
            });
            true
        }
        Ok(report) => {
            let link_suffix = report
                .target_link_mode
                .as_ref()
                .map(|m| format!(", {}", m.summary_label()))
                .unwrap_or_default();
            let derp_action = if report
                .target_link_mode
                .as_ref()
                .is_some_and(db2worm_tailscale::TailscaleLinkMode::is_relayed)
            {
                " — After a pause the first packets often take the relay; it only matters if a running transfer still uses it. Action: Open UDP 41641 on server/hoster firewall (e.g. Hetzner Robot) or NAS router, then run Settings -> Diagnose Tailscale Direct Link."
            } else {
                ""
            };
            checks.push(DoctorCheck {
                name: "network_gate".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "Passed with warnings ({:?}{direct_guard_tag}{link_suffix}): {}{derp_action}",
                    cfg.network_profile,
                    report.warnings.join("; ")
                ),
            });
            true
        }
        Err(err) => {
            checks.push(DoctorCheck {
                name: "network_gate".to_string(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
            });
            false
        }
    };

    // 3b. Web UI Bind-Guard & Remote Admin Auth readiness (#134)
    if let Err(err) = crate::validate_bind_addr_for_profile(&cfg.bind_addr, cfg.network_profile) {
        checks.push(DoctorCheck {
            name: "web_ui_bind_guard".to_string(),
            status: CheckStatus::Fail,
            detail: err,
        });
    } else {
        let is_loopback = crate::config::is_loopback_bind(&cfg.bind_addr);
        // Reuse loaded `vault_snapshot` instead of locking/loading the vault twice (#74).
        let admin_tok_src = std::env::var(crate::secrets::ADMIN_TOKEN_VAULT_KEY)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|_| crate::secrets::SecretSource::Env)
            .or_else(|| {
                secrets
                    .admin_token()
                    .map(|_| crate::secrets::SecretSource::Vault)
            });
        match admin_tok_src {
            Some(src) => checks.push(DoctorCheck {
                name: "web_ui_bind_guard".to_string(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Bind '{}' allowed ({:?}); admin auth active (source: {})",
                    cfg.bind_addr,
                    cfg.network_profile,
                    src.as_str()
                ),
            }),
            None if is_loopback => checks.push(DoctorCheck {
                name: "web_ui_bind_guard".to_string(),
                status: CheckStatus::Ok,
                detail: format!(
                    "Bind '{}' is loopback-only ({:?}); run `db2wormd auth set --generate` to also require login over `tailscale serve`",
                    cfg.bind_addr, cfg.network_profile
                ),
            }),
            None => checks.push(DoctorCheck {
                name: "web_ui_bind_guard".to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "Non-loopback bind '{}' requires an admin token — run `db2wormd auth set --generate` or set DB2WORM_ADMIN_TOKEN",
                    cfg.bind_addr
                ),
            }),
        }
    }

    // 4. Local staging DiskGuard + writability check off Tokio worker threads (#64, #74)
    let disk_cfg = DiskGuardConfig::default();
    let min_req = required_staging_bytes(0, BackupKind::Log, &disk_cfg);
    let dd_disk = cfg.data_dir.clone();
    let disk_probe = tokio::task::spawn_blocking(move || {
        let space = check_available_space(&dd_disk, min_req);
        let staging_probe_dir = dd_disk.join("staging");
        let write_err = space.as_ref().ok().and_then(|_| {
            std::fs::create_dir_all(&staging_probe_dir)
                .err()
                .or_else(|| {
                    let probe_file = staging_probe_dir.join(format!(".doctor_{op_id}.tmp"));
                    let r = std::fs::write(&probe_file, b"ok").err();
                    let _ = std::fs::remove_file(&probe_file);
                    r
                })
        });
        (space, staging_probe_dir, write_err)
    })
    .await
    .unwrap_or_else(|e| {
        (
            Err(db2worm_core::CoreError::Io {
                path: cfg.data_dir.display().to_string(),
                source: std::io::Error::other(format!("disk probe panicked: {e}")),
            }),
            cfg.data_dir.join("staging"),
            None,
        )
    });
    match disk_probe.0 {
        Ok(res) => {
            let staging_probe_dir = disk_probe.1;
            let write_err = disk_probe.2;
            if let Some(err) = write_err {
                checks.push(DoctorCheck {
                    name: "disk_guard".to_string(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "Staging directory '{}' is not writable: {err}",
                        staging_probe_dir.display()
                    ),
                });
            } else {
                let free_gb = res.available_bytes / GIB;
                if cfg.server.health_check_enabled && free_gb < cfg.server.min_free_disk_gb {
                    checks.push(DoctorCheck {
                        name: "disk_guard".to_string(),
                        status: CheckStatus::Warn,
                        detail: format!(
                            "Mount {} writable with {} GiB free, below configured server.min_free_disk_gb ({} GiB)",
                            res.mount_point.display(),
                            free_gb,
                            cfg.server.min_free_disk_gb
                        ),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "disk_guard".to_string(),
                        status: CheckStatus::Ok,
                        detail: format!(
                            "Mount {} writable with {} GiB free (min LOG floor {} GiB)",
                            res.mount_point.display(),
                            free_gb,
                            res.required_bytes / GIB
                        ),
                    });
                }
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "disk_guard".to_string(),
            status: CheckStatus::Fail,
            detail: err.to_string(),
        }),
    }

    // 4b. Check custom per-job `options.temp_staging_dir` writability & DiskGuard (#74, #125)
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        if let Some(ref custom_dir) = job.options.temp_staging_dir
            && !custom_dir.as_os_str().is_empty()
        {
            let cd = custom_dir.clone();
            let (write_err, space_res) = tokio::task::spawn_blocking(move || {
                if is_missing_folder(&cd) {
                    return (None, None);
                }
                let probe_file = cd.join(format!(".doctor_{op_id}.tmp"));
                let w_err = std::fs::write(&probe_file, b"ok").err();
                let _ = std::fs::remove_file(&probe_file);
                let s_res = if w_err.is_none() {
                    Some(check_available_space(&cd, min_req))
                } else {
                    None
                };
                (w_err, s_res)
            })
            .await
            .unwrap_or_else(|e| {
                (
                    Some(std::io::Error::other(format!(
                        "staging probe panicked: {e}"
                    ))),
                    None,
                )
            });
            if let Some(err) = write_err {
                let hint = if err.kind() == std::io::ErrorKind::ReadOnlyFilesystem {
                    ". If db2wormd runs as a systemd service, run install.sh again or add the directory to ReadWritePaths, then restart the service"
                } else {
                    ""
                };
                checks.push(DoctorCheck {
                    name: format!("job_staging:{}", job.id),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "Custom temp_staging_dir '{}' is not writable: {err}{hint}",
                        custom_dir.display()
                    ),
                });
            } else if let Some(space) = space_res {
                match space {
                    Ok(res) => checks.push(DoctorCheck {
                        name: format!("job_staging:{}", job.id),
                        status: CheckStatus::Ok,
                        detail: format!(
                            "Custom staging '{}' writable ({} GiB free)",
                            custom_dir.display(),
                            res.available_bytes / GIB
                        ),
                    }),
                    Err(err) => checks.push(DoctorCheck {
                        name: format!("job_staging:{}", job.id),
                        status: CheckStatus::Fail,
                        detail: format!(
                            "Custom staging '{}' DiskGuard failed: {err}",
                            custom_dir.display()
                        ),
                    }),
                }
            } else {
                checks.push(DoctorCheck {
                    name: format!("job_staging:{}", job.id),
                    status: CheckStatus::Warn,
                    detail: missing_folder_text("Custom staging", custom_dir),
                });
            }
        }
    }

    // 5. Storage target: write + read-back small probe object under `_worm_probes` (#64, #70)
    let smb_pw = secrets.resolve("DB2WORM_SMB_PASSWORD");
    let assessment = cfg.storage.vendor_profile.assess(locale);
    if let Some(ref block_reason) = options.storage_exfil_block_reason {
        checks.push(DoctorCheck {
            name: "storage".to_string(),
            status: CheckStatus::Fail,
            detail: block_reason.clone(),
        });
    } else if !network_gate_ok {
        checks.push(DoctorCheck {
            name: "storage".to_string(),
            status: CheckStatus::Fail,
            detail: "Skipped storage connection because network_gate failed (#70)".to_string(),
        });
    } else {
        let s3_key = |configured: &Option<String>, default: &str| {
            let name = configured.as_deref().filter(|s| !s.trim().is_empty());
            secrets.typed(name.unwrap_or(default))
        };
        let s3_keys = s3_key(&cfg.storage.s3_access_key_env, "DB2WORM_S3_ACCESS_KEY").zip(s3_key(
            &cfg.storage.s3_secret_key_env,
            "DB2WORM_S3_SECRET_KEY",
        ));
        match open_configured_storage_interactive(cfg, smb_pw.as_ref(), s3_keys).await {
            Ok(backend) => {
                if is_hotspare {
                    // Dedicated Hotspare Server B is encouraged to use Read-Only WORM credentials;
                    // verify read/list access without attempting writes.
                    let ro_res: Result<usize, String> = async {
                        let clean_base =
                            normalize_rel_path(&cfg.storage.subdir).map_err(|e| e.to_string())?;
                        let entries = backend
                            .list_dir(&clean_base)
                            .await
                            .map_err(|e| e.to_string())?;
                        Ok(entries.len())
                    }
                    .await;
                    let telemetry = backend.transport_telemetry().await;
                    let telemetry_suffix = telemetry
                        .as_ref()
                        .map(format_storage_telemetry)
                        .unwrap_or_default();
                    let _ = backend.close().await;
                    match ro_res {
                        Ok(count) => checks.push(DoctorCheck {
                            name: "storage".to_string(),
                            status: CheckStatus::Ok,
                            detail: format!(
                                "Read-only WORM source verified (hotspare role, {} entry/entries, profile={:?}, max_worm={:?}{telemetry_suffix})",
                                count, cfg.storage.vendor_profile, assessment.max_achievable_level
                            ),
                        }),
                        Err(err) => checks.push(DoctorCheck {
                            name: "storage".to_string(),
                            status: CheckStatus::Fail,
                            detail: format!("Hotspare read-only storage check failed: {err}"),
                        }),
                    }
                } else {
                    let probe_res: Result<(), String> = async {
                        let clean_base =
                            normalize_rel_path(&cfg.storage.subdir).map_err(|e| e.to_string())?;
                        let probe_dir = join_rel(&clean_base, "_worm_probes");
                        backend
                            .ensure_dir(&probe_dir)
                            .await
                            .map_err(|e| e.to_string())?;
                        // Use `.part` suffix so S3 Object Lock Compliance buckets skip lock headers and allow clean deletion (#102).
                        let probe_rel = join_rel(&probe_dir, &format!("doctor_{op_id}.txt.part"));
                        let payload = b"db2worm-doctor-probe";
                        backend
                            .write_bytes(&probe_rel, payload)
                            .await
                            .map_err(|e| e.to_string())?;
                        let got = backend
                            .read_bytes(&probe_rel)
                            .await
                            .map_err(|e| e.to_string())?;
                        if got != payload {
                            return Err("storage read-back mismatch on probe object".to_string());
                        }
                        let _ = backend.delete_file(&probe_rel).await;
                        Ok(())
                    }
                    .await;
                    let telemetry = backend.transport_telemetry().await;
                    let telemetry_suffix = telemetry
                        .as_ref()
                        .map(format_storage_telemetry)
                        .unwrap_or_default();
                    let _ = backend.close().await;
                    match probe_res {
                        Ok(()) => checks.push(DoctorCheck {
                            name: "storage".to_string(),
                            status: CheckStatus::Ok,
                            detail: format!(
                                "Read/write verified (profile={:?}, max_worm={:?}{telemetry_suffix}): {}",
                                cfg.storage.vendor_profile,
                                assessment.max_achievable_level,
                                assessment.guidance
                            ),
                        }),
                        Err(err) => checks.push(DoctorCheck {
                            name: "storage".to_string(),
                            status: CheckStatus::Fail,
                            detail: format!("Storage read/write probe failed: {err}"),
                        }),
                    }
                }
            }
            Err(err) => checks.push(DoctorCheck {
                name: "storage".to_string(),
                status: CheckStatus::Fail,
                detail: err.to_string(),
            }),
        }
    }

    // 5a. Storage transport encryption & post-upload remote verification policy visibility
    let is_smb_storage = cfg.storage.kind() == StorageKind::Smb;
    let is_s3_storage = cfg.storage.kind() == StorageKind::S3;
    if cfg.storage.kind() == StorageKind::Sftp {
        checks.push(DoctorCheck {
            name: "deletion_protection".to_string(),
            status: CheckStatus::Warn,
            detail: assessment.guidance.clone(),
        });
    }
    if is_smb_storage {
        checks.push(DoctorCheck {
            name: "smb3_streaming".to_string(),
            status: CheckStatus::Ok,
            detail: format!(
                "SMB3 upload engine: adaptive_large_mtu={}, parallel_streams={} (multi-stream active for archives >= 8 MiB, resumable .part auto-reconnect enabled)",
                cfg.storage.smb_adaptive_large_mtu, cfg.storage.smb_parallel_streams
            ),
        });
    }
    if is_smb_storage
        && cfg.storage.smb_transport_encryption == SmbTransportEncryption::AutoInTailscale
    {
        if !effective_smb_require_encryption(cfg) {
            let enabled_job_count = cfg.jobs.iter().filter(|j| j.enabled).count();
            let enabled_legacy_count = cfg.databases.iter().filter(|d| d.enabled).count();
            let all_enabled_jobs_encrypt = cfg
                .jobs
                .iter()
                .filter(|j| j.enabled)
                .all(|j| j.compression.encrypt);
            let legacy_covered =
                (enabled_legacy_count == 0 && enabled_job_count > 0) || cfg.encrypt_archives;
            let archive_encryption_active = legacy_covered && all_enabled_jobs_encrypt;
            checks.push(DoctorCheck {
                name: "storage_transport".to_string(),
                status: if archive_encryption_active {
                    CheckStatus::Ok
                } else {
                    CheckStatus::Warn
                },
                detail: if archive_encryption_active {
                    "SMB3 transport encryption set to auto_in_tailscale (negotiates inside verified Tailscale WireGuard tunnel; avoids redundant triple encryption while shares set to Force still encrypt)".to_string()
                } else {
                    "SMB3 transport encryption set to auto_in_tailscale inside Tailscale WireGuard while archive encryption is disabled (consider enabling 7-Zip AES-256 encryption)".to_string()
                },
            });
        } else {
            checks.push(DoctorCheck {
                name: "storage_transport".to_string(),
                status: CheckStatus::Warn,
                detail: "SMB3 transport encryption requested auto_in_tailscale, but runtime guard enforces required because network_profile != tailscale_strict or smb_unc is not a literal Tailscale IP".to_string(),
            });
        }
    }
    if cfg.storage.remote_verify_mode == RemoteVerifyMode::SizeAndManifestOnly {
        if is_s3_storage {
            checks.push(DoctorCheck {
                name: "remote_verify".to_string(),
                status: CheckStatus::Ok,
                detail: "Remote verify mode is size_and_manifest_only (S3 still enforces server-side x-amz-checksum-sha256 on every upload)".to_string(),
            });
        } else {
            checks.push(DoctorCheck {
                name: "remote_verify".to_string(),
                status: CheckStatus::Warn,
                detail: "Remote verify mode is size_and_manifest_only (skips full WAN SHA-256 readback while verifying remote size + manifest; run db2worm-watch locally on the NAS for periodic SHA-256 audits)".to_string(),
            });
        }
    }

    // 5a. Space for the next full backup, and the copy folder, of every enabled job
    if !is_hotspare {
        let cfg_need = cfg.clone();
        let job_checks = tokio::task::spawn_blocking(move || check_job_space(&cfg_need, op_id))
            .await
            .unwrap_or_default();
        checks.extend(job_checks);
    }

    // 5b. Pre-upload WORM locked-space projection vs. NAS quota (offloaded off Tokio workers)
    if !is_hotspare {
        let cfg_est = cfg.clone();
        let worm_proj = tokio::task::spawn_blocking(move || {
            let cat_path = cfg_est.data_dir.join("catalog.db");
            let cat = if cat_path.exists() {
                db2worm_catalog::CatalogStore::open(&cat_path).ok()
            } else {
                None
            };
            let benchmarks = CompressionBenchmarkStore::load(&cfg_est.data_dir).unwrap_or_default();
            estimate_daemon_worm_locked_space(&cfg_est, None, cat.as_ref(), &benchmarks)
        })
        .await
        .ok();
        if let Some(proj) = worm_proj {
            let summary = format_worm_locked_space_summary(&proj, locale);
            if proj.estimate.exceeds_warn_threshold {
                let advice = match locale {
                    Locale::De => {
                        "Warnung (>=50 % des freien Kontingents): Sperrdauer prüfen (für den Ersttest separaten 7-Tage-Testordner nutzen), Zeitplan anpassen oder NAS-Kontingent erhöhen."
                    }
                    Locale::En => {
                        "Warning (>=50% of free quota): verify WORM lock days (start in a separate 7-day trial folder first), adjust the schedule, or increase NAS quota."
                    }
                };
                checks.push(DoctorCheck {
                    name: "worm_locked_space".to_string(),
                    status: CheckStatus::Warn,
                    detail: format!("{summary} — {advice}"),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "worm_locked_space".to_string(),
                    status: CheckStatus::Ok,
                    detail: summary,
                });
            }
        }
    }

    // 6. Secret presence check — ALL missing required secrets MUST report Fail, never Warn (#58, #64, #102, #125)!
    let mut missing_required_secrets = Vec::new();
    let check_env_missing = |env_name: &str, missing: &mut Vec<String>| {
        let trimmed = env_name.trim();
        if !trimmed.is_empty() && !secrets.is_configured(trimmed) {
            missing.push(trimmed.to_string());
        }
    };
    let file_jobs_encrypt = !is_hotspare && cfg.file_jobs.iter().any(|j| j.enabled && j.encrypt);
    let legacy_encrypts = cfg.encrypt_archives
        && (enabled_legacy_dbs > 0 || (enabled_jobs == 0 && enabled_file_jobs == 0));
    if !is_hotspare && (legacy_encrypts || file_jobs_encrypt) {
        check_env_missing("DB2WORM_7Z_PASSWORD", &mut missing_required_secrets);
    }
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        if job.compression.encrypt {
            let env_name = if job.compression.password_env.trim().is_empty() {
                "DB2WORM_7Z_PASSWORD"
            } else {
                job.compression.password_env.trim()
            };
            check_env_missing(env_name, &mut missing_required_secrets);
        }
    }
    let mut lacks_main_server_password = false;
    for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
        let linked_job = task
            .source_job_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)));
        if let Some(job) = linked_job {
            if job.compression.encrypt {
                let env_name = if job.compression.password_env.trim().is_empty() {
                    "DB2WORM_7Z_PASSWORD"
                } else {
                    job.compression.password_env.trim()
                };
                check_env_missing(env_name, &mut missing_required_secrets);
            }
        } else if cfg.server.role == ServerRole::Hotspare {
            // Only the main server knows whether it encrypts.
            lacks_main_server_password = !secrets.is_configured("DB2WORM_7Z_PASSWORD");
        } else if cfg.encrypt_archives {
            check_env_missing("DB2WORM_7Z_PASSWORD", &mut missing_required_secrets);
        }
    }
    if cfg.storage.local_path.is_none() {
        if cfg
            .storage
            .s3_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            let ak_env = cfg
                .storage
                .s3_access_key_env
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("DB2WORM_S3_ACCESS_KEY");
            let sk_env = cfg
                .storage
                .s3_secret_key_env
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("DB2WORM_S3_SECRET_KEY");
            check_env_missing(ak_env, &mut missing_required_secrets);
            check_env_missing(sk_env, &mut missing_required_secrets);
        } else if cfg.storage.kind() == StorageKind::Sftp {
            if !secrets.is_configured(SFTP_PASSWORD_KEY)
                && !secrets.is_configured(SFTP_PRIVATE_KEY_KEY)
            {
                missing_required_secrets
                    .push(format!("{SFTP_PASSWORD_KEY} or {SFTP_PRIVATE_KEY_KEY}"));
            }
        } else if cfg.storage.smb_unc.is_some() {
            check_env_missing("DB2WORM_SMB_PASSWORD", &mut missing_required_secrets);
        }
    }
    if let Some(ref smtp) = cfg.notify.smtp
        && !smtp.username.trim().is_empty()
        && smtp.password.is_none()
    {
        check_env_missing("DB2WORM_SMTP_PASSWORD", &mut missing_required_secrets);
    }
    if let Some(ref tg) = cfg.notify.telegram
        && !tg.chat_id.trim().is_empty()
        && tg.bot_token.is_none()
    {
        let env_name = tg.bot_token_env.trim();
        let key = if env_name.is_empty() {
            db2worm_notify::DEFAULT_TELEGRAM_BOT_TOKEN_ENV
        } else {
            env_name
        };
        check_env_missing(key, &mut missing_required_secrets);
    }
    for db in cfg.databases.iter().filter(|d| d.enabled) {
        if !db.windows_auth {
            let env_name = match db.password_env.as_deref() {
                Some(raw) => raw.trim(),
                None => "DB2WORM_DB_PASSWORD",
            };
            if !env_name.is_empty() {
                check_env_missing(env_name, &mut missing_required_secrets);
            }
        }
    }
    for conn in cfg.connections.iter().filter(|c| c.enabled) {
        if !conn.windows_auth {
            let env_name = match conn.password_env.as_deref() {
                Some(raw) => raw.trim(),
                None => "DB2WORM_DB_PASSWORD",
            };
            if !env_name.is_empty() {
                check_env_missing(env_name, &mut missing_required_secrets);
            }
        }
    }
    missing_required_secrets.sort();
    missing_required_secrets.dedup();
    if !missing_required_secrets.is_empty() {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "Missing or blank required secret(s) (env or Secret Vault): {}",
                missing_required_secrets.join(", ")
            ),
        });
    } else {
        checks.push(DoctorCheck {
            name: "secrets".to_string(),
            status: CheckStatus::Ok,
            detail: "All required secrets are configured via env or encrypted Secret Vault (values redacted)"
                .to_string(),
        });
    }

    // 6b. Explicit encryption hygiene notice when backups run unencrypted (never a false secret Fail).
    let any_job_encrypts = cfg.jobs.iter().any(|j| j.enabled && j.compression.encrypt);
    if !is_hotspare && !any_job_encrypts && !legacy_encrypts && !file_jobs_encrypt {
        checks.push(DoctorCheck {
            name: "encryption_policy".to_string(),
            status: CheckStatus::Warn,
            detail: "Archive encryption is disabled — backups will be stored unencrypted on the NAS (enable AES-256 encryption + recovery key before storing personal/GDPR data)".to_string(),
        });
    }

    // 6c. Cross-OS local MS SQL staging & standby work ACL check (verifies SQL Server service
    //     account can access staging / standby_work ONLY without exposing `<data_dir>` / Vault).
    {
        let mut seen_acl_targets: std::collections::HashSet<(std::path::PathBuf, String)> =
            std::collections::HashSet::new();
        let mut local_mssql_staging_targets: Vec<(std::path::PathBuf, Option<String>)> = Vec::new();
        if !is_hotspare {
            for db in cfg.databases.iter().filter(|d| {
                d.enabled
                    && d.engine == DatabaseEngine::MsSql
                    && d.sql_server_staging_dir.is_none()
                    && crate::staging_acl::is_local_host(&d.host)
            }) {
                let root = cfg.data_dir.join("staging");
                let inst_key = db
                    .instance_name
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if seen_acl_targets.insert((root.clone(), inst_key)) {
                    local_mssql_staging_targets.push((root, db.instance_name.clone()));
                }
            }
            for job in cfg.jobs.iter().filter(|j| j.enabled) {
                let cid = job.connection_id.trim().to_ascii_lowercase();
                let Some(conn) = cfg.connections.iter().find(|c| {
                    c.enabled
                        && c.id.trim().to_ascii_lowercase() == cid
                        && c.engine == DatabaseEngine::MsSql
                        && c.sql_server_staging_dir.is_none()
                        && crate::staging_acl::is_local_host(&c.host)
                }) else {
                    continue;
                };
                let root = job
                    .options
                    .temp_staging_dir
                    .clone()
                    .unwrap_or_else(|| cfg.data_dir.join("staging"));
                let inst_key = conn
                    .instance_name
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if seen_acl_targets.insert((root.clone(), inst_key)) {
                    local_mssql_staging_targets.push((root, conn.instance_name.clone()));
                }
            }
        }
        // Also inspect `<data_dir>/standby_work` for enabled local-host MS SQL warm-standby /
        // Hotspare restore tasks so missing `NT SERVICE\MSSQLSERVER` read ACLs are caught upfront.
        for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
            let cid = task.target_connection_id.trim().to_ascii_lowercase();
            let Some(conn) = cfg.connections.iter().find(|c| {
                c.enabled
                    && c.id.trim().to_ascii_lowercase() == cid
                    && c.engine == DatabaseEngine::MsSql
                    && c.sql_server_staging_dir.is_none()
                    && crate::staging_acl::is_local_host(&c.host)
            }) else {
                continue;
            };
            let root = cfg.data_dir.join("standby_work");
            let inst_key = conn
                .instance_name
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if seen_acl_targets.insert((root.clone(), inst_key)) {
                local_mssql_staging_targets.push((root, conn.instance_name.clone()));
            }
        }
        for (idx, (staging_root, inst)) in local_mssql_staging_targets.into_iter().enumerate() {
            let check_name = if idx == 0 {
                "staging_acl".to_string()
            } else {
                format!("staging_acl:{}", idx + 1)
            };
            let dd = cfg.data_dir.clone();
            let status = tokio::task::spawn_blocking(move || {
                crate::staging_acl::inspect_mssql_staging_acl(&staging_root, &dd, inst.as_deref())
            })
            .await
            .unwrap_or_else(|e| crate::staging_acl::StagingAclStatus::NotApplicable {
                detail: format!("staging ACL check panicked: {e}"),
            });
            match status {
                crate::staging_acl::StagingAclStatus::Ok { detail }
                | crate::staging_acl::StagingAclStatus::NotApplicable { detail } => {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Ok,
                        detail,
                    });
                }
                crate::staging_acl::StagingAclStatus::NeedsManualFix {
                    fix_command,
                    reason,
                    ..
                } => {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("{reason}. Fix: {fix_command}"),
                    });
                }
                crate::staging_acl::StagingAclStatus::UnsafeTarget { reason } => {
                    checks.push(DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: reason,
                    });
                }
            }
        }
    }

    // 7. Live per-database, multi-server connection, job DBs & standby restore-task checks (#64, #102, #125)
    for db in cfg.databases.iter().filter(|d| d.enabled) {
        if let Some(ref block_reason) = options.db_exfil_block_reason {
            checks.push(DoctorCheck {
                name: format!("db:{}", db.name),
                status: CheckStatus::Fail,
                detail: block_reason.clone(),
            });
        } else {
            checks.push(check_database_target(db, cfg.mode, locale, &secrets).await);
        }
    }
    let mut conn_status: HashMap<String, CheckStatus> = HashMap::new();
    for conn in cfg.connections.iter().filter(|c| c.enabled) {
        let chk = if let Some(ref block_reason) = options.db_exfil_block_reason {
            DoctorCheck {
                name: format!("conn:{}", conn.id),
                status: CheckStatus::Fail,
                detail: block_reason.clone(),
            }
        } else {
            check_connection_target(conn, &secrets).await
        };
        conn_status.insert(conn.id.trim().to_ascii_lowercase(), chk.status.clone());
        checks.push(chk);
    }
    // Check explicitly selected databases AND `AllNonSystem` jobs when their connection is online (#39, #125).
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        let cid = job.connection_id.trim().to_ascii_lowercase();
        let Some(conn) = cfg
            .connections
            .iter()
            .find(|c| c.id.trim().to_ascii_lowercase() == cid && c.enabled)
        else {
            continue;
        };
        if job.selection_mode == DatabaseSelectionMode::Selected
            && job.selected_databases.iter().all(|s| s.trim().is_empty())
        {
            checks.push(DoctorCheck {
                name: format!("job_db:{}", job.id),
                status: CheckStatus::Fail,
                detail: format!(
                    "Enabled backup job '{}' uses Selected mode with 0 databases selected (every run will fail with E_NO_DATABASES, #74)",
                    job.name
                ),
            });
            continue;
        }
        if conn_status.get(&cid) != Some(&CheckStatus::Ok) {
            continue;
        }
        let job_requires_log = cfg.mode == OperatingMode::Production && job.schedule.log_enabled;
        match job.selection_mode {
            DatabaseSelectionMode::Selected => {
                for db_name in &job.selected_databases {
                    let target = conn.to_database_target(db_name, &job.options);
                    let mut db_chk = check_database_target_with_opts(
                        &target,
                        cfg.mode,
                        locale,
                        &secrets,
                        conn.encrypt_connection,
                        job_requires_log && !db2worm_core::is_system_database(conn.engine, db_name),
                        job.options.verify_after_backup,
                    )
                    .await;
                    db_chk.name = format!("job_db:{}:{}", job.id, db_name);
                    checks.push(db_chk);
                }
            }
            DatabaseSelectionMode::AllNonSystem => {
                let mut chk = check_all_non_system_job_target(
                    conn,
                    job,
                    cfg.mode,
                    job_requires_log,
                    &secrets,
                )
                .await;
                chk.name = format!("job_db:{}:*", job.id);
                checks.push(chk);
            }
        }
    }
    checks.extend(check_backup_coverage(cfg).await);
    for task in cfg.restore_tasks.iter().filter(|t| t.enabled) {
        let cid = task.target_connection_id.trim().to_ascii_lowercase();
        let target_conn = cfg
            .connections
            .iter()
            .find(|c| c.id.trim().to_ascii_lowercase() == cid && c.enabled);
        let mut issues = Vec::new();
        if target_conn.is_none() {
            issues.push(format!(
                "target connection '{}' missing or disabled",
                task.target_connection_id
            ));
        } else if conn_status.get(&cid) == Some(&CheckStatus::Fail) {
            issues.push(format!(
                "target connection '{}' failed live connectivity check (see conn:{})",
                task.target_connection_id, task.target_connection_id
            ));
        }
        if !task.source_worm_subdir.trim().is_empty()
            && let Err(err) = normalize_rel_path(&task.source_worm_subdir)
        {
            issues.push(format!(
                "invalid source_worm_subdir '{}': {err}",
                task.source_worm_subdir
            ));
        }
        if let Some(ref reloc) = task.relocate_data_dir
            && reloc.to_string_lossy().trim().is_empty()
        {
            issues.push("relocate_data_dir is set to a blank string".to_string());
        }
        if !issues.is_empty() {
            checks.push(DoctorCheck {
                name: format!("restore_task:{}", task.id),
                status: CheckStatus::Fail,
                detail: issues.join("; "),
            });
        } else {
            let checkdb_note = if task.verify_checkdb {
                task.checkdb_hour_utc.map_or_else(
                    || "verify_checkdb=on (after FULL)".to_string(),
                    |h| format!("verify_checkdb=on ({h:02}:00 {})", cfg.schedule_zone_name()),
                )
            } else {
                "verify_checkdb=off".to_string()
            };
            checks.push(DoctorCheck {
                name: format!("restore_task:{}", task.id),
                status: CheckStatus::Ok,
                detail: format!(
                    "Target connection '{}' online (source='{}', mode={:?}, {checkdb_note})",
                    task.target_connection_id, task.source_database, task.restore_mode
                ),
            });
        }
    }

    // 8. Verify standby_state.json integrity (matches scheduler fail-closed `load_checked`, #74).
    let dd_sb = cfg.data_dir.clone();
    let sb_res = tokio::task::spawn_blocking(move || {
        crate::standby::StandbyStateStore::load_checked(&dd_sb)
    })
    .await
    .unwrap_or_else(|e| Err(format!("standby state check panicked: {e}")));
    match sb_res {
        Ok(store) => {
            if lacks_main_server_password {
                let mirrors_work = cfg.restore_tasks.iter().filter(|t| t.enabled).all(|t| {
                    let databases = store.entries_for_task(&t.id);
                    !databases.is_empty()
                        && databases
                            .iter()
                            .all(|db| db.covered_until_utc.is_some() && db.last_error.is_none())
                });
                let (status, detail) = if mirrors_work {
                    (
                        CheckStatus::Ok,
                        "No archive password is stored and the last sync succeeded. It is only needed once the main server encrypts its backups",
                    )
                } else {
                    (
                        CheckStatus::Warn,
                        "No archive password is stored. If the main server encrypts its backups, save its password as DB2WORM_7Z_PASSWORD (standby wizard, step 3)",
                    )
                };
                checks.push(DoctorCheck {
                    name: "standby_archive_password".to_string(),
                    status,
                    detail: detail.to_string(),
                });
            }
            if !cfg.restore_tasks.is_empty() || !store.entries.is_empty() {
                checks.push(DoctorCheck {
                    name: "standby_state".to_string(),
                    status: CheckStatus::Ok,
                    detail: format!(
                        "standby_state.json readable ({} tracked database(s))",
                        store.entries.len()
                    ),
                });
            }
        }
        Err(err) => checks.push(DoctorCheck {
            name: "standby_state".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "standby_state.json is corrupt or unreadable (live standby mirroring is halted): {err}"
            ),
        }),
    }

    // 8b. Verify pending_uploads crash-recovery journal integrity & surface queued uploads
    let dd_pending = cfg.data_dir.clone();
    let pending_res = tokio::task::spawn_blocking(move || {
        crate::pipeline::list_pending_uploads_checked(&dd_pending, None, None)
            .map_err(|e| e.to_string())
    })
    .await
    .unwrap_or_else(|e| Err(format!("pending_uploads check panicked: {e}")));
    match pending_res {
        Ok(records) if records.is_empty() => checks.push(DoctorCheck {
            name: "pending_uploads".to_string(),
            status: CheckStatus::Ok,
            detail: "No pending crash-recovery uploads queued".to_string(),
        }),
        Ok(records) => {
            let mut db_names: Vec<String> = records
                .iter()
                .map(|r| r.database_name.clone())
                .collect();
            db_names.sort();
            db_names.dedup();
            checks.push(DoctorCheck {
                name: "pending_uploads".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "{} pending crash-recovery upload(s) awaiting replay (databases: {}) — next backup cycle will replay them before taking new LOGs",
                    records.len(),
                    db_names.join(", ")
                ),
            });
        }
        Err(err) => checks.push(DoctorCheck {
            name: "pending_uploads".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "pending_uploads journal is corrupt or unreadable (fail-closed LOG protection active): {err}"
            ),
        }),
    }

    let passed = checks.iter().all(|c| c.status != CheckStatus::Fail);
    DoctorReport {
        operation_id: op_id,
        passed,
        checks,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_mssql_doctor_config(
    host: &str,
    port: Option<u16>,
    instance_name: Option<&str>,
    windows_auth: bool,
    username: Option<&str>,
    password_env: Option<&str>,
    encrypt_connection: bool,
    trust_server_certificate: bool,
    ca_cert_path: Option<std::path::PathBuf>,
    secrets: &EffectiveSecrets,
) -> Result<MsSqlConfig, String> {
    let auth = if windows_auth {
        MsSqlAuth::WindowsIntegrated
    } else {
        let user = username.unwrap_or("").trim().to_string();
        if user.is_empty() {
            return Err("SQL Login selected but username is empty".to_string());
        }
        let pw = match password_env.map(str::trim) {
            Some("") => return Err("SQL Login selected but password_env is empty".to_string()),
            Some(env_name) => secrets.resolve(env_name).ok_or_else(|| {
                format!("Missing MS SQL password '{env_name}' (env or Secret Vault)")
            })?,
            None => secrets.resolve("DB2WORM_DB_PASSWORD").ok_or_else(|| {
                "Missing password_env (and DB2WORM_DB_PASSWORD is unset)".to_string()
            })?,
        };
        MsSqlAuth::SqlLogin {
            username: user,
            password: pw,
        }
    };
    let mut ms_cfg = MsSqlConfig {
        host: host.to_string(),
        port,
        instance_name: instance_name.map(str::to_string),
        auth,
        encrypt_connection,
        trust_server_certificate,
        ca_cert_path,
        hostname_in_certificate: None,
        connect_timeout_secs: 5,
        metadata_timeout_secs: 10,
        backup_timeout_secs: 30,
    };
    if ms_cfg.port.is_none() && ms_cfg.instance_name.is_none() {
        ms_cfg.port = Some(db2worm_db_mssql::DEFAULT_MSSQL_PORT);
    }
    Ok(ms_cfg)
}

/// Physical backups need the WAL that `archive_command` sends. When it fails, point-in-time
/// recovery ends there and PostgreSQL keeps all WAL until the disk is full.
fn pg_archiver_problem(state: &PgArchiverState, locale: Locale) -> Option<(CheckStatus, String)> {
    match (state, locale) {
        (PgArchiverState::Working, _) => None,
        (PgArchiverState::Off, Locale::De) => Some((
            CheckStatus::Warn,
            "PostgreSQL archiviert keine WAL-Dateien (archive_mode = off), deshalb sind nur die Zeitpunkte der Vollsicherungen wiederherstellbar. Die nötigen Zeilen für postgresql.conf zeigt der Backup-Job.".to_string(),
        )),
        (PgArchiverState::Off, Locale::En) => Some((
            CheckStatus::Warn,
            "PostgreSQL archives no WAL files (archive_mode = off), so only the times of the full backups can be restored. The backup job shows the lines for postgresql.conf.".to_string(),
        )),
        (PgArchiverState::Failing { wal_file, failed_count }, Locale::De) => Some((
            CheckStatus::Fail,
            format!(
                "Die WAL-Archivierung schlägt fehl: '{wal_file}', {failed_count} Fehlversuche. Neuere Zeitpunkte sind nicht wiederherstellbar, und pg_wal wächst, bis die Festplatte voll ist. Den Grund nennt das PostgreSQL-Protokoll. Unter Linux läuft archive_command als Benutzer postgres, der die Dateien von DB2WORM nicht lesen darf: Rufe auf dem PostgreSQL-Server `sudo db2worm wal-setup` auf und übernimm die angezeigte Zeile."
            ),
        )),
        (PgArchiverState::Failing { wal_file, failed_count }, Locale::En) => Some((
            CheckStatus::Fail,
            format!(
                "WAL archiving fails: '{wal_file}', {failed_count} failed attempts. Later points in time cannot be restored, and pg_wal grows until the disk is full. The PostgreSQL log names the reason. On Linux, archive_command runs as the user postgres, who may not read the files of DB2WORM: run `sudo db2worm wal-setup` on the PostgreSQL server and use the line it prints."
            ),
        )),
    }
}

/// Names databases without a backup job. `None` while the service has not listed any yet.
async fn check_backup_coverage(cfg: &DaemonConfig) -> Option<DoctorCheck> {
    let data_dir = cfg.data_dir.clone();
    let (known, standby) = tokio::task::spawn_blocking(move || {
        (
            KnownDatabases::load(&data_dir),
            crate::standby::StandbyStateStore::load(&data_dir),
        )
    })
    .await
    .ok()?;
    let servers = watched_connections(cfg)
        .into_iter()
        .filter(|c| known.servers.contains_key(&server_key(c)))
        .count();
    if servers == 0 {
        return None;
    }
    let unsaved = unsaved_databases(cfg, &known, &standby);
    let (ignored, open): (Vec<_>, Vec<_>) = unsaved.iter().partition(|d| d.is_ignored);
    let ignored_note = if ignored.is_empty() {
        String::new()
    } else {
        format!(" ({} deliberately left out)", ignored.len())
    };
    let (status, detail) = if open.is_empty() {
        (
            CheckStatus::Ok,
            format!(
                "Every database on {servers} server(s) belongs to an enabled backup job{ignored_note}"
            ),
        )
    } else {
        let names: Vec<String> = open
            .iter()
            .map(|d| format!("'{}' on '{}'", d.name, d.server_name))
            .collect();
        let system_note = if open.iter().any(|d| d.is_system) {
            " SQL Server keeps logins in 'master' and Agent jobs in 'msdb'."
        } else {
            ""
        };
        (
            CheckStatus::Warn,
            format!(
                "No enabled job backs up {}{ignored_note}.{system_note} Next step: select them in a backup job, or mark them under Settings -> Databases without backup",
                names.join(", ")
            ),
        )
    };
    Some(DoctorCheck {
        name: "backup_coverage".to_string(),
        status,
        detail,
    })
}

async fn check_database_target(
    db: &DatabaseTargetConfig,
    mode: OperatingMode,
    locale: Locale,
    secrets: &EffectiveSecrets,
) -> DoctorCheck {
    check_database_target_with_opts(
        db,
        mode,
        locale,
        secrets,
        true,
        mode == OperatingMode::Production && !db2worm_core::is_system_database(db.engine, &db.name),
        false,
    )
    .await
}

async fn check_database_target_with_opts(
    db: &DatabaseTargetConfig,
    _mode: OperatingMode,
    locale: Locale,
    secrets: &EffectiveSecrets,
    encrypt_connection: bool,
    requires_log: bool,
    verify_after_backup: bool,
) -> DoctorCheck {
    let check_name = format!("db:{}", db.name);
    match db.engine {
        DatabaseEngine::MsSql => {
            let ms_cfg = match build_mssql_doctor_config(
                &db.host,
                db.port,
                db.instance_name.as_deref(),
                db.windows_auth,
                db.username.as_deref(),
                db.password_env.as_deref(),
                encrypt_connection,
                db.trust_server_certificate,
                db.ca_cert_path.clone(),
                secrets,
            ) {
                Ok(c) => c,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: err,
                    };
                }
            };

            let mut client = match MsSqlClient::connect(&ms_cfg).await {
                Ok(c) => c,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL connection/login failed: {err}"),
                    };
                }
            };
            let dbs = match client.discover_databases().await {
                Ok(d) => d,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL database discovery failed: {err}"),
                    };
                }
            };
            let Some(info) = dbs.iter().find(|d| d.name.eq_ignore_ascii_case(&db.name)) else {
                return DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!(
                        "Database '{}' not found on SQL Server '{}'",
                        db.name, db.host
                    ),
                };
            };
            let planned_kind = if requires_log {
                BackupKind::Log
            } else {
                BackupKind::Full
            };
            if let Err(issue) = evaluate_database_readiness(info, planned_kind) {
                return DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("Readiness check failed: {issue}"),
                };
            }
            match client.check_backup_privileges(&db.name).await {
                Ok(true) => {}
                Ok(false) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!(
                            "SQL login lacks BACKUP DATABASE/LOG permission on '{}' (grant database role `db_backupoperator` on [{}]; keep server role on `public`)",
                            db.name, db.name
                        ),
                    };
                }
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("Failed to check backup privileges: {err}"),
                    };
                }
            }
            let meta_note = match client.check_metadata_permissions().await {
                Ok(perms) => {
                    if verify_after_backup && !perms.can_create_db {
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Job has `verify_after_backup = true` (RESTORE VERIFYONLY), which requires `CREATE DATABASE` in `master` for '{}'. Recommended least-privilege fix: disable `verify_after_backup` (keeps WITH CHECKSUM + msdb metadata + 7-Zip/SHA-256), or run `USE [master]; GRANT CREATE DATABASE TO [<login>];` (never `dbcreator`).",
                                db.name
                            ),
                        };
                    }
                    if !perms.can_read_msdb_metadata() && !perms.can_create_db {
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "SQL login lacks read-only `SELECT` on `msdb.dbo.backupset`, `msdb.dbo.backupmediafamily`, and `msdb.dbo.backupfile` (and has no `CREATE DATABASE` fallback) for '{}'. Grant read-only `SELECT` on those 3 `msdb` tables.",
                                db.name
                            ),
                        };
                    }
                    if perms.can_read_msdb_metadata() {
                        if verify_after_backup {
                            ", metadata=msdb+VERIFYONLY"
                        } else {
                            ", metadata=msdb-least-privilege"
                        }
                    } else {
                        ", metadata=RESTORE-HEADERONLY"
                    }
                }
                Err(_) => "",
            };
            let svc_note = client
                .inspect_server_services()
                .await
                .ok()
                .and_then(|svcs| {
                    svcs.into_iter()
                        .find(|s| s.service_name.to_ascii_uppercase().contains("SQL"))
                        .map(|s| format!(", account_class={}", s.account_class()))
                })
                .unwrap_or_default();
            DoctorCheck {
                name: check_name,
                status: CheckStatus::Ok,
                detail: format!(
                    "MS SQL online (recovery={}, size={} MiB{meta_note}{svc_note})",
                    info.recovery_model,
                    info.data_size_bytes / (1024 * 1024)
                ),
            }
        }
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            let port = db.port.unwrap_or(DEFAULT_POSTGRES_PORT);
            let password = match db
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(env_name) => match secrets.resolve(env_name) {
                    Some(secret) => Some(secret),
                    None => {
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Missing PostgreSQL password '{env_name}' (env or Secret Vault)"
                            ),
                        };
                    }
                },
                None => secrets.resolve("DB2WORM_DB_PASSWORD"),
            };
            let pg_cfg = PgConfig::new(
                db.host.clone(),
                port,
                db.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                password,
            )
            .with_command_timeout_secs(10)
            .with_tls(encrypt_connection, db.ca_cert_path.clone());
            let is_physical =
                db.pg_backup_mode == crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal;
            let tool_name = if is_physical {
                "pg_basebackup"
            } else {
                "pg_dump"
            };
            let ver = match check_pg_tool_version(&pg_cfg, tool_name).await {
                Ok(v) => v,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("PostgreSQL client tool `{tool_name}` unavailable: {err}"),
                    };
                }
            };
            // Verify real authentication + database presence via `psql` when available (#102).
            // Physical `pg_basebackup` targets back up the entire PostgreSQL cluster under the
            // configured cluster label, so `db.name` does not need to match a single `pg_database` row.
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => {
                    if is_physical {
                        if let Ok(state) = query_postgres_archiver_state(&pg_cfg).await
                            && let Some((status, detail)) = pg_archiver_problem(&state, locale)
                        {
                            return DoctorCheck {
                                name: check_name,
                                status,
                                detail,
                            };
                        }
                        DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Ok,
                            detail: format!(
                                "PostgreSQL authenticated for physical cluster pg_basebackup '{}' ({} user database(s), {ver})",
                                db.name,
                                dbs.len()
                            ),
                        }
                    } else if let Some(found) = dbs.iter().find(|d| d.name == db.name) {
                        // PostgreSQL database identifiers are case-sensitive (#39).
                        DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Ok,
                            detail: format!(
                                "PostgreSQL authenticated & database '{}' online ({} MiB, {ver})",
                                found.name,
                                found.size_bytes / (1024 * 1024)
                            ),
                        }
                    } else {
                        DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "PostgreSQL authenticated, but database '{}' was not found ({ver})",
                                db.name
                            ),
                        }
                    }
                }
                Err(PgError::ToolNotFound(_)) => {
                    let host = db.host.trim();
                    let addr = if host.contains(':') && !host.starts_with('[') {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    };
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect(&addr),
                    )
                    .await
                    {
                        Ok(Ok(_)) => DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Warn,
                            detail: format!(
                                "PostgreSQL TCP reachable at {addr} ({ver}), but `psql` is not installed to verify credentials"
                            ),
                        },
                        Ok(Err(err)) => DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!("Cannot reach PostgreSQL at {addr}: {err}"),
                        },
                        Err(_) => DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Timed out connecting to PostgreSQL at {addr} after 5s"
                            ),
                        },
                    }
                }
                Err(err) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("PostgreSQL authentication/discovery failed: {err}"),
                },
            }
        }
    }
}

async fn check_connection_target(
    conn: &DbmsConnectionConfig,
    secrets: &EffectiveSecrets,
) -> DoctorCheck {
    let check_name = format!("conn:{}", conn.id);
    match conn.engine {
        DatabaseEngine::MsSql => {
            let ms_cfg = match build_mssql_doctor_config(
                &conn.host,
                conn.port,
                conn.instance_name.as_deref(),
                conn.windows_auth,
                conn.username.as_deref(),
                conn.password_env.as_deref(),
                conn.encrypt_connection,
                conn.trust_server_certificate,
                conn.ca_cert_path.clone(),
                secrets,
            ) {
                Ok(c) => c,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: err,
                    };
                }
            };
            match MsSqlClient::connect(&ms_cfg).await {
                Ok(mut client) => match client.discover_databases().await {
                    Ok(dbs) => DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Ok,
                        detail: format!(
                            "MS SQL connection '{}' online ({} user database(s))",
                            conn.name,
                            dbs.len()
                        ),
                    },
                    Err(err) => DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL discovery failed: {err}"),
                    },
                },
                Err(err) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("MS SQL connection/login failed: {err}"),
                },
            }
        }
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
            let password = match conn
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(env_name) => match secrets.resolve(env_name) {
                    Some(secret) => Some(secret),
                    None => {
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Missing PostgreSQL password '{env_name}' (env or Secret Vault)"
                            ),
                        };
                    }
                },
                None => secrets.resolve("DB2WORM_DB_PASSWORD"),
            };
            let pg_cfg = PgConfig::new(
                conn.host.clone(),
                port,
                conn.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                password,
            )
            .with_command_timeout_secs(10)
            .with_tls(conn.encrypt_connection, conn.ca_cert_path.clone());
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Ok,
                    detail: format!(
                        "PostgreSQL connection '{}' online ({} user database(s))",
                        conn.name,
                        dbs.len()
                    ),
                },
                Err(err) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("PostgreSQL connection/discovery failed: {err}"),
                },
            }
        }
    }
}

async fn check_all_non_system_job_target(
    conn: &crate::jobs::DbmsConnectionConfig,
    job: &crate::jobs::BackupJobConfig,
    _mode: OperatingMode,
    requires_log: bool,
    secrets: &EffectiveSecrets,
) -> DoctorCheck {
    let check_name = format!("job_db:{}:*", job.id);
    match conn.engine {
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            let password = match conn
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(env_name) => match secrets.resolve(env_name) {
                    Some(secret) => Some(secret),
                    None => {
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "Missing PostgreSQL password '{env_name}' (env or Secret Vault)"
                            ),
                        };
                    }
                },
                None => secrets.resolve("DB2WORM_DB_PASSWORD"),
            };
            let pg_cfg = PgConfig::new(
                conn.host.clone(),
                conn.port.unwrap_or(DEFAULT_POSTGRES_PORT),
                conn.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                password,
            )
            .with_command_timeout_secs(10)
            .with_tls(conn.encrypt_connection, conn.ca_cert_path.clone());
            let ver = match check_pg_tool_version(&pg_cfg, "pg_dump").await {
                Ok(ver) => ver,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!(
                            "PostgreSQL AllNonSystem tool `pg_dump` unavailable: {err}"
                        ),
                    };
                }
            };
            if let Err(err) = check_pg_tool_version(&pg_cfg, "pg_restore").await {
                return DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!(
                        "PostgreSQL AllNonSystem tool `pg_restore` unavailable for dump verification: {err}"
                    ),
                };
            }
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => {
                    let (usable, skipped): (Vec<_>, Vec<_>) = dbs
                        .into_iter()
                        .filter(|d| d.name != "postgres")
                        .partition(|d| d.accepts_connections);
                    if !skipped.is_empty() && !job.options.ignore_offline_databases {
                        let names: Vec<String> = skipped.into_iter().map(|d| d.name).collect();
                        return DoctorCheck {
                            name: check_name,
                            status: CheckStatus::Warn,
                            detail: format!(
                                "These PostgreSQL databases accept no connection from this user, so every full backup reports them as failed: {}. Next step: grant CONNECT, or let the job skip offline databases",
                                names.join(", ")
                            ),
                        };
                    }
                    let user_count = usable.len();
                    DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Ok,
                        detail: format!(
                            "PostgreSQL AllNonSystem authenticated ({user_count} user database(s), {ver})"
                        ),
                    }
                }
                Err(PgError::ToolNotFound(_)) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Warn,
                    detail: format!(
                        "PostgreSQL AllNonSystem `pg_dump` & `pg_restore` ready ({ver}), but `psql` is not installed to verify credentials"
                    ),
                },
                Err(err) => DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!(
                        "PostgreSQL AllNonSystem authentication/discovery failed: {err}"
                    ),
                },
            }
        }
        DatabaseEngine::MsSql => {
            let ms_cfg = match build_mssql_doctor_config(
                &conn.host,
                conn.port,
                conn.instance_name.as_deref(),
                conn.windows_auth,
                conn.username.as_deref(),
                conn.password_env.as_deref(),
                conn.encrypt_connection,
                conn.trust_server_certificate,
                conn.ca_cert_path.clone(),
                secrets,
            ) {
                Ok(c) => c,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: err,
                    };
                }
            };
            let mut client = match MsSqlClient::connect(&ms_cfg).await {
                Ok(c) => c,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL AllNonSystem connect failed: {err}"),
                    };
                }
            };
            let dbs = match client.discover_databases().await {
                Ok(d) => d,
                Err(err) => {
                    return DoctorCheck {
                        name: check_name,
                        status: CheckStatus::Fail,
                        detail: format!("MS SQL AllNonSystem discovery failed: {err}"),
                    };
                }
            };
            let planned_kind = if requires_log {
                BackupKind::Log
            } else {
                BackupKind::Full
            };
            let mut issues = Vec::new();
            let mut checked = 0usize;
            for info in dbs.iter().filter(|d| {
                !matches!(
                    d.name.to_ascii_lowercase().as_str(),
                    "master" | "model" | "msdb" | "tempdb"
                ) && (!job.options.ignore_offline_databases
                    || d.state.eq_ignore_ascii_case("ONLINE"))
            }) {
                checked += 1;
                if let Err(issue) = evaluate_database_readiness(info, planned_kind) {
                    issues.push(format!("{}: {issue}", info.name));
                    continue;
                }
                if !matches!(client.check_backup_privileges(&info.name).await, Ok(true)) {
                    issues.push(format!(
                        "{}: lacks BACKUP DATABASE/LOG privilege (grant `db_backupoperator` or switch job to Selected databases)",
                        info.name
                    ));
                }
            }
            if let Ok(perms) = client.check_metadata_permissions().await {
                if job.options.verify_after_backup && !perms.can_create_db {
                    issues.push(
                        "verify_after_backup=true (RESTORE VERIFYONLY) requires CREATE DATABASE in master (disable verify_after_backup for least-privilege msdb mode)".to_string(),
                    );
                } else if !perms.can_read_msdb_metadata() && !perms.can_create_db {
                    issues.push(
                        "SQL login lacks read-only SELECT on msdb.dbo.backupset/backupmediafamily/backupfile (and has no CREATE DATABASE fallback)".to_string(),
                    );
                }
            }
            if !issues.is_empty() {
                DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Fail,
                    detail: format!("AllNonSystem check failed: {}", issues.join("; ")),
                }
            } else {
                DoctorCheck {
                    name: check_name,
                    status: CheckStatus::Ok,
                    detail: format!("MS SQL AllNonSystem verified {checked} user database(s)"),
                }
            }
        }
    }
}

/// Whether the folder could still be created. Below a file it cannot.
fn is_missing_folder(folder: &Path) -> bool {
    !folder.exists()
        && folder
            .ancestors()
            .find(|dir| dir.exists())
            .is_none_or(Path::is_dir)
}

/// The check does not create the folder: on a drive that is not connected it would end up on the
/// system drive and look fine.
fn missing_folder_text(label: &str, folder: &Path) -> String {
    format!(
        "{label} '{}' does not exist. Next step: if it is on another drive, connect the drive; otherwise nothing, the next backup creates the folder",
        folder.display()
    )
}

/// Whether the next full backup of each enabled job fits, and whether its copy folder is usable.
fn check_job_space(cfg: &DaemonConfig, op_id: OperationId) -> Vec<DoctorCheck> {
    let cat_path = cfg.data_dir.join("catalog.db");
    let catalog = cat_path
        .exists()
        .then(|| db2worm_catalog::CatalogStore::open(&cat_path).ok())
        .flatten();
    let mut checks = Vec::new();
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        if let Some(need) = crate::disk_need::staging_need(cfg, job, catalog.as_ref(), None) {
            let (required, free) = (need.required_gb(), need.available_gb());
            let place = need.dir.display();
            let (status, advice) = if need.is_short() {
                (
                    CheckStatus::Warn,
                    ". The backup would be refused. Next step: free up space or choose another temporary folder in the job",
                )
            } else {
                (CheckStatus::Ok, "")
            };
            checks.push(DoctorCheck {
                name: format!("job_space:{}", job.id),
                status,
                detail: format!(
                    "The next full backup of '{}' needs {required} GiB in '{place}', {free} GiB are free{advice}",
                    need.database
                ),
            });
        }
        if let Some(target) = job.local_copy_target() {
            let root = target.root.display();
            let probe_file = target.root.join(format!(".doctor_{op_id}.tmp"));
            let is_missing = is_missing_folder(&target.root);
            let written = if is_missing {
                Ok(())
            } else {
                std::fs::write(&probe_file, b"ok")
            };
            let _ = std::fs::remove_file(&probe_file);
            let conflict = crate::pipeline::local_copy_folder_conflict(
                cfg,
                job.options.temp_staging_dir.as_deref(),
                &target.root,
            );
            let (status, detail) = if let Some(conflict) = conflict {
                (
                    CheckStatus::Fail,
                    format!("Copy folder '{root}': {conflict}"),
                )
            } else if let Err(err) = written {
                (
                    CheckStatus::Fail,
                    format!(
                        "Copy folder '{root}' is not writable: {err}. Next step: check the drive and the permissions of the service"
                    ),
                )
            } else if let Some(service) = crate::disk_need::unencrypted_cloud_copy(job) {
                (
                    CheckStatus::Warn,
                    format!(
                        "Copy folder '{root}' belongs to {service}, but the job does not encrypt, so the databases are readable in the cloud. Next step: switch on encryption or choose another folder"
                    ),
                )
            } else if is_missing {
                (
                    CheckStatus::Warn,
                    missing_folder_text("Copy folder", &target.root),
                )
            } else {
                (CheckStatus::Ok, format!("Copy folder '{root}' is writable"))
            };
            checks.push(DoctorCheck {
                name: format!("job_copy_folder:{}", job.id),
                status,
                detail,
            });
        }
    }
    checks
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_core::NetworkProfile;
    use tempfile::tempdir;

    use super::*;

    #[tokio::test]
    async fn a_standby_needs_no_archive_password_while_its_syncs_work() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: true,
            ..Default::default()
        };
        cfg.server.role = ServerRole::Hotspare;
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.restore_tasks = vec![crate::jobs::RestoreMirrorTaskConfig {
            id: "mirror".to_string(),
            enabled: true,
            ..Default::default()
        }];
        let password_check = async |cfg: &DaemonConfig| {
            let report = run_doctor(cfg, Locale::En).await;
            assert!(
                report
                    .checks
                    .iter()
                    .any(|c| c.name == "secrets" && c.status == CheckStatus::Ok)
            );
            let check = report
                .checks
                .into_iter()
                .find(|c| c.name == "standby_archive_password");
            check.map(|c| c.status)
        };
        assert_eq!(password_check(&cfg).await, Some(CheckStatus::Warn));

        let synced = |last_error: Option<&str>| {
            let mut store = crate::standby::StandbyStateStore::default();
            store.upsert(crate::standby::StandbyDbState {
                covered_until_utc: Some(Utc::now()),
                last_error: last_error.map(str::to_string),
                ..crate::standby::StandbyDbState::empty(
                    "mirror",
                    "shop",
                    "shop",
                    "shop",
                    DatabaseEngine::MsSql,
                )
            });
            store.save(&cfg.data_dir).unwrap();
        };
        synced(None);
        assert_eq!(password_check(&cfg).await, Some(CheckStatus::Ok));
        synced(Some("is encrypted and needs the archive password"));
        assert_eq!(password_check(&cfg).await, Some(CheckStatus::Warn));
        crate::secrets::save_secret(&cfg.data_dir, "DB2WORM_7Z_PASSWORD", "Main-Server-1").unwrap();
        assert_eq!(password_check(&cfg).await, None);
    }

    #[tokio::test]
    async fn doctor_reports_all_barriers_fails_on_unreachable_db_and_missing_secrets() {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.smb_unc = None;

        let report = run_doctor(&cfg, Locale::En).await;
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "schedule" && c.status == CheckStatus::Ok)
        );
        assert!(report.checks.iter().any(|c| c.name == "network_gate"
            && matches!(c.status, CheckStatus::Ok | CheckStatus::Warn)
            && c.detail.contains("OfflineLan")));
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "storage" && c.status == CheckStatus::Ok)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.status == CheckStatus::Ok)
        );

        // Regression test for #64: unreachable SQL Server + missing password env var MUST fail doctor!
        let mut bad_db_cfg = cfg.clone();
        bad_db_cfg.databases.push(DatabaseTargetConfig {
            name: "UnreachableDB".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1),
            instance_name: None,
            username: Some("sa".to_string()),
            password_env: Some("DB2WORM_MISSING_DOCTOR_TEST_PW".to_string()),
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
        let bad_rep = run_doctor(&bad_db_cfg, Locale::En).await;
        assert!(!bad_rep.passed);
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "secrets" && c.status == CheckStatus::Fail)
        );
        assert!(
            bad_rep
                .checks
                .iter()
                .any(|c| c.name == "db:UnreachableDB" && c.status == CheckStatus::Fail)
        );

        // When encrypt_archives = true and DB2WORM_7Z_PASSWORD is missing, doctor MUST Fail (#58)!
        if std::env::var("DB2WORM_7Z_PASSWORD")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            let mut enc_cfg = cfg;
            enc_cfg.encrypt_archives = true;
            let enc_report = run_doctor(&enc_cfg, Locale::En).await;
            assert!(!enc_report.passed);
            assert!(
                enc_report
                    .checks
                    .iter()
                    .any(|c| c.name == "secrets" && c.status == CheckStatus::Fail)
            );
        }

        // Regression test for #102: doctor audits multi-server connections, jobs, restore_tasks & SMTP secrets!
        let mut ms_cfg = DaemonConfig {
            data_dir: dir.path().join("data_ms"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            encrypt_archives: false,
            ..Default::default()
        };
        ms_cfg.storage.local_path = Some(dir.path().join("nas_ms"));
        ms_cfg.storage.smb_unc = None;
        ms_cfg.connections.push(DbmsConnectionConfig {
            id: "sql-primary".to_string(),
            name: "Primary SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1),
            instance_name: None,
            windows_auth: false,
            username: Some("sa".to_string()),
            password_env: Some("DB2WORM_MISSING_CONN_PW".to_string()),
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        ms_cfg.jobs.push(crate::jobs::BackupJobConfig {
            id: "erp-daily".to_string(),
            name: "ERP Daily".to_string(),
            enabled: true,
            connection_id: "sql-primary".to_string(),
            ..Default::default()
        });
        ms_cfg.jobs[0].compression.encrypt = true;
        ms_cfg.jobs[0].compression.password_env = "DB2WORM_MISSING_JOB_PW".to_string();
        ms_cfg
            .restore_tasks
            .push(crate::jobs::RestoreMirrorTaskConfig {
                id: "standby-1".to_string(),
                name: "Standby Mirror".to_string(),
                enabled: true,
                target_connection_id: "sql-primary".to_string(),
                ..Default::default()
            });
        ms_cfg.notify.smtp = Some(db2worm_notify::SmtpConfig {
            host: "smtp.example.test".to_string(),
            port: 587,
            username: "alerts@example.test".to_string(),
            password: None,
            from: "alerts@example.test".to_string(),
            to: vec!["ops@example.test".to_string()],
            tls_mode: db2worm_notify::SmtpTlsMode::Auto,
        });
        let ms_rep = run_doctor(&ms_cfg, Locale::En).await;
        assert!(!ms_rep.passed);
        assert!(ms_rep.checks.iter().any(|c| c.name == "config"
            && c.status == CheckStatus::Ok
            && c.detail.contains("1 enabled job")));
        assert!(ms_rep.checks.iter().any(|c| c.name == "job:erp-daily"));
        assert!(
            ms_rep
                .checks
                .iter()
                .any(|c| c.name == "conn:sql-primary" && c.status == CheckStatus::Fail)
        );
        // Because conn:sql-primary failed live connectivity, restore_task:standby-1 MUST also Fail (#125)!
        assert!(
            ms_rep
                .checks
                .iter()
                .any(|c| c.name == "restore_task:standby-1" && c.status == CheckStatus::Fail)
        );
        let secrets_chk = ms_rep.checks.iter().find(|c| c.name == "secrets").unwrap();
        assert_eq!(secrets_chk.status, CheckStatus::Fail);
        assert!(secrets_chk.detail.contains("DB2WORM_MISSING_CONN_PW"));
        assert!(secrets_chk.detail.contains("DB2WORM_MISSING_JOB_PW"));
        assert!(secrets_chk.detail.contains("DB2WORM_SMTP_PASSWORD"));

        // Corrupt Secret Vault MUST fail doctor explicitly instead of being silently ignored (#125).
        std::fs::create_dir_all(&ms_cfg.data_dir).unwrap();
        std::fs::write(vault_file_path(&ms_cfg.data_dir), "{corrupt-vault").unwrap();
        let corrupt_rep = run_doctor(&ms_cfg, Locale::En).await;
        assert!(
            corrupt_rep
                .checks
                .iter()
                .any(|c| c.name == "secret_vault" && c.status == CheckStatus::Fail)
        );

        // Dedicated Hotspare role pauses backup schedule & runs Read-Only WORM storage check cleanly!
        let hs_tmp = tempfile::tempdir().unwrap();
        let hs_worm = hs_tmp.path().join("worm");
        std::fs::create_dir_all(hs_worm.join("DB2WORM")).unwrap();
        let mut hs_cfg = DaemonConfig {
            data_dir: hs_tmp.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..Default::default()
        };
        hs_cfg.server.role = ServerRole::Hotspare;
        hs_cfg.storage.local_path = Some(hs_worm);
        hs_cfg.storage.smb_unc = None;
        let hs_rep = run_doctor(&hs_cfg, Locale::En).await;
        assert!(hs_rep.checks.iter().any(|c| c.name == "schedule"
            && c.status == CheckStatus::Ok
            && c.detail.contains("hotspare")));
        assert!(hs_rep.checks.iter().any(|c| c.name == "storage"
            && c.status == CheckStatus::Ok
            && c.detail.contains("Read-only WORM source verified")));
        assert!(
            hs_rep
                .checks
                .iter()
                .any(|c| c.name == "web_ui_bind_guard" && c.status == CheckStatus::Ok)
        );

        // Bind-guard check MUST Fail on wildcard 0.0.0.0 under tailscale_strict AND on remote bind without admin token!
        let mut bad_bind_cfg = hs_cfg.clone();
        bad_bind_cfg.network_profile = NetworkProfile::TailscaleStrict;
        bad_bind_cfg.bind_addr = "0.0.0.0:8742".to_string();
        let bad_bind_rep = run_doctor(&bad_bind_cfg, Locale::En).await;
        assert!(
            bad_bind_rep
                .checks
                .iter()
                .any(|c| c.name == "web_ui_bind_guard" && c.status == CheckStatus::Fail)
        );

        if std::env::var("DB2WORM_ADMIN_TOKEN")
            .ok()
            .is_none_or(|v| v.trim().is_empty())
        {
            let mut remote_no_auth = hs_cfg.clone();
            remote_no_auth.bind_addr = "100.64.0.9:8742".to_string();
            let no_auth_rep = run_doctor(&remote_no_auth, Locale::En).await;
            assert!(
                no_auth_rep
                    .checks
                    .iter()
                    .any(|c| c.name == "web_ui_bind_guard"
                        && c.status == CheckStatus::Fail
                        && c.detail.contains("db2wormd auth set"))
            );

            crate::secrets::save_admin_token_in_vault(
                &remote_no_auth.data_dir,
                "DoctorTestAdminToken!2026",
            )
            .unwrap();
            let with_auth_rep = run_doctor(&remote_no_auth, Locale::En).await;
            assert!(
                with_auth_rep
                    .checks
                    .iter()
                    .any(|c| c.name == "web_ui_bind_guard"
                        && c.status == CheckStatus::Ok
                        && c.detail.contains("vault"))
            );
        }

        // Issue #74: corrupt standby_state.json, empty Selected job, and invalid config via load_unvalidated.
        let b5_dir = tempfile::tempdir().unwrap();
        let mut b5_cfg = DaemonConfig {
            data_dir: b5_dir.path().to_path_buf(),
            ..Default::default()
        };
        b5_cfg.storage.local_path = Some(b5_dir.path().join("worm"));
        b5_cfg.storage.retention_days = 365_001; // invalid config
        b5_cfg.connections.push(crate::jobs::DbmsConnectionConfig {
            id: "c1".to_string(),
            name: "Local".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1),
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
        b5_cfg.jobs.push(crate::jobs::BackupJobConfig {
            id: "empty-sel".to_string(),
            name: "Empty Selected".to_string(),
            connection_id: "c1".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: Vec::new(),
            enabled: true,
            ..Default::default()
        });
        std::fs::write(b5_dir.path().join("standby_state.json"), b"{corrupt").unwrap();
        let b5_rep = run_doctor(&b5_cfg, Locale::En).await;
        assert!(!b5_rep.passed);
        assert!(
            b5_rep
                .checks
                .iter()
                .any(|c| c.name == "config" && c.status == CheckStatus::Fail)
        );
        assert!(
            b5_rep
                .checks
                .iter()
                .any(|c| c.name == "job_db:empty-sel" && c.status == CheckStatus::Fail)
        );
        assert!(
            b5_rep
                .checks
                .iter()
                .any(|c| c.name == "standby_state" && c.status == CheckStatus::Fail)
        );
    }

    #[tokio::test]
    async fn doctor_warns_on_unencrypted_policy_and_rejects_unsafe_staging_acl_overlap() {
        let dir = tempdir().unwrap();
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(worm_dir.join("DB2WORM")).unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir);
        cfg.storage.smb_unc = None;
        cfg.connections.push(crate::jobs::DbmsConnectionConfig {
            id: "local-sql".to_string(),
            name: "Local SQL".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: Some("WAWISERVER".to_string()),
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        let mut job = crate::jobs::BackupJobConfig {
            id: "job-unsafe-stage".to_string(),
            name: "Unsafe Staging".to_string(),
            connection_id: "local-sql".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["eazybusiness".to_string()],
            enabled: true,
            ..Default::default()
        };
        job.compression.encrypt = false;
        // Deliberately point temp_staging_dir at data_dir itself -> staging_acl MUST Fail!
        job.options.temp_staging_dir = Some(data_dir);
        cfg.jobs.push(job);

        let rep = run_doctor(&cfg, Locale::En).await;
        // Missing DB2WORM_7Z_PASSWORD must NOT fail `secrets` when encryption is off
        assert!(
            rep.checks
                .iter()
                .any(|c| c.name == "secrets" && c.status == CheckStatus::Ok),
            "unencrypted job should not fail secrets check: {:?}",
            rep.checks
        );
        assert!(
            rep.checks
                .iter()
                .any(|c| c.name == "encryption_policy" && c.status == CheckStatus::Warn),
            "unencrypted policy should emit Warn check: {:?}",
            rep.checks
        );
        assert!(
            rep.checks.iter().any(|c| c.name == "staging_acl"
                && c.status == CheckStatus::Fail
                && c.detail.contains("Secret Vault")),
            "overlapping staging/data_dir must fail staging_acl: {:?}",
            rep.checks
        );
    }

    #[tokio::test]
    async fn doctor_options_support_transient_overrides_and_block_unsaved_endpoint_exfiltration() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: true,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir);
        cfg.storage.smb_unc = None;
        cfg.storage.quota_gb = 500;
        cfg.storage.worm_lock_days = 14;
        cfg.connections.push(crate::jobs::DbmsConnectionConfig {
            id: "draft-sql".to_string(),
            name: "Draft SQL".to_string(),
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
            sql_server_staging_dir: Some(std::path::PathBuf::from("/var/opt/mssql/staging")),
            enabled: true,
        });

        let mut draft_job = crate::jobs::BackupJobConfig {
            id: "draft-job".to_string(),
            name: "Draft Job".to_string(),
            connection_id: "draft-sql".to_string(),
            selection_mode: DatabaseSelectionMode::Selected,
            selected_databases: vec!["eazybusiness".to_string()],
            estimated_db_size_gb: Some(136),
            enabled: true,
            ..Default::default()
        };
        draft_job.compression.encrypt = true;
        cfg.jobs.push(draft_job);

        let mut opts = DoctorRunOptions {
            storage_exfil_block_reason: Some(
                "SMB target differs from saved configuration (#92)".to_string(),
            ),
            db_exfil_block_reason: Some(
                "Database target differs from saved configuration (#92)".to_string(),
            ),
            ..Default::default()
        };
        // Verify transient secret override preserves leading/trailing whitespace verbatim
        opts.secret_overrides.insert(
            "DB2WORM_7Z_PASSWORD".to_string(),
            SecretString::new("  transient-wizard-key  "),
        );
        opts.blocked_stored_keys
            .insert("DB2WORM_DB_PASSWORD".to_string());

        let eff = EffectiveSecrets::new(SecretVault::default(), &opts);
        assert_eq!(
            eff.resolve("DB2WORM_7Z_PASSWORD").unwrap().expose(),
            "  transient-wizard-key  "
        );
        assert!(eff.resolve("DB2WORM_DB_PASSWORD").is_none());

        let rep = run_doctor_with_options(&cfg, Locale::En, &opts).await;
        assert!(
            rep.checks.iter().any(|c| c.name == "storage"
                && c.status == CheckStatus::Fail
                && c.detail.contains("#92")),
            "storage exfil guard should fail without opening backend: {:?}",
            rep.checks
        );
        assert!(
            rep.checks.iter().any(|c| c.name == "conn:draft-sql"
                && c.status == CheckStatus::Fail
                && c.detail.contains("#92")),
            "db exfil guard should fail without connecting: {:?}",
            rep.checks
        );
        // Transient DB2WORM_7Z_PASSWORD override satisfied 7z check, while blocked DB2WORM_DB_PASSWORD is reported missing
        let sec = rep.checks.iter().find(|c| c.name == "secrets").unwrap();
        assert_eq!(sec.status, CheckStatus::Fail);
        assert!(sec.detail.contains("DB2WORM_DB_PASSWORD"));
        assert!(!sec.detail.contains("DB2WORM_7Z_PASSWORD"));
        assert!(
            rep.checks.iter().any(|c| c.name == "worm_locked_space"
                && c.detail.contains("~952 GiB locked over 14d")
                && c.detail.contains("estimated DB size")),
            "estimated_db_size_gb should feed worm_locked_space projection: {:?}",
            rep.checks
        );
    }

    #[tokio::test]
    async fn doctor_surfaces_smb_transport_encryption_and_remote_verify_checks() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();

        // 1. Local/SMB `SizeAndManifestOnly` surfaces Warn recommending NAS `db2worm-watch`
        let mut local_cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        local_cfg.storage.local_path = Some(worm_dir);
        local_cfg.storage.smb_unc = None;
        local_cfg.storage.remote_verify_mode = RemoteVerifyMode::SizeAndManifestOnly;
        let rep_local = run_doctor(&local_cfg, Locale::En).await;
        assert!(
            rep_local.checks.iter().any(|c| c.name == "remote_verify"
                && c.status == CheckStatus::Warn
                && c.detail.contains("db2worm-watch")),
            "expected remote_verify Warn for local/SMB SizeAndManifestOnly: {:?}",
            rep_local.checks
        );

        // 2. S3 `SizeAndManifestOnly` reports Ok because S3 enforces server-side SHA-256
        let mut s3_cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        s3_cfg.storage.local_path = None;
        s3_cfg.storage.smb_unc = None;
        s3_cfg.storage.s3_endpoint = Some("https://s3.eu-central-1.amazonaws.com".to_string());
        s3_cfg.storage.s3_bucket = Some("worm-bucket".to_string());
        s3_cfg.storage.remote_verify_mode = RemoteVerifyMode::SizeAndManifestOnly;
        let rep_s3 = run_doctor_with_options(
            &s3_cfg,
            Locale::En,
            &DoctorRunOptions {
                storage_exfil_block_reason: Some("skip live S3".to_string()),
                ..Default::default()
            },
        )
        .await;
        assert!(
            rep_s3.checks.iter().any(|c| c.name == "remote_verify"
                && c.status == CheckStatus::Ok
                && c.detail.contains("x-amz-checksum-sha256")),
            "expected remote_verify Ok for S3: {:?}",
            rep_s3.checks
        );

        // 3. SMB `AutoInTailscale` under `TailscaleStrict` + literal Tailscale IP reports Ok when
        //    archive encryption is active, Warn when archive encryption is disabled, and Warn when
        //    invalidly paired with `OfflineLan`.
        let mut smb_enc = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::TailscaleStrict,
            encrypt_archives: true,
            ..Default::default()
        };
        smb_enc.storage.local_path = None;
        smb_enc.storage.smb_unc = Some(r"\\100.64.10.20\sqlbackup".to_string());
        smb_enc.storage.smb_transport_encryption = SmbTransportEncryption::AutoInTailscale;
        let skip_opts = DoctorRunOptions {
            storage_exfil_block_reason: Some("skip live SMB".to_string()),
            ..Default::default()
        };
        let rep_enc = run_doctor_with_options(&smb_enc, Locale::En, &skip_opts).await;
        assert!(
            rep_enc.checks.iter().any(|c| c.name == "storage_transport"
                && c.status == CheckStatus::Ok
                && c.detail.contains("auto_in_tailscale")),
            "expected storage_transport Ok: {:?}",
            rep_enc.checks
        );
        assert!(
            rep_enc.checks.iter().any(|c| c.name == "smb3_streaming"
                && c.status == CheckStatus::Ok
                && c.detail.contains("adaptive_large_mtu=true")
                && c.detail.contains("parallel_streams=2")),
            "expected smb3_streaming Ok: {:?}",
            rep_enc.checks
        );

        let mut smb_plain = smb_enc.clone();
        smb_plain.encrypt_archives = false;
        let rep_plain = run_doctor_with_options(&smb_plain, Locale::En, &skip_opts).await;
        assert!(
            rep_plain
                .checks
                .iter()
                .any(|c| c.name == "storage_transport"
                    && c.status == CheckStatus::Warn
                    && c.detail.contains("archive encryption is disabled")),
            "expected storage_transport Warn when archive encryption disabled: {:?}",
            rep_plain.checks
        );

        let mut smb_offline = smb_enc.clone();
        smb_offline.network_profile = NetworkProfile::OfflineLan;
        let rep_off = run_doctor_with_options(&smb_offline, Locale::En, &skip_opts).await;
        assert!(
            rep_off.checks.iter().any(|c| c.name == "storage_transport"
                && c.status == CheckStatus::Warn
                && c.detail.contains("runtime guard enforces required")),
            "expected storage_transport Warn when runtime guard overrides invalid OfflineLan combo: {:?}",
            rep_off.checks
        );
    }

    #[test]
    fn job_space_and_copy_folder_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            ..DaemonConfig::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        cfg.storage.subdir = String::new();
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        let mut job = crate::jobs::BackupJobConfig {
            id: "j".to_string(),
            enabled: true,
            selected_databases: vec!["shop".to_string()],
            ..crate::jobs::BackupJobConfig::default()
        };
        job.selection_mode = crate::jobs::DatabaseSelectionMode::Selected;
        job.compression.encrypt = false;
        cfg.jobs.push(job);
        assert!(check_job_space(&cfg, OperationId::new()).is_empty());

        std::fs::create_dir(dir.path().join("copies")).unwrap();
        cfg.server.min_free_disk_gb = 0;
        for (size, status) in [(1, CheckStatus::Ok), (1_000_000, CheckStatus::Warn)] {
            cfg.jobs[0].estimated_db_size_gb = Some(size);
            let checks = check_job_space(&cfg, OperationId::new());
            assert_eq!(checks[0].name, "job_space:j");
            assert_eq!(checks[0].status, status, "{}", checks[0].detail);
        }
        for (folder, status, text) in [
            ("copies", CheckStatus::Ok, "is writable"),
            ("unplugged/copies", CheckStatus::Warn, "does not exist"),
            ("OneDrive", CheckStatus::Warn, "does not encrypt"),
            ("nas/x", CheckStatus::Fail, "inside the backup storage"),
            ("file/x", CheckStatus::Fail, "not writable"),
        ] {
            cfg.jobs[0].options.local_backup_copy_dir = Some(dir.path().join(folder));
            let checks = check_job_space(&cfg, OperationId::new());
            assert_eq!(checks[1].status, status, "{}", checks[1].detail);
            assert!(checks[1].detail.contains(text), "{}", checks[1].detail);
        }
        assert!(!dir.path().join("unplugged").exists());
    }

    #[tokio::test]
    async fn doctor_pending_uploads_reports_ok_warn_and_fail_on_corrupt_json() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let worm_dir = dir.path().join("worm");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&worm_dir).unwrap();

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            network_profile: NetworkProfile::OfflineLan,
            ..Default::default()
        };
        cfg.storage.local_path = Some(worm_dir);
        cfg.storage.smb_unc = None;

        // 1. Clean state -> Ok
        let rep_ok = run_doctor(&cfg, Locale::En).await;
        assert!(
            rep_ok
                .checks
                .iter()
                .any(|c| c.name == "pending_uploads" && c.status == CheckStatus::Ok),
            "expected pending_uploads Ok when empty: {:?}",
            rep_ok.checks
        );

        // 2. Valid queued pending upload -> Warn with DB name
        let pending_dir = data_dir.join("pending_uploads");
        std::fs::create_dir_all(&pending_dir).unwrap();
        let rec = crate::pipeline::PendingUploadRecord {
            backup_id: db2worm_core::BackupId::new(),
            database_name: "OrdersDB".to_string(),
            engine: DatabaseEngine::MsSql,
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            staging_dir: data_dir.join("staging").join("op1"),
            local_native_path: data_dir.join("staging").join("op1").join("OrdersDB.trn"),
            original_file_name: "OrdersDB.trn".to_string(),
            original_size_bytes: 1024,
            sidecar_files: Vec::new(),
            mssql_lsn: None,
            source_id: None,
            pg_globals_status: None,
            pg_pitr: None,
            archive_format: crate::jobs::ArchiveFormat::SevenZip,
            subfolder_per_database: true,
            local_archive_path: None,
            local_recovery_sidecar_path: None,
            lzlab_profile: db2worm_core::LzLabProfile::Compact,
            lzlab_codec: db2worm_core::LzLabCodec::Zstd,
            lzlab_zstd_level: db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL,
            lzlab_threads: None,
            recovery_parity_k: None,
            manifest: None,
            local_copy: None,
            server_free_bytes: 10 * GIB,
            created_at_utc: Utc::now(),
        };
        std::fs::write(
            pending_dir.join("rec1.json"),
            serde_json::to_string(&rec).unwrap(),
        )
        .unwrap();
        let rep_warn = run_doctor(&cfg, Locale::En).await;
        assert!(
            rep_warn.checks.iter().any(|c| c.name == "pending_uploads"
                && c.status == CheckStatus::Warn
                && c.detail.contains("OrdersDB")),
            "expected pending_uploads Warn listing OrdersDB: {:?}",
            rep_warn.checks
        );

        // 3. Corrupt JSON journal -> Fail
        std::fs::write(pending_dir.join("corrupt.json"), "{broken json").unwrap();
        let rep_fail = run_doctor(&cfg, Locale::En).await;
        assert!(
            rep_fail
                .checks
                .iter()
                .any(|c| c.name == "pending_uploads" && c.status == CheckStatus::Fail),
            "expected pending_uploads Fail on corrupt JSON: {:?}",
            rep_fail.checks
        );
    }

    #[tokio::test]
    async fn doctor_storage_transport_warns_when_named_job_is_unencrypted_despite_legacy_flag() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().to_path_buf(),
            network_profile: NetworkProfile::TailscaleStrict,
            tailscale_target_ip: Some("100.64.0.10".to_string()),
            encrypt_archives: true, // legacy default must NOT mask unencrypted named jobs
            ..Default::default()
        };
        cfg.storage.local_path = None;
        cfg.storage.smb_unc = Some(r"\\100.64.0.10\sqlbackup".to_string());
        cfg.storage.smb_username = Some("backup".to_string());
        cfg.storage.smb_transport_encryption = SmbTransportEncryption::AutoInTailscale;
        let mut job = crate::jobs::BackupJobConfig {
            id: "j-unenc".to_string(),
            name: "Unencrypted LZL".to_string(),
            connection_id: "c1".to_string(),
            enabled: true,
            ..Default::default()
        };
        job.compression.format = crate::jobs::ArchiveFormat::None;
        job.compression.encrypt = false;
        cfg.jobs = vec![job];

        let rep = run_doctor(&cfg, Locale::En).await;
        assert!(
            rep.checks.iter().any(|c| {
                c.name == "storage_transport"
                    && c.status == CheckStatus::Warn
                    && c.detail.contains("archive encryption is disabled")
            }),
            "expected storage_transport Warn for unencrypted named job: {:?}",
            rep.checks
        );
    }
}
