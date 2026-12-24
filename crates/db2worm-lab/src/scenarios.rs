use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use chrono::{DateTime, Duration, Timelike, Utc};
use db2worm_catalog::{CatalogStore, RestoreTestRecord, RunProfileRow};
use db2worm_core::{
    AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, Locale,
    MANIFEST_FILE_SUFFIX, MANIFEST_SCHEMA_VERSION, MsSqlLogicalFile, MsSqlLsnMetadata,
    NetworkProfile, OperationId, PART_FILE_SUFFIX, PgGlobalsStatus, PgPitrMetadata,
    WormProtectionLevel, sanitize_identifier, sha256_file,
};
use db2worm_daemon::{
    ActionRunSummary, AppState, ArchiveFormat, BackupJobConfig, BenchmarkProfileSpec,
    BenchmarkSampleSource, BrokenChainBehavior, ChosenBenchmarkSetting, CompressionBenchmarkRecord,
    CompressionBenchmarkStore, CompressionOptions, CompressionPriority, DaemonConfig,
    DatabaseSelectionMode, DatabaseTargetConfig, DbmsConnectionConfig, DetectedEngineKind,
    JobOptionsConfig, JobScheduleConfig, OperatingMode, PendingUploadRecord, PostgreSqlBackupMode,
    RestoreMirrorMode, RestoreMirrorTaskConfig, ScheduledAction, ServerRole, StandbyDbState,
    StandbyStateStore, Theme, UploadAbBenchmarkReport, UploadBenchmarkRunResult,
    UploadBenchmarkStore, UploadSpeedEstimate, UploadSpeedSource, WatcherStatusSnapshot,
    add_time_estimates, build_router, capture_config_snapshot, compute_profile_metrics,
    diagnose_upload_bottleneck, format_spec_label, make_detected, save_admin_token_in_vault,
    save_observed_worm_level, save_secret, select_recommendation,
};
use db2worm_storage::{NasVendorProfile, Smb3NegotiatedInfo, TransferDirection};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

/// Demo-only admin token used exclusively in the ephemeral local `remote-auth-login` lab scenario.
pub const LAB_DEMO_ADMIN_TOKEN: &str = "db2worm-lab-demo-token-2026";
/// Demo-only archive encryption password (`DB2WORM_7Z_PASSWORD`) seeded in non-empty lab presets
/// so operators can live-test the in-memory Recovery-Key Verifier in Settings and Setup Wizard 1.
pub const LAB_DEMO_ARCHIVE_PASSWORD: &str = "LabDemo7zKey!2026-NotProd";

/// Prebuilt interactive test scenarios for exercising every DB2WORM UI state and edge case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ScenarioId {
    FreshInstall,
    HealthyBackup,
    BrokenChainAlert,
    HotspareStandby,
    DisasterRecovery,
    RemoteAuthLogin,
    MultiServerEnterprise,
    WindowsProdSafeOnboarding,
    PgPhysicalPitr,
}

impl ScenarioId {
    pub const ALL: &'static [Self] = &[
        Self::FreshInstall,
        Self::HealthyBackup,
        Self::BrokenChainAlert,
        Self::HotspareStandby,
        Self::DisasterRecovery,
        Self::RemoteAuthLogin,
        Self::MultiServerEnterprise,
        Self::WindowsProdSafeOnboarding,
        Self::PgPhysicalPitr,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FreshInstall => "fresh-install",
            Self::HealthyBackup => "healthy-backup",
            Self::BrokenChainAlert => "broken-chain-alert",
            Self::HotspareStandby => "hotspare-standby",
            Self::DisasterRecovery => "disaster-recovery",
            Self::RemoteAuthLogin => "remote-auth-login",
            Self::MultiServerEnterprise => "multi-server-enterprise",
            Self::WindowsProdSafeOnboarding => "windows-prod-safe-onboarding",
            Self::PgPhysicalPitr => "pg-physical-pitr",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fresh-install" | "fresh" => Ok(Self::FreshInstall),
            "healthy-backup" | "healthy" => Ok(Self::HealthyBackup),
            "broken-chain-alert" | "broken" => Ok(Self::BrokenChainAlert),
            "hotspare-standby" | "hotspare" => Ok(Self::HotspareStandby),
            "disaster-recovery" | "disaster" => Ok(Self::DisasterRecovery),
            "remote-auth-login" | "auth" => Ok(Self::RemoteAuthLogin),
            "multi-server-enterprise" | "enterprise" => Ok(Self::MultiServerEnterprise),
            "windows-prod-safe-onboarding" | "windows-prod" | "win-prod" => {
                Ok(Self::WindowsProdSafeOnboarding)
            }
            "pg-physical-pitr" | "pg-pitr" | "pitr" => Ok(Self::PgPhysicalPitr),
            other => Err(format!(
                "Unknown scenario '{other}'. Valid values: fresh-install, healthy-backup, broken-chain-alert, hotspare-standby, disaster-recovery, remote-auth-login, multi-server-enterprise, windows-prod-safe-onboarding, pg-physical-pitr"
            )),
        }
    }

    #[must_use]
    pub const fn meta(self) -> ScenarioMeta {
        match self {
            Self::FreshInstall => ScenarioMeta {
                id: self,
                title_en: "Fresh Install (First-Run Setup)",
                title_de: "Frische Installation (Ersteinrichtung)",
                summary_en: "Empty Test Mode daemon showing the 3-Wizard Setup banner and clean Settings/Vault.",
                summary_de: "Leerer Dienst im Testmodus mit 3-Assistenten-Banner und frischer Konfiguration.",
                recommended_path: "/setup",
            },
            Self::HealthyBackup => ScenarioMeta {
                id: self,
                title_en: "Healthy Production Backup",
                title_de: "Gesunder Produktiv-Backup-Server",
                summary_en: "MS SQL + PostgreSQL FULL/DIFF/LOG chains, verified WORM Synology share, PASS CHECKDB & forecast.",
                summary_de: "MS SQL + PostgreSQL FULL/DIFF/LOG-Ketten, verifizierter WORM-Speicher, PASS CHECKDB & Prognose.",
                recommended_path: "/",
            },
            Self::BrokenChainAlert => ScenarioMeta {
                id: self,
                title_en: "Broken LSN Chain & WORM Warnings",
                title_de: "Defekte LSN-Kette & WORM-Warnungen",
                summary_en: "Injects an LSN gap on ERP_Finance, 2 locked .part files, 1 pending LOG & a FAILED CHECKDB.",
                summary_de: "Simuliert eine LSN-Lücke, 2 gesperrte .part-Dateien, 1 ausstehenden LOG-Upload & fehlgeschlagenen CHECKDB.",
                recommended_path: "/restore?db=ERP_Finance",
            },
            Self::HotspareStandby => ScenarioMeta {
                id: self,
                title_en: "Dedicated Hotspare & CHECKDB",
                title_de: "Dedizierter Hotspare & CHECKDB",
                summary_en: "ServerRole=hotspare synced from Read-Only WORM with nightly DBCC CHECKDB pass + corruption alert.",
                summary_de: "ServerRole=hotspare mit Read-Only-WORM-Sync, nächtlichem DBCC CHECKDB (OK + Korruptions-Alarm).",
                recommended_path: "/restore",
            },
            Self::DisasterRecovery => ScenarioMeta {
                id: self,
                title_en: "Zero-Catalog Disaster Recovery",
                title_de: "Disaster Recovery ohne Katalog",
                summary_en: "Empty local SQLite catalog pointed at a populated WORM share — test NAS reconstruction & DR Wizard.",
                summary_de: "Leerer lokaler SQLite-Katalog auf befülltem WORM-Speicher — ideal für Rekonstruktion & Notfall-Assistent.",
                recommended_path: "/setup#wizard-disaster",
            },
            Self::RemoteAuthLogin => ScenarioMeta {
                id: self,
                title_en: "Headless Linux + Vault Admin Auth",
                title_de: "Headless-Linux + Tresor-Login",
                summary_en: "Enforces Vault-stored admin token login, session cookies, CSRF & brute-force rate limiting.",
                summary_de: "Erzwingt Anmeldung per Tresor-Admin-Token inkl. Session-Cookies, CSRF & Brute-Force-Schutz.",
                recommended_path: "/login",
            },
            Self::MultiServerEnterprise => ScenarioMeta {
                id: self,
                title_en: "Multi-Server Enterprise Hub",
                title_de: "Multi-Server Enterprise-Hub",
                summary_en: "Combined Backup + Hotspare role with 4 DBMS connections, 3 named Jobs & mixed MS SQL/PG chains.",
                summary_de: "Kombinierte Rolle mit 4 DBMS-Verbindungen, 3 benannten Jobs & gemischten MS SQL/PG-Ketten.",
                recommended_path: "/backup-jobs",
            },
            Self::WindowsProdSafeOnboarding => ScenarioMeta {
                id: self,
                title_en: "Windows Prod Server (Safe WORM Test)",
                title_de: "Windows-Produktivserver (Sicherer WORM-Test)",
                summary_en: "Live Windows SQL Server 2022 in TEST mode (COPY_ONLY FULL only -> read-only WORM, zero log-chain impact).",
                summary_de: "Produktiver Windows SQL Server 2022 im TEST-Modus (nur COPY_ONLY FULL -> schreibgeschützter WORM, null Auswirkung auf Log-Ketten).",
                recommended_path: "/setup?wizard=backup",
            },
            Self::PgPhysicalPitr => ScenarioMeta {
                id: self,
                title_en: "PostgreSQL Physical PITR (pg_basebackup + WAL)",
                title_de: "PostgreSQL Physisches PITR (pg_basebackup + WAL)",
                summary_en: "Cluster-wide PostgreSQL 17 physical basebackup + contiguous WAL segments for exact-second STOPAT, /backup-jobs archive_command & DR Sheet.",
                summary_de: "Clusterweites PostgreSQL-17-Basebackup + lückenlose WAL-Segmente für sekundengenaues STOPAT, /backup-jobs archive_command & Notfallblatt.",
                recommended_path: "/restore?db=pg_cluster&engine=postgresql",
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct ScenarioMeta {
    pub id: ScenarioId,
    pub title_en: &'static str,
    pub title_de: &'static str,
    pub summary_en: &'static str,
    pub summary_de: &'static str,
    pub recommended_path: &'static str,
}

/// Live sandbox backing the real `db2wormd` Web UI router and WORM/SQLite state.
pub struct LabSandbox {
    _root: TempDir,
    pub scenario: ScenarioId,
    pub cfg_path: PathBuf,
    pub data_dir: PathBuf,
    pub worm_dir: PathBuf,
    pub admin_token: Option<String>,
    pub archive_password_hint: Option<String>,
    pub app_state: Arc<AppState>,
    pub ui_router: Router,
}

impl Drop for LabSandbox {
    fn drop(&mut self) {
        clear_readonly_recursive(&self.worm_dir);
    }
}

fn clear_readonly_recursive(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            clear_readonly_recursive(&path);
        } else if let Ok(meta) = fs::metadata(&path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(&path, perms);
            }
        }
    }
}

impl LabSandbox {
    /// Seeds a complete ephemeral sandbox and wires it to the REAL `db2worm_daemon::build_router`.
    pub fn seed(
        scenario: ScenarioId,
        lab_base_url: &str,
        ui_bind_addr: &str,
        locale: Locale,
        theme: Theme,
    ) -> Result<Self, String> {
        let root = TempDir::new().map_err(|e| format!("create lab tempdir: {e}"))?;
        let data_dir = root.path().join("data");
        let worm_dir = root.path().join("worm-nas");
        fs::create_dir_all(&data_dir).map_err(|e| format!("create data_dir: {e}"))?;
        fs::create_dir_all(&worm_dir).map_err(|e| format!("create worm_dir: {e}"))?;
        let cfg_path = root.path().join("db2worm.toml");

        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(data_dir.clone()));
        cfg.bind_addr = ui_bind_addr.to_string();
        cfg.locale = locale;
        cfg.theme = theme;
        cfg.network_profile = NetworkProfile::OfflineLan;
        cfg.storage.target_id = "lab-worm-nas".to_string();
        cfg.storage.vendor_profile = NasVendorProfile::SynologyWriteOnce;
        cfg.storage.smb_unc = None;
        cfg.storage.smb_username = None;
        cfg.storage.local_path = Some(worm_dir.clone());
        cfg.storage.subdir = "DB2WORM".to_string();
        cfg.server.min_free_disk_gb = 1;
        cfg.storage.quota_gb = 200;
        cfg.storage.retention_days = 35;
        cfg.storage.worm_lock_days = 30;
        cfg.notify.allow_insecure_local_urls = true;
        cfg.notify.webhook_urls = vec![format!("{lab_base_url}/sink/webhook")];
        cfg.notify.telegram = Some(db2worm_notify::TelegramConfig {
            chat_id: "-1001234567890".to_string(),
            bot_token_env: "DB2WORM_TELEGRAM_BOT_TOKEN".to_string(),
            bot_token: Some(db2worm_core::SecretString::new(
                "lab-demo-token".to_string(),
            )),
            api_base_url: Some(format!("{lab_base_url}/sink/telegram")),
        });
        cfg.notify.dead_man_switch_url = Some(format!("{lab_base_url}/sink/dms"));

        let catalog_path = data_dir.join("catalog.db");
        let catalog = CatalogStore::open(&catalog_path)
            .map_err(|e| format!("open lab catalog sqlite: {e}"))?;
        let now = Utc::now();
        let mut admin_token: Option<String> = None;
        let mut archive_password_hint: Option<String> = None;

        match scenario {
            ScenarioId::FreshInstall => {
                cfg.server.server_name = "LAB-NEW-SERVER".to_string();
                cfg.server.role = ServerRole::Backup;
                cfg.mode = OperatingMode::Test;
                let _ = catalog.record_audit_event(&AuditEvent::success(
                    OperationId::new(),
                    "daemon.startup",
                    "Lab fresh-install sandbox initialized in TEST mode",
                ));
            }
            ScenarioId::HealthyBackup => {
                cfg.server.server_name = "SQL-PROD-01".to_string();
                cfg.server.role = ServerRole::Backup;
                cfg.mode = OperatingMode::Production;
                cfg.recovery_key_confirmed = true;
                cfg.storage.quota_gb = 4096;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                seed_standard_connections_and_jobs(&mut cfg);
                cfg.jobs.push(BackupJobConfig {
                    id: "shop-nightly".to_string(),
                    name: "Online-Shop".to_string(),
                    enabled: true,
                    connection_id: "primary-pg".to_string(),
                    selection_mode: DatabaseSelectionMode::Selected,
                    selected_databases: vec!["shop_pg".to_string()],
                    destination_label: "Synology WriteOnce (Lab)".to_string(),
                    ..Default::default()
                });
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Verified,
                );
                // Seed one older legacy FULL without `worm_lock_until_utc` so `/restore#section-chains`
                // demonstrates BOTH exact per-object lock dates and `~` policy estimates side by side.
                seed_mssql_legacy_full_without_lock(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "eazybusiness",
                    "mssql:127.0.0.1:1433:WAWI:eazybusiness",
                    now - Duration::days(2),
                )?;
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "eazybusiness",
                    "mssql:127.0.0.1:1433:WAWI:eazybusiness",
                    now,
                    false,
                )?;
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "ERP_Finance",
                    "mssql:127.0.0.1:1433:WAWI:ERP_Finance",
                    now,
                    false,
                )?;
                seed_postgres_backup(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "shop_pg",
                    "postgres:127.0.0.1:5432:-:shop_pg",
                    now - Duration::hours(3),
                    PgGlobalsStatus::Included,
                )?;
                seed_restore_test(&catalog, "eazybusiness", now - Duration::hours(2), true, 14)?;
                seed_runs(&catalog, &cfg.jobs[0], now)?;
                seed_restore_test(&catalog, "shop_pg", now - Duration::hours(5), true, 9)?;
                seed_sample_upload_benchmark(&data_dir, now - Duration::hours(1))?;
                seed_lab_config_history(&data_dir, &cfg_path, &cfg)?;
                seed_lab_watcher_status(
                    &data_dir,
                    now - Duration::minutes(4),
                    true,
                    10,
                    9,
                    0,
                    Vec::new(),
                    "none",
                )?;
                let _ = catalog.record_audit_event(&AuditEvent::success(
                    OperationId::new(),
                    "backup.pipeline",
                    "Completed scheduled LOG backup for eazybusiness & ERP_Finance (SHA-256 verified)",
                ));
            }
            ScenarioId::BrokenChainAlert => {
                cfg.server.server_name = "SQL-PROD-01".to_string();
                cfg.server.role = ServerRole::Backup;
                cfg.mode = OperatingMode::Production;
                cfg.recovery_key_confirmed = true;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                seed_standard_connections_and_jobs(&mut cfg);
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Verified,
                );
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "eazybusiness",
                    "mssql:127.0.0.1:1433:WAWI:eazybusiness",
                    now,
                    false,
                )?;
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "ERP_Finance",
                    "mssql:127.0.0.1:1433:WAWI:ERP_Finance",
                    now,
                    true,
                )?;
                write_worm_part_file(&worm_dir, &cfg.storage.subdir, "ERP_Finance", "LOG")?;
                write_worm_part_file(&worm_dir, &cfg.storage.subdir, "ERP_Finance", "LOG")?;
                write_pending_upload_stub(&data_dir, "ERP_Finance")?;
                seed_restore_test(
                    &catalog,
                    "ERP_Finance",
                    now - Duration::minutes(40),
                    false,
                    22,
                )?;
                seed_lab_watcher_status(
                    &data_dir,
                    now - Duration::minutes(3),
                    false,
                    8,
                    6,
                    1,
                    vec![
                        "S3 Object Lock COMPLIANCE check failed on ERP_Finance/LOG (object unlocked)".to_string(),
                        "Degraded .lzf recovery sidecar detected for ERP_Finance".to_string(),
                    ],
                    "send_new_alert",
                )?;
                let _ = catalog.record_audit_event(&AuditEvent::failure(
                    OperationId::new(),
                    "chain.lsn_gap",
                    "E_LSN_GAP",
                    "Detected missing LOG segment in ERP_Finance chain; best reachable recovery point offered",
                ));
            }
            ScenarioId::HotspareStandby => {
                cfg.server.server_name = "SQL-HOTSPARE-02".to_string();
                cfg.server.role = ServerRole::Hotspare;
                cfg.mode = OperatingMode::Production;
                cfg.recovery_key_confirmed = true;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                cfg.connections.push(make_mssql_conn(
                    "hotspare-sql",
                    "Local Hotspare SQL 2022",
                    "127.0.0.1",
                    Some(1433),
                    Some("HOTSPARE"),
                ));
                cfg.restore_tasks.push(RestoreMirrorTaskConfig {
                    id: "nightly-hotspare".to_string(),
                    name: "Primary ERP Warm-Standby + CHECKDB".to_string(),
                    enabled: true,
                    source_job_id: None,
                    source_database: "*".to_string(),
                    source_worm_subdir: "DB2WORM".to_string(),
                    target_connection_id: "hotspare-sql".to_string(),
                    target_database_name: None,
                    restore_mode: RestoreMirrorMode::Standby,
                    relocate_data_dir: None,
                    overwrite_existing: true,
                    run_after_backup: false,
                    poll_interval_minutes: 10,
                    verify_checkdb: true,
                    pause_on_corruption: false,
                    checkdb_hour_utc: Some(3),
                });
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Verified,
                );
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "eazybusiness",
                    "mssql:sql-prod-01:1433:WAWI:eazybusiness",
                    now,
                    false,
                )?;
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "ERP_Finance",
                    "mssql:sql-prod-01:1433:WAWI:ERP_Finance",
                    now,
                    false,
                )?;
                let eazy_full_guid = format!(
                    "11111111-1111-1111-1111-{:012}",
                    db_guid_suffix("eazybusiness", 1)
                );
                let eazy_fork_id = format!(
                    "AAAAAAAA-AAAA-AAAA-AAAA-{:012}",
                    db_guid_suffix("eazybusiness", 2)
                );
                let erp_full_guid = format!(
                    "11111111-1111-1111-1111-{:012}",
                    db_guid_suffix("ERP_Finance", 1)
                );
                let erp_fork_id = format!(
                    "AAAAAAAA-AAAA-AAAA-AAAA-{:012}",
                    db_guid_suffix("ERP_Finance", 2)
                );
                seed_lab_watcher_status(
                    &data_dir,
                    now - Duration::hours(3),
                    true,
                    8,
                    8,
                    0,
                    Vec::new(),
                    "healthy_noop",
                )?;
                let mut sb = StandbyStateStore::default();
                sb.entries.insert(
                    "nightly-hotspare::eazybusiness".to_string(),
                    StandbyDbState {
                        requires_absent_target: false,
                        takeover_candidate_since_utc: None,
                        task_id: "nightly-hotspare".to_string(),
                        source_key: "eazybusiness".to_string(),
                        source_database: "eazybusiness".to_string(),
                        target_database: "eazybusiness".to_string(),
                        engine: DatabaseEngine::MsSql,
                        applied_full_guid: Some(eazy_full_guid.clone()),
                        applied_recovery_fork_id: Some(eazy_fork_id),
                        applied_last_lsn: Some("20000000004000001".to_string()),
                        applied_backup_id: Some(BackupId::new().to_string()),
                        covered_until_utc: Some(now - Duration::minutes(4)),
                        last_sync_utc: Some(now - Duration::minutes(3)),
                        last_checkdb_utc: Some(now - Duration::hours(2)),
                        last_checkdb_passed: Some(true),
                        last_checkdb_summary: Some(
                            "CHECKDB found 0 allocation errors and 0 consistency errors in eazybusiness_DB2WORM_Check."
                                .to_string(),
                        ),
                        verified_full_guid: Some(eazy_full_guid.clone()),
                        last_applied_steps: 4,
                        last_error: None,
                        promoted_at_utc: None,
                        last_attempted_checkdb_full_guid: Some(eazy_full_guid),
                        last_attempted_checkdb_utc: Some(now - Duration::hours(2)),
                        applied_restore_mode: Some(RestoreMirrorMode::Standby),
                        applied_logical_files: Vec::new(),
                        pg_write_protected: false,
                        newer_backup_expected_by_utc: Some(now + Duration::hours(6)),
                        seed_failure: None,
                    },
                );
                sb.entries.insert(
                    "nightly-hotspare::ERP_Finance".to_string(),
                    StandbyDbState {
                        requires_absent_target: false,
                        takeover_candidate_since_utc: None,
                        task_id: "nightly-hotspare".to_string(),
                        source_key: "ERP_Finance".to_string(),
                        source_database: "ERP_Finance".to_string(),
                        target_database: "ERP_Finance".to_string(),
                        engine: DatabaseEngine::MsSql,
                        applied_full_guid: Some(erp_full_guid.clone()),
                        applied_recovery_fork_id: Some(erp_fork_id),
                        applied_last_lsn: Some("20000000004000001".to_string()),
                        applied_backup_id: Some(BackupId::new().to_string()),
                        covered_until_utc: Some(now - Duration::minutes(12)),
                        last_sync_utc: Some(now - Duration::minutes(10)),
                        last_checkdb_utc: Some(now - Duration::minutes(9)),
                        last_checkdb_passed: Some(false),
                        last_checkdb_summary: Some(
                            "Msg 8928: Page (1:4192) consistency error in ERP_Finance_DB2WORM_Check"
                                .to_string(),
                        ),
                        verified_full_guid: None,
                        last_applied_steps: 2,
                        last_error: Some(
                            "DBCC CHECKDB reported 1 consistency error on ERP_Finance_DB2WORM_Check"
                                .to_string(),
                        ),
                        promoted_at_utc: None,
                        last_attempted_checkdb_full_guid: Some(erp_full_guid),
                        last_attempted_checkdb_utc: Some(now - Duration::minutes(9)),
                        applied_restore_mode: Some(RestoreMirrorMode::Standby),
                        applied_logical_files: Vec::new(),
                        pg_write_protected: false,
                        newer_backup_expected_by_utc: Some(now + Duration::hours(6)),
                        seed_failure: None,
                    },
                );
                sb.save(&data_dir)
                    .map_err(|e| format!("save standby state: {e}"))?;
                seed_restore_test(&catalog, "eazybusiness", now - Duration::hours(2), true, 16)?;
                seed_restore_test(
                    &catalog,
                    "ERP_Finance",
                    now - Duration::minutes(9),
                    false,
                    19,
                )?;
            }
            ScenarioId::DisasterRecovery => {
                cfg.server.server_name = "SQL-RECOVERY-03".to_string();
                cfg.server.role = ServerRole::Hotspare;
                cfg.mode = OperatingMode::Test;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                cfg.connections.push(make_mssql_conn(
                    "recovery-sql",
                    "Replacement SQL Server 2025",
                    "127.0.0.1",
                    Some(1433),
                    None,
                ));
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Verified,
                );
                // Populate WORM share WITHOUT inserting into SQLite so zero-catalog reconstruction is live!
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    None,
                    "eazybusiness",
                    "mssql:lost-server-01:1433:WAWI:eazybusiness",
                    now,
                    false,
                )?;
                seed_postgres_backup(
                    &worm_dir,
                    &cfg.storage.subdir,
                    None,
                    "shop_pg",
                    "postgres:lost-pg-01:5432:-:shop_pg",
                    now - Duration::hours(2),
                    PgGlobalsStatus::Included,
                )?;
                let _ = catalog.record_audit_event(&AuditEvent::success(
                    OperationId::new(),
                    "disaster.ready",
                    "Clean recovery host connected to populated WORM share (0 local catalog rows)",
                ));
            }
            ScenarioId::RemoteAuthLogin => {
                cfg.server.server_name = "DB-LINUX-01".to_string();
                cfg.server.role = ServerRole::Backup;
                cfg.mode = OperatingMode::Production;
                cfg.recovery_key_confirmed = true;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                save_admin_token_in_vault(&data_dir, LAB_DEMO_ADMIN_TOKEN)
                    .map_err(|e| format!("save lab admin token: {e}"))?;
                admin_token = Some(LAB_DEMO_ADMIN_TOKEN.to_string());
                seed_standard_connections_and_jobs(&mut cfg);
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Verified,
                );
                seed_postgres_backup(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "shop_pg",
                    "postgres:127.0.0.1:5432:-:shop_pg",
                    now - Duration::hours(1),
                    PgGlobalsStatus::Included,
                )?;
                let _ = catalog.record_audit_event(&AuditEvent::success(
                    OperationId::new(),
                    "auth.configured",
                    "Vault-backed admin authentication enabled for remote Web UI lab testing",
                ));
            }
            ScenarioId::MultiServerEnterprise => {
                cfg.server.server_name = "DB2WORM-ENTERPRISE-HUB".to_string();
                cfg.server.role = ServerRole::Combined;
                cfg.mode = OperatingMode::Production;
                cfg.recovery_key_confirmed = true;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                cfg.connections.push(make_mssql_conn(
                    "mssql-erp",
                    "SQL Server 2022 — ERP",
                    "203.0.113.21",
                    Some(1433),
                    Some("WAWI"),
                ));
                cfg.connections.push(make_mssql_conn(
                    "mssql-crm",
                    "SQL Server 2025 — CRM",
                    "203.0.113.22",
                    Some(1433),
                    None,
                ));
                cfg.connections.push(make_mssql_conn(
                    "mssql-standby",
                    "SQL Server 2025 — Hotspare",
                    "203.0.113.23",
                    Some(1433),
                    None,
                ));
                cfg.connections.push(make_pg_conn(
                    "pg-shop",
                    "PostgreSQL 17 — Online Shop",
                    "203.0.113.30",
                    Some(5432),
                ));
                cfg.jobs.push(BackupJobConfig {
                    id: "job-erp-worm".to_string(),
                    name: "ERP Production (FULL + 4h DIFF + 10m LOG)".to_string(),
                    enabled: true,
                    connection_id: "mssql-erp".to_string(),
                    selection_mode: DatabaseSelectionMode::Selected,
                    selected_databases: vec!["eazybusiness".to_string(), "ERP_Finance".to_string()],
                    destination_label: "Synology RS1221+ WriteOnce".to_string(),
                    schedule: JobScheduleConfig::default(),
                    compression: CompressionOptions {
                        format: ArchiveFormat::SevenZip,
                        level: 5,
                        encrypt: true,
                        ..Default::default()
                    },
                    options: JobOptionsConfig {
                        broken_chain_behavior: BrokenChainBehavior::MakeFullBackup,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                cfg.jobs.push(BackupJobConfig {
                    id: "job-crm-worm".to_string(),
                    name: "CRM Core (All Non-System DBs)".to_string(),
                    enabled: true,
                    connection_id: "mssql-crm".to_string(),
                    selection_mode: DatabaseSelectionMode::AllNonSystem,
                    selected_databases: vec!["CentauroCRM".to_string()],
                    destination_label: "Synology RS1221+ WriteOnce".to_string(),
                    ..Default::default()
                });
                cfg.jobs.push(BackupJobConfig {
                    id: "job-pg-shop".to_string(),
                    name: "PostgreSQL Shop Daily + Globals".to_string(),
                    enabled: true,
                    connection_id: "pg-shop".to_string(),
                    selection_mode: DatabaseSelectionMode::Selected,
                    selected_databases: vec!["shop_pg".to_string()],
                    destination_label: "Synology RS1221+ WriteOnce".to_string(),
                    ..Default::default()
                });
                cfg.restore_tasks.push(RestoreMirrorTaskConfig {
                    id: "mirror-crm".to_string(),
                    name: "CRM Warm-Standby Mirror".to_string(),
                    enabled: true,
                    source_job_id: Some("job-crm-worm".to_string()),
                    source_database: "CentauroCRM".to_string(),
                    source_worm_subdir: "DB2WORM".to_string(),
                    target_connection_id: "mssql-standby".to_string(),
                    target_database_name: Some("CentauroCRM_Standby".to_string()),
                    restore_mode: RestoreMirrorMode::Standby,
                    poll_interval_minutes: 15,
                    verify_checkdb: true,
                    checkdb_hour_utc: Some(2),
                    ..Default::default()
                });
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Verified,
                );
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "eazybusiness",
                    "mssql:203.0.113.21:1433:WAWI:eazybusiness",
                    now,
                    false,
                )?;
                seed_mssql_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "CentauroCRM",
                    "mssql:203.0.113.22:1433:-:CentauroCRM",
                    now,
                    false,
                )?;
                seed_postgres_backup(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "shop_pg",
                    "postgres:203.0.113.30:5432:-:shop_pg",
                    now - Duration::hours(1),
                    PgGlobalsStatus::Included,
                )?;
                seed_restore_test(&catalog, "eazybusiness", now - Duration::hours(1), true, 12)?;
                seed_restore_test(&catalog, "CentauroCRM", now - Duration::hours(3), true, 8)?;
                seed_lab_config_history(&data_dir, &cfg_path, &cfg)?;
            }
            ScenarioId::WindowsProdSafeOnboarding => {
                cfg.server.server_name = "WIN-SQL-PROD01".to_string();
                cfg.server.role = ServerRole::Backup;
                cfg.mode = OperatingMode::Test;
                cfg.encrypt_archives = true;
                cfg.recovery_key_confirmed = true;
                cfg.storage.vendor_profile = NasVendorProfile::SynologyWriteOnce;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                save_secret(
                    &data_dir,
                    "DB2WORM_SMB_PASSWORD",
                    "LabDemoSmbPass!2026-NotProd",
                )
                .map_err(|e| format!("seed vault smb: {e}"))?;
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Configured,
                );
                cfg.connections.push(make_mssql_conn(
                    "mssql-win-prod",
                    "SQL Server 2022 — Windows Prod (Port 1433)",
                    "127.0.0.1",
                    Some(1433),
                    None,
                ));
                cfg.jobs.push(BackupJobConfig {
                    id: "job-win-prod-safe".to_string(),
                    name: "Windows Prod Safe Onboarding (COPY_ONLY FULL -> WORM)".to_string(),
                    enabled: true,
                    connection_id: "mssql-win-prod".to_string(),
                    selection_mode: DatabaseSelectionMode::Selected,
                    selected_databases: vec!["ERP_Prod".to_string(), "CRM_Prod".to_string()],
                    destination_label: "Synology WriteOnce (Lab)".to_string(),
                    schedule: JobScheduleConfig {
                        diff_enabled: false,
                        log_enabled: false,
                        ..Default::default()
                    },
                    compression: CompressionOptions {
                        format: ArchiveFormat::SevenZip,
                        level: 3,
                        encrypt: true,
                        ..Default::default()
                    },
                    options: JobOptionsConfig {
                        copy_only: true,
                        checksum: true,
                        verify_after_backup: true,
                        subfolder_per_database: true,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                for (db, age_hours) in [("ERP_Prod", 4i64), ("CRM_Prod", 2i64)] {
                    let source_id = format!("mssql:127.0.0.1:1433:-:{db}");
                    let m = seed_mssql_copy_only_full(
                        &worm_dir,
                        &cfg.storage.subdir,
                        Some(&catalog),
                        db,
                        &source_id,
                        now - Duration::hours(age_hours),
                    )?;
                    let _ = catalog.record_audit_event(&AuditEvent::success(
                        OperationId::new(),
                        "backup.copy_only_worm",
                        format!(
                            "Safe TEST-mode COPY_ONLY FULL stored read-only on WORM for {db} ({} — production log chain untouched)",
                            m.archive_file_name
                        ),
                    ));
                    seed_restore_test(
                        &catalog,
                        db,
                        now - Duration::hours(age_hours - 1),
                        true,
                        11,
                    )?;
                }
                let sample_bytes = 32u64 * 1024 * 1024;
                let old_results = vec![
                    compute_profile_metrics(
                        ArchiveFormat::SevenZip,
                        1,
                        sample_bytes,
                        11 * 1024 * 1024,
                        1200,
                        120,
                    ),
                    compute_profile_metrics(
                        ArchiveFormat::SevenZip,
                        3,
                        sample_bytes,
                        9 * 1024 * 1024,
                        2800,
                        120,
                    ),
                    compute_profile_metrics(
                        ArchiveFormat::Zip,
                        1,
                        sample_bytes,
                        13 * 1024 * 1024,
                        900,
                        120,
                    ),
                ];
                let old_rec = CompressionBenchmarkRecord {
                    id: OperationId::new(),
                    created_at_utc: now - Duration::days(30),
                    server_name: "WIN-SQL-PROD01".to_string(),
                    os: "windows".to_string(),
                    cpu_count: 8,
                    job_id: Some("job-win-prod-safe".to_string()),
                    job_name: Some(
                        "Windows Prod Safe Onboarding (COPY_ONLY FULL -> WORM)".to_string(),
                    ),
                    seven_zip_version: "24.09".to_string(),
                    seven_zip_sha256_prefix: "aaaa1111bbbb2222".to_string(),
                    sample_source: BenchmarkSampleSource::SyntheticDbPages,
                    sample_size_bytes: sample_bytes,
                    projected_db_gb: 120,
                    threads: 2,
                    priority: CompressionPriority::BelowNormal,
                    encrypted: true,
                    recommendation: select_recommendation(&old_results, 120),
                    results: old_results,
                    fastest: None,
                    upload_speed: None,
                    chosen: None,
                    lzlab_version: None,
                    lzlab_sha256_prefix: None,
                    lzlab_simd_path: None,
                    matrix: None,
                    real_backup: None,
                };
                let mut new_results = vec![
                    compute_profile_metrics(
                        ArchiveFormat::SevenZip,
                        0,
                        sample_bytes,
                        sample_bytes + 4096,
                        300,
                        120,
                    ),
                    compute_profile_metrics(
                        ArchiveFormat::SevenZip,
                        1,
                        sample_bytes,
                        10 * 1024 * 1024,
                        950,
                        120,
                    ),
                    compute_profile_metrics(
                        ArchiveFormat::SevenZip,
                        3,
                        sample_bytes,
                        8 * 1024 * 1024,
                        2200,
                        120,
                    ),
                    compute_profile_metrics(
                        ArchiveFormat::SevenZip,
                        5,
                        sample_bytes,
                        7 * 1024 * 1024,
                        18_500,
                        120,
                    ),
                    compute_profile_metrics(
                        ArchiveFormat::Zip,
                        1,
                        sample_bytes,
                        12 * 1024 * 1024,
                        820,
                        120,
                    ),
                    compute_profile_metrics(
                        ArchiveFormat::Zip,
                        3,
                        sample_bytes,
                        11 * 1024 * 1024,
                        1450,
                        120,
                    ),
                ];
                let mut lzl = compute_profile_metrics(
                    ArchiveFormat::LzLab,
                    2,
                    sample_bytes,
                    9 * 1024 * 1024,
                    260,
                    120,
                );
                lzl.label = "LZLab compact Zstd L2 +K32".to_string();
                lzl.lzlab_profile = Some(db2worm_core::LzLabProfile::Compact);
                lzl.lzlab_codec = Some(db2worm_core::LzLabCodec::Zstd);
                lzl.can_encrypt = true;
                lzl.parity_k = Some(32);
                new_results.push(lzl);
                let upload_speed = UploadSpeedEstimate {
                    mb_per_sec: 86.0,
                    source: UploadSpeedSource::Backup,
                    measured_at_utc: now - Duration::hours(7),
                };
                let mut new_recommendation = select_recommendation(&new_results, 120);
                let fastest =
                    add_time_estimates(&new_results, &mut new_recommendation, Some(&upload_speed));
                let new_rec = CompressionBenchmarkRecord {
                    id: OperationId::new(),
                    created_at_utc: now - Duration::hours(6),
                    server_name: "WIN-SQL-PROD01".to_string(),
                    os: "windows".to_string(),
                    cpu_count: 8,
                    job_id: Some("job-win-prod-safe".to_string()),
                    job_name: Some(
                        "Windows Prod Safe Onboarding (COPY_ONLY FULL -> WORM)".to_string(),
                    ),
                    seven_zip_version: "26.06".to_string(),
                    seven_zip_sha256_prefix: "6dc822569e777d9a".to_string(),
                    sample_source: BenchmarkSampleSource::SyntheticDbPages,
                    sample_size_bytes: sample_bytes,
                    projected_db_gb: 120,
                    threads: 2,
                    priority: CompressionPriority::BelowNormal,
                    encrypted: true,
                    recommendation: new_recommendation,
                    results: new_results,
                    fastest,
                    upload_speed: Some(upload_speed),
                    chosen: Some(ChosenBenchmarkSetting {
                        format: ArchiveFormat::SevenZip,
                        level: 3,
                        lzlab_profile: None,
                        lzlab_codec: None,
                        parity_k: None,
                        job_id: Some("job-win-prod-safe".to_string()),
                        job_name: Some(
                            "Windows Prod Safe Onboarding (COPY_ONLY FULL -> WORM)".to_string(),
                        ),
                        chosen_at_utc: now - Duration::hours(5),
                    }),
                    lzlab_version: None,
                    lzlab_sha256_prefix: None,
                    lzlab_simd_path: None,
                    matrix: None,
                    real_backup: None,
                };
                let matrix_rec = sample_matrix_record(&old_rec, now - Duration::days(20));
                CompressionBenchmarkStore::save(&data_dir, &[new_rec, matrix_rec, old_rec])
                    .map_err(|e| format!("seed lab compression benchmarks: {e}"))?;
                seed_sample_upload_benchmark(&data_dir, now - Duration::hours(4))?;
            }
            ScenarioId::PgPhysicalPitr => {
                cfg.server.server_name = "PG-PITR-01".to_string();
                cfg.server.role = ServerRole::Backup;
                cfg.mode = OperatingMode::Production;
                cfg.recovery_key_confirmed = true;
                seed_demo_vault(&data_dir)?;
                archive_password_hint = Some(LAB_DEMO_ARCHIVE_PASSWORD.to_string());
                cfg.connections.push(make_pg_conn(
                    "primary-pg-pitr",
                    "PostgreSQL 17 — Cluster PITR",
                    "127.0.0.1",
                    Some(5432),
                ));
                cfg.jobs.push(BackupJobConfig {
                    id: "pg-cluster-pitr".to_string(),
                    name: "PostgreSQL 17 Cluster Physical PITR (pg_basebackup + WAL)".to_string(),
                    enabled: true,
                    connection_id: "primary-pg-pitr".to_string(),
                    selection_mode: DatabaseSelectionMode::Selected,
                    selected_databases: vec!["pg_cluster".to_string()],
                    destination_label: "Synology WriteOnce (Lab)".to_string(),
                    compression: CompressionOptions {
                        format: ArchiveFormat::SevenZip,
                        level: 3,
                        encrypt: true,
                        ..Default::default()
                    },
                    options: JobOptionsConfig {
                        pg_backup_mode: PostgreSqlBackupMode::PhysicalBaseAndWal,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                save_observed_worm_level(
                    &data_dir,
                    &cfg.storage.target_id,
                    WormProtectionLevel::Verified,
                );
                seed_postgres_physical_pitr_chain(
                    &worm_dir,
                    &cfg.storage.subdir,
                    Some(&catalog),
                    "pg_cluster",
                    "postgres:127.0.0.1:5432:-:pg_cluster",
                    now,
                )?;
                seed_lab_config_history(&data_dir, &cfg_path, &cfg)?;
                seed_lab_watcher_status(
                    &data_dir,
                    now - Duration::minutes(2),
                    true,
                    5,
                    5,
                    0,
                    Vec::new(),
                    "none",
                )?;
                let _ = catalog.record_audit_event(&AuditEvent::success(
                    OperationId::new(),
                    "backup.pg_pitr",
                    "Completed PostgreSQL physical basebackup + 3 contiguous WAL segments for pg_cluster",
                ));
            }
        }

        align_full_schedules(&mut cfg, now - SEEDED_FULL_AGE);
        cfg.save(&cfg_path)
            .map_err(|e| format!("save lab db2worm.toml: {e}"))?;

        let simulated_local = match scenario {
            ScenarioId::HotspareStandby => vec![
                make_detected(
                    DetectedEngineKind::MsSql,
                    Some(1433),
                    Some("HOTSPARE".to_string()),
                    Some("MSSQL$HOTSPARE".to_string()),
                    Some("SQL Server 2022 (16.0.4125.3)".to_string()),
                    "sql_browser+windows_service+pid_verified",
                    true,
                ),
                make_detected(
                    DetectedEngineKind::PostgreSql,
                    Some(5432),
                    None,
                    Some("postgresql-x64-17".to_string()),
                    Some("PostgreSQL 17".to_string()),
                    "tcp_probe+windows_service+pid_verified",
                    false,
                ),
            ],
            ScenarioId::WindowsProdSafeOnboarding => vec![make_detected(
                DetectedEngineKind::MsSql,
                Some(1433),
                None,
                Some("MSSQLSERVER".to_string()),
                Some("SQL Server 2022 (16.0.4125.3)".to_string()),
                "sql_browser+windows_service+pid_verified",
                true,
            )],
            ScenarioId::DisasterRecovery => vec![
                make_detected(
                    DetectedEngineKind::MsSql,
                    Some(1433),
                    None,
                    Some("MSSQLSERVER".to_string()),
                    Some("SQL Server 2025 (17.0.1000.1)".to_string()),
                    "sql_browser+windows_service+pid_verified",
                    true,
                ),
                make_detected(
                    DetectedEngineKind::PostgreSql,
                    Some(5432),
                    None,
                    Some("postgresql@17-main.service".to_string()),
                    Some("PostgreSQL 17".to_string()),
                    "tcp_probe+systemd_service+pid_verified",
                    false,
                ),
            ],
            _ => vec![
                make_detected(
                    DetectedEngineKind::MsSql,
                    Some(1433),
                    Some("WAWI".to_string()),
                    Some("MSSQL$WAWI".to_string()),
                    Some("SQL Server 2022 (16.0.4125.3)".to_string()),
                    "sql_browser+windows_service+pid_verified",
                    true,
                ),
                make_detected(
                    DetectedEngineKind::PostgreSql,
                    Some(5432),
                    None,
                    Some("postgresql-x64-17".to_string()),
                    Some("PostgreSQL 17".to_string()),
                    "tcp_probe+windows_service+pid_verified",
                    false,
                ),
                make_detected(
                    DetectedEngineKind::PostgreSql,
                    Some(5433),
                    None,
                    None,
                    Some("Docker / Unverified Loopback Listener".to_string()),
                    "tcp_probe",
                    false,
                ),
                make_detected(
                    DetectedEngineKind::MySqlMariaDb,
                    Some(3306),
                    None,
                    Some("mariadb.service".to_string()),
                    Some("MariaDB 11.4".to_string()),
                    "tcp_probe",
                    false,
                ),
            ],
        };

        let app_state = Arc::new(
            AppState::new_with_token(cfg, catalog, cfg_path.clone(), admin_token.clone())
                .with_simulated_local_servers(simulated_local),
        );
        let ui_router = build_router(app_state.clone());

        Ok(Self {
            _root: root,
            scenario,
            cfg_path,
            data_dir,
            worm_dir,
            admin_token,
            archive_password_hint,
            app_state,
            ui_router,
        })
    }

    /// Injects a real archive + `.manifest.json` into the simulated WORM share and SQLite catalog.
    pub fn inject_backup(&self, raw_db: &str, kind: BackupKind) -> Result<String, String> {
        let db_name = validate_lab_db_name(raw_db)?;
        let cfg = self
            .app_state
            .config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let now = Utc::now();
        let cat = self
            .app_state
            .catalog
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let existing = cat
            .list_backups(Some(&db_name), 256)
            .map_err(|e| format!("query catalog: {e}"))?;
        // `list_backups` sorts by integer `created_at_epoch DESC`; advance `ts` by at least 1 whole
        // second beyond the newest existing epoch AND locate the highest-LSN backup explicitly so
        // rapid back-to-back injections always extend the chain monotonically.
        let latest_row = existing.iter().max_by_key(|r| {
            let lsn = r
                .manifest
                .mssql_lsn
                .as_ref()
                .and_then(|m| m.last_lsn.parse::<u128>().ok())
                .unwrap_or(0);
            (r.manifest.created_at_epoch, lsn)
        });
        let ts = latest_row
            .map(|r| r.manifest.created_at_utc)
            .map_or(now, |latest| {
                if now.timestamp() <= latest.timestamp() {
                    latest + Duration::seconds(1)
                } else {
                    now
                }
            });

        let is_pg = latest_row.is_some_and(|r| r.manifest.engine == DatabaseEngine::PostgreSql);
        let manifest = if is_pg {
            write_postgres_artifact(
                &self.worm_dir,
                &cfg.storage.subdir,
                &db_name,
                latest_row
                    .and_then(|r| r.manifest.source_id.as_deref())
                    .unwrap_or("postgres:127.0.0.1:5432:-:shop_pg"),
                ts,
                PgGlobalsStatus::Included,
            )?
        } else {
            // Derive continuation LSN from the newest/highest-LSN backup, and differential base from the newest regular FULL.
            let latest_lsn_meta = latest_row.and_then(|r| r.manifest.mssql_lsn.as_ref());
            let latest_full_meta = existing
                .iter()
                .filter(|r| r.manifest.backup_kind == BackupKind::Full && !r.manifest.is_copy_only)
                .max_by_key(|r| {
                    let lsn = r
                        .manifest
                        .mssql_lsn
                        .as_ref()
                        .and_then(|m| m.last_lsn.parse::<u128>().ok())
                        .unwrap_or(0);
                    (r.manifest.created_at_epoch, lsn)
                })
                .and_then(|r| r.manifest.mssql_lsn.as_ref());
            let (full_guid, full_lsn) = latest_full_meta
                .map(|m| (m.backup_set_guid.clone(), m.database_backup_lsn.clone()))
                .or_else(|| {
                    latest_lsn_meta.map(|m| {
                        (
                            m.differential_base_guid
                                .clone()
                                .unwrap_or_else(|| m.backup_set_guid.clone()),
                            m.database_backup_lsn.clone(),
                        )
                    })
                })
                .unwrap_or_else(|| {
                    (
                        "33333333-3333-3333-3333-333333333333".to_string(),
                        "20000000001000001".to_string(),
                    )
                });
            let (fork_id, prev_last_lsn) = latest_lsn_meta
                .map(|m| {
                    (
                        m.recovery_fork_id.clone(),
                        m.last_lsn.parse::<u128>().unwrap_or(20_000_000_000_100_001),
                    )
                })
                .unwrap_or_else(|| {
                    (
                        "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC".to_string(),
                        20_000_000_000_100_001,
                    )
                });
            let suffix = ts.timestamp_micros().unsigned_abs() % 1_000_000_000_000;
            let (first_lsn, last_lsn, db_lsn, diff_base, guid) = match kind {
                BackupKind::Full => {
                    let g = format!("44444444-4444-4444-4444-{suffix:012}");
                    let f = prev_last_lsn + 100_000;
                    (f, f + 50_000, f.to_string(), None, g)
                }
                BackupKind::Diff => {
                    let f = prev_last_lsn + 10_000;
                    (
                        f,
                        f + 50_000,
                        full_lsn,
                        Some(full_guid),
                        format!("55555555-5555-5555-5555-{suffix:012}"),
                    )
                }
                BackupKind::Log => (
                    prev_last_lsn,
                    prev_last_lsn + 25_000,
                    full_lsn,
                    None,
                    format!("66666666-6666-6666-6666-{suffix:012}"),
                ),
            };
            write_mssql_artifact(
                &self.worm_dir,
                &cfg.storage.subdir,
                &db_name,
                latest_row
                    .and_then(|r| r.manifest.source_id.as_deref())
                    .unwrap_or("mssql:127.0.0.1:1433:WAWI:injected"),
                kind,
                ts,
                MsSqlLsnMetadata {
                    first_lsn: first_lsn.to_string(),
                    last_lsn: last_lsn.to_string(),
                    checkpoint_lsn: first_lsn.to_string(),
                    database_backup_lsn: db_lsn,
                    backup_set_guid: guid,
                    differential_base_guid: diff_base,
                    recovery_fork_id: fork_id,
                    is_damaged: false,
                    backup_start_utc: Some(ts - Duration::seconds(20)),
                    backup_finish_utc: Some(ts),
                    server_utc_offset_minutes: Some(60),
                    logical_files: default_mssql_logical_files(&db_name),
                    has_backup_checksums: Some(true),
                },
            )?
        };

        let rel_path = format!(
            "{}/{}/{}/{}",
            cfg.storage.subdir,
            sanitize_identifier(&db_name),
            manifest.backup_kind.as_str(),
            manifest.archive_file_name
        );
        cat.record_backup(&cfg.storage.target_id, &rel_path, &manifest)
            .map_err(|e| format!("record injected backup: {e}"))?;
        let _ = cat.record_audit_event(&AuditEvent::success(
            OperationId::new(),
            "lab.inject_backup",
            format!(
                "Injected {} archive for {db_name}",
                manifest.backup_kind.as_str()
            ),
        ));
        Ok(rel_path)
    }

    /// Injects a discontinuous LOG archive creating an immediate LSN gap for PITR fallback testing.
    pub fn inject_lsn_gap(&self, raw_db: &str) -> Result<String, String> {
        let db_name = validate_lab_db_name(raw_db)?;
        let cfg = self
            .app_state
            .config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let now = Utc::now();
        let cat = self
            .app_state
            .catalog
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let existing = cat
            .list_backups(Some(&db_name), 256)
            .map_err(|e| format!("query catalog: {e}"))?;
        let (fork_id, db_lsn, source_id) = existing
            .iter()
            .find_map(|r| {
                r.manifest.mssql_lsn.as_ref().map(|m| {
                    (
                        m.recovery_fork_id.clone(),
                        m.database_backup_lsn.clone(),
                        r.manifest.source_id.clone(),
                    )
                })
            })
            .unwrap_or_else(|| {
                (
                    "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA".to_string(),
                    "20000000001000001".to_string(),
                    None,
                )
            });

        let manifest = write_mssql_artifact(
            &self.worm_dir,
            &cfg.storage.subdir,
            &db_name,
            source_id
                .as_deref()
                .unwrap_or("mssql:127.0.0.1:1433:WAWI:gap"),
            BackupKind::Log,
            now,
            MsSqlLsnMetadata {
                first_lsn: "20000000999000001".to_string(),
                last_lsn: "20000000999500001".to_string(),
                checkpoint_lsn: "20000000999000001".to_string(),
                database_backup_lsn: db_lsn,
                backup_set_guid: format!(
                    "99999999-9999-9999-9999-{:012}",
                    now.timestamp().unsigned_abs() % 1_000_000_000_000
                ),
                differential_base_guid: None,
                recovery_fork_id: fork_id,
                is_damaged: false,
                backup_start_utc: Some(now - Duration::seconds(5)),
                backup_finish_utc: Some(now),
                server_utc_offset_minutes: Some(60),
                logical_files: default_mssql_logical_files(&db_name),
                has_backup_checksums: Some(true),
            },
        )?;
        let rel_path = format!(
            "{}/{}/LOG/{}",
            cfg.storage.subdir,
            sanitize_identifier(&db_name),
            manifest.archive_file_name
        );
        cat.record_backup(&cfg.storage.target_id, &rel_path, &manifest)
            .map_err(|e| format!("record lsn gap backup: {e}"))?;
        let _ = cat.record_audit_event(&AuditEvent::failure(
            OperationId::new(),
            "lab.inject_lsn_gap",
            "E_LSN_GAP",
            format!("Injected broken LOG segment (LSN jump) for {db_name}"),
        ));
        Ok(rel_path)
    }

    /// Writes a read-only WORM-locked `.7z.part` leftover file into the simulated WORM share.
    pub fn inject_worm_part(&self, raw_db: &str, tier: &str) -> Result<String, String> {
        let db_name = validate_lab_db_name(raw_db)?;
        let clean_tier = match tier.trim().to_ascii_uppercase().as_str() {
            "FULL" => "FULL",
            "DIFF" => "DIFF",
            "LOG" => "LOG",
            other => {
                return Err(format!(
                    "Invalid tier '{other}' (expected FULL, DIFF, or LOG)"
                ));
            }
        };
        let subdir = self
            .app_state
            .config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .storage
            .subdir
            .clone();
        let rel = write_worm_part_file(&self.worm_dir, &subdir, &db_name, clean_tier)?;
        if let Ok(cat) = self.app_state.catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "lab.inject_worm_part",
                "E_WORM_PART",
                format!("Injected locked WORM .part file: {rel}"),
            ));
        }
        Ok(rel)
    }

    /// Records a PASS or FAIL automated restore / `DBCC CHECKDB` verification event.
    pub fn inject_restore_test(&self, raw_db: &str, passed: bool) -> Result<(), String> {
        let db_name = validate_lab_db_name(raw_db)?;
        let cat = self
            .app_state
            .catalog
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        seed_restore_test(
            &cat,
            &db_name,
            Utc::now(),
            passed,
            if passed { 11 } else { 19 },
        )
    }

    /// Updates `standby_state.json` to simulate a healthy warm-standby sync or `CHECKDB` corruption.
    ///
    /// Associates the entry with the matching configured `[[restore_tasks]]` entry (if present) so the
    /// live `/restore` page reflects the injected status immediately.
    pub fn inject_standby_state(&self, raw_db: &str, healthy: bool) -> Result<(), String> {
        let db_name = validate_lab_db_name(raw_db)?;
        let now = Utc::now();
        let cfg = self
            .app_state
            .config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let matched_task = cfg
            .restore_tasks
            .iter()
            .find(|t| t.source_database.eq_ignore_ascii_case(&db_name) || t.source_database == "*")
            .or_else(|| cfg.restore_tasks.first());
        let engine = matched_task
            .and_then(|t| {
                cfg.connections
                    .iter()
                    .find(|c| c.id == t.target_connection_id)
                    .map(|c| c.engine)
            })
            .or_else(|| {
                cfg.databases
                    .iter()
                    .find(|d| d.name.eq_ignore_ascii_case(&db_name))
                    .map(|d| d.engine)
            })
            .or_else(|| {
                self.app_state.catalog.lock().ok().and_then(|cat| {
                    cat.list_backups(Some(&db_name), 1)
                        .ok()?
                        .into_iter()
                        .next()
                        .map(|r| r.manifest.engine)
                })
            })
            .unwrap_or(DatabaseEngine::MsSql);
        let (task_id, target_db, restore_mode) = matched_task
            .map(|t| {
                (
                    t.id.clone(),
                    t.target_database_name
                        .clone()
                        .unwrap_or_else(|| db_name.clone()),
                    t.restore_mode,
                )
            })
            .unwrap_or_else(|| {
                (
                    "lab-standby".to_string(),
                    format!("{db_name}_Standby"),
                    RestoreMirrorMode::Standby,
                )
            });
        let is_pg = engine == DatabaseEngine::PostgreSql;
        let full_guid = (!is_pg).then(|| {
            format!(
                "11111111-1111-1111-1111-{:012}",
                db_guid_suffix(&db_name, 1)
            )
        });
        let mut store = StandbyStateStore::load(&self.data_dir);
        let key = format!("{task_id}::{db_name}");
        store.entries.insert(
            key,
            StandbyDbState {
                requires_absent_target: false,
                takeover_candidate_since_utc: None,
                task_id,
                source_key: db_name.clone(),
                source_database: db_name.clone(),
                target_database: target_db,
                engine,
                applied_full_guid: full_guid.clone(),
                applied_recovery_fork_id: (!is_pg).then(|| {
                    format!(
                        "AAAAAAAA-AAAA-AAAA-AAAA-{:012}",
                        db_guid_suffix(&db_name, 2)
                    )
                }),
                applied_last_lsn: (!is_pg).then(|| "20000000004000001".to_string()),
                applied_backup_id: Some(BackupId::new().to_string()),
                covered_until_utc: Some(now - Duration::minutes(1)),
                last_sync_utc: Some(now),
                last_checkdb_utc: Some(now),
                last_checkdb_passed: Some(healthy),
                last_checkdb_summary: Some(match (is_pg, healthy) {
                    (true, true) => {
                        format!("PostgreSQL pg_restore verification succeeded for {db_name}_DB2WORM_Check.")
                    }
                    (true, false) => {
                        format!("pg_restore verification failed for {db_name}_DB2WORM_Check!")
                    }
                    (false, true) => {
                        format!("CHECKDB found 0 allocation and 0 consistency errors in {db_name}_DB2WORM_Check.")
                    }
                    (false, false) => {
                        format!("Msg 8928: Simulated page corruption detected in {db_name}_DB2WORM_Check!")
                    }
                }),
                verified_full_guid: if healthy { full_guid.clone() } else { None },
                last_applied_steps: if is_pg { 1 } else { 3 },
                last_error: (!healthy).then(|| {
                    if is_pg {
                        format!("pg_restore check failed on {db_name}_DB2WORM_Check")
                    } else {
                        format!("DBCC CHECKDB failed on {db_name}_DB2WORM_Check")
                    }
                }),
                promoted_at_utc: None,
                last_attempted_checkdb_full_guid: full_guid,
                last_attempted_checkdb_utc: Some(now),
                applied_restore_mode: Some(restore_mode),
                applied_logical_files: Vec::new(),
                pg_write_protected: false,
                newer_backup_expected_by_utc: None,
                seed_failure: None,
            },
        );
        store
            .save(&self.data_dir)
            .map_err(|e| format!("save standby_state.json: {e}"))?;
        if let Ok(cat) = self.app_state.catalog.lock() {
            let check_label = if is_pg {
                "PostgreSQL pg_restore check"
            } else {
                "CHECKDB"
            };
            let ev = if healthy {
                AuditEvent::success(
                    OperationId::new(),
                    "standby.checkdb",
                    format!(
                        "Simulated healthy warm-standby sync + {check_label} PASS for {db_name}"
                    ),
                )
            } else {
                AuditEvent::failure(
                    OperationId::new(),
                    "standby.checkdb",
                    "E_CHECKDB_CORRUPTION",
                    format!("Simulated DBCC CHECKDB corruption alert on {db_name}"),
                )
            };
            let _ = cat.record_audit_event(&ev);
        }
        Ok(())
    }

    /// Spawns a cancellable simulated live transfer (`direct`, `derp`, `stalled`, or `download`)
    /// inside the real `JobCoordinator` so Dashboard live banners, `/backup-jobs#live-activity`,
    /// transport telemetry badges, stall alerts, and operator cancellation can be tested end-to-end.
    pub fn inject_active_transfer(
        &self,
        raw_db: &str,
        mode: &str,
        duration_secs: u64,
    ) -> Result<OperationId, String> {
        let db_name = validate_lab_db_name(raw_db)?;
        let norm_mode = mode.trim().to_ascii_lowercase();
        let (phase, direction, net_path, net_relayed, transport_detail, stalled_mode, mb_per_sec) =
            match norm_mode.as_str() {
                "direct" => (
                    "uploading",
                    TransferDirection::Upload,
                    "Direct (192.168.10.25:41641)",
                    false,
                    "SMB3 3.1.1 · 1024 KiB × 4 stream(s) · AES-256-GCM",
                    false,
                    92.0_f64,
                ),
                "derp" => (
                    "uploading",
                    TransferDirection::Upload,
                    "DERP Relay (fra)",
                    true,
                    "SMB3 3.1.1 · 256 KiB × 2 stream(s) · AES-256-GCM",
                    false,
                    14.5_f64,
                ),
                "stalled" => (
                    "uploading",
                    TransferDirection::Upload,
                    "DERP Relay (fra)",
                    true,
                    "SMB3 3.1.1 · 64 KiB × 1 stream(s) · 1 resume(s)",
                    true,
                    0.0_f64,
                ),
                "download" => (
                    "downloading",
                    TransferDirection::Download,
                    "Direct (192.168.10.25:41641)",
                    false,
                    "SMB3 3.1.1 · 1024 KiB × 2 stream(s) · WireGuard-only",
                    false,
                    78.0_f64,
                ),
                other => {
                    return Err(format!(
                        "Unsupported transfer simulation mode '{other}' (expected direct, derp, stalled, or download)"
                    ));
                }
            };
        let dur = duration_secs.clamp(1, 120);
        let total_bytes: u64 = 512 * 1024 * 1024;
        let dedup_key = format!("lab-transfer:{norm_mode}:{}", OperationId::new());
        let job_name = format!("Lab Simulated Transfer ({norm_mode} · {db_name})");
        let db_for_task = db_name.clone();
        let op_id = self.app_state.coordinator.spawn_progress_task(
            Arc::clone(&self.app_state),
            ScheduledAction::FullCopyOnly,
            dedup_key,
            job_name,
            true,
            move |state, op_id, progress| async move {
                progress.set_current_db(Some(db_for_task.clone()), 0, 1);
                progress.set_phase(
                    phase,
                    Some(format!("{db_for_task}_{norm_mode}.7z ({net_path})")),
                );
                progress.set_network_path(Some(net_path.to_string()), net_relayed);
                progress.set_transport_detail(Some(transport_detail.to_string()));
                let mut done: u64 = if stalled_mode {
                    total_bytes / 3
                } else {
                    16 * 1024 * 1024
                };
                progress.update_transfer_progress(direction, done, total_bytes);
                if stalled_mode {
                    progress.set_transfer_last_progress_age(45);
                }
                let ticks = dur.saturating_mul(4);
                let bytes_per_tick = ((mb_per_sec * 1_000_000.0) / 4.0) as u64;
                let mut cancelled = false;
                for _ in 0..ticks {
                    tokio::select! {
                        biased;
                        () = progress.wait_cancelled() => {
                            cancelled = true;
                            break;
                        }
                        () = tokio::time::sleep(std::time::Duration::from_millis(250)) => {}
                    }
                    if state.coordinator.is_shutting_down() || progress.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    if !stalled_mode {
                        done = done.saturating_add(bytes_per_tick).min(total_bytes);
                        progress.update_transfer_progress(direction, done, total_bytes);
                        if done >= total_bytes {
                            break;
                        }
                    } else {
                        progress.set_transfer_last_progress_age(45);
                    }
                }
                ActionRunSummary {
                    operation_id: op_id,
                    action: ScheduledAction::FullCopyOnly,
                    succeeded_dbs: if cancelled {
                        Vec::new()
                    } else {
                        vec![db_for_task]
                    },
                    failed_dbs: Vec::new(),
                    preflight_warnings: Vec::new(),
                    alert_decision: if cancelled {
                        "cancelled".to_string()
                    } else {
                        "lab_transfer_complete".to_string()
                    },
                    dead_man_pinged: false,
                }
            },
        );
        Ok(op_id)
    }

    /// Counts `(total_files, part_files)` currently stored inside the simulated WORM share.
    #[must_use]
    pub fn count_worm_files(&self) -> (usize, usize) {
        count_files_recursive(&self.worm_dir)
    }
}

/// A full benchmark with plausible numbers: slower and smaller from level to level.
fn sample_matrix_record(
    base: &CompressionBenchmarkRecord,
    created_at_utc: DateTime<Utc>,
) -> CompressionBenchmarkRecord {
    use db2worm_core::{LzLabCodec, LzLabProfile};
    use db2worm_daemon::benchmark_matrix::{
        BenchmarkMatrix, PackFamily, ThreadTest, find_sweet_spot, seven_zip_specs,
    };
    const SAMPLE: u64 = 256 * 1024 * 1024;
    // Profile, size in percent and speed in MiB/s for LZ4, Fast 1 and Zstd 1 to 5.
    let lzlab: [(LzLabProfile, [(f64, f64); 7]); 3] = [
        (
            LzLabProfile::Compact,
            [
                (46.0, 610.0),
                (37.5, 560.0),
                (35.1, 505.0),
                (34.4, 470.0),
                (33.9, 405.0),
                (33.7, 340.0),
                (33.2, 260.0),
            ],
        ),
        (
            LzLabProfile::Lean,
            [
                (46.0, 600.0),
                (37.6, 555.0),
                (35.2, 500.0),
                (34.5, 468.0),
                (34.0, 400.0),
                (33.8, 335.0),
                (33.3, 255.0),
            ],
        ),
        (
            LzLabProfile::Utf16,
            [
                (0.0, 0.0),
                (34.6, 500.0),
                (31.0, 455.0),
                (30.2, 430.0),
                (29.9, 350.0),
                (29.8, 290.0),
                (29.1, 215.0),
            ],
        ),
    ];
    let seven_zip = [
        (100.1, 900.0),
        (31.2, 72.0),
        (30.1, 55.0),
        (28.0, 27.0),
        (27.4, 21.0),
        (25.9, 12.0),
        (36.9, 78.0),
        (35.8, 74.0),
        (34.7, 31.0),
    ];
    let row = |spec: BenchmarkProfileSpec, (size, speed): (f64, f64), threads| {
        let mut row = compute_profile_metrics(
            spec.format,
            spec.level,
            SAMPLE,
            (SAMPLE as f64 * size / 100.0) as u64,
            (256_000.0 / speed) as u64,
            147,
        );
        row.label = format_spec_label(&spec);
        row.lzlab_profile = spec.lzlab_profile;
        row.lzlab_codec = spec.lzlab_codec;
        row.parity_k = spec.parity_k;
        row.can_encrypt = true;
        row.threads = Some(threads);
        row.cpu_percent = Some((f64::from(threads) * 11.5 + 4.0).min(98.0));
        row
    };
    let mut results = Vec::new();
    for (profile, values) in lzlab {
        for (index, value) in values.into_iter().enumerate().filter(|(_, v)| v.1 > 0.0) {
            let (codec, level) = match index {
                0 => (LzLabCodec::Lz4, 2),
                1 => (LzLabCodec::ZstdFast1, 2),
                n => (LzLabCodec::Zstd, n as u8 - 1),
            };
            let spec = BenchmarkProfileSpec {
                format: ArchiveFormat::LzLab,
                level,
                lzlab_profile: Some(profile),
                lzlab_codec: Some(codec),
                parity_k: Some(32),
            };
            results.push(row(spec, value, 4));
        }
    }
    results.extend(
        seven_zip_specs()
            .into_iter()
            .zip(seven_zip)
            .map(|(spec, value)| row(spec, value, 8)),
    );
    let upload_speed = UploadSpeedEstimate {
        mb_per_sec: 37.5,
        source: UploadSpeedSource::Manual,
        measured_at_utc: created_at_utc,
    };
    let sweet_spot = find_sweet_spot(&results, 147, Some(&upload_speed), true);
    let tests = |family, speeds: [f64; 5], best: u8| {
        [1u8, 2, 4, 6, 8]
            .into_iter()
            .zip(speeds)
            .map(move |(threads, mib_per_sec)| ThreadTest {
                family,
                threads,
                mib_per_sec,
                cpu_percent: Some((f64::from(threads) * 11.5 + 4.0).min(98.0)),
                chosen: threads == best,
            })
    };
    CompressionBenchmarkRecord {
        id: OperationId::new(),
        created_at_utc,
        sample_size_bytes: SAMPLE,
        projected_db_gb: 147,
        threads: 4,
        recommendation: select_recommendation(&results, 147),
        results,
        upload_speed: Some(upload_speed),
        lzlab_version: Some("0.9.0".to_string()),
        matrix: Some(BenchmarkMatrix {
            thread_tests: tests(PackFamily::LzLab, [160.0, 300.0, 470.0, 495.0, 505.0], 4)
                .chain(tests(
                    PackFamily::SevenZip,
                    [12.0, 23.0, 42.0, 59.0, 72.0],
                    8,
                ))
                .collect(),
            skipped: Vec::new(),
            sweet_spot,
        }),
        ..base.clone()
    }
}

fn seed_sample_upload_benchmark(data_dir: &Path, created_at: DateTime<Utc>) -> Result<(), String> {
    let payload_mib: u32 = 1024;
    let payload_bytes = u64::from(payload_mib) * 1024 * 1024;
    let profile_a = UploadBenchmarkRunResult {
        label: "Baseline (64 KiB × 1 stream)".to_string(),
        adaptive_large_mtu: false,
        requested_streams: 1,
        effective_chunk_bytes: 65_536,
        active_streams: 1,
        resumes_used: 0,
        bytes_uploaded: payload_bytes,
        elapsed_ms: 49_250,
        mb_per_sec: 21.8,
        mbit_per_sec: 174.4,
        cleanup_ok: true,
        cleanup_warning: None,
    };
    let profile_b = UploadBenchmarkRunResult {
        label: "Optimized (Adaptive Large-MTU × 4 streams)".to_string(),
        adaptive_large_mtu: true,
        requested_streams: 4,
        effective_chunk_bytes: 1_048_576,
        active_streams: 4,
        resumes_used: 0,
        bytes_uploaded: payload_bytes,
        elapsed_ms: 12_480,
        mb_per_sec: 86.0,
        mbit_per_sec: 688.0,
        cleanup_ok: true,
        cleanup_warning: None,
    };
    let speedup_factor = ((profile_b.mb_per_sec / profile_a.mb_per_sec) * 100.0).round() / 100.0;
    let link_mode = Some("Direct (192.168.10.25:41641)".to_string());
    let diagnosis = Some(diagnose_upload_bottleneck(
        "smb3",
        link_mode.as_deref(),
        Some(true),
        &profile_a,
        &profile_b,
        speedup_factor,
    ));
    let report = UploadAbBenchmarkReport {
        operation_id: OperationId::new(),
        created_at_utc: created_at,
        backend_kind: "smb3".to_string(),
        payload_mib,
        payload_bytes,
        negotiated: Some(Smb3NegotiatedInfo {
            dialect: "SMB 3.1.1".to_string(),
            encryption_cipher: Some("AES-256-GCM".to_string()),
            large_mtu: true,
            max_write_size: 1_048_576,
            max_read_size: 1_048_576,
        }),
        tailscale_link_mode: link_mode,
        smb_encryption_enforced: Some(true),
        profile_a,
        profile_b,
        speedup_factor,
        preflight_warnings: Vec::new(),
        diagnosis,
        smb_encryption_baseline: Some(true),
        warmup_cleanup_warning: None,
        target_key: None,
    };
    UploadBenchmarkStore::append(data_dir, &report)
        .map(|_| ())
        .map_err(|e| format!("seed lab upload benchmark: {e}"))
}

fn validate_lab_db_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
    {
        return Err("Invalid database name (1..=64 chars, no path separators)".to_string());
    }
    Ok(trimmed.to_string())
}

fn count_files_recursive(dir: &Path) -> (usize, usize) {
    let mut total = 0usize;
    let mut parts = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return (0, 0);
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let (t, p) = count_files_recursive(&path);
            total += t;
            parts += p;
        } else if path.is_file() {
            total += 1;
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(PART_FILE_SUFFIX))
            {
                parts += 1;
            }
        }
    }
    (total, parts)
}

fn seed_demo_vault(data_dir: &Path) -> Result<(), String> {
    save_secret(data_dir, "DB2WORM_7Z_PASSWORD", LAB_DEMO_ARCHIVE_PASSWORD)
        .map_err(|e| format!("seed vault 7z: {e}"))?;
    save_secret(
        data_dir,
        "DB2WORM_DB_PASSWORD",
        "LabDemoDbPass!2026-NotProd",
    )
    .map_err(|e| format!("seed vault db: {e}"))?;
    save_secret(data_dir, "DB2WORM_TELEGRAM_BOT_TOKEN", "lab-demo-token")
        .map_err(|e| format!("seed vault telegram: {e}"))?;
    Ok(())
}

fn seed_lab_config_history(
    data_dir: &Path,
    cfg_path: &Path,
    active_cfg: &DaemonConfig,
) -> Result<(), String> {
    let mut baseline = active_cfg.clone();
    baseline.storage.quota_gb = active_cfg.storage.quota_gb.saturating_sub(50).max(50);
    baseline.storage.worm_lock_days = 14;
    baseline.storage.retention_days = 21;
    baseline
        .save(cfg_path)
        .map_err(|e| format!("save lab baseline config: {e}"))?;
    capture_config_snapshot(data_dir, cfg_path, "lab-initial-baseline")
        .map_err(|e| format!("capture lab baseline snapshot: {e}"))?;

    let mut previous = active_cfg.clone();
    previous.storage.quota_gb = active_cfg.storage.quota_gb.saturating_sub(20).max(60);
    previous
        .save(cfg_path)
        .map_err(|e| format!("save lab previous config: {e}"))?;
    capture_config_snapshot(data_dir, cfg_path, "settings-save")
        .map_err(|e| format!("capture lab previous snapshot: {e}"))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn seed_lab_watcher_status(
    data_dir: &Path,
    checked_at_utc: DateTime<Utc>,
    healthy: bool,
    manifests_total: usize,
    worm_immutable_archives: usize,
    degraded_sidecars: usize,
    problems: Vec<String>,
    alert_decision: &str,
) -> Result<(), String> {
    let snap = WatcherStatusSnapshot {
        checked_at_utc,
        manifests_total,
        manifests_verified_now: manifests_total,
        worm_readonly_archives: manifests_total,
        worm_immutable_archives,
        orphaned_archives: 0,
        degraded_sidecars,
        oldest_check_at_utc: Some(checked_at_utc - chrono::Duration::hours(20)),
        contents_not_checked: false,
        total_used_bytes: (manifests_total as u64).saturating_mul(256 * 1024 * 1024),
        problems,
        healthy,
        alert_decision: alert_decision.to_string(),
    };
    let json = serde_json::to_string_pretty(&snap)
        .map_err(|e| format!("serialize lab watcher_status.json: {e}"))?;
    fs::write(
        data_dir.join(db2worm_daemon::status::WATCHER_STATUS_FILENAME),
        json,
    )
    .map_err(|e| format!("write lab watcher_status.json: {e}"))?;
    Ok(())
}

fn make_mssql_conn(
    id: &str,
    name: &str,
    host: &str,
    port: Option<u16>,
    instance_name: Option<&str>,
) -> DbmsConnectionConfig {
    DbmsConnectionConfig {
        id: id.to_string(),
        name: name.to_string(),
        engine: DatabaseEngine::MsSql,
        host: host.to_string(),
        port,
        instance_name: instance_name.map(str::to_string),
        windows_auth: false,
        username: Some("db2worm_backup".to_string()),
        password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
        encrypt_connection: true,
        trust_server_certificate: true,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        enabled: true,
    }
}

fn make_pg_conn(id: &str, name: &str, host: &str, port: Option<u16>) -> DbmsConnectionConfig {
    DbmsConnectionConfig {
        id: id.to_string(),
        name: name.to_string(),
        engine: DatabaseEngine::PostgreSql,
        host: host.to_string(),
        port,
        instance_name: None,
        windows_auth: false,
        username: Some("db2worm_backup".to_string()),
        password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
        encrypt_connection: true,
        trust_server_certificate: true,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        enabled: true,
    }
}

/// Age of the newest seeded FULL backup.
const SEEDED_FULL_AGE: Duration = Duration::hours(8);

/// Plans FULL backups for the time of the seeded one, so that a healthy lab looks healthy at every
/// hour of the day.
fn align_full_schedules(cfg: &mut DaemonConfig, last_full: DateTime<Utc>) {
    let (hour, minute) = (last_full.hour(), last_full.minute());
    cfg.schedule.full_hour_utc = hour;
    cfg.schedule.full_minute_utc = minute;
    for job in &mut cfg.jobs {
        job.schedule.full_hour_utc = hour;
        job.schedule.full_minute_utc = minute;
    }
}

fn seed_standard_connections_and_jobs(cfg: &mut DaemonConfig) {
    cfg.connections.push(make_mssql_conn(
        "primary-mssql",
        "Primary MS SQL 2022 (WAWI)",
        "127.0.0.1",
        Some(1433),
        Some("WAWI"),
    ));
    cfg.connections.push(make_pg_conn(
        "primary-pg",
        "PostgreSQL 17 (Shop)",
        "127.0.0.1",
        Some(5432),
    ));
    cfg.databases.push(DatabaseTargetConfig {
        name: "eazybusiness".to_string(),
        engine: DatabaseEngine::MsSql,
        host: "127.0.0.1".to_string(),
        port: Some(1433),
        instance_name: Some("WAWI".to_string()),
        username: Some("db2worm_backup".to_string()),
        password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
        windows_auth: false,
        trust_server_certificate: true,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        msdb_cleanup_retention_days: Some(30),
        require_pg_globals: false,
        pg_backup_mode: Default::default(),
        sql_compress: true,
        enabled: true,
    });
    cfg.jobs.push(BackupJobConfig {
        id: "erp-daily-worm".to_string(),
        name: "ERP WORM Backup (FULL + DIFF + 10m LOG)".to_string(),
        enabled: true,
        connection_id: "primary-mssql".to_string(),
        selection_mode: DatabaseSelectionMode::Selected,
        selected_databases: vec!["eazybusiness".to_string(), "ERP_Finance".to_string()],
        destination_label: "Synology WriteOnce (Lab)".to_string(),
        ..Default::default()
    });
}

fn default_mssql_logical_files(db_name: &str) -> Vec<MsSqlLogicalFile> {
    vec![
        MsSqlLogicalFile {
            logical_name: db_name.to_string(),
            physical_name: format!(r"D:\SQLData\{db_name}.mdf"),
            file_type: "D".to_string(),
            size_bytes: None,
        },
        MsSqlLogicalFile {
            logical_name: format!("{db_name}_log"),
            physical_name: format!(r"E:\SQLLog\{db_name}_log.ldf"),
            file_type: "L".to_string(),
            size_bytes: None,
        },
    ]
}

fn db_guid_suffix(db_name: &str, step: u64) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in db_name.to_ascii_lowercase().bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash.wrapping_add(step) % 1_000_000_000_000
}

fn seed_mssql_chain(
    worm_dir: &Path,
    subdir: &str,
    catalog: Option<&CatalogStore>,
    db_name: &str,
    source_id: &str,
    now: DateTime<Utc>,
    inject_gap: bool,
) -> Result<(), String> {
    let full_guid = format!("11111111-1111-1111-1111-{:012}", db_guid_suffix(db_name, 1));
    let fork_id = format!("AAAAAAAA-AAAA-AAAA-AAAA-{:012}", db_guid_suffix(db_name, 2));
    let steps = [
        (
            BackupKind::Full,
            now - SEEDED_FULL_AGE,
            "20000000001000001",
            "20000000001500001",
            full_guid.clone(),
            None,
        ),
        (
            BackupKind::Diff,
            now - Duration::hours(4),
            "20000000002000001",
            "20000000002500001",
            format!("22222222-2222-2222-2222-{:012}", db_guid_suffix(db_name, 3)),
            Some(full_guid.clone()),
        ),
        (
            BackupKind::Log,
            now - Duration::minutes(25),
            "20000000002500001",
            "20000000003000001",
            format!("33333333-3333-3333-3333-{:012}", db_guid_suffix(db_name, 4)),
            None,
        ),
        (
            BackupKind::Log,
            now - Duration::minutes(10),
            if inject_gap {
                "20000000009000001"
            } else {
                "20000000003000001"
            },
            if inject_gap {
                "20000000009500001"
            } else {
                "20000000004000001"
            },
            format!("44444444-4444-4444-4444-{:012}", db_guid_suffix(db_name, 5)),
            None,
        ),
    ];

    for (kind, ts, first_lsn, last_lsn, guid, diff_base) in steps {
        let manifest = write_mssql_artifact(
            worm_dir,
            subdir,
            db_name,
            source_id,
            kind,
            ts,
            MsSqlLsnMetadata {
                first_lsn: first_lsn.to_string(),
                last_lsn: last_lsn.to_string(),
                checkpoint_lsn: first_lsn.to_string(),
                database_backup_lsn: "20000000001000001".to_string(),
                backup_set_guid: guid,
                differential_base_guid: diff_base,
                recovery_fork_id: fork_id.clone(),
                is_damaged: false,
                backup_start_utc: Some(ts - Duration::seconds(18)),
                backup_finish_utc: Some(ts),
                server_utc_offset_minutes: Some(60),
                logical_files: default_mssql_logical_files(db_name),
                has_backup_checksums: Some(true),
            },
        )?;
        if let Some(cat) = catalog {
            let rel = format!(
                "{subdir}/{}/{}/{}",
                sanitize_identifier(db_name),
                kind.as_str(),
                manifest.archive_file_name
            );
            cat.record_backup("lab-worm-nas", &rel, &manifest)
                .map_err(|e| format!("record seeded backup: {e}"))?;
        }
    }
    Ok(())
}

fn seed_mssql_legacy_full_without_lock(
    worm_dir: &Path,
    subdir: &str,
    catalog: Option<&CatalogStore>,
    db_name: &str,
    source_id: &str,
    ts: DateTime<Utc>,
) -> Result<(), String> {
    let full_guid = format!("77777777-7777-7777-7777-{:012}", db_guid_suffix(db_name, 9));
    let fork_id = format!(
        "CCCCCCCC-CCCC-CCCC-CCCC-{:012}",
        db_guid_suffix(db_name, 10)
    );
    let manifest = write_mssql_artifact_opts(
        worm_dir,
        subdir,
        db_name,
        source_id,
        BackupKind::Full,
        ts,
        MsSqlLsnMetadata {
            first_lsn: "10000000001000001".to_string(),
            last_lsn: "10000000001500001".to_string(),
            checkpoint_lsn: "10000000001000001".to_string(),
            database_backup_lsn: "10000000001000001".to_string(),
            backup_set_guid: full_guid,
            differential_base_guid: None,
            recovery_fork_id: fork_id,
            is_damaged: false,
            backup_start_utc: Some(ts - Duration::seconds(20)),
            backup_finish_utc: Some(ts),
            server_utc_offset_minutes: Some(60),
            logical_files: default_mssql_logical_files(db_name),
            has_backup_checksums: Some(true),
        },
        false,
        WormProtectionLevel::Verified,
        false,
        None,
    )?;
    if let Some(cat) = catalog {
        let rel = format!(
            "{subdir}/{}/FULL/{}",
            sanitize_identifier(db_name),
            manifest.archive_file_name
        );
        cat.record_backup("lab-worm-nas", &rel, &manifest)
            .map_err(|e| format!("record legacy full backup: {e}"))?;
    }
    Ok(())
}

fn seed_mssql_copy_only_full(
    worm_dir: &Path,
    subdir: &str,
    catalog: Option<&CatalogStore>,
    db_name: &str,
    source_id: &str,
    ts: DateTime<Utc>,
) -> Result<BackupManifest, String> {
    let full_guid = format!("55555555-5555-5555-5555-{:012}", db_guid_suffix(db_name, 7));
    let fork_id = format!("BBBBBBBB-BBBB-BBBB-BBBB-{:012}", db_guid_suffix(db_name, 8));
    let manifest = write_mssql_artifact_opts(
        worm_dir,
        subdir,
        db_name,
        source_id,
        BackupKind::Full,
        ts,
        MsSqlLsnMetadata {
            first_lsn: "30000000001000001".to_string(),
            last_lsn: "30000000001500001".to_string(),
            checkpoint_lsn: "30000000001000001".to_string(),
            database_backup_lsn: "30000000001000001".to_string(),
            backup_set_guid: full_guid,
            differential_base_guid: None,
            recovery_fork_id: fork_id,
            is_damaged: false,
            backup_start_utc: Some(ts - Duration::seconds(16)),
            backup_finish_utc: Some(ts),
            server_utc_offset_minutes: Some(60),
            logical_files: default_mssql_logical_files(db_name),
            has_backup_checksums: Some(true),
        },
        true,
        WormProtectionLevel::Configured,
        true,
        Some(ts + Duration::days(30)),
    )?;
    if let Some(cat) = catalog {
        let rel = format!(
            "{subdir}/{}/FULL/{}",
            sanitize_identifier(db_name),
            manifest.archive_file_name
        );
        cat.record_backup("lab-worm-nas", &rel, &manifest)
            .map_err(|e| format!("record copy-only backup: {e}"))?;
    }
    Ok(manifest)
}

fn write_mssql_artifact(
    worm_dir: &Path,
    subdir: &str,
    db_name: &str,
    source_id: &str,
    kind: BackupKind,
    ts: DateTime<Utc>,
    lsn: MsSqlLsnMetadata,
) -> Result<BackupManifest, String> {
    write_mssql_artifact_opts(
        worm_dir,
        subdir,
        db_name,
        source_id,
        kind,
        ts,
        lsn,
        false,
        WormProtectionLevel::Verified,
        false,
        Some(ts + Duration::days(30)),
    )
}

#[allow(clippy::too_many_arguments)]
fn write_mssql_artifact_opts(
    worm_dir: &Path,
    subdir: &str,
    db_name: &str,
    source_id: &str,
    kind: BackupKind,
    ts: DateTime<Utc>,
    lsn: MsSqlLsnMetadata,
    is_copy_only: bool,
    worm_level: WormProtectionLevel,
    make_readonly: bool,
    worm_lock_until_utc: Option<DateTime<Utc>>,
) -> Result<BackupManifest, String> {
    let backup_id = BackupId::new();
    let base = BackupManifest::build_base_name(db_name, kind, ts, backup_id);
    let archive_name = format!("{base}.7z");
    let tier_dir = worm_dir
        .join(subdir)
        .join(sanitize_identifier(db_name))
        .join(kind.as_str());
    fs::create_dir_all(&tier_dir).map_err(|e| format!("create tier dir: {e}"))?;
    let archive_path = tier_dir.join(&archive_name);
    let payload = format!(
        "DB2WORM-LAB-SIMULATED-ARCHIVE|db={db_name}|kind={}|copy_only={is_copy_only}|lsn={}-{}|ts={}\n",
        kind.as_str(),
        lsn.first_lsn,
        lsn.last_lsn,
        ts.to_rfc3339()
    );
    fs::write(&archive_path, payload.as_bytes()).map_err(|e| format!("write archive: {e}"))?;
    let (sha256, actual_size) =
        sha256_file(&archive_path).map_err(|e| format!("hash archive: {e}"))?;
    let display_orig = match kind {
        // Small enough that the demo backups fit on the drive of a test machine.
        BackupKind::Full => 4 * GIB,
        BackupKind::Diff => GIB,
        BackupKind::Log => 128 * 1024 * 1024,
    };
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id,
        engine: DatabaseEngine::MsSql,
        database_name: db_name.to_string(),
        backup_kind: kind,
        is_copy_only,
        created_at_utc: ts,
        created_at_epoch: ts.timestamp(),
        archive_file_name: archive_name.clone(),
        archive_size_bytes: actual_size,
        archive_sha256: sha256,
        original_file_name: format!(
            "{base}.{}",
            if kind == BackupKind::Log {
                "trn"
            } else {
                "bak"
            }
        ),
        original_size_bytes: display_orig,
        encrypted: true,
        header_encrypted: true,
        compression_level: 3,
        server_free_bytes: 280 * GIB,
        worm_level_at_upload: worm_level,
        mssql_lsn: Some(lsn),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: Some(source_id.to_string()),
        pg_globals_status: None,
        archive_codec: None,
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc,
        pg_pitr: None,
    };
    let manifest_path = tier_dir.join(format!("{archive_name}{MANIFEST_FILE_SUFFIX}"));
    let json =
        serde_json::to_string_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    fs::write(&manifest_path, json).map_err(|e| format!("write manifest: {e}"))?;
    if make_readonly {
        for p in [&archive_path, &manifest_path] {
            if let Ok(meta) = fs::metadata(p) {
                let mut perms = meta.permissions();
                perms.set_readonly(true);
                let _ = fs::set_permissions(p, perms);
            }
        }
    }
    Ok(manifest)
}

fn seed_postgres_backup(
    worm_dir: &Path,
    subdir: &str,
    catalog: Option<&CatalogStore>,
    db_name: &str,
    source_id: &str,
    ts: DateTime<Utc>,
    globals_status: PgGlobalsStatus,
) -> Result<(), String> {
    let manifest =
        write_postgres_artifact(worm_dir, subdir, db_name, source_id, ts, globals_status)?;
    if let Some(cat) = catalog {
        let rel = format!(
            "{subdir}/{}/FULL/{}",
            sanitize_identifier(db_name),
            manifest.archive_file_name
        );
        cat.record_backup("lab-worm-nas", &rel, &manifest)
            .map_err(|e| format!("record pg backup: {e}"))?;
    }
    Ok(())
}

fn write_postgres_artifact(
    worm_dir: &Path,
    subdir: &str,
    db_name: &str,
    source_id: &str,
    ts: DateTime<Utc>,
    globals_status: PgGlobalsStatus,
) -> Result<BackupManifest, String> {
    let backup_id = BackupId::new();
    let base = BackupManifest::build_base_name(db_name, BackupKind::Full, ts, backup_id);
    let archive_name = format!("{base}.7z");
    let tier_dir = worm_dir
        .join(subdir)
        .join(sanitize_identifier(db_name))
        .join("FULL");
    fs::create_dir_all(&tier_dir).map_err(|e| format!("create pg tier dir: {e}"))?;
    let archive_path = tier_dir.join(&archive_name);
    let payload = format!(
        "DB2WORM-LAB-SIMULATED-PG-DUMP|db={db_name}|ts={}\n",
        ts.to_rfc3339()
    );
    fs::write(&archive_path, payload.as_bytes()).map_err(|e| format!("write pg archive: {e}"))?;
    let (sha256, actual_size) =
        sha256_file(&archive_path).map_err(|e| format!("hash pg archive: {e}"))?;
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id,
        engine: DatabaseEngine::PostgreSql,
        database_name: db_name.to_string(),
        backup_kind: BackupKind::Full,
        is_copy_only: false,
        created_at_utc: ts,
        created_at_epoch: ts.timestamp(),
        archive_file_name: archive_name.clone(),
        archive_size_bytes: actual_size,
        archive_sha256: sha256,
        original_file_name: format!("{base}.dump"),
        original_size_bytes: 4 * GIB,
        encrypted: true,
        header_encrypted: true,
        compression_level: 3,
        server_free_bytes: 280 * GIB,
        worm_level_at_upload: WormProtectionLevel::Verified,
        mssql_lsn: None,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: Some(source_id.to_string()),
        pg_globals_status: Some(globals_status),
        archive_codec: None,
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: Some(ts + Duration::days(30)),
        pg_pitr: None,
    };
    let manifest_path = tier_dir.join(format!("{archive_name}{MANIFEST_FILE_SUFFIX}"));
    let json =
        serde_json::to_string_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    fs::write(&manifest_path, json).map_err(|e| format!("write manifest: {e}"))?;
    Ok(manifest)
}

fn seed_postgres_physical_pitr_chain(
    worm_dir: &Path,
    subdir: &str,
    catalog: Option<&CatalogStore>,
    cluster_name: &str,
    source_id: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let base_ts = now - Duration::hours(2);
    let base_id = BackupId::new();
    let base_name =
        BackupManifest::build_base_name(cluster_name, BackupKind::Full, base_ts, base_id);
    let base_archive = format!("{base_name}.7z");
    let full_dir = worm_dir
        .join(subdir)
        .join(sanitize_identifier(cluster_name))
        .join("FULL");
    fs::create_dir_all(&full_dir).map_err(|e| format!("create pg pitr full dir: {e}"))?;
    let base_path = full_dir.join(&base_archive);
    fs::write(
        &base_path,
        format!(
            "DB2WORM-LAB-PG-BASEBACKUP|cluster={cluster_name}|ts={}\n",
            base_ts.to_rfc3339()
        ),
    )
    .map_err(|e| format!("write pg basebackup: {e}"))?;
    let (base_sha, base_size) = sha256_file(&base_path).map_err(|e| format!("hash base: {e}"))?;
    let base_manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id: base_id,
        engine: DatabaseEngine::PostgreSql,
        database_name: cluster_name.to_string(),
        backup_kind: BackupKind::Full,
        is_copy_only: false,
        created_at_utc: base_ts,
        created_at_epoch: base_ts.timestamp(),
        archive_file_name: base_archive.clone(),
        archive_size_bytes: base_size,
        archive_sha256: base_sha,
        original_file_name: "base.tar".to_string(),
        original_size_bytes: 6 * GIB,
        encrypted: true,
        header_encrypted: true,
        compression_level: 3,
        server_free_bytes: 280 * GIB,
        worm_level_at_upload: WormProtectionLevel::Verified,
        mssql_lsn: None,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: Some(source_id.to_string()),
        pg_globals_status: Some(PgGlobalsStatus::Included),
        archive_codec: None,
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: Some(base_ts + Duration::days(30)),
        pg_pitr: Some(PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("000000010000000000000002".to_string()),
            stop_wal: Some("000000010000000000000002".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: Some(6 * GIB),
            system_identifier: None,
            wal_commits_inspected: false,
        }),
    };
    let base_manifest_path = full_dir.join(format!("{base_archive}{MANIFEST_FILE_SUFFIX}"));
    fs::write(
        &base_manifest_path,
        serde_json::to_string_pretty(&base_manifest)
            .map_err(|e| format!("serialize pg base manifest: {e}"))?,
    )
    .map_err(|e| format!("write pg base manifest: {e}"))?;
    if let Some(cat) = catalog {
        let rel = format!(
            "{subdir}/{}/FULL/{base_archive}",
            sanitize_identifier(cluster_name)
        );
        cat.record_backup("lab-worm-nas", &rel, &base_manifest)
            .map_err(|e| format!("record pg base backup: {e}"))?;
    }

    let log_dir = worm_dir
        .join(subdir)
        .join(sanitize_identifier(cluster_name))
        .join("LOG");
    fs::create_dir_all(&log_dir).map_err(|e| format!("create pg pitr log dir: {e}"))?;

    let wal_steps = [
        ("000000010000000000000002", now - Duration::minutes(45)),
        ("000000010000000000000003", now - Duration::minutes(25)),
        ("000000010000000000000004", now - Duration::minutes(8)),
    ];
    for (wal_seg, commit_ts) in wal_steps {
        let wal_id = BackupId::new();
        let wal_base =
            BackupManifest::build_base_name(cluster_name, BackupKind::Log, commit_ts, wal_id);
        let wal_archive = format!("{wal_base}.7z");
        let wal_path = log_dir.join(&wal_archive);
        fs::write(
            &wal_path,
            format!(
                "DB2WORM-LAB-PG-WAL|seg={wal_seg}|ts={}\n",
                commit_ts.to_rfc3339()
            ),
        )
        .map_err(|e| format!("write pg wal: {e}"))?;
        let (wal_sha, wal_size) = sha256_file(&wal_path).map_err(|e| format!("hash wal: {e}"))?;
        let wal_manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: wal_id,
            engine: DatabaseEngine::PostgreSql,
            database_name: cluster_name.to_string(),
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            created_at_utc: commit_ts,
            created_at_epoch: commit_ts.timestamp(),
            archive_file_name: wal_archive.clone(),
            archive_size_bytes: wal_size,
            archive_sha256: wal_sha,
            original_file_name: wal_seg.to_string(),
            original_size_bytes: 16 * 1024 * 1024,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 280 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            source_id: Some(source_id.to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: Some(commit_ts + Duration::days(30)),
            pg_pitr: Some(PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some(wal_seg.to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: Some(commit_ts),
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        };
        let wal_manifest_path = log_dir.join(format!("{wal_archive}{MANIFEST_FILE_SUFFIX}"));
        fs::write(
            &wal_manifest_path,
            serde_json::to_string_pretty(&wal_manifest)
                .map_err(|e| format!("serialize pg wal manifest: {e}"))?,
        )
        .map_err(|e| format!("write pg wal manifest: {e}"))?;
        if let Some(cat) = catalog {
            let rel = format!(
                "{subdir}/{}/LOG/{wal_archive}",
                sanitize_identifier(cluster_name)
            );
            cat.record_backup("lab-worm-nas", &rel, &wal_manifest)
                .map_err(|e| format!("record pg wal backup: {e}"))?;
        }
    }

    // Also seed a `.backup` history auxiliary file so `/restore` UI filtering is exercised live.
    let aux_ts = base_ts + Duration::seconds(5);
    let aux_id = BackupId::new();
    let aux_file = "000000010000000000000002.00000028.backup";
    let aux_base = BackupManifest::build_base_name(cluster_name, BackupKind::Log, aux_ts, aux_id);
    let aux_archive = format!("{aux_base}.7z");
    let aux_path = log_dir.join(&aux_archive);
    fs::write(&aux_path, "START WAL LOCATION: 0/2000028\n")
        .map_err(|e| format!("write pg backup history: {e}"))?;
    let (aux_sha, aux_size) = sha256_file(&aux_path).map_err(|e| format!("hash aux: {e}"))?;
    let aux_manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id: aux_id,
        engine: DatabaseEngine::PostgreSql,
        database_name: cluster_name.to_string(),
        backup_kind: BackupKind::Log,
        is_copy_only: false,
        created_at_utc: aux_ts,
        created_at_epoch: aux_ts.timestamp(),
        archive_file_name: aux_archive.clone(),
        archive_size_bytes: aux_size,
        archive_sha256: aux_sha,
        original_file_name: aux_file.to_string(),
        original_size_bytes: 32,
        encrypted: true,
        header_encrypted: true,
        compression_level: 3,
        server_free_bytes: 280 * GIB,
        worm_level_at_upload: WormProtectionLevel::Verified,
        mssql_lsn: None,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        source_id: Some(source_id.to_string()),
        pg_globals_status: None,
        archive_codec: None,
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: Some(aux_ts + Duration::days(30)),
        pg_pitr: Some(PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: None,
            auxiliary_file_name: Some(aux_file.to_string()),
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        }),
    };
    let aux_manifest_path = log_dir.join(format!("{aux_archive}{MANIFEST_FILE_SUFFIX}"));
    fs::write(
        &aux_manifest_path,
        serde_json::to_string_pretty(&aux_manifest)
            .map_err(|e| format!("serialize pg aux manifest: {e}"))?,
    )
    .map_err(|e| format!("write pg aux manifest: {e}"))?;
    if let Some(cat) = catalog {
        let rel = format!(
            "{subdir}/{}/LOG/{aux_archive}",
            sanitize_identifier(cluster_name)
        );
        cat.record_backup("lab-worm-nas", &rel, &aux_manifest)
            .map_err(|e| format!("record pg aux backup: {e}"))?;
    }
    Ok(())
}

fn write_worm_part_file(
    worm_dir: &Path,
    subdir: &str,
    db_name: &str,
    tier: &str,
) -> Result<String, String> {
    let dir = worm_dir
        .join(subdir)
        .join(sanitize_identifier(db_name))
        .join(tier);
    fs::create_dir_all(&dir).map_err(|e| format!("create part dir: {e}"))?;
    let file_name = format!(
        "{}_{}_{}.7z{PART_FILE_SUFFIX}",
        sanitize_identifier(db_name),
        tier,
        OperationId::new()
    );
    let path = dir.join(&file_name);
    fs::write(&path, b"interrupted upload fragment").map_err(|e| format!("write part: {e}"))?;
    let mut perms = fs::metadata(&path)
        .map_err(|e| format!("stat part: {e}"))?
        .permissions();
    perms.set_readonly(true);
    let _ = fs::set_permissions(&path, perms);
    Ok(format!(
        "{subdir}/{}/{tier}/{file_name}",
        sanitize_identifier(db_name)
    ))
}

fn write_pending_upload_stub(data_dir: &Path, db_name: &str) -> Result<(), String> {
    let dir = data_dir.join("pending_uploads");
    let staging_dir = data_dir.join("staging").join("lab-pending");
    fs::create_dir_all(&dir).map_err(|e| format!("create pending_uploads: {e}"))?;
    fs::create_dir_all(&staging_dir).map_err(|e| format!("create pending staging: {e}"))?;
    let native_path = staging_dir.join("pending.trn");
    fs::write(&native_path, b"DB2WORM-LAB-PENDING-TRN")
        .map_err(|e| format!("write pending trn: {e}"))?;
    let id = BackupId::new();
    let rec = PendingUploadRecord {
        backup_id: id,
        database_name: db_name.to_string(),
        engine: DatabaseEngine::MsSql,
        backup_kind: BackupKind::Log,
        is_copy_only: false,
        staging_dir,
        local_native_path: native_path,
        original_file_name: "pending.trn".to_string(),
        original_size_bytes: 23,
        sidecar_files: Vec::new(),
        mssql_lsn: None,
        source_id: Some(format!("mssql:127.0.0.1:1433:WAWI:{db_name}")),
        pg_globals_status: None,
        pg_pitr: None,
        archive_format: ArchiveFormat::SevenZip,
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
        server_free_bytes: 280 * GIB,
        created_at_utc: Utc::now(),
    };
    let payload =
        serde_json::to_string_pretty(&rec).map_err(|e| format!("serialize pending record: {e}"))?;
    let file = dir.join(format!("{id}.json"));
    fs::write(&file, payload).map_err(|e| format!("write pending stub: {e}"))?;
    Ok(())
}

/// One finished full backup of a job and one restore, with their steps.
fn seed_runs(
    catalog: &CatalogStore,
    job: &BackupJobConfig,
    now: DateTime<Utc>,
) -> Result<(), String> {
    let backup = [
        ("sql_backup", 0, 1_500_000),
        ("compressing", 1_500_000, 2_400_000),
        ("uploading", 2_400_000, 2_820_000),
        ("local_copy", 2_400_000, 2_550_000),
    ];
    let restore = [
        ("downloading", 0, 420_000),
        ("restore_full", 420_000, 900_000),
    ];
    // The day before, the drive of the second copy was full.
    let copy_error = "There is not enough space on the disk. (os error 112)";
    for (action, kind, name, started, steps, copy_error) in [
        (
            "full_regular",
            "backup",
            job.name.as_str(),
            now - SEEDED_FULL_AGE,
            &backup[..],
            None,
        ),
        (
            "full_regular",
            "backup",
            job.name.as_str(),
            now - SEEDED_FULL_AGE - Duration::days(1),
            &backup[..],
            Some(copy_error),
        ),
        (
            "restore_test",
            "restore",
            "Disaster Restore (eazybusiness)",
            now - Duration::hours(30),
            &restore[..],
            None,
        ),
    ] {
        let load = serde_json::json!({
            "measured_ms": 0, "cpu_ms": 0.0, "cpu_max": 0.0, "mem_max": 0,
            "disk_read_bytes": 0, "disk_write_bytes": 0, "net_in_bytes": 0, "net_out_bytes": 0
        });
        let duration_ms = steps.iter().map(|(_, _, end)| *end).max();
        let steps: Vec<_> = steps
            .iter()
            .map(|(phase, start, end)| {
                let error = copy_error.filter(|_| *phase == "local_copy");
                let is_stored = matches!(*phase, "uploading" | "local_copy") && error.is_none();
                serde_json::json!({
                    "phase": phase, "database": "eazybusiness", "start_ms": start, "end_ms": end,
                    "bytes": is_stored.then_some(38 * GIB), "error": error
                })
            })
            .collect();
        let summary = serde_json::json!({
            "action": action,
            "kind": kind,
            "job_id": (kind == "backup").then_some(&job.id),
            "job_name": name,
            "started_at_utc": started,
            "duration_ms": duration_ms,
            "state": if copy_error.is_some() { "failed" } else { "completed" },
            "encrypted": true,
            "memory_total": 64 * GIB,
            "load": load,
            "steps": steps,
        });
        catalog
            .record_run_profile(&RunProfileRow {
                operation_id: OperationId::new().to_string(),
                started_at_utc: started,
                is_log: false,
                is_backup: kind == "backup",
                summary_json: summary.to_string(),
                samples_json: "[]".to_string(),
            })
            .map_err(|e| format!("record run: {e}"))?;
    }
    Ok(())
}

fn seed_restore_test(
    catalog: &CatalogStore,
    db_name: &str,
    ts: DateTime<Utc>,
    passed: bool,
    duration_secs: u64,
) -> Result<(), String> {
    let summary = if passed {
        format!(
            "Isolated {db_name}_RestoreTest + DBCC CHECKDB (DATA_PURITY) passed in {duration_secs}s"
        )
    } else {
        format!(
            "DBCC CHECKDB reported page allocation/consistency failure in {db_name}_RestoreTest"
        )
    };
    catalog
        .record_restore_test(&RestoreTestRecord {
            operation_id: OperationId::new(),
            database_name: db_name.to_string(),
            tested_at_utc: ts,
            target_point_in_time_utc: ts - Duration::minutes(15),
            duration_secs,
            files_restored: 4,
            checkdb_passed: passed,
            passed,
            summary,
            source_id: None,
        })
        .map_err(|e| format!("record restore test: {e}"))?;
    Ok(())
}
