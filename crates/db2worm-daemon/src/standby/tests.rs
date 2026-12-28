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
        pg_pitr: None,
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
    assert!(validate_script_path_in_root(&dir.path().display().to_string(), dir.path()).is_err());
    let outside_dir = tempfile::tempdir().unwrap();
    let outside_file = outside_dir.path().join("outside.sh");
    std::fs::write(&outside_file, "echo nope\n").unwrap();
    assert!(validate_script_path_in_root(&outside_file.display().to_string(), dir.path()).is_err());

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
        pause_on_corruption: false,
    };

    let norec =
        build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest)).unwrap();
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
        build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest)).unwrap();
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
    // `*` leaves the standby server its own `master` and `msdb`.
    let mut system_manifest = manifest.clone();
    system_manifest.database_name = "msdb".to_string();
    let without_system = build_standby_restore_plan(
        &linux_multi,
        &mssql_conn,
        &[manifest.clone(), system_manifest],
    )
    .unwrap();
    assert_eq!(without_system.target_database, "Mirror_eazybusiness");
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
    let rec =
        build_standby_restore_plan(&task, &mssql_conn, std::slice::from_ref(&manifest)).unwrap();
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
        build_standby_restore_plan(&task, &pg_conn, std::slice::from_ref(&pg_manifest)).unwrap();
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
    pg_calls: Mutex<Vec<(String, bool, PgRestorePurpose)>>,
    pg_hotspare: Mutex<Result<PgHotspareStatus, String>>,
    inject_checkdb_corruption: Mutex<bool>,
    inject_checkdb_exec_err: Mutex<bool>,
    inject_pg_err: Mutex<bool>,
    fail_query_state: Mutex<bool>,
    keep_restoring_on_stopat_files: Mutex<Vec<String>>,
    volume_stats_override: Mutex<Option<Result<Vec<MsSqlVolumeInfo>, String>>>,
    db_file_allocations: Mutex<BTreeMap<String, Vec<MsSqlDbFileAllocation>>>,
    /// A RESTORE that contains this text is cut off and leaves the database in RESTORING.
    interrupt_restore: Mutex<Option<String>>,
    /// Checks run forever, like CHECKDB on a huge database.
    hang_checks: Mutex<bool>,
    check_hangs: tokio::sync::Notify,
    login_without_rights: Mutex<Option<String>>,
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
            pg_hotspare: Mutex::new(Ok(PgHotspareStatus::NotFound)),
            inject_checkdb_corruption: Mutex::new(false),
            inject_checkdb_exec_err: Mutex::new(false),
            inject_pg_err: Mutex::new(false),
            fail_query_state: Mutex::new(false),
            keep_restoring_on_stopat_files: Mutex::new(Vec::new()),
            volume_stats_override: Mutex::new(None),
            db_file_allocations: Mutex::new(BTreeMap::new()),
            interrupt_restore: Mutex::new(None),
            hang_checks: Mutex::new(false),
            check_hangs: tokio::sync::Notify::new(),
            login_without_rights: Mutex::new(None),
        }
    }

    /// Returns once a check hangs because of `hang_checks`.
    async fn wait_until_check_hangs(&self) {
        tokio::time::timeout(Duration::from_secs(60), self.check_hangs.notified())
            .await
            .expect("the check has to start");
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

    async fn mssql_login_without_restore_rights(&self) -> Result<Option<String>, String> {
        Ok(self.login_without_rights.lock().unwrap().clone())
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
            let interrupt = self.interrupt_restore.lock().unwrap().clone();
            if interrupt.is_some_and(|needle| sql.contains(&needle)) {
                self.db_states
                    .lock()
                    .unwrap()
                    .insert(db, TargetDbState::Restoring);
                return Err("simulated connection loss during RESTORE".to_string());
            }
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
        if *self.hang_checks.lock().unwrap() {
            self.check_hangs.notify_one();
            std::future::pending::<()>().await;
        }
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

    async fn query_postgres_db_ownership(
        &self,
        _db_name: &str,
    ) -> Result<PgTargetDbOwnership, String> {
        Ok(match *self.pg_hotspare.lock().unwrap() {
            Ok(PgHotspareStatus::NotFound) => PgTargetDbOwnership::NotFound,
            _ => PgTargetDbOwnership::Foreign,
        })
    }

    async fn query_postgres_hotspare(&self, _db_name: &str) -> Result<PgHotspareStatus, String> {
        self.pg_hotspare.lock().unwrap().clone()
    }

    async fn release_postgres_hotspare(&self, _db_name: &str) -> Result<(), String> {
        *self.pg_hotspare.lock().unwrap() = Ok(PgHotspareStatus::Foreign);
        Ok(())
    }

    async fn drop_postgres_check_database(&self, db_name: &str) -> Result<(), String> {
        self.dropped.lock().unwrap().push(db_name.to_string());
        Ok(())
    }

    async fn restore_and_verify_postgres(
        &self,
        target_db: &str,
        _dump_path: &Path,
        overwrite_existing: bool,
        purpose: PgRestorePurpose,
    ) -> Result<String, String> {
        self.pg_calls
            .lock()
            .unwrap()
            .push((target_db.to_string(), overwrite_existing, purpose));
        if purpose == PgRestorePurpose::Test && *self.hang_checks.lock().unwrap() {
            self.check_hangs.notify_one();
            std::future::pending::<()>().await;
        }
        if *self.inject_pg_err.lock().unwrap() {
            return Err("simulated pg_restore failure".to_string());
        }
        if purpose == PgRestorePurpose::Hotspare {
            *self.pg_hotspare.lock().unwrap() = Ok(PgHotspareStatus::Managed { written: false });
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
        pg_pitr: None,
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
    // Any other state may be a promoted database after a reboot or a crash.
    assert!(matches!(
        plan_incremental_standby_sync(
            &full_chain,
            Some(&st),
            TargetDbState::Other("RECOVERING".to_string()),
            RestoreMirrorMode::Standby
        ),
        StandbySyncDecision::RefusedPromotedOrOnline { reason } if reason.contains("Next step")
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
    assert!(should_run_checkdb(
        &task,
        None,
        "guid-full-1",
        false,
        ScheduleClock::Utc,
        now
    ));
    st.verified_full_guid = Some("guid-full-1".to_string());
    st.last_checkdb_utc = Some(now);
    assert!(!should_run_checkdb(
        &task,
        Some(&st),
        "guid-full-1",
        false,
        ScheduleClock::Utc,
        now
    ));
    assert!(should_run_checkdb(
        &task,
        Some(&st),
        "guid-full-1",
        true,
        ScheduleClock::Utc,
        now
    ));
    assert!(should_run_checkdb(
        &task,
        Some(&st),
        "guid-full-2",
        false,
        ScheduleClock::Utc,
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
        ScheduleClock::Utc,
        now
    ));
    assert!(should_run_checkdb(
        &task,
        Some(&failed_chk),
        "guid-full-2",
        false,
        ScheduleClock::Utc,
        now + chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS)
    ));

    task.checkdb_hour_utc = Some(3);
    assert!(!should_run_checkdb(
        &task,
        Some(&st),
        "guid-full-1",
        false,
        ScheduleClock::Utc,
        now
    ));
    assert!(should_run_checkdb(
        &task,
        Some(&st),
        "guid-full-2",
        false,
        ScheduleClock::Utc,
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
        ScheduleClock::Utc,
        now
    ));
    assert!(should_run_checkdb(
        &task,
        Some(&failed_chk_day),
        "guid-full-2",
        false,
        ScheduleClock::Utc,
        now + chrono::Duration::days(1)
    ));
    // A check that another job delayed is caught up within four hours, but not repeated then.
    let delayed = Utc.with_ymd_and_hms(2026, 12, 18, 6, 59, 0).unwrap();
    assert!(should_run_checkdb(
        &task,
        None,
        "guid-full-1",
        false,
        ScheduleClock::Utc,
        delayed
    ));
    assert!(!should_run_checkdb(
        &task,
        Some(&st),
        "guid-full-2",
        false,
        ScheduleClock::Utc,
        delayed
    ));
    let mut late_task = task.clone();
    late_task.checkdb_hour_utc = Some(23);
    let after_midnight = Utc.with_ymd_and_hms(2026, 12, 19, 0, 30, 0).unwrap();
    assert!(should_run_checkdb(
        &late_task,
        None,
        "guid-full-1",
        false,
        ScheduleClock::Utc,
        after_midnight
    ));
    // That catch-up does not count for the slot of the next night, a daytime check does.
    let mut caught_up = st.clone();
    let next_night = Utc.with_ymd_and_hms(2026, 12, 19, 23, 5, 0).unwrap();
    for (attempted, due) in [
        (after_midnight, true),
        (after_midnight + chrono::Duration::minutes(149), true),
        (after_midnight + chrono::Duration::minutes(150), false),
        (next_night - chrono::Duration::minutes(5), false),
    ] {
        caught_up.last_attempted_checkdb_utc = Some(attempted);
        let run = |full: &str| {
            should_run_checkdb(
                &late_task,
                Some(&caught_up),
                full,
                false,
                ScheduleClock::Utc,
                next_night,
            )
        };
        assert_eq!(run("guid-full-1"), due, "{attempted}");
    }
    let wrong_hour = Utc.with_ymd_and_hms(2026, 12, 18, 7, 0, 0).unwrap();
    assert!(!should_run_checkdb(
        &task,
        None,
        "guid-full-1",
        false,
        ScheduleClock::Utc,
        wrong_hour
    ));

    task.verify_checkdb = false;
    assert!(!should_run_checkdb(
        &task,
        None,
        "guid-full-1",
        false,
        ScheduleClock::Utc,
        now
    ));
    assert!(should_run_checkdb(
        &task,
        None,
        "guid-full-1",
        true,
        ScheduleClock::Utc,
        now
    ));

    // StateStore save + reload + due checks
    let mut store = StandbyStateStore::default();
    store.upsert(st.clone());
    store.save(dir.path()).unwrap();
    let loaded = StandbyStateStore::load(dir.path());
    assert_eq!(loaded.entries_for_task("t1").len(), 1);
    assert!(loaded.get("t1", "erp").is_some());

    task.enabled = false;
    assert!(!standby_task_is_due(
        &task,
        &loaded,
        None,
        ScheduleClock::Utc,
        now
    ));
    task.enabled = true;
    assert!(!standby_task_is_due(
        &task,
        &loaded,
        None,
        ScheduleClock::Utc,
        now
    ));
    let later = now + chrono::Duration::minutes(11);
    assert!(standby_task_is_due(
        &task,
        &loaded,
        None,
        ScheduleClock::Utc,
        later
    ));
    assert!(!standby_task_is_due(
        &task,
        &loaded,
        Some(now + chrono::Duration::minutes(5)),
        ScheduleClock::Utc,
        later
    ));

    // Nightly checkdb hour triggers even with poll_interval_minutes = 0
    task.poll_interval_minutes = 0;
    task.verify_checkdb = true;
    task.checkdb_hour_utc = Some(3);
    let next_day = Utc.with_ymd_and_hms(2026, 12, 19, 3, 5, 0).unwrap();
    assert!(standby_task_is_due(
        &task,
        &loaded,
        None,
        ScheduleClock::Utc,
        next_day
    ));
    assert!(!standby_task_is_due(
        &task,
        &loaded,
        Some(next_day - chrono::Duration::minutes(5)),
        ScheduleClock::Utc,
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
        pause_on_corruption: false,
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
    assert_eq!(
        pg_calls[0],
        ("shopdb".to_string(), true, PgRestorePurpose::Hotspare)
    );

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
        Some((
            "shopdb_db2worm_check".to_string(),
            true,
            PgRestorePurpose::Test
        ))
    );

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
            pg_pitr: None,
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
        pause_on_corruption: false,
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
    assert!(!standby_task_is_due(
        &task,
        &promoted_store,
        None,
        ScheduleClock::Utc,
        now
    ));

    // Pinned checkdb_hour_utc & disabled task scheduling paths
    let mut disabled_task = task.clone();
    disabled_task.enabled = false;
    assert!(!standby_task_is_due(
        &disabled_task,
        &StandbyStateStore::default(),
        None,
        ScheduleClock::Utc,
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
        ScheduleClock::Utc,
        t_0310
    ));
    assert!(!standby_task_is_due(
        &pinned_task,
        &empty_store,
        Some(t_0310 - chrono::Duration::minutes(5)),
        ScheduleClock::Utc,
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
        ScheduleClock::Utc,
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
        ScheduleClock::Utc,
        now
    ));
    cd_entry.last_attempted_checkdb_utc =
        Some(now - chrono::Duration::hours(FAILED_CHECKDB_COOLDOWN_HOURS + 1));
    assert!(should_run_checkdb(
        &task,
        Some(&cd_entry),
        "guid-1",
        false,
        ScheduleClock::Utc,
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
            pg_pitr: None,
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
    let t_log2_finish = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 3, 29, 1, 26, 0).unwrap();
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
        &[(
            "shopdb_Recovered".to_string(),
            false,
            PgRestorePurpose::Live
        )]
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
        pg_pitr: None,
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
            pg_pitr: None,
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
        sqls.iter()
            .any(|s| s
                .contains("MOVE N'erp_ndf2' TO N'D:\\SQLDefault\\Data\\erp_ndf_Standby_2.ndf'")),
        "FullReseed missing MOVE for new DIFF .ndf: {sqls:?}"
    );
    assert!(
        sqls.iter().any(|s| s
            .contains("MOVE N'erp_ndf2' TO N'D:\\SQLDefault\\Data\\erp_ndf_DB2WORM_Check_2.ndf'")
            || s.contains("MOVE N'erp_ndf2'")),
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
        inc_sqls
            .iter()
            .any(|s| s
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
        pause_on_corruption: false,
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
            pg_pitr: None,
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
        pause_on_corruption: false,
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
            pg_pitr: None,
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
        pause_on_corruption: false,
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

    // Damage found earlier stays in the state and in the result, wherever the next check breaks off.
    *executor.inject_pg_err.lock().unwrap() = true;
    let lost_dirs = HashMap::from([(pg_id, "DB2WORM/lost".to_string())]);
    for (breaks_off, applied, dirs) in [
        ("live restore", None, &pg_dirs),
        ("isolated check", Some(pg_id.to_string()), &pg_dirs),
        ("download", Some(pg_id.to_string()), &lost_dirs),
    ] {
        for (damage, code) in [
            (
                db2worm_db_postgres::AMCHECK_CORRUPTION,
                "E_CHECKDB_CORRUPTION",
            ),
            ("connection closed", "E_CHECKDB_INCOMPLETE"),
        ] {
            let mut store = StandbyStateStore::default();
            let mut prev = pg_after.clone();
            prev.applied_backup_id = applied.clone();
            prev.last_checkdb_passed = Some(false);
            prev.last_checkdb_summary = Some(damage.to_string());
            let run = execute_single_postgres_standby_db(
                &pg_task,
                std::slice::from_ref(&pg_m),
                dirs,
                "pgrec",
                "pgrec",
                "pgrec_sb",
                Some(prev),
                &mut store,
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
            assert_eq!(run.checkdb_passed, Some(false), "{breaks_off}");
            assert_eq!(run.failed_check_code(), code, "{breaks_off}: {run:?}");
            assert!(!run.found_corruption(), "{breaks_off}");
            let state = store.get("t-pgrec", "pgrec").unwrap();
            assert_eq!(
                state.check_incomplete(),
                code == "E_CHECKDB_INCOMPLETE",
                "{breaks_off}"
            );
        }
    }

    // Changing target DB invalidates inherited PG restore cursor even if attempt 1 fails (#65).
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
        Some(StandbyDbState {
            seed_failure: None,
            ..after_rename_fail
        }),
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
        validate_mssql_disaster_relocated_moves("erp_sb", &sample_lf, "", r"E:\L", true).is_err()
    );
    assert!(
        validate_mssql_disaster_relocated_moves("erp_sb", &[], r"D:\SQL", r"E:\L", true).is_err()
    );
    assert!(
        validate_mssql_disaster_relocated_moves("erp_sb", &sample_lf, r"D:\SQL", r"E:\L", false)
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
        pg_pitr: None,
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
    .expect("unchanged 1 TiB overwrite onto same destination path must succeed with 500 GiB free");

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
        db2worm_core::sha256_file(&worm_dir.join("DB2WORM/CancelErp/FULL").join(&fname)).unwrap();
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
        pg_pitr: None,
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
        pause_on_corruption: false,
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

fn record_run(op_id: OperationId) -> crate::CommandRun {
    crate::CommandRun::start(
        op_id,
        crate::ScheduledAction::RestoreTest,
        crate::run_profile::RunKind::Standby,
        None,
    )
}

/// The phase and the database of every step so far.
fn recorded_steps(run: &crate::CommandRun) -> Vec<(String, String)> {
    let steps = run.recorder.snapshot().steps;
    steps
        .into_iter()
        .map(|s| (s.phase, s.database.unwrap_or_default()))
        .collect()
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
    async fn query_postgres_hotspare(&self, db_name: &str) -> Result<PgHotspareStatus, String> {
        self.inner.query_postgres_hotspare(db_name).await
    }

    async fn restore_and_verify_postgres(
        &self,
        target_db: &str,
        dump_path: &Path,
        overwrite_existing: bool,
        purpose: PgRestorePurpose,
    ) -> Result<String, String> {
        if let Some(ref handle) = self.assert_ponr_on_pg {
            assert_eq!(
                handle.try_request_cancel(),
                Err(crate::ProtectedCancelPhase::RestoreCommitting),
                "pg_restore must run inside RestoreCommitting Point of No Return"
            );
        }
        self.inner
            .restore_and_verify_postgres(target_db, dump_path, overwrite_existing, purpose)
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
    async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, db2worm_storage::StorageError> {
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
        pg_pitr: None,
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
        pause_on_corruption: false,
    };
    let coord = crate::JobCoordinator::new();

    // 1) Initial FullReseed + Spur 2 CHECKDB with Some(&progress)
    let op1 = OperationId::new();
    let run1 = record_run(op1);
    let prog1 = run1.progress();
    let cancel1 = prog1.cancel.clone();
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
    let steps = recorded_steps(&run1);
    let check_steps: Vec<&str> = steps
        .iter()
        .filter(|(_, db)| db == "ErpStandby_DB2WORM_Check")
        .map(|(phase, _)| phase.as_str())
        .collect();
    // Restoring the copy and dropping it are not part of CHECKDB.
    assert_eq!(
        check_steps,
        ["preflight", "restoring_db", "cleanup"],
        "{steps:?}"
    );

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
        pause_on_corruption: false,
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
    *mock2.pg_hotspare.lock().unwrap() = Ok(PgHotspareStatus::Managed { written: false });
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
    assert_eq!(mock2.pg_calls.lock().unwrap()[0].2, PgRestorePurpose::Test);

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
        low_out.summary.contains("Insufficient free space") && low_out.summary.contains("3.00 GiB"),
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

#[tokio::test]
async fn standby_state_host_health_and_planner_edge_branches() {
    let dir = tempdir().unwrap();

    // 1. StandbyStateStore corrupt JSON fallback (`load` vs fail-closed `load_checked`),
    //    legacy lowercased PG lookup, and case-preserving `Shop` vs `shop` relocation in `upsert`.
    let state_file = dir.path().join(STANDBY_STATE_FILE);
    std::fs::write(&state_file, "{not-valid-json").unwrap();
    assert!(StandbyStateStore::load_checked(dir.path()).is_err());
    assert!(StandbyStateStore::load(dir.path()).entries.is_empty());
    std::fs::remove_file(&state_file).unwrap();

    let mut store = StandbyStateStore::default();
    let legacy_upper = StandbyDbState::empty(
        "pg-task",
        "Shop",
        "Shop",
        "Shop",
        DatabaseEngine::PostgreSql,
    );
    // Simulate pre-upgrade lowercased key holding exact-case `"Shop"`.
    store
        .entries
        .insert("pg-task::shop".to_string(), legacy_upper);
    assert_eq!(
        store
            .get_for_engine(DatabaseEngine::PostgreSql, "pg-task", "Shop")
            .unwrap()
            .source_database,
        "Shop"
    );
    assert!(
        store
            .get_for_engine(DatabaseEngine::PostgreSql, "pg-task", "shop")
            .is_none()
    );
    // Upserting lowercase `"shop"` relocates `"Shop"` instead of overwriting it!
    let lower_state = StandbyDbState::empty(
        "pg-task",
        "shop",
        "shop",
        "shop",
        DatabaseEngine::PostgreSql,
    );
    store.upsert(lower_state);
    assert_eq!(store.entries_for_task("pg-task").len(), 2);
    assert!(
        store
            .get_for_engine(DatabaseEngine::PostgreSql, "pg-task", "Shop")
            .is_some()
    );
    assert!(
        store
            .get_for_engine(DatabaseEngine::PostgreSql, "pg-task", "shop")
            .is_some()
    );
    // Upserting `"Shop"` cleans up any matching legacy lowercased slot and persists cleanly.
    let updated_upper = StandbyDbState::empty(
        "pg-task",
        "Shop",
        "Shop",
        "Shop_Target",
        DatabaseEngine::PostgreSql,
    );
    store.upsert(updated_upper);
    store.save(dir.path()).unwrap();
    let reloaded = StandbyStateStore::load_checked(dir.path()).unwrap();
    assert_eq!(reloaded.entries_for_task("pg-task").len(), 2);

    // 2. RestoreTestOwnershipStore PG + MS SQL key building, corrupt JSON, record & remove.
    let pg_key = RestoreTestOwnershipStore::build_key(
        DatabaseEngine::PostgreSql,
        "PG-HOST",
        None,
        None,
        "AppDB_RestoreTest",
    );
    assert!(pg_key.starts_with("postgresql:pg-host:5432:-:"));
    let ms_key = RestoreTestOwnershipStore::build_key(
        DatabaseEngine::MsSql,
        "SQL-HOST",
        Some(1444),
        Some("SQLEXPRESS"),
        "ERP_RestoreTest",
    );
    assert!(ms_key.starts_with("mssql:sql-host:1444:sqlexpress:"));

    let own_file = dir.path().join(OWNED_RESTORE_TEST_DBS_FILE);
    std::fs::write(&own_file, "not-json").unwrap();
    assert!(RestoreTestOwnershipStore::load_checked(dir.path()).is_err());
    std::fs::remove_file(&own_file).unwrap();

    let mut own = RestoreTestOwnershipStore::load_checked(dir.path()).unwrap();
    own.record_owned(dir.path(), pg_key.clone()).unwrap();
    assert!(own.is_owned(&pg_key));
    own.remove_owned(dir.path(), "nonexistent-key").unwrap();
    own.remove_owned(dir.path(), &pg_key).unwrap();
    assert!(!own.is_owned(&pg_key));

    // 3. host_health: low-disk & empty-connection warnings, script validation errors,
    //    extension resolvers, and failing script exit code.
    let mut cfg = DaemonConfig::for_config_path(
        &dir.path().join("db2worm.toml"),
        Some(dir.path().to_path_buf()),
    );
    cfg.server.health_check_enabled = true;
    cfg.server.min_free_disk_gb = u64::MAX;
    cfg.connections.clear();
    cfg.databases.clear();
    let snap = collect_host_health_snapshot(&cfg);
    assert!(!snap.disk_healthy);
    assert!(!snap.healthy);
    assert!(snap.warnings.iter().any(|w| w.contains("below threshold")));
    assert!(
        snap.warnings
            .iter()
            .any(|w| w.contains("No DBMS connection"))
    );

    let scripts_dir = dir.path().join("scripts");
    std::fs::create_dir_all(&scripts_dir).unwrap();
    let sub_dir = scripts_dir.join("nested_dir");
    std::fs::create_dir_all(&sub_dir).unwrap();
    let dummy_file = dir.path().join("outside.sh");
    std::fs::write(&dummy_file, "echo hi\n").unwrap();

    assert!(validate_script_path_in_root("   ", &scripts_dir).is_err());
    assert!(validate_script_path_in_root("bad;cmd.sh", &scripts_dir).is_err());
    assert!(validate_script_path_in_root("ok.sh", &dir.path().join("no_such_root")).is_err());
    assert!(validate_script_path_in_root("ok.sh", &dummy_file).is_err());
    assert!(validate_script_path_in_root("nested_dir", &scripts_dir).is_err());
    assert!(validate_script_path_in_root("missing.sh", &scripts_dir).is_err());
    assert!(validate_script_path_in_root(dummy_file.to_str().unwrap(), &scripts_dir).is_err());
    #[cfg(unix)]
    {
        let link = scripts_dir.join("link.sh");
        std::os::unix::fs::symlink(&dummy_file, &link).unwrap();
        assert!(
            validate_script_path_in_root("link.sh", &scripts_dir)
                .unwrap_err()
                .contains("symbolic link")
        );
    }

    assert!(
        resolve_script_invocation("hook.ps1")
            .1
            .iter()
            .any(|a| a == "-File")
    );
    assert!(
        resolve_script_invocation("hook.cmd")
            .1
            .iter()
            .any(|a| a == "call")
    );
    assert!(
        resolve_script_invocation("hook.bat")
            .1
            .iter()
            .any(|a| a == "call")
    );
    assert_eq!(resolve_script_invocation("hook.sh").1, vec!["hook.sh"]);
    assert!(
        resolve_script_invocation("/usr/local/bin/hook")
            .1
            .is_empty()
    );

    #[cfg(unix)]
    {
        let fail_sh = scripts_dir.join("fail.sh");
        std::fs::write(&fail_sh, "echo oops >&2\nexit 7\n").unwrap();
        let err = run_custom_os_script_in_dir("fail.sh", &scripts_dir, 5)
            .await
            .unwrap_err();
        assert!(err.contains("exited with Some(7)") && err.contains("oops"));

        let slow_sh = scripts_dir.join("slow.sh");
        std::fs::write(&slow_sh, "sleep 3\n").unwrap();
        let timeout_err = run_custom_os_script_in_dir("slow.sh", &scripts_dir, 1)
            .await
            .unwrap_err();
        assert!(timeout_err.contains("timed out"));

        // A timeout stops the processes that the script started, too.
        let marker = scripts_dir.join("survivor.txt");
        std::fs::write(
            scripts_dir.join("tree.sh"),
            format!("(sleep 2; echo alive > '{}') &\nwait\n", marker.display()),
        )
        .unwrap();
        assert!(
            run_custom_os_script_in_dir("tree.sh", &scripts_dir, 1)
                .await
                .is_err()
        );
        tokio::time::sleep(std::time::Duration::from_millis(1800)).await;
        assert!(!marker.exists(), "background child survived the timeout");

        // A background process that keeps the pipes open does not block a finished script.
        std::fs::write(scripts_dir.join("bg.sh"), "sleep 20 &\necho started\n").unwrap();
        let started = std::time::Instant::now();
        let out = run_custom_os_script_in_dir("bg.sh", &scripts_dir, 15)
            .await
            .unwrap();
        assert_eq!(out, "started");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    // 4. planner: undo root `/`, empty files volume check, Linux fallback shared-FS aggregation &
    //    unmatched volume error, plus graceful fallback when executor cannot query volume stats.
    assert_eq!(build_standby_undo_path("/", "erp"), "/erp_standby.undo");
    assert_eq!(
        build_standby_undo_path("/var/opt/mssql/data/", "erp"),
        "/var/opt/mssql/data/erp_standby.undo"
    );
    assert!(validate_mssql_restore_volume_space(&[], "/data", "/log", &[], 1024).is_ok());

    let linux_files = vec![
        MsSqlLogicalFile {
            logical_name: "d".to_string(),
            physical_name: "/var/opt/mssql/data//erp.mdf/".to_string(),
            file_type: "D".to_string(),
            size_bytes: Some(2 * GIB),
        },
        MsSqlLogicalFile {
            logical_name: "l".to_string(),
            physical_name: "/var/opt/mssql/log/erp.ldf".to_string(),
            file_type: "L".to_string(),
            size_bytes: Some(2 * GIB),
        },
    ];
    let linux_vols = vec![
        MsSqlVolumeInfo {
            volume_mount_point: "/var/opt/mssql/data".to_string(),
            total_bytes: 100 * GIB,
            available_bytes: 3 * GIB,
            is_linux_path_fallback: true,
        },
        MsSqlVolumeInfo {
            volume_mount_point: "/var/opt/mssql/log".to_string(),
            total_bytes: 100 * GIB,
            available_bytes: 3 * GIB,
            is_linux_path_fallback: true,
        },
    ];
    assert!(
        validate_mssql_restore_volume_space(
            &linux_files,
            "/var/opt/mssql/data",
            "/var/opt/mssql/log",
            &linux_vols,
            0,
        )
        .unwrap_err()
        .contains("Insufficient free space")
    );
    // Unmatched mount fails closed.
    let root_fallback = vec![MsSqlVolumeInfo {
        volume_mount_point: "/".to_string(),
        total_bytes: 50 * GIB,
        available_bytes: 40 * GIB,
        is_linux_path_fallback: true,
    }];
    assert!(
        validate_mssql_restore_volume_space(
            &linux_files,
            "/mnt/other",
            "/mnt/other",
            &root_fallback,
            0,
        )
        .unwrap_err()
        .contains("no matching volume")
    );
    // Graceful continuation when volume stats query itself returns Err (missing VIEW SERVER STATE).
    struct NoVolStatsExec;
    #[async_trait]
    impl StandbyTargetExecutor for NoVolStatsExec {
        async fn query_mssql_db_state(&self, _db: &str) -> Result<TargetDbState, String> {
            Ok(TargetDbState::NotFound)
        }
        async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
            Ok((r"C:\Data".to_string(), r"C:\Log".to_string()))
        }
        async fn read_mssql_filelist(
            &self,
            _server_backup_path: &str,
        ) -> Result<Vec<MsSqlLogicalFile>, String> {
            Ok(Vec::new())
        }
        async fn query_mssql_volume_stats(&self) -> Result<Vec<MsSqlVolumeInfo>, String> {
            Err("VIEW SERVER STATE denied".to_string())
        }
        async fn query_mssql_db_file_allocations(
            &self,
            _db: &str,
        ) -> Result<Vec<MsSqlDbFileAllocation>, String> {
            Err("sys.master_files denied".to_string())
        }
        async fn disconnect_mssql_sessions(&self, _db: &str) -> Result<(), String> {
            Ok(())
        }
        async fn execute_mssql_sql(&self, _sql: &str) -> Result<(), String> {
            Ok(())
        }
        async fn run_mssql_checkdb(&self, _db: &str) -> Result<CheckDbReport, String> {
            Ok(CheckDbReport {
                database_name: "d".to_string(),
                passed: true,
                summary: "ok".to_string(),
                issues: Vec::new(),
            })
        }
        async fn drop_mssql_database(&self, _db: &str) -> Result<(), String> {
            Ok(())
        }
        async fn promote_mssql_database(&self, _db: &str) -> Result<(), String> {
            Ok(())
        }
        async fn restore_and_verify_postgres(
            &self,
            _target_db: &str,
            _dump_file: &Path,
            _allow_overwrite: bool,
            _purpose: PgRestorePurpose,
        ) -> Result<String, String> {
            Ok("ok".to_string())
        }
    }
    assert!(
        check_mssql_target_volume_space(
            &NoVolStatsExec,
            &linux_files,
            &[],
            "/var/opt/mssql/data",
            "/var/opt/mssql/log",
            Some("erp"),
        )
        .await
        .is_ok()
    );

    // 5. disaster.rs: `attach_mssql_stopat_clause` (with & without `;`, extreme offset fallback)
    //    and early fail-closed validation guards (empty names, invalid subdir, invalid target ident, missing DB).
    let ts = Utc::now();
    let with_semi = attach_mssql_stopat_clause("RESTORE LOG [db] FROM DISK = N'x';", ts, Some(60));
    assert!(with_semi.contains(", STOPAT = '") && with_semi.ends_with(';'));
    let no_semi =
        attach_mssql_stopat_clause("RESTORE LOG [db] FROM DISK = N'x'", ts, Some(i32::MAX));
    assert!(no_semi.contains(", STOPAT = '") && no_semi.ends_with(';'));

    let cat = Mutex::new(CatalogStore::open_in_memory().unwrap());
    let nas_dir = dir.path().join("empty_nas");
    std::fs::create_dir_all(&nas_dir).unwrap();
    let local_backend = db2worm_storage::LocalStorageBackend::new(&nas_dir).unwrap();
    let ms_conn = DbmsConnectionConfig {
        id: "dr-sql".to_string(),
        name: "DR SQL".to_string(),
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
    };

    let mk_req = |src: &str, tgt: &str, sub: &str| DisasterRestoreRequest {
        source_database: src.to_string(),
        source_id: None,
        source_worm_subdir: sub.to_string(),
        target_database: tgt.to_string(),
        stop_at_utc: None,
        allow_overwrite: false,
        run_checkdb: false,
        relocate_data_dir: None,
    };
    let r_empty = execute_one_time_disaster_restore_with_executor(
        &mk_req("", "tgt", "DB2WORM"),
        &ms_conn,
        &local_backend,
        None,
        &cat,
        dir.path(),
        None,
        &NoVolStatsExec,
        OperationId::new(),
    )
    .await;
    assert!(!r_empty.passed && r_empty.summary.contains("must not be empty"));

    let r_sub = execute_one_time_disaster_restore_with_executor(
        &mk_req("erp", "erp_DR", "../escape"),
        &ms_conn,
        &local_backend,
        None,
        &cat,
        dir.path(),
        None,
        &NoVolStatsExec,
        OperationId::new(),
    )
    .await;
    assert!(!r_sub.passed && r_sub.summary.contains("Invalid WORM subdir"));

    let r_bad_tgt = execute_one_time_disaster_restore_with_executor(
        &mk_req("erp", "bad\0name", "DB2WORM"),
        &ms_conn,
        &local_backend,
        None,
        &cat,
        dir.path(),
        None,
        &NoVolStatsExec,
        OperationId::new(),
    )
    .await;
    assert!(!r_bad_tgt.passed && r_bad_tgt.summary.contains("Invalid MS SQL target"));

    let r_missing = execute_one_time_disaster_restore_with_executor(
        &mk_req("MissingDb", "MissingDb_DR", "DB2WORM"),
        &ms_conn,
        &local_backend,
        None,
        &cat,
        dir.path(),
        None,
        &NoVolStatsExec,
        OperationId::new(),
    )
    .await;
    assert!(!r_missing.passed && r_missing.error.is_some());
}

#[tokio::test]
async fn disaster_restore_error_paths_and_rollback_safety() {
    let dir = tempdir().unwrap();
    let nas_dir = dir.path().join("nas");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&nas_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let backend = db2worm_storage::LocalStorageBackend::new(&nas_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

    // Helper to seed a raw unarchived MS SQL FULL backup on WORM (no 7-Zip needed).
    let seed_mssql = |sub_folder: &str, db_name: &str, file_name: &str, source_id: Option<&str>| {
        let tier = nas_dir.join("DB2WORM").join(sub_folder).join("FULL");
        std::fs::create_dir_all(&tier).unwrap();
        let bytes = b"raw-mssql-full-bak-bytes";
        std::fs::write(tier.join(file_name), bytes).unwrap();
        let mut m = sample_mssql_manifest();
        m.backup_id = BackupId::new();
        m.database_name = db_name.to_string();
        m.archive_file_name = file_name.to_string();
        m.original_file_name = file_name.to_string();
        m.archive_size_bytes = bytes.len() as u64;
        m.original_size_bytes = bytes.len() as u64;
        m.archive_sha256 = db2worm_storage::sha256_hex(bytes);
        m.encrypted = false;
        m.header_encrypted = false;
        m.compression_level = 0;
        m.source_id = source_id.map(ToString::to_string);
        std::fs::write(
            tier.join(m.manifest_file_name()),
            m.to_pretty_json().unwrap(),
        )
        .unwrap();
    };

    // Seed two distinct sources for the same DB name + one legacy/untagged timeline.
    seed_mssql(
        "srv1_erp",
        "ErpDb",
        "erp_s1.bak",
        Some("mssql:srv1:1433:-:ErpDb"),
    );
    seed_mssql(
        "srv2_erp",
        "ErpDb",
        "erp_s2.bak",
        Some("mssql:srv2:1433:-:ErpDb"),
    );
    seed_mssql("legacy_erp", "LegacyDb", "legacy.bak", None);

    // Seed a raw PostgreSQL FULL dump.
    {
        let tier = nas_dir.join("DB2WORM").join("pgdb").join("FULL");
        std::fs::create_dir_all(&tier).unwrap();
        let bytes = b"PGDMP-raw-dump-bytes";
        std::fs::write(tier.join("pgdb_full.dump"), bytes).unwrap();
        let now = Utc::now();
        let m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "pgdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "pgdb_full.dump".to_string(),
            archive_size_bytes: bytes.len() as u64,
            archive_sha256: db2worm_storage::sha256_hex(bytes),
            original_file_name: "pgdb_full.dump".to_string(),
            original_size_bytes: bytes.len() as u64,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.22".to_string(),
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
            tier.join(m.manifest_file_name()),
            m.to_pretty_json().unwrap(),
        )
        .unwrap();
    }

    struct FaultyExec {
        db_state: Mutex<Result<TargetDbState, String>>,
        default_dirs: Mutex<Result<(String, String), String>>,
        filelist: Mutex<Result<Vec<MsSqlLogicalFile>, String>>,
        disconnect: Mutex<Result<(), String>>,
        fail_first_restore_sql: Mutex<bool>,
        executed_sql: Mutex<Vec<String>>,
        checkdb: Mutex<Result<CheckDbReport, String>>,
        pg_restore: Mutex<Result<String, String>>,
    }

    impl FaultyExec {
        fn healthy() -> Self {
            Self {
                db_state: Mutex::new(Ok(TargetDbState::NotFound)),
                default_dirs: Mutex::new(Ok((r"C:\Data".to_string(), r"C:\Log".to_string()))),
                filelist: Mutex::new(Ok(vec![MsSqlLogicalFile {
                    logical_name: "LegacyDb".to_string(),
                    physical_name: r"C:\Orig\LegacyDb.mdf".to_string(),
                    file_type: "D".to_string(),
                    size_bytes: Some(1024),
                }])),
                disconnect: Mutex::new(Ok(())),
                fail_first_restore_sql: Mutex::new(false),
                executed_sql: Mutex::new(Vec::new()),
                checkdb: Mutex::new(Ok(CheckDbReport {
                    database_name: "LegacyDb_DR".to_string(),
                    passed: true,
                    summary: "ok".to_string(),
                    issues: Vec::new(),
                })),
                pg_restore: Mutex::new(Ok("ok".to_string())),
            }
        }
    }

    #[async_trait]
    impl StandbyTargetExecutor for FaultyExec {
        async fn query_mssql_db_state(&self, _db: &str) -> Result<TargetDbState, String> {
            self.db_state.lock().unwrap().clone()
        }
        async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
            self.default_dirs.lock().unwrap().clone()
        }
        async fn read_mssql_filelist(
            &self,
            _server_backup_path: &str,
        ) -> Result<Vec<MsSqlLogicalFile>, String> {
            self.filelist.lock().unwrap().clone()
        }
        async fn disconnect_mssql_sessions(&self, _db: &str) -> Result<(), String> {
            self.disconnect.lock().unwrap().clone()
        }
        async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String> {
            self.executed_sql.lock().unwrap().push(sql.to_string());
            if *self.fail_first_restore_sql.lock().unwrap() && sql.contains("RESTORE DATABASE") {
                return Err("simulated RESTORE failure".to_string());
            }
            Ok(())
        }
        async fn run_mssql_checkdb(&self, _db: &str) -> Result<CheckDbReport, String> {
            self.checkdb.lock().unwrap().clone()
        }
        async fn drop_mssql_database(&self, _db: &str) -> Result<(), String> {
            Ok(())
        }
        async fn promote_mssql_database(&self, _db: &str) -> Result<(), String> {
            Ok(())
        }
        async fn query_postgres_db_ownership(
            &self,
            _db: &str,
        ) -> Result<PgTargetDbOwnership, String> {
            Ok(PgTargetDbOwnership::NotFound)
        }
        async fn query_postgres_hotspare(&self, _db: &str) -> Result<PgHotspareStatus, String> {
            Ok(PgHotspareStatus::NotFound)
        }
        async fn restore_and_verify_postgres(
            &self,
            _target_db: &str,
            _dump_file: &Path,
            _allow_overwrite: bool,
            _purpose: PgRestorePurpose,
        ) -> Result<String, String> {
            self.pg_restore.lock().unwrap().clone()
        }
    }

    let ms_conn = DbmsConnectionConfig {
        id: "dr-ms".to_string(),
        name: "DR MS".to_string(),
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
    };
    let pg_conn = DbmsConnectionConfig {
        id: "dr-pg".to_string(),
        name: "DR PG".to_string(),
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
    };

    let exec = FaultyExec::healthy();
    // 1. Ambiguous multi-source timeline rejected cleanly.
    let amb = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "ErpDb".to_string(),
            source_id: None,
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "ErpDb_DR".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: false,
            relocate_data_dir: None,
        },
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!amb.passed && amb.summary.contains("Ambiguous disaster restore"));

    // 2. query_mssql_db_state Err.
    *exec.db_state.lock().unwrap() = Err("tds timeout".to_string());
    let st_err = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "LegacyDb".to_string(),
            source_id: Some(String::new()),
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "LegacyDb_DR".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: false,
            relocate_data_dir: None,
        },
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!st_err.passed && st_err.summary.contains("Failed querying target DB"));
    *exec.db_state.lock().unwrap() = Ok(TargetDbState::NotFound);

    // 3. query_mssql_default_dirs Err (both empty relocate_data_dir and None).
    *exec.default_dirs.lock().unwrap() = Err("default dirs denied".to_string());
    for reloc in [Some(PathBuf::from("   ")), None] {
        let dir_err = execute_one_time_disaster_restore_with_executor(
            &DisasterRestoreRequest {
                source_database: "LegacyDb".to_string(),
                source_id: Some(String::new()),
                source_worm_subdir: "DB2WORM".to_string(),
                target_database: "LegacyDb_DR".to_string(),
                stop_at_utc: None,
                allow_overwrite: false,
                run_checkdb: false,
                relocate_data_dir: reloc,
            },
            &ms_conn,
            &backend,
            None,
            &catalog,
            &data_dir,
            None,
            &exec,
            OperationId::new(),
        )
        .await;
        assert!(!dir_err.passed && dir_err.summary.contains("default data/log paths"));
    }
    *exec.default_dirs.lock().unwrap() = Ok((r"C:\Data".to_string(), r"C:\Log".to_string()));

    // 4. read_mssql_filelist Err on legacy manifest without logical_files.
    *exec.filelist.lock().unwrap() = Err("filelist error".to_string());
    let fl_err = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "LegacyDb".to_string(),
            source_id: Some(String::new()),
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "LegacyDb_DR".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: false,
            relocate_data_dir: None,
        },
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!fl_err.passed && fl_err.summary.contains("RESTORE FILELISTONLY"));
    *exec.filelist.lock().unwrap() = Ok(vec![MsSqlLogicalFile {
        logical_name: "LegacyDb".to_string(),
        physical_name: r"C:\Orig\LegacyDb.mdf".to_string(),
        file_type: "D".to_string(),
        size_bytes: Some(1024),
    }]);

    // 5. Existing ONLINE target overwrite: disconnect failure + RESTORE SQL failure triggers SET MULTI_USER rollback!
    *exec.db_state.lock().unwrap() = Ok(TargetDbState::Online);
    *exec.disconnect.lock().unwrap() = Err("kill session denied".to_string());
    let disc_err = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "LegacyDb".to_string(),
            source_id: Some(String::new()),
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "LegacyDb".to_string(),
            stop_at_utc: None,
            allow_overwrite: true,
            run_checkdb: false,
            relocate_data_dir: None,
        },
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!disc_err.passed && disc_err.summary.contains("Failed disconnecting sessions"));

    *exec.disconnect.lock().unwrap() = Ok(());
    *exec.fail_first_restore_sql.lock().unwrap() = true;
    let sql_err = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "LegacyDb".to_string(),
            source_id: Some(String::new()),
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "LegacyDb".to_string(),
            stop_at_utc: None,
            allow_overwrite: true,
            run_checkdb: false,
            relocate_data_dir: None,
        },
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!sql_err.passed && sql_err.summary.contains("RESTORE step 1/1"));
    assert!(
        exec.executed_sql
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.contains("SET MULTI_USER"))
    );
    *exec.fail_first_restore_sql.lock().unwrap() = false;
    *exec.db_state.lock().unwrap() = Ok(TargetDbState::NotFound);

    // 6. DBCC CHECKDB error & DBCC CHECKDB corruption (`passed: false`).
    *exec.checkdb.lock().unwrap() = Err("checkdb timeout".to_string());
    let chk_err = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "LegacyDb".to_string(),
            source_id: Some(String::new()),
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "LegacyDb_DR".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: true,
            relocate_data_dir: None,
        },
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!chk_err.passed && chk_err.summary.contains("DBCC CHECKDB failed"));

    *exec.checkdb.lock().unwrap() = Ok(CheckDbReport {
        database_name: "LegacyDb_DR".to_string(),
        passed: false,
        summary: "Found 2 allocation errors".to_string(),
        issues: Vec::new(),
    });
    let chk_corrupt = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "LegacyDb".to_string(),
            source_id: Some(String::new()),
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "LegacyDb_DR".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: true,
            relocate_data_dir: None,
        },
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!chk_corrupt.passed);
    assert_eq!(chk_corrupt.checkdb_passed, Some(false));
    assert!(chk_corrupt.error.is_some());

    // 7. PostgreSQL restore error path.
    *exec.pg_restore.lock().unwrap() = Err("pg_restore exit 1".to_string());
    let pg_err = execute_one_time_disaster_restore_with_executor(
        &DisasterRestoreRequest {
            source_database: "pgdb".to_string(),
            source_id: None,
            source_worm_subdir: "DB2WORM".to_string(),
            target_database: "pgdb_DR".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: false,
            relocate_data_dir: None,
        },
        &pg_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(!pg_err.passed && pg_err.summary.contains("PostgreSQL restore failed"));

    // 8. executor.rs fail-closed guards: promote on PG conn, promote & execute on corrupt standby_state.json,
    //    and invalid WORM subdir on execute_standby_task_with_executor.
    let mut bad_task = RestoreMirrorTaskConfig {
        id: "t-guard".to_string(),
        name: "Guard Task".to_string(),
        enabled: true,
        source_job_id: None,
        source_database: "NoSuchDb".to_string(),
        source_worm_subdir: "../bad".to_string(),
        target_connection_id: "dr-ms".to_string(),
        target_database_name: Some("NoSuchDb_Standby".to_string()),
        restore_mode: RestoreMirrorMode::NoRecovery,
        relocate_data_dir: None,
        overwrite_existing: true,
        run_after_backup: false,
        poll_interval_minutes: 15,
        verify_checkdb: false,
        checkdb_hour_utc: None,
        pause_on_corruption: false,
    };
    let pg_prom = promote_standby_task_with_executor(
        &bad_task,
        &pg_conn,
        &data_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert_eq!(pg_prom.failed_dbs.len(), 1);

    // Corrupt standby_state.json blocks BOTH promote and execute fail-closed.
    let bad_state_dir = dir.path().join("corrupt_state");
    std::fs::create_dir_all(&bad_state_dir).unwrap();
    std::fs::write(bad_state_dir.join(STANDBY_STATE_FILE), "{corrupt").unwrap();
    let corrupt_prom = promote_standby_task_with_executor(
        &bad_task,
        &ms_conn,
        &bad_state_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(corrupt_prom.failed_dbs[0].1.contains("standby_state.json"));

    let corrupt_exec = execute_standby_task_with_executor_opt(
        &bad_task,
        &ms_conn,
        &backend,
        None,
        &catalog,
        &bad_state_dir,
        None,
        &exec,
        false,
        OperationId::new(),
    )
    .await;
    assert!(!corrupt_exec.failed_dbs.is_empty());

    // Invalid WORM subdir and unmatched DB on clean state dir.
    let bad_sub = execute_standby_task_with_executor_opt(
        &bad_task,
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        false,
        OperationId::new(),
    )
    .await;
    assert!(!bad_sub.failed_dbs.is_empty());

    bad_task.source_worm_subdir = "DB2WORM".to_string();
    let no_match = execute_standby_task_with_executor_opt(
        &bad_task,
        &ms_conn,
        &backend,
        None,
        &catalog,
        &data_dir,
        None,
        &exec,
        false,
        OperationId::new(),
    )
    .await;
    assert!(!no_match.failed_dbs.is_empty());
}

#[tokio::test]
async fn postgres_standby_and_promote_edge_branches() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let work_dir = dir.path().join("work");
    let nas_dir = dir.path().join("nas");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&nas_dir).unwrap();

    let backend = db2worm_storage::LocalStorageBackend::new(&nas_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

    struct PgPromoteExec {
        states: Mutex<std::collections::VecDeque<Result<TargetDbState, String>>>,
        disconnect: Mutex<Result<(), String>>,
        promote: Mutex<Result<(), String>>,
        pg_restore: Mutex<Result<String, String>>,
        hotspare: Mutex<PgHotspareStatus>,
    }

    impl PgPromoteExec {
        fn new() -> Self {
            Self {
                states: Mutex::new(std::collections::VecDeque::new()),
                disconnect: Mutex::new(Ok(())),
                promote: Mutex::new(Ok(())),
                pg_restore: Mutex::new(Ok("pg verified".to_string())),
                hotspare: Mutex::new(PgHotspareStatus::NotFound),
            }
        }

        fn set_states(&self, seq: Vec<Result<TargetDbState, String>>) {
            *self.states.lock().unwrap() = seq.into();
        }
    }

    #[async_trait]
    impl StandbyTargetExecutor for PgPromoteExec {
        async fn query_mssql_db_state(&self, _db: &str) -> Result<TargetDbState, String> {
            self.states
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(TargetDbState::NotFound))
        }
        async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
            Ok((r"C:\Data".to_string(), r"C:\Log".to_string()))
        }
        async fn read_mssql_filelist(
            &self,
            _server_backup_path: &str,
        ) -> Result<Vec<MsSqlLogicalFile>, String> {
            Ok(Vec::new())
        }
        async fn disconnect_mssql_sessions(&self, _db: &str) -> Result<(), String> {
            self.disconnect.lock().unwrap().clone()
        }
        async fn execute_mssql_sql(&self, _sql: &str) -> Result<(), String> {
            Ok(())
        }
        async fn run_mssql_checkdb(&self, _db: &str) -> Result<CheckDbReport, String> {
            Ok(CheckDbReport {
                database_name: "db".to_string(),
                passed: true,
                summary: "ok".to_string(),
                issues: Vec::new(),
            })
        }
        async fn drop_mssql_database(&self, _db: &str) -> Result<(), String> {
            Ok(())
        }
        async fn promote_mssql_database(&self, _db: &str) -> Result<(), String> {
            self.promote.lock().unwrap().clone()
        }
        async fn query_postgres_db_ownership(
            &self,
            _db: &str,
        ) -> Result<PgTargetDbOwnership, String> {
            Ok(PgTargetDbOwnership::NotFound)
        }
        async fn query_postgres_hotspare(&self, _db: &str) -> Result<PgHotspareStatus, String> {
            Ok(*self.hotspare.lock().unwrap())
        }
        async fn restore_and_verify_postgres(
            &self,
            _target_db: &str,
            _dump_file: &Path,
            _allow_overwrite: bool,
            _purpose: PgRestorePurpose,
        ) -> Result<String, String> {
            self.pg_restore.lock().unwrap().clone()
        }
    }

    let exec = PgPromoteExec::new();
    let now = Utc::now();
    let tier = nas_dir.join("DB2WORM").join("pgapp").join("FULL");
    std::fs::create_dir_all(&tier).unwrap();
    let raw_bytes = b"PGDMP-standby-edge-bytes";
    std::fs::write(tier.join("pgapp_full.dump"), raw_bytes).unwrap();
    let pg_manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id: BackupId::new(),
        engine: DatabaseEngine::PostgreSql,
        database_name: "pgapp".to_string(),
        backup_kind: BackupKind::Full,
        is_copy_only: false,
        created_at_utc: now,
        created_at_epoch: now.timestamp(),
        archive_file_name: "pgapp_full.dump".to_string(),
        archive_size_bytes: raw_bytes.len() as u64,
        archive_sha256: db2worm_storage::sha256_hex(raw_bytes),
        original_file_name: "pgapp_full.dump".to_string(),
        original_size_bytes: raw_bytes.len() as u64,
        encrypted: false,
        header_encrypted: false,
        compression_level: 0,
        server_free_bytes: 200 * GIB,
        worm_level_at_upload: WormProtectionLevel::Configured,
        mssql_lsn: None,
        tool_version: "1.0.0-rc.22".to_string(),
        source_id: None,
        pg_globals_status: None,
        archive_codec: None,
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: None,
        pg_pitr: None,
    };
    let manifest_dirs = HashMap::from([(pg_manifest.backup_id, "DB2WORM/pgapp/FULL".to_string())]);

    let pg_task = RestoreMirrorTaskConfig {
        id: "pg-edge-task".to_string(),
        name: "PG Edge Task".to_string(),
        enabled: true,
        source_job_id: None,
        source_database: "pgapp".to_string(),
        source_worm_subdir: "DB2WORM".to_string(),
        target_connection_id: "pg-conn".to_string(),
        target_database_name: Some("pgapp_standby".to_string()),
        restore_mode: RestoreMirrorMode::Recovery,
        relocate_data_dir: None,
        overwrite_existing: true,
        run_after_backup: false,
        poll_interval_minutes: 15,
        verify_checkdb: true,
        checkdb_hour_utc: None,
        pause_on_corruption: false,
    };

    // 1. Promoted failover fence blocks PostgreSQL overwrite.
    let mut store = StandbyStateStore::default();
    let mut fenced = StandbyDbState::empty(
        &pg_task.id,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        DatabaseEngine::PostgreSql,
    );
    fenced.promoted_at_utc = Some(now);
    let r_fenced = execute_single_postgres_standby_db(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &manifest_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        Some(fenced),
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        false,
        now,
        OperationId::new(),
    )
    .await;
    assert_eq!(r_fenced.sync_action, "refused_promoted");
    assert!(r_fenced.error.is_some());

    // 2. Empty manifests list returns error.
    let r_empty = execute_single_postgres_standby_db(
        &pg_task,
        &[],
        &manifest_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        None,
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        false,
        now,
        OperationId::new(),
    )
    .await;
    assert_eq!(r_empty.sync_action, "error");

    // 3. Rollback to older dump refused when `manifest.created_at_utc < prev.covered_until_utc`.
    let mut newer_prev = StandbyDbState::empty(
        &pg_task.id,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        DatabaseEngine::PostgreSql,
    );
    newer_prev.applied_backup_id = Some(BackupId::new().to_string());
    newer_prev.covered_until_utc = Some(now + chrono::Duration::hours(2));
    *exec.hotspare.lock().unwrap() = PgHotspareStatus::Managed { written: false };
    let r_older = execute_single_postgres_standby_db(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &manifest_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        Some(newer_prev),
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        false,
        now,
        OperationId::new(),
    )
    .await;
    assert_eq!(r_older.sync_action, "error");
    assert!(
        r_older
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("Refusing PostgreSQL standby rollback")
    );

    // 4. Target DB changed invalidates cursor + staging failure when dump is missing from WORM.
    let mut old_target_prev = StandbyDbState::empty(
        &pg_task.id,
        "pgapp",
        "pgapp",
        "pgapp_old_target",
        DatabaseEngine::PostgreSql,
    );
    old_target_prev.applied_backup_id = Some(pg_manifest.backup_id.to_string());
    let missing_dirs = HashMap::from([(pg_manifest.backup_id, "DB2WORM/missing/FULL".to_string())]);
    let r_stage_err = execute_single_postgres_standby_db(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &missing_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        Some(old_target_prev),
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        false,
        now,
        OperationId::new(),
    )
    .await;
    assert_eq!(r_stage_err.sync_action, "error");
    assert!(
        r_stage_err
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("Failed staging PostgreSQL dump")
    );
    assert!(!r_stage_err.checkdb_ran);

    // The same failure during the check of a current mirror is a failed check.
    let mut current_mirror = StandbyDbState::empty(
        &pg_task.id,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        DatabaseEngine::PostgreSql,
    );
    current_mirror.applied_backup_id = Some(pg_manifest.backup_id.to_string());
    current_mirror.pg_write_protected = true;
    *exec.hotspare.lock().unwrap() = PgHotspareStatus::Managed { written: false };
    let r_check_err = execute_single_postgres_standby_db(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &missing_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        Some(current_mirror),
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        true,
        now,
        OperationId::new(),
    )
    .await;
    assert_eq!(
        (r_check_err.checkdb_ran, r_check_err.checkdb_passed),
        (true, Some(false)),
        "{r_check_err:?}"
    );

    // 5. `pg_restore` failure with `need_verify = true` records failed checkdb + restore test.
    *exec.pg_restore.lock().unwrap() = Err("pg_restore failed on corrupt page".to_string());
    let r_pg_fail = execute_single_postgres_standby_db(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &manifest_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        None,
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        true,
        now,
        OperationId::new(),
    )
    .await;
    assert_eq!(r_pg_fail.checkdb_passed, Some(false));
    assert!(r_pg_fail.error.is_some());

    // 6. `up_to_date && !need_verify` preserves active checkdb failure summary when `last_error` is None.
    let mut up_to_date_failed = StandbyDbState::empty(
        &pg_task.id,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        DatabaseEngine::PostgreSql,
    );
    up_to_date_failed.applied_backup_id = Some(pg_manifest.backup_id.to_string());
    up_to_date_failed.verified_full_guid = Some(pg_manifest.backup_id.to_string());
    up_to_date_failed.last_attempted_checkdb_full_guid = Some(pg_manifest.backup_id.to_string());
    up_to_date_failed.last_checkdb_passed = Some(false);
    up_to_date_failed.last_checkdb_summary = Some("prior checkdb error".to_string());
    let r_noop = execute_single_postgres_standby_db(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &manifest_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        Some(up_to_date_failed.clone()),
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        false,
        now,
        OperationId::new(),
    )
    .await;
    assert_eq!(r_noop.sync_action, "up_to_date");

    // 7. `up_to_date && need_verify`: isolated `_db2worm_check` failure AND success paths.
    let r_iso_fail = execute_single_postgres_standby_db(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &manifest_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        Some(up_to_date_failed.clone()),
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        &catalog,
        None,
        &exec,
        true,
        now,
        OperationId::new(),
    )
    .await;
    assert!(r_iso_fail.checkdb_ran);
    assert_eq!(r_iso_fail.checkdb_passed, Some(false));
    assert!(r_iso_fail.error.is_some());

    *exec.pg_restore.lock().unwrap() = Ok("isolated check ok".to_string());
    let check_run = record_run(OperationId::new());
    let r_iso_ok = execute_single_postgres_standby_db_with_progress(
        &pg_task,
        std::slice::from_ref(&pg_manifest),
        &manifest_dirs,
        "pgapp",
        "pgapp",
        "pgapp_standby",
        Some(up_to_date_failed),
        &mut store,
        &data_dir,
        &work_dir,
        &backend,
        None,
        None,
        &catalog,
        None,
        &exec,
        true,
        ScheduleClock::Utc,
        now,
        OperationId::new(),
        Some(&check_run.progress()),
    )
    .await;
    // PostgreSQL has no CHECKDB, so the history must not show one.
    let phases: Vec<String> = recorded_steps(&check_run)
        .into_iter()
        .map(|s| s.0)
        .collect();
    assert!(phases.iter().any(|p| p == PHASE_PG_CHECK), "{phases:?}");
    assert!(phases.iter().all(|p| p != "checkdb"), "{phases:?}");
    assert!(r_iso_ok.checkdb_ran);
    assert_eq!(r_iso_ok.checkdb_passed, Some(true));
    assert!(r_iso_ok.error.is_none());

    // 8. `promote_standby_task_with_executor` error & state transition paths.
    let ms_conn = DbmsConnectionConfig {
        id: "ms-prom".to_string(),
        name: "MS Prom".to_string(),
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
    };
    let prom_dir = dir.path().join("promote_state");
    std::fs::create_dir_all(&prom_dir).unwrap();
    let mut wild_task = pg_task.clone();
    wild_task.id = "ms-prom-task".to_string();
    wild_task.source_database = "*".to_string();
    wild_task.target_database_name = None;

    // Empty targets (wildcard + empty state store).
    let p_empty = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        None,
        &exec,
        OperationId::new(),
    )
    .await;
    assert_eq!(p_empty.failed_dbs.len(), 1);

    // TargetDbState::NotFound -> fails cleanly.
    exec.set_states(vec![Ok(TargetDbState::NotFound)]);
    let p_nf = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        Some("MissingDb"),
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(p_nf.failed_dbs[0].1.contains("does not exist"));

    // TargetDbState::Standby + disconnect error.
    exec.set_states(vec![Ok(TargetDbState::Standby)]);
    *exec.disconnect.lock().unwrap() = Err("kill denied".to_string());
    let p_disc = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        Some("ErpStandby"),
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(p_disc.failed_dbs[0].1.contains("kill denied"));
    *exec.disconnect.lock().unwrap() = Ok(());

    // TargetDbState::Standby + promote_mssql_database error.
    exec.set_states(vec![Ok(TargetDbState::Standby)]);
    *exec.promote.lock().unwrap() = Err("WITH RECOVERY failed".to_string());
    let p_err = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        Some("ErpStandby"),
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(p_err.failed_dbs[0].1.contains("WITH RECOVERY failed"));
    *exec.promote.lock().unwrap() = Ok(());

    // Post-promote state still Restoring -> reported as failed.
    exec.set_states(vec![
        Ok(TargetDbState::Restoring),
        Ok(TargetDbState::Restoring),
    ]);
    let p_stuck = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        Some("ErpStandby"),
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(p_stuck.failed_dbs[0].1.contains("still Restoring"));

    // Post-promote state query error + initial query error.
    exec.set_states(vec![
        Ok(TargetDbState::Restoring),
        Err("post-state timeout".to_string()),
    ]);
    let p_post_err = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        Some("ErpStandby"),
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(p_post_err.failed_dbs[0].1.contains("post-state timeout"));

    exec.set_states(vec![Err("initial query error".to_string())]);
    let p_init_err = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        Some("ErpStandby"),
        &exec,
        OperationId::new(),
    )
    .await;
    assert!(p_init_err.failed_dbs[0].1.contains("initial query error"));

    // Already Online -> marks promoted & persists failover fence even without prior entry.
    exec.set_states(vec![Ok(TargetDbState::Online)]);
    let p_online = promote_standby_task_with_executor(
        &wild_task,
        &ms_conn,
        &prom_dir,
        Some("ErpAlreadyOnline"),
        &exec,
        OperationId::new(),
    )
    .await;
    assert_eq!(p_online.promoted_dbs, vec!["ErpAlreadyOnline"]);
    let reloaded = StandbyStateStore::load_checked(&prom_dir).unwrap();
    assert!(
        reloaded
            .entries_for_task(&wild_task.id)
            .iter()
            .any(|e| e.target_database == "ErpAlreadyOnline" && e.promoted_at_utc.is_some())
    );
}

#[test]
fn render_pg_pitr_prepare_runbook_directs_to_staged_kit_scripts_without_relative_restore_command() {
    let covered = chrono::DateTime::parse_from_rfc3339("2026-12-21T10:15:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let target = chrono::DateTime::parse_from_rfc3339("2026-12-21T10:12:30Z")
        .unwrap()
        .with_timezone(&Utc);
    let prep = "db2worm-restore --smb-unc //nas/worm prepare --engine postgres --database pg_cluster --stop-at 2026-12-21T10:12:30Z --output-dir ./restore-kit";

    let unix = render_pg_pitr_prepare_runbook(
        "pg_cluster",
        prep,
        2,
        4,
        covered,
        Some(target),
        "./restore-kit/",
        false,
    );
    assert!(unix.contains(prep));
    assert!(unix.contains("./restore-kit/restore-pitr.sh"));
    assert!(unix.contains("Timeline: 2 | WAL segments: 4 | Target: 2026-12-21T10:12:30Z"));
    assert!(unix.contains("tablespace"));
    assert!(
        !unix.contains("restore_command ="),
        "pre-staging runbook must never emit relative restore_command paths"
    );

    let win = render_pg_pitr_prepare_runbook(
        "pg_cluster",
        prep,
        2,
        4,
        covered,
        None,
        "./restore-kit",
        true,
    );
    assert!(win.contains(prep));
    assert!(win.contains(".\\restore-kit\\restore-pitr.ps1"));
    assert!(win.contains("latest reachable (2026-12-21T10:15:00Z)"));
    assert!(!win.contains("restore_command ="));
}

fn hotspare_conn(id: &str, engine: DatabaseEngine) -> DbmsConnectionConfig {
    DbmsConnectionConfig {
        id: id.to_string(),
        name: format!("Hotspare {id}"),
        engine,
        host: "192.0.2.50".to_string(),
        port: None,
        instance_name: None,
        windows_auth: false,
        username: None,
        password_env: None,
        encrypt_connection: true,
        trust_server_certificate: false,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        enabled: true,
    }
}

#[tokio::test]
async fn postgres_hotspare_is_never_overwritten_after_failover_or_when_foreign() {
    let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
        assert!(std::env::var_os("CI").is_none(), "7-Zip must exist in CI");
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let backend = db2worm_storage::LocalStorageBackend::new(dir.path().join("worm")).unwrap();
    let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
    let pw = SecretString::new("StandbyTestPass#2026!".to_string());
    let executor = MockStandbyExecutor::new();
    let conn = hotspare_conn("pg-b", DatabaseEngine::PostgreSql);
    let task = RestoreMirrorTaskConfig {
        id: "rt-pg".to_string(),
        source_database: "shop".to_string(),
        source_worm_subdir: "DB2WORM".to_string(),
        target_connection_id: "pg-b".to_string(),
        overwrite_existing: true,
        verify_checkdb: false,
        ..Default::default()
    };
    let publish = |minutes: i64| {
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "shop",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "shop_FULL.dump",
            b"PGDMP\x01\x0e\x00test-pg-custom-dump",
            &pw,
            Utc::now() - chrono::Duration::minutes(minutes),
            None,
        )
    };
    let sync = async || {
        execute_standby_task_with_executor(
            &task,
            &conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(&pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await
    };
    let set = |status| *executor.pg_hotspare.lock().unwrap() = status;
    let restores = || executor.pg_calls.lock().unwrap().len();

    // An unrelated database with the target name stays untouched.
    publish(60).await;
    set(Ok(PgHotspareStatus::Foreign));
    let foreign = sync().await;
    assert_eq!(foreign.results[0].sync_action, "refused_foreign");
    set(Err("connection refused".to_string()));
    assert_eq!(sync().await.results[0].sync_action, "error");
    assert_eq!(restores(), 0);

    // First sync marks the mirror, and mirrors from before the mark existed stay usable.
    set(Ok(PgHotspareStatus::NotFound));
    assert_eq!(sync().await.results[0].sync_action, "pg_restore");
    assert_eq!(
        *executor.pg_hotspare.lock().unwrap(),
        Ok(PgHotspareStatus::Managed { written: false })
    );
    publish(50).await;
    set(Ok(PgHotspareStatus::Foreign));
    // This mirror was created with a mark, so a database without one is not the mirror.
    assert_eq!(sync().await.results[0].sync_action, "refused_foreign");
    assert_eq!(restores(), 1);
    // Mirrors from before the mark existed are still updated.
    let mut state = StandbyStateStore::load(&data_dir);
    let mut old_mirror = state.get("rt-pg", "shop").unwrap().clone();
    assert!(old_mirror.pg_write_protected);
    old_mirror.pg_write_protected = false;
    state.upsert(old_mirror);
    state.save(&data_dir).unwrap();
    assert_eq!(sync().await.results[0].sync_action, "pg_restore");
    assert_eq!(restores(), 2);

    // An application wrote to the mirror: a new dump must not replace it.
    publish(40).await;
    set(Ok(PgHotspareStatus::Managed { written: true }));
    let written = sync().await;
    assert_eq!(written.results[0].sync_action, "refused_promoted");
    assert!(written.failed_dbs[0].1.contains("Emergency Failover"));
    assert_eq!(restores(), 2);

    // Promotion sets the fence and removes the mark, also when the write mark cannot be read.
    set(Err("track_counts is off".to_string()));
    let promo = promote_standby_task_with_executor(
        &task,
        &conn,
        &data_dir,
        None,
        &executor,
        OperationId::new(),
    )
    .await;
    assert_eq!(promo.promoted_dbs, ["shop"]);
    assert_eq!(
        *executor.pg_hotspare.lock().unwrap(),
        Ok(PgHotspareStatus::Foreign)
    );
    set(Ok(PgHotspareStatus::Managed { written: false }));
    assert_eq!(sync().await.results[0].sync_action, "refused_promoted");
    assert_eq!(restores(), 2);
}

#[tokio::test]
async fn mssql_mirror_follows_the_log_chain_across_a_new_full() {
    let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
        assert!(std::env::var_os("CI").is_none(), "7-Zip must exist in CI");
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let backend = db2worm_storage::LocalStorageBackend::new(dir.path().join("worm")).unwrap();
    let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
    let pw = SecretString::new("StandbyTestPass#2026!".to_string());
    let executor = MockStandbyExecutor::new();
    let conn = hotspare_conn("sql-b", DatabaseEngine::MsSql);
    let task = RestoreMirrorTaskConfig {
        id: "rt-sql".to_string(),
        source_database: "erp".to_string(),
        source_worm_subdir: "DB2WORM".to_string(),
        target_connection_id: "sql-b".to_string(),
        restore_mode: RestoreMirrorMode::Standby,
        overwrite_existing: true,
        verify_checkdb: false,
        ..Default::default()
    };
    let t0 = Utc::now() - chrono::Duration::minutes(60);
    let publish = |kind: BackupKind, minute: i64, first: u32, last: u32, base: Option<&str>| {
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "erp",
            DatabaseEngine::MsSql,
            kind,
            "erp.bak",
            b"MSSQL-PAYLOAD",
            &pw,
            t0 + chrono::Duration::minutes(minute),
            Some(MsSqlLsnMetadata {
                first_lsn: first.to_string(),
                last_lsn: last.to_string(),
                checkpoint_lsn: first.to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: format!("guid-{minute}"),
                differential_base_guid: base.map(str::to_string),
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
        )
    };
    let sync = async || {
        let run = execute_standby_task_with_executor(
            &task,
            &conn,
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
        assert!(run.failed_dbs.is_empty(), "{:?}", run.failed_dbs);
        (
            run.results[0].sync_action.clone(),
            run.results[0].applied_steps,
        )
    };
    let mut manifests = vec![
        publish(BackupKind::Full, 0, 100, 200, None).await,
        publish(BackupKind::Log, 10, 200, 300, None).await,
    ];

    // An emergency restore into the same database keeps the sync waiting.
    let target = conn.to_database_target("erp", &Default::default());
    let restoring = crate::lanes::database_locks(
        &data_dir,
        &crate::producers::build_source_id(&target, "erp"),
    )
    .lock_all()
    .await;
    let mut first_sync = Box::pin(sync());
    let wait = std::time::Duration::from_millis(300);
    assert!(tokio::time::timeout(wait, &mut first_sync).await.is_err());
    drop(restoring);
    assert_eq!(first_sync.await, ("full_reseed".to_string(), 2));

    // A new FULL without a later LOG: the mirror waits instead of being rebuilt.
    manifests.push(publish(BackupKind::Full, 20, 300, 350, None).await);
    assert_eq!(sync().await, ("up_to_date".to_string(), 0));
    // The next LOG is applied alone, and a DIFF of the new FULL is never used.
    manifests.push(publish(BackupKind::Diff, 25, 350, 360, Some("guid-20")).await);
    manifests.push(publish(BackupKind::Log, 30, 300, 400, None).await);
    assert_eq!(sync().await, ("incremental".to_string(), 1));
    assert_eq!(sync().await, ("up_to_date".to_string(), 0));
    // LOGs go on beside a FULL, so a long upload brings the FULL after the LOGs that reach past it.
    publish(BackupKind::Full, 28, 360, 390, None).await;
    assert_eq!(sync().await, ("up_to_date".to_string(), 0));
    let state = StandbyStateStore::load(&data_dir);
    let cursor = state.get("rt-sql", "erp").unwrap().clone();
    assert_eq!(cursor.applied_full_guid.as_deref(), Some("guid-0"));
    assert_eq!(cursor.applied_last_lsn.as_deref(), Some("400"));

    // A daily FULL does not restart the wait for the next LOG.
    let mut second_full = manifests[2].clone();
    second_full.created_at_utc += chrono::Duration::hours(20);
    let lsn = second_full.mssql_lsn.as_mut().unwrap();
    lsn.first_lsn = "360".to_string();
    lsn.checkpoint_lsn = "360".to_string();
    lsn.last_lsn = "370".to_string();
    lsn.backup_set_guid = "guid-second".to_string();
    let daily = [&manifests[..3], &[second_full]].concat();

    // Without LOGs the mirror is rebuilt after a day, without the old FULL or in another fork at once.
    let newest = |ms: &[BackupManifest]| build_mssql_plan_from_manifests(ms, None).unwrap();
    let follow = |ms: &[BackupManifest], prev: &StandbyDbState, hours: i64| {
        let now = t0 + chrono::Duration::minutes(20) + chrono::Duration::hours(hours);
        follow_seeded_chain(ms, &newest(ms), prev, now)
    };
    assert!(follow(&manifests[..3], &cursor, 23).is_some());
    assert!(follow(&manifests[..3], &cursor, 24).is_none());
    assert!(follow(&daily, &cursor, 23).is_some());
    assert!(follow(&daily, &cursor, 24).is_none());
    assert!(follow(&manifests, &cursor, 100).is_some());
    // An old backup of an abandoned fork with higher LSNs does not end the wait.
    let mut abandoned = manifests[2].clone();
    abandoned.created_at_utc -= chrono::Duration::hours(48);
    let lsn = abandoned.mssql_lsn.as_mut().unwrap();
    lsn.last_lsn = "9000".to_string();
    lsn.backup_set_guid = "guid-abandoned".to_string();
    lsn.recovery_fork_id = "fork-0".to_string();
    let with_abandoned = [&[abandoned], &manifests[..3]].concat();
    assert!(follow(&with_abandoned, &cursor, 23).is_some());
    assert!(follow(&with_abandoned, &cursor, 24).is_none());
    // LOGs stop after one of them passed the FULL, but DIFFs continue.
    let mut later_diff = manifests[3].clone();
    later_diff.created_at_utc += chrono::Duration::hours(20) - chrono::Duration::minutes(5);
    later_diff.mssql_lsn.as_mut().unwrap().last_lsn = "600".to_string();
    let diffs = [&manifests[..], &[later_diff]].concat();
    assert!(follow(&diffs, &cursor, 43).is_some());
    assert!(follow(&diffs, &cursor, 44).is_none());
    // The source was restored to an earlier point: its new FULL starts another fork.
    let mut forked = manifests.clone();
    let lsn = forked[2].mssql_lsn.as_mut().unwrap();
    lsn.recovery_fork_id = "fork-2".to_string();
    assert!(follow(&forked[..3], &cursor, 1).is_none());
    assert!(follow(&manifests[1..], &cursor, 1).is_none());
    assert!(follow(&manifests[..2], &cursor, 1).is_none());
    let fulls = [manifests[0].clone(), manifests[2].clone()];
    assert!(follow(&fulls, &cursor, 1).is_none());

    // A gap in the LOG chain ends in a rebuild from the new FULL.
    publish(BackupKind::Full, 40, 500, 550, None).await;
    publish(BackupKind::Log, 50, 520, 600, None).await;
    assert_eq!(sync().await.0, "full_reseed");
}

#[test]
fn silent_main_server_is_judged_by_the_rhythm_of_its_backups() {
    let t0 = Utc::now();
    let expected_after_hours = |hours: &[i64]| {
        let manifests: Vec<BackupManifest> = hours
            .iter()
            .map(|h| BackupManifest {
                created_at_utc: t0 + chrono::Duration::hours(*h),
                ..sample_mssql_manifest()
            })
            .collect();
        let newest = manifests.iter().map(|m| m.created_at_utc).max();
        planner::newer_backup_expected_by(&manifests)
            .zip(newest)
            .map(|(expected, newest)| (expected - newest).num_minutes())
    };
    assert_eq!(expected_after_hours(&[]), None);
    assert_eq!(expected_after_hours(&[0]), Some(36 * 60));
    assert_eq!(expected_after_hours(&[24, 0, 48]), Some(36 * 60));
    // A few backups made by hand on the first days are no rhythm yet.
    assert_eq!(expected_after_hours(&[0, 1, 2, 3]), Some(36 * 60));
    // Frequent LOGs still leave time for a long FULL.
    let hourly: Vec<i64> = (0..=168).collect();
    assert_eq!(expected_after_hours(&hourly), Some(6 * 60));
    // A weekend without backups and a weekly schedule are normal.
    assert_eq!(expected_after_hours(&[0, 72, 96, 120]), Some(108 * 60));
    assert_eq!(expected_after_hours(&[0, 168]), Some(252 * 60));
    // An outage more than a week ago does not hide a new one.
    assert_eq!(
        expected_after_hours(&[0, 300, 324, 348, 468, 492]),
        Some(180 * 60)
    );
    assert_eq!(
        expected_after_hours(&[0, 300, 468, 469, 470]),
        Some(252 * 60)
    );
    assert_eq!(
        expected_after_hours(&[0, 300, 469, 470]),
        Some(253 * 60 + 30)
    );
    assert_eq!(
        expected_after_hours(&[0, 300, 301, 302, 470]),
        Some(252 * 60)
    );
    assert_eq!(
        expected_after_hours(&[0, 200, 224, 248, 272, 296, 320, 344, 368]),
        Some(36 * 60)
    );

    let mirror = |db: &str, silent_days: i64| {
        let mut e = StandbyDbState::empty("Mirror", db, db, db, DatabaseEngine::MsSql);
        e.last_sync_utc = Some(t0);
        e.newer_backup_expected_by_utc = Some(t0 - chrono::Duration::days(silent_days));
        e
    };
    let mut task = RestoreMirrorTaskConfig {
        id: "mirror".to_string(),
        source_database: "*".to_string(),
        ..Default::default()
    };
    let names = |entries: Vec<StandbyDbState>, task: &RestoreMirrorTaskConfig| {
        let mut store = StandbyStateStore::default();
        entries.into_iter().for_each(|e| store.upsert(e));
        store
            .silent_sources(task)
            .iter()
            .map(|e| e.source_database.clone())
            .collect::<Vec<_>>()
    };
    assert!(names(vec![mirror("erp", 0), mirror("shop", -1)], &task).is_empty());
    assert_eq!(
        names(vec![mirror("erp", 1), mirror("shop", -1)], &task),
        ["erp"]
    );
    // Removed from the main server, while the other database still gets backups.
    assert!(names(vec![mirror("erp", 15), mirror("shop", -1)], &task).is_empty());
    // The whole main server is gone: this never goes quiet.
    assert_eq!(
        names(vec![mirror("erp", 15), mirror("shop", 15)], &task),
        ["erp", "shop"]
    );
    let mut promoted = mirror("erp", 1);
    promoted.promoted_at_utc = Some(t0);
    assert!(names(vec![promoted.clone()], &task).is_empty());
    // Neither a promoted mirror nor one that never saw a backup proves that others still arrive.
    let mut unknown = mirror("new", 0);
    unknown.newer_backup_expected_by_utc = None;
    assert_eq!(
        names(vec![promoted, unknown, mirror("shop", 15)], &task),
        ["shop"]
    );
    task.source_database = "SHOP".to_string();
    assert_eq!(
        names(vec![mirror("erp", 15), mirror("shop", 15)], &task),
        ["shop"]
    );
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn sync_now_ends_the_pause_even_while_another_mirror_runs() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = crate::DaemonConfig {
        data_dir: dir.path().to_path_buf(),
        restore_tasks: vec![RestoreMirrorTaskConfig {
            id: "Mirror".to_string(),
            target_connection_id: "missing".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut entry = StandbyDbState::empty("Mirror", "erp", "erp", "erp", DatabaseEngine::MsSql);
    entry.seed_failure = Some(SeedFailure {
        full_guid: "guid-1".to_string(),
        count: 3,
        last_failed_utc: Utc::now(),
    });
    let mut store = StandbyStateStore::default();
    store.upsert(entry);
    let paused = || {
        let store = StandbyStateStore::load(dir.path());
        store.entries_for_task("mirror")[0].seed_failure.is_some()
    };
    let catalog = Mutex::new(CatalogStore::open(&dir.path().join("catalog.db")).unwrap());

    let other_mirror = STANDBY_LOCK.lock().await;
    StandbyStateStore::request_seed_retry(dir.path(), "MIRROR");
    // The other run still owns the state file and writes its own copy at the end.
    store.save(dir.path()).unwrap();
    assert!(paused());
    drop(other_mirror);
    crate::execute_standby_mirror_task(&cfg, &catalog, "mirror", false, OperationId::new()).await;
    assert!(!paused());

    // One request covers one run, a scheduled run keeps the pause.
    store.save(dir.path()).unwrap();
    crate::execute_standby_mirror_task(&cfg, &catalog, "mirror", false, OperationId::new()).await;
    assert!(paused());
}

#[test]
fn failed_rebuilds_are_spaced_out_until_a_new_full_arrives() {
    let failed_at = Utc::now();
    let wait = |count: u32, full: &str| {
        let failure = SeedFailure {
            full_guid: "FULL-1".to_string(),
            count,
            last_failed_utc: failed_at,
        };
        seed_retry_not_before(Some(&failure), full).map(|t| (t - failed_at).num_minutes())
    };
    assert_eq!(seed_retry_not_before(None, "full-1"), None);
    assert_eq!(wait(1, "full-1"), Some(10));
    assert_eq!(wait(2, "full-1"), Some(20));
    assert_eq!(wait(3, "full-1"), Some(40));
    assert_eq!(wait(6, "full-1"), Some(320));
    assert_eq!(wait(7, "full-1"), Some(360));
    assert_eq!(wait(u32::MAX, "full-1"), Some(360));
    assert_eq!(wait(1, "full-2"), None);
}

#[tokio::test]
async fn failing_rebuild_neither_downloads_in_a_loop_nor_blocks_a_manual_retry() {
    let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
        assert!(std::env::var_os("CI").is_none(), "7-Zip must exist in CI");
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let backend = db2worm_storage::LocalStorageBackend::new(dir.path().join("worm")).unwrap();
    let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
    let right = SecretString::new("StandbyTestPass#2026!".to_string());
    let wrong = SecretString::new("WrongTestPass#2026!".to_string());
    let executor = MockStandbyExecutor::new();
    let conn = hotspare_conn("sql-b", DatabaseEngine::MsSql);
    let task = RestoreMirrorTaskConfig {
        id: "rt-sql".to_string(),
        source_database: "erp".to_string(),
        source_worm_subdir: "DB2WORM".to_string(),
        target_connection_id: "sql-b".to_string(),
        restore_mode: RestoreMirrorMode::NoRecovery,
        overwrite_existing: true,
        verify_checkdb: false,
        ..Default::default()
    };
    let created = Utc::now() - chrono::Duration::hours(2);
    let publish = |guid: &str, lsn: u32| {
        publish_test_archive(
            &backend,
            &archiver,
            "DB2WORM",
            "erp",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            "erp.bak",
            b"MSSQL-PAYLOAD",
            &right,
            created + chrono::Duration::minutes(i64::from(lsn)),
            Some(MsSqlLsnMetadata {
                first_lsn: lsn.to_string(),
                last_lsn: (lsn + 1).to_string(),
                checkpoint_lsn: lsn.to_string(),
                database_backup_lsn: "0".to_string(),
                backup_set_guid: guid.to_string(),
                recovery_fork_id: "fork-1".to_string(),
                logical_files: vec![
                    MsSqlLogicalFile {
                        logical_name: "erp".to_string(),
                        physical_name: r"C:\Old\erp.mdf".to_string(),
                        file_type: "D".to_string(),
                        size_bytes: Some(10 * GIB),
                    },
                    MsSqlLogicalFile {
                        logical_name: "erp_log".to_string(),
                        physical_name: r"C:\Old\erp_log.ldf".to_string(),
                        file_type: "L".to_string(),
                        size_bytes: Some(GIB),
                    },
                ],
                ..Default::default()
            }),
        )
    };
    let sync = async |pw: &SecretString| {
        let run = execute_standby_task_with_executor(
            &task,
            &conn,
            &backend,
            &archiver,
            &catalog,
            &data_dir,
            Some(pw),
            &executor,
            false,
            OperationId::new(),
        )
        .await;
        (
            run.results[0].sync_action.clone(),
            run.results[0].error.clone().unwrap_or_default(),
        )
    };
    let failures = || {
        StandbyStateStore::load(&data_dir)
            .get("rt-sql", "erp")
            .unwrap()
            .seed_failure
            .clone()
            .map(|f| f.count)
    };
    publish("guid-1", 10).await;

    // A full disk is found before the download, so every poll may look again.
    let full_disk = ["D:\\", "E:\\"].map(|mount| MsSqlVolumeInfo {
        volume_mount_point: mount.to_string(),
        available_bytes: GIB,
        total_bytes: 500 * GIB,
        is_linux_path_fallback: false,
    });
    *executor.volume_stats_override.lock().unwrap() = Some(Ok(full_disk.to_vec()));
    for _ in 0..2 {
        let (action, err) = sync(&wrong).await;
        assert_eq!(action, "full_reseed");
        assert!(
            !err.contains("staging"),
            "must fail before the download: {err}"
        );
        assert_eq!(failures(), None);
    }
    *executor.volume_stats_override.lock().unwrap() = None;

    // So is a login that may not restore, with the command that fixes it.
    *executor.login_without_rights.lock().unwrap() = Some(r"NT AUTHORITY\SYSTEM".to_string());
    let (action, err) = sync(&wrong).await;
    assert_eq!(action, "full_reseed");
    assert!(
        err.contains(r"ALTER SERVER ROLE [sysadmin] ADD MEMBER [NT AUTHORITY\SYSTEM];"),
        "{err}"
    );
    assert_eq!(failures(), None);
    *executor.login_without_rights.lock().unwrap() = None;

    // The archive is downloaded but cannot be opened: the next poll waits and keeps the message.
    let (action, err) = sync(&wrong).await;
    assert_eq!(action, "full_reseed");
    assert!(
        err.contains("next automatic attempt in 10 minutes"),
        "{err}"
    );
    assert_eq!(sync(&wrong).await, ("waiting_to_retry".to_string(), err));
    assert_eq!(failures(), Some(1));

    // Sync Now ends the pause, another failure doubles it.
    StandbyStateStore::request_seed_retry(&data_dir, "other");
    StandbyStateStore::apply_seed_retry_request(&data_dir, "other").unwrap();
    StandbyStateStore::apply_seed_retry_request(&data_dir, "rt-sql").unwrap();
    assert_eq!(failures(), Some(1));
    StandbyStateStore::request_seed_retry(&data_dir, "RT-SQL");
    StandbyStateStore::apply_seed_retry_request(&data_dir, "rt-sql").unwrap();
    assert_eq!(failures(), None);
    assert_eq!(sync(&wrong).await.0, "full_reseed");

    // A new FULL is tried at once, and success clears the record.
    publish("guid-2", 20).await;
    assert_eq!(
        sync(&right).await,
        ("full_reseed".to_string(), String::new())
    );
    assert_eq!(failures(), None);
    let state = StandbyStateStore::load(&data_dir);
    assert!(
        state
            .get("rt-sql", "erp")
            .unwrap()
            .newer_backup_expected_by_utc
            .is_some()
    );
}

/// Standby server with a local storage, one task and the mock database server.
struct StandbyBench {
    dir: tempfile::TempDir,
    archiver: SevenZipArchiver,
    backend: db2worm_storage::LocalStorageBackend,
    catalog: Mutex<CatalogStore>,
    pw: SecretString,
    executor: MockStandbyExecutor,
    conn: DbmsConnectionConfig,
    task: RestoreMirrorTaskConfig,
    t0: DateTime<Utc>,
}

impl StandbyBench {
    /// `None` without 7-Zip, which only happens outside CI.
    fn new(engine: DatabaseEngine, source: &str, mode: RestoreMirrorMode) -> Option<Self> {
        let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
            assert!(std::env::var_os("CI").is_none(), "7-Zip must exist in CI");
            return None;
        };
        let dir = tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("data")).unwrap();
        Some(Self {
            archiver: SevenZipArchiver::new(sz_cfg).unwrap(),
            backend: db2worm_storage::LocalStorageBackend::new(dir.path().join("worm")).unwrap(),
            catalog: Mutex::new(CatalogStore::open(&dir.path().join("catalog.db")).unwrap()),
            pw: SecretString::new("StandbyTestPass#2026!".to_string()),
            executor: MockStandbyExecutor::new(),
            conn: hotspare_conn("b", engine),
            task: RestoreMirrorTaskConfig {
                id: "mirror".to_string(),
                source_database: source.to_string(),
                source_worm_subdir: "DB2WORM".to_string(),
                target_connection_id: "b".to_string(),
                restore_mode: mode,
                overwrite_existing: true,
                verify_checkdb: false,
                ..Default::default()
            },
            t0: Utc::now() - chrono::Duration::minutes(60),
            dir,
        })
    }

    fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    async fn publish(&self, db: &str, kind: BackupKind, minute: i64, first: u32, last: u32) {
        let (name, payload): (_, &[u8]) = match self.conn.engine {
            DatabaseEngine::MsSql => ("db.bak", b"MSSQL-PAYLOAD"),
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
                ("db.dump", b"PGDMP\x01\x0e\x00test-pg-custom-dump")
            }
        };
        let lsn = (self.conn.engine == DatabaseEngine::MsSql).then(|| MsSqlLsnMetadata {
            first_lsn: first.to_string(),
            last_lsn: last.to_string(),
            checkpoint_lsn: first.to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: format!("guid-{minute}"),
            recovery_fork_id: "fork-1".to_string(),
            ..Default::default()
        });
        publish_test_archive(
            &self.backend,
            &self.archiver,
            "DB2WORM",
            db,
            self.conn.engine,
            kind,
            name,
            payload,
            &self.pw,
            self.t0 + chrono::Duration::minutes(minute),
            lsn,
        )
        .await;
    }

    async fn run(&self, verify: bool, pw: &SecretString) -> StandbyTaskRunSummary {
        execute_standby_task_with_executor(
            &self.task,
            &self.conn,
            &self.backend,
            &self.archiver,
            &self.catalog,
            &self.data_dir(),
            Some(pw),
            &self.executor,
            verify,
            OperationId::new(),
        )
        .await
    }

    async fn sync(&self) -> StandbyDbRunResult {
        self.run(false, &self.pw).await.results.remove(0)
    }

    fn state(&self, db: &str) -> StandbyDbState {
        StandbyStateStore::load_checked(&self.data_dir())
            .unwrap()
            .get_for_engine(self.conn.engine, "mirror", db)
            .unwrap()
            .clone()
    }

    fn set_db(&self, db: &str, state: TargetDbState) {
        let mut states = self.executor.db_states.lock().unwrap();
        states.insert(db.to_string(), state);
    }

    async fn promote(&self) {
        let promo = promote_standby_task_with_executor(
            &self.task,
            &self.conn,
            &self.data_dir(),
            None,
            &self.executor,
            OperationId::new(),
        )
        .await;
        assert!(promo.failed_dbs.is_empty(), "{:?}", promo.failed_dbs);
    }
}

#[tokio::test]
async fn interrupted_mssql_rebuild_starts_over_instead_of_counting_as_up_to_date() {
    let Some(bench) =
        StandbyBench::new(DatabaseEngine::MsSql, "erp", RestoreMirrorMode::NoRecovery)
    else {
        return;
    };
    bench.publish("erp", BackupKind::Full, 0, 100, 200).await;
    assert_eq!(bench.sync().await.sync_action, "full_reseed");
    assert_eq!(bench.state("erp").applied_last_lsn.as_deref(), Some("200"));

    // The mirror is rebuilt from the same FULL (someone dropped it), and the server goes away.
    bench.executor.db_states.lock().unwrap().clear();
    *bench.executor.interrupt_restore.lock().unwrap() = Some("RESTORE DATABASE".to_string());
    assert!(bench.sync().await.error.is_some());
    *bench.executor.interrupt_restore.lock().unwrap() = None;
    let state = bench.state("erp");
    assert_eq!(state.applied_full_guid, None);
    assert_eq!(state.applied_last_lsn, None);
    assert_eq!(state.covered_until_utc, None);
    assert_eq!(
        bench.executor.db_states.lock().unwrap().get("erp"),
        Some(&TargetDbState::Restoring)
    );

    StandbyStateStore::request_seed_retry(&bench.data_dir(), "mirror");
    StandbyStateStore::apply_seed_retry_request(&bench.data_dir(), "mirror").unwrap();
    let rebuilt = bench.sync().await;
    assert_eq!(rebuilt.sync_action, "full_reseed", "{:?}", rebuilt.error);
    assert_eq!(bench.sync().await.sync_action, "up_to_date");
}

#[tokio::test]
async fn mssql_cursor_does_not_move_to_a_renamed_target() {
    let Some(mut bench) =
        StandbyBench::new(DatabaseEngine::MsSql, "erp", RestoreMirrorMode::NoRecovery)
    else {
        return;
    };
    bench.publish("erp", BackupKind::Full, 0, 100, 200).await;
    assert_eq!(bench.sync().await.sync_action, "full_reseed");
    bench.task.target_database_name = Some("erp_copy".to_string());
    bench.set_db("erp_copy", TargetDbState::Restoring);
    assert_eq!(bench.sync().await.sync_action, "full_reseed");
    // SQL Server names differ only in case, so this is still the same database.
    bench.task.target_database_name = Some("ERP_COPY".to_string());
    assert_eq!(bench.sync().await.sync_action, "up_to_date");
}

#[tokio::test]
async fn rebuild_stops_when_the_target_changed_or_the_state_cannot_be_saved() {
    let dir = tempdir().unwrap();
    let executor = MockStandbyExecutor::new();
    let mut store = StandbyStateStore::default();
    let mut state = StandbyDbState::empty("m", "erp", "erp", "erp", DatabaseEngine::MsSql);
    state.applied_full_guid = Some("guid-0".to_string());
    executor
        .db_states
        .lock()
        .unwrap()
        .insert("erp".to_string(), TargetDbState::Online);
    let err = begin_mssql_reseed(
        &executor,
        "erp",
        &TargetDbState::Restoring,
        &mut state,
        &mut store,
        dir.path(),
    )
    .await
    .unwrap_err();
    assert!(err.contains("Emergency Failover"), "{err}");

    let file = dir.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let err = begin_mssql_reseed(
        &executor,
        "erp",
        &TargetDbState::Online,
        &mut state,
        &mut store,
        &file,
    )
    .await
    .unwrap_err();
    assert!(err.contains("was not touched"), "{err}");
    assert_eq!(state.applied_full_guid.as_deref(), Some("guid-0"));
}

#[tokio::test]
async fn postgres_mirror_is_looked_up_on_every_run() {
    let Some(bench) = StandbyBench::new(
        DatabaseEngine::PostgreSql,
        "shop",
        RestoreMirrorMode::Recovery,
    ) else {
        return;
    };
    let set = |status| *bench.executor.pg_hotspare.lock().unwrap() = status;
    bench.publish("shop", BackupKind::Full, 0, 0, 0).await;
    assert_eq!(bench.sync().await.sync_action, "pg_restore");
    assert_eq!(bench.sync().await.sync_action, "up_to_date");

    set(Err("connection refused".to_string()));
    let offline = bench.sync().await;
    assert_eq!(offline.sync_action, "error");
    assert!(offline.error.unwrap().contains("connection refused"));

    // Nothing new to restore, so writes to the mirror are not a problem yet.
    set(Ok(PgHotspareStatus::Managed { written: true }));
    assert_eq!(bench.sync().await.sync_action, "up_to_date");
    // Another database took the place of the mirror.
    set(Ok(PgHotspareStatus::Foreign));
    assert_eq!(bench.sync().await.sync_action, "refused_foreign");

    set(Ok(PgHotspareStatus::NotFound));
    assert_eq!(bench.sync().await.sync_action, "pg_restore");
    assert_eq!(bench.sync().await.sync_action, "up_to_date");
}

#[tokio::test]
async fn failing_postgres_restores_do_not_download_the_dump_on_every_poll() {
    let Some(mut bench) = StandbyBench::new(
        DatabaseEngine::PostgreSql,
        "shop",
        RestoreMirrorMode::Recovery,
    ) else {
        return;
    };
    let wrong = SecretString::new("WrongTestPass#2026!".to_string());
    bench.publish("shop", BackupKind::Full, 0, 0, 0).await;
    let failed = bench.run(false, &wrong).await.results.remove(0);
    let err = failed.error.unwrap();
    assert!(
        err.contains("next automatic attempt in 10 minutes"),
        "{err}"
    );
    let waiting = bench.sync().await;
    assert_eq!(waiting.sync_action, "waiting_to_retry");
    assert_eq!(waiting.error.as_deref(), Some(err.as_str()));

    // pg_restore fails: the wait doubles, a new dump is tried at once.
    *bench.executor.inject_pg_err.lock().unwrap() = true;
    let forced = bench.run(true, &bench.pw).await.results.remove(0);
    assert!(forced.error.unwrap().contains("in 20 minutes"));
    assert_eq!(bench.state("shop").seed_failure.unwrap().count, 2);
    *bench.executor.inject_pg_err.lock().unwrap() = false;
    bench.publish("shop", BackupKind::Full, 10, 0, 0).await;
    assert_eq!(bench.sync().await.sync_action, "pg_restore");
    assert_eq!(bench.state("shop").seed_failure, None);

    // The mirror is up to date, only the check needs the dump and cannot open it.
    bench.task.verify_checkdb = true;
    bench.task.checkdb_hour_utc = None;
    let check = bench.run(false, &wrong).await.results.remove(0);
    assert!(check.error.is_some());
    assert_eq!(bench.state("shop").last_checkdb_passed, Some(false));
    assert_eq!(bench.sync().await.sync_action, "up_to_date");
    assert!(bench.state("shop").last_error.is_some());
}

#[tokio::test]
async fn failover_cuts_off_the_check_and_other_databases_but_not_its_own() {
    let Some(mut bench) =
        StandbyBench::new(DatabaseEngine::MsSql, "*", RestoreMirrorMode::NoRecovery)
    else {
        return;
    };
    let data_dir = bench.data_dir();
    bench.publish("erp", BackupKind::Full, 0, 100, 200).await;
    bench.publish("shop", BackupKind::Full, 0, 100, 200).await;
    let request = |task: &str, db: Option<&str>| {
        PromotionRequest::announce(OperationId::new(), &data_dir, task, db)
    };

    // A failover of another task: nothing starts here.
    let other = request("other", None);
    let run = bench.run(false, &bench.pw).await;
    assert!(run.cancelled && run.results.is_empty());
    drop(other);

    // A failover of one database: only that one is brought up to date before.
    let one = request("MIRROR", Some("SHOP"));
    let run = bench.run(false, &bench.pw).await;
    assert!(run.cancelled);
    assert_eq!(run.succeeded_dbs, ["shop"]);
    drop(one);
    let run = bench.run(false, &bench.pw).await;
    assert!(!run.cancelled);
    assert_eq!(run.succeeded_dbs, ["erp", "shop"]);

    // A CHECKDB that takes hours ends at once, both databases still get their new LOG.
    bench.publish("erp", BackupKind::Log, 10, 200, 300).await;
    bench.publish("shop", BackupKind::Log, 11, 200, 300).await;
    *bench.executor.hang_checks.lock().unwrap() = true;
    let (run, all) = tokio::join!(bench.run(true, &bench.pw), async {
        bench.executor.wait_until_check_hangs().await;
        request("mirror", None)
    });
    drop(all);
    for db in ["erp", "shop"] {
        assert_eq!(bench.state(db).applied_last_lsn.as_deref(), Some("300"));
        assert_eq!(bench.state(db).last_attempted_checkdb_utc, None);
    }
    assert_eq!(run.failed_dbs, []);
    let states = bench.executor.db_states.lock().unwrap().clone();
    assert_eq!(states.len(), 2, "the check database is gone: {states:?}");
    assert!(
        bench.executor.dropped.lock().unwrap()[0].contains("_DB2WORM_Check"),
        "only check databases are dropped"
    );

    // Same for PostgreSQL.
    bench.conn = hotspare_conn("b", DatabaseEngine::PostgreSql);
    bench.publish("web", BackupKind::Full, 0, 0, 0).await;
    assert_eq!(bench.sync().await.sync_action, "pg_restore");
    let (run, _all) = tokio::join!(bench.run(true, &bench.pw), async {
        bench.executor.wait_until_check_hangs().await;
        request("mirror", None)
    });
    assert!(run.cancelled && run.failed_dbs.is_empty());
    assert!(
        bench
            .executor
            .dropped
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .contains("_db2worm_check")
    );
}

#[tokio::test]
async fn waiting_for_an_outage_ends_when_a_failover_waits() {
    let dir = tempdir().unwrap();
    let forever = std::future::pending::<()>;
    let soon = Duration::from_millis(10);
    assert_eq!(
        unless_failover_waits(dir.path(), soon, async { 7 }).await,
        Some(7)
    );
    let _request = PromotionRequest::announce(OperationId::new(), dir.path(), "m", Some(" "));
    assert_eq!(
        unless_failover_waits(dir.path(), soon, forever()).await,
        None
    );
    assert!(!is_waiting_elsewhere(dir.path(), "m", Some("any")));
    assert!(is_waiting_elsewhere(dir.path(), "n", None));
    assert!(!is_waiting_elsewhere(Path::new("/elsewhere"), "n", None));
}

#[tokio::test]
async fn mirror_again_never_overwrites_the_promoted_database() {
    for (engine, mode) in [
        (DatabaseEngine::MsSql, RestoreMirrorMode::NoRecovery),
        (DatabaseEngine::MsSql, RestoreMirrorMode::Recovery),
        (DatabaseEngine::PostgreSql, RestoreMirrorMode::Recovery),
    ] {
        let Some(bench) = StandbyBench::new(engine, "erp", mode) else {
            return;
        };
        let data_dir = bench.data_dir();
        let again = |db: Option<&str>| StandbyStateStore::mirror_again(&data_dir, "Mirror", db);
        bench.publish("erp", BackupKind::Full, 0, 100, 200).await;
        // Promoted without an earlier sync, so the fence is stored under the target name.
        bench.set_db("erp", TargetDbState::Online);
        *bench.executor.pg_hotspare.lock().unwrap() = Ok(PgHotspareStatus::Foreign);
        assert!(again(None).unwrap().is_empty());
        bench.promote().await;
        let fenced = bench.sync().await;
        assert_eq!(fenced.sync_action, "refused_promoted");
        assert!(fenced.error.unwrap().contains("Mirror Again"));

        assert!(again(Some("other")).unwrap().is_empty());
        assert_eq!(
            again(Some("ERP")).unwrap().len(),
            usize::from(engine == DatabaseEngine::MsSql)
        );
        if engine == DatabaseEngine::PostgreSql {
            assert_eq!(again(Some("erp")).unwrap(), ["erp"]);
        }
        for _ in 0..2 {
            let refused = bench.sync().await;
            assert_eq!(refused.sync_action, "refused_promoted");
            assert!(refused.error.unwrap().contains("drop it there"));
        }
        assert!(bench.executor.executed_sql.lock().unwrap().is_empty());
        assert!(bench.executor.pg_calls.lock().unwrap().is_empty());

        // The operator dropped it.
        bench.executor.db_states.lock().unwrap().clear();
        *bench.executor.pg_hotspare.lock().unwrap() = Ok(PgHotspareStatus::NotFound);
        let rebuilt = bench.sync().await;
        assert_eq!(rebuilt.error, None);
        assert!(!bench.state("erp").requires_absent_target);
        for sql in bench.executor.executed_sql.lock().unwrap().iter() {
            assert!(!sql.contains("REPLACE"), "{sql}");
        }
        for (_, may_overwrite, _) in bench.executor.pg_calls.lock().unwrap().iter() {
            assert!(!may_overwrite);
        }
        assert_eq!(bench.sync().await.sync_action, "up_to_date");
    }
}

impl StandbyBench {
    async fn go_back_to(&self, minute: Option<i64>) -> DisasterRestoreOutcome {
        self.go_back_with(minute, None).await
    }

    async fn go_back_with(
        &self,
        minute: Option<i64>,
        progress: Option<&crate::JobProgressHandle>,
    ) -> DisasterRestoreOutcome {
        restore_point_and_take_over(
            &self.task,
            &self.conn,
            &self.backend,
            Some(&self.archiver),
            None,
            &self.catalog,
            &self.data_dir(),
            Some(&self.pw),
            &self.executor,
            &TakeoverRequest {
                target_database: "ERP".to_string(),
                stop_at_utc: minute.map(|m| self.t0 + chrono::Duration::minutes(m)),
            },
            OperationId::new(),
            progress,
        )
        .await
    }

    /// A mirror of `erp` that applied a FULL and two LOGs, 20 minutes in total.
    async fn with_logs() -> Option<Self> {
        let bench = Self::new(DatabaseEngine::MsSql, "erp", RestoreMirrorMode::NoRecovery)?;
        bench.publish("erp", BackupKind::Full, 0, 100, 200).await;
        bench.publish("erp", BackupKind::Log, 10, 200, 300).await;
        bench.publish("erp", BackupKind::Log, 20, 300, 400).await;
        assert_eq!(bench.sync().await.sync_action, "full_reseed");
        Some(bench)
    }
}

#[tokio::test]
async fn going_back_takes_over_only_after_a_clean_check() {
    let Some(bench) = StandbyBench::with_logs().await else {
        return;
    };

    // The chosen state is damaged, too: this server does not take over, another point may be tried.
    *bench.executor.inject_checkdb_corruption.lock().unwrap() = true;
    let damaged = bench.go_back_to(Some(15)).await;
    assert!(!damaged.passed && damaged.target_touched);
    let state = bench.state("erp");
    assert_eq!(state.promoted_at_utc, None);
    assert!(state.takeover_candidate_since_utc.is_some());
    assert_eq!(state.last_checkdb_passed, Some(false));
    assert_eq!(
        state.applied_last_lsn, None,
        "no sync goes on from the old position"
    );
    let refused = bench.sync().await;
    assert!(refused.error.is_some(), "{}", refused.sync_action);
    assert!(
        bench
            .catalog
            .lock()
            .unwrap()
            .list_restore_tests(10)
            .unwrap()
            .iter()
            .any(check_found_errors)
    );

    *bench.executor.inject_checkdb_corruption.lock().unwrap() = false;

    // The check itself breaks off after the restore: the copy is new, so the old state is void.
    *bench.executor.inject_checkdb_exec_err.lock().unwrap() = true;
    let unchecked = bench.go_back_to(Some(8)).await;
    assert!(!unchecked.passed && unchecked.target_touched);
    let state = bench.state("erp");
    assert!(state.takeover_candidate_since_utc.is_some());
    assert_eq!(state.applied_last_lsn, None);
    *bench.executor.inject_checkdb_exec_err.lock().unwrap() = false;

    let run = record_run(OperationId::new());
    let done = bench.go_back_with(Some(5), Some(&run.progress())).await;
    assert!(done.passed, "{:?}", done.error);
    assert_eq!(recorded_steps(&run).last().unwrap().0, PHASE_PROMOTING);
    let state = bench.state("erp");
    assert!(state.promoted_at_utc.is_some());
    let chosen = bench.t0 + chrono::Duration::minutes(5);
    assert_eq!(state.covered_until_utc, Some(chosen));
    let tests = bench
        .catalog
        .lock()
        .unwrap()
        .list_restore_tests(10)
        .unwrap();
    assert!(
        tests
            .iter()
            .any(|t| t.passed && t.target_point_in_time_utc == chosen),
        "the check counts for the chosen time, not for the end of the log"
    );
    assert!(
        bench
            .executor
            .executed_sql
            .lock()
            .unwrap()
            .iter()
            .any(|sql| sql.contains("STOPAT"))
    );

    // From now on it is the main database.
    let sql_count = bench.executor.executed_sql.lock().unwrap().len();
    let again = bench.go_back_to(None).await;
    assert!(again.error.unwrap().contains("is not overwritten"));
    assert_eq!(
        bench.executor.executed_sql.lock().unwrap().len(),
        sql_count,
        "nothing was touched"
    );
}

#[tokio::test]
async fn an_online_copy_can_go_back_and_take_over() {
    let Some(bench) = StandbyBench::new(DatabaseEngine::MsSql, "erp", RestoreMirrorMode::Recovery)
    else {
        return;
    };
    bench.publish("erp", BackupKind::Full, 0, 100, 200).await;
    bench.publish("erp", BackupKind::Log, 10, 200, 300).await;
    assert_eq!(bench.sync().await.error, None);
    bench.set_db("erp", TargetDbState::Online);
    let done = bench.go_back_to(Some(5)).await;
    assert!(done.passed, "{:?}", done.error);
    assert!(bench.state("erp").promoted_at_utc.is_some());
}

#[tokio::test]
async fn going_back_leaves_the_mirror_alone_when_it_cannot_start() {
    let Some(mut bench) = StandbyBench::with_logs().await else {
        return;
    };
    let before = bench.state("erp");

    // No chain reaches this time.
    let early = bench.go_back_to(Some(-30)).await;
    assert!(!early.passed && !early.target_touched);
    assert_eq!(bench.state("erp"), before);

    bench.set_db("erp", TargetDbState::Online);
    let foreign = bench.go_back_to(None).await;
    assert!(foreign.error.unwrap().contains("not a mirror any more"));
    *bench.executor.fail_query_state.lock().unwrap() = true;
    let offline = bench.go_back_to(None).await;
    assert!(offline.error.unwrap().contains("nothing was changed"));
    *bench.executor.fail_query_state.lock().unwrap() = false;

    bench.task.id = "other".to_string();
    let unknown = bench.go_back_to(None).await;
    assert!(unknown.error.unwrap().contains("has no database"));
    bench.task.id = "mirror".to_string();
    bench.conn.engine = DatabaseEngine::PostgreSql;
    let postgres = bench.go_back_to(None).await;
    assert!(postgres.error.unwrap().contains("restore wizard"));
    bench.conn.engine = DatabaseEngine::MsSql;
    assert_eq!(bench.state("erp"), before);
    std::fs::write(bench.data_dir().join(STANDBY_STATE_FILE), "{").unwrap();
    let unreadable = bench.go_back_to(None).await;
    assert!(unreadable.error.unwrap().contains("could not be loaded"));
}

#[tokio::test]
async fn a_waiting_failover_gets_new_logs_but_never_a_rebuild() {
    let Some(bench) = StandbyBench::with_logs().await else {
        return;
    };
    let data_dir = bench.data_dir();
    let _request = PromotionRequest::announce(OperationId::new(), &data_dir, "mirror", Some("erp"));
    bench.publish("erp", BackupKind::Log, 30, 400, 500).await;
    assert_eq!(bench.sync().await.error, None);
    assert_eq!(bench.state("erp").applied_last_lsn.as_deref(), Some("500"));

    // Only a new FULL reaches further, so the copy stays as it is.
    let sql_count = bench.executor.executed_sql.lock().unwrap().len();
    bench.publish("erp", BackupKind::Full, 40, 900, 950).await;
    let kept = bench.sync().await;
    assert_eq!(kept.sync_action, "up_to_date");
    assert!(kept.error.unwrap().starts_with(NEEDS_REBUILD));
    assert_eq!(bench.executor.executed_sql.lock().unwrap().len(), sql_count);
    assert_eq!(bench.state("erp").applied_last_lsn.as_deref(), Some("500"));

    // Without LOGs every new FULL means a rebuild.
    let Some(bench) =
        StandbyBench::new(DatabaseEngine::MsSql, "erp", RestoreMirrorMode::NoRecovery)
    else {
        return;
    };
    bench.publish("erp", BackupKind::Full, 0, 100, 200).await;
    assert_eq!(bench.sync().await.sync_action, "full_reseed");
    bench.publish("erp", BackupKind::Full, 40, 900, 950).await;
    let data_dir = bench.data_dir();
    let request = PromotionRequest::announce(OperationId::new(), &data_dir, "mirror", Some("erp"));
    let kept = bench.sync().await;
    assert_eq!(kept.sync_action, "kept_for_failover");
    assert!(kept.error.unwrap().starts_with(NEEDS_REBUILD));
    assert_eq!(bench.state("erp").applied_last_lsn.as_deref(), Some("200"));
    drop(request);
    assert_eq!(bench.sync().await.sync_action, "full_reseed");
}

#[tokio::test]
async fn stopping_a_mirror_ends_a_check_and_leaves_the_other_databases_alone() {
    for (engine, databases) in [
        (DatabaseEngine::MsSql, ["erp", "shop"]),
        (DatabaseEngine::PostgreSql, ["erp", "shop"]),
    ] {
        let mode = match engine {
            DatabaseEngine::MsSql => RestoreMirrorMode::NoRecovery,
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => RestoreMirrorMode::Recovery,
        };
        let Some(bench) = StandbyBench::new(engine, "*", mode) else {
            return;
        };
        bench
            .publish(databases[0], BackupKind::Full, 0, 100, 200)
            .await;
        assert_eq!(bench.sync().await.error, None);
        bench
            .publish(databases[1], BackupKind::Full, 0, 100, 200)
            .await;

        *bench.executor.hang_checks.lock().unwrap() = true;
        let handle = crate::JobCancelHandle::new();
        let op_id = OperationId::new();
        let progress = crate::JobCoordinator::new().make_progress_handle(op_id, handle.clone());
        let data_dir = bench.data_dir();
        let run = execute_standby_task_with_executor_and_progress(
            &bench.task,
            &bench.conn,
            &bench.backend,
            Some(&bench.archiver),
            &bench.catalog,
            &data_dir,
            Some(&bench.pw),
            &bench.executor,
            true,
            op_id,
            Some(&progress),
        );
        let stop = async {
            while handle.protected_phase().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(handle.try_request_cancel().is_err());
            handle.request_stop_after_step();
        };
        let (run, ()) =
            tokio::time::timeout(Duration::from_secs(20), async { tokio::join!(run, stop) })
                .await
                .expect("the hanging check has to end");
        assert!(run.cancelled, "{engine:?}");
        assert_eq!(run.results.len(), 1, "nothing starts after the stop");
        assert!(!bench.executor.dropped.lock().unwrap().is_empty());
    }
}

#[test]
fn only_real_damage_counts_as_corruption() {
    let result = |action: &str, summary: Option<&str>, error: Option<&str>| StandbyDbRunResult {
        source_database: "erp".to_string(),
        target_database: "erp".to_string(),
        sync_action: action.to_string(),
        applied_steps: 0,
        covered_until_utc: None,
        checkdb_ran: true,
        checkdb_passed: Some(false),
        checkdb_summary: summary.map(str::to_string),
        error: error.map(str::to_string),
    };
    let mssql = format!("{CORRUPTION_FOUND} on 'erp'");
    let postgres = db2worm_db_postgres::PgError::Corrupted("XX002".to_string()).to_string();
    assert!(result("up_to_date", Some(&mssql), None).found_corruption());
    assert!(result("pg_restore", None, Some(&postgres)).found_corruption());
    assert!(!result("waiting_to_retry", None, Some(&postgres)).found_corruption());
    assert!(!result("up_to_date", Some("disk full"), Some("disk full")).found_corruption());

    let code = |text: &str| result("up_to_date", Some(text), Some(text)).failed_check_code();
    assert_eq!(code(&mssql), "E_CHECKDB_CORRUPTION");
    assert_eq!(code(&postgres), "E_CHECKDB_CORRUPTION");
    assert_eq!(code("connection closed"), "E_CHECKDB_INCOMPLETE");
}

#[test]
fn a_check_that_could_not_finish_says_nothing_about_damage() {
    let mut state = StandbyDbState::empty("t", "erp", "erp", "erp", DatabaseEngine::MsSql);
    assert!(!state.check_incomplete());
    state.last_checkdb_passed = Some(false);
    assert!(
        !state.check_incomplete(),
        "without a reason it stays failed"
    );
    let lost = super::executor::keep_known_damage(&state, "connection closed".to_string());
    assert_eq!(lost, "connection closed");
    state.last_checkdb_summary = Some(lost);
    assert!(state.check_incomplete());

    // Damage stays known until a check passes, however often one breaks off in between.
    for damage in [
        format!("{CORRUPTION_FOUND} on 'erp'"),
        db2worm_db_postgres::AMCHECK_CORRUPTION.to_string(),
        format!("{RESTORED_AND_CHECKED} 'erp' -> 'erp': 2 errors"),
    ] {
        state.last_checkdb_summary = Some(damage);
        assert!(!state.check_incomplete());
        for _ in 0..2 {
            let text = super::executor::keep_known_damage(&state, "connection closed".to_string());
            assert_eq!(text.matches(DAMAGE_STILL_OPEN).count(), 1);
            state.last_checkdb_summary = Some(text);
            assert!(!state.check_incomplete());
        }
    }
    // It is no new finding, so it must not pause a mirror that the operator resumed.
    let repeated = StandbyDbRunResult {
        source_database: "erp".to_string(),
        target_database: "erp".to_string(),
        sync_action: "up_to_date".to_string(),
        applied_steps: 0,
        covered_until_utc: None,
        checkdb_ran: true,
        checkdb_passed: Some(false),
        checkdb_summary: state.last_checkdb_summary.clone(),
        error: None,
    };
    assert!(!repeated.found_corruption());
    assert_eq!(repeated.failed_check_code(), "E_CHECKDB_CORRUPTION");

    // The summary of a passed restore starts the same way as that of a failed one.
    state.last_checkdb_summary = Some(format!("{RESTORED_AND_CHECKED} 'erp' -> 'erp': ok"));
    state.last_checkdb_passed = Some(true);
    assert_eq!(
        super::executor::keep_known_damage(&state, "x".to_string()),
        "x"
    );
}
