use db2worm_archiver::SevenZipConfig;
use tempfile::tempdir;

use super::*;

struct MockProducer {
    payload: Vec<u8>,
}

#[async_trait]
impl BackupProducer for MockProducer {
    async fn produce_backup(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        let ext = if backup_kind == BackupKind::Log {
            "trn"
        } else {
            "bak"
        };
        let file_name = format!("{database_name}_{}.{ext}", backup_kind.as_str());
        let path = staging_dir.join(&file_name);
        std::fs::write(&path, &self.payload)?;
        Ok(ProducedBackup {
            engine: DatabaseEngine::MsSql,
            database_name: database_name.to_string(),
            backup_kind,
            is_copy_only: copy_only,
            local_file_path: path,
            sidecar_files: Vec::new(),
            original_file_name: file_name,
            original_size_bytes: self.payload.len() as u64,
            mssql_lsn: Some(MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "150".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "guid-pipe-1".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-pipe-1".to_string(),
                is_damaged: false,
                ..Default::default()
            }),
            source_id: None,
            pg_globals_status: None,
            pg_pitr: None,
        })
    }
}

#[tokio::test]
async fn full_backup_pipeline_and_automated_restore_test_succeed_offline() {
    let Ok(sz_cfg) = SevenZipConfig::discover() else {
        if std::env::var_os("CI").is_some() {
            panic!("7-Zip binary must be installed in CI");
        }
        eprintln!("Skipping pipeline 7z test: 7z not found");
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
    let dir = tempdir().unwrap();
    let nas_dir = dir.path().join("nas");

    let mut cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        ..Default::default()
    };
    cfg.storage.local_path = Some(nas_dir.clone());
    cfg.storage.smb_unc = None;
    cfg.server.min_free_disk_gb = 0;

    let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
    let producer = MockProducer {
        payload: b"PIPE-TEST-MSSQL-BACKUP".repeat(256),
    };
    let password = SecretString::new("Pipeline-Test-Passphrase!".to_string());
    let guard = DiskGuardConfig {
        full_reserve_bytes: 0,
        diff_reserve_bytes: 0,
        log_reserve_bytes: 0,
        staging_multiplier_percent: 100,
    };

    let outcome = execute_backup_pipeline(
        &cfg,
        &producer,
        &archiver,
        &backend,
        &catalog,
        "OrdersDB",
        BackupKind::Full,
        false,
        4096,
        Some(&password),
        WormProtectionLevel::Verified,
        &guard,
    )
    .await
    .unwrap();

    assert!(outcome.staging_cleaned);
    assert_eq!(outcome.manifest.database_name, "OrdersDB");
    assert_eq!(
        outcome.manifest.worm_level_at_upload,
        WormProtectionLevel::Verified
    );

    // 1) Offline archive-only restore test (no live DB verifier) MUST NOT falsely report CHECKDB passed (#4)!
    let unverified_rec = execute_automated_restore_test(
        &cfg,
        &backend,
        &archiver,
        &catalog,
        "OrdersDB",
        Some(&password),
    )
    .await
    .unwrap();
    assert!(!unverified_rec.passed);
    assert!(!unverified_rec.checkdb_passed);
    assert_eq!(unverified_rec.files_restored, 1);

    // 2) Live verifier executing real isolated restore + CHECKDB records `passed = true, checkdb_passed = true` (#4)!
    struct MockLiveVerifier {
        fail_with: Option<&'static str>,
    }
    #[async_trait]
    impl LiveRestoreVerifier for MockLiveVerifier {
        async fn verify_mssql_restore(
            &self,
            _target_db: &str,
            steps: &[(BackupKind, String)],
            script_sql: &str,
        ) -> Result<String, PipelineError> {
            if let Some(msg) = self.fail_with {
                return Err(PipelineError::Producer(msg.to_string()));
            }
            assert!(!steps.is_empty());
            assert!(script_sql.contains("DBCC CHECKDB"));
            Ok("DBCC CHECKDB found 0 allocation errors and 0 consistency errors".to_string())
        }
        async fn verify_postgres_restore(
            &self,
            _target_db: &str,
            dump_path: &str,
            _globals_path: Option<&str>,
        ) -> Result<String, PipelineError> {
            if let Some(msg) = self.fail_with {
                return Err(PipelineError::Producer(msg.to_string()));
            }
            assert!(std::path::Path::new(dump_path).is_file());
            Ok("pg_restore into isolated test DB succeeded".to_string())
        }
    }

    let live_ok = MockLiveVerifier { fail_with: None };
    let rec = execute_automated_restore_test_with_verifier(
        &cfg,
        &backend,
        &archiver,
        &catalog,
        "OrdersDB",
        Some(&password),
        Some(&live_ok),
    )
    .await
    .unwrap();
    assert!(rec.passed);
    assert!(rec.checkdb_passed);
    assert_eq!(rec.files_restored, 1);

    // 3) Failing live verifier MUST persist a failed RestoreTestRecord so prior pass cannot mask it (#4)!
    let live_fail = MockLiveVerifier {
        fail_with: Some("DBCC CHECKDB found consistency error 8939"),
    };
    assert!(
        execute_automated_restore_test_with_verifier(
            &cfg,
            &backend,
            &archiver,
            &catalog,
            "OrdersDB",
            Some(&password),
            Some(&live_fail),
        )
        .await
        .is_err()
    );
    let recorded = catalog.lock().unwrap().list_restore_tests(5).unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(!recorded[0].passed);
    assert!(!recorded[0].checkdb_passed);

    // A run started by the service logs under its own ID, so that the history can link to it. Every
    // database it tests keeps its own row.
    let run_id = OperationId::new();
    let run = crate::CommandRun::start(
        run_id,
        crate::ScheduledAction::RestoreTest,
        crate::run_profile::RunKind::RestoreTest,
        None,
    );
    for _ in 0..2 {
        execute_automated_restore_test_with_timelines_and_progress(
            &cfg,
            &backend,
            Some(&archiver),
            &catalog,
            "OrdersDB",
            None,
            Some(&password),
            Some(&live_ok),
            None,
            Some(&run.progress()),
        )
        .await
        .unwrap();
    }
    {
        let cat = catalog.lock().unwrap();
        assert_eq!(cat.list_restore_tests(10).unwrap().len(), 5);
        let events = cat.list_audit_events(None, 100).unwrap();
        let of_run = |e: &&AuditEvent| e.operation_id == run_id;
        assert_eq!(events.iter().filter(of_run).count(), 2);
    }

    // Restore-test extraction dirs under `<data_dir>/restore_tests` must be cleaned up automatically (#65)!
    assert_eq!(cleanup_stale_restore_test_dirs(&cfg.data_dir), 0);

    // PostgreSQL backup pipeline (with globals.sql sidecar) + live restore test!
    struct MockPgProducer;
    #[async_trait]
    impl BackupProducer for MockPgProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            _backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let dump_name = format!("{database_name}_FULL.dump");
            let dump_path = staging_dir.join(&dump_name);
            let globals_path = staging_dir.join(format!("{database_name}_globals.sql"));
            std::fs::write(&dump_path, b"PGDMP_TEST_STREAM".repeat(128))?;
            std::fs::write(&globals_path, b"CREATE ROLE app_user;\n")?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::PostgreSql,
                database_name: database_name.to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: copy_only,
                local_file_path: dump_path,
                sidecar_files: vec![globals_path],
                original_file_name: dump_name,
                original_size_bytes: 2176,
                mssql_lsn: None,
                source_id: None,
                pg_globals_status: Some(PgGlobalsStatus::Included),
                pg_pitr: None,
            })
        }
    }

    let pg_outcome = execute_backup_pipeline(
        &cfg,
        &MockPgProducer,
        &archiver,
        &backend,
        &catalog,
        "shopdb",
        BackupKind::Full,
        false,
        2048,
        Some(&password),
        WormProtectionLevel::Configured,
        &guard,
    )
    .await
    .unwrap();
    assert!(pg_outcome.staging_cleaned);
    assert_eq!(pg_outcome.manifest.engine, DatabaseEngine::PostgreSql);
    assert_eq!(
        pg_outcome.manifest.pg_globals_status,
        Some(PgGlobalsStatus::Included)
    );

    let pg_rec = execute_automated_restore_test_with_verifier(
        &cfg,
        &backend,
        &archiver,
        &catalog,
        "shopdb",
        Some(&password),
        Some(&live_ok),
    )
    .await
    .unwrap();
    assert!(pg_rec.passed);
    assert!(pg_rec.checkdb_passed);
    assert_eq!(pg_rec.files_restored, 2);
    assert!(pg_rec.summary.contains("globals.sql"));
}

#[tokio::test]
async fn pipeline_blocks_on_insufficient_disk_and_invalid_storage_config() {
    let dir = tempdir().unwrap();
    let mut cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        ..Default::default()
    };
    cfg.storage.local_path = None;
    cfg.storage.smb_unc = None;
    assert!(matches!(
        open_configured_storage(&cfg, None).await,
        Err(PipelineError::InvalidStorageConfig(_))
    ));

    // SMB missing username / missing password branches
    cfg.storage.smb_unc = Some(r"\\100.64.0.10\sqlbackup".to_string());
    cfg.storage.smb_username = None;
    assert!(matches!(
        open_configured_storage(&cfg, None).await,
        Err(PipelineError::InvalidStorageConfig(_))
    ));
    cfg.storage.smb_username = Some("sqlbackup".to_string());
    assert!(matches!(
        open_configured_storage(&cfg, None).await,
        Err(PipelineError::InvalidStorageConfig(_))
    ));

    // S3 Object Lock missing bucket / missing credentials branches
    let mut s3_cfg = cfg.clone();
    s3_cfg.storage.smb_unc = None;
    s3_cfg.storage.s3_endpoint = Some("https://s3.eu-central-1.amazonaws.com".to_string());
    s3_cfg.storage.s3_bucket = None;
    assert!(matches!(
        open_configured_storage(&s3_cfg, None).await,
        Err(PipelineError::InvalidStorageConfig(_))
    ));
    s3_cfg.storage.s3_bucket = Some("worm-bucket".to_string());
    s3_cfg.storage.s3_access_key_env = Some("DB2WORM_NONEXISTENT_S3_AK_TEST".to_string());
    assert!(matches!(
        open_configured_storage(&s3_cfg, None).await,
        Err(PipelineError::InvalidStorageConfig(_))
    ));

    // Network pre-flight gate error branches (#70: mismatched storage host IP rejected BEFORE storage connect!)
    let mut ts_cfg = cfg.clone();
    ts_cfg.network_profile = NetworkProfile::TailscaleStrict;
    ts_cfg.tailscale_target_ip = None;
    ts_cfg.storage.smb_unc = None;
    assert!(matches!(
        check_network_gate(&ts_cfg).await,
        Err(PipelineError::PreflightBlocked(_))
    ));
    ts_cfg.tailscale_target_ip = Some("not-an-ip".to_string());
    assert!(matches!(
        check_network_gate(&ts_cfg).await,
        Err(PipelineError::PreflightBlocked(_))
    ));
    // Mismatched `tailscale_target_ip` vs `smb_unc` host IP MUST fail closed (#70)!
    ts_cfg.tailscale_target_ip = Some("100.64.0.10".to_string());
    ts_cfg.storage.smb_unc = Some(r"\\192.168.1.50\sqlbackup".to_string());
    ts_cfg.storage.local_path = None;
    let mismatch_err = check_network_gate(&ts_cfg).await.unwrap_err();
    assert!(
        mismatch_err
            .to_string()
            .contains("does not match configured remote storage host IP")
    );
    // Same check for S3 endpoint host IP (#70)
    ts_cfg.storage.smb_unc = None;
    ts_cfg.storage.s3_endpoint = Some("https://192.168.1.50:9000".to_string());
    assert!(
        check_network_gate(&ts_cfg)
            .await
            .unwrap_err()
            .to_string()
            .contains("does not match configured remote storage host IP")
    );

    // Automated restore test on unknown DB returns RestoreError::NoManifestsFound
    let Ok(sz_cfg) = SevenZipConfig::discover() else {
        if std::env::var_os("CI").is_some() {
            panic!("7-Zip binary must be installed in CI");
        }
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
    let backend = LocalStorageBackend::new(dir.path().join("nas")).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
    assert!(matches!(
        execute_automated_restore_test(&cfg, &backend, &archiver, &catalog, "UnknownDB", None)
            .await,
        Err(PipelineError::Restore(
            db2worm_restore::RestoreError::NoManifestsFound(_)
        ))
    ));
    let producer = MockProducer {
        payload: b"small".to_vec(),
    };
    // Fail-closed encryption gate: unset, empty, or whitespace password MUST fail BEFORE DB backup!
    let mut enc_cfg = cfg.clone();
    enc_cfg.encrypt_archives = true;
    let zero_guard = DiskGuardConfig {
        full_reserve_bytes: 0,
        diff_reserve_bytes: 0,
        log_reserve_bytes: 0,
        staging_multiplier_percent: 100,
    };
    let empty_pw = SecretString::new("");
    let ws_pw = SecretString::new("   \t ");
    for bad_pw in [None, Some(&empty_pw), Some(&ws_pw)] {
        let err = execute_backup_pipeline(
            &enc_cfg,
            &producer,
            &archiver,
            &backend,
            &catalog,
            "OrdersDB",
            BackupKind::Full,
            false,
            1024,
            bad_pw,
            WormProtectionLevel::Standard,
            &zero_guard,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineError::MissingArchivePassword));
    }

    // Deliberately unencrypted config (`encrypt_archives = false`) succeeds with None password.
    let mut plain_cfg = cfg.clone();
    plain_cfg.encrypt_archives = false;
    let plain_outcome = execute_backup_pipeline(
        &plain_cfg,
        &producer,
        &archiver,
        &backend,
        &catalog,
        "PlainDB",
        BackupKind::Full,
        false,
        1024,
        None,
        WormProtectionLevel::Standard,
        &zero_guard,
    )
    .await
    .unwrap();
    assert!(!plain_outcome.manifest.encrypted);

    // Impossibly huge reserve MUST trip DiskGuard BEFORE touching DB!
    let mut guard_cfg = cfg.clone();
    guard_cfg.encrypt_archives = false;
    let impossible_guard = DiskGuardConfig {
        full_reserve_bytes: u64::MAX / 2,
        ..Default::default()
    };
    let err = execute_backup_pipeline(
        &guard_cfg,
        &producer,
        &archiver,
        &backend,
        &catalog,
        "OrdersDB",
        BackupKind::Full,
        false,
        1024,
        None,
        WormProtectionLevel::Standard,
        &impossible_guard,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PipelineError::InsufficientStagingDisk { .. }));

    // Regression test for #17: PostgreSQL-only deployment with failed RestoreTest MUST NOT send ALL CLEAR when Log runs!
    let mut pg_cfg = cfg.clone();
    pg_cfg.network_profile = NetworkProfile::OfflineLan;
    pg_cfg.encrypt_archives = false;
    pg_cfg.storage.local_path = Some(dir.path().join("pg_nas"));
    pg_cfg.storage.smb_unc = None;
    pg_cfg.databases = vec![crate::config::DatabaseTargetConfig {
        name: "shop_pg".to_string(),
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
    }];
    let pg_cat = Mutex::new(CatalogStore::open_in_memory().unwrap());
    // Regression test for #25: Test mode MUST reject manual/scheduled LOG before touching DBs!
    let test_log_blocked = crate::executor::execute_scheduled_action(
        &pg_cfg,
        &pg_cat,
        crate::scheduler::ScheduledAction::Log,
    )
    .await;
    assert!(!test_log_blocked.failed_dbs.is_empty());
    assert!(test_log_blocked.failed_dbs[0].1.contains("Test mode"));

    // Switch to Production mode to verify #17: PostgreSQL-only RestoreTest incident is NOT cleared when Log runs!
    pg_cfg.mode = crate::config::OperatingMode::Production;
    let rt_res = crate::executor::execute_scheduled_action(
        &pg_cfg,
        &pg_cat,
        crate::scheduler::ScheduledAction::RestoreTest,
    )
    .await;
    assert!(!rt_res.failed_dbs.is_empty());
    assert_eq!(rt_res.alert_decision, "send_new_alert");

    let log_res = crate::executor::execute_scheduled_action(
        &pg_cfg,
        &pg_cat,
        crate::scheduler::ScheduledAction::Log,
    )
    .await;
    assert_eq!(log_res.alert_decision, "skipped_inapplicable");
    assert!(!log_res.dead_man_pinged);
    // Active RestoreTest incident MUST STILL be present on disk!
    let persisted =
        db2worm_notify::AlertState::load(&pg_cfg.data_dir.join("daemon_alert_state.json")).unwrap();
    assert!(persisted.scoped.contains_key("RestoreTest"));
}

#[tokio::test]
async fn test_upload_cleans_part_on_write_and_rename_errors_enforces_limit_and_prunes_old_probes() {
    use db2worm_storage::RemoteEntry;

    struct FaultyTestBackend {
        inner: LocalStorageBackend,
        fail_write_after_partial: bool,
        deny_rename: bool,
    }

    #[async_trait]
    impl StorageBackend for FaultyTestBackend {
        async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
            self.inner.ensure_dir(rel_dir).await
        }
        async fn list_dir(&self, rel_dir: &str) -> Result<Vec<RemoteEntry>, StorageError> {
            self.inner.list_dir(rel_dir).await
        }
        async fn write_file_from_local(
            &self,
            local_path: &Path,
            rel_dest: &str,
        ) -> Result<u64, StorageError> {
            if self.fail_write_after_partial {
                let _ = self.inner.write_bytes(rel_dest, b"partial-bytes").await;
                return Err(StorageError::Smb("simulated write drop".to_string()));
            }
            self.inner.write_file_from_local(local_path, rel_dest).await
        }
        async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
            self.inner.write_bytes(rel_dest, data).await
        }
        async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
            self.inner.read_bytes(rel_path).await
        }
        async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
            self.inner.file_size(rel_path).await
        }
        async fn rename_no_replace(
            &self,
            from_rel: &str,
            to_rel: &str,
        ) -> Result<(), StorageError> {
            if self.deny_rename {
                return Err(StorageError::AccessDenied {
                    path: from_rel.to_string(),
                    detail: "WORM auto-lock triggered prematurely".to_string(),
                });
            }
            self.inner.rename_no_replace(from_rel, to_rel).await
        }
        async fn overwrite_existing(
            &self,
            rel_path: &str,
            data: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.overwrite_existing(rel_path, data).await
        }
        async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
            self.inner.delete_file(rel_path).await
        }
    }

    let dir = tempdir().unwrap();
    let mut cfg = DaemonConfig {
        network_profile: NetworkProfile::OfflineLan,
        ..Default::default()
    };
    cfg.storage.local_path = Some(dir.path().join("nas"));
    cfg.storage.smb_unc = None;
    cfg.storage.retention_days = 1;
    cfg.storage.worm_lock_days = 1;

    // 1. Write failure after partial upload MUST delete `.part` leftover!
    let nas1 = dir.path().join("nas1");
    let write_fail_backend = FaultyTestBackend {
        inner: LocalStorageBackend::new(&nas1).unwrap(),
        fail_write_after_partial: true,
        deny_rename: false,
    };
    let err = upload_worm_test_file_to_backend(
        &cfg,
        &write_fail_backend,
        None,
        Some("write-fail"),
        Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PipelineError::Storage(_)));
    assert!(
        write_fail_backend
            .list_dir("DB2WORM/_worm_probes")
            .await
            .unwrap()
            .is_empty(),
        "failed write MUST clean up .part file"
    );

    // 2. Rename AccessDenied MUST delete `.part` AND return clear Auto-Lock guidance!
    let nas2 = dir.path().join("nas2");
    let rename_deny_backend = FaultyTestBackend {
        inner: LocalStorageBackend::new(&nas2).unwrap(),
        fail_write_after_partial: false,
        deny_rename: true,
    };
    let err2 = upload_worm_test_file_to_backend(
        &cfg,
        &rename_deny_backend,
        None,
        Some("rename-deny"),
        Vec::new(),
    )
    .await
    .unwrap_err();
    assert!(
        err2.to_string().contains("Auto-Lock"),
        "expected Auto-Lock diagnostic, got: {err2}"
    );
    assert!(
        rename_deny_backend
            .list_dir("DB2WORM/_worm_probes")
            .await
            .unwrap()
            .is_empty(),
        "failed rename MUST clean up .part file"
    );

    // 3. Oversized custom file (> MAX_TEST_UPLOAD_BYTES) MUST be rejected before upload!
    let huge = dir.path().join("too_big.bin");
    let f = std::fs::File::create(&huge).unwrap();
    f.set_len(MAX_TEST_UPLOAD_BYTES + 1).unwrap();
    drop(f);
    let nas3 = dir.path().join("nas3");
    let ok_backend = LocalStorageBackend::new(&nas3).unwrap();
    let size_err =
        upload_worm_test_file_to_backend(&cfg, &ok_backend, Some(&huge), None, Vec::new())
            .await
            .unwrap_err();
    assert!(size_err.to_string().contains("safety limit"));

    // 4. Successful upload + expired probe pruning
    let report = upload_worm_test_file_to_backend(&cfg, &ok_backend, None, Some("ok"), Vec::new())
        .await
        .unwrap();
    assert!(report.verified_remote_sha256);
    assert_eq!(
        cleanup_expired_worm_probes(&ok_backend, &cfg, Utc::now()).await,
        0
    );
    let future = Utc::now() + chrono::Duration::days(10);
    assert_eq!(
        cleanup_expired_worm_probes(&ok_backend, &cfg, future).await,
        1
    );

    // 5. Live A/B upload speed benchmark streams incompressible `.part` payloads and deletes both cleanly.
    let ab_dir = tempdir().unwrap();
    let mut ab_cfg = DaemonConfig {
        network_profile: NetworkProfile::OfflineLan,
        ..Default::default()
    };
    ab_cfg.storage.local_path = Some(ab_dir.path().to_path_buf());
    ab_cfg.storage.smb_unc = None;
    let ab_report = run_storage_ab_upload_benchmark(&ab_cfg, None, 1)
        .await
        .unwrap();
    assert_eq!(ab_report.backend_kind, "local");
    assert_eq!(ab_report.payload_mib, 1);
    assert_eq!(ab_report.payload_bytes, 1024 * 1024);
    assert!(ab_report.profile_a.cleanup_ok);
    assert!(ab_report.profile_b.cleanup_ok);
    assert_eq!(ab_report.profile_a.bytes_uploaded, 1024 * 1024);
    assert_eq!(ab_report.profile_b.bytes_uploaded, 1024 * 1024);
    let probe_entries: Vec<_> = std::fs::read_dir(ab_dir.path().join("DB2WORM/_worm_probes"))
        .unwrap()
        .collect();
    assert!(
        probe_entries.is_empty(),
        "benchmark .part files must be deleted immediately"
    );
}

#[tokio::test]
async fn multi_db_pending_log_isolation_raw_replay_flat_layout_and_after_hook_safety() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct FailOnceUploadBackend {
        inner: LocalStorageBackend,
        fail_next_write: AtomicBool,
        simulate_locked_parts: AtomicBool,
    }
    #[async_trait]
    impl StorageBackend for FailOnceUploadBackend {
        async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
            self.inner.ensure_dir(rel_dir).await
        }
        async fn list_dir(
            &self,
            rel_dir: &str,
        ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
            self.inner.list_dir(rel_dir).await
        }
        async fn list_part_files(
            &self,
            rel_dir: &str,
        ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
            if self.simulate_locked_parts.load(Ordering::SeqCst) {
                let old_ts = Some(Utc::now() - chrono::Duration::hours(2));
                return Ok((1..=3)
                    .map(|idx| db2worm_storage::RemoteEntry {
                        name: format!("stuck_{idx}.part"),
                        is_dir: false,
                        size_bytes: 4 * db2worm_core::GIB,
                        modified_at_utc: old_ts,
                    })
                    .collect());
            }
            self.inner.list_part_files(rel_dir).await
        }
        async fn write_file_from_local(
            &self,
            local_path: &Path,
            rel_dest: &str,
        ) -> Result<u64, StorageError> {
            if self.fail_next_write.swap(false, Ordering::SeqCst) {
                return Err(StorageError::Smb(
                    "transient NAS drop during LOG".to_string(),
                ));
            }
            self.inner.write_file_from_local(local_path, rel_dest).await
        }
        async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
            self.inner.write_bytes(rel_dest, data).await
        }
        async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
            self.inner.read_bytes(rel_path).await
        }
        async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
            self.inner.file_size(rel_path).await
        }
        async fn rename_no_replace(
            &self,
            from_rel: &str,
            to_rel: &str,
        ) -> Result<(), StorageError> {
            self.inner.rename_no_replace(from_rel, to_rel).await
        }
        async fn overwrite_existing(
            &self,
            rel_path: &str,
            data: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.overwrite_existing(rel_path, data).await
        }
        async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
            if self.simulate_locked_parts.load(Ordering::SeqCst)
                && rel_path.contains("stuck_")
                && rel_path.ends_with(".part")
            {
                return Err(StorageError::AccessDenied {
                    path: rel_path.to_string(),
                    detail: "simulated WORM-locked .part file".to_string(),
                });
            }
            self.inner.delete_file(rel_path).await
        }
    }

    struct AfterHookFailProducer;
    #[async_trait]
    impl BackupProducer for AfterHookFailProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let ext = if backup_kind == BackupKind::Log {
                "trn"
            } else {
                "bak"
            };
            let file_name = format!("{database_name}_{}.{ext}", backup_kind.as_str());
            let path = staging_dir.join(&file_name);
            let payload = b"RAW-MSSQL-PAYLOAD".repeat(16);
            std::fs::write(&path, &payload)?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: path,
                sidecar_files: Vec::new(),
                original_file_name: file_name,
                original_size_bytes: payload.len() as u64,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "200".to_string(),
                    last_lsn: "250".to_string(),
                    checkpoint_lsn: "210".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: "guid-log-raw-1".to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-raw-1".to_string(),
                    is_damaged: false,
                    ..Default::default()
                }),
                source_id: Some(format!("mssql:srv1:1433:-:{database_name}")),
                pg_globals_status: None,
                pg_pitr: None,
            })
        }
        async fn run_after_backup_hook(&self, _database_name: &str) -> Result<(), PipelineError> {
            Err(PipelineError::Producer(
                "simulated after_backup_sql error".to_string(),
            ))
        }
    }

    let dir = tempdir().unwrap();
    let nas_dir = dir.path().join("nas");
    let mut cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        encrypt_archives: false,
        ..Default::default()
    };
    cfg.storage.local_path = Some(nas_dir.clone());
    cfg.storage.smb_unc = None;
    cfg.server.min_free_disk_gb = 0;

    let backend = FailOnceUploadBackend {
        inner: LocalStorageBackend::new(&nas_dir).unwrap(),
        fail_next_write: AtomicBool::new(true),
        simulate_locked_parts: AtomicBool::new(false),
    };
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
    let producer = MockProducer {
        payload: b"RAW-LOG-SEG".repeat(32),
    };
    let guard = DiskGuardConfig {
        full_reserve_bytes: 0,
        diff_reserve_bytes: 0,
        log_reserve_bytes: 0,
        staging_multiplier_percent: 100,
    };
    let shared_op_id = OperationId::new();
    let raw_flat_opts = PipelineExecutionOptions {
        operation_id: Some(shared_op_id),
        archive_format: ArchiveFormat::None,
        subfolder_per_database: false,
        preflight_already_verified: true,
        ..Default::default()
    };

    // 1) DB #1 regular LOG upload fails -> `.trn` & PendingUploadRecord MUST survive (#114, #115)!
    assert!(
        execute_backup_pipeline_with_options(
            &cfg,
            &producer,
            None,
            &backend,
            &catalog,
            "db_one",
            BackupKind::Log,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard,
            &raw_flat_opts,
        )
        .await
        .is_err()
    );
    let pending = list_pending_uploads(&cfg.data_dir, Some("db_one"));
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].archive_format, ArchiveFormat::None);
    assert!(!pending[0].subfolder_per_database);
    assert!(pending[0].local_native_path.is_file());

    // 2) DB #2 runs in the SAME batch with the SAME `op_id` -> MUST NOT delete DB #1's staging dir (#114)!
    let db2_out = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        None,
        &backend,
        &catalog,
        "db_two",
        BackupKind::Full,
        false,
        1024,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &raw_flat_opts,
    )
    .await
    .unwrap();
    assert!(
        db2_out.remote_archive_path.starts_with("DB2WORM/FULL/"),
        "flat layout expected DB2WORM/FULL/..., got {}",
        db2_out.remote_archive_path
    );
    assert!(
        pending[0].local_native_path.is_file(),
        "DB #2 cleanup MUST NEVER delete DB #1's pending .trn (#114)!"
    );

    // 3) Replay DB #1's pending `ArchiveFormat::None` LOG with `archiver = None` -> succeeds
    //    (LOG backups bypass the stuck-`.part` breaker so LSN chains are never broken, #115)!
    let replayed = replay_pending_uploads(
        &cfg,
        None,
        &backend,
        &catalog,
        Some("db_one"),
        None,
        WormProtectionLevel::Configured,
    )
    .await
    .unwrap();
    assert_eq!(replayed, 1);
    assert!(list_pending_uploads(&cfg.data_dir, Some("db_one")).is_empty());

    // 3b) A regular MS SQL FULL committed into `pending_uploads` IS blocked by 3 stuck `.part`
    //     files on default replay, and succeeds when `override_stuck_part_breaker = true`!
    backend.fail_next_write.store(true, Ordering::SeqCst);
    let full_fail_err = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        None,
        &backend,
        &catalog,
        "db_full_breaker",
        BackupKind::Full,
        false,
        1024,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &raw_flat_opts,
    )
    .await
    .unwrap_err();
    assert!(matches!(full_fail_err, PipelineError::Storage(_)));
    assert_eq!(
        list_pending_uploads(&cfg.data_dir, Some("db_full_breaker")).len(),
        1
    );
    backend.simulate_locked_parts.store(true, Ordering::SeqCst);
    let breaker_err = replay_pending_uploads(
        &cfg,
        None,
        &backend,
        &catalog,
        Some("db_full_breaker"),
        None,
        WormProtectionLevel::Configured,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        breaker_err,
        PipelineError::Storage(db2worm_storage::StorageError::CircuitBreakerTripped { .. })
    ));
    // 3c) While the pending FULL is blocked by 3 stuck `.part` files, a scheduled LOG backup
    //     for the SAME database MUST still succeed (never starving SQL Server `.ldf` truncation!),
    //     and setting `cfg.storage.override_stuck_part_breaker = true` unblocks the pending FULL!
    let log_not_starved_opts = PipelineExecutionOptions {
        preflight_already_verified: false,
        ..raw_flat_opts.clone()
    };
    let log_out = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        None,
        &backend,
        &catalog,
        "db_full_breaker",
        BackupKind::Log,
        false,
        1024,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &log_not_starved_opts,
    )
    .await
    .unwrap();
    assert_eq!(log_out.manifest.backup_kind, BackupKind::Log);
    // Pending FULL record is still preserved for recovery once override is toggled!
    assert_eq!(
        list_pending_uploads(&cfg.data_dir, Some("db_full_breaker")).len(),
        1
    );
    let mut cfg_override = cfg.clone();
    cfg_override.storage.override_stuck_part_breaker = true;
    let full_replayed = replay_pending_uploads(
        &cfg_override,
        None,
        &backend,
        &catalog,
        Some("db_full_breaker"),
        None,
        WormProtectionLevel::Configured,
    )
    .await
    .unwrap();
    backend.simulate_locked_parts.store(false, Ordering::SeqCst);
    assert_eq!(full_replayed, 1);
    assert!(list_pending_uploads(&cfg.data_dir, Some("db_full_breaker")).is_empty());

    // 4) Automated restore test on flat `ArchiveFormat::None` backup works with `archiver = None` (#115)!
    let rt = execute_automated_restore_test_with_timelines(
        &cfg, &backend, None, &catalog, "db_two", None, None, None, None,
    )
    .await
    .unwrap();
    assert_eq!(rt.files_restored, 1);

    // 4b) Local work-directory space check aborts BEFORE downloading when insufficient!
    let mut tight_cfg = cfg.clone();
    tight_cfg.server.min_free_disk_gb = 10_000_000; // 10 PB
    let disk_err = execute_automated_restore_test_with_timelines(
        &tight_cfg, &backend, None, &catalog, "db_two", None, None, None, None,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        disk_err,
        PipelineError::InsufficientStagingDisk { .. }
    ));

    // 5) Failing `after_backup_sql` hook runs AFTER WORM upload & cataloging (never deletes .trn, #114)!
    let hook_outcome = execute_backup_pipeline_with_options(
        &cfg,
        &AfterHookFailProducer,
        None,
        &backend,
        &catalog,
        "db_hook",
        BackupKind::Log,
        false,
        1024,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &raw_flat_opts,
    )
    .await
    .unwrap();
    assert!(
        hook_outcome
            .after_backup_sql_error
            .is_some_and(|e| e.contains("after_backup_sql"))
    );
    // Backup was ALREADY safely published to WORM & recorded in catalog before hook ran!
    assert!(
        !catalog
            .lock()
            .unwrap()
            .list_backups(Some("db_hook"), 5)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn post_backup_log_failure_preserves_trn_and_pre_commit_failure_cleans_staging() {
    struct PostCommitFailProducer {
        commit_before_fail: bool,
    }

    #[async_trait]
    impl BackupProducer for PostCommitFailProducer {
        async fn produce_backup(
            &self,
            _database_name: &str,
            _backup_kind: BackupKind,
            _copy_only: bool,
            _staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            Err(PipelineError::Producer(
                "unused direct produce_backup".to_string(),
            ))
        }

        async fn produce_backup_with_commit_hook(
            &self,
            database_name: &str,
            _backup_kind: BackupKind,
            _copy_only: bool,
            staging_dir: &Path,
            on_irreplaceable_log_committed: &(dyn Fn(PathBuf) + Send + Sync),
        ) -> Result<ProducedBackup, PipelineError> {
            let trn_path = staging_dir.join(format!("{database_name}_log.trn"));
            std::fs::write(&trn_path, b"TRUNCATED-LOG-PAYLOAD")?;
            if self.commit_before_fail {
                on_irreplaceable_log_committed(trn_path);
                Err(PipelineError::Producer(
                    "simulated RESTORE VERIFYONLY / header failure".to_string(),
                ))
            } else {
                Err(PipelineError::Producer(
                    "simulated pre-commit BACKUP LOG failure".to_string(),
                ))
            }
        }
    }

    let dir = tempdir().unwrap();
    let storage_root = dir.path().join("storage");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&storage_root).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        encrypt_archives: false,
        ..Default::default()
    };
    cfg.storage.local_path = Some(storage_root);
    let backend = LocalStorageBackend::new(cfg.storage.local_path.as_ref().unwrap()).unwrap();
    let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
    let opts = PipelineExecutionOptions {
        archive_format: ArchiveFormat::None,
        ..Default::default()
    };
    let guard = DiskGuardConfig {
        full_reserve_bytes: 0,
        diff_reserve_bytes: 0,
        log_reserve_bytes: 0,
        ..Default::default()
    };

    // 1) Post-commit failure MUST preserve the .trn, write marker file, and record audit event (#13).
    let err = execute_backup_pipeline_with_options(
        &cfg,
        &PostCommitFailProducer {
            commit_before_fail: true,
        },
        None,
        &backend,
        &catalog,
        "erp_log_post_fail",
        BackupKind::Log,
        false,
        1024,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &opts,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("VERIFYONLY"));

    let staging_entries: Vec<PathBuf> = std::fs::read_dir(data_dir.join("staging"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        staging_entries.len(),
        1,
        "committed .trn staging dir must survive post-BACKUP LOG failure"
    );
    assert!(
        staging_entries[0]
            .join("erp_log_post_fail_log.trn")
            .is_file()
    );
    assert!(
        staging_entries[0]
            .join("ATTENTION_REQUIRED_LOG_COMMITTED.txt")
            .is_file()
    );
    let events = catalog.lock().unwrap().list_audit_events(None, 10).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.action == "backup.log_preserved_after_post_backup_failure")
    );

    // 2) Pre-commit failure (hook never fired) MUST still clean up staging dir.
    let pre_err = execute_backup_pipeline_with_options(
        &cfg,
        &PostCommitFailProducer {
            commit_before_fail: false,
        },
        None,
        &backend,
        &catalog,
        "erp_log_pre_fail",
        BackupKind::Log,
        false,
        1024,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &opts,
    )
    .await
    .unwrap_err();
    assert!(pre_err.to_string().contains("pre-commit"));
    let remaining: Vec<PathBuf> = std::fs::read_dir(data_dir.join("staging"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(remaining.len(), 1);
    assert!(remaining[0].ends_with(staging_entries[0].file_name().unwrap()));

    // 3) Guard dropped with committed=true (e.g. panic or future cancellation) keeps dir intact.
    let cancel_dir = data_dir.join("cancel_staging_test");
    std::fs::create_dir_all(&cancel_dir).unwrap();
    let trn = cancel_dir.join("cancel.trn");
    std::fs::write(&trn, b"KEEP").unwrap();
    {
        let guard = ConditionalStagingGuard::new(cancel_dir.clone());
        guard.committed_flag().store(true, Ordering::Release);
    }
    assert!(trn.is_file());
}

#[tokio::test]
async fn pending_log_finalizes_cleanly_when_local_files_removed_after_remote_publish() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let nas_dir = dir.path().join("nas");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&nas_dir).unwrap();

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        encrypt_archives: false,
        ..Default::default()
    };
    cfg.storage.local_path = Some(nas_dir.clone());
    cfg.storage.subdir = "DB2WORM".to_string();

    let backend = LocalStorageBackend::new(&nas_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

    let backup_id = BackupId::new();
    let created = Utc::now();
    let base = BackupManifest::build_base_name("erp_crash", BackupKind::Log, created, backup_id);
    let archive_name = format!("{base}.trn");
    let tmp_local = dir.path().join(&archive_name);
    std::fs::write(&tmp_local, b"committed-log-bytes").unwrap();
    let (sha, sz) = sha256_file(&tmp_local).unwrap();
    let manifest = BackupManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        backup_id,
        engine: DatabaseEngine::MsSql,
        database_name: "erp_crash".to_string(),
        backup_kind: BackupKind::Log,
        is_copy_only: false,
        created_at_utc: created,
        created_at_epoch: created.timestamp(),
        archive_file_name: archive_name.clone(),
        archive_size_bytes: sz,
        archive_sha256: sha,
        original_file_name: "erp_crash.trn".to_string(),
        original_size_bytes: sz,
        encrypted: false,
        header_encrypted: false,
        compression_level: 0,
        server_free_bytes: 100 * 1024 * 1024,
        worm_level_at_upload: WormProtectionLevel::Configured,
        mssql_lsn: None,
        tool_version: "1.0.0".to_string(),
        source_id: Some("mssql:srv:1433:-:erp_crash".to_string()),
        pg_globals_status: None,
        archive_codec: None,
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: None,
        pg_pitr: None,
    };
    let upload_opts = UploadOptions {
        subfolder_per_database: true,
        ..Default::default()
    };
    let _ = upload_backup_atomic_with_progress(
        &backend,
        "DB2WORM",
        &tmp_local,
        &manifest,
        &upload_opts,
        None,
    )
    .await
    .unwrap();

    // Simulate crash between staging removal and pending `.json` removal (#24).
    let missing_staging = data_dir.join("staging").join("gone");
    let rec = PendingUploadRecord {
        backup_id,
        database_name: "erp_crash".to_string(),
        engine: DatabaseEngine::MsSql,
        backup_kind: BackupKind::Log,
        is_copy_only: false,
        staging_dir: missing_staging.clone(),
        local_native_path: missing_staging.join("erp_crash.trn"),
        original_file_name: "erp_crash.trn".to_string(),
        original_size_bytes: sz,
        sidecar_files: Vec::new(),
        mssql_lsn: None,
        source_id: Some("mssql:srv:1433:-:erp_crash".to_string()),
        pg_globals_status: None,
        pg_pitr: None,
        archive_format: ArchiveFormat::None,
        subfolder_per_database: true,
        local_archive_path: None,
        local_recovery_sidecar_path: None,
        lzlab_profile: LzLabProfile::Compact,
        lzlab_codec: LzLabCodec::Zstd,
        lzlab_zstd_level: LZLAB_DEFAULT_ZSTD_LEVEL,
        lzlab_threads: None,
        recovery_parity_k: None,
        manifest: Some(manifest),
        local_copy: None,
        server_free_bytes: 100 * 1024 * 1024,
        created_at_utc: created,
    };
    save_pending_record(&data_dir, &rec).unwrap();
    assert!(pending_record_path(&data_dir, backup_id).is_file());

    let replayed = replay_pending_uploads_for_source(
        &cfg,
        None,
        &backend,
        &catalog,
        Some("erp_crash"),
        Some("mssql:srv:1433:-:erp_crash"),
        None,
        WormProtectionLevel::Configured,
    )
    .await
    .unwrap();
    assert_eq!(replayed, 1);
    assert!(!pending_record_path(&data_dir, backup_id).exists());
    assert_eq!(
        catalog
            .lock()
            .unwrap()
            .list_backups(Some("erp_crash"), 10)
            .unwrap()
            .len(),
        1
    );

    // Corrupt pending LOG journal MUST fail closed instead of silently skipping (#53).
    let pending_dir = pending_uploads_dir(&data_dir);
    std::fs::create_dir_all(&pending_dir).unwrap();
    std::fs::write(pending_dir.join("corrupt.json"), b"{not-valid-json").unwrap();
    let err = replay_pending_uploads_for_source(
        &cfg,
        None,
        &backend,
        &catalog,
        Some("erp_crash"),
        Some("mssql:srv:1433:-:erp_crash"),
        None,
        WormProtectionLevel::Configured,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PipelineError::Producer(_)));

    // A damaged journal that still names its database only blocks that one.
    std::fs::write(
        pending_dir.join("corrupt.json"),
        b"{\n  \"backup_id\": \"x\",\n  \"database_name\": \"Erp_Crash\",\n  \"eng",
    )
    .unwrap();
    assert!(list_pending_uploads_checked(&data_dir, Some("erp_crash"), None).is_err());
    assert!(list_pending_uploads_checked(&data_dir, None, None).is_err());
    assert!(
        list_pending_uploads_checked(&data_dir, Some("other_db"), None)
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn cleanup_stale_staging_dirs_cleans_orphaned_full_diff_and_preserves_logs() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let staging = data_dir.join("staging");
    let custom_staging = dir.path().join("custom_staging");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::create_dir_all(&custom_staging).unwrap();

    let mk_name = |db: &str| format!("{}_{db}_{}", OperationId::new(), BackupId::new());

    // 1. Orphaned COPY_ONLY FULL with `.db2worm_staging.json` -> MUST be cleaned
    let copy_only_full_dir = staging.join(mk_name("eazy"));
    std::fs::create_dir_all(&copy_only_full_dir).unwrap();
    std::fs::write(copy_only_full_dir.join("eazy_FULL.bak"), b"full-bak").unwrap();
    std::fs::write(
        copy_only_full_dir.join(".db2worm_tmp_123.7z"),
        b"partial-7z",
    )
    .unwrap();
    std::fs::write(
        copy_only_full_dir.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Full,
            copy_only: true,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();

    // 1b. Orphaned regular (non-copy-only) MS SQL FULL with `.bak` -> MUST be preserved!
    let regular_mssql_full_dir = staging.join(mk_name("prod_full"));
    std::fs::create_dir_all(&regular_mssql_full_dir).unwrap();
    std::fs::write(regular_mssql_full_dir.join("prod_full_FULL.bak"), b"base").unwrap();
    std::fs::write(
        regular_mssql_full_dir.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Full,
            copy_only: false,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();

    // 1c. Orphaned PostgreSQL regular FULL (`.dump` + no `.bak`) -> MUST be cleaned
    let pg_full_dir = staging.join(mk_name("pgshop"));
    std::fs::create_dir_all(&pg_full_dir).unwrap();
    std::fs::write(pg_full_dir.join("pgshop_FULL.dump"), b"PGDMP").unwrap();
    std::fs::write(
        pg_full_dir.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Full,
            copy_only: false,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();

    // 2. Orphaned DIFF with marker -> MUST be cleaned
    let diff_dir = staging.join(mk_name("erp"));
    std::fs::create_dir_all(&diff_dir).unwrap();
    std::fs::write(diff_dir.join("erp_DIFF.bak"), b"diff-bak").unwrap();
    std::fs::write(
        diff_dir.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Diff,
            copy_only: false,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();

    // 2b. DIFF-marked dir that was upgraded mid-flight to a regular MS SQL FULL -> MUST be preserved!
    let upgraded_diff_to_full = staging.join(mk_name("upgraded"));
    std::fs::create_dir_all(&upgraded_diff_to_full).unwrap();
    std::fs::write(upgraded_diff_to_full.join("upgraded_FULL.bak"), b"full-bak").unwrap();
    std::fs::write(
        upgraded_diff_to_full.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Diff,
            copy_only: false,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();

    // 3. Legacy pre-rc.16 orphaned FULL `.bak` without marker -> MUST be preserved (unknown copy_only)!
    let legacy_full = staging.join(mk_name("legacy"));
    std::fs::create_dir_all(&legacy_full).unwrap();
    std::fs::write(legacy_full.join("legacy_FULL.bak"), b"bak").unwrap();
    std::fs::write(legacy_full.join(".db2worm_tmp_abc.7z"), b"tmp").unwrap();

    // 3b. Legacy pre-rc.16 orphaned DIFF `.bak` without marker -> MUST be cleaned
    let legacy_diff = staging.join(mk_name("legacydiff"));
    std::fs::create_dir_all(&legacy_diff).unwrap();
    std::fs::write(legacy_diff.join("legacydiff_DIFF.bak"), b"diff").unwrap();

    // 4. Regular LOG run that ended before SQL Server wrote a file -> cleaned, nothing to lose
    let regular_log = staging.join(mk_name("logdb"));
    std::fs::create_dir_all(&regular_log).unwrap();
    std::fs::write(
        regular_log.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Log,
            copy_only: false,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();

    // 5. Any directory with `.trn` file (even if marked Full!) -> MUST be preserved!
    let trn_dir = staging.join(mk_name("trndb"));
    std::fs::create_dir_all(&trn_dir).unwrap();
    std::fs::write(trn_dir.join("trndb_LOG.trn"), b"irreplaceable-log").unwrap();
    std::fs::write(
        trn_dir.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Full,
            copy_only: true,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();

    // 6. Directory with ATTENTION_REQUIRED_LOG_COMMITTED.txt -> MUST be preserved!
    let attention_dir = staging.join(mk_name("attndb"));
    std::fs::create_dir_all(&attention_dir).unwrap();
    std::fs::write(
        attention_dir.join("ATTENTION_REQUIRED_LOG_COMMITTED.txt"),
        b"keep",
    )
    .unwrap();

    // 7. Directory referenced by pending_uploads journal -> MUST be preserved!
    let pending_dir = staging.join(mk_name("penddb"));
    std::fs::create_dir_all(&pending_dir).unwrap();
    std::fs::write(pending_dir.join("penddb_FULL.bak"), b"pending").unwrap();
    let pend_bid = BackupId::new();
    save_pending_record(
        &data_dir,
        &PendingUploadRecord {
            backup_id: pend_bid,
            database_name: "penddb".to_string(),
            engine: DatabaseEngine::MsSql,
            backup_kind: BackupKind::Log,
            is_copy_only: false,
            staging_dir: pending_dir.clone(),
            local_native_path: pending_dir.join("penddb_FULL.bak"),
            original_file_name: "penddb_FULL.bak".to_string(),
            original_size_bytes: 7,
            sidecar_files: Vec::new(),
            mssql_lsn: None,
            source_id: None,
            pg_globals_status: None,
            pg_pitr: None,
            archive_format: ArchiveFormat::None,
            subfolder_per_database: true,
            local_archive_path: None,
            local_recovery_sidecar_path: None,
            lzlab_profile: LzLabProfile::Compact,
            lzlab_codec: LzLabCodec::Zstd,
            lzlab_zstd_level: LZLAB_DEFAULT_ZSTD_LEVEL,
            lzlab_threads: None,
            recovery_parity_k: None,
            manifest: None,
            local_copy: None,
            server_free_bytes: 1024,
            created_at_utc: Utc::now(),
        },
    )
    .unwrap();

    // 8. Custom staging dir: DB2WORM orphaned COPY_ONLY FULL cleaned, unrelated user folder preserved!
    let custom_orphan = custom_staging.join(mk_name("custdb"));
    std::fs::create_dir_all(&custom_orphan).unwrap();
    std::fs::write(custom_orphan.join("custdb_FULL.bak"), b"bak").unwrap();
    std::fs::write(
        custom_orphan.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Full,
            copy_only: true,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();
    let user_folder = custom_staging.join("my_manual_exports");
    std::fs::create_dir_all(&user_folder).unwrap();
    std::fs::write(user_folder.join("notes.txt"), b"do not touch").unwrap();

    let removed = cleanup_stale_staging_dirs(&data_dir, std::slice::from_ref(&custom_staging));
    assert_eq!(
        removed, 6,
        "expected COPY_ONLY FULL, PG FULL, DIFF, legacy DIFF, empty LOG, and custom COPY_ONLY FULL cleaned"
    );
    assert!(!copy_only_full_dir.exists());
    assert!(!pg_full_dir.exists());
    assert!(!diff_dir.exists());
    assert!(!legacy_diff.exists());
    assert!(!custom_orphan.exists());
    assert!(regular_mssql_full_dir.exists());
    assert!(upgraded_diff_to_full.exists());
    assert!(legacy_full.exists());
    assert!(!regular_log.exists());
    assert!(trn_dir.exists());
    assert!(attention_dir.exists());
    assert!(pending_dir.exists());
    assert!(user_folder.exists());

    // 9. Fail-closed on corrupt pending_uploads journal: even an orphaned COPY_ONLY FULL is NOT deleted!
    let full_dir_2 = staging.join(mk_name("eazy2"));
    std::fs::create_dir_all(&full_dir_2).unwrap();
    std::fs::write(full_dir_2.join("eazy2_FULL.bak"), b"bak").unwrap();
    std::fs::write(
        full_dir_2.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Full,
            copy_only: true,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: None,
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        pending_uploads_dir(&data_dir).join("broken.json"),
        b"{corrupt",
    )
    .unwrap();
    assert_eq!(cleanup_stale_staging_dirs(&data_dir, &[]), 0);
    assert!(full_dir_2.exists());
}

#[tokio::test]
async fn pipeline_pre_compression_disk_guard_aborts_and_cleans_full_staging() {
    let Ok(mut sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
        return;
    };
    sz_cfg.compression_level = 1;
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();

    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let worm_dir = dir.path().join("worm");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&worm_dir).unwrap();

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        encrypt_archives: false,
        ..Default::default()
    };
    cfg.network_profile = NetworkProfile::OfflineLan;
    cfg.storage.local_path = Some(worm_dir.clone());
    let backend = LocalStorageBackend::new(&worm_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

    struct HugeReportedProducer;
    #[async_trait]
    impl BackupProducer for HugeReportedProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let file_name = format!("{database_name}_FULL.bak");
            let path = staging_dir.join(&file_name);
            std::fs::write(&path, b"tiny-test-payload")?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: path,
                sidecar_files: Vec::new(),
                original_file_name: file_name,
                // Simulated gigantic `.bak` (1 PB) so Layer 2 pre-compression DiskGuard trips deterministically.
                original_size_bytes: 1_000_000_000_000_000,
                mssql_lsn: None,
                source_id: None,
                pg_globals_status: None,
                pg_pitr: None,
            })
        }
    }

    let zero_pre_guard = DiskGuardConfig {
        full_reserve_bytes: 0,
        diff_reserve_bytes: 0,
        log_reserve_bytes: 0,
        staging_multiplier_percent: 150,
    };
    let err = execute_backup_pipeline_with_options(
        &cfg,
        &HugeReportedProducer,
        Some(&archiver),
        &backend,
        &catalog,
        "GiantDB",
        BackupKind::Full,
        true,
        0, // pre-backup passes with 0; Layer 2 pre-compression MUST trip on actual `.bak` size!
        None,
        WormProtectionLevel::Configured,
        &zero_pre_guard,
        &PipelineExecutionOptions {
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PipelineError::InsufficientStagingDisk { .. }));

    // Staging dir MUST have been automatically removed by ConditionalStagingGuard for COPY_ONLY!
    let staging_root = data_dir.join("staging");
    let remaining: usize = std::fs::read_dir(&staging_root)
        .map(|rd| rd.count())
        .unwrap_or(0);
    assert_eq!(
        remaining, 0,
        "COPY_ONLY FULL staging dir must be auto-cleaned after Layer 2 DiskGuard abort"
    );
    assert!(list_pending_uploads(&data_dir, Some("GiantDB")).is_empty());

    // Part 2: Regular (non-copy-only) MS SQL FULL has already updated SQL Server's
    // differential base upon commit — Layer 2 DiskGuard abort MUST preserve the `.bak` and
    // journal it in `pending_uploads` so it publishes automatically once disk space recovers!
    let regular_err = execute_backup_pipeline_with_options(
        &cfg,
        &HugeReportedProducer,
        Some(&archiver),
        &backend,
        &catalog,
        "RegularBaseDB",
        BackupKind::Full,
        false,
        0,
        None,
        WormProtectionLevel::Configured,
        &zero_pre_guard,
        &PipelineExecutionOptions {
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        regular_err,
        PipelineError::InsufficientStagingDisk { .. }
    ));
    let pending = list_pending_uploads(&data_dir, Some("RegularBaseDB"));
    assert_eq!(
        pending.len(),
        1,
        "Committed regular MS SQL FULL must be journaled in pending_uploads on DiskGuard abort"
    );
    assert_eq!(pending[0].backup_kind, BackupKind::Full);
    assert!(!pending[0].is_copy_only);
    assert!(
        pending[0].local_native_path.is_file(),
        "Committed regular MS SQL FULL .bak must be preserved on disk"
    );

    // Replaying while disk space is STILL insufficient fails cleanly and preserves the `.bak`!
    let tight_replay_guard = DiskGuardConfig {
        full_reserve_bytes: 1_000_000_000_000_000,
        diff_reserve_bytes: 1_000_000_000_000_000,
        log_reserve_bytes: 0,
        staging_multiplier_percent: 150,
    };
    let replay_blocked = replay_pending_uploads_with_disk_guard(
        &cfg,
        Some(&archiver),
        &backend,
        &catalog,
        Some("RegularBaseDB"),
        None,
        None,
        WormProtectionLevel::Configured,
        Some(&tight_replay_guard),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        replay_blocked,
        PipelineError::InsufficientStagingDisk { .. }
    ));
    assert!(pending[0].local_native_path.is_file());
    assert_eq!(
        list_pending_uploads(&data_dir, Some("RegularBaseDB")).len(),
        1
    );

    // Once disk space recovers, replay compresses & uploads the preserved regular FULL to WORM,
    // records it in the catalog, removes the pending journal, and cleans up staging!
    let replayed = replay_pending_uploads_with_disk_guard(
        &cfg,
        Some(&archiver),
        &backend,
        &catalog,
        Some("RegularBaseDB"),
        None,
        None,
        WormProtectionLevel::Configured,
        Some(&zero_pre_guard),
    )
    .await
    .unwrap();
    assert_eq!(replayed, 1);
    assert!(list_pending_uploads(&data_dir, Some("RegularBaseDB")).is_empty());
    assert!(!pending[0].staging_dir.exists());
    assert_eq!(
        catalog
            .lock()
            .unwrap()
            .list_backups(Some("RegularBaseDB"), 10)
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn early_native_cleanup_deletes_bak_before_worm_upload_and_preserves_pending_replay() {
    let Ok(sz_cfg) = db2worm_archiver::SevenZipConfig::discover() else {
        return;
    };
    let archiver = SevenZipArchiver::new(sz_cfg).unwrap();
    let dir = tempdir().unwrap();
    let worm_dir = dir.path().join("worm");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&worm_dir).unwrap();
    std::fs::create_dir_all(&data_dir).unwrap();
    let inner_backend = LocalStorageBackend::new(&worm_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        encrypt_archives: true,
        ..Default::default()
    };
    cfg.storage.local_path = Some(worm_dir.clone());
    let pw = SecretString::new("EarlyCleanupPass!2026");

    struct SidecarProducer {
        recorded_native: Arc<Mutex<Option<PathBuf>>>,
        recorded_sidecar: Arc<Mutex<Option<PathBuf>>>,
    }

    #[async_trait]
    impl BackupProducer for SidecarProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let native = staging_dir.join(format!("{database_name}_FULL.bak"));
            let sidecar = staging_dir.join(format!("{database_name}_extra.txt"));
            std::fs::write(&native, b"RAW-120GB-SIMULATED-BACKUP-DATA").unwrap();
            std::fs::write(&sidecar, b"SIDECAR-METADATA").unwrap();
            *self.recorded_native.lock().unwrap() = Some(native.clone());
            *self.recorded_sidecar.lock().unwrap() = Some(sidecar.clone());
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: native,
                sidecar_files: vec![sidecar],
                original_file_name: format!("{database_name}_FULL.bak"),
                original_size_bytes: b"RAW-120GB-SIMULATED-BACKUP-DATA".len() as u64,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "200".to_string(),
                    checkpoint_lsn: "150".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: "guid-early-clean".to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "fork-early-clean".to_string(),
                    is_damaged: false,
                    ..Default::default()
                }),
                source_id: None,
                pg_globals_status: None,
                pg_pitr: None,
            })
        }
    }

    struct UploadCheckBackend<'a> {
        inner: &'a LocalStorageBackend,
        expected_deleted_native: Arc<Mutex<Option<PathBuf>>>,
        expected_deleted_sidecar: Arc<Mutex<Option<PathBuf>>>,
        native_was_deleted_before_upload: Arc<AtomicBool>,
        fail_write: Arc<AtomicBool>,
    }

    #[async_trait]
    impl StorageBackend for UploadCheckBackend<'_> {
        async fn ensure_dir(&self, rel_dir: &str) -> Result<(), StorageError> {
            self.inner.ensure_dir(rel_dir).await
        }
        async fn list_dir(
            &self,
            rel_dir: &str,
        ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
            self.inner.list_dir(rel_dir).await
        }
        async fn write_file_from_local(
            &self,
            local_path: &Path,
            rel_dest: &str,
        ) -> Result<u64, StorageError> {
            let native_gone = self
                .expected_deleted_native
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|p| !p.exists());
            let sidecar_gone = self
                .expected_deleted_sidecar
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|p| !p.exists());
            if native_gone && sidecar_gone {
                self.native_was_deleted_before_upload
                    .store(true, Ordering::Release);
            }
            if self.fail_write.load(Ordering::Acquire) {
                return Err(StorageError::Io(std::io::Error::other(
                    "simulated NAS outage during upload",
                )));
            }
            self.inner.write_file_from_local(local_path, rel_dest).await
        }
        async fn write_bytes(&self, rel_dest: &str, data: &[u8]) -> Result<(), StorageError> {
            self.inner.write_bytes(rel_dest, data).await
        }
        async fn read_bytes(&self, rel_path: &str) -> Result<Vec<u8>, StorageError> {
            self.inner.read_bytes(rel_path).await
        }
        async fn file_size(&self, rel_path: &str) -> Result<Option<u64>, StorageError> {
            self.inner.file_size(rel_path).await
        }
        async fn rename_no_replace(
            &self,
            from_rel: &str,
            to_rel: &str,
        ) -> Result<(), StorageError> {
            self.inner.rename_no_replace(from_rel, to_rel).await
        }
        async fn overwrite_existing(
            &self,
            rel_path: &str,
            data: &[u8],
        ) -> Result<(), StorageError> {
            self.inner.overwrite_existing(rel_path, data).await
        }
        async fn delete_file(&self, rel_path: &str) -> Result<(), StorageError> {
            self.inner.delete_file(rel_path).await
        }
    }

    let rec_native = Arc::new(Mutex::new(None));
    let rec_sidecar = Arc::new(Mutex::new(None));
    let producer = SidecarProducer {
        recorded_native: Arc::clone(&rec_native),
        recorded_sidecar: Arc::clone(&rec_sidecar),
    };
    let native_deleted_before_upload = Arc::new(AtomicBool::new(false));
    let fail_write = Arc::new(AtomicBool::new(false));
    let check_backend = UploadCheckBackend {
        inner: &inner_backend,
        expected_deleted_native: Arc::clone(&rec_native),
        expected_deleted_sidecar: Arc::clone(&rec_sidecar),
        native_was_deleted_before_upload: Arc::clone(&native_deleted_before_upload),
        fail_write: Arc::clone(&fail_write),
    };
    let guard = DiskGuardConfig::with_min_free_gb(0, 150);

    // 1) Normal encrypted 7-Zip run: raw `.bak` + sidecar MUST be deleted BEFORE upload begins!
    let out = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        Some(&archiver),
        &check_backend,
        &catalog,
        "EarlyCleanDB",
        BackupKind::Full,
        true,
        1024,
        Some(&pw),
        WormProtectionLevel::Configured,
        &guard,
        &PipelineExecutionOptions {
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(out.staging_cleaned);
    assert!(
        native_deleted_before_upload.load(Ordering::Acquire),
        "raw .bak and sidecar must be deleted immediately after verified 7-Zip BEFORE upload starts"
    );

    // 2) Protected regular MS SQL FULL whose upload fails: `.bak` is ALREADY freed before
    //    upload, `.7z` + pending_uploads survive, and replay publishes `.7z` cleanly!
    native_deleted_before_upload.store(false, Ordering::Release);
    fail_write.store(true, Ordering::Release);
    let err = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        Some(&archiver),
        &check_backend,
        &catalog,
        "ProtectedEarlyDB",
        BackupKind::Full,
        false,
        1024,
        Some(&pw),
        WormProtectionLevel::Configured,
        &guard,
        &PipelineExecutionOptions {
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PipelineError::Storage(_)));
    assert!(native_deleted_before_upload.load(Ordering::Acquire));

    let pending = list_pending_uploads(&data_dir, Some("ProtectedEarlyDB"));
    assert_eq!(pending.len(), 1);
    assert!(
        !pending[0].local_native_path.exists(),
        "raw .bak should already be freed after verified encrypted 7z + journal save"
    );
    assert!(
        pending[0]
            .local_archive_path
            .as_ref()
            .is_some_and(|p| p.is_file()),
        "verified encrypted .7z must survive in staging until WORM upload succeeds"
    );

    // Once NAS recovers, replay publishes the cached `.7z` cleanly without needing `.bak`!
    fail_write.store(false, Ordering::Release);
    let replayed = replay_pending_uploads_with_disk_guard(
        &cfg,
        Some(&archiver),
        &inner_backend,
        &catalog,
        Some("ProtectedEarlyDB"),
        None,
        Some(&pw),
        WormProtectionLevel::Configured,
        Some(&guard),
    )
    .await
    .unwrap();
    assert_eq!(replayed, 1);
    assert!(list_pending_uploads(&data_dir, Some("ProtectedEarlyDB")).is_empty());
    assert!(!pending[0].staging_dir.exists());

    // 3) Orphaned PostgreSQL FULL staging dir with only `.7z` left (raw `.dump` already freed)
    //    IS safely cleaned by startup orphan cleanup thanks to `engine = PostgreSql` marker!
    let pg_orphan = data_dir.join("staging").join(format!(
        "{}_PgEarly_{}",
        OperationId::new(),
        BackupId::new()
    ));
    std::fs::create_dir_all(&pg_orphan).unwrap();
    std::fs::write(
        pg_orphan.join(STAGING_MARKER_FILE),
        serde_json::to_string(&StagingMarker {
            backup_kind: BackupKind::Full,
            copy_only: false,
            operation_id: OperationId::new(),
            created_at_utc: Utc::now(),
            engine: Some(DatabaseEngine::PostgreSql),
            owner: None,
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::write(pg_orphan.join("PgEarly_FULL_1.7z"), b"orphaned-pg-7z").unwrap();
    assert_eq!(cleanup_stale_staging_dirs(&data_dir, &[]), 1);
    assert!(!pg_orphan.exists());

    // 4) Encryption upgrade after early native cleanup: unencrypted regular MS SQL FULL fails
    //    upload (`.bak` + sidecar already freed, plaintext `.7z` cached), then operator enables
    //    `encrypt_archives = true` -> replay reconstructs `.bak` + sidecar from plaintext `.7z`,
    //    recompresses AES-256 encrypted, frees `.bak` again, and uploads encrypted to WORM!
    let mut plain_cfg = cfg.clone();
    plain_cfg.encrypt_archives = false;
    native_deleted_before_upload.store(false, Ordering::Release);
    fail_write.store(true, Ordering::Release);
    let err_plain = execute_backup_pipeline_with_options(
        &plain_cfg,
        &producer,
        Some(&archiver),
        &check_backend,
        &catalog,
        "UpgradeEncryptDB",
        BackupKind::Full,
        false,
        1024,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &PipelineExecutionOptions {
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err_plain, PipelineError::Storage(_)));
    assert!(native_deleted_before_upload.load(Ordering::Acquire));

    let pending_plain = list_pending_uploads(&data_dir, Some("UpgradeEncryptDB"));
    assert_eq!(pending_plain.len(), 1);
    assert!(!pending_plain[0].local_native_path.exists());
    assert!(
        pending_plain[0]
            .manifest
            .as_ref()
            .is_some_and(|m| !m.encrypted)
    );

    // Now operator turns on encryption and NAS recovers -> replay MUST upgrade & succeed!
    fail_write.store(false, Ordering::Release);
    let upgraded = replay_pending_uploads_with_disk_guard(
        &cfg,
        Some(&archiver),
        &inner_backend,
        &catalog,
        Some("UpgradeEncryptDB"),
        None,
        Some(&pw),
        WormProtectionLevel::Configured,
        Some(&guard),
    )
    .await
    .unwrap();
    assert_eq!(upgraded, 1);
    assert!(list_pending_uploads(&data_dir, Some("UpgradeEncryptDB")).is_empty());
    assert!(!pending_plain[0].staging_dir.exists());

    let upgraded_rows = catalog
        .lock()
        .unwrap()
        .list_backups(Some("UpgradeEncryptDB"), 10)
        .unwrap();
    assert_eq!(upgraded_rows.len(), 1);
    assert!(upgraded_rows[0].manifest.encrypted);
    assert!(upgraded_rows[0].manifest.header_encrypted);

    // Verify the uploaded encrypted archive on WORM decrypts back to the exact original `.bak` + sidecar!
    let verify_dir = dir.path().join("verify_upgraded");
    let uploaded_arch = worm_dir.join(&upgraded_rows[0].rel_path);
    assert!(uploaded_arch.is_file());
    archiver
        .extract_archive(&uploaded_arch, &verify_dir, Some(&pw))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(verify_dir.join("UpgradeEncryptDB_FULL.bak")).unwrap(),
        b"RAW-120GB-SIMULATED-BACKUP-DATA"
    );
    assert_eq!(
        std::fs::read(verify_dir.join("UpgradeEncryptDB_extra.txt")).unwrap(),
        b"SIDECAR-METADATA"
    );

    // 5) Durability sync returns false if archive cannot be synced (e.g. missing path),
    //    ensuring callers retain the raw native backup instead of deleting it prematurely.
    assert!(
        !sync_verified_archive_durable(
            ArchiveFormat::SevenZip,
            &dir.path().join("missing-archive.7z"),
            None,
            &dir.path().join("raw.bak"),
            OperationId::new(),
            "SyncFailDB",
        )
        .await
    );
}

#[tokio::test]
async fn smb_encryption_guard_throughput_telemetry_and_fast_verify_pipeline() {
    use std::sync::atomic::AtomicUsize;

    use crate::config::SmbTransportEncryption;

    // 1. Defense-in-depth runtime SMB3 encryption guard
    let mut cfg = DaemonConfig {
        network_profile: NetworkProfile::TailscaleStrict,
        ..Default::default()
    };
    cfg.storage.smb_unc = Some(r"\\100.64.10.20\sqlbackup".to_string());
    cfg.storage.smb_transport_encryption = SmbTransportEncryption::Required;
    assert!(effective_smb_require_encryption(&cfg));

    cfg.storage.smb_transport_encryption = SmbTransportEncryption::AutoInTailscale;
    assert!(!effective_smb_require_encryption(&cfg));

    let mut offline_cfg = cfg.clone();
    offline_cfg.network_profile = NetworkProfile::OfflineLan;
    assert!(effective_smb_require_encryption(&offline_cfg));

    let mut lan_ip_cfg = cfg.clone();
    lan_ip_cfg.storage.smb_unc = Some(r"\\192.168.1.10\sqlbackup".to_string());
    assert!(effective_smb_require_encryption(&lan_ip_cfg));

    let mut host_cfg = cfg.clone();
    host_cfg.storage.smb_unc = Some(r"\\synology.local\sqlbackup".to_string());
    assert!(effective_smb_require_encryption(&host_cfg));

    // 2. Throughput formatting (zero bytes, normal speed, sub-ms floor)
    assert_eq!(
        format_transfer_throughput(0, std::time::Duration::from_secs(2)),
        "0.0 MB/s (0.0 Mbit/s)"
    );
    assert_eq!(
        format_transfer_throughput(50_000_000, std::time::Duration::from_secs(1)),
        "50.0 MB/s (400.0 Mbit/s)"
    );
    assert_eq!(
        format_transfer_throughput(1_000_000, std::time::Duration::ZERO),
        "1000.0 MB/s (8000.0 Mbit/s)"
    );

    // 3. Pipeline with `RemoteVerifyMode::SizeAndManifestOnly` skips remote SHA-256 readback
    //    and records throughput + verify mode in `backup.complete` audit telemetry.
    struct CountingVerifyBackend {
        inner: LocalStorageBackend,
        sha_calls: AtomicUsize,
    }

    #[async_trait]
    impl StorageBackend for CountingVerifyBackend {
        async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
            self.inner.ensure_dir(d).await
        }
        async fn list_dir(
            &self,
            d: &str,
        ) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
            self.inner.list_dir(d).await
        }
        async fn write_file_from_local(&self, l: &Path, r: &str) -> Result<u64, StorageError> {
            self.inner.write_file_from_local(l, r).await
        }
        async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
            self.inner.write_bytes(r, d).await
        }
        async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
            self.inner.read_bytes(r).await
        }
        async fn compute_remote_sha256(&self, r: &str) -> Result<(String, u64), StorageError> {
            self.sha_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.compute_remote_sha256(r).await
        }
        async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
            self.inner.file_size(r).await
        }
        async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
            self.inner.rename_no_replace(f, t).await
        }
        async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
            self.inner.overwrite_existing(r, d).await
        }
        async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
            self.inner.delete_file(r).await
        }
    }

    struct FastVerifyProducer;
    #[async_trait]
    impl BackupProducer for FastVerifyProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let fname = format!("{database_name}_FULL.bak");
            let p = staging_dir.join(&fname);
            let payload = vec![0x42u8; 4096];
            std::fs::write(&p, &payload)?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: p,
                sidecar_files: Vec::new(),
                original_file_name: fname,
                original_size_bytes: payload.len() as u64,
                mssql_lsn: None,
                pg_globals_status: None,
                pg_pitr: None,
                source_id: None,
            })
        }
    }

    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let worm_dir = dir.path().join("worm");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&worm_dir).unwrap();

    let mut pipe_cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        encrypt_archives: false,
        ..Default::default()
    };
    pipe_cfg.storage.local_path = Some(worm_dir.clone());
    pipe_cfg.storage.smb_unc = None;
    pipe_cfg.storage.remote_verify_mode = RemoteVerifyMode::SizeAndManifestOnly;

    let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
    let backend = CountingVerifyBackend {
        inner: LocalStorageBackend::new(&worm_dir).unwrap(),
        sha_calls: AtomicUsize::new(0),
    };
    let guard = DiskGuardConfig::with_min_free_gb(0, 150);

    let outcome = execute_backup_pipeline_with_options(
        &pipe_cfg,
        &FastVerifyProducer,
        None,
        &backend,
        &catalog,
        "FastTelemetryDB",
        BackupKind::Full,
        true,
        4096,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &PipelineExecutionOptions {
            archive_format: ArchiveFormat::None,
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(outcome.staging_cleaned);
    assert_eq!(backend.sha_calls.load(Ordering::SeqCst), 0);

    let events = catalog.lock().unwrap().list_audit_events(None, 10).unwrap();
    assert!(
        events.iter().any(|e| e.action == "backup.complete"
            && e.detail.contains("MB/s")
            && e.detail.contains("Mbit/s")
            && e.detail.contains("verify=size_and_manifest_only")),
        "backup.complete audit event must record throughput and verify mode: {events:?}"
    );

    // 4. StorageTestUploadReport includes throughput telemetry
    let report =
        upload_worm_test_file_to_backend(&pipe_cfg, &backend, None, Some("speed"), Vec::new())
            .await
            .unwrap();
    assert!(report.throughput_summary.contains("MB/s"));
    assert!(report.throughput_summary.contains("Mbit/s"));
}

#[tokio::test]
async fn lzlab_pipeline_lzf_and_lzl_upload_bitflip_autorepair_and_retention() {
    use db2worm_archiver::lzlab::mock_lzlab;
    use db2worm_core::sha256_file;

    struct SyntheticDbProducer {
        payload: Vec<u8>,
    }

    #[async_trait]
    impl BackupProducer for SyntheticDbProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let fname = format!("{database_name}_FULL.bak");
            let local = staging_dir.join(&fname);
            std::fs::write(&local, &self.payload)?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: local,
                original_file_name: fname,
                original_size_bytes: self.payload.len() as u64,
                sidecar_files: Vec::new(),
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "200".to_string(),
                    checkpoint_lsn: "150".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: "00000000-0000-0000-0000-000000000101".to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: "00000000-0000-0000-0000-000000000102".to_string(),
                    is_damaged: false,
                    ..Default::default()
                }),
                source_id: Some(format!("mssql:localhost:1433:-:{database_name}")),
                pg_globals_status: None,
                pg_pitr: None,
            })
        }
    }

    let bin = mock_lzlab::build_mock_lzlab_binary();
    let (bin_sha, _) = sha256_file(&bin).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let worm_dir = dir.path().join("worm");
    let mirror_dir = dir.path().join("local_copy");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&worm_dir).unwrap();

    let cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        encrypt_archives: false,
        storage: crate::config::StorageTargetConfig {
            local_path: Some(worm_dir.clone()),
            smb_unc: None,
            ..Default::default()
        },
        lzlab: crate::config::LzLabDaemonConfig {
            binary_path: Some(bin),
            expected_sha256: Some(bin_sha),
            ..Default::default()
        },
        ..Default::default()
    };

    let catalog = Mutex::new(CatalogStore::open(&data_dir.join("catalog.db")).unwrap());
    let backend = LocalStorageBackend::new(&worm_dir).unwrap();
    let guard = DiskGuardConfig::with_min_free_gb(0, 150);
    let payload = b"MSSQL-LZLAB-BETA-INTEGRATION-TEST-PAYLOAD-1234567890".repeat(256);
    let producer = SyntheticDbProducer {
        payload: payload.clone(),
    };

    // 1. Path 2: `.lzl` + `.lzr` (Beta) full backup pipeline with secondary local copy
    let lzl_out = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        None,
        &backend,
        &catalog,
        "LzBetaDB",
        BackupKind::Full,
        true,
        payload.len() as u64,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &PipelineExecutionOptions {
            archive_format: ArchiveFormat::LzLab,
            lzlab_profile: LzLabProfile::Compact,
            lzlab_codec: LzLabCodec::ZstdFast1,
            lzlab_zstd_level: 2,
            recovery_parity_k: Some(32),
            local_copy: Some(LocalCopyTarget {
                root: mirror_dir.clone(),
                subfolder_per_database: true,
                retention_days: None,
                ..Default::default()
            }),
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(lzl_out.manifest.schema_version, MANIFEST_SCHEMA_VERSION_V2);
    assert_eq!(lzl_out.manifest.archive_codec, Some(ArchiveCodec::LzLabV1));
    assert_eq!(
        lzl_out.manifest.effective_lzlab_codec(),
        Some(LzLabCodec::ZstdFast1)
    );
    assert!(lzl_out.manifest.original_sha256.is_some());
    let lzr_meta = lzl_out.manifest.recovery_sidecar.as_ref().unwrap();
    assert_eq!(lzr_meta.format, RecoverySidecarFormat::Lzlr01);
    assert_eq!(lzr_meta.parity_k, 32);
    assert!(lzl_out.staging_cleaned);
    assert!(
        mirror_dir
            .join("LzBetaDB")
            .join("FULL")
            .join(&lzr_meta.file_name)
            .is_file()
    );

    // Corrupt the remote `.lzl` on WORM -> automated restore test auto-repairs via `.lzr` & passes!
    let remote_lzl_path = worm_dir.join(&lzl_out.remote_archive_path);
    let mut damaged = std::fs::read(&remote_lzl_path).unwrap();
    damaged[88] ^= 0xFF;
    std::fs::write(&remote_lzl_path, &damaged).unwrap();

    let test_rec = execute_automated_restore_test_with_timelines(
        &cfg,
        &backend,
        None,
        &catalog,
        "LzBetaDB",
        lzl_out.manifest.source_id.as_deref(),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(test_rec.files_restored, 1, "restore test: {test_rec:?}");
    assert!(
        test_rec.summary.contains("Archive verified"),
        "expected archive verification summary: {test_rec:?}"
    );
    let events = catalog.lock().unwrap().list_audit_events(None, 20).unwrap();
    assert!(
        events
            .iter()
            .any(|e| e.action == "restore_test.lzlab_repaired"),
        "expected restore_test.lzlab_repaired audit event: {events:?}"
    );

    // 2. Path 1: Raw `.bak` + `.lzf` (`LZRF01`) detached parity sidecar
    let lzf_out = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        None,
        &backend,
        &catalog,
        "LzfBetaDB",
        BackupKind::Full,
        true,
        payload.len() as u64,
        None,
        WormProtectionLevel::Configured,
        &guard,
        &PipelineExecutionOptions {
            archive_format: ArchiveFormat::None,
            recovery_parity_k: Some(16),
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(lzf_out.manifest.schema_version, MANIFEST_SCHEMA_VERSION_V2);
    let lzf_meta = lzf_out.manifest.recovery_sidecar.as_ref().unwrap();
    assert_eq!(lzf_meta.format, RecoverySidecarFormat::Lzrf01);
    assert_eq!(lzf_meta.parity_k, 16);

    // 3. A program that cannot encrypt must not store an `encrypt_archives = true` job in plain.
    let mut enc_cfg = cfg.clone();
    enc_cfg.encrypt_archives = true;
    let enc_err = execute_backup_pipeline_with_options(
        &enc_cfg,
        &producer,
        None,
        &backend,
        &catalog,
        "BlockedEncDB",
        BackupKind::Full,
        true,
        payload.len() as u64,
        Some(&SecretString::new("StrongPass!1")),
        WormProtectionLevel::Configured,
        &guard,
        &PipelineExecutionOptions {
            archive_format: ArchiveFormat::LzLab,
            preflight_already_verified: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(enc_err, PipelineError::LzLab(_)),
        "expected a clear LZLab error: {enc_err:?}"
    );
    assert!(
        catalog
            .lock()
            .unwrap()
            .list_backups(Some("BlockedEncDB"), 10)
            .unwrap()
            .is_empty()
    );
}

/// Backup, damage, repair, restore test, changed password and replay with the bundled program.
#[cfg(all(target_arch = "x86_64", any(target_os = "linux", windows)))]
#[tokio::test]
async fn encrypted_lzl_backups_are_repaired_restored_and_replayed() {
    struct FileProducer(Vec<u8>);

    #[async_trait]
    impl BackupProducer for FileProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            backup_kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let fname = format!("{database_name}_FULL.bak");
            let local = staging_dir.join(&fname);
            std::fs::write(&local, &self.0)?;
            Ok(ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: database_name.to_string(),
                backup_kind,
                is_copy_only: copy_only,
                local_file_path: local,
                original_file_name: fname,
                original_size_bytes: self.0.len() as u64,
                sidecar_files: Vec::new(),
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "200".to_string(),
                    checkpoint_lsn: "150".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: "00000000-0000-0000-0000-000000000101".to_string(),
                    recovery_fork_id: "00000000-0000-0000-0000-000000000102".to_string(),
                    ..Default::default()
                }),
                source_id: Some(format!("mssql:localhost:1433:-:{database_name}")),
                pg_globals_status: None,
                pg_pitr: None,
            })
        }
    }

    let program = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vendor/lzlab")
        .join(if cfg!(windows) {
            "windows-x64/lzlab.exe"
        } else {
            "linux-x64/lzlab"
        });
    let dir = tempdir().unwrap();
    let worm_dir = dir.path().join("worm");
    let blocked_dir = dir.path().join("blocked");
    std::fs::create_dir_all(&worm_dir).unwrap();
    std::fs::create_dir_all(&blocked_dir).unwrap();
    let cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        network_profile: NetworkProfile::OfflineLan,
        encrypt_archives: true,
        storage: crate::config::StorageTargetConfig {
            local_path: Some(worm_dir.clone()),
            smb_unc: None,
            ..Default::default()
        },
        lzlab: crate::config::LzLabDaemonConfig {
            binary_path: Some(program),
            ..Default::default()
        },
        ..Default::default()
    };
    std::fs::create_dir_all(&cfg.data_dir).unwrap();
    let mut plain_cfg = cfg.clone();
    plain_cfg.encrypt_archives = false;
    let catalog = Mutex::new(CatalogStore::open(&cfg.data_dir.join("catalog.db")).unwrap());
    let backend = LocalStorageBackend::new(&worm_dir).unwrap();
    let guard = DiskGuardConfig::with_min_free_gb(0, 150);
    let payload = b"MSSQL Bestellung Leipzig 1234567890;".repeat(4096);
    let producer = FileProducer(payload.clone());
    let password = SecretString::new("Current-Archive-Key-1");
    let options = PipelineExecutionOptions {
        archive_format: ArchiveFormat::LzLab,
        preflight_already_verified: true,
        ..Default::default()
    };

    let out = execute_backup_pipeline_with_options(
        &cfg,
        &producer,
        None,
        &backend,
        &catalog,
        "EncDB",
        BackupKind::Full,
        true,
        payload.len() as u64,
        Some(&password),
        WormProtectionLevel::Configured,
        &guard,
        &options,
    )
    .await
    .unwrap();
    let manifest = &out.manifest;
    manifest.validate().unwrap();
    assert!(manifest.encrypted && manifest.header_encrypted);
    assert_eq!(
        manifest.recovery_sidecar.as_ref().unwrap().format,
        RecoverySidecarFormat::Lzlr02
    );

    // Damage on the storage is repaired before the password is needed.
    let remote = worm_dir.join(&out.remote_archive_path);
    let mut bytes = std::fs::read(&remote).unwrap();
    assert!(bytes.starts_with(b"LZLAB02"));
    let half = bytes.len() / 2;
    bytes[half] ^= 0xFF;
    std::fs::write(&remote, &bytes).unwrap();
    for (key, opens) in [
        (Some(&password), true),
        (Some(&SecretString::new("Some-Other-Key-2")), false),
        (None, false),
    ] {
        let res = execute_automated_restore_test_with_timelines(
            &cfg,
            &backend,
            None,
            &catalog,
            "EncDB",
            manifest.source_id.as_deref(),
            key,
            None,
            None,
        )
        .await;
        assert_eq!(res.is_ok(), opens, "{res:?}");
    }

    // Upload fails, then the job runs again: the pending backup is stored encrypted, also if it
    // was packed before encryption was turned on.
    let blocked = LocalStorageBackend::new(&blocked_dir).unwrap();
    std::fs::remove_dir(&blocked_dir).unwrap();
    std::fs::write(&blocked_dir, b"not a directory").unwrap();
    for (name, first_cfg, key) in [
        ("ReplayDB", &cfg, Some(&password)),
        ("UpgradeDB", &plain_cfg, None),
    ] {
        execute_backup_pipeline_with_options(
            first_cfg,
            &producer,
            None,
            &blocked,
            &catalog,
            name,
            BackupKind::Full,
            false,
            payload.len() as u64,
            key,
            WormProtectionLevel::Configured,
            &guard,
            &options,
        )
        .await
        .unwrap_err();
        let pending = list_pending_uploads(&cfg.data_dir, Some(name));
        assert_eq!(pending.len(), 1, "{name}");
        assert!(!pending[0].local_native_path.exists(), "{name}");
        let replayed = replay_pending_uploads_with_disk_guard(
            &cfg,
            None,
            &backend,
            &catalog,
            Some(name),
            None,
            Some(&password),
            WormProtectionLevel::Configured,
            Some(&guard),
        )
        .await
        .unwrap();
        assert_eq!(replayed, 1, "{name}");
        let rows = catalog
            .lock()
            .unwrap()
            .list_backups(Some(name), 10)
            .unwrap();
        assert_eq!(rows.len(), 1, "{name}");
        rows[0].manifest.validate().unwrap();
        assert!(rows[0].manifest.encrypted, "{name}");
        let stored = std::fs::read(worm_dir.join(&rows[0].rel_path)).unwrap();
        assert!(stored.starts_with(b"LZLAB02"), "{name}");
        execute_automated_restore_test_with_timelines(
            &cfg,
            &backend,
            None,
            &catalog,
            name,
            rows[0].manifest.source_id.as_deref(),
            Some(&password),
            None,
            None,
        )
        .await
        .unwrap();
    }
}

#[test]
fn upload_speed_prefers_long_measurements_and_ignores_relayed_ones() {
    use super::benchmark::save_backup_upload_speed;
    use crate::config::StorageTargetConfig;
    use std::time::Duration;

    let dir = tempdir().unwrap();
    let data_dir = dir.path();
    let now = Utc::now();
    let with_storage = |storage: &StorageTargetConfig| DaemonConfig {
        data_dir: data_dir.to_path_buf(),
        storage: storage.clone(),
        ..Default::default()
    };
    let nas = StorageTargetConfig::default();
    assert_eq!(latest_upload_speed(&with_storage(&nas)), None);

    let run = |hours_ago: i64, elapsed_ms: u64, mb_per_sec: f64, code: &str| {
        let pass = UploadBenchmarkRunResult {
            label: "pass".to_string(),
            adaptive_large_mtu: true,
            requested_streams: 2,
            effective_chunk_bytes: 1024 * 1024,
            active_streams: 2,
            resumes_used: 0,
            bytes_uploaded: 1024,
            elapsed_ms,
            mb_per_sec,
            mbit_per_sec: mb_per_sec * 8.0,
            cleanup_ok: true,
            cleanup_warning: None,
        };
        let report = UploadAbBenchmarkReport {
            operation_id: OperationId::new(),
            created_at_utc: now - chrono::Duration::hours(hours_ago),
            backend_kind: "smb3".to_string(),
            payload_mib: 64,
            payload_bytes: 64 * 1024 * 1024,
            negotiated: None,
            tailscale_link_mode: None,
            smb_encryption_enforced: Some(true),
            profile_a: UploadBenchmarkRunResult {
                adaptive_large_mtu: false,
                requested_streams: 1,
                mb_per_sec: mb_per_sec / 2.0,
                ..pass.clone()
            },
            profile_b: pass,
            speedup_factor: 1.0,
            preflight_warnings: Vec::new(),
            diagnosis: Some(UploadBenchmarkDiagnosis {
                code: code.to_string(),
                summary_en: String::new(),
                summary_de: String::new(),
                recommendation_en: String::new(),
                recommendation_de: String::new(),
            }),
            smb_encryption_baseline: Some(true),
            warmup_cleanup_warning: None,
            target_key: Some(upload_target_key(&nas)),
        };
        UploadBenchmarkStore::append(data_dir, &report).unwrap();
    };
    let speed = || latest_upload_speed(&with_storage(&nas)).map(|s| (s.mb_per_sec, s.source));

    // A relayed run says nothing about the direct link; a short one is better than nothing.
    run(9, 20_000, 3.0, "derp_relay");
    assert_eq!(speed(), None);
    run(8, 1_200, 26.0, "test_too_short");
    assert_eq!(speed(), Some((26.0, UploadSpeedSource::Benchmark)));
    // A long run wins over a newer short one.
    run(7, 10_000, 60.0, "nas_or_link_ceiling");
    run(6, 1_200, 40.0, "test_too_short");
    assert_eq!(speed(), Some((60.0, UploadSpeedSource::Benchmark)));

    // A newer large backup wins, a quick one is not remembered, a newer long run wins again.
    let at = |hours: i64| now - chrono::Duration::hours(hours);
    save_backup_upload_speed(data_dir, &nas, 340_000_000, Duration::from_secs(10), at(5));
    assert_eq!(speed(), Some((34.0, UploadSpeedSource::Backup)));
    save_backup_upload_speed(
        data_dir,
        &nas,
        900_000_000,
        Duration::from_millis(9_999),
        at(4),
    );
    save_backup_upload_speed(data_dir, &nas, 0, Duration::from_secs(60), at(4));
    assert_eq!(speed(), Some((34.0, UploadSpeedSource::Backup)));
    run(3, 30_000, 55.0, "nas_or_link_ceiling");
    assert_eq!(speed(), Some((55.0, UploadSpeedSource::Benchmark)));

    // Neither measurement counts for another storage, other settings of the same one do not matter.
    let other = StorageTargetConfig {
        smb_unc: Some(r"\\100.64.0.11\sqlbackup".to_string()),
        ..nas.clone()
    };
    assert_eq!(latest_upload_speed(&with_storage(&other)), None);
    save_backup_upload_speed(
        data_dir,
        &other,
        500_000_000,
        Duration::from_secs(10),
        at(1),
    );
    assert_eq!(speed(), Some((55.0, UploadSpeedSource::Benchmark)));
    assert_eq!(
        latest_upload_speed(&with_storage(&other)).map(|s| s.mb_per_sec),
        Some(50.0)
    );
    let tuned = StorageTargetConfig {
        smb_unc: Some("//100.64.0.10/SQLBackup ".to_string()),
        smb_parallel_streams: 4,
        ..nas.clone()
    };
    assert_eq!(upload_target_key(&tuned), upload_target_key(&nas));
    let bucket = |endpoint: &str, bucket: &str| {
        upload_target_key(&StorageTargetConfig {
            s3_endpoint: Some(endpoint.to_string()),
            s3_bucket: Some(bucket.to_string()),
            ..nas.clone()
        })
    };
    let folder = upload_target_key(&StorageTargetConfig {
        local_path: Some("/backup".into()),
        ..nas.clone()
    });
    let keys = std::collections::HashSet::from([
        upload_target_key(&nas),
        upload_target_key(&other),
        bucket("https://s3.example", "a"),
        bucket("https://s3.example", "b"),
        bucket("https://s4.example", "a"),
        folder,
    ]);
    assert_eq!(keys.len(), 6);

    // Only the pass with the saved connection settings counts: here the baseline of the newest run.
    let mut baseline = with_storage(&nas);
    baseline.storage.smb_parallel_streams = 1;
    baseline.storage.smb_adaptive_large_mtu = false;
    assert_eq!(
        latest_upload_speed(&baseline).map(|s| s.mb_per_sec),
        Some(27.5)
    );
    // No pass ran with four streams or without encryption, so the older backup counts.
    let mut four_streams = with_storage(&nas);
    four_streams.storage.smb_parallel_streams = 4;
    let mut unencrypted = with_storage(&nas);
    unencrypted.network_profile = NetworkProfile::TailscaleStrict;
    unencrypted.storage.smb_transport_encryption = SmbTransportEncryption::AutoInTailscale;
    assert!(!effective_smb_require_encryption(&unencrypted));
    for cfg in [&four_streams, &unencrypted] {
        save_backup_upload_speed(data_dir, &nas, 340_000_000, Duration::from_secs(10), at(5));
        assert_eq!(
            latest_upload_speed(cfg).map(|s| (s.mb_per_sec, s.source)),
            Some((34.0, UploadSpeedSource::Backup))
        );
    }

    // 60 GB at 100 MB/s take ten minutes.
    let estimate = UploadSpeedEstimate {
        mb_per_sec: 100.0,
        source: UploadSpeedSource::Backup,
        measured_at_utc: now,
    };
    assert!((estimate.minutes_for_gib(60.0 / 1.073_741_824) - 10.0).abs() < 0.001);
}

#[tokio::test]
async fn upload_benchmark_store_diagnosis_strict_parser_and_text_rendering_work() {
    assert_eq!(
        parse_smb_transport_encryption_strict("required").unwrap(),
        SmbTransportEncryption::Required
    );
    assert_eq!(
        parse_smb_transport_encryption_strict(" AUTO_IN_TAILSCALE ").unwrap(),
        SmbTransportEncryption::AutoInTailscale
    );
    assert!(parse_smb_transport_encryption_strict("invalid").is_err());

    let base = UploadBenchmarkRunResult {
        label: "Baseline (64 KiB × 1 stream)".to_string(),
        adaptive_large_mtu: false,
        requested_streams: 1,
        effective_chunk_bytes: 64 * 1024,
        active_streams: 1,
        resumes_used: 0,
        bytes_uploaded: 512 * 1024 * 1024,
        elapsed_ms: 26_000,
        mb_per_sec: 20.0,
        mbit_per_sec: 160.0,
        cleanup_ok: true,
        cleanup_warning: None,
    };
    let mut opt = base.clone();
    opt.label = "Adaptive Large-MTU × 2 stream(s)".to_string();
    opt.adaptive_large_mtu = true;
    opt.effective_chunk_bytes = 1024 * 1024;
    opt.active_streams = 2;
    opt.mb_per_sec = 45.0;
    opt.mbit_per_sec = 360.0;

    // 1) DERP relay takes highest diagnostic precedence.
    let d_derp = diagnose_upload_bottleneck(
        "smb3",
        Some("DERP Relay (fra)"),
        Some(true),
        &base,
        &opt,
        2.25,
    );
    assert_eq!(d_derp.code, "derp_relay");
    assert!(d_derp.recommendation_de.contains("41641"));

    // 1b) Idle peer home-DERP metadata ("Tailscale Idle (home DERP: fra)") is NOT an active relay!
    let d_idle = diagnose_upload_bottleneck(
        "smb3",
        Some("Tailscale Idle (home DERP: fra)"),
        Some(true),
        &base,
        &opt,
        2.25,
    );
    assert_eq!(
        d_idle.code, "large_mtu_multistream_gain",
        "idle home-DERP metadata must not trigger derp_relay diagnosis"
    );

    // 2) Resumes flag connection instability.
    let mut flaky = opt.clone();
    flaky.resumes_used = 2;
    let d_res = diagnose_upload_bottleneck(
        "smb3",
        Some("Direct (10.0.0.5:41641)"),
        Some(true),
        &base,
        &flaky,
        1.5,
    );
    assert_eq!(d_res.code, "connection_instability");

    // 3) Direct Tailscale + mandatory SMB3 encryption below 65 MB/s recommends auto_in_tailscale.
    let d_enc = diagnose_upload_bottleneck(
        "smb3",
        Some("Direct (10.0.0.5:41641)"),
        Some(true),
        &base,
        &opt,
        2.25,
    );
    assert_eq!(d_enc.code, "smb_encryption_over_tailscale");
    assert!(d_enc.recommendation_en.contains("auto_in_tailscale"));

    // 4) Large-MTU + multi-stream speedup >= 1.25x without double-encryption bottleneck.
    let mut fast = opt.clone();
    fast.mb_per_sec = 110.0;
    fast.mbit_per_sec = 880.0;
    let d_gain = diagnose_upload_bottleneck(
        "smb3",
        Some("Direct (10.0.0.5:41641)"),
        Some(false),
        &base,
        &fast,
        5.5,
    );
    assert_eq!(d_gain.code, "large_mtu_multistream_gain");

    // 5) Significant Profile B slowdown must report `profile_b_regression`, not link saturation.
    let d_reg = diagnose_upload_bottleneck("smb3", None, Some(true), &fast, &base, 0.20);
    assert_eq!(d_reg.code, "profile_b_regression");
    assert!(d_reg.recommendation_en.contains("smb_parallel_streams"));

    // 5b) A short test never recommends a setting, however large the difference looks.
    let short = |ms_a: u64, ms_b: u64, bytes: u64, cleanup_ok: bool| {
        let mut a = fast.clone();
        a.elapsed_ms = ms_a;
        let mut b = base.clone();
        b.elapsed_ms = ms_b;
        b.bytes_uploaded = bytes;
        b.cleanup_ok = cleanup_ok;
        diagnose_upload_bottleneck("smb3", None, Some(true), &a, &b, 0.61)
    };
    let d_short = short(773, 1_270, 32 * 1024 * 1024, true);
    assert_eq!(d_short.code, "test_too_short");
    assert!(d_short.summary_en.contains("1.3 s"));
    assert!(d_short.recommendation_en.contains("Automatic"));
    assert!(d_short.recommendation_de.contains("Automatisch"));
    let d_fast_link = short(3_000, 5_000, 2048 * 1024 * 1024, true);
    assert_eq!(d_fast_link.code, "test_too_short");
    assert!(d_fast_link.recommendation_en.contains("not the bottleneck"));
    let d_undeletable = short(500, 900, 16 * 1024 * 1024, false);
    assert!(
        d_undeletable
            .recommendation_en
            .contains("delete test files")
    );
    // The slower pass counts, and exactly ten seconds are enough.
    assert_eq!(short(4_000, 9_999, 1, true).code, "test_too_short");
    assert_eq!(short(4_000, 10_000, 1, true).code, "profile_b_regression");
    assert_eq!(short(10_000, 4_000, 1, true).code, "profile_b_regression");

    // 6) Saturated SMB3 link and generic S3/local ceiling.
    let d_sat = diagnose_upload_bottleneck("smb3", None, Some(false), &fast, &fast, 1.02);
    assert_eq!(d_sat.code, "nas_or_link_ceiling");
    let d_local = diagnose_upload_bottleneck("local", None, None, &base, &base, 1.0);
    assert_eq!(d_local.code, "nas_or_link_ceiling");

    // 6) Live local benchmark persists into `upload_benchmarks.json` & enforces 50-entry cap.
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let nas_dir = dir.path().join("nas");
    std::fs::create_dir_all(&nas_dir).unwrap();
    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        ..Default::default()
    };
    cfg.storage.local_path = Some(nas_dir);
    cfg.storage.smb_unc = None;

    let report = run_storage_ab_upload_benchmark(&cfg, None, 1)
        .await
        .expect("local upload benchmark should succeed");
    assert_eq!(report.backend_kind, "local");
    assert_eq!(
        report.diagnosis.as_ref().map(|d| d.code.as_str()),
        Some("nas_or_link_ceiling")
    );
    let stored = UploadBenchmarkStore::load(&data_dir).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].operation_id, report.operation_id);
    assert_eq!(
        UploadBenchmarkStore::latest(&data_dir)
            .unwrap()
            .operation_id,
        report.operation_id
    );

    let txt_en = render_upload_benchmark_text(&report, Locale::En);
    let txt_de = render_upload_benchmark_text(&report, Locale::De);
    assert!(txt_en.contains("Speedup (B/A):"));
    assert!(txt_de.contains("Diagnose:"));
    assert!(!txt_en.contains("Cleanup:"));
    // A leftover warm-up file is named although both measured files were deleted.
    let mut leftover = report.clone();
    leftover.warmup_cleanup_warning = Some("Failed to delete 'w.part'".to_string());
    assert!(
        render_upload_benchmark_text(&leftover, Locale::En)
            .contains("Cleanup:           Failed to delete 'w.part'")
    );

    // The automatic size stays small and large sizes are cut for targets other than SMB3.
    let auto = run_storage_ab_upload_benchmark(&cfg, None, UPLOAD_AB_BENCHMARK_AUTO_MIB)
        .await
        .unwrap();
    assert_eq!(auto.payload_mib, 16);
    let capped = run_storage_ab_upload_benchmark(&cfg, None, 2048)
        .await
        .unwrap();
    assert_eq!(capped.payload_mib, UPLOAD_AB_BENCHMARK_MAX_GENERIC_MIB);
    assert_eq!(capped.payload_bytes, 64 * 1024 * 1024);
    assert_eq!(capped.profile_b.bytes_uploaded, 64 * 1024 * 1024);
    assert_eq!(
        std::fs::read_dir(data_dir.join("benchmark_tmp"))
            .unwrap()
            .count(),
        0,
        "local test files must be removed"
    );

    // The cleanup at startup removes leftovers, but not the folder of a benchmark that runs now.
    let running = data_dir.join("benchmark_tmp").join(format!(
        "{}x",
        super::benchmark::UPLOAD_BENCHMARK_TMP_PREFIX.as_str()
    ));
    let leftover = data_dir.join("benchmark_tmp/upload_earlier_process");
    std::fs::create_dir_all(&running).unwrap();
    std::fs::create_dir_all(&leftover).unwrap();
    assert_eq!(cleanup_stale_staging_dirs(&data_dir, &[]), 1);
    assert!(running.is_dir() && !leftover.exists());

    // Cap at MAX_UPLOAD_BENCHMARK_HISTORY (50)
    for _ in 0..55 {
        UploadBenchmarkStore::append(&data_dir, &report).unwrap();
    }
    assert_eq!(
        UploadBenchmarkStore::load(&data_dir).unwrap().len(),
        MAX_UPLOAD_BENCHMARK_HISTORY
    );
    let newest_first = UploadBenchmarkStore::load_newest_first(&data_dir).unwrap();
    assert_eq!(newest_first.len(), MAX_UPLOAD_BENCHMARK_HISTORY);
    assert_eq!(newest_first[0].operation_id, report.operation_id);

    // Corrupt existing upload_benchmarks.json must NOT be silently wiped by append()!
    let hist_path = UploadBenchmarkStore::file_path(&data_dir);
    let corrupt_payload = b"[{corrupt-json-preserve-me";
    std::fs::write(&hist_path, corrupt_payload).unwrap();
    assert!(
        UploadBenchmarkStore::append(&data_dir, &report).is_err(),
        "append must fail closed when existing history file is unreadable/malformed"
    );
    assert_eq!(
        std::fs::read(&hist_path).unwrap(),
        corrupt_payload,
        "corrupt upload_benchmarks.json must remain intact on append error"
    );

    // Profile B encryption override rejects policy violations (OfflineLan + AutoInTailscale)
    let rej = run_storage_ab_upload_benchmark_with_options(
        &cfg,
        None,
        1,
        Some(crate::config::SmbTransportEncryption::AutoInTailscale),
    )
    .await;
    assert!(matches!(rej, Err(PipelineError::InvalidStorageConfig(_))));
}

#[tokio::test]
async fn restore_test_persists_failed_record_when_lzlab_init_fails() {
    let dir = tempdir().unwrap();
    let nas_dir = dir.path().join("nas");
    std::fs::create_dir_all(&nas_dir).unwrap();
    let mut cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        ..Default::default()
    };
    cfg.storage.local_path = Some(nas_dir.clone());
    cfg.storage.smb_unc = None;
    cfg.lzlab.binary_path = Some(dir.path().join("missing-lzlab-binary"));

    let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

    let err = execute_automated_restore_test_with_timelines_and_progress(
        &cfg,
        &backend,
        None,
        &catalog,
        "ProductionDB",
        None,
        None,
        None,
        Some(&[]),
        None,
    )
    .await
    .expect_err("explicit missing LZLab binary must fail restore test");
    assert!(
        matches!(err, PipelineError::Producer(_)),
        "expected producer error for LZLab init failure, got: {err:?}"
    );

    let tests = catalog.lock().unwrap().list_restore_tests(5).unwrap();
    assert_eq!(
        tests.len(),
        1,
        "LZLab initialization failure must persist a failed RestoreTestRecord"
    );
    assert!(!tests[0].passed);
    assert_eq!(tests[0].database_name, "ProductionDB");
    assert!(tests[0].summary.contains("Restore test failed:"));
}

#[test]
fn initial_worm_lock_until_respects_level_and_days() {
    let created = chrono::DateTime::parse_from_rfc3339("2026-12-20T01:05:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let expected = created + chrono::Duration::days(30);
    assert_eq!(
        initial_worm_lock_until(WormProtectionLevel::Configured, 30, created),
        Some(expected)
    );
    assert_eq!(
        initial_worm_lock_until(WormProtectionLevel::Verified, 30, created),
        Some(expected)
    );
    assert_eq!(
        initial_worm_lock_until(WormProtectionLevel::Standard, 30, created),
        None
    );
    assert_eq!(
        initial_worm_lock_until(WormProtectionLevel::SnapshotProtected, 30, created),
        None
    );
    assert_eq!(
        initial_worm_lock_until(WormProtectionLevel::Configured, 0, created),
        None
    );
}

#[tokio::test]
async fn pending_upload_replay_freezes_worm_lock_at_actual_upload_time() {
    let dir = tempdir().unwrap();
    let nas_dir = dir.path().join("nas");
    std::fs::create_dir_all(&nas_dir).unwrap();
    let staging_dir = dir.path().join("staging");
    std::fs::create_dir_all(&staging_dir).unwrap();
    let raw_bak = staging_dir.join("old_full.bak");
    std::fs::write(&raw_bak, b"raw-db-backup-bytes").unwrap();

    let mut cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        encrypt_archives: false,
        ..Default::default()
    };
    cfg.storage.local_path = Some(nas_dir.clone());
    cfg.storage.smb_unc = None;
    cfg.storage.vendor_profile = db2worm_storage::NasVendorProfile::SynologyWriteOnce;
    cfg.storage.worm_lock_days = 7;

    let ten_days_ago = Utc::now() - chrono::Duration::days(10);
    let rec = PendingUploadRecord {
        backup_id: BackupId::new(),
        database_name: "ReplayDB".to_string(),
        engine: DatabaseEngine::MsSql,
        backup_kind: BackupKind::Full,
        is_copy_only: false,
        staging_dir: staging_dir.clone(),
        local_native_path: raw_bak.clone(),
        original_file_name: "old_full.bak".to_string(),
        original_size_bytes: 19,
        sidecar_files: Vec::new(),
        mssql_lsn: None,
        source_id: None,
        pg_globals_status: None,
        pg_pitr: None,
        archive_format: ArchiveFormat::None,
        subfolder_per_database: true,
        local_archive_path: None,
        local_recovery_sidecar_path: None,
        lzlab_profile: db2worm_core::LzLabProfile::Compact,
        lzlab_codec: db2worm_core::LzLabCodec::Zstd,
        lzlab_zstd_level: 2,
        lzlab_threads: None,
        recovery_parity_k: None,
        manifest: None,
        local_copy: None,
        server_free_bytes: 1_000_000,
        created_at_utc: ten_days_ago,
    };
    save_pending_record(&cfg.data_dir, &rec).unwrap();

    let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());
    let before_upload = Utc::now();
    let replayed = replay_pending_uploads(
        &cfg,
        None,
        &backend,
        &catalog,
        None,
        None,
        WormProtectionLevel::Configured,
    )
    .await
    .unwrap();
    let after_upload = Utc::now();
    assert_eq!(replayed, 1);

    let rows = catalog
        .lock()
        .unwrap()
        .list_all_active_for_database("ReplayDB")
        .unwrap();
    assert_eq!(rows.len(), 1);
    let lock_until = rows[0]
        .manifest
        .worm_lock_until_utc
        .expect("replayed WORM upload must record lock expiry");
    // Must start at actual remote upload time (~now + 7d), NOT created_at_utc + 7d (already expired 3d ago)!
    assert!(
        lock_until >= before_upload + chrono::Duration::days(7) - chrono::Duration::seconds(2)
            && lock_until
                <= after_upload + chrono::Duration::days(7) + chrono::Duration::seconds(2),
        "expected lock_until near now+7d, got {lock_until}"
    );
}

#[tokio::test]
async fn archive_postgres_wal_segment_validates_archives_idempotently_and_matches_source_id() {
    let dir = tempdir().unwrap();
    let nas_dir = dir.path().join("nas");
    let wal_dir = dir.path().join("pg_wal");
    std::fs::create_dir_all(&nas_dir).unwrap();
    std::fs::create_dir_all(&wal_dir).unwrap();

    let mut cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        encrypt_archives: false,
        ..Default::default()
    };
    cfg.server.min_free_disk_gb = 0;
    cfg.storage.local_path = Some(nas_dir.clone());
    cfg.storage.smb_unc = None;
    cfg.storage.vendor_profile = db2worm_storage::NasVendorProfile::LocalUsbOffline;
    cfg.storage.worm_lock_days = 0;
    cfg.databases.push(crate::config::DatabaseTargetConfig {
        name: "pg_cluster".to_string(),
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
        pg_backup_mode: crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal,
        sql_compress: false,
        enabled: true,
    });

    let backend = LocalStorageBackend::new(&nas_dir).unwrap();
    let catalog = Mutex::new(CatalogStore::open_in_memory().unwrap());

    let wal_name = "000000010000000000000004";
    let wal_path = wal_dir.join(wal_name);
    std::fs::write(&wal_path, b"pg-wal-segment-binary-payload-v1").unwrap();

    // 1. Fail-closed guards: empty DB name, invalid WAL name, zero timeline, empty file, symlink.
    assert!(
        archive_postgres_wal_segment_with_backend(
            &cfg,
            &backend,
            None,
            &catalog,
            &wal_path,
            wal_name,
            "   ",
            None,
            WormProtectionLevel::Configured,
            OperationId::new(),
            None
        )
        .await
        .is_err()
    );
    assert!(
        archive_postgres_wal_segment_with_backend(
            &cfg,
            &backend,
            None,
            &catalog,
            &wal_path,
            "../000000010000000000000004",
            "pg_cluster",
            None,
            WormProtectionLevel::Configured,
            OperationId::new(),
            None
        )
        .await
        .is_err()
    );
    assert!(
        archive_postgres_wal_segment_with_backend(
            &cfg,
            &backend,
            None,
            &catalog,
            &wal_path,
            "000000000000000000000004",
            "pg_cluster",
            None,
            WormProtectionLevel::Configured,
            OperationId::new(),
            None
        )
        .await
        .is_err()
    );
    let empty_wal = wal_dir.join("empty.wal");
    std::fs::write(&empty_wal, b"").unwrap();
    assert!(
        archive_postgres_wal_segment_with_backend(
            &cfg,
            &backend,
            None,
            &catalog,
            &empty_wal,
            wal_name,
            "pg_cluster",
            None,
            WormProtectionLevel::Configured,
            OperationId::new(),
            None
        )
        .await
        .is_err()
    );
    #[cfg(unix)]
    {
        let link = wal_dir.join("link.wal");
        std::os::unix::fs::symlink(&wal_path, &link).unwrap();
        assert!(
            archive_postgres_wal_segment_with_backend(
                &cfg,
                &backend,
                None,
                &catalog,
                &link,
                wal_name,
                "pg_cluster",
                None,
                WormProtectionLevel::Configured,
                OperationId::new(),
                None
            )
            .await
            .is_err()
        );
    }

    // 2. First call archives raw `.wal` + manifest carrying `pg_pitr` and matching `source_id`.
    let first = archive_postgres_wal_segment_with_backend(
        &cfg,
        &backend,
        None,
        &catalog,
        &wal_path,
        wal_name,
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!first.already_archived);
    assert_eq!(first.timeline_id, 1);
    assert_eq!(first.wal_file, wal_name);
    assert!(
        first
            .archive_file_name
            .as_deref()
            .unwrap()
            .ends_with(".wal")
    );

    let rows = catalog
        .lock()
        .unwrap()
        .list_all_active_for_database("pg_cluster")
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].manifest.source_id.as_deref(),
        Some("postgres:127.0.0.1:5432:-:pg_cluster")
    );
    assert_eq!(
        rows[0]
            .manifest
            .pg_pitr
            .as_ref()
            .and_then(|p| p.wal_segment_name.as_deref()),
        Some(wal_name)
    );

    // 3. Re-running the same WAL segment returns idempotent `already_archived = true` without duplicates.
    let second = archive_postgres_wal_segment_with_backend(
        &cfg,
        &backend,
        None,
        &catalog,
        &wal_path,
        wal_name,
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(second.already_archived);
    assert_eq!(second.backup_id, first.backup_id);
    assert_eq!(
        catalog
            .lock()
            .unwrap()
            .list_all_active_for_database("pg_cluster")
            .unwrap()
            .len(),
        1
    );

    // 3b. Colliding WAL filename with DIFFERENT bytes on the SAME source_id MUST fail closed!
    let colliding_wal = wal_dir.join("colliding_wal");
    std::fs::write(&colliding_wal, b"COMPLETELY-DIFFERENT-WAL-BYTES-0123456789").unwrap();
    assert!(
        archive_postgres_wal_segment_with_backend(
            &cfg,
            &backend,
            None,
            &catalog,
            &colliding_wal,
            wal_name,
            "pg_cluster",
            None,
            WormProtectionLevel::Configured,
            OperationId::new(),
            None
        )
        .await
        .is_err()
    );

    // 3b1. A re-initialised cluster (new system_identifier) repeats segment names. Archiving must
    // continue instead of blocking forever, while the same cluster still fails closed. The last
    // `.partial` segment after a promotion must be accepted as well.
    let wal_with_id = |id: u64, tail: &[u8]| {
        let mut raw = vec![0u8; 40];
        raw[2] = 2; // XLP_LONG_HEADER
        raw[24..32].copy_from_slice(&id.to_le_bytes());
        raw[32..36].copy_from_slice(&(16u32 << 20).to_le_bytes());
        raw.extend_from_slice(tail);
        raw
    };
    let repeated = "000000010000000000000099";
    for (id, tail, name, accepted) in [
        (1, b"a", repeated, true),
        (1, b"b", repeated, false),
        (2, b"b", repeated, true),
        (2, b"c", "00000001000000000000009A.partial", true),
    ] {
        let path = wal_dir.join("reinit");
        std::fs::write(&path, wal_with_id(id, tail)).unwrap();
        let res = archive_postgres_wal_segment_with_backend(
            &cfg,
            &backend,
            None,
            &catalog,
            &path,
            name,
            "pg_reinit",
            None,
            WormProtectionLevel::Configured,
            OperationId::new(),
            None,
        )
        .await;
        assert_eq!(res.is_ok(), accepted, "id {id}, {name}: {res:?}");
    }
    let ids: Vec<Option<u64>> = catalog
        .lock()
        .unwrap()
        .list_all_active_for_database("pg_reinit")
        .unwrap()
        .iter()
        .map(|r| {
            r.manifest
                .pg_pitr
                .as_ref()
                .and_then(|p| p.system_identifier)
        })
        .collect();
    assert_eq!(ids.len(), 3);
    assert_eq!(ids.iter().filter(|id| **id == Some(1)).count(), 1);

    // 3b2. Migrated cluster on a DIFFERENT host reusing the same cluster label + WAL filename
    // MUST NOT collide with or skip due to the old host's WAL row!
    let mut migrated_cfg = cfg.clone();
    migrated_cfg.databases[0].host = "10.0.0.99".to_string();
    let migrated_out = archive_postgres_wal_segment_with_backend(
        &migrated_cfg,
        &backend,
        None,
        &catalog,
        &colliding_wal,
        wal_name,
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!migrated_out.already_archived);
    assert_ne!(migrated_out.backup_id, first.backup_id);

    // 3c. Stale local catalog row whose remote artifact was removed MUST re-archive cleanly (never false Ok).
    let remote_rel = catalog
        .lock()
        .unwrap()
        .list_all_active_for_database("pg_cluster")
        .unwrap()
        .into_iter()
        .find(|r| r.manifest.backup_id == first.backup_id.unwrap())
        .unwrap()
        .rel_path;
    std::fs::remove_file(nas_dir.join(&remote_rel)).unwrap();
    let repaired = archive_postgres_wal_segment_with_backend(
        &cfg,
        &backend,
        None,
        &catalog,
        &wal_path,
        wal_name,
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!repaired.already_archived);
    assert_ne!(repaired.backup_id, first.backup_id);
    let post_repair_retry = archive_postgres_wal_segment_with_backend(
        &cfg,
        &backend,
        None,
        &catalog,
        &wal_path,
        wal_name,
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(post_repair_retry.already_archived);
    assert_eq!(post_repair_retry.backup_id, repaired.backup_id);

    // 3d. Timeline-history (`.history`) and backup-history (`.backup`) files archive cleanly + idempotently.
    let hist_path = wal_dir.join("00000002.history");
    std::fs::write(&hist_path, b"1\t0/4000000\tpromotion\n").unwrap();
    let hist_out = archive_postgres_wal_segment_with_backend(
        &cfg,
        &backend,
        None,
        &catalog,
        &hist_path,
        "00000002.history",
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!hist_out.already_archived);
    assert_eq!(hist_out.timeline_id, 2);
    assert_eq!(hist_out.wal_file, "00000002.history");
    assert!(
        hist_out
            .archive_file_name
            .as_deref()
            .unwrap()
            .ends_with(".history")
    );
    let hist_retry = archive_postgres_wal_segment_with_backend(
        &cfg,
        &backend,
        None,
        &catalog,
        &hist_path,
        "00000002.history",
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(hist_retry.already_archived);

    let bkp_hist_path = wal_dir.join("000000010000000000000004.00000028.backup");
    std::fs::write(&bkp_hist_path, b"START WAL LOCATION: 0/4000028\n").unwrap();
    let bkp_out = archive_postgres_wal_segment_with_backend(
        &cfg,
        &backend,
        None,
        &catalog,
        &bkp_hist_path,
        "000000010000000000000004.00000028.backup",
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!bkp_out.already_archived);
    assert_eq!(bkp_out.timeline_id, 1);
    assert!(
        bkp_out
            .archive_file_name
            .as_deref()
            .unwrap()
            .ends_with(".backup")
    );

    // 3e. Multi-host physical PG jobs: distinct cluster names resolve cleanly, ambiguous same-name fails closed!
    let mut multi_cfg = cfg.clone();
    multi_cfg.databases.clear();
    let mk_pg_conn = |id: &str, host: &str| crate::jobs::DbmsConnectionConfig {
        id: id.to_string(),
        name: id.to_string(),
        engine: DatabaseEngine::PostgreSql,
        host: host.to_string(),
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
    let mk_pg_job = |id: &str, conn_id: &str, dbs: Vec<String>| crate::jobs::BackupJobConfig {
        id: id.to_string(),
        name: id.to_string(),
        connection_id: conn_id.to_string(),
        selection_mode: crate::jobs::DatabaseSelectionMode::Selected,
        selected_databases: dbs,
        options: crate::jobs::JobOptionsConfig {
            pg_backup_mode: crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal,
            ..Default::default()
        },
        ..Default::default()
    };
    multi_cfg
        .connections
        .push(mk_pg_conn("pg-conn-1", "127.0.0.1"));
    multi_cfg
        .connections
        .push(mk_pg_conn("pg-conn-2", "10.0.0.22"));
    multi_cfg.jobs.push(mk_pg_job(
        "job-pg-1",
        "pg-conn-1",
        vec!["pg_cluster".to_string()],
    ));
    let mut job_b = mk_pg_job("job-pg-2", "pg-conn-2", vec!["pg_cluster_b".to_string()]);
    job_b.compression.password_env = "PG_CUSTOM_7Z_PW".to_string();
    job_b.compression.format = ArchiveFormat::Zip;
    job_b.compression.recovery_parity_k = Some(16);
    job_b.options.subfolder_per_database = false;
    multi_cfg.jobs.push(job_b);

    let ctx_a = resolve_pg_wal_job_context(&multi_cfg, "pg_cluster").unwrap();
    assert_eq!(
        ctx_a.source_id.as_deref(),
        Some("postgres:127.0.0.1:5432:-:pg_cluster")
    );
    assert!(ctx_a.encrypt);
    assert_eq!(ctx_a.password_env, "DB2WORM_7Z_PASSWORD");
    assert_eq!(ctx_a.archive_format, ArchiveFormat::SevenZip);
    assert_eq!(ctx_a.recovery_parity_k, None);
    assert!(ctx_a.subfolder_per_database);

    let ctx_b = resolve_pg_wal_job_context(&multi_cfg, "pg_cluster_b").unwrap();
    assert_eq!(
        ctx_b.source_id.as_deref(),
        Some("postgres:10.0.0.22:5432:-:pg_cluster_b")
    );
    assert!(ctx_b.encrypt);
    assert_eq!(ctx_b.password_env, "PG_CUSTOM_7Z_PW");
    assert_eq!(ctx_b.archive_format, ArchiveFormat::Zip);
    assert_eq!(ctx_b.recovery_parity_k, Some(16));
    assert!(!ctx_b.subfolder_per_database);

    // Ambiguous same-name across two hosts or conflicting password_env fails closed!
    multi_cfg.jobs[1].selected_databases = vec!["pg_cluster".to_string()];
    assert!(resolve_pg_wal_job_context(&multi_cfg, "pg_cluster").is_err());

    // A job that was switched off does not count next to an active one.
    let mut replaced = multi_cfg.clone();
    replaced.jobs[0].enabled = false;
    let ctx = resolve_pg_wal_job_context(&replaced, "pg_cluster").unwrap();
    assert_eq!(ctx.password_env, "PG_CUSTOM_7Z_PW");
    replaced.jobs[1].enabled = false;
    assert!(resolve_pg_wal_job_context(&replaced, "pg_cluster").is_err());

    // Incompatible job `compression.encrypt = true` + `ArchiveFormat::None` fails closed even when global `encrypt_archives = false`!
    let mut enc_conflict = multi_cfg.clone();
    enc_conflict.jobs.pop();
    enc_conflict.encrypt_archives = false;
    enc_conflict.jobs[0].compression.encrypt = true;
    enc_conflict.jobs[0].compression.format = ArchiveFormat::None;
    assert!(matches!(
        archive_postgres_wal_segment_with_backend(
            &enc_conflict,
            &backend,
            None,
            &catalog,
            &wal_path,
            "000000010000000000000005",
            "pg_cluster",
            Some(&SecretString::new("pw")),
            WormProtectionLevel::Configured,
            OperationId::new(),
            None
        )
        .await,
        Err(PipelineError::UnencryptedArchiveRejected)
    ));

    // Intentionally unencrypted job (`compression.encrypt = false`, `format = None`) succeeds even when global `encrypt_archives = true`!
    let mut unenc_job = enc_conflict.clone();
    unenc_job.encrypt_archives = true;
    unenc_job.jobs[0].compression.encrypt = false;
    unenc_job.jobs[0].compression.format = ArchiveFormat::None;
    let unenc_res = archive_postgres_wal_segment_with_backend(
        &unenc_job,
        &backend,
        None,
        &catalog,
        &wal_path,
        "000000010000000000000006",
        "pg_cluster",
        None,
        WormProtectionLevel::Configured,
        OperationId::new(),
        None,
    )
    .await
    .unwrap();
    assert!(!unenc_res.already_archived);
    assert!(
        unenc_res
            .archive_file_name
            .as_deref()
            .unwrap()
            .ends_with(".wal")
    );

    // 4. Multi-file physical pg_basebackup rejects ArchiveFormat::None cleanly.
    struct FakePhysicalBaseProducer;
    #[async_trait]
    impl BackupProducer for FakePhysicalBaseProducer {
        async fn produce_backup(
            &self,
            database_name: &str,
            _backup_kind: BackupKind,
            _copy_only: bool,
            staging_dir: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            let base = staging_dir.join("base.tar");
            let man = staging_dir.join("backup_manifest");
            std::fs::write(&base, b"tar-bytes").unwrap();
            std::fs::write(&man, b"{}").unwrap();
            Ok(ProducedBackup {
                engine: DatabaseEngine::PostgreSql,
                database_name: database_name.to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                local_file_path: base,
                sidecar_files: vec![man],
                original_file_name: "base.tar".to_string(),
                original_size_bytes: 9,
                mssql_lsn: None,
                source_id: None,
                pg_globals_status: None,
                pg_pitr: Some(db2worm_core::PgPitrMetadata {
                    timeline_id: 1,
                    start_wal: Some("000000010000000000000004".to_string()),
                    stop_wal: Some("000000010000000000000004".to_string()),
                    wal_segment_name: None,
                    auxiliary_file_name: None,
                    wal_segsize_bytes: Some(16 * 1024 * 1024),
                    last_commit_utc: None,
                    total_uncompressed_bytes: Some(11),
                    system_identifier: None,
                    wal_commits_inspected: false,
                }),
            })
        }
    }
    let reject_raw = execute_backup_pipeline_with_options(
        &cfg,
        &FakePhysicalBaseProducer,
        None,
        &backend,
        &catalog,
        "pg_cluster",
        BackupKind::Full,
        false,
        64,
        None,
        WormProtectionLevel::Configured,
        &DiskGuardConfig::with_min_free_gb(0, 100),
        &PipelineExecutionOptions {
            archive_format: ArchiveFormat::None,
            ..Default::default()
        },
    )
    .await;
    assert!(reject_raw.is_err());
}

#[test]
fn observed_tailscale_link_state_roundtrips_and_handles_missing_or_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    assert!(load_observed_tailscale_link_state(dir.path()).is_none());

    let state = ObservedTailscaleLinkState {
        checked_at_utc: Utc::now(),
        target_ip: "100.64.0.10".to_string(),
        target_peer_hostname: Some("backup-nas".to_string()),
        link_mode_label: "Direct (203.0.113.25:41641)".to_string(),
        is_direct: true,
        is_relayed: false,
        derp_region: None,
        direct_endpoint: Some("203.0.113.25:41641".to_string()),
        require_direct_link: true,
    };
    save_observed_tailscale_link_state(dir.path(), &state);
    let loaded = load_observed_tailscale_link_state(dir.path()).expect("state loaded");
    assert_eq!(loaded.target_ip, "100.64.0.10");
    assert!(loaded.is_direct);
    assert!(!loaded.is_relayed);
    assert!(loaded.require_direct_link);

    // Config-scoped reader accepts matching target IP and ignores mismatched or OfflineLan configs.
    let mut matching_cfg = DaemonConfig {
        data_dir: dir.path().to_path_buf(),
        network_profile: NetworkProfile::TailscaleStrict,
        tailscale_target_ip: Some("100.64.0.10".to_string()),
        ..Default::default()
    };
    matching_cfg.storage.smb_unc = Some(r"\\100.64.0.10\sqlbackup".to_string());
    assert!(load_observed_tailscale_link_state_for_config(&matching_cfg).is_some());

    let mut other_ip_cfg = matching_cfg.clone();
    other_ip_cfg.tailscale_target_ip = Some("100.65.162.99".to_string());
    other_ip_cfg.storage.smb_unc = Some(r"\\100.65.162.99\sqlbackup".to_string());
    assert!(load_observed_tailscale_link_state_for_config(&other_ip_cfg).is_none());

    let mut offline_cfg = matching_cfg;
    offline_cfg.network_profile = NetworkProfile::OfflineLan;
    assert!(load_observed_tailscale_link_state_for_config(&offline_cfg).is_none());

    std::fs::write(dir.path().join(TAILSCALE_LINK_STATE_FILE), b"{not-json").unwrap();
    assert!(load_observed_tailscale_link_state(dir.path()).is_none());
}

/// Reports two streams once the first chunk was written, like the SMB3 backend.
struct TelemetryBackend {
    inner: LocalStorageBackend,
    streams: std::sync::atomic::AtomicU8,
}

#[async_trait]
impl StorageBackend for TelemetryBackend {
    async fn ensure_dir(&self, d: &str) -> Result<(), StorageError> {
        self.inner.ensure_dir(d).await
    }
    async fn list_dir(&self, d: &str) -> Result<Vec<db2worm_storage::RemoteEntry>, StorageError> {
        self.inner.list_dir(d).await
    }
    async fn write_file_from_local(&self, l: &Path, r: &str) -> Result<u64, StorageError> {
        self.inner.write_file_from_local(l, r).await
    }
    async fn write_bytes(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
        self.inner.write_bytes(r, d).await
    }
    async fn read_bytes(&self, r: &str) -> Result<Vec<u8>, StorageError> {
        self.inner.read_bytes(r).await
    }
    async fn compute_remote_sha256(&self, r: &str) -> Result<(String, u64), StorageError> {
        self.inner.compute_remote_sha256(r).await
    }
    async fn file_size(&self, r: &str) -> Result<Option<u64>, StorageError> {
        self.inner.file_size(r).await
    }
    async fn rename_no_replace(&self, f: &str, t: &str) -> Result<(), StorageError> {
        self.inner.rename_no_replace(f, t).await
    }
    async fn overwrite_existing(&self, r: &str, d: &[u8]) -> Result<(), StorageError> {
        self.inner.overwrite_existing(r, d).await
    }
    async fn delete_file(&self, r: &str) -> Result<(), StorageError> {
        self.inner.delete_file(r).await
    }
    async fn transport_telemetry(&self) -> Option<db2worm_storage::StorageTransferTelemetry> {
        let active_streams = self.streams.load(Ordering::SeqCst);
        Some(db2worm_storage::StorageTransferTelemetry {
            protocol: "smb3".to_string(),
            dialect: Some("SMB 3.1.1".to_string()),
            encryption_cipher: None,
            large_mtu: Some(true),
            effective_chunk_bytes: usize::from(active_streams) * 512 * 1024,
            active_streams,
            resumes_used: 0,
        })
    }
}

#[tokio::test]
async fn transport_badge_follows_a_running_upload() {
    let dir = tempdir().unwrap();
    let backend = TelemetryBackend {
        inner: LocalStorageBackend::new(dir.path()).unwrap(),
        streams: std::sync::atomic::AtomicU8::new(0),
    };
    let coord = crate::JobCoordinator::new();
    let op = OperationId::new();
    coord.record_job_entry(
        op,
        crate::BackgroundJobStatus::new_queued(
            op,
            crate::ScheduledAction::FullRegular,
            None,
            None,
            true,
        ),
    );
    let progress = coord.make_progress_handle(op, crate::JobCancelHandle::new());
    let badge = || {
        coord
            .job_status_with_live_stats(&op.to_string())
            .unwrap()
            .transport_detail
            .unwrap()
    };
    let upload = async {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(badge(), "SMB 3.1.1 · negotiating");
        backend.streams.store(2, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert_eq!(badge(), "SMB 3.1.1 · 1024 KiB × 2 stream(s)");
        7
    };
    assert_eq!(
        with_live_transport_badge(&backend, Some(&progress), upload).await,
        7
    );
    assert_eq!(
        with_live_transport_badge(&backend, None, async { 8 }).await,
        8
    );
}

#[tokio::test]
async fn network_path_follows_the_link_during_an_upload() {
    let coord = crate::JobCoordinator::new();
    let op = OperationId::new();
    coord.record_job_entry(
        op,
        crate::BackgroundJobStatus::new_queued(
            op,
            crate::ScheduledAction::FullRegular,
            None,
            None,
            true,
        ),
    );
    let progress = coord.make_progress_handle(op, crate::JobCancelHandle::new());
    progress.set_network_path(Some("DERP Relay (fra)".to_string()), true);
    let status = || coord.job_status_with_live_stats(&op.to_string()).unwrap();
    let direct = AtomicBool::new(false);
    let observe = || async {
        direct
            .load(Ordering::SeqCst)
            .then(|| TailscaleLinkMode::Direct {
                endpoint: "203.0.113.25:41641".to_string(),
            })
    };
    let upload = async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(status().network_relayed);
        direct.store(true, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!status().network_relayed);
        7
    };
    let interval = std::time::Duration::from_millis(50);
    let (out, label) = with_live_network_path(Some(&progress), interval, observe, upload).await;
    assert_eq!(out, 7);
    assert_eq!(label.as_deref(), Some("Direct (203.0.113.25:41641)"));

    // Without an observation the caller keeps the path of the check before the job.
    let (_, label) = with_live_network_path(None, interval, || async { None }, async {}).await;
    assert_eq!(label, None);
}

struct CopyFixture {
    dir: tempfile::TempDir,
    cfg: DaemonConfig,
    catalog: Mutex<CatalogStore>,
    options: PipelineExecutionOptions,
}

impl CopyFixture {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            network_profile: NetworkProfile::OfflineLan,
            encrypt_archives: false,
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("nas"));
        std::fs::create_dir_all(dir.path().join("nas")).unwrap();
        let options = PipelineExecutionOptions {
            archive_format: ArchiveFormat::None,
            preflight_already_verified: true,
            local_copy: Some(LocalCopyTarget {
                root: dir.path().join("copies"),
                subfolder_per_database: true,
                retention_days: None,
                ..Default::default()
            }),
            ..Default::default()
        };
        Self {
            catalog: Mutex::new(CatalogStore::open_in_memory().unwrap()),
            dir,
            cfg,
            options,
        }
    }

    fn nas(&self) -> LocalStorageBackend {
        LocalStorageBackend::new(self.dir.path().join("nas")).unwrap()
    }

    async fn run(
        &self,
        backend: &dyn StorageBackend,
        copy_only: bool,
    ) -> Result<BackupJobOutcome, PipelineError> {
        execute_backup_pipeline_with_options(
            &self.cfg,
            &MockProducer {
                payload: b"payload".to_vec(),
            },
            None,
            backend,
            &self.catalog,
            "shop",
            BackupKind::Full,
            copy_only,
            7,
            None,
            WormProtectionLevel::Standard,
            &DiskGuardConfig::with_min_free_gb(0, 100),
            &self.options,
        )
        .await
    }

    async fn replay(&self) -> (Result<usize, PipelineError>, Vec<(String, String)>) {
        let mut copy_errors = Vec::new();
        let replayed = replay_pending_uploads_with_options(
            &self.cfg,
            None,
            &self.nas(),
            &self.catalog,
            Some("shop"),
            None,
            None,
            WormProtectionLevel::Standard,
            None,
            None,
            false,
            &mut copy_errors,
        )
        .await;
        (replayed, copy_errors)
    }

    fn copied_archives(&self) -> usize {
        std::fs::read_dir(self.dir.path().join("copies/shop/FULL")).map_or(0, |dir| {
            dir.filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                name.to_string_lossy().ends_with(".bak")
            })
            .count()
        })
    }

    fn has_copy_alarm(&self) -> bool {
        self.catalog
            .lock()
            .unwrap()
            .list_audit_events(None, 20)
            .unwrap()
            .iter()
            .any(|e| e.action == "backup.local_copy_failed")
    }

    /// A file where the copy folder should be.
    fn block_copy_folder(&self) {
        std::fs::write(self.dir.path().join("copies"), b"not a folder").unwrap();
    }
}

#[tokio::test]
async fn second_copy_survives_an_unreachable_nas_and_the_upload_follows() {
    let fx = CopyFixture::new();
    let offline = OfflineStorage::new("NAS is off");
    let err = fx.run(&offline, false).await.unwrap_err();
    let PipelineError::OnlyLocalCopy { path, source } = &err else {
        panic!("unexpected error: {err}");
    };
    assert!(path.is_file());
    assert!(matches!(**source, PipelineError::Storage(_)));
    assert!(err.to_string().contains("NAS is off"), "{err}");
    assert_eq!(fx.copied_archives(), 1);

    let pending = list_pending_uploads(&fx.cfg.data_dir, Some("shop"));
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].local_copy, None, "the copy is already there");
    assert_eq!(fx.replay().await.0.unwrap(), 1);
    assert!(list_pending_uploads(&fx.cfg.data_dir, None).is_empty());

    // A copy-only FULL does not wait for the upload, so its working files go at once.
    let err = fx.run(&offline, true).await.unwrap_err();
    assert!(matches!(err, PipelineError::OnlyLocalCopy { .. }));
    assert_eq!(fx.copied_archives(), 2);
    assert!(list_pending_uploads(&fx.cfg.data_dir, None).is_empty());
}

#[tokio::test]
async fn failed_second_copy_is_reported_and_does_not_harm_the_backup() {
    let fx = CopyFixture::new();
    fx.block_copy_folder();
    let outcome = fx.run(&fx.nas(), false).await.unwrap();
    let detail = outcome.local_copy_error.unwrap();
    assert!(detail.contains("copies"), "{detail}");
    assert!(outcome.staging_cleaned);
    assert!(fx.has_copy_alarm());

    std::fs::remove_file(fx.dir.path().join("copies")).unwrap();
    let outcome = fx.run(&fx.nas(), false).await.unwrap();
    assert_eq!(outcome.local_copy_error, None);
    assert_eq!(fx.copied_archives(), 1);
}

#[tokio::test]
async fn replay_makes_the_missing_second_copy() {
    for is_blocked in [false, true] {
        let fx = CopyFixture::new();
        fx.block_copy_folder();
        let err = fx
            .run(&OfflineStorage::new("NAS is off"), false)
            .await
            .unwrap_err();
        assert!(matches!(err, PipelineError::Storage(_)), "{err}");
        let pending = list_pending_uploads(&fx.cfg.data_dir, None);
        assert_eq!(pending[0].local_copy, fx.options.local_copy);

        if !is_blocked {
            std::fs::remove_file(fx.dir.path().join("copies")).unwrap();
        }
        // A second upload that cannot work must not hide the missing copy of the first one.
        let mut broken = pending[0].clone();
        broken.backup_id = BackupId::new();
        broken.created_at_utc += chrono::Duration::hours(1);
        broken.manifest = None;
        broken.local_archive_path = None;
        broken.local_native_path = fx.dir.path().join("gone.bak");
        save_pending_record(&fx.cfg.data_dir, &broken).unwrap();
        let (replayed, copy_errors) = fx.replay().await;
        assert!(replayed.is_err());
        assert_eq!(copy_errors.len(), usize::from(is_blocked));
        assert!(copy_errors.iter().all(|(name, _)| name == "shop"));
        assert_eq!(fx.copied_archives(), usize::from(!is_blocked));
    }
}

fn real_request(data_dir: &Path, job_id: &str) -> crate::real_benchmark::RealBenchmarkRequest {
    let request = crate::real_benchmark::RealBenchmarkRequest {
        id: OperationId::new(),
        job_id: job_id.to_string(),
        job_name: "Shop".to_string(),
        requested_at_utc: Utc::now(),
        full: false,
        sample_mib: 4,
        threads: Some(2),
        priority: crate::jobs::CompressionPriority::BelowNormal,
        encrypted: false,
        include_lzlab: false,
        upload_mbit_s: None,
        problem: None,
    };
    std::fs::create_dir_all(data_dir).unwrap();
    request.save(data_dir).unwrap();
    request
}

#[tokio::test]
async fn full_backup_hands_a_sample_to_the_waiting_benchmark() {
    use crate::real_benchmark::{RealBenchmarkRequest, RealSampleSlot};
    let mut fixture = CopyFixture::new();
    fixture.options.local_copy = None;
    let data_dir = fixture.cfg.data_dir.clone();
    let request = real_request(&data_dir, "shop-job");
    assert!(RealSampleSlot::for_job(&data_dir, "other-job").is_none());

    let slot = Arc::new(RealSampleSlot::for_job(&data_dir, "SHOP-JOB").unwrap());
    let coordinator = crate::JobCoordinator::default();
    fixture.options.progress = Some(
        coordinator
            .uncancellable_progress(OperationId::new())
            .with_real_sample(Some(Arc::clone(&slot))),
    );
    // Without a sample, the request stays for the next backup.
    assert!(slot.finish().is_none());
    fixture.run(&fixture.nas(), true).await.unwrap();

    let (handed_over, sample) = slot.finish().unwrap();
    assert_eq!(handed_over, request);
    assert_eq!(sample.backup.database, "shop");
    assert_eq!(sample.backup.size_bytes, 7);
    assert_eq!(std::fs::read(&sample.path).unwrap(), b"payload");
    assert!(RealBenchmarkRequest::load(&data_dir).is_none());

    // The copy holds customer data and must not outlive the measurement.
    let path = sample.path.clone();
    drop(sample);
    assert!(!path.parent().unwrap().exists());
}

fn real_backup(database: &str, size_bytes: u64) -> crate::real_benchmark::RealBackupInfo {
    crate::real_benchmark::RealBackupInfo {
        database: database.to_string(),
        engine: DatabaseEngine::MsSql,
        source_id: None,
        size_bytes,
    }
}

#[tokio::test]
async fn cancelled_or_failed_sample_never_starts_a_benchmark() {
    use crate::real_benchmark::{RealBenchmarkRequest, RealSampleSlot};
    let dir = tempdir().unwrap();
    let backup = dir.path().join("shop_FULL.bak");
    std::fs::write(&backup, b"payload").unwrap();

    real_request(dir.path(), "job");
    let slot = RealSampleSlot::for_job(dir.path(), "job").unwrap();
    slot.offer(&backup, real_backup("shop", 7), u64::MAX / 2);
    assert!(slot.finish().is_none());
    let waiting = RealBenchmarkRequest::load(dir.path()).unwrap();
    assert!(waiting.problem.unwrap().contains("free disk space"));

    let slot = RealSampleSlot::for_job(dir.path(), "job").unwrap();
    slot.offer(&backup, real_backup("shop", 7), 0);
    assert!(RealBenchmarkRequest::remove(dir.path()).unwrap());
    assert!(!RealBenchmarkRequest::remove(dir.path()).unwrap());
    assert!(slot.finish().is_none());
    let left = std::fs::read_dir(dir.path().join("benchmark_tmp")).unwrap();
    assert_eq!(left.count(), 0);
}

#[tokio::test]
async fn real_measurement_queues_behind_another_benchmark() {
    use crate::real_benchmark::RealSampleSlot;
    let dir = tempdir().unwrap();
    let cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        ..Default::default()
    };
    real_request(&cfg.data_dir, "job");
    let slot = RealSampleSlot::for_job(&cfg.data_dir, "job").unwrap();
    let backup = dir.path().join("shop_FULL.bak");
    std::fs::write(&backup, b"payload").unwrap();
    slot.offer(&backup, real_backup("shop", 7), 0);
    let (request, sample) = slot.finish().unwrap();
    let path = sample.path.clone();
    let state = Arc::new(crate::AppState::new_with_token(
        cfg,
        CatalogStore::open_in_memory().unwrap(),
        dir.path().join("db2worm.toml"),
        None,
    ));
    state.coordinator.spawn_progress_task(
        Arc::clone(&state),
        crate::ScheduledAction::RestoreTest,
        "benchmark:compression".to_string(),
        "Compression benchmark".to_string(),
        true,
        |_, _, _| std::future::pending(),
    );
    crate::web::spawn_real_benchmark(&state, &request, sample);
    assert_eq!(state.coordinator.running_jobs_count(), 2);
    assert!(path.exists());
}

#[tokio::test]
async fn job_with_several_databases_measures_the_largest_one() {
    use crate::real_benchmark::RealSampleSlot;
    let dir = tempdir().unwrap();
    real_request(dir.path(), "job");
    let slot = RealSampleSlot::for_job(dir.path(), "job").unwrap();
    for (name, size) in [("small", 100), ("large", 5_000), ("medium", 900)] {
        let backup = dir.path().join(format!("{name}.bak"));
        std::fs::write(&backup, vec![7u8; size]).unwrap();
        slot.offer(&backup, real_backup(name, size as u64), 0);
    }
    let (_, sample) = slot.finish().unwrap();
    assert_eq!(sample.backup.database, "large");
    let left = std::fs::read_dir(dir.path().join("benchmark_tmp")).unwrap();
    assert_eq!(left.count(), 1);
}

#[tokio::test]
async fn emergency_folder_is_only_used_when_the_upload_fails() {
    let mut fx = CopyFixture::new();
    fx.options.local_copy.as_mut().unwrap().only_on_failure = true;
    fx.run(&fx.nas(), false).await.unwrap();
    assert_eq!(fx.copied_archives(), 0);

    let offline = OfflineStorage::new("NAS is off");
    let err = fx.run(&offline, false).await.unwrap_err();
    assert!(matches!(err, PipelineError::OnlyLocalCopy { .. }), "{err}");
    assert_eq!(fx.copied_archives(), 1);

    // A copy that failed during the outage is not needed any more once the upload worked.
    std::fs::remove_dir_all(fx.dir.path().join("copies")).unwrap();
    assert_eq!(fx.replay().await.0.unwrap(), 1);
    fx.block_copy_folder();
    fx.run(&offline, false).await.unwrap_err();
    std::fs::remove_file(fx.dir.path().join("copies")).unwrap();
    let (replayed, copy_errors) = fx.replay().await;
    assert_eq!(replayed.unwrap(), 1);
    assert!(copy_errors.is_empty());
    assert_eq!(fx.copied_archives(), 0);
}

#[tokio::test]
async fn history_records_the_upload_and_the_second_copy_separately() {
    use crate::run_profile::{RunKind, RunStep};
    let mut fx = CopyFixture::new();
    fn start(fx: &mut CopyFixture) -> crate::CommandRun {
        let action = crate::scheduler::ScheduledAction::FullRegular;
        let run = crate::CommandRun::start(OperationId::new(), action, RunKind::Backup, None);
        fx.options.progress = Some(run.progress());
        run
    }
    let step = |run: &crate::CommandRun, phase: &str| -> RunStep {
        let steps = run.recorder.snapshot().steps;
        steps.into_iter().rev().find(|s| s.phase == phase).unwrap()
    };
    let is_done = |step: &RunStep| step.error.is_none() && step.bytes.is_some_and(|b| b > 0);
    let offline = OfflineStorage::new("NAS is off");

    let run = start(&mut fx);
    fx.run(&fx.nas(), false).await.unwrap();
    assert!(is_done(&step(&run, "uploading")));
    assert!(is_done(&step(&run, "local_copy")));

    let run = start(&mut fx);
    fx.run(&offline, true).await.unwrap_err();
    let upload = step(&run, "uploading");
    assert!(upload.error.unwrap().contains("NAS is off"));
    assert_eq!(upload.bytes, None);
    assert!(is_done(&step(&run, "local_copy")));

    std::fs::remove_dir_all(fx.dir.path().join("copies")).unwrap();
    fx.block_copy_folder();
    let run = start(&mut fx);
    fx.run(&fx.nas(), false).await.unwrap();
    assert!(is_done(&step(&run, "uploading")));
    let copy = step(&run, "local_copy");
    assert!(copy.error.unwrap().contains("copies"));
    assert_eq!(copy.bytes, None);
}
