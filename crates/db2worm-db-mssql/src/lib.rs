pub mod chain;
#[cfg(feature = "client")]
pub mod client;
pub mod config;
pub mod error;
pub mod maintenance;
pub mod sql;

pub use chain::{
    BackupHeaderInfo, BestReachablePlan, RestorePlan, resolve_best_reachable_chain,
    resolve_restore_chain,
};
#[cfg(feature = "client")]
pub use client::{BackupCommit, MsSqlClient};
pub use config::{DEFAULT_MSSQL_PORT, MsSqlAuth, MsSqlConfig};
pub use error::MsSqlError;
pub use maintenance::{
    MSDB_SLICE_DAYS, MsSqlReadinessIssue, evaluate_database_readiness, plan_msdb_weekly_slices,
};
pub use sql::{
    CheckDbIssue, CheckDbReport, DB_FILE_ALLOCATIONS_QUERY, DatabaseInfo, ForeignBackupRecord,
    MSDB_BACKUP_FILELIST_QUERY, MSDB_BACKUP_HEADER_QUERY, MSDB_METADATA_PERMS_QUERY,
    MsSqlBackupOptions, MsSqlDbFileAllocation, MsSqlMetadataPermissions, MsSqlStepRecovery,
    MsSqlVolumeInfo, RESTORE_TEST_EXTENDED_PROPERTY_NAME, SERVER_UTC_OFFSET_COLUMN,
    SERVER_UTC_OFFSET_QUERY, SqlCompressionArg, SqlServiceInfo, StatementProgress, TargetDbState,
    VOLUME_FREE_SPACE_QUERY, build_foreign_backups_query,
    build_mssql_check_restore_test_marker_sql, build_mssql_checkdb_sql, build_mssql_drop_db_sql,
    build_mssql_kick_sessions_sql, build_mssql_mark_restore_test_sql, build_mssql_promote_sql,
    build_mssql_restore_step_sql, build_mssql_restore_step_sql_with_checksum,
    build_relocate_dest_path, build_relocate_file_stem, build_sql_like_prefix_pattern,
    convert_backup_window_to_utc, decode_backup_type_code, decode_msdb_backup_type_char,
    derive_linux_volume_dir, evaluate_checkdb_rows, explain_checkdb_error,
    format_mssql_actionable_error, grant_restore_role_sql, is_checkdb_corruption_row,
    naive_server_local_to_utc, quote_ident, quote_literal, standby_login_script,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::NaiveDate;
    use db2worm_core::BackupKind;

    use super::*;

    #[test]
    fn checkdb_errors_from_missing_rights_name_the_fix() {
        let denied = "Token error: 'no access' (code: 916, state: 2, class: 14)";
        let explained = explain_checkdb_error(denied, "a]b");
        assert!(explained.contains("ALTER SERVER ROLE [sysadmin] ADD MEMBER [a]]b];"));
        assert!(explained.contains(denied));
        let other = "Token error: 'disk' (code: 9160, state: 1, class: 16)";
        assert_eq!(explain_checkdb_error(other, "x"), other);
    }

    #[test]
    fn standby_login_script_quotes_the_password_and_spares_foreign_logins() {
        let id = std::process::id();
        let mut password = id.to_string();
        password.push('\'');
        let sql = standby_login_script("db2worm_standby2", Some(&password)).unwrap();
        assert!(sql.starts_with("USE [master];"));
        assert!(sql.contains(&format!(
            "CREATE LOGIN [db2worm_standby2] WITH PASSWORD = N'{id}''';"
        )));
        assert!(!sql.contains('{'));
        let guide = standby_login_script("db2worm_standby2", None).unwrap();
        assert!(guide.contains("WITH PASSWORD = N'CHANGE_ME_STRONG_PASSWORD';"));
        for login in ["sa", "", "erp", "db2worm]; DROP LOGIN [sa", "db2worm'"] {
            assert!(standby_login_script(login, None).is_err(), "{login}");
        }
    }

    #[test]
    fn quotes_sql_identifiers_literals_and_validates_tls_and_header_decoders() {
        assert_eq!(quote_ident("eazybusiness").unwrap(), "[eazybusiness]");
        assert_eq!(quote_ident("bad]name").unwrap(), "[bad]]name]");
        assert!(quote_ident("").is_err());
        assert!(quote_ident("null\0byte").is_err());
        // sqlcmd `!!` newline OS command injection must be blocked (#48)
        assert!(quote_ident("db\n!!calc.exe").is_err());
        assert!(quote_ident("db\r\n!!whoami").is_err());

        assert_eq!(
            quote_literal(r"C:\SQLBackup\o'clock.bak").unwrap(),
            r"N'C:\SQLBackup\o''clock.bak'"
        );
        assert!(quote_literal("").is_err());
        assert!(quote_literal("bad\0path").is_err());
        assert!(quote_literal("a.bak'\n!!whoami\n--").is_err());

        // TLS validation enabled by default (#48), opt-in trust & CA cert supported
        let sql_cfg = MsSqlConfig::with_sql_login(
            "127.0.0.1",
            Some(DEFAULT_MSSQL_PORT),
            None,
            "backup_svc",
            db2worm_core::SecretString::new("pw"),
        );
        assert_eq!(sql_cfg.port, Some(1433));
        assert!(!sql_cfg.trust_server_certificate);
        let trusted = sql_cfg
            .clone()
            .with_trust_server_certificate(true)
            .with_ca_cert_path("/etc/ssl/sql-ca.pem");
        assert!(trusted.trust_server_certificate);
        assert!(trusted.ca_cert_path.is_some());

        let win_cfg =
            MsSqlConfig::with_windows_integrated("127.0.0.1", None, Some("WAWI".to_string()));
        assert_eq!(win_cfg.instance_name.as_deref(), Some("WAWI"));
        assert!(!win_cfg.trust_server_certificate);
        assert!(matches!(win_cfg.auth, MsSqlAuth::WindowsIntegrated));

        // BackupType i16 decoding (#5)
        assert_eq!(
            decode_backup_type_code(1, "f.bak").unwrap(),
            BackupKind::Full
        );
        assert_eq!(
            decode_backup_type_code(2, "l.trn").unwrap(),
            BackupKind::Log
        );
        assert_eq!(
            decode_backup_type_code(5, "d.bak").unwrap(),
            BackupKind::Diff
        );
        assert!(decode_backup_type_code(4, "x.bak").is_err());

        // Server local datetime -> UTC conversion (#22/#41)
        let local_cest = NaiveDate::from_ymd_opt(2026, 7, 15)
            .unwrap()
            .and_hms_opt(14, 30, 0)
            .unwrap();
        let utc_dt = naive_server_local_to_utc(local_cest, 120);
        assert_eq!(utc_dt.to_rfc3339(), "2026-07-15T12:30:00+00:00");

        // DST fall-back & spring-forward backup window conversion (#23)
        let fb_start = NaiveDate::from_ymd_opt(2026, 10, 25)
            .unwrap()
            .and_hms_opt(2, 50, 0)
            .unwrap();
        let fb_finish = NaiveDate::from_ymd_opt(2026, 10, 25)
            .unwrap()
            .and_hms_opt(2, 10, 0)
            .unwrap();
        let (s_utc, f_utc) = convert_backup_window_to_utc(fb_start, fb_finish, 120, 60);
        assert_eq!(s_utc.to_rfc3339(), "2026-10-25T00:50:00+00:00");
        assert_eq!(f_utc.to_rfc3339(), "2026-10-25T01:10:00+00:00");
        // Single-offset fall-back header clamps start <= finish.
        let (cs, cf) = convert_backup_window_to_utc(fb_start, fb_finish, 60, 60);
        assert_eq!(cs, cf);
        // Spring-forward where pre-offset was sampled just before jump (+60) and start fell after (+120).
        let sf_start = NaiveDate::from_ymd_opt(2026, 3, 29)
            .unwrap()
            .and_hms_opt(3, 1, 0)
            .unwrap();
        let sf_finish = NaiveDate::from_ymd_opt(2026, 3, 29)
            .unwrap()
            .and_hms_opt(3, 5, 0)
            .unwrap();
        let (sfs, sff) = convert_backup_window_to_utc(sf_start, sf_finish, 60, 120);
        assert_eq!(sfs.to_rfc3339(), "2026-03-29T01:01:00+00:00");
        assert_eq!(sff.to_rfc3339(), "2026-03-29T01:05:00+00:00");

        // Shared CHECKDB corruption predicate ignores Level <= 10 informational rows (#36).
        assert!(!is_checkdb_corruption_row(10, None));
        assert!(!is_checkdb_corruption_row(10, Some("  ")));
        assert!(is_checkdb_corruption_row(16, None));
        assert!(is_checkdb_corruption_row(
            10,
            Some("repair_allow_data_loss")
        ));

        // LIKE prefix pattern handles POSIX root, forward-slash Windows paths, and backslash paths (#36).
        assert_eq!(build_sql_like_prefix_pattern("/"), "/%");
        assert_eq!(build_sql_like_prefix_pattern("C:/staging"), "C:/staging/%");
        assert_eq!(
            build_sql_like_prefix_pattern("C:\\staging"),
            "C:\\staging\\%"
        );
        assert_eq!(build_sql_like_prefix_pattern(""), "%");

        // SQL LIKE prefix escaping with directory boundary separator (#35, #103)
        assert_eq!(
            build_sql_like_prefix_pattern(r"C:\SQL_Backup\100%[a]!\"),
            r"C:\SQL!_Backup\100!%![a]!!\%"
        );
        assert_eq!(
            build_sql_like_prefix_pattern(r"C:\staging"),
            r"C:\staging\%"
        );
        assert_eq!(
            build_sql_like_prefix_pattern("/var/opt/mssql/staging"),
            "/var/opt/mssql/staging/%"
        );

        // SqlServiceInfo::account_class & MsSqlBackupOptions::default coverage (#104)
        let make_svc = |acct: &str| SqlServiceInfo {
            service_name: "MSSQLSERVER".to_string(),
            service_account: acct.to_string(),
            status: "Running".to_string(),
            startup_type: "Automatic".to_string(),
        };
        assert_eq!(
            make_svc(r"NT Service\MSSQLSERVER").account_class(),
            "NT Service (virtual account)"
        );
        assert_eq!(make_svc("LocalSystem").account_class(), "LocalSystem");
        assert_eq!(make_svc("SYSTEM").account_class(), "LocalSystem");
        assert_eq!(
            make_svc(r"NT AUTHORITY\NetworkService").account_class(),
            "NetworkService"
        );
        assert_eq!(
            make_svc(r"NT AUTHORITY\Local Service").account_class(),
            "LocalService"
        );
        assert_eq!(make_svc("").account_class(), "unspecified");
        assert_eq!(
            make_svc(r"CORP\svc_sql").account_class(),
            "custom domain/local account"
        );
        let def_opts = MsSqlBackupOptions::default();
        assert!(!def_opts.copy_only);
        assert_eq!(def_opts.compression, SqlCompressionArg::DoNotCompress);
        assert!(def_opts.checksum);
        assert!(!def_opts.verify_after_backup);

        // msdb backup type decoder & metadata permissions helper
        assert_eq!(
            decode_msdb_backup_type_char("D", "full.bak").unwrap(),
            BackupKind::Full
        );
        assert_eq!(
            decode_msdb_backup_type_char(" i ", "diff.bak").unwrap(),
            BackupKind::Diff
        );
        assert_eq!(
            decode_msdb_backup_type_char("L", "log.trn").unwrap(),
            BackupKind::Log
        );
        assert!(decode_msdb_backup_type_char("X", "bad.bak").is_err());

        let lp_perms = MsSqlMetadataPermissions {
            can_read_backupset: true,
            can_read_mediafamily: true,
            can_read_backupfile: true,
            can_create_db: false,
        };
        assert!(lp_perms.can_read_msdb_metadata());
        assert!(
            !MsSqlMetadataPermissions {
                can_read_backupfile: false,
                ..lp_perms
            }
            .can_read_msdb_metadata()
        );
        assert!(MSDB_BACKUP_HEADER_QUERY.contains("msdb.dbo.backupset"));
        assert!(MSDB_BACKUP_HEADER_QUERY.contains("last_recovery_fork_guid AS recovery_fork_id"));
        assert!(!MSDB_BACKUP_HEADER_QUERY.contains("bs.recovery_fork_id"));
        assert!(MSDB_BACKUP_FILELIST_QUERY.contains("msdb.dbo.backupfile"));
        assert!(MSDB_METADATA_PERMS_QUERY.contains("CREATE ANY DATABASE"));

        // Actionable error translation (Windows OS Error 5, Linux EACCES, CREATE DATABASE 262, BACKUP denied)
        let win_acl = format_mssql_actionable_error(
            "Token error: 'Cannot open backup device 'C:\\ProgramData\\DB2WORM\\data\\staging\\x.bak'. Operating system error 5(Zugriff verweigert).' (code: 3201)",
            "eazybusiness",
            r"C:\ProgramData\DB2WORM\data\staging",
            Some(r"NT SERVICE\MSSQL$WAWISERVER"),
            true,
        )
        .unwrap();
        assert!(win_acl.contains("icacls 'C:\\ProgramData\\DB2WORM\\data\\staging' /grant 'NT SERVICE\\MSSQL$WAWISERVER:(OI)(CI)M'"));

        let lin_acl = format_mssql_actionable_error(
            "Cannot open backup device '/var/lib/db2worm/staging/x.bak'. Operating system error 13(Permission denied).",
            "ERP",
            "/var/lib/db2worm/staging",
            None,
            false,
        )
        .unwrap();
        assert!(lin_acl.contains(
            "setfacl -m u:db2worm:rwx,u:mssql:rwx,m::rwx -d -m u:db2worm:rwx,u:mssql:rwx,m::rwx '/var/lib/db2worm/staging'"
        ));

        let create_db = format_mssql_actionable_error(
            "Token error: 'CREATE DATABASE permission denied in database 'master'.' (code: 262)",
            "eazybusiness",
            r"C:\ProgramData\DB2WORM\data\staging",
            None,
            true,
        )
        .unwrap();
        assert!(create_db.contains("msdb.dbo.backupfile"));
        assert!(create_db.contains("never grant `dbcreator`"));

        let backup_denied = format_mssql_actionable_error(
            "BACKUP DATABASE permission denied in database 'UNICORN2'.",
            "UNICORN2",
            r"C:\ProgramData\DB2WORM\data\staging",
            None,
            true,
        )
        .unwrap();
        assert!(backup_denied.contains("db_backupoperator"));
        assert!(backup_denied.contains("[UNICORN2]"));

        assert!(
            format_mssql_actionable_error(
                "Some unrelated network timeout",
                "db",
                "/s",
                None,
                false
            )
            .is_none()
        );
    }

    #[test]
    fn live_restore_step_sql_target_state_and_checkdb_evaluation() {
        assert_eq!(
            TargetDbState::from_sys_databases("ONLINE", false),
            TargetDbState::Online
        );
        assert_eq!(
            TargetDbState::from_sys_databases("RESTORING", false),
            TargetDbState::Restoring
        );
        assert_eq!(
            TargetDbState::from_sys_databases("ONLINE", true),
            TargetDbState::Standby
        );
        // Non-ONLINE DB with stale is_in_standby=true must NOT report healthy Standby (#113)
        assert_eq!(
            TargetDbState::from_sys_databases("SUSPECT", true),
            TargetDbState::Other("SUSPECT".to_string())
        );
        assert_eq!(
            TargetDbState::from_sys_databases("RESTORING", true),
            TargetDbState::Restoring
        );
        assert_eq!(
            TargetDbState::from_sys_databases("SUSPECT", false),
            TargetDbState::Other("SUSPECT".to_string())
        );
        assert!(TargetDbState::Restoring.accepts_incremental_restore());
        assert!(TargetDbState::Standby.accepts_incremental_restore());
        assert!(!TargetDbState::Online.accepts_incremental_restore());
        assert!(!TargetDbState::NotFound.accepts_incremental_restore());

        let logical = vec![
            db2worm_core::MsSqlLogicalFile {
                logical_name: "ShopData".to_string(),
                physical_name: r"C:\Data\Shop.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            },
            db2worm_core::MsSqlLogicalFile {
                logical_name: "ShopData2".to_string(),
                physical_name: r"C:\Data\Shop2.ndf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            },
            db2worm_core::MsSqlLogicalFile {
                logical_name: "ShopLog".to_string(),
                physical_name: r"L:\Log\Shop.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: None,
            },
        ];
        let full_sql = build_mssql_restore_step_sql(
            "Shop_Mirror",
            BackupKind::Full,
            r"D:\Stage\Shop_FULL.bak",
            &MsSqlStepRecovery::NoRecovery,
            true,
            &logical,
            Some(r"E:\SQLData\"),
            Some(r"F:\SQLLog\"),
        )
        .unwrap();
        assert!(full_sql.contains("RESTORE DATABASE [Shop_Mirror]"));
        assert!(full_sql.contains("NORECOVERY, CHECKSUM, REPLACE"));
        assert!(full_sql.contains(r"MOVE N'ShopData' TO N'E:\SQLData\Shop_Mirror_0.mdf'"));
        assert!(full_sql.contains(r"MOVE N'ShopData2' TO N'E:\SQLData\Shop_Mirror_1.ndf'"));
        assert!(full_sql.contains(r"MOVE N'ShopLog' TO N'F:\SQLLog\Shop_Mirror_2.ldf'"));

        // Linux path separator + STANDBY undo file
        let linux_log_sql = build_mssql_restore_step_sql(
            "Shop_Mirror",
            BackupKind::Log,
            "/var/opt/mssql/stage/Shop_LOG.trn",
            &MsSqlStepRecovery::Standby {
                undo_file_path: "/var/opt/mssql/data/Shop_Mirror_standby.tuf".to_string(),
            },
            false,
            &[],
            Some("/var/opt/mssql/data"),
            None,
        )
        .unwrap();
        assert!(linux_log_sql.contains("RESTORE LOG [Shop_Mirror]"));
        assert!(linux_log_sql.contains("STANDBY = N'/var/opt/mssql/data/Shop_Mirror_standby.tuf'"));

        let rec_sql = build_mssql_restore_step_sql(
            "Shop_Check",
            BackupKind::Full,
            "/tmp/a.bak",
            &MsSqlStepRecovery::Recovery,
            false,
            &logical,
            Some("/var/opt/mssql/data/"),
            None,
        )
        .unwrap();
        assert!(rec_sql.contains("WITH RECOVERY, CHECKSUM"));
        assert!(rec_sql.contains("MOVE N'ShopData' TO N'/var/opt/mssql/data/Shop_Check_0.mdf'"));

        assert_eq!(
            build_mssql_checkdb_sql("Shop_Check").unwrap(),
            "DBCC CHECKDB ([Shop_Check]) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS;"
        );
        let drop_sql = build_mssql_drop_db_sql("Shop_Check").unwrap();
        assert!(drop_sql.starts_with("USE [master]; "));
        assert!(drop_sql.contains("DROP DATABASE [Shop_Check]"));
        let kick_sql = build_mssql_kick_sessions_sql("Shop_Mirror").unwrap();
        assert!(kick_sql.starts_with("USE [master]; "));
        assert!(kick_sql.contains("sys.dm_exec_sessions"));
        assert!(kick_sql.contains("sys.dm_tran_locks"));
        assert!(kick_sql.contains("ERROR_NUMBER() <> 6106"));
        assert!(!kick_sql.contains("SINGLE_USER"));

        let f_all = build_foreign_backups_query(None);
        assert!(f_all.contains("LEFT JOIN msdb.dbo.backupmediafamily"));
        assert!(f_all.contains("ISNULL(m.physical_device_name, N'') NOT LIKE @P2"));
        let f_diff = build_foreign_backups_query(Some(BackupKind::Diff));
        assert!(f_diff.contains("b.type = 'D'"));
        assert!(f_diff.contains("b2.type IN ('D')"));
        assert!(f_diff.contains("SELECT MAX(b2.backup_set_id)"));
        assert!(f_diff.contains("TRY_CAST(@P4 AS uniqueidentifier)"));
        let f_log = build_foreign_backups_query(Some(BackupKind::Log));
        assert!(f_log.contains("b.type = 'L'"));
        assert!(f_log.contains("b2.type IN ('D', 'I', 'L')"));
        assert!(f_log.contains("SELECT MAX(b2.backup_set_id)"));
        assert!(f_log.contains("TRY_CAST(@P4 AS uniqueidentifier)"));
        let promote_sql = build_mssql_promote_sql("Shop_Mirror").unwrap();
        assert!(
            promote_sql.starts_with("USE [master]; RESTORE DATABASE [Shop_Mirror] WITH RECOVERY;")
        );
        assert!(promote_sql.contains("SET MULTI_USER WITH ROLLBACK IMMEDIATE"));

        let check_marker_sql =
            build_mssql_check_restore_test_marker_sql("Shop_RestoreTest").unwrap();
        assert!(check_marker_sql.contains("[Shop_RestoreTest].sys.extended_properties"));
        assert!(check_marker_sql.contains(RESTORE_TEST_EXTENDED_PROPERTY_NAME));
        let mark_sql = build_mssql_mark_restore_test_sql("Shop_RestoreTest").unwrap();
        assert!(mark_sql.contains("[Shop_RestoreTest].sys.sp_addextendedproperty"));
        assert!(mark_sql.contains(RESTORE_TEST_EXTENDED_PROPERTY_NAME));
        assert!(VOLUME_FREE_SPACE_QUERY.contains("sys.dm_os_volume_stats"));
        assert!(VOLUME_FREE_SPACE_QUERY.contains("mf.physical_name"));
        assert_eq!(
            derive_linux_volume_dir("/var/opt/mssql/data/master.mdf"),
            "/var/opt/mssql/data"
        );
        assert_eq!(derive_linux_volume_dir("/master.mdf"), "/");

        // FILESTREAM (`S`), log-first `.mdf` detection, collision-free stems & conditional CHECKSUM (#122)
        let fs_logical = vec![
            db2worm_core::MsSqlLogicalFile {
                logical_name: "LogFirst".to_string(),
                physical_name: r"L:\Log.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: None,
            },
            db2worm_core::MsSqlLogicalFile {
                logical_name: "PrimaryData".to_string(),
                physical_name: r"D:\Primary.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: None,
            },
            db2worm_core::MsSqlLogicalFile {
                logical_name: "FsContainer".to_string(),
                physical_name: r"D:\FS".to_string(),
                file_type: "S".to_string(),
                size_bytes: None,
            },
        ];
        let fs_sql = build_mssql_restore_step_sql_with_checksum(
            "Sales.EU",
            BackupKind::Full,
            r"D:\Stage\a.bak",
            &MsSqlStepRecovery::NoRecovery,
            false,
            false,
            &fs_logical,
            Some(r"E:\Data"),
            Some(r"F:\Log"),
        )
        .unwrap();
        assert!(fs_sql.starts_with("USE [master]; "));
        assert!(!fs_sql.contains("CHECKSUM"));
        assert!(fs_sql.contains(".ldf'"));
        assert!(fs_sql.contains(".mdf'"));
        assert!(fs_sql.contains("_2_fs'"));
        assert_ne!(
            build_relocate_file_stem("Sales.EU"),
            build_relocate_file_stem("Sales EU")
        );

        let healthy = evaluate_checkdb_rows(
            "Shop_Check",
            vec![
                CheckDbIssue {
                    error: 0,
                    level: 0,
                    state: 0,
                    message: "CHECKDB found 0 allocation errors".to_string(),
                    repair_level: None,
                },
                // Level 10 info row with non-zero Error must NOT be flagged as corruption (#122)
                CheckDbIssue {
                    error: 8989,
                    level: 10,
                    state: 1,
                    message: "Informational CHECKDB notice".to_string(),
                    repair_level: None,
                },
            ],
        );
        assert!(healthy.passed);
        assert!(healthy.issues.is_empty());

        let repair_flagged = evaluate_checkdb_rows(
            "Shop_Check",
            vec![CheckDbIssue {
                error: 8939,
                level: 10,
                state: 1,
                message: "Repairable notice".to_string(),
                repair_level: Some("repair_rebuild".to_string()),
            }],
        );
        assert!(!repair_flagged.passed);

        let corrupt = evaluate_checkdb_rows(
            "Shop_Check",
            vec![
                CheckDbIssue {
                    error: 8939,
                    level: 16,
                    state: 98,
                    message: "Table error: Object ID 123, page (1:4096) test failed".to_string(),
                    repair_level: Some("repair_allow_data_loss".to_string()),
                },
                CheckDbIssue {
                    error: 824,
                    level: 24,
                    state: 2,
                    message: "Logical consistency-based I/O error: incorrect checksum".to_string(),
                    repair_level: None,
                },
            ],
        );
        assert!(!corrupt.passed);
        assert_eq!(corrupt.issues.len(), 2);
        assert!(corrupt.summary.contains("8939"));
        assert!(corrupt.summary.contains("repair_allow_data_loss"));
    }

    #[test]
    fn server_utc_offset_query_avoids_reserved_tsql_keyword_off() {
        let lower = SERVER_UTC_OFFSET_QUERY.to_ascii_lowercase();
        let expected_alias = format!("as {}", SERVER_UTC_OFFSET_COLUMN.to_ascii_lowercase());
        assert!(SERVER_UTC_OFFSET_QUERY.contains(&format!("AS {SERVER_UTC_OFFSET_COLUMN}")));
        assert!(lower.contains(&expected_alias));
        assert!(SERVER_UTC_OFFSET_QUERY.trim_end().ends_with(';'));
        assert!(!lower.contains("as off"));
    }

    #[cfg(feature = "client")]
    #[tokio::test]
    async fn silent_tcp_listener_times_out_instead_of_hanging_scheduler() {
        // Regression test for #60: unresponsive SQL Server TCP peer MUST time out cleanly!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        });

        let cfg = MsSqlConfig::with_sql_login(
            "127.0.0.1",
            Some(addr.port()),
            None,
            "sa",
            db2worm_core::SecretString::new("pw"),
        )
        .with_connect_timeout_secs(1);

        let started = std::time::Instant::now();
        let err = match MsSqlClient::connect(&cfg).await {
            Ok(_) => panic!("expected timeout against silent TCP listener"),
            Err(e) => e,
        };
        assert!(matches!(
            err,
            MsSqlError::Timeout {
                timeout_secs: 1,
                ..
            }
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(4));
        server.abort();
    }
}
