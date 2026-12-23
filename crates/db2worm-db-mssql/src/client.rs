use std::time::Duration;

use chrono::{NaiveDateTime, Utc};
use db2worm_core::{BackupKind, MsSqlLogicalFile};
use tiberius::{AuthMethod, Client, Config, EncryptionLevel, Row, SqlBrowser};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};
use tracing::{info, warn};
use uuid::Uuid;

use crate::chain::BackupHeaderInfo;
use crate::config::{DEFAULT_MSSQL_PORT, MsSqlAuth, MsSqlConfig};
use crate::error::MsSqlError;
use crate::sql::{
    CheckDbIssue, CheckDbReport, DB_FILE_ALLOCATIONS_QUERY, DatabaseInfo, FIXED_DRIVES_QUERY,
    FULL_CONTROL_QUERY, ForeignBackupRecord, MSDB_BACKUP_FILELIST_QUERY, MSDB_BACKUP_HEADER_QUERY,
    MSDB_METADATA_PERMS_QUERY, MsSqlBackupOptions, MsSqlDbFileAllocation, MsSqlMetadataPermissions,
    MsSqlVolumeInfo, SERVER_UTC_OFFSET_COLUMN, SERVER_UTC_OFFSET_QUERY, STATEMENT_PROGRESS_QUERY,
    SqlCompressionArg, SqlServiceInfo, StatementProgress, TargetDbState, VOLUME_FREE_SPACE_QUERY,
    build_foreign_backups_query, build_mssql_check_restore_test_marker_sql,
    build_mssql_checkdb_sql, build_mssql_drop_db_sql, build_mssql_kick_sessions_sql,
    build_mssql_mark_restore_test_sql, build_mssql_promote_sql, build_sql_like_prefix_pattern,
    convert_backup_window_to_utc, decode_backup_type_code, decode_msdb_backup_type_char,
    derive_linux_volume_dir, evaluate_checkdb_rows, grant_restore_role_sql,
    is_checkdb_corruption_row, quote_ident, quote_literal,
};

/// How sure it is that SQL Server finished a `BACKUP` when the commit hook runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupCommit {
    /// It finished, or the connection was lost and nobody can say that it did not.
    Assumed,
    /// SQL Server reported an error, but the state of the file could not be read. SQL Server removes
    /// the file of a failed backup, so an existing file means that the backup is complete.
    IfFileExists,
}

pub struct MsSqlClient {
    inner: Client<Compat<TcpStream>>,
    metadata_timeout: Duration,
    backup_timeout: Duration,
    poisoned: bool,
}

/// Strips optional `[...]` brackets around an IPv6 literal so `tiberius` TLS SNI/certificate
/// validation receives the bare host while TCP dialing uses a `(host, port)` tuple (#71).
#[must_use]
pub(crate) fn unbracket_host(host: &str) -> &str {
    let trimmed = host.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
}

impl MsSqlClient {
    pub async fn connect(cfg: &MsSqlConfig) -> Result<Self, MsSqlError> {
        let connect_timeout_secs = cfg.connect_timeout_secs.max(1);
        let connect_timeout = Duration::from_secs(connect_timeout_secs);
        let host_clean = unbracket_host(&cfg.host);
        let effective_port = cfg.port.unwrap_or(DEFAULT_MSSQL_PORT);
        let mut tcfg = Config::new();
        tcfg.host(host_clean);
        if let Some(port) = cfg.port {
            tcfg.port(port);
        } else if cfg.instance_name.is_none() {
            tcfg.port(DEFAULT_MSSQL_PORT);
        }
        if let Some(instance) = &cfg.instance_name {
            tcfg.instance_name(instance);
        }
        tcfg.encryption(if cfg.encrypt_connection {
            EncryptionLevel::Required
        } else {
            EncryptionLevel::Off
        });
        if cfg.trust_server_certificate {
            tcfg.trust_cert();
        } else if let Some(ca_path) = &cfg.ca_cert_path {
            tcfg.trust_cert_ca(ca_path.to_string_lossy().as_ref());
        }
        if let Some(ref cert_host) = cfg.hostname_in_certificate
            && !cert_host.trim().is_empty()
        {
            tcfg.hostname_in_certificate(cert_host.trim());
        }
        // Always connect to `master` so RESTORE / DROP / CHECKDB never hold a lock on a target DB (#113).
        tcfg.database("master");
        tcfg.application_name("DB2Worm");

        match &cfg.auth {
            MsSqlAuth::SqlLogin { username, password } => {
                tcfg.authentication(AuthMethod::sql_server(username, password.expose()));
            }
            MsSqlAuth::WindowsIntegrated => {
                #[cfg(windows)]
                {
                    tcfg.authentication(AuthMethod::Integrated);
                }
                #[cfg(not(windows))]
                {
                    return Err(MsSqlError::UnsupportedAuth(
                        "WindowsIntegrated requires Windows SSPI (or GSSAPI feature on Unix)"
                            .to_string(),
                    ));
                }
            }
            MsSqlAuth::WindowsCredentials { username, password } => {
                #[cfg(windows)]
                {
                    tcfg.authentication(AuthMethod::windows(username, password.expose()));
                }
                #[cfg(not(windows))]
                {
                    let _ = (username, password);
                    return Err(MsSqlError::UnsupportedAuth(
                        "WindowsCredentials requires Windows SSPI".to_string(),
                    ));
                }
            }
        }

        let inner = tokio::time::timeout(connect_timeout, async {
            // Only invoke UDP SQL Server Browser when instance_name is set WITHOUT an explicit static port (#103).
            let use_browser = cfg.instance_name.is_some() && cfg.port.is_none();
            let tcp = connect_tcp(&tcfg, host_clean, effective_port, use_browser).await?;
            tcp.set_nodelay(true)?;
            let client = Client::connect(tcfg, tcp.compat_write()).await?;
            Ok::<_, MsSqlError>(client)
        })
        .await
        .map_err(|_| MsSqlError::Timeout {
            operation: format!("connect({})", cfg.host),
            timeout_secs: connect_timeout_secs,
        })??;

        Ok(Self {
            inner,
            metadata_timeout: Duration::from_secs(cfg.metadata_timeout_secs.max(1)),
            backup_timeout: Duration::from_secs(cfg.backup_timeout_secs.max(1)),
            poisoned: false,
        })
    }

    fn ensure_not_poisoned(&self, operation: &str) -> Result<(), MsSqlError> {
        if self.poisoned {
            return Err(MsSqlError::ConnectionPoisoned(operation.to_string()));
        }
        Ok(())
    }

    /// Checks whether the connected login has BOTH `BACKUP DATABASE` and `BACKUP LOG` permissions on `db_name` (#64, #103).
    pub async fn check_backup_privileges(&mut self, db_name: &str) -> Result<bool, MsSqlError> {
        self.ensure_not_poisoned("check_backup_privileges")?;
        let q_db = quote_literal(db_name)?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let sql = format!(
            "SELECT CAST(CASE WHEN ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) = 1 \
             OR (ISNULL(HAS_PERMS_BY_NAME({q_db}, 'DATABASE', 'BACKUP DATABASE'), 0) = 1 \
                 AND ISNULL(HAS_PERMS_BY_NAME({q_db}, 'DATABASE', 'BACKUP LOG'), 0) = 1) \
             THEN 1 ELSE 0 END AS int) AS can_backup;"
        );
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner.simple_query(sql).await?.into_row().await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "check_backup_privileges".to_string(),
                    timeout_secs,
                });
            }
        }
        .ok_or_else(|| MsSqlError::MissingBackupHeader("check_backup_privileges".to_string()))?;
        Ok(row.try_get::<i32, _>("can_backup")?.unwrap_or(0) == 1)
    }

    /// Checks read-only `msdb` metadata permissions (`backupset`/`backupmediafamily`/`backupfile`)
    /// and `CREATE DATABASE` / `CREATE ANY DATABASE` availability in one query.
    pub async fn check_metadata_permissions(
        &mut self,
    ) -> Result<MsSqlMetadataPermissions, MsSqlError> {
        self.ensure_not_poisoned("check_metadata_permissions")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(MSDB_METADATA_PERMS_QUERY)
                .await?
                .into_row()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "check_metadata_permissions".to_string(),
                    timeout_secs,
                });
            }
        }
        .ok_or_else(|| MsSqlError::MissingBackupHeader("check_metadata_permissions".to_string()))?;

        Ok(MsSqlMetadataPermissions {
            can_read_backupset: row.try_get::<i32, _>("can_read_backupset")?.unwrap_or(0) == 1,
            can_read_mediafamily: row.try_get::<i32, _>("can_read_mediafamily")?.unwrap_or(0) == 1,
            can_read_backupfile: row.try_get::<i32, _>("can_read_backupfile")?.unwrap_or(0) == 1,
            can_create_db: row.try_get::<i32, _>("can_create_db")?.unwrap_or(0) == 1,
        })
    }

    /// Queries SQL Server version string and current login info.
    pub async fn server_banner(&mut self) -> Result<(String, String, bool), MsSqlError> {
        self.ensure_not_poisoned("server_banner")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT CAST(@@VERSION AS nvarchar(4000)) AS ver, \
                     CAST(SUSER_SNAME() AS nvarchar(256)) AS login_name, \
                     CAST(ISNULL(IS_SRVROLEMEMBER('sysadmin'), 0) AS int) AS is_sysadmin;",
                )
                .await?
                .into_row()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "server_banner".to_string(),
                    timeout_secs,
                });
            }
        }
        .ok_or_else(|| MsSqlError::MissingBackupHeader("server_banner".to_string()))?;

        let ver = row
            .try_get::<&str, _>("ver")?
            .unwrap_or("unknown")
            .to_string();
        let login = row
            .try_get::<&str, _>("login_name")?
            .unwrap_or("unknown")
            .to_string();
        let is_sysadmin = row.try_get::<i32, _>("is_sysadmin")?.unwrap_or(0) == 1;
        Ok((ver, login, is_sysadmin))
    }

    /// Queries the SQL Server instance's exact local UTC offset in minutes via `DATEPART(TZOFFSET, SYSDATETIMEOFFSET())`
    /// (free of `DATEDIFF` minute-boundary jitter, #22, #41, #103).
    pub async fn server_utc_offset_minutes(&mut self) -> Result<i32, MsSqlError> {
        self.ensure_not_poisoned("server_utc_offset_minutes")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(SERVER_UTC_OFFSET_QUERY)
                .await?
                .into_row()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "server_utc_offset_minutes".to_string(),
                    timeout_secs,
                });
            }
        }
        .ok_or_else(|| MsSqlError::MissingBackupHeader("server_utc_offset".to_string()))?;
        Ok(row
            .try_get::<i32, _>(SERVER_UTC_OFFSET_COLUMN)?
            .unwrap_or(0))
    }

    /// Lists online databases with their recovery model, data size, and pseudo-simple detection
    /// across both `FULL` (1) and `BULK_LOGGED` (2), avoiding non-sysadmin NULL false positives (#40).
    pub async fn discover_databases(&mut self) -> Result<Vec<DatabaseInfo>, MsSqlError> {
        self.ensure_not_poisoned("discover_databases")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT d.name, d.recovery_model_desc, d.state_desc, \
                     ISNULL((SELECT SUM(CAST(mf.size AS bigint)) * 8192 \
                             FROM sys.master_files AS mf \
                             WHERE mf.database_id = d.database_id AND mf.type = 0), 0) AS data_bytes, \
                     CASE WHEN d.recovery_model IN (1, 2) \
                               AND r.database_id IS NOT NULL \
                               AND r.last_log_backup_lsn IS NULL THEN 1 ELSE 0 END AS pseudo_simple \
                     FROM sys.databases AS d \
                     LEFT JOIN sys.database_recovery_status AS r ON r.database_id = d.database_id \
                     WHERE d.name <> N'tempdb' AND d.source_database_id IS NULL \
                     ORDER BY d.name;",
                )
                .await?
                .into_first_result()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "discover_databases".to_string(),
                    timeout_secs,
                });
            }
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(DatabaseInfo {
                name: row
                    .try_get::<&str, _>("name")?
                    .unwrap_or_default()
                    .to_string(),
                recovery_model: row
                    .try_get::<&str, _>("recovery_model_desc")?
                    .unwrap_or_default()
                    .to_string(),
                state: row
                    .try_get::<&str, _>("state_desc")?
                    .unwrap_or_default()
                    .to_string(),
                data_size_bytes: row
                    .try_get::<i64, _>("data_bytes")?
                    .unwrap_or(0)
                    .max(0)
                    .cast_unsigned(),
                is_pseudo_simple: row.try_get::<i32, _>("pseudo_simple")?.unwrap_or(0) == 1,
            });
        }
        Ok(out)
    }

    /// Reads actual Windows service accounts from `sys.dm_server_services` (eliminates hardcoded `NT SERVICE\...` bugs).
    pub async fn inspect_server_services(&mut self) -> Result<Vec<SqlServiceInfo>, MsSqlError> {
        self.ensure_not_poisoned("inspect_server_services")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT servicename, service_account, status_desc, startup_type_desc \
                     FROM sys.dm_server_services;",
                )
                .await?
                .into_first_result()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "inspect_server_services".to_string(),
                    timeout_secs,
                });
            }
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(SqlServiceInfo {
                service_name: row
                    .try_get::<&str, _>("servicename")?
                    .unwrap_or_default()
                    .to_string(),
                service_account: row
                    .try_get::<&str, _>("service_account")?
                    .unwrap_or_default()
                    .to_string(),
                status: row
                    .try_get::<&str, _>("status_desc")?
                    .unwrap_or_default()
                    .to_string(),
                startup_type: row
                    .try_get::<&str, _>("startup_type_desc")?
                    .unwrap_or_default()
                    .to_string(),
            });
        }
        Ok(out)
    }

    /// Detects competing non-copy-only foreign backups (e.g. SqlBak) for `database_name` (or all DBs when `None`)
    /// writing outside the stable `own_staging_root` within the last `lookback_hours` (#35).
    pub async fn check_foreign_backups(
        &mut self,
        database_name: Option<&str>,
        own_staging_root: &str,
        lookback_hours: i32,
    ) -> Result<Vec<ForeignBackupRecord>, MsSqlError> {
        self.check_foreign_backups_inner(
            database_name,
            own_staging_root,
            lookback_hours,
            None,
            None,
        )
        .await
    }

    /// Detects chain-breaking foreign backups strictly newer than DB2WORM's own last *durably
    /// published* non-copy-only anchor GUID (`published_anchor_guid`) for `kind` (`Diff` or `Log`),
    /// catching `NULL` device names and refusing to treat an unpublished failed `FULL` as healed (#66).
    pub async fn check_chain_breaking_foreign_backups(
        &mut self,
        database_name: &str,
        own_staging_root: &str,
        lookback_hours: i32,
        kind: BackupKind,
        published_anchor_guid: Option<&str>,
    ) -> Result<Vec<ForeignBackupRecord>, MsSqlError> {
        self.check_foreign_backups_inner(
            Some(database_name),
            own_staging_root,
            lookback_hours,
            Some(kind),
            published_anchor_guid,
        )
        .await
    }

    async fn check_foreign_backups_inner(
        &mut self,
        database_name: Option<&str>,
        own_staging_root: &str,
        lookback_hours: i32,
        chain_kind: Option<BackupKind>,
        published_anchor_guid: Option<&str>,
    ) -> Result<Vec<ForeignBackupRecord>, MsSqlError> {
        self.ensure_not_poisoned("check_foreign_backups")?;
        let like_pattern = build_sql_like_prefix_pattern(own_staging_root);
        let db_filter = database_name.unwrap_or("");
        let anchor_guid = published_anchor_guid.map(str::trim).unwrap_or("");
        let sql = build_foreign_backups_query(chain_kind);
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = match tokio::time::timeout(self.metadata_timeout, async {
            let stream = match chain_kind {
                Some(BackupKind::Diff | BackupKind::Log) => {
                    self.inner
                        .query(
                            sql,
                            &[
                                &lookback_hours,
                                &like_pattern.as_str(),
                                &db_filter,
                                &anchor_guid,
                            ],
                        )
                        .await?
                }
                None | Some(BackupKind::Full) => {
                    self.inner
                        .query(sql, &[&lookback_hours, &like_pattern.as_str(), &db_filter])
                        .await?
                }
            };
            stream.into_first_result().await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "check_foreign_backups".to_string(),
                    timeout_secs,
                });
            }
        };

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(ForeignBackupRecord {
                database_name: row
                    .try_get::<&str, _>("database_name")?
                    .unwrap_or_default()
                    .to_string(),
                backup_type: row
                    .try_get::<&str, _>("type")?
                    .unwrap_or_default()
                    .to_string(),
                device_path: row
                    .try_get::<&str, _>("physical_device_name")?
                    .unwrap_or_default()
                    .to_string(),
                finish_date: row
                    .try_get::<&str, _>("finish_iso")?
                    .unwrap_or_default()
                    .to_string(),
                is_copy_only: row.try_get::<bool, _>("is_copy_only")?.unwrap_or(false),
            });
        }
        Ok(out)
    }

    /// Executes native SQL Server `BACKUP` (`FORMAT, INIT` so staging files always hold exactly 1 backup set, #40),
    /// immediately verifies via `RESTORE VERIFYONLY WITH CHECKSUM`, reads `RESTORE HEADERONLY` (asserting 1 row),
    /// and captures `RESTORE FILELISTONLY` + server UTC offset for safe `WITH MOVE` / local-TZ `STOPAT` (#22, #41).
    pub async fn backup_and_verify(
        &mut self,
        database_name: &str,
        kind: BackupKind,
        target_file_path: &str,
        copy_only: bool,
        compress: bool,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        self.backup_with_options(
            database_name,
            kind,
            target_file_path,
            MsSqlBackupOptions {
                copy_only,
                compression: if compress {
                    SqlCompressionArg::Compress
                } else {
                    SqlCompressionArg::DoNotCompress
                },
                checksum: true,
                verify_after_backup: true,
            },
        )
        .await
    }

    /// Executes native SQL Server `BACKUP` with full job options (`CHECKSUM`, `VERIFYONLY`, `COPY_ONLY`,
    /// and tri-state SQL Server backup compression: `DoNotCompress` / `Compress` / `ServerDefault`).
    pub async fn backup_with_options(
        &mut self,
        database_name: &str,
        kind: BackupKind,
        target_file_path: &str,
        opts: MsSqlBackupOptions,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        self.backup_with_options_and_commit_hook(
            database_name,
            kind,
            target_file_path,
            opts,
            |_| {},
        )
        .await
    }

    /// Executes native SQL Server `BACKUP` and invokes `on_backup_committed` as soon as the `BACKUP`
    /// statement itself finishes (or times out on a regular `LOG` backup where SQL Server may have
    /// already marked the range reusable), strictly before `RESTORE VERIFYONLY` and header/filelist reads (#13).
    ///
    /// SQL Server also reports an error when only the `msdb` history entry failed (error 3009). The
    /// file is complete then, so the hook runs in that case, too.
    pub async fn backup_with_options_and_commit_hook(
        &mut self,
        database_name: &str,
        kind: BackupKind,
        target_file_path: &str,
        opts: MsSqlBackupOptions,
        on_backup_committed: impl FnOnce(BackupCommit),
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let quoted_db = quote_ident(database_name)?;
        let quoted_path = quote_literal(target_file_path)?;

        let mut options = Vec::new();
        if opts.checksum {
            options.push("CHECKSUM");
        }
        options.push("FORMAT");
        options.push("INIT");
        options.push("STATS = 10");
        if kind == BackupKind::Diff {
            options.push("DIFFERENTIAL");
        }
        if opts.copy_only && kind != BackupKind::Diff {
            options.push("COPY_ONLY");
        }
        match opts.compression {
            SqlCompressionArg::Compress => options.push("COMPRESSION"),
            SqlCompressionArg::DoNotCompress => options.push("NO_COMPRESSION"),
            SqlCompressionArg::ServerDefault => {}
        }

        let backup_verb = match kind {
            BackupKind::Full | BackupKind::Diff => "BACKUP DATABASE",
            BackupKind::Log => "BACKUP LOG",
        };
        let backup_sql = format!(
            "{backup_verb} {quoted_db} TO DISK = {quoted_path} WITH {};",
            options.join(", ")
        );

        // Capture server UTC offset BEFORE starting BACKUP (for BackupStartDate) and AFTER
        // BACKUP+VERIFYONLY (for BackupFinishDate) so DST changes cannot shift timestamps by ±1h (#23).
        let pre_offset_mins = self.server_utc_offset_minutes().await?;
        info!(
            db = database_name,
            kind = kind.as_str(),
            target = target_file_path,
            copy_only = opts.copy_only,
            compression = ?opts.compression,
            checksum = opts.checksum,
            "Executing native SQL Server backup"
        );
        let b_timeout_secs = self.backup_timeout.as_secs();
        let backup_res = tokio::time::timeout(self.backup_timeout, async {
            self.inner
                .simple_query(&backup_sql)
                .await?
                .into_results()
                .await
        })
        .await;
        match backup_res {
            Ok(Ok(_)) => on_backup_committed(BackupCommit::Assumed),
            Ok(Err(err @ tiberius::error::Error::Server(_))) => {
                if backup_may_have_committed_without_reply(kind, opts.copy_only)
                    && let Some(commit) = self.commit_despite_error(target_file_path).await
                {
                    on_backup_committed(commit);
                }
                return Err(err.into());
            }
            Ok(Err(err)) => {
                // The connection broke. The backup may have finished before that, and SQL Server
                // then already truncated the log or moved the differential base.
                if backup_may_have_committed_without_reply(kind, opts.copy_only) {
                    on_backup_committed(BackupCommit::Assumed);
                }
                return Err(err.into());
            }
            Err(_) => {
                self.cancel_timed_out_query().await;
                if backup_may_have_committed_without_reply(kind, opts.copy_only) {
                    // SQL Server may have completed/truncated the log or advanced the differential
                    // base right before the client timeout fired (#13); disarm staging cleanup so
                    // the `.trn`/`.bak` stays recoverable on disk.
                    on_backup_committed(BackupCommit::Assumed);
                }
                return Err(MsSqlError::Timeout {
                    operation: format!("BACKUP {database_name}"),
                    timeout_secs: b_timeout_secs,
                });
            }
        };

        // Capture post-BACKUP UTC offset immediately after BACKUP completes (before VERIFYONLY)
        // so an autumn DST fall-back during VERIFYONLY cannot shift BackupFinishDate by +1h (#71).
        let post_offset_mins = self.server_utc_offset_minutes().await?;

        if opts.verify_after_backup {
            self.verify_backup_file(target_file_path, opts.checksum)
                .await?;
        }
        self.read_backup_metadata(
            database_name,
            target_file_path,
            pre_offset_mins,
            post_offset_mins,
        )
        .await
    }

    /// Reads back a backup that SQL Server finished although the run that started it failed. Fails
    /// unless the file holds exactly one complete backup set.
    pub async fn read_finished_backup(
        &mut self,
        database_name: &str,
        file_path: &str,
        opts: MsSqlBackupOptions,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let offset_mins = self.server_utc_offset_minutes().await?;
        let header = self
            .read_backup_metadata(database_name, file_path, offset_mins, offset_mins)
            .await?;
        if opts.verify_after_backup {
            self.verify_backup_file(file_path, opts.checksum).await?;
        }
        Ok(header)
    }

    /// Looks at the file after SQL Server reported a failed `BACKUP`. `None` means that there is
    /// certainly no usable backup.
    async fn commit_despite_error(&mut self, file_path: &str) -> Option<BackupCommit> {
        match self.read_backup_header_with_offsets(file_path, 0, 0).await {
            Ok(_) => Some(BackupCommit::Assumed),
            Err(MsSqlError::IncompleteBackup(_)) => None,
            Err(err) => {
                tracing::debug!(error = %err, "Could not read the header after a failed BACKUP");
                Some(BackupCommit::IfFileExists)
            }
        }
    }

    async fn verify_backup_file(
        &mut self,
        file_path: &str,
        with_checksum: bool,
    ) -> Result<(), MsSqlError> {
        self.ensure_not_poisoned("RESTORE VERIFYONLY")?;
        let quoted_path = quote_literal(file_path)?;
        let verify_sql = if with_checksum {
            format!("RESTORE VERIFYONLY FROM DISK = {quoted_path} WITH CHECKSUM;")
        } else {
            format!("RESTORE VERIFYONLY FROM DISK = {quoted_path};")
        };
        info!(target = file_path, "Running RESTORE VERIFYONLY");
        let verify_res = tokio::time::timeout(self.backup_timeout, async {
            self.inner
                .simple_query(&verify_sql)
                .await?
                .into_results()
                .await
        })
        .await;
        match verify_res {
            Ok(inner_res) => {
                inner_res?;
                Ok(())
            }
            Err(_) => {
                self.cancel_timed_out_query().await;
                Err(MsSqlError::Timeout {
                    operation: format!("RESTORE VERIFYONLY {file_path}"),
                    timeout_secs: self.backup_timeout.as_secs(),
                })
            }
        }
    }

    /// Primary least-privilege path: reads the LSN header and logical file list directly from `msdb`
    /// (requires only read-only `SELECT` on `msdb`, zero `CREATE DATABASE` in `master`).
    /// Falls back to `RESTORE HEADERONLY` + `RESTORE FILELISTONLY` for legacy logins that have
    /// `CREATE DATABASE` without `msdb` `SELECT`, and for backups that `msdb` could not record.
    async fn read_backup_metadata(
        &mut self,
        database_name: &str,
        target_file_path: &str,
        start_utc_offset_minutes: i32,
        finish_utc_offset_minutes: i32,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        match self
            .read_backup_header_and_filelist_from_msdb(
                database_name,
                target_file_path,
                start_utc_offset_minutes,
                finish_utc_offset_minutes,
            )
            .await
        {
            Ok(header) => Ok(header),
            Err(msdb_err) => {
                warn!(
                    db = database_name,
                    target = target_file_path,
                    error = %msdb_err,
                    "msdb backup metadata lookup unavailable; falling back to RESTORE HEADERONLY/FILELISTONLY"
                );
                let mut header = self
                    .read_backup_header_with_offsets(
                        target_file_path,
                        start_utc_offset_minutes,
                        finish_utc_offset_minutes,
                    )
                    .await?;
                // Capture logical filelist for FULL, DIFF, and LOG so newly added `.ndf`/`.ldf` files
                // are always available for `WITH MOVE` relocation (#122).
                header.logical_files = self.read_backup_filelist(target_file_path).await?;
                Ok(header)
            }
        }
    }

    async fn read_backup_header_and_filelist_from_msdb(
        &mut self,
        database_name: &str,
        target_file_path: &str,
        start_utc_offset_minutes: i32,
        finish_utc_offset_minutes: i32,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        self.ensure_not_poisoned("msdb backup header lookup")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .query(
                    MSDB_BACKUP_HEADER_QUERY,
                    &[&database_name, &target_file_path],
                )
                .await?
                .into_row()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "msdb backup header lookup".to_string(),
                    timeout_secs,
                });
            }
        }
        .ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!(
                "{target_file_path}: no matching msdb.dbo.backupset row found for '{database_name}'"
            ))
        })?;

        let backup_set_id = row.try_get::<i32, _>("backup_set_id")?.ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!(
                "{target_file_path}: msdb backup_set_id missing"
            ))
        })?;
        let mut header = parse_msdb_header_row(
            target_file_path,
            &row,
            start_utc_offset_minutes,
            finish_utc_offset_minutes,
        )?;

        let file_rows = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .query(MSDB_BACKUP_FILELIST_QUERY, &[&backup_set_id])
                .await?
                .into_first_result()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "msdb backup filelist lookup".to_string(),
                    timeout_secs,
                });
            }
        };

        let mut files = Vec::with_capacity(file_rows.len());
        for frow in file_rows {
            let logical_name = frow
                .try_get::<&str, _>("logical_name")?
                .unwrap_or_default()
                .trim()
                .to_string();
            let physical_name = frow
                .try_get::<&str, _>("physical_name")?
                .unwrap_or_default()
                .trim()
                .to_string();
            let file_type = frow
                .try_get::<&str, _>("file_type")?
                .unwrap_or("D")
                .trim()
                .to_string();
            let size_bytes = extract_optional_u64(&frow, "file_size");
            if !logical_name.is_empty() {
                files.push(MsSqlLogicalFile {
                    logical_name,
                    physical_name,
                    file_type,
                    size_bytes,
                });
            }
        }
        if files.is_empty() {
            return Err(MsSqlError::MissingBackupHeader(format!(
                "{target_file_path}: msdb.dbo.backupfile returned no logical files for backup_set_id={backup_set_id}"
            )));
        }
        header.logical_files = files;
        Ok(header)
    }

    async fn cancel_timed_out_query(&mut self) {
        if !matches!(
            tokio::time::timeout(Duration::from_secs(3), self.inner.cancel_query()).await,
            Ok(Ok(()))
        ) {
            self.poisoned = true;
        }
    }

    /// Executes an operator-configured T-SQL script (custom Pre/Post hook or standby RESTORE batch).
    pub async fn execute_sql_batch(&mut self, sql: &str) -> Result<(), MsSqlError> {
        self.ensure_not_poisoned("execute_sql_batch")?;
        let timeout_secs = self.backup_timeout.as_secs();
        let res = tokio::time::timeout(self.backup_timeout, async {
            self.inner.simple_query(sql).await?.into_results().await
        })
        .await;
        match res {
            Ok(inner_res) => {
                inner_res?;
                Ok(())
            }
            Err(_) => {
                self.cancel_timed_out_query().await;
                Err(MsSqlError::Timeout {
                    operation: "execute_sql_batch".to_string(),
                    timeout_secs,
                })
            }
        }
    }

    /// Session number of this connection on the server, for [`Self::statement_progress`].
    pub async fn session_id(&mut self) -> Result<i32, MsSqlError> {
        let row = self
            .query_metadata_row("session_id", "SELECT CAST(@@SPID AS int) AS spid;", &[])
            .await?
            .ok_or_else(|| MsSqlError::MissingBackupHeader("@@SPID".to_string()))?;
        extract_sql_int(&row, "spid", "session_id")
    }

    /// How far the `RESTORE` or `DBCC CHECKDB` of another session is.
    ///
    /// `None` when the session runs nothing, or when the login lacks `VIEW SERVER STATE`: SQL
    /// Server then shows it only its own session.
    pub async fn statement_progress(
        &mut self,
        session_id: i32,
    ) -> Result<Option<StatementProgress>, MsSqlError> {
        let row = self
            .query_metadata_row(
                "statement_progress",
                STATEMENT_PROGRESS_QUERY,
                &[&session_id],
            )
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(StatementProgress {
            command: row
                .try_get::<&str, _>("command")?
                .unwrap_or_default()
                .to_string(),
            percent: f64::from(row.try_get::<f32, _>("percent_complete")?.unwrap_or(0.0)),
            remaining_ms: row
                .try_get::<i64, _>("estimated_completion_time")?
                .and_then(|ms| u64::try_from(ms).ok()),
        }))
    }

    async fn query_metadata_row(
        &mut self,
        operation: &str,
        sql: &str,
        params: &[&dyn tiberius::ToSql],
    ) -> Result<Option<Row>, MsSqlError> {
        self.ensure_not_poisoned(operation)?;
        let query = async { self.inner.query(sql, params).await?.into_row().await };
        match tokio::time::timeout(self.metadata_timeout, query).await {
            Ok(row) => Ok(row?),
            Err(_) => {
                self.cancel_timed_out_query().await;
                Err(MsSqlError::Timeout {
                    operation: operation.to_string(),
                    timeout_secs: self.metadata_timeout.as_secs(),
                })
            }
        }
    }

    /// Queries the live state (`NotFound`, `Online`, `Restoring`, `Standby`) of `database_name`.
    pub async fn query_database_state(
        &mut self,
        database_name: &str,
    ) -> Result<TargetDbState, MsSqlError> {
        self.ensure_not_poisoned("query_database_state")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .query(
                    "SELECT state_desc, is_in_standby FROM sys.databases WHERE name = @P1;",
                    &[&database_name],
                )
                .await?
                .into_row()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: format!("query_database_state({database_name})"),
                    timeout_secs,
                });
            }
        };
        let Some(r) = row else {
            return Ok(TargetDbState::NotFound);
        };
        let state_desc = r.try_get::<&str, _>("state_desc")?.unwrap_or("UNKNOWN");
        let is_standby = r.try_get::<bool, _>("is_in_standby")?.unwrap_or(false);
        Ok(TargetDbState::from_sys_databases(state_desc, is_standby))
    }

    /// Reads the SQL Server instance's default data and log directories for automatic `WITH MOVE`
    /// relocation (SQL Server 2019 / 2022 / 2025 on Windows and Linux).
    pub async fn query_default_data_paths(&mut self) -> Result<(String, String), MsSqlError> {
        self.ensure_not_poisoned("query_default_data_paths")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT CAST(SERVERPROPERTY('InstanceDefaultDataPath') AS nvarchar(4000)) AS data_dir, \
                     CAST(SERVERPROPERTY('InstanceDefaultLogPath') AS nvarchar(4000)) AS log_dir;",
                )
                .await?
                .into_row()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "query_default_data_paths".to_string(),
                    timeout_secs,
                });
            }
        }
        .ok_or_else(|| MsSqlError::MissingBackupHeader("InstanceDefaultDataPath".to_string()))?;
        let data_dir = row
            .try_get::<&str, _>("data_dir")?
            .unwrap_or_default()
            .trim()
            .to_string();
        let log_dir = row
            .try_get::<&str, _>("log_dir")?
            .unwrap_or_default()
            .trim()
            .to_string();
        let effective_log = if log_dir.is_empty() {
            data_dir.clone()
        } else {
            log_dir
        };
        Ok((data_dir, effective_log))
    }

    /// Disconnects active read-only sessions on `database_name` (needed before restoring onto an
    /// `ONLINE` or `STANDBY` database).
    pub async fn disconnect_database_sessions(
        &mut self,
        database_name: &str,
    ) -> Result<(), MsSqlError> {
        let sql = build_mssql_kick_sessions_sql(database_name)?;
        self.execute_sql_batch(&sql).await
    }

    /// Executes `DBCC CHECKDB ([database_name]) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS`
    /// and returns a structured corruption report.
    pub async fn run_checkdb(&mut self, database_name: &str) -> Result<CheckDbReport, MsSqlError> {
        self.ensure_not_poisoned("run_checkdb")?;
        let sql = build_mssql_checkdb_sql(database_name)?;
        let timeout_secs = self.backup_timeout.as_secs();
        info!(
            db = database_name,
            "Running live DBCC CHECKDB WITH DATA_PURITY"
        );
        const MAX_RETAINED_CHECKDB_ISSUES: usize = 1_000;
        let mut issues = Vec::new();
        let mut omitted_issues: usize = 0;
        // Stream rows directly off TDS so huge corrupt CHECKDB outputs never buffer unbounded RAM (#36).
        let stream_res = tokio::time::timeout(self.backup_timeout, async {
            use futures_util::TryStreamExt as _;
            let mut stream = self.inner.simple_query(&sql).await?;
            while let Some(item) = stream.try_next().await? {
                let tiberius::QueryItem::Row(row) = item else {
                    continue;
                };
                // SQL Server returns `Level`/`State` as `tinyint`/`smallint`/`int` depending on version;
                // decode all integer widths fail-closed so corruption rows can never coerce to 0 (#122).
                let error = extract_sql_int(&row, "Error", database_name)?;
                let level = extract_sql_int(&row, "Level", database_name)?;
                let state = extract_sql_int(&row, "State", database_name)?;
                let message = row
                    .try_get::<&str, _>("MessageText")?
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let repair_level = row
                    .try_get::<&str, _>("RepairLevel")?
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if is_checkdb_corruption_row(level, repair_level.as_deref()) {
                    if issues.len() < MAX_RETAINED_CHECKDB_ISSUES {
                        issues.push(CheckDbIssue {
                            error,
                            level,
                            state,
                            message,
                            repair_level,
                        });
                    } else {
                        omitted_issues = omitted_issues.saturating_add(1);
                    }
                }
            }
            Ok::<(), MsSqlError>(())
        })
        .await;
        match stream_res {
            Ok(inner_res) => inner_res?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: format!("DBCC CHECKDB({database_name})"),
                    timeout_secs,
                });
            }
        }
        if omitted_issues > 0 {
            issues.push(CheckDbIssue {
                error: 8999,
                level: 16,
                state: 1,
                message: format!(
                    "DBCC CHECKDB reported {omitted_issues} additional issue(s) beyond the {MAX_RETAINED_CHECKDB_ISSUES}-row in-memory cap"
                ),
                repair_level: None,
            });
        }
        Ok(evaluate_checkdb_rows(database_name, issues))
    }

    /// The current login, if it may not create databases and so cannot restore any.
    pub async fn login_without_restore_rights(&mut self) -> Result<Option<String>, MsSqlError> {
        if self.check_metadata_permissions().await?.can_create_db {
            return Ok(None);
        }
        let (_, login, _) = self.server_banner().await?;
        Ok(Some(login))
    }

    /// Statement that an administrator must run before the current login can restore databases and
    /// check them, or `None` when nothing is missing.
    pub async fn missing_restore_grant(&mut self) -> Result<Option<String>, MsSqlError> {
        let (_, login, _) = self.server_banner().await?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let query = async {
            self.inner
                .simple_query(FULL_CONTROL_QUERY)
                .await?
                .into_row()
                .await
        };
        let row = match tokio::time::timeout(self.metadata_timeout, query).await {
            Ok(row) => row?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "missing_restore_grant".to_string(),
                    timeout_secs,
                });
            }
        }
        .ok_or_else(|| MsSqlError::MissingBackupHeader("missing_restore_grant".to_string()))?;
        let full_control = row.try_get::<i32, _>("full_control")? == Some(1);
        Ok((!full_control).then(|| grant_restore_role_sql(&login)))
    }

    /// Queries free and total bytes on SQL Server database volumes via `sys.dm_os_volume_stats`.
    pub async fn query_volume_free_space(&mut self) -> Result<Vec<MsSqlVolumeInfo>, MsSqlError> {
        self.ensure_not_poisoned("query_volume_free_space")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(VOLUME_FREE_SPACE_QUERY)
                .await?
                .into_first_result()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "query_volume_free_space".to_string(),
                    timeout_secs,
                });
            }
        };
        let mut out = Vec::with_capacity(rows.len());
        let mut seen = std::collections::HashSet::new();
        for row in rows {
            let raw_mount = row
                .try_get::<&str, _>("volume_mount_point")?
                .unwrap_or_default()
                .trim()
                .to_string();
            let is_linux_path_fallback = row
                .try_get::<i32, _>("is_linux_path_fallback")
                .ok()
                .flatten()
                .is_some_and(|v| v == 1);
            let mount = if is_linux_path_fallback {
                derive_linux_volume_dir(&raw_mount)
            } else {
                raw_mount
            };
            let avail = extract_optional_u64(&row, "available_bytes").unwrap_or(0);
            let total = extract_optional_u64(&row, "total_bytes").unwrap_or(0);
            if !mount.is_empty() && seen.insert((mount.clone(), is_linux_path_fallback)) {
                out.push(MsSqlVolumeInfo {
                    volume_mount_point: mount,
                    available_bytes: avail,
                    total_bytes: total,
                    is_linux_path_fallback,
                });
            }
        }
        if out.iter().any(|v| v.volume_mount_point.contains(':')) {
            self.add_drives_without_databases(&mut out).await;
        }
        Ok(out)
    }

    async fn add_drives_without_databases(&mut self, volumes: &mut Vec<MsSqlVolumeInfo>) {
        let query = async {
            self.inner
                .simple_query(FIXED_DRIVES_QUERY)
                .await?
                .into_first_result()
                .await
        };
        let rows = match tokio::time::timeout(self.metadata_timeout, query).await {
            Ok(Ok(rows)) => rows,
            Ok(Err(err)) => {
                tracing::warn!(error = %err, "Could not list the drives of the SQL Server");
                return;
            }
            Err(_) => {
                self.cancel_timed_out_query().await;
                return;
            }
        };
        for row in rows {
            let drive = row.try_get::<&str, _>("volume_mount_point").ok().flatten();
            let (Some(drive), Some(available_bytes)) =
                (drive, extract_optional_u64(&row, "available_bytes"))
            else {
                continue;
            };
            if !volumes
                .iter()
                .any(|v| v.volume_mount_point.eq_ignore_ascii_case(drive.trim()))
            {
                volumes.push(MsSqlVolumeInfo {
                    volume_mount_point: drive.trim().to_string(),
                    available_bytes,
                    total_bytes: 0,
                    is_linux_path_fallback: false,
                });
            }
        }
    }

    /// Queries existing allocated physical file paths and byte sizes for `database_name` via
    /// `sys.master_files` so overwrite (`WITH REPLACE`) space checks only require net growth.
    pub async fn query_database_file_allocations(
        &mut self,
        database_name: &str,
    ) -> Result<Vec<MsSqlDbFileAllocation>, MsSqlError> {
        self.ensure_not_poisoned("query_database_file_allocations")?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .query(DB_FILE_ALLOCATIONS_QUERY, &[&database_name])
                .await?
                .into_first_result()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "query_database_file_allocations".to_string(),
                    timeout_secs,
                });
            }
        };
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let physical_name = row
                .try_get::<&str, _>("physical_name")?
                .unwrap_or_default()
                .trim()
                .to_string();
            let size_bytes = extract_optional_u64(&row, "size_bytes").unwrap_or(0);
            if !physical_name.is_empty() {
                out.push(MsSqlDbFileAllocation {
                    physical_name,
                    size_bytes,
                });
            }
        }
        Ok(out)
    }

    /// Returns `true` iff `database_name` carries DB2WORM's `DB2WORM_MANAGED_RESTORE_TEST` extended property.
    pub async fn query_database_is_managed_restore_test(
        &mut self,
        database_name: &str,
    ) -> Result<bool, MsSqlError> {
        self.ensure_not_poisoned("query_database_is_managed_restore_test")?;
        let sql = build_mssql_check_restore_test_marker_sql(database_name)?;
        let timeout_secs = self.metadata_timeout.as_secs();
        let row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner.simple_query(&sql).await?.into_row().await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "query_database_is_managed_restore_test".to_string(),
                    timeout_secs,
                });
            }
        };
        Ok(row
            .and_then(|r| r.try_get::<i32, _>("is_managed").ok().flatten())
            .is_some_and(|v| v == 1))
    }

    /// Stamps `DB2WORM_MANAGED_RESTORE_TEST = 'true'` onto a newly restored temporary test DB.
    pub async fn mark_database_managed_restore_test(
        &mut self,
        database_name: &str,
    ) -> Result<(), MsSqlError> {
        let sql = build_mssql_mark_restore_test_sql(database_name)?;
        self.execute_sql_batch(&sql).await
    }

    /// Drops a temporary verification database cleanly if it exists.
    pub async fn drop_database_if_exists(&mut self, database_name: &str) -> Result<(), MsSqlError> {
        let sql = build_mssql_drop_db_sql(database_name)?;
        self.execute_sql_batch(&sql).await
    }

    /// Promotes a warm-standby database (`RESTORING` or `STANDBY`) online via `WITH RECOVERY`.
    pub async fn promote_standby_database(
        &mut self,
        database_name: &str,
    ) -> Result<(), MsSqlError> {
        let sql = build_mssql_promote_sql(database_name)?;
        self.execute_sql_batch(&sql).await
    }

    /// Reads `RESTORE HEADERONLY` strictly by column name (version-independent across SQL 2019/2022/2025)
    /// and asserts that the media file contains exactly 1 backup set (#40).
    pub async fn read_backup_header(
        &mut self,
        file_path: &str,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        let offset_mins = self.server_utc_offset_minutes().await?;
        self.read_backup_header_with_offsets(file_path, offset_mins, offset_mins)
            .await
    }

    async fn read_backup_header_with_offsets(
        &mut self,
        file_path: &str,
        start_utc_offset_minutes: i32,
        finish_utc_offset_minutes: i32,
    ) -> Result<BackupHeaderInfo, MsSqlError> {
        self.ensure_not_poisoned("RESTORE HEADERONLY")?;
        let quoted_path = quote_literal(file_path)?;
        let sql = format!("RESTORE HEADERONLY FROM DISK = {quoted_path};");
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(&sql)
                .await?
                .into_first_result()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "RESTORE HEADERONLY".to_string(),
                    timeout_secs,
                });
            }
        };

        if rows.len() != 1 {
            return Err(MsSqlError::MissingBackupHeader(format!(
                "{file_path}: expected exactly 1 backup set in staging file, found {}",
                rows.len()
            )));
        }

        parse_header_row(
            file_path,
            &rows[0],
            start_utc_offset_minutes,
            finish_utc_offset_minutes,
        )
    }

    /// Reads `RESTORE FILELISTONLY` to capture logical names and file types for safe `WITH MOVE` (#41).
    pub async fn read_backup_filelist(
        &mut self,
        file_path: &str,
    ) -> Result<Vec<MsSqlLogicalFile>, MsSqlError> {
        self.ensure_not_poisoned("RESTORE FILELISTONLY")?;
        let quoted_path = quote_literal(file_path)?;
        let sql = format!("RESTORE FILELISTONLY FROM DISK = {quoted_path};");
        let timeout_secs = self.metadata_timeout.as_secs();
        let rows = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(&sql)
                .await?
                .into_first_result()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "RESTORE FILELISTONLY".to_string(),
                    timeout_secs,
                });
            }
        };

        let mut files = Vec::with_capacity(rows.len());
        for row in rows {
            let logical_name = row
                .try_get::<&str, _>("LogicalName")?
                .unwrap_or_default()
                .to_string();
            let physical_name = row
                .try_get::<&str, _>("PhysicalName")?
                .unwrap_or_default()
                .to_string();
            let file_type = row.try_get::<&str, _>("Type")?.unwrap_or("D").to_string();
            let size_bytes = extract_optional_u64(&row, "Size");
            if !logical_name.is_empty() {
                files.push(MsSqlLogicalFile {
                    logical_name,
                    physical_name,
                    file_type,
                    size_bytes,
                });
            }
        }
        Ok(files)
    }

    /// Prunes old `msdb` backup history in bounded 7-day slices via parameterized `sp_delete_backuphistory`
    /// anchored to SQL Server's own local clock (`GETDATE()`, #36) with strict timeout (#103).
    pub async fn cleanup_msdb_history_weekly(
        &mut self,
        keep_days: i64,
    ) -> Result<usize, MsSqlError> {
        self.ensure_not_poisoned("cleanup_msdb_history_weekly")?;
        let meta_secs = self.metadata_timeout.as_secs();
        let oldest_row = match tokio::time::timeout(self.metadata_timeout, async {
            self.inner
                .simple_query(
                    "SELECT MIN(backup_finish_date) AS oldest_dt, GETDATE() AS server_now \
                     FROM msdb.dbo.backupset WITH (NOLOCK);",
                )
                .await?
                .into_row()
                .await
        })
        .await
        {
            Ok(inner) => inner?,
            Err(_) => {
                self.cancel_timed_out_query().await;
                return Err(MsSqlError::Timeout {
                    operation: "cleanup_msdb_history_weekly.query_bounds".to_string(),
                    timeout_secs: meta_secs,
                });
            }
        };

        let Some(row) = oldest_row else {
            return Ok(0);
        };
        let Ok(Some(oldest_naive)) = row.try_get::<NaiveDateTime, _>("oldest_dt") else {
            return Ok(0);
        };
        let server_now = row
            .try_get::<NaiveDateTime, _>("server_now")?
            .map(|dt| dt.and_utc())
            .unwrap_or_else(Utc::now);

        let slices = crate::maintenance::plan_msdb_weekly_slices(
            oldest_naive.and_utc(),
            keep_days,
            server_now,
        );
        let slice_secs = self.backup_timeout.as_secs();
        for slice_dt in &slices {
            let naive_param = slice_dt.naive_utc();
            let slice_res = tokio::time::timeout(self.backup_timeout, async {
                self.inner
                    .query(
                        "EXEC msdb.dbo.sp_delete_backuphistory @oldest_date = @P1;",
                        &[&naive_param],
                    )
                    .await?
                    .into_results()
                    .await
            })
            .await;
            match slice_res {
                Ok(inner_res) => inner_res?,
                Err(_) => {
                    self.cancel_timed_out_query().await;
                    return Err(MsSqlError::Timeout {
                        operation: "cleanup_msdb_history_weekly.sp_delete_backuphistory"
                            .to_string(),
                        timeout_secs: slice_secs,
                    });
                }
            };
        }
        Ok(slices.len())
    }
}

async fn connect_tcp(
    config: &Config,
    host_clean: &str,
    port: u16,
    has_instance: bool,
) -> Result<TcpStream, MsSqlError> {
    // Cross-platform UDP SQL Server Browser resolution (works on both Windows & Linux, #40).
    if has_instance {
        return Ok(TcpStream::connect_named(config).await?);
    }
    // Dial via `(host, port)` tuple so bare and bracketed IPv6 literals connect cleanly (#71).
    Ok(TcpStream::connect((host_clean, port)).await?)
}

fn parse_msdb_header_row(
    file_path: &str,
    row: &Row,
    start_utc_offset_minutes: i32,
    finish_utc_offset_minutes: i32,
) -> Result<BackupHeaderInfo, MsSqlError> {
    let raw_type = row.try_get::<&str, _>("backup_type")?.ok_or_else(|| {
        MsSqlError::MissingBackupHeader(format!("{file_path}: msdb backup_type missing"))
    })?;
    let backup_kind = decode_msdb_backup_type_char(raw_type, file_path)?;

    let database_name = row
        .try_get::<&str, _>("database_name")?
        .unwrap_or_default()
        .to_string();
    if database_name.trim().is_empty() {
        return Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: msdb database_name is empty"
        )));
    }

    let first_lsn = extract_lsn(row, "first_lsn", file_path)?;
    let last_lsn = extract_lsn(row, "last_lsn", file_path)?;
    let checkpoint_lsn = extract_lsn(row, "checkpoint_lsn", file_path)?;
    let database_backup_lsn = extract_lsn(row, "database_backup_lsn", file_path)?;

    let backup_set_guid = row
        .try_get::<Uuid, _>("backup_set_uuid")?
        .map(|u| u.to_string())
        .ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: msdb backup_set_uuid missing"))
        })?;
    let differential_base_guid = row
        .try_get::<Uuid, _>("differential_base_guid")?
        .map(|u| u.to_string());
    let recovery_fork_id = row
        .try_get::<Uuid, _>("recovery_fork_id")?
        .map(|u| u.to_string())
        .ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: msdb recovery_fork_id missing"))
        })?;

    let start_local = extract_naive_datetime(row, "backup_start_date", file_path)?;
    let finish_local = extract_naive_datetime(row, "backup_finish_date", file_path)?;
    let (backup_start_utc, backup_finish_utc) = convert_backup_window_to_utc(
        start_local,
        finish_local,
        start_utc_offset_minutes,
        finish_utc_offset_minutes,
    );

    Ok(BackupHeaderInfo {
        file_path: file_path.to_string(),
        database_name,
        backup_kind,
        is_copy_only: extract_sql_bool(row, "is_copy_only").unwrap_or(false),
        is_damaged: extract_sql_bool(row, "is_damaged").unwrap_or(false),
        first_lsn,
        last_lsn,
        checkpoint_lsn,
        database_backup_lsn,
        backup_set_guid,
        differential_base_guid,
        recovery_fork_id,
        backup_start_utc,
        backup_finish_utc,
        server_utc_offset_minutes: Some(finish_utc_offset_minutes),
        logical_files: Vec::new(),
        has_backup_checksums: extract_sql_bool(row, "has_backup_checksums"),
    })
}

fn parse_header_row(
    file_path: &str,
    row: &Row,
    start_utc_offset_minutes: i32,
    finish_utc_offset_minutes: i32,
) -> Result<BackupHeaderInfo, MsSqlError> {
    // SQL Server lists an unfinished backup set as "*** INCOMPLETE ***" with NULL in all columns.
    if matches!(row.try_get::<u8, _>("BackupType"), Ok(None))
        || matches!(row.try_get::<i16, _>("BackupType"), Ok(None))
    {
        return Err(MsSqlError::IncompleteBackup(file_path.to_string()));
    }
    // `BackupType` is documented as `smallint` (`i16`); decode fallibly without ever panicking (#5).
    let raw_type = if let Ok(Some(v)) = row.try_get::<i16, _>("BackupType") {
        v
    } else if let Ok(Some(v)) = row.try_get::<u8, _>("BackupType") {
        i16::from(v)
    } else if let Ok(Some(v)) = row.try_get::<i32, _>("BackupType") {
        i16::try_from(v).unwrap_or(0)
    } else {
        return Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: BackupType column missing or unreadable"
        )));
    };
    let backup_kind = decode_backup_type_code(raw_type, file_path)?;

    let database_name = row
        .try_get::<&str, _>("DatabaseName")?
        .unwrap_or_default()
        .to_string();
    if database_name.trim().is_empty() {
        return Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: DatabaseName is empty"
        )));
    }

    let first_lsn = extract_lsn(row, "FirstLSN", file_path)?;
    let last_lsn = extract_lsn(row, "LastLSN", file_path)?;
    let checkpoint_lsn = extract_lsn(row, "CheckpointLSN", file_path)?;
    let database_backup_lsn = extract_lsn(row, "DatabaseBackupLSN", file_path)?;

    let backup_set_guid = row
        .try_get::<Uuid, _>("BackupSetGUID")?
        .map(|u| u.to_string())
        .ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: BackupSetGUID missing"))
        })?;
    let differential_base_guid = row
        .try_get::<Uuid, _>("DifferentialBaseGUID")?
        .map(|u| u.to_string());
    let recovery_fork_id = row
        .try_get::<Uuid, _>("RecoveryForkID")?
        .map(|u| u.to_string())
        .ok_or_else(|| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: RecoveryForkID missing"))
        })?;

    let start_local = extract_naive_datetime(row, "BackupStartDate", file_path)?;
    let finish_local = extract_naive_datetime(row, "BackupFinishDate", file_path)?;
    let (backup_start_utc, backup_finish_utc) = convert_backup_window_to_utc(
        start_local,
        finish_local,
        start_utc_offset_minutes,
        finish_utc_offset_minutes,
    );

    let has_backup_checksums = extract_sql_bool(row, "HasBackupChecksums");

    Ok(BackupHeaderInfo {
        file_path: file_path.to_string(),
        database_name,
        backup_kind,
        is_copy_only: extract_sql_bool(row, "IsCopyOnly").unwrap_or(false),
        is_damaged: extract_sql_bool(row, "IsDamaged").unwrap_or(false),
        first_lsn,
        last_lsn,
        checkpoint_lsn,
        database_backup_lsn,
        backup_set_guid,
        differential_base_guid,
        recovery_fork_id,
        backup_start_utc,
        backup_finish_utc,
        server_utc_offset_minutes: Some(finish_utc_offset_minutes),
        logical_files: Vec::new(),
        has_backup_checksums,
    })
}

fn extract_sql_bool(row: &Row, col: &str) -> Option<bool> {
    if let Ok(Some(b)) = row.try_get::<bool, _>(col) {
        Some(b)
    } else if let Ok(Some(v)) = row.try_get::<u8, _>(col) {
        Some(v != 0)
    } else if let Ok(Some(v)) = row.try_get::<i16, _>(col) {
        Some(v != 0)
    } else if let Ok(Some(v)) = row.try_get::<i32, _>(col) {
        Some(v != 0)
    } else {
        None
    }
}

/// Fail-closed integer decoder supporting SQL Server `int`, `smallint`, `tinyint`, and `bigint`
/// columns (`DBCC CHECKDB WITH TABLERESULTS` uses `int`/`smallint`/`tinyint` across versions, #122).
fn extract_sql_int(row: &Row, col: &str, context: &str) -> Result<i32, MsSqlError> {
    if let Ok(opt) = row.try_get::<i32, _>(col) {
        return Ok(opt.unwrap_or(0));
    }
    if let Ok(opt) = row.try_get::<i16, _>(col) {
        return Ok(opt.map(i32::from).unwrap_or(0));
    }
    if let Ok(opt) = row.try_get::<u8, _>(col) {
        return Ok(opt.map(i32::from).unwrap_or(0));
    }
    if let Ok(opt) = row.try_get::<i64, _>(col) {
        return Ok(opt.map_or(0, |v| i32::try_from(v).unwrap_or(i32::MAX)));
    }
    Err(MsSqlError::MissingBackupHeader(format!(
        "{context}: failed to decode integer column '{col}' from DBCC CHECKDB output"
    )))
}

fn extract_optional_u64(row: &Row, col: &str) -> Option<u64> {
    if let Ok(Some(num)) = row.try_get::<tiberius::numeric::Numeric, _>(col) {
        return u64::try_from(num.int_part()).ok();
    }
    if let Ok(Some(v)) = row.try_get::<i64, _>(col) {
        return u64::try_from(v).ok();
    }
    if let Ok(Some(v)) = row.try_get::<i32, _>(col) {
        return u64::try_from(v).ok();
    }
    if let Ok(Some(s)) = row.try_get::<&str, _>(col) {
        return s.trim().parse::<u64>().ok();
    }
    None
}

fn extract_lsn(row: &Row, col: &str, file_path: &str) -> Result<u128, MsSqlError> {
    if let Ok(Some(num)) = row.try_get::<tiberius::numeric::Numeric, _>(col) {
        if num.int_part() < 0 {
            return Err(MsSqlError::MissingBackupHeader(format!(
                "{file_path}: negative LSN in {col}"
            )));
        }
        return Ok(num.int_part().cast_unsigned());
    }
    if let Ok(Some(s)) = row.try_get::<&str, _>(col) {
        return s.trim().parse::<u128>().map_err(|_| {
            MsSqlError::MissingBackupHeader(format!("{file_path}: non-numeric LSN '{s}' in {col}"))
        });
    }
    Err(MsSqlError::MissingBackupHeader(format!(
        "{file_path}: required LSN column '{col}' missing or NULL"
    )))
}

fn extract_naive_datetime(
    row: &Row,
    col: &str,
    file_path: &str,
) -> Result<NaiveDateTime, MsSqlError> {
    if let Ok(Some(dt)) = row.try_get::<NaiveDateTime, _>(col) {
        return Ok(dt);
    }
    Err(MsSqlError::MissingBackupHeader(format!(
        "{file_path}: required timestamp column '{col}' missing or NULL"
    )))
}

/// Returns `true` when a client-side `BACKUP` timeout or a broken connection must still disarm
/// staging cleanup because SQL Server may have already committed a chain-advancing backup (regular `LOG` truncation or
/// regular `FULL` differential base update).
#[must_use]
pub(crate) const fn backup_may_have_committed_without_reply(
    kind: BackupKind,
    copy_only: bool,
) -> bool {
    matches!(kind, BackupKind::Log | BackupKind::Full) && !copy_only
}

#[cfg(test)]
mod client_tests {
    use db2worm_core::BackupKind;

    use super::{backup_may_have_committed_without_reply, unbracket_host};

    #[test]
    fn unbracket_host_normalizes_ipv6_without_breaking_ipv4_or_hostnames() {
        assert_eq!(unbracket_host("[::1]"), "::1");
        assert_eq!(unbracket_host("[fd7a:115c:a1e0::1]"), "fd7a:115c:a1e0::1");
        assert_eq!(unbracket_host("::1"), "::1");
        assert_eq!(unbracket_host("127.0.0.1"), "127.0.0.1");
        assert_eq!(unbracket_host(" sql.internal.local "), "sql.internal.local");
    }

    #[test]
    fn timeout_commit_hook_disarms_regular_log_and_full_only() {
        assert!(backup_may_have_committed_without_reply(
            BackupKind::Log,
            false
        ));
        assert!(backup_may_have_committed_without_reply(
            BackupKind::Full,
            false
        ));
        assert!(!backup_may_have_committed_without_reply(
            BackupKind::Diff,
            false
        ));
        assert!(!backup_may_have_committed_without_reply(
            BackupKind::Log,
            true
        ));
        assert!(!backup_may_have_committed_without_reply(
            BackupKind::Full,
            true
        ));
        assert!(!backup_may_have_committed_without_reply(
            BackupKind::Diff,
            true
        ));
    }
}
