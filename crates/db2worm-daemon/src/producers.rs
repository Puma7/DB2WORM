use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use db2worm_core::{
    BackupKind, DatabaseEngine, DiskGuardConfig, GIB, MsSqlLogicalFile, PgGlobalsStatus,
    PgPitrMetadata, SecretString, check_available_space, required_staging_bytes,
    sanitize_identifier,
};
use db2worm_db_mssql::{
    BackupCommit, CheckDbReport, ForeignBackupRecord, MsSqlBackupOptions, MsSqlClient, MsSqlConfig,
    MsSqlDbFileAllocation, MsSqlStepRecovery, MsSqlVolumeInfo, SqlCompressionArg, TargetDbState,
    build_mssql_restore_step_sql_with_checksum, evaluate_database_readiness,
    format_mssql_actionable_error,
};
use db2worm_db_postgres::{
    DEFAULT_PG_WAL_SEGSIZE_BYTES, DEFAULT_POSTGRES_PORT, PgConfig, PgDatabaseInfo,
    PgHotspareStatus, PgRestorePurpose, PgTargetDbOwnership, drop_postgres_check_database,
    dump_database_and_verify, dump_globals_with_fallback,
    extract_pg_backup_manifest_wal_range_from_file, query_postgres_cluster_size_bytes,
    query_postgres_db_ownership, query_postgres_hotspare, query_postgres_system_identifier,
    query_postgres_wal_segment_size, release_postgres_hotspare, restore_database_and_verify,
    run_basebackup_and_verify,
};
use tracing::{info, warn};

use crate::config::{DatabaseTargetConfig, PostgreSqlBackupMode};
use crate::jobs::{
    BrokenChainBehavior, DbmsConnectionConfig, JobOptionsConfig, SqlServerCompressionMode,
};
use crate::pipeline::{BackupProducer, LiveRestoreVerifier, PipelineError, ProducedBackup};
use crate::standby::{
    RestoreTestOwnershipStore, StandbyTargetExecutor, validate_mssql_restore_volume_space,
};

/// Runtime per-job execution overrides passed to database backup producers (#89).
#[derive(Debug, Clone)]
pub struct ProducerExecutionOptions {
    pub encrypt_connection: bool,
    pub checksum: bool,
    pub verify_after_backup: bool,
    pub sql_compression: SqlServerCompressionMode,
    pub ignore_offline_databases: bool,
    pub broken_chain_behavior: BrokenChainBehavior,
    /// A FULL or DIFF of the same database runs, so a FULL that repairs the chain has to wait.
    pub is_beside_data_backup: bool,
    pub before_backup_sql: Option<String>,
    pub after_backup_sql: Option<String>,
    pub secrets_data_dir: Option<PathBuf>,
    pub estimated_db_bytes: u64,
    pub disk_guard: DiskGuardConfig,
    /// Catalog `backup_set_guid` of DB2WORM's last *durably published* non-copy-only MS SQL anchor
    /// (`FULL` for `DIFF`, `FULL`/`LOG` for `LOG`) so unpublished healing `FULL`s never mask a gap (#66).
    pub published_anchor_guid: Option<String>,
    /// Optional live progress handle used to protect committed regular MS SQL `FULL` backups from
    /// cancellation during post-commit `VERIFYONLY`/metadata steps.
    pub progress: Option<crate::JobProgressHandle>,
}

impl ProducerExecutionOptions {
    #[must_use]
    pub fn from_legacy_target(target: &DatabaseTargetConfig) -> Self {
        Self {
            encrypt_connection: true,
            checksum: true,
            verify_after_backup: false,
            sql_compression: if target.sql_compress {
                SqlServerCompressionMode::Compress
            } else {
                SqlServerCompressionMode::DoNotCompress
            },
            ignore_offline_databases: false,
            broken_chain_behavior: BrokenChainBehavior::GenerateWarning,
            is_beside_data_backup: false,
            before_backup_sql: None,
            after_backup_sql: None,
            secrets_data_dir: None,
            estimated_db_bytes: 0,
            disk_guard: DiskGuardConfig::default(),
            published_anchor_guid: None,
            progress: None,
        }
    }
}

fn resolve_db_secret(secrets_data_dir: Option<&Path>, key: &str) -> Option<SecretString> {
    if let Some(dir) = secrets_data_dir {
        crate::secrets::resolve_secret(dir, key)
    } else {
        std::env::var(key)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(SecretString::new)
    }
}

/// Computes a stable source identity (`engine:host:port:instance:db`) so same-name or
/// normalization-colliding databases across hosts never merge into one timeline (#14).
#[must_use]
pub fn build_source_id(target: &DatabaseTargetConfig, database_name: &str) -> String {
    let eng = match target.engine {
        DatabaseEngine::MsSql => "mssql",
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => "postgres",
    };
    let port = target
        .port
        .map(|p| p.to_string())
        .unwrap_or_else(|| "default".to_string());
    let inst = target.instance_name.as_deref().unwrap_or("-");
    format!("{eng}:{}:{port}:{inst}:{database_name}", target.host.trim())
}

fn join_remote_server_path(base: &Path, child: &str) -> PathBuf {
    let base_str = base.to_string_lossy();
    if base_str.starts_with('/') {
        let trimmed = base_str.trim_end_matches('/');
        PathBuf::from(format!("{trimmed}/{child}"))
    } else {
        // Always emit Windows `\` separator for non-POSIX targets even when daemon runs on Linux (#114).
        let trimmed = base_str.trim_end_matches(['\\', '/']);
        PathBuf::from(format!(r"{trimmed}\{child}"))
    }
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(local)
    } else {
        path.to_path_buf()
    }
}

/// Resolves both daemon-side and SQL-Server-side absolute staging paths (#24, #103).
/// When `sql_server_staging_dir` is configured (e.g., remote host or Linux SQL container),
/// the per-operation leaf directory is appended using the target OS path separator.
pub fn resolve_mssql_staging_paths(
    target: &DatabaseTargetConfig,
    daemon_staging_dir: &Path,
) -> Result<(PathBuf, PathBuf, PathBuf), PipelineError> {
    let abs_daemon = if daemon_staging_dir.is_absolute() {
        daemon_staging_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(daemon_staging_dir)
    };
    let daemon_root = abs_daemon
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| abs_daemon.clone());

    if let Some(ref server_root) = target.sql_server_staging_dir {
        let op_leaf = abs_daemon
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| PipelineError::Producer("staging_dir missing leaf".to_string()))?;
        let server_op_dir = join_remote_server_path(server_root, op_leaf);
        Ok((abs_daemon, server_op_dir, server_root.clone()))
    } else {
        Ok((abs_daemon.clone(), abs_daemon, daemon_root))
    }
}

/// Live Microsoft SQL Server backup producer (`BACKUP` + `RESTORE VERIFYONLY` + `RESTORE HEADERONLY` + `FILELISTONLY`).
pub struct MsSqlBackupProducer {
    target: DatabaseTargetConfig,
    options: ProducerExecutionOptions,
}

impl MsSqlBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        let options = ProducerExecutionOptions::from_legacy_target(&target);
        Self { target, options }
    }

    pub fn with_options(target: DatabaseTargetConfig, options: ProducerExecutionOptions) -> Self {
        Self { target, options }
    }

    pub fn build_client_config(&self) -> Result<MsSqlConfig, PipelineError> {
        let mut cfg = if self.target.windows_auth {
            MsSqlConfig::with_windows_integrated(
                self.target.host.clone(),
                self.target.port,
                self.target.instance_name.clone(),
            )
        } else {
            let user = self.target.username.as_deref().ok_or_else(|| {
                PipelineError::Producer(format!(
                    "MS SQL database '{}' requires `username` when `windows_auth = false`",
                    self.target.name
                ))
            })?;
            let env_key = self
                .target
                .password_env
                .as_deref()
                .unwrap_or("DB2WORM_DB_PASSWORD");
            let pw = resolve_db_secret(self.options.secrets_data_dir.as_deref(), env_key)
                .ok_or_else(|| {
                    PipelineError::Producer(format!(
                        "MS SQL password '{env_key}' is not set in env or Secret Vault for '{}'",
                        self.target.name
                    ))
                })?;
            MsSqlConfig::with_sql_login(
                self.target.host.clone(),
                self.target.port,
                self.target.instance_name.clone(),
                user,
                pw,
            )
        };
        cfg.encrypt_connection = self.options.encrypt_connection;
        cfg.trust_server_certificate = self.target.trust_server_certificate;
        cfg.ca_cert_path = self.target.ca_cert_path.clone();
        Ok(cfg)
    }

    fn backup_options(&self, copy_only: bool) -> MsSqlBackupOptions {
        MsSqlBackupOptions {
            copy_only,
            compression: match self.options.sql_compression {
                SqlServerCompressionMode::Compress => SqlCompressionArg::Compress,
                SqlServerCompressionMode::DoNotCompress => SqlCompressionArg::DoNotCompress,
                SqlServerCompressionMode::ServerDefault => SqlCompressionArg::ServerDefault,
            },
            checksum: self.options.checksum,
            verify_after_backup: self.options.verify_after_backup,
        }
    }
}

/// Says which foreign backup broke the chain and what repairs it.
fn describe_foreign_backups(
    database_name: &str,
    kind: BackupKind,
    foreign: &[ForeignBackupRecord],
) -> String {
    let newest = foreign.first().map_or_else(String::new, |f| {
        let device = if f.device_path.trim().is_empty() {
            "an unnamed device"
        } else {
            f.device_path.as_str()
        };
        format!(" (the newest at {} to '{device}')", f.finish_date)
    });
    let (made, effect, next_step) = if kind == BackupKind::Diff {
        (
            "FULL",
            "new DIFF backups build on a FULL that DB2WORM does not have",
            "run a FULL backup with DB2WORM",
        )
    } else {
        (
            "LOG",
            "a part of the log is missing in DB2WORM's chain",
            "run a DIFF or FULL backup with DB2WORM",
        )
    };
    format!(
        "Broken backup chain of '{database_name}': another program made {} {made} backup(s){newest}, so {effect}. Next step: {next_step}; then keep the other program from making anything but copy-only backups",
        foreign.len()
    )
}

#[async_trait]
impl BackupProducer for MsSqlBackupProducer {
    fn source_identity(&self, database_name: &str) -> Option<(DatabaseEngine, String)> {
        Some((
            DatabaseEngine::MsSql,
            build_source_id(&self.target, database_name),
        ))
    }

    async fn read_finished_backup(
        &self,
        database_name: &str,
        native_file: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        let (Some(staging_dir), Some(file_name)) = (
            native_file.parent(),
            native_file.file_name().and_then(|n| n.to_str()),
        ) else {
            return Err(PipelineError::Producer(format!(
                "'{}' is not a backup file",
                native_file.display()
            )));
        };
        let (daemon_dir, server_dir, _) = resolve_mssql_staging_paths(&self.target, staging_dir)?;
        let server_file = join_remote_server_path(&server_dir, file_name);
        let mut client = MsSqlClient::connect(&self.build_client_config()?)
            .await
            .map_err(|e| PipelineError::Producer(format!("MS SQL connect failed: {e}")))?;
        let header = client
            .read_finished_backup(
                database_name,
                &server_file.to_string_lossy(),
                self.backup_options(false),
            )
            .await
            .map_err(|e| PipelineError::Producer(e.to_string()))?;
        if header.is_damaged || !header.database_name.eq_ignore_ascii_case(database_name) {
            return Err(PipelineError::Producer(format!(
                "'{file_name}' holds a damaged backup or one of another database ('{}')",
                header.database_name
            )));
        }
        let local_file_path = daemon_dir.join(file_name);
        Ok(ProducedBackup {
            engine: DatabaseEngine::MsSql,
            database_name: database_name.to_string(),
            backup_kind: header.backup_kind,
            is_copy_only: header.is_copy_only,
            original_size_bytes: std::fs::metadata(&local_file_path)?.len(),
            local_file_path,
            sidecar_files: Vec::new(),
            original_file_name: file_name.to_string(),
            mssql_lsn: Some(header.to_manifest_lsn()),
            source_id: Some(build_source_id(&self.target, database_name)),
            pg_globals_status: None,
            pg_pitr: None,
        })
    }

    async fn produce_backup(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        self.produce_backup_with_commit_hook(
            database_name,
            backup_kind,
            copy_only,
            staging_dir,
            &|_| {},
        )
        .await
    }

    async fn produce_backup_with_commit_hook(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
        on_irreplaceable_log_committed: &(dyn Fn(PathBuf) + Send + Sync),
    ) -> Result<ProducedBackup, PipelineError> {
        let cfg = self.build_client_config()?;
        let mut client = MsSqlClient::connect(&cfg)
            .await
            .map_err(|e| PipelineError::Producer(format!("MS SQL connect failed: {e}")))?;

        // Inspect sys.databases readiness (ONLINE, recovery model, master DIFF guard, pseudo-simple guard).
        let dbs = client.discover_databases().await.map_err(|e| {
            PipelineError::Producer(format!("MS SQL discover_databases failed: {e}"))
        })?;
        let mut effective_kind = backup_kind;
        let mut effective_copy_only = copy_only;
        let mut effective_db_bytes = self.options.estimated_db_bytes;
        if let Some(db_info) = dbs
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(database_name))
        {
            effective_db_bytes = effective_db_bytes.max(db_info.data_size_bytes);
            if self.options.ignore_offline_databases
                && !db_info.state.eq_ignore_ascii_case("ONLINE")
            {
                info!(
                    database = database_name,
                    state = %db_info.state,
                    "Skipping non-ONLINE database because ignore_offline_databases = true (#89)"
                );
                return Err(PipelineError::DatabaseSkippedOffline(format!(
                    "{database_name} (state={})",
                    db_info.state
                )));
            }
            evaluate_database_readiness(db_info, effective_kind)
                .map_err(|issue| PipelineError::Producer(issue.to_string()))?;
        }

        let (daemon_dir, server_dir, server_staging_root) =
            resolve_mssql_staging_paths(&self.target, staging_dir)?;
        let is_local_mssql = self.target.sql_server_staging_dir.is_none()
            && crate::staging_acl::is_local_host(&self.target.host);
        if is_local_mssql {
            let acl_staging_root = server_staging_root.clone();
            let acl_op_dir = daemon_dir.clone();
            let acl_data_dir = self.options.secrets_data_dir.clone().unwrap_or_else(|| {
                server_staging_root
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| server_staging_root.clone())
            });
            let acl_instance = self.target.instance_name.clone();
            let acl_status = tokio::task::spawn_blocking(move || {
                crate::staging_acl::ensure_mssql_staging_acl_for_operation(
                    &acl_staging_root,
                    Some(&acl_op_dir),
                    &acl_data_dir,
                    acl_instance.as_deref(),
                )
            })
            .await
            .ok();
            match acl_status {
                Some(crate::staging_acl::StagingAclStatus::Ok { detail }) => {
                    info!(database = database_name, detail = %detail, "Verified local MS SQL staging ACL");
                }
                Some(crate::staging_acl::StagingAclStatus::NeedsManualFix {
                    fix_command,
                    reason,
                    ..
                }) => {
                    warn!(
                        database = database_name,
                        reason = %reason,
                        fix_command = %fix_command,
                        "Local MS SQL staging ACL could not be provisioned automatically"
                    );
                }
                Some(crate::staging_acl::StagingAclStatus::UnsafeTarget { reason }) => {
                    warn!(database = database_name, reason = %reason, "Skipped automatic staging ACL grant");
                }
                _ => {}
            }
        }
        std::fs::create_dir_all(&daemon_dir)?;

        // Layer 1 live DiskGuard: on the very first backup (or after significant DB growth),
        // enforce staging free-space requirements against live `sys.master_files` size BEFORE
        // SQL Server writes a single byte to disk.
        if effective_db_bytes > self.options.estimated_db_bytes {
            let live_required = required_staging_bytes(
                effective_db_bytes,
                effective_kind,
                &self.options.disk_guard,
            );
            if let Err(err) = check_available_space(&daemon_dir, live_required) {
                return match err {
                    db2worm_core::CoreError::InsufficientDiskSpace {
                        mount,
                        available_bytes,
                        required_bytes,
                    } => Err(PipelineError::InsufficientStagingDisk {
                        mount,
                        available: available_bytes,
                        required: required_bytes,
                    }),
                    other => Err(PipelineError::Core(other)),
                };
            }
        }

        // Detect competing foreign backup tools (e.g. SqlBak) scoped to this DB, backup type, & stable staging root (#35, #89, #66)!
        // Keep detection enabled for COPY_ONLY LOG backups too, since a competing regular LOG still
        // advances SQL Server's archive point and leaves a gap between copy-only LOGs.
        if matches!(effective_kind, BackupKind::Diff | BackupKind::Log) {
            let lookback_hours = if effective_kind == BackupKind::Diff {
                24
            } else {
                1
            };
            match client
                .check_chain_breaking_foreign_backups(
                    database_name,
                    &server_staging_root.to_string_lossy(),
                    lookback_hours,
                    effective_kind,
                    self.options.published_anchor_guid.as_deref(),
                )
                .await
            {
                Ok(foreign) if !foreign.is_empty() => match self.options.broken_chain_behavior {
                    BrokenChainBehavior::GenerateWarning => {
                        warn!(
                            database = database_name,
                            foreign_count = foreign.len(),
                            "{}",
                            describe_foreign_backups(database_name, effective_kind, &foreign)
                        );
                    }
                    BrokenChainBehavior::GenerateError => {
                        return Err(PipelineError::Producer(describe_foreign_backups(
                            database_name,
                            effective_kind,
                            &foreign,
                        )));
                    }
                    BrokenChainBehavior::MakeFullBackup => {
                        if effective_copy_only {
                            return Err(PipelineError::Producer(format!(
                                "{}. This job makes copy-only backups, so it cannot make that FULL itself",
                                describe_foreign_backups(database_name, effective_kind, &foreign)
                            )));
                        }
                        if self.options.is_beside_data_backup {
                            return Err(PipelineError::ChainRepairBlocked(
                                describe_foreign_backups(database_name, effective_kind, &foreign),
                            ));
                        }
                        warn!(
                            database = database_name,
                            foreign_count = foreign.len(),
                            "Broken backup chain detected; auto-upgrading backup tier to regular FULL per broken_chain_behavior = make_full_backup (#89, #114)"
                        );
                        effective_kind = BackupKind::Full;
                        // Upgraded FULL MUST be a real base anchor, not COPY_ONLY (#114)!
                        effective_copy_only = false;
                        // Persist upgraded tier into `.db2worm_staging.json` BEFORE dispatching
                        // `BACKUP DATABASE` so a crash during VERIFYONLY/metadata reads preserves it!
                        crate::pipeline::update_staging_marker(
                            staging_dir,
                            effective_kind,
                            effective_copy_only,
                        );
                        if daemon_dir != staging_dir {
                            crate::pipeline::update_staging_marker(
                                &daemon_dir,
                                effective_kind,
                                effective_copy_only,
                            );
                        }
                        // Re-check DiskGuard for full-database staging space BEFORE taking the upgraded FULL (#114)!
                        let full_required = required_staging_bytes(
                            effective_db_bytes,
                            BackupKind::Full,
                            &self.options.disk_guard,
                        );
                        if let Err(err) = check_available_space(&daemon_dir, full_required) {
                            return match err {
                                db2worm_core::CoreError::InsufficientDiskSpace {
                                    mount,
                                    available_bytes,
                                    required_bytes,
                                } => Err(PipelineError::InsufficientStagingDisk {
                                    mount,
                                    available: available_bytes,
                                    required: required_bytes,
                                }),
                                other => Err(PipelineError::Core(other)),
                            };
                        }
                    }
                },
                Ok(_) => {}
                Err(err) => {
                    warn!(
                        database = database_name,
                        error = %err,
                        "Foreign backup history check unavailable (msdb query failed)"
                    );
                }
            }
        }

        // Optional Before-Backup SQL script (#89)
        if let Some(ref pre_sql) = self.options.before_backup_sql
            && !pre_sql.trim().is_empty()
        {
            let scoped_sql = format!(
                "USE {};\n{}",
                db2worm_db_mssql::quote_ident(database_name)
                    .map_err(|e| PipelineError::Producer(e.to_string()))?,
                pre_sql
            );
            client
                .execute_sql_batch(&scoped_sql)
                .await
                .map_err(|e| PipelineError::Producer(format!("Before-backup SQL failed: {e}")))?;
        }

        let ext = effective_kind.native_mssql_extension();
        let file_name = format!(
            "{}_{}.{ext}",
            sanitize_identifier(database_name),
            effective_kind.as_str()
        );
        let server_file_path = join_remote_server_path(&server_dir, &file_name);
        let daemon_file_path = daemon_dir.join(&file_name);
        let server_out_str = server_file_path.to_string_lossy().into_owned();

        let is_irreplaceable_log = effective_kind == BackupKind::Log && !effective_copy_only;
        let is_regular_full = effective_kind == BackupKind::Full && !effective_copy_only;
        let committed_path = daemon_file_path.clone();
        let progress_for_commit = self.options.progress.clone();
        let header = client
            .backup_with_options_and_commit_hook(
                database_name,
                effective_kind,
                &server_out_str,
                self.backup_options(effective_copy_only),
                move |commit| {
                    if commit == BackupCommit::IfFileExists
                        && matches!(committed_path.try_exists(), Ok(false))
                    {
                        return;
                    }
                    if let Some(ref p) = progress_for_commit {
                        p.set_phase(crate::run_profile::PHASE_SQL_VERIFY, None);
                    }
                    if is_irreplaceable_log {
                        // Disarm staging cleanup immediately once BACKUP LOG finishes (before
                        // VERIFYONLY / header / filelist / metadata checks can fail, #13).
                        on_irreplaceable_log_committed(committed_path);
                    } else if is_regular_full {
                        // Regular MS SQL FULL has now updated the differential base; disarm staging
                        // cleanup AND protect it from operator cancellation during VERIFYONLY /
                        // compression / upload so subsequent DIFFs stay valid.
                        on_irreplaceable_log_committed(committed_path);
                        if let Some(ref p) = progress_for_commit {
                            p.set_protected_phase(Some(
                                crate::ProtectedCancelPhase::CommittedRegularFull,
                            ));
                        }
                    }
                },
            )
            .await
            .map_err(|e| {
                let raw = e.to_string();
                let is_windows_target = !server_staging_root.to_string_lossy().starts_with('/');
                let detected_acct = if is_local_mssql {
                    crate::staging_acl::detect_local_mssql_service_account(
                        self.target.instance_name.as_deref(),
                    )
                } else {
                    None
                };
                if let Some(translated) = format_mssql_actionable_error(
                    &raw,
                    database_name,
                    &server_staging_root.to_string_lossy(),
                    detected_acct.as_deref(),
                    is_windows_target,
                ) {
                    PipelineError::Producer(translated)
                } else {
                    PipelineError::Producer(format!("MS SQL backup/verify failed: {raw}"))
                }
            })?;

        let original_size_bytes = std::fs::metadata(&daemon_file_path)
            .map_err(|e| {
                PipelineError::Producer(format!(
                    "SQL Server wrote '{}' but daemon cannot read '{}' (check shared staging / sql_server_staging_dir, #24): {e}",
                    server_file_path.display(),
                    daemon_file_path.display()
                ))
            })?
            .len();

        Ok(ProducedBackup {
            engine: DatabaseEngine::MsSql,
            database_name: database_name.to_string(),
            backup_kind: effective_kind,
            is_copy_only: header.is_copy_only,
            local_file_path: daemon_file_path,
            sidecar_files: Vec::new(),
            original_file_name: file_name,
            original_size_bytes,
            mssql_lsn: Some(header.to_manifest_lsn()),
            source_id: Some(build_source_id(&self.target, database_name)),
            pg_globals_status: None,
            pg_pitr: None,
        })
    }

    /// Executes optional After-Backup SQL ONLY after the native backup is durably published/journaled
    /// so a post-backup SQL error can NEVER delete an already-truncated regular `.trn` (#114)!
    async fn run_after_backup_hook(&self, database_name: &str) -> Result<(), PipelineError> {
        let Some(ref post_sql) = self.options.after_backup_sql else {
            return Ok(());
        };
        if post_sql.trim().is_empty() {
            return Ok(());
        }
        let cfg = self.build_client_config()?;
        let mut client = MsSqlClient::connect(&cfg).await.map_err(|e| {
            PipelineError::Producer(format!("MS SQL connect for after-backup SQL failed: {e}"))
        })?;
        let scoped_sql = format!(
            "USE {};\n{}",
            db2worm_db_mssql::quote_ident(database_name)
                .map_err(|e| PipelineError::Producer(e.to_string()))?,
            post_sql
        );
        client
            .execute_sql_batch(&scoped_sql)
            .await
            .map_err(|e| PipelineError::Producer(format!("After-backup SQL failed: {e}")))
    }
}

/// Live PostgreSQL backup producer (`pg_dump -Fc -Z 0` + `pg_restore --file <null>`, password via `PGPASSWORD` env).
pub struct PostgresBackupProducer {
    target: DatabaseTargetConfig,
    options: ProducerExecutionOptions,
}

impl PostgresBackupProducer {
    pub fn new(target: DatabaseTargetConfig) -> Self {
        let options = ProducerExecutionOptions::from_legacy_target(&target);
        Self { target, options }
    }

    pub fn with_options(target: DatabaseTargetConfig, options: ProducerExecutionOptions) -> Self {
        Self { target, options }
    }

    pub fn build_pg_config(&self) -> Result<PgConfig, PipelineError> {
        let user = self.target.username.as_deref().ok_or_else(|| {
            PipelineError::Producer(format!(
                "PostgreSQL database '{}' requires `username`",
                self.target.name
            ))
        })?;
        let pw = if let Some(key) = self
            .target
            .password_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match resolve_db_secret(self.options.secrets_data_dir.as_deref(), key) {
                Some(secret) => Some(secret),
                None => {
                    return Err(PipelineError::Producer(format!(
                        "PostgreSQL password '{key}' is not set in env or Secret Vault for '{}'",
                        self.target.name
                    )));
                }
            }
        } else {
            resolve_db_secret(
                self.options.secrets_data_dir.as_deref(),
                "DB2WORM_DB_PASSWORD",
            )
        };
        Ok(PgConfig::new(
            self.target.host.clone(),
            self.target.port.unwrap_or(DEFAULT_POSTGRES_PORT),
            user,
            pw,
        )
        .with_tls(
            self.options.encrypt_connection,
            self.target.ca_cert_path.clone(),
        ))
    }
}

/// Computes the live DiskGuard byte budget for a PostgreSQL backup before starting `pg_dump` or
/// `pg_basebackup`. Physical `pg_basebackup` copies the entire cluster (never just one DB label),
/// so it budgets the cluster-wide size (falling back to the sum of all discovered databases and
/// never dropping below `estimated_db_bytes`). Logical `pg_dump` budgets the single target DB on
/// first-ever runs (`estimated_db_bytes == 0`).
fn select_pg_live_disk_guard_bytes(
    is_physical: bool,
    database_name: &str,
    estimated_db_bytes: u64,
    cluster_bytes: Option<u64>,
    discovered: &[PgDatabaseInfo],
) -> Option<u64> {
    if is_physical {
        let discovered_sum = discovered
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.size_bytes));
        let live = cluster_bytes.unwrap_or(0).max(discovered_sum);
        let effective = live.max(estimated_db_bytes);
        (effective > 0).then_some(effective)
    } else if estimated_db_bytes == 0 {
        discovered
            .iter()
            .find(|d| d.name == database_name)
            .map(|d| d.size_bytes)
            .filter(|&sz| sz > 0)
    } else {
        None
    }
}

#[async_trait]
impl BackupProducer for PostgresBackupProducer {
    fn source_identity(&self, database_name: &str) -> Option<(DatabaseEngine, String)> {
        Some((
            DatabaseEngine::PostgreSql,
            build_source_id(&self.target, database_name),
        ))
    }

    async fn produce_backup(
        &self,
        database_name: &str,
        backup_kind: BackupKind,
        copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        let pg_cfg = self.build_pg_config()?;
        let is_physical = self.target.pg_backup_mode == PostgreSqlBackupMode::PhysicalBaseAndWal;

        // Layer 1 live DiskGuard:
        // - Physical `pg_basebackup` backs up the entire cluster (often under a label such as
        //   `pg_cluster`), so always resolve a cluster-wide byte budget before starting.
        // - Logical `pg_dump` resolves the single target DB size on first-ever runs.
        if self.options.disk_guard.full_reserve_bytes > 0
            && (is_physical || self.options.estimated_db_bytes == 0)
        {
            let (cluster_bytes, discovered) = if is_physical {
                let cluster = query_postgres_cluster_size_bytes(&pg_cfg).await.ok();
                let dbs = if cluster.is_some_and(|b| b > 0) {
                    Vec::new()
                } else {
                    db2worm_db_postgres::discover_postgres_databases(&pg_cfg)
                        .await
                        .unwrap_or_default()
                };
                (cluster, dbs)
            } else {
                let dbs = db2worm_db_postgres::discover_postgres_databases(&pg_cfg)
                    .await
                    .unwrap_or_default();
                (None, dbs)
            };
            if let Some(budget_bytes) = select_pg_live_disk_guard_bytes(
                is_physical,
                database_name,
                self.options.estimated_db_bytes,
                cluster_bytes,
                &discovered,
            ) {
                let live_required = required_staging_bytes(
                    budget_bytes,
                    BackupKind::Full,
                    &self.options.disk_guard,
                );
                if let Err(err) = check_available_space(staging_dir, live_required) {
                    return match err {
                        db2worm_core::CoreError::InsufficientDiskSpace {
                            mount,
                            available_bytes,
                            required_bytes,
                        } => Err(PipelineError::InsufficientStagingDisk {
                            mount,
                            available: available_bytes,
                            required: required_bytes,
                        }),
                        other => Err(PipelineError::Core(other)),
                    };
                }
            }
        }

        if is_physical {
            let base_dir = staging_dir.join(crate::pipeline::PG_BASEBACKUP_DIR);
            std::fs::create_dir_all(&base_dir)?;
            run_basebackup_and_verify(&pg_cfg, &base_dir)
                .await
                .map_err(|e| {
                    PipelineError::Producer(format!(
                        "PostgreSQL physical pg_basebackup/verify failed: {e}"
                    ))
                })?;

            let wal_segsize = match query_postgres_wal_segment_size(&pg_cfg).await {
                Ok(sz) => sz,
                Err(err) => {
                    warn!(
                        database = database_name,
                        error = %err,
                        default_bytes = DEFAULT_PG_WAL_SEGSIZE_BYTES,
                        "Failed querying PostgreSQL wal_segment_size; falling back to 16 MiB default"
                    );
                    DEFAULT_PG_WAL_SEGSIZE_BYTES
                }
            };
            let manifest_path = base_dir.join("backup_manifest");
            let (timeline_id, start_wal, stop_wal) =
                extract_pg_backup_manifest_wal_range_from_file(&manifest_path, wal_segsize)
                    .await
                    .map_err(|e| {
                        PipelineError::Producer(format!(
                            "Failed extracting WAL-Ranges from PostgreSQL backup_manifest: {e}"
                        ))
                    })?;

            let system_identifier = match query_postgres_system_identifier(&pg_cfg).await {
                Ok(id) => Some(id),
                Err(err) => {
                    warn!(
                        database = database_name,
                        error = %err,
                        "Could not read the PostgreSQL system_identifier; a re-initialised cluster cannot be told apart for this backup"
                    );
                    None
                }
            };

            let base_tar_path = base_dir.join("base.tar");
            if !base_tar_path.is_file() {
                return Err(PipelineError::Producer(format!(
                    "pg_basebackup did not produce expected '{}'",
                    base_tar_path.display()
                )));
            }
            let original_size_bytes = std::fs::metadata(&base_tar_path)?.len();
            let mut total_uncompressed_bytes = original_size_bytes;
            let mut sidecar_files: Vec<PathBuf> = Vec::new();
            for entry in std::fs::read_dir(&base_dir)? {
                let path = entry?.path();
                if path.is_file() && path != base_tar_path {
                    total_uncompressed_bytes =
                        total_uncompressed_bytes.saturating_add(std::fs::metadata(&path)?.len());
                    sidecar_files.push(path);
                }
            }
            sidecar_files.sort();
            info!(
                database = database_name,
                timeline_id,
                start_wal = %start_wal,
                stop_wal = %stop_wal,
                wal_segsize_bytes = wal_segsize,
                total_uncompressed_bytes,
                sidecars = sidecar_files.len(),
                "PostgreSQL physical pg_basebackup created and verified for WAL-PITR"
            );
            return Ok(ProducedBackup {
                engine: DatabaseEngine::PostgreSql,
                database_name: database_name.to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: copy_only,
                local_file_path: base_tar_path,
                sidecar_files,
                original_file_name: "base.tar".to_string(),
                original_size_bytes,
                mssql_lsn: None,
                source_id: Some(build_source_id(&self.target, database_name)),
                pg_globals_status: None,
                pg_pitr: Some(PgPitrMetadata {
                    timeline_id,
                    start_wal: Some(start_wal),
                    stop_wal: Some(stop_wal),
                    wal_segment_name: None,
                    auxiliary_file_name: None,
                    wal_segsize_bytes: Some(wal_segsize),
                    last_commit_utc: None,
                    total_uncompressed_bytes: Some(total_uncompressed_bytes),
                    system_identifier,
                    wal_commits_inspected: false,
                }),
            });
        }

        let file_name = format!(
            "{}_{}.dump",
            sanitize_identifier(database_name),
            backup_kind.as_str()
        );
        let out_path = staging_dir.join(&file_name);

        dump_database_and_verify(&pg_cfg, database_name, &out_path)
            .await
            .map_err(|e| PipelineError::Producer(format!("PostgreSQL dump/verify failed: {e}")))?;

        // Export cluster globals (`roles`, `tablespaces`) with restricted `--no-role-passwords` fallback
        // and record exact outcome in the manifest (#72).
        let globals_path = staging_dir.join(format!(
            "{}_globals.sql",
            sanitize_identifier(database_name)
        ));
        let mut sidecar_files: Vec<PathBuf> = Vec::new();
        let globals_status = dump_globals_with_fallback(&pg_cfg, &globals_path)
            .await
            .unwrap_or_else(|e| PgGlobalsStatus::Missing {
                reason: e.to_string(),
            });

        match &globals_status {
            PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords => {
                info!(
                    database = database_name,
                    status = ?globals_status,
                    path = %globals_path.display(),
                    "Exported PostgreSQL cluster globals"
                );
                sidecar_files.push(globals_path);
            }
            PgGlobalsStatus::Missing { reason } => {
                warn!(
                    database = database_name,
                    reason = %reason,
                    "PostgreSQL cluster globals could not be exported; recorded in manifest"
                );
                if self.target.require_pg_globals {
                    return Err(PipelineError::Producer(format!(
                        "PostgreSQL globals export failed for '{}' and `require_pg_globals = true`: {reason}",
                        database_name
                    )));
                }
            }
            PgGlobalsStatus::Skipped => {}
        }

        let original_size_bytes = std::fs::metadata(&out_path)?.len();
        Ok(ProducedBackup {
            engine: DatabaseEngine::PostgreSql,
            database_name: database_name.to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: copy_only,
            local_file_path: out_path,
            sidecar_files,
            original_file_name: file_name,
            original_size_bytes,
            mssql_lsn: None,
            source_id: Some(build_source_id(&self.target, database_name)),
            pg_globals_status: Some(globals_status),
            pg_pitr: None,
        })
    }
}

/// Runs weekly-slice `msdb` backup history cleanup for a configured MS SQL Server target
/// ONLY when explicitly enabled via `msdb_cleanup_retention_days` (#36).
pub async fn cleanup_mssql_msdb_history(
    target: &DatabaseTargetConfig,
    retention_days: u32,
) -> Result<usize, PipelineError> {
    cleanup_mssql_msdb_history_with_data_dir(target, retention_days, None).await
}

pub async fn cleanup_mssql_msdb_history_with_data_dir(
    target: &DatabaseTargetConfig,
    retention_days: u32,
    secrets_data_dir: Option<&Path>,
) -> Result<usize, PipelineError> {
    if target.engine != DatabaseEngine::MsSql || retention_days == 0 {
        return Ok(0);
    }
    let mut opts = ProducerExecutionOptions::from_legacy_target(target);
    opts.secrets_data_dir = secrets_data_dir.map(Path::to_path_buf);
    let producer = MsSqlBackupProducer::with_options(target.clone(), opts);
    let cfg = producer.build_client_config()?;
    let mut client = MsSqlClient::connect(&cfg).await.map_err(|e| {
        PipelineError::Producer(format!("MS SQL connect for msdb cleanup failed: {e}"))
    })?;
    client
        .cleanup_msdb_history_weekly(i64::from(retention_days))
        .await
        .map_err(|e| PipelineError::Producer(format!("msdb weekly cleanup failed: {e}")))
}

/// Builds the appropriate live database producer for a configured `DatabaseTargetConfig`.
pub fn build_producer(target: &DatabaseTargetConfig) -> Box<dyn BackupProducer> {
    build_producer_with_options(target, ProducerExecutionOptions::from_legacy_target(target))
}

/// Builds a live database producer honoring full per-job execution overrides (#89).
pub fn build_producer_with_options(
    target: &DatabaseTargetConfig,
    options: ProducerExecutionOptions,
) -> Box<dyn BackupProducer> {
    match target.engine {
        DatabaseEngine::MsSql => {
            Box::new(MsSqlBackupProducer::with_options(target.clone(), options))
        }
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => Box::new(
            PostgresBackupProducer::with_options(target.clone(), options),
        ),
    }
}

/// Maximum idle duration for a pooled standby MS SQL TDS connection before reconnecting.
const MSSQL_POOL_MAX_IDLE: Duration = Duration::from_secs(60);
const STATEMENT_PROGRESS_INTERVAL: Duration = Duration::from_secs(1);
/// The progress is only for display, so a server that refuses to report it is left alone.
const MAX_STATEMENT_PROGRESS_FAILURES: u32 = 5;

/// Live MS SQL / PostgreSQL executor powering automated Warm-Standby mirroring,
/// isolated `DBCC CHECKDB` verification, and Emergency Failover (`WITH RECOVERY`).
/// Pools a single reused `MsSqlClient` across all steps of a cycle to avoid opening 50+ TCP/TLS sessions (#113).
pub struct LiveStandbyExecutor {
    conn: DbmsConnectionConfig,
    data_dir: PathBuf,
    min_free_disk_gb: u64,
    mssql_pool: tokio::sync::Mutex<Option<(MsSqlClient, Instant)>>,
    progress: Option<crate::JobProgressHandle>,
}

impl LiveStandbyExecutor {
    #[must_use]
    pub fn new(conn: DbmsConnectionConfig, data_dir: PathBuf) -> Self {
        Self {
            conn,
            data_dir,
            min_free_disk_gb: 0,
            mssql_pool: tokio::sync::Mutex::new(None),
            progress: None,
        }
    }

    /// Reports the steps inside the database server to `progress`.
    #[must_use]
    pub fn with_progress(mut self, progress: Option<crate::JobProgressHandle>) -> Self {
        self.progress = progress;
        self
    }

    /// Configures the minimum free-space reserve (in GiB) enforced on SQL Server target volumes
    /// before executing `RESTORE DATABASE`.
    #[must_use]
    pub fn with_min_free_disk_gb(mut self, gb: u64) -> Self {
        self.min_free_disk_gb = gb;
        self
    }

    fn build_mssql_config(&self) -> Result<MsSqlConfig, String> {
        let dummy = self
            .conn
            .to_database_target("master", &JobOptionsConfig::default());
        let opts = ProducerExecutionOptions {
            encrypt_connection: self.conn.encrypt_connection,
            secrets_data_dir: Some(self.data_dir.clone()),
            ..ProducerExecutionOptions::from_legacy_target(&dummy)
        };
        MsSqlBackupProducer::with_options(dummy, opts)
            .build_client_config()
            .map_err(|e| e.to_string())
    }

    fn build_pg_config(&self) -> Result<PgConfig, String> {
        let dummy = self
            .conn
            .to_database_target("postgres", &JobOptionsConfig::default());
        let opts = ProducerExecutionOptions {
            encrypt_connection: self.conn.encrypt_connection,
            secrets_data_dir: Some(self.data_dir.clone()),
            ..ProducerExecutionOptions::from_legacy_target(&dummy)
        };
        PostgresBackupProducer::with_options(dummy, opts)
            .build_pg_config()
            .map_err(|e| e.to_string())
    }

    async fn connect_mssql(&self) -> Result<MsSqlClient, String> {
        let cfg = self.build_mssql_config()?;
        MsSqlClient::connect(&cfg)
            .await
            .map_err(|e| format!("MS SQL standby connect to '{}' failed: {e}", self.conn.name))
    }

    async fn take_or_connect_mssql(&self) -> Result<(MsSqlClient, bool), String> {
        let existing = self.mssql_pool.lock().await.take();
        if let Some((client, returned_at)) = existing
            && returned_at.elapsed() <= MSSQL_POOL_MAX_IDLE
        {
            return Ok((client, true));
        }
        Ok((self.connect_mssql().await?, false))
    }

    /// A connection for a statement that may run for hours, with its session number if the progress
    /// of the statement is wanted.
    async fn connect_for_long_statement(&self) -> Result<(MsSqlClient, Option<i32>), String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        let is_wanted = self
            .progress
            .as_ref()
            .is_some_and(crate::JobProgressHandle::wants_statement_progress);
        if !is_wanted {
            return Ok((client, None));
        }
        let mut session_id = client.session_id().await;
        if session_id.is_err() && reused {
            // The server may have closed the idle connection.
            client = self.connect_mssql().await?;
            session_id = client.session_id().await;
        }
        match session_id {
            Ok(session_id) => Ok((client, Some(session_id))),
            // The connection may be broken now; the statement must not suffer from that.
            Err(_) => Ok((self.connect_mssql().await?, None)),
        }
    }

    /// Waits for `statement` and meanwhile asks the server over a second connection how far it is.
    async fn with_statement_progress<T>(
        &self,
        session_id: Option<i32>,
        statement: impl Future<Output = T>,
    ) -> T {
        let (Some(progress), Some(session_id)) = (&self.progress, session_id) else {
            return statement.await;
        };
        let watch = async {
            // Most LOG backups are restored before the first look.
            tokio::time::sleep(STATEMENT_PROGRESS_INTERVAL).await;
            let mut failures = 0;
            let mut monitor = None;
            while failures < MAX_STATEMENT_PROGRESS_FAILURES {
                let look = async {
                    let mut client = match monitor.take() {
                        Some(client) => client,
                        None => self.connect_mssql().await?,
                    };
                    let state = client.statement_progress(session_id).await;
                    let state = state.map_err(|e| e.to_string())?;
                    Ok::<_, String>((client, state))
                };
                match look.await {
                    Ok((client, state)) => {
                        failures = 0;
                        monitor = Some(client);
                        if let Some(state) = state {
                            progress.update_statement_progress(&state);
                        }
                    }
                    Err(error) => {
                        failures += 1;
                        tracing::debug!(
                            operation_id = %progress.operation_id(),
                            session_id,
                            error,
                            "Cannot read the progress of the statement"
                        );
                    }
                }
                tokio::time::sleep(STATEMENT_PROGRESS_INTERVAL).await;
            }
            std::future::pending::<T>().await
        };
        tokio::select! {
            biased;
            result = statement => result,
            result = watch => result,
        }
    }

    async fn return_mssql(&self, client: MsSqlClient) {
        *self.mssql_pool.lock().await = Some((client, Instant::now()));
    }
}

#[async_trait]
impl StandbyTargetExecutor for LiveStandbyExecutor {
    async fn query_mssql_db_state(&self, db_name: &str) -> Result<TargetDbState, String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.query_database_state(db_name).await {
            Ok(state) => {
                self.return_mssql(client).await;
                Ok(state)
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .query_database_state(db_name)
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.query_default_data_paths().await {
            Ok(dirs) => {
                self.return_mssql(client).await;
                Ok(dirs)
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .query_default_data_paths()
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn read_mssql_filelist(
        &self,
        server_backup_path: &str,
    ) -> Result<Vec<MsSqlLogicalFile>, String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.read_backup_filelist(server_backup_path).await {
            Ok(files) => {
                self.return_mssql(client).await;
                Ok(files)
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .read_backup_filelist(server_backup_path)
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn mssql_login_without_restore_rights(&self) -> Result<Option<String>, String> {
        // A new connection sees a role that was granted a moment ago.
        let mut client = self.connect_mssql().await?;
        let missing = client
            .login_without_restore_rights()
            .await
            .map_err(|e| e.to_string())?;
        self.return_mssql(client).await;
        Ok(missing)
    }

    async fn query_mssql_volume_stats(&self) -> Result<Vec<MsSqlVolumeInfo>, String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.query_volume_free_space().await {
            Ok(vols) => {
                self.return_mssql(client).await;
                Ok(vols)
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .query_volume_free_space()
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn query_mssql_db_file_allocations(
        &self,
        db_name: &str,
    ) -> Result<Vec<MsSqlDbFileAllocation>, String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.query_database_file_allocations(db_name).await {
            Ok(files) => {
                self.return_mssql(client).await;
                Ok(files)
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .query_database_file_allocations(db_name)
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn volume_reserve_bytes(&self) -> u64 {
        self.min_free_disk_gb.saturating_mul(GIB)
    }

    async fn query_mssql_db_is_managed_restore_test(&self, db_name: &str) -> Result<bool, String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.query_database_is_managed_restore_test(db_name).await {
            Ok(managed) => {
                self.return_mssql(client).await;
                Ok(managed)
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .query_database_is_managed_restore_test(db_name)
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn mark_mssql_db_managed_restore_test(&self, db_name: &str) -> Result<(), String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.mark_database_managed_restore_test(db_name).await {
            Ok(()) => {
                self.return_mssql(client).await;
                Ok(())
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .mark_database_managed_restore_test(db_name)
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn disconnect_mssql_sessions(&self, db_name: &str) -> Result<(), String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.disconnect_database_sessions(db_name).await {
            Ok(()) => {
                self.return_mssql(client).await;
                Ok(())
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .disconnect_database_sessions(db_name)
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    fn begin_restore_step(&self, files: &[(BackupKind, String)], index: usize) {
        if let Some(ref progress) = self.progress {
            progress.begin_restore_step(files, index);
        }
    }

    fn begin_cleanup(&self, db_name: &str) {
        if let Some(ref progress) = self.progress {
            progress.set_phase("cleanup", Some(db_name.to_string()));
        }
    }

    async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String> {
        let (mut client, session_id) = self.connect_for_long_statement().await?;
        let res = self
            .with_statement_progress(session_id, client.execute_sql_batch(sql))
            .await
            .map_err(|e| e.to_string());
        if res.is_ok() {
            self.return_mssql(client).await;
        }
        res
    }

    async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String> {
        if let Some(ref progress) = self.progress {
            progress.set_phase(crate::run_profile::PHASE_CHECKDB, Some(db_name.to_string()));
        }
        let (mut client, session_id) = self.connect_for_long_statement().await?;
        let checked = self
            .with_statement_progress(session_id, client.run_checkdb(db_name))
            .await;
        match checked {
            Ok(report) => {
                self.return_mssql(client).await;
                Ok(report)
            }
            Err(err) => {
                let login = client.server_banner().await.map(|(_, login, _)| login);
                let login =
                    login.unwrap_or_else(|_| self.conn.username.clone().unwrap_or_default());
                Err(db2worm_db_mssql::explain_checkdb_error(
                    &err.to_string(),
                    &login,
                ))
            }
        }
    }

    async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String> {
        let (mut client, reused) = self.take_or_connect_mssql().await?;
        match client.drop_database_if_exists(db_name).await {
            Ok(()) => {
                self.return_mssql(client).await;
                Ok(())
            }
            Err(_) if reused => {
                let mut fresh = self.connect_mssql().await?;
                let res = fresh
                    .drop_database_if_exists(db_name)
                    .await
                    .map_err(|e| e.to_string());
                if res.is_ok() {
                    self.return_mssql(fresh).await;
                }
                res
            }
            Err(e) => Err(e.to_string()),
        }
    }

    async fn promote_mssql_database(&self, db_name: &str) -> Result<(), String> {
        let (mut client, _) = self.take_or_connect_mssql().await?;
        let res = client
            .promote_standby_database(db_name)
            .await
            .map_err(|e| e.to_string());
        if res.is_ok() {
            self.return_mssql(client).await;
        }
        res
    }

    fn translate_mssql_backup_path(&self, daemon_local_path: &Path, work_dir: &Path) -> String {
        let abs_local = strip_verbatim_prefix(&if daemon_local_path.is_absolute() {
            daemon_local_path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(daemon_local_path))
                .unwrap_or_else(|_| daemon_local_path.to_path_buf())
        });
        let Some(ref server_root) = self.conn.sql_server_staging_dir else {
            return abs_local.to_string_lossy().into_owned();
        };
        let abs_work = strip_verbatim_prefix(&if work_dir.is_absolute() {
            work_dir.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|c| c.join(work_dir))
                .unwrap_or_else(|_| work_dir.to_path_buf())
        });
        let op_leaf = abs_work
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("standby");
        let rel_cow = match abs_local.strip_prefix(&abs_work) {
            Ok(stripped) => stripped.to_string_lossy().into_owned(),
            Err(_) => abs_local
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "backup.bak".to_string()),
        };
        let root_str = server_root.to_string_lossy();
        if root_str.starts_with('/') {
            let clean_rel = rel_cow.replace('\\', "/");
            format!(
                "{}/{op_leaf}/{}",
                root_str.trim_end_matches('/'),
                clean_rel.trim_start_matches('/')
            )
        } else {
            let clean_rel = rel_cow.replace('/', "\\");
            format!(
                "{}\\{op_leaf}\\{}",
                root_str.trim_end_matches(['\\', '/']),
                clean_rel.trim_start_matches(['\\', '/'])
            )
        }
    }

    async fn query_postgres_db_ownership(
        &self,
        db_name: &str,
    ) -> Result<PgTargetDbOwnership, String> {
        let pg_cfg = self.build_pg_config()?;
        query_postgres_db_ownership(&pg_cfg, db_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn query_postgres_hotspare(&self, db_name: &str) -> Result<PgHotspareStatus, String> {
        query_postgres_hotspare(&self.build_pg_config()?, db_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn release_postgres_hotspare(&self, db_name: &str) -> Result<(), String> {
        release_postgres_hotspare(&self.build_pg_config()?, db_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn drop_postgres_check_database(&self, db_name: &str) -> Result<(), String> {
        drop_postgres_check_database(&self.build_pg_config()?, db_name)
            .await
            .map_err(|e| e.to_string())
    }

    async fn restore_and_verify_postgres(
        &self,
        target_db: &str,
        dump_path: &Path,
        overwrite_existing: bool,
        purpose: PgRestorePurpose,
    ) -> Result<String, String> {
        let pg_cfg = self.build_pg_config()?;
        if let Some(ref progress) = self.progress {
            let size = std::fs::metadata(dump_path).map_or(0, |file| file.len());
            progress.add_step_bytes(&["restoring_db", crate::run_profile::PHASE_PG_CHECK], size);
        }
        restore_database_and_verify(&pg_cfg, target_db, dump_path, overwrite_existing, purpose)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Live `LiveRestoreVerifier` executing real isolated `RESTORE` + `DBCC CHECKDB` (MS SQL)
/// or `pg_restore` (PostgreSQL) with pre-restore volume space checks, ownership verification
/// (never dropping a foreign `<db>_RestoreTest` DB), and guaranteed cleanup.
pub struct LiveDbRestoreVerifier {
    executor: LiveStandbyExecutor,
    relocate_data_dir: Option<PathBuf>,
    reserve_bytes: u64,
}

impl LiveDbRestoreVerifier {
    #[must_use]
    pub fn new(
        conn: DbmsConnectionConfig,
        data_dir: PathBuf,
        relocate_data_dir: Option<PathBuf>,
    ) -> Self {
        Self::new_with_reserve(conn, data_dir, relocate_data_dir, 20 * GIB)
    }

    #[must_use]
    pub fn new_with_reserve(
        conn: DbmsConnectionConfig,
        data_dir: PathBuf,
        relocate_data_dir: Option<PathBuf>,
        reserve_bytes: u64,
    ) -> Self {
        Self {
            executor: LiveStandbyExecutor::new(conn, data_dir),
            relocate_data_dir,
            reserve_bytes,
        }
    }

    /// Reports the steps inside the database server to `progress`.
    #[must_use]
    pub fn with_progress(mut self, progress: Option<crate::JobProgressHandle>) -> Self {
        self.executor = self.executor.with_progress(progress);
        self
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_mssql_restore_with_executor<E: StandbyTargetExecutor>(
    executor: &E,
    conn_host: &str,
    conn_port: Option<u16>,
    conn_instance: Option<&str>,
    conn_label: &str,
    data_dir_root: &Path,
    relocate_data_dir: Option<&Path>,
    reserve_bytes: u64,
    target_db: &str,
    steps: &[(BackupKind, String)],
    script_sql: &str,
) -> Result<String, PipelineError> {
    if steps.is_empty() {
        return Err(PipelineError::Producer(
            "No backup files provided for live MS SQL restore verification".to_string(),
        ));
    }
    let work_root = Path::new(&steps[0].1)
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("."));
    let (data_dir, log_dir) = if let Some(reloc) = relocate_data_dir
        && !reloc.to_string_lossy().trim().is_empty()
    {
        let s = reloc.to_string_lossy().trim().to_string();
        (s.clone(), s)
    } else {
        let (d, l) = executor.query_mssql_default_dirs().await.map_err(|e| {
            PipelineError::Producer(format!(
                "Cannot run live MS SQL restore test: failed querying InstanceDefaultDataPath (configure relocate_data_dir): {e}"
            ))
        })?;
        let d_clean = d.trim().to_string();
        if d_clean.is_empty() {
            return Err(PipelineError::Producer(
                "Cannot run live MS SQL restore test: target SQL Server InstanceDefaultDataPath is empty and relocate_data_dir is not configured — refusing restore without WITH MOVE (#114)"
                    .to_string(),
            ));
        }
        let l_clean = if l.trim().is_empty() {
            d_clean.clone()
        } else {
            l.trim().to_string()
        };
        (d_clean, l_clean)
    };
    let first_server = executor.translate_mssql_backup_path(Path::new(&steps[0].1), work_root);
    let initial_logical_files = executor
        .read_mssql_filelist(&first_server)
        .await
        .map_err(PipelineError::Producer)?;
    // Discover files added AND track maximum allocated `size_bytes` across subsequent DIFF/LOG
    // steps so WITH MOVE and the pre-restore volume space guard account for file growth across the chain (#70).
    let mut all_logical_files = initial_logical_files.clone();
    let mut known_logical: std::collections::HashMap<String, usize> = all_logical_files
        .iter()
        .enumerate()
        .map(|(i, lf)| (lf.logical_name.to_ascii_lowercase(), i))
        .collect();
    let mut per_step_new: Vec<Vec<usize>> = vec![Vec::new(); steps.len()];
    for (idx, (_, local_path)) in steps.iter().enumerate().skip(1) {
        let sp = executor.translate_mssql_backup_path(Path::new(local_path), work_root);
        let step_files = executor
            .read_mssql_filelist(&sp)
            .await
            .map_err(PipelineError::Producer)?;
        for lf in step_files {
            let key = lf.logical_name.to_ascii_lowercase();
            if let Some(&existing_idx) = known_logical.get(&key) {
                let existing = &mut all_logical_files[existing_idx];
                existing.size_bytes = match (existing.size_bytes, lf.size_bytes) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (None, Some(b)) => Some(b),
                    (Some(a), None) => Some(a),
                    (None, None) => None,
                };
            } else {
                let new_idx = all_logical_files.len();
                known_logical.insert(key, new_idx);
                all_logical_files.push(lf);
                per_step_new[idx].push(new_idx);
            }
        }
    }
    crate::standby::validate_mssql_relocated_moves(
        target_db,
        &all_logical_files,
        &data_dir,
        &log_dir,
    )
    .map_err(PipelineError::Producer)?;

    // Barrier 1: Verify SQL Server target data/log volumes have sufficient free space BEFORE
    // dropping or creating any database (protects production volumes from log-growth outage).
    let volumes = executor
        .query_mssql_volume_stats()
        .await
        .map_err(|e| {
            PipelineError::Producer(format!(
                "Cannot verify SQL Server volume free space via sys.dm_os_volume_stats before RESTORE: {e}"
            ))
        })?;
    validate_mssql_restore_volume_space(
        &all_logical_files,
        &data_dir,
        &log_dir,
        &volumes,
        reserve_bytes,
    )
    .map_err(PipelineError::Producer)?;

    let mut saw_primary = false;
    let relocated_dests: Vec<String> = all_logical_files
        .iter()
        .enumerate()
        .map(|(i, lf)| {
            db2worm_db_mssql::build_relocate_dest_path(
                target_db,
                i,
                lf,
                &data_dir,
                &log_dir,
                &mut saw_primary,
            )
        })
        .collect();

    // Barrier 2: Never drop a foreign `<db>_RestoreTest` database — only drop when owned by
    // DB2WORM (recorded in `owned_restore_test_dbs.json` or stamped with DB2WORM_MANAGED_RESTORE_TEST).
    let owner_key = RestoreTestOwnershipStore::build_key(
        DatabaseEngine::MsSql,
        conn_host,
        conn_port,
        conn_instance,
        target_db,
    );
    let mut ownership =
        RestoreTestOwnershipStore::load_checked(data_dir_root).map_err(PipelineError::Producer)?;
    let existing_state = executor
        .query_mssql_db_state(target_db)
        .await
        .map_err(PipelineError::Producer)?;
    if existing_state != TargetDbState::NotFound {
        let is_owned = ownership.is_owned(&owner_key)
            || (existing_state == TargetDbState::Online
                && executor
                    .query_mssql_db_is_managed_restore_test(target_db)
                    .await
                    .unwrap_or(false));
        if !is_owned {
            return Err(PipelineError::Producer(format!(
                "Refusing to drop existing database '{target_db}' on '{conn_label}': it was not created by DB2WORM (missing local ownership record and DB2WORM_MANAGED_RESTORE_TEST extended property). Rename or drop it manually if it is obsolete."
            )));
        }
        executor
            .drop_mssql_database(target_db)
            .await
            .map_err(PipelineError::Producer)?;
    }

    // Record ownership atomically BEFORE Step 0 RESTORE so crash recovery can clean up stale DB2WORM DBs.
    ownership
        .record_owned(data_dir_root, owner_key.clone())
        .map_err(PipelineError::Producer)?;

    let use_checksum = script_sql.contains(", CHECKSUM") || script_sql.contains("WITH CHECKSUM");
    let inner = async {
        for (idx, (kind, local_path)) in steps.iter().enumerate() {
            let is_first = idx == 0;
            let is_last = idx + 1 == steps.len();
            let recovery = if is_last {
                MsSqlStepRecovery::Recovery
            } else {
                MsSqlStepRecovery::NoRecovery
            };
            let server_path = executor.translate_mssql_backup_path(Path::new(local_path), work_root);
            let mut sql = build_mssql_restore_step_sql_with_checksum(
                target_db,
                *kind,
                &server_path,
                &recovery,
                false,
                use_checksum,
                if is_first {
                    initial_logical_files.as_slice()
                } else {
                    &[]
                },
                Some(&data_dir),
                Some(&log_dir),
            )
            .map_err(|e| PipelineError::Producer(e.to_string()))?;
            if !is_first && !per_step_new[idx].is_empty() {
                sql = crate::standby::append_mssql_move_clauses(
                    &sql,
                    &per_step_new[idx],
                    &all_logical_files,
                    &relocated_dests,
                )
                .map_err(PipelineError::Producer)?;
            }
            executor.begin_restore_step(steps, idx);
            executor
                .execute_mssql_sql(&sql)
                .await
                .map_err(PipelineError::Producer)?;
        }
        if let Err(err) = executor.mark_mssql_db_managed_restore_test(target_db).await {
            warn!(target_db, error = %err, "Failed stamping DB2WORM_MANAGED_RESTORE_TEST extended property (local ownership registry still active)");
        }
        executor
            .run_mssql_checkdb(target_db)
            .await
            .map_err(PipelineError::Producer)
    }
    .await;

    executor.begin_cleanup(target_db);
    // Always drop temporary restore-test DB even if restore or CHECKDB failed; remove ownership
    // entry ONLY after DROP DATABASE succeeds so failed drops remain marked as DB2WORM-owned.
    match executor.drop_mssql_database(target_db).await {
        Ok(()) => {
            if let Err(err) = ownership.remove_owned(data_dir_root, &owner_key) {
                warn!(target_db, error = %err, "Failed removing restore-test ownership record after DROP");
            }
        }
        Err(err) => {
            warn!(target_db, error = %err, "Failed dropping temporary restore-test database");
        }
    }

    let report = inner?;
    if !report.passed {
        return Err(PipelineError::Producer(format!(
            "DBCC CHECKDB corruption detected on '{target_db}' ({} issue(s)): {}",
            report.issues.len(),
            report.summary
        )));
    }
    Ok(report.summary)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_postgres_restore_with_executor<E: StandbyTargetExecutor>(
    executor: &E,
    conn_host: &str,
    conn_port: Option<u16>,
    conn_label: &str,
    data_dir_root: &Path,
    target_db: &str,
    dump_path: &str,
) -> Result<String, PipelineError> {
    let owner_key = RestoreTestOwnershipStore::build_key(
        DatabaseEngine::PostgreSql,
        conn_host,
        conn_port,
        None,
        target_db,
    );
    let mut ownership =
        RestoreTestOwnershipStore::load_checked(data_dir_root).map_err(PipelineError::Producer)?;
    let existing = executor
        .query_postgres_db_ownership(target_db)
        .await
        .map_err(PipelineError::Producer)?;
    let overwrite_existing = match existing {
        PgTargetDbOwnership::NotFound => false,
        PgTargetDbOwnership::ManagedRestoreTest => true,
        PgTargetDbOwnership::Foreign => {
            if ownership.is_owned(&owner_key) {
                true
            } else {
                return Err(PipelineError::Producer(format!(
                    "Refusing to drop existing PostgreSQL database '{target_db}' on '{conn_label}': it was not created by DB2WORM (missing local ownership record and DB2WORM_MANAGED_RESTORE_TEST database comment). Rename or drop it manually if it is obsolete."
                )));
            }
        }
    };
    ownership
        .record_owned(data_dir_root, owner_key.clone())
        .map_err(PipelineError::Producer)?;
    let res = executor
        .restore_and_verify_postgres(
            target_db,
            Path::new(dump_path),
            overwrite_existing,
            PgRestorePurpose::Test,
        )
        .await
        .map_err(PipelineError::Producer);
    // Remove ownership record whenever the temporary DB was dropped — including when `pg_restore`
    // or integrity checks failed AFTER cleanup successfully dropped `target_db` — so a future
    // unrelated DB with the same name can never inherit stale ownership.
    let db_cleaned_up = res.is_ok()
        || matches!(
            executor.query_postgres_db_ownership(target_db).await,
            Ok(PgTargetDbOwnership::NotFound)
        );
    if db_cleaned_up && let Err(err) = ownership.remove_owned(data_dir_root, &owner_key) {
        warn!(target_db, error = %err, "Failed removing PostgreSQL restore-test ownership record after DROP");
    }
    res
}

#[async_trait]
impl LiveRestoreVerifier for LiveDbRestoreVerifier {
    fn staging_work_parent(&self, data_dir: &Path) -> PathBuf {
        if self.executor.conn.sql_server_staging_dir.is_some() {
            data_dir.join("staging")
        } else {
            data_dir.join("restore_tests")
        }
    }

    async fn prepare_work_parent(&self, work_parent: &Path, data_dir: &Path) {
        crate::staging_acl::provision_mssql_work_root(work_parent, data_dir, &self.executor.conn)
            .await;
    }

    async fn verify_mssql_restore(
        &self,
        target_db: &str,
        steps: &[(BackupKind, String)],
        script_sql: &str,
    ) -> Result<String, PipelineError> {
        verify_mssql_restore_with_executor(
            &self.executor,
            &self.executor.conn.host,
            self.executor.conn.port,
            self.executor.conn.instance_name.as_deref(),
            &self.executor.conn.name,
            &self.executor.data_dir,
            self.relocate_data_dir.as_deref(),
            self.reserve_bytes,
            target_db,
            steps,
            script_sql,
        )
        .await
    }

    async fn verify_postgres_restore(
        &self,
        target_db: &str,
        dump_path: &str,
        _globals_path: Option<&str>,
    ) -> Result<String, PipelineError> {
        verify_postgres_restore_with_executor(
            &self.executor,
            &self.executor.conn.host,
            self.executor.conn.port,
            &self.executor.conn.name,
            &self.executor.data_dir,
            target_db,
            dump_path,
        )
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn postgres_build_pg_config_upgrades_to_verify_ca_when_ca_cert_set() {
        let mut target = DatabaseTargetConfig {
            name: "app".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("postgres".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: Some(PathBuf::from("/etc/ssl/pg-ca.pem")),
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            sql_compress: false,
            enabled: true,
        };
        let opts_enc = ProducerExecutionOptions::from_legacy_target(&target);
        let cfg = PostgresBackupProducer::with_options(target.clone(), opts_enc.clone())
            .build_pg_config()
            .unwrap();
        assert_eq!(cfg.ssl_mode, "verify-ca");

        let mut opts_plain = ProducerExecutionOptions::from_legacy_target(&target);
        opts_plain.encrypt_connection = false;
        let cfg_plain = PostgresBackupProducer::with_options(target.clone(), opts_plain)
            .build_pg_config()
            .unwrap();
        assert_eq!(cfg_plain.ssl_mode, "disable");

        target.ca_cert_path = None;
        let cfg_no_ca = PostgresBackupProducer::with_options(target, opts_enc)
            .build_pg_config()
            .unwrap();
        assert_eq!(cfg_no_ca.ssl_mode, "require");
    }

    #[tokio::test]
    async fn live_restore_verifier_blocks_insufficient_volume_and_foreign_databases() {
        use std::sync::Mutex;

        struct StubExecutor {
            db_state: TargetDbState,
            mssql_managed_prop: bool,
            pg_ownership: Mutex<PgTargetDbOwnership>,
            pg_restore_fail: Option<&'static str>,
            pg_drop_on_fail: bool,
            volumes: Vec<MsSqlVolumeInfo>,
            files_by_step: Vec<Vec<MsSqlLogicalFile>>,
            filelist_calls: Mutex<usize>,
            dropped: Mutex<Vec<String>>,
            restored_sql: Mutex<Vec<String>>,
            marked: Mutex<Vec<String>>,
            pg_restored: Mutex<Vec<(String, bool)>>,
        }

        #[async_trait]
        impl StandbyTargetExecutor for StubExecutor {
            async fn query_mssql_db_state(&self, _db_name: &str) -> Result<TargetDbState, String> {
                Ok(self.db_state.clone())
            }
            async fn query_mssql_default_dirs(&self) -> Result<(String, String), String> {
                Ok((r"D:\SQLData".to_string(), r"D:\SQLLog".to_string()))
            }
            async fn read_mssql_filelist(
                &self,
                _server_backup_path: &str,
            ) -> Result<Vec<MsSqlLogicalFile>, String> {
                let mut idx = self.filelist_calls.lock().unwrap();
                let current = *idx;
                *idx += 1;
                Ok(self
                    .files_by_step
                    .get(current)
                    .or_else(|| self.files_by_step.last())
                    .cloned()
                    .unwrap_or_default())
            }
            async fn query_mssql_volume_stats(&self) -> Result<Vec<MsSqlVolumeInfo>, String> {
                Ok(self.volumes.clone())
            }
            async fn query_mssql_db_is_managed_restore_test(
                &self,
                _db_name: &str,
            ) -> Result<bool, String> {
                Ok(self.mssql_managed_prop)
            }
            async fn mark_mssql_db_managed_restore_test(
                &self,
                db_name: &str,
            ) -> Result<(), String> {
                self.marked.lock().unwrap().push(db_name.to_string());
                Ok(())
            }
            async fn disconnect_mssql_sessions(&self, _db_name: &str) -> Result<(), String> {
                Ok(())
            }
            async fn execute_mssql_sql(&self, sql: &str) -> Result<(), String> {
                self.restored_sql.lock().unwrap().push(sql.to_string());
                Ok(())
            }
            async fn run_mssql_checkdb(&self, db_name: &str) -> Result<CheckDbReport, String> {
                Ok(db2worm_db_mssql::evaluate_checkdb_rows(db_name, Vec::new()))
            }
            async fn drop_mssql_database(&self, db_name: &str) -> Result<(), String> {
                self.dropped.lock().unwrap().push(db_name.to_string());
                Ok(())
            }
            async fn promote_mssql_database(&self, _db_name: &str) -> Result<(), String> {
                Ok(())
            }
            async fn query_postgres_db_ownership(
                &self,
                _db_name: &str,
            ) -> Result<PgTargetDbOwnership, String> {
                Ok(*self.pg_ownership.lock().unwrap())
            }
            async fn restore_and_verify_postgres(
                &self,
                target_db: &str,
                _dump_path: &Path,
                overwrite_existing: bool,
                _purpose: PgRestorePurpose,
            ) -> Result<String, String> {
                self.pg_restored
                    .lock()
                    .unwrap()
                    .push((target_db.to_string(), overwrite_existing));
                if let Some(err_msg) = self.pg_restore_fail {
                    if self.pg_drop_on_fail {
                        *self.pg_ownership.lock().unwrap() = PgTargetDbOwnership::NotFound;
                    }
                    return Err(err_msg.to_string());
                }
                Ok("ok".to_string())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let files = vec![
            MsSqlLogicalFile {
                logical_name: "ERP".to_string(),
                physical_name: r"D:\SQL\ERP.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: Some(141 * GIB),
            },
            MsSqlLogicalFile {
                logical_name: "ERP_log".to_string(),
                physical_name: r"D:\SQL\ERP_log.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: Some(105 * GIB),
            },
        ];
        let steps = vec![(BackupKind::Full, r"C:\stage\step_0\erp.bak".to_string())];

        // 1) Insufficient target SQL Server volume space aborts BEFORE drop and BEFORE RESTORE!
        let tight = StubExecutor {
            db_state: TargetDbState::NotFound,
            mssql_managed_prop: false,
            pg_ownership: Mutex::new(PgTargetDbOwnership::NotFound),
            pg_restore_fail: None,
            pg_drop_on_fail: false,
            volumes: vec![MsSqlVolumeInfo {
                volume_mount_point: r"D:\".to_string(),
                available_bytes: 200 * GIB,
                total_bytes: 500 * GIB,
                is_linux_path_fallback: false,
            }],
            files_by_step: vec![files.clone()],
            filelist_calls: Mutex::new(0),
            dropped: Mutex::new(Vec::new()),
            restored_sql: Mutex::new(Vec::new()),
            marked: Mutex::new(Vec::new()),
            pg_restored: Mutex::new(Vec::new()),
        };
        let err = verify_mssql_restore_with_executor(
            &tight,
            "127.0.0.1",
            Some(1433),
            None,
            "ProdSQL",
            dir.path(),
            None,
            20 * GIB,
            "ERP_RestoreTest",
            &steps,
            "WITH CHECKSUM",
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("Insufficient free space"));
        assert!(tight.dropped.lock().unwrap().is_empty());
        assert!(tight.restored_sql.lock().unwrap().is_empty());

        // 1b) File growth across FULL (50 GiB) -> LOG (250 GiB) MUST be caught by the volume guard!
        let grown_files = vec![
            MsSqlLogicalFile {
                logical_name: "ERP".to_string(),
                physical_name: r"D:\SQL\ERP.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: Some(50 * GIB),
            },
            MsSqlLogicalFile {
                logical_name: "ERP_log".to_string(),
                physical_name: r"D:\SQL\ERP_log.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: Some(250 * GIB),
            },
        ];
        let small_full = vec![
            MsSqlLogicalFile {
                logical_name: "ERP".to_string(),
                physical_name: r"D:\SQL\ERP.mdf".to_string(),
                file_type: "D".to_string(),
                size_bytes: Some(50 * GIB),
            },
            MsSqlLogicalFile {
                logical_name: "ERP_log".to_string(),
                physical_name: r"D:\SQL\ERP_log.ldf".to_string(),
                file_type: "L".to_string(),
                size_bytes: Some(10 * GIB),
            },
        ];
        let growth_steps = vec![
            (
                BackupKind::Full,
                r"C:\stage\step_0\erp_full.bak".to_string(),
            ),
            (BackupKind::Log, r"C:\stage\step_1\erp_log.trn".to_string()),
        ];
        let growth_exec = StubExecutor {
            db_state: TargetDbState::NotFound,
            mssql_managed_prop: false,
            pg_ownership: Mutex::new(PgTargetDbOwnership::NotFound),
            pg_restore_fail: None,
            pg_drop_on_fail: false,
            volumes: vec![MsSqlVolumeInfo {
                volume_mount_point: r"D:\".to_string(),
                available_bytes: 200 * GIB,
                total_bytes: 500 * GIB,
                is_linux_path_fallback: false,
            }],
            files_by_step: vec![small_full, grown_files],
            filelist_calls: Mutex::new(0),
            dropped: Mutex::new(Vec::new()),
            restored_sql: Mutex::new(Vec::new()),
            marked: Mutex::new(Vec::new()),
            pg_restored: Mutex::new(Vec::new()),
        };
        let growth_err = verify_mssql_restore_with_executor(
            &growth_exec,
            "127.0.0.1",
            Some(1433),
            None,
            "ProdSQL",
            dir.path(),
            None,
            20 * GIB,
            "ERP_RestoreTest",
            &growth_steps,
            "WITH CHECKSUM",
        )
        .await
        .unwrap_err();
        assert!(growth_err.to_string().contains("Insufficient free space"));
        assert!(growth_exec.restored_sql.lock().unwrap().is_empty());

        // 2) Foreign existing `<db>_RestoreTest` is NOT dropped and aborts cleanly!
        let foreign = StubExecutor {
            db_state: TargetDbState::Online,
            mssql_managed_prop: false,
            pg_ownership: Mutex::new(PgTargetDbOwnership::Foreign),
            pg_restore_fail: None,
            pg_drop_on_fail: false,
            volumes: vec![MsSqlVolumeInfo {
                volume_mount_point: r"D:\".to_string(),
                available_bytes: 400 * GIB,
                total_bytes: 500 * GIB,
                is_linux_path_fallback: false,
            }],
            files_by_step: vec![files.clone()],
            filelist_calls: Mutex::new(0),
            dropped: Mutex::new(Vec::new()),
            restored_sql: Mutex::new(Vec::new()),
            marked: Mutex::new(Vec::new()),
            pg_restored: Mutex::new(Vec::new()),
        };
        let err_foreign = verify_mssql_restore_with_executor(
            &foreign,
            "127.0.0.1",
            Some(1433),
            None,
            "ProdSQL",
            dir.path(),
            None,
            20 * GIB,
            "ERP_RestoreTest",
            &steps,
            "WITH CHECKSUM",
        )
        .await
        .unwrap_err();
        assert!(
            err_foreign
                .to_string()
                .contains("Refusing to drop existing database")
        );
        assert!(foreign.dropped.lock().unwrap().is_empty());
        assert!(foreign.restored_sql.lock().unwrap().is_empty());

        // Same foreign protection for PostgreSQL `<db>_RestoreTest`:
        let err_pg_foreign = verify_postgres_restore_with_executor(
            &foreign,
            "127.0.0.1",
            Some(5432),
            "ProdPG",
            dir.path(),
            "app_RestoreTest",
            "/tmp/app.dump",
        )
        .await
        .unwrap_err();
        assert!(
            err_pg_foreign
                .to_string()
                .contains("Refusing to drop existing PostgreSQL database")
        );
        assert!(foreign.pg_restored.lock().unwrap().is_empty());

        // 2b) Failed PG restore that cleanly dropped its temp DB clears ownership so a subsequent
        //     unrelated foreign DB with the same name is NOT authorized for deletion!
        let pg_fail_cleaned = StubExecutor {
            db_state: TargetDbState::NotFound,
            mssql_managed_prop: false,
            pg_ownership: Mutex::new(PgTargetDbOwnership::NotFound),
            pg_restore_fail: Some("pg_restore failed after cleanup dropped temp DB"),
            pg_drop_on_fail: true,
            volumes: Vec::new(),
            files_by_step: Vec::new(),
            filelist_calls: Mutex::new(0),
            dropped: Mutex::new(Vec::new()),
            restored_sql: Mutex::new(Vec::new()),
            marked: Mutex::new(Vec::new()),
            pg_restored: Mutex::new(Vec::new()),
        };
        assert!(
            verify_postgres_restore_with_executor(
                &pg_fail_cleaned,
                "127.0.0.1",
                Some(5432),
                "ProdPG",
                dir.path(),
                "app_RestoreTest",
                "/tmp/app.dump",
            )
            .await
            .is_err()
        );
        assert!(
            RestoreTestOwnershipStore::load_checked(dir.path())
                .unwrap()
                .owned_keys
                .is_empty(),
            "ownership must be cleared once cleanup drops temp PG DB even on restore failure"
        );
        // Subsequent foreign DB with same name must now be refused!
        *pg_fail_cleaned.pg_ownership.lock().unwrap() = PgTargetDbOwnership::Foreign;
        let err_pg_recreated = verify_postgres_restore_with_executor(
            &pg_fail_cleaned,
            "127.0.0.1",
            Some(5432),
            "ProdPG",
            dir.path(),
            "app_RestoreTest",
            "/tmp/app.dump",
        )
        .await
        .unwrap_err();
        assert!(
            err_pg_recreated
                .to_string()
                .contains("Refusing to drop existing PostgreSQL database")
        );

        // 3) DB2WORM-managed stale MS SQL DB (extended property) IS safely cleaned, restored, stamped, and dropped!
        let owned = StubExecutor {
            db_state: TargetDbState::Online,
            mssql_managed_prop: true,
            pg_ownership: Mutex::new(PgTargetDbOwnership::ManagedRestoreTest),
            pg_restore_fail: None,
            pg_drop_on_fail: false,
            volumes: vec![MsSqlVolumeInfo {
                volume_mount_point: r"D:\".to_string(),
                available_bytes: 400 * GIB,
                total_bytes: 500 * GIB,
                is_linux_path_fallback: false,
            }],
            files_by_step: vec![files],
            filelist_calls: Mutex::new(0),
            dropped: Mutex::new(Vec::new()),
            restored_sql: Mutex::new(Vec::new()),
            marked: Mutex::new(Vec::new()),
            pg_restored: Mutex::new(Vec::new()),
        };
        let ok = verify_mssql_restore_with_executor(
            &owned,
            "127.0.0.1",
            Some(1433),
            None,
            "HotspareSQL",
            dir.path(),
            None,
            20 * GIB,
            "ERP_RestoreTest",
            &steps,
            "WITH CHECKSUM",
        )
        .await
        .unwrap();
        assert!(ok.contains("0 allocation") || ok.contains("passed") || !ok.is_empty());
        assert_eq!(owned.dropped.lock().unwrap().len(), 2); // pre-drop + cleanup drop
        assert_eq!(owned.restored_sql.lock().unwrap().len(), 1);
        assert_eq!(owned.marked.lock().unwrap().len(), 1);
        // Ownership entry removed after successful cleanup DROP
        let store = RestoreTestOwnershipStore::load_checked(dir.path()).unwrap();
        assert!(store.owned_keys.is_empty());
    }

    #[test]
    fn select_pg_live_disk_guard_bytes_budgets_full_cluster_for_physical_basebackup() {
        let dbs = vec![
            PgDatabaseInfo {
                name: "app".to_string(),
                size_bytes: 10 * GIB,
                accepts_connections: true,
            },
            PgDatabaseInfo {
                name: "analytics".to_string(),
                size_bytes: 90 * GIB,
                accepts_connections: true,
            },
        ];
        // Physical cluster label (`pg_cluster`) uses live cluster size even when not in `dbs`
        assert_eq!(
            select_pg_live_disk_guard_bytes(true, "pg_cluster", 0, Some(105 * GIB), &[]),
            Some(105 * GIB)
        );
        // Physical fallback sums ALL discovered databases even when label matches a smaller DB
        assert_eq!(
            select_pg_live_disk_guard_bytes(true, "app", 0, None, &dbs),
            Some(100 * GIB)
        );
        // Physical never under-budgets below prior estimate or live cluster growth
        assert_eq!(
            select_pg_live_disk_guard_bytes(true, "app", 10 * GIB, Some(100 * GIB), &dbs),
            Some(100 * GIB)
        );
        assert_eq!(
            select_pg_live_disk_guard_bytes(true, "app", 120 * GIB, Some(100 * GIB), &dbs),
            Some(120 * GIB)
        );
        assert_eq!(
            select_pg_live_disk_guard_bytes(true, "pg_cluster", 0, Some(0), &[]),
            None
        );

        // Logical dump budgets only the target DB on first-ever run (`estimated_db_bytes == 0`)
        assert_eq!(
            select_pg_live_disk_guard_bytes(false, "app", 0, None, &dbs),
            Some(10 * GIB)
        );
        assert_eq!(
            select_pg_live_disk_guard_bytes(false, "app", 10 * GIB, None, &dbs),
            None
        );
        assert_eq!(
            select_pg_live_disk_guard_bytes(false, "missing", 0, None, &dbs),
            None
        );
    }
}
