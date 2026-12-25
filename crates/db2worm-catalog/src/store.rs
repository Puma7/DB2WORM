use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use db2worm_core::{
    AuditEvent, AuditOutcome, BackupId, BackupKind, BackupManifest, DatabaseEngine,
    MANIFEST_FILE_SUFFIX, OperationId, PgPitrMetadata, WormProtectionLevel,
    is_internal_storage_dir,
};
use db2worm_db_mssql::{BackupHeaderInfo, BestReachablePlan, resolve_best_reachable_chain};
use db2worm_db_postgres::{
    DEFAULT_PG_WAL_SEGSIZE_BYTES, PgBaseBackupInfo, PgWalSegmentInfo, parse_wal_filename,
    pg_system_identifiers_compatible, resolve_pg_best_reachable_chain_with_segsize,
};
use db2worm_storage::{StorageBackend, join_rel, normalize_rel_path};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::CatalogError;

const CURRENT_SCHEMA_VERSION: i64 = 8;
/// Maximum allowed `.manifest.json` size (4 MiB) to prevent OOM on corrupt/rogue files (#105).
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;

/// Steps and server load of one finished run, as JSON of the daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunProfileRow {
    pub operation_id: String,
    pub started_at_utc: DateTime<Utc>,
    /// Runs that come many times a day and are hidden at first.
    pub is_log: bool,
    /// Otherwise a restore, a test or other work.
    pub is_backup: bool,
    pub summary_json: String,
    pub samples_json: String,
}

/// Lifecycle state of a cataloged backup archive (#30).
pub const LIFECYCLE_ACTIVE: &str = "active";
pub const LIFECYCLE_PENDING_DELETE: &str = "pending_delete";
pub const LIFECYCLE_DELETED: &str = "deleted";

/// Sort column for audit event queries (strictly allowlisted for SQL `ORDER BY`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuditSortField {
    #[default]
    Time,
    Action,
    Outcome,
    OperationId,
}

impl AuditSortField {
    #[must_use]
    pub fn parse_or_default(raw: Option<&str>) -> Self {
        let trimmed = raw.map_or("", str::trim);
        if trimmed.eq_ignore_ascii_case("action") {
            Self::Action
        } else if trimmed.eq_ignore_ascii_case("outcome") {
            Self::Outcome
        } else if trimmed.eq_ignore_ascii_case("operation_id") {
            Self::OperationId
        } else {
            Self::Time
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Time => "time",
            Self::Action => "action",
            Self::Outcome => "outcome",
            Self::OperationId => "operation_id",
        }
    }
}

/// Sort direction for audit event queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortDirection {
    #[default]
    Desc,
    Asc,
}

impl SortDirection {
    #[must_use]
    pub fn parse_or_default(raw: Option<&str>) -> Self {
        if raw.map_or("", str::trim).eq_ignore_ascii_case("asc") {
            Self::Asc
        } else {
            Self::Desc
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Desc => "desc",
            Self::Asc => "asc",
        }
    }
}

/// Parses an optional query filter (`"success"`, `"warning"`, `"failure"`) into [`AuditOutcome`].
/// Returns `None` for `"all"`, empty strings, or unrecognized values.
#[must_use]
pub fn parse_audit_outcome_filter(raw: Option<&str>) -> Option<AuditOutcome> {
    let trimmed = raw.map_or("", str::trim);
    if trimmed.eq_ignore_ascii_case("success") {
        Some(AuditOutcome::Success)
    } else if trimmed.eq_ignore_ascii_case("warning") {
        Some(AuditOutcome::Warning)
    } else if trimmed.eq_ignore_ascii_case("failure") {
        Some(AuditOutcome::Failure)
    } else {
        None
    }
}

/// Canonical lowercase slug matching [`AuditOutcome`] serialization and query parameters.
#[must_use]
pub const fn audit_outcome_as_str(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Success => "success",
        AuditOutcome::Warning => "warning",
        AuditOutcome::Failure => "failure",
    }
}

/// Filter and sort options for querying `audit_events`.
#[derive(Debug, Clone, Default)]
pub struct AuditEventQuery<'a> {
    pub search_query: Option<&'a str>,
    pub outcome: Option<AuditOutcome>,
    pub sort_by: AuditSortField,
    pub sort_dir: SortDirection,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvBackupRow {
    pub backup_id: String,
    pub database_name: String,
    pub backup_kind: String,
    pub created_at_epoch: i64,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub verified_worm_level: WormProtectionLevel,
    pub rel_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogBackupRow {
    pub target_id: String,
    pub rel_path: String,
    pub manifest: BackupManifest,
    pub verified_worm_level: WormProtectionLevel,
}

/// Exact SQL aggregate of active backups inside a diagnostic time window without row-limit caps.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupWindowAggregate {
    pub total_count: usize,
    pub full_count: usize,
    pub diff_count: usize,
    pub log_count: usize,
    pub total_original_bytes: u64,
    pub total_archive_bytes: u64,
}

/// Why the newest backups of a database cannot be restored although they are stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainBreak {
    /// A LOG (or WAL segment) between the last recoverable point and the newest one is missing.
    LogGap,
    /// The newest DIFF builds on a FULL that DB2WORM does not have.
    DiffWithoutBase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSummary {
    pub database_name: String,
    pub engine: DatabaseEngine,
    /// Optional `source_id` distinguishing same-name databases across multiple servers (#103).
    pub source_id: Option<String>,
    pub latest_full_utc: Option<DateTime<Utc>>,
    pub latest_diff_utc: Option<DateTime<Utc>>,
    pub latest_log_utc: Option<DateTime<Utc>>,
    /// Latest manifest upload timestamp (distinct from actual recoverable point, #9).
    pub latest_uploaded_utc: Option<DateTime<Utc>>,
    /// Latest actually recoverable point backed by a valid FULL/chain anchor (`None` for LOG-only, #9).
    pub recoverable_until_utc: Option<DateTime<Utc>>,
    pub backup_count: usize,
    pub total_archive_bytes: u64,
    pub worm_level: WormProtectionLevel,
    /// Earliest exact per-object WORM lock expiry across every required member of the active
    /// recovery chain (`None` if any member is a legacy manifest without `worm_lock_until_utc`
    /// or if the chain lacks file-level WORM protection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_until_utc: Option<DateTime<Utc>>,
    /// `true` iff `engine == PostgreSql` and the active recovery chain is physical
    /// `pg_basebackup` + WAL PITR (not superseded by a newer logical `pg_dump`).
    #[serde(default)]
    pub pg_physical_pitr: bool,
    /// Set while the newest stored backups are useless because something before them is missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_break: Option<ChainBreak>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreTestRecord {
    pub operation_id: OperationId,
    pub database_name: String,
    pub tested_at_utc: DateTime<Utc>,
    pub target_point_in_time_utc: DateTime<Utc>,
    pub duration_secs: u64,
    pub files_restored: usize,
    pub checkdb_passed: bool,
    pub passed: bool,
    pub summary: String,
    /// Server and database of the tested backup; `None` for tests before schema v6.
    #[serde(default)]
    pub source_id: Option<String>,
}

/// When a database last passed a restore test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassedRestoreTest {
    pub database_name: String,
    /// `None` for tests before schema v6.
    pub source_id: Option<String>,
    pub tested_at_utc: DateTime<Utc>,
}

impl RestoreTestRecord {
    /// Archives were downloaded, decrypted and verified, but no server replayed them.
    #[must_use]
    pub fn is_archive_only(&self) -> bool {
        !self.passed && !self.checkdb_passed && self.summary.starts_with("Archive verified")
    }

    /// `PASS`, `ARCHIVE ONLY` or `FAIL`.
    #[must_use]
    pub fn result_label(&self) -> &'static str {
        if self.passed {
            "PASS"
        } else if self.is_archive_only() {
            "ARCHIVE ONLY"
        } else {
            "FAIL"
        }
    }
}

/// Reconstructible SQLite (WAL) working catalog.
/// Never a Single Point of Failure: `reconstruct_from_storage` rebuilds all backup records from NAS manifests.
pub struct CatalogStore {
    conn: Connection,
    worm_revision: std::sync::atomic::AtomicU64,
}

impl CatalogStore {
    pub fn open(path: &Path) -> Result<Self, CatalogError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|source| {
                CatalogError::Core(db2worm_core::CoreError::Io {
                    path: parent.display().to_string(),
                    source,
                })
            })?;
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn,
            worm_revision: std::sync::atomic::AtomicU64::new(0),
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    /// Like [`Self::open`], but moves an unreadable database file aside and starts with an empty
    /// one. Returns where the damaged file went. Every other error still fails.
    pub fn open_or_replace_damaged(path: &Path) -> Result<(Self, Option<PathBuf>), CatalogError> {
        match Self::open(path) {
            Ok(store) => return Ok((store, None)),
            Err(CatalogError::Sqlite(rusqlite::Error::SqliteFailure(err, _)))
                if matches!(
                    err.code,
                    rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase
                ) => {}
            Err(err) => return Err(err),
        }
        let suffix = format!(".damaged-{}", Utc::now().format("%Y%m%dT%H%M%S%3fZ"));
        let with_suffix = |suffix: &str| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        };
        // SQLite would replay a left-over journal into the new file.
        for part in ["-wal", "-shm", "-journal", ""] {
            let from = with_suffix(part);
            if let Err(source) = std::fs::rename(&from, with_suffix(&format!("{suffix}{part}")))
                && source.kind() != std::io::ErrorKind::NotFound
            {
                return Err(CatalogError::Core(db2worm_core::CoreError::Io {
                    path: from.display().to_string(),
                    source,
                }));
            }
        }
        Ok((Self::open(path)?, Some(with_suffix(&suffix))))
    }

    pub fn open_in_memory() -> Result<Self, CatalogError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn,
            worm_revision: std::sync::atomic::AtomicU64::new(0),
        };
        store.configure_and_migrate()?;
        Ok(store)
    }

    fn configure_and_migrate(&self) -> Result<(), CatalogError> {
        // Set busy_timeout FIRST so concurrent WAL/migration acquisition waits cleanly instead of SQLITE_BUSY (#57).
        self.conn.busy_timeout(std::time::Duration::from_secs(5))?;
        // Switching a brand-new database into WAL mode can return immediate SQLITE_BUSY under concurrent opens
        // even with busy_timeout configured, so retry transient busy/locked errors with brief backoff.
        // Tune SQLite for a low-RAM, low-fsync daemon: WAL + NORMAL sync + 8 MiB WAL cap + 2 MiB page cache.
        retry_on_sqlite_busy(|| {
            self.conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA foreign_keys = ON;
                 PRAGMA journal_size_limit = 8388608;
                 PRAGMA cache_size = -2000;",
            )
        })?;

        // Fast read-only check: skip acquiring an immediate write lock when already at latest schema.
        let already_current = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get::<_, i64>(0),
            )
            .ok()
            .is_some_and(|v| v >= CURRENT_SCHEMA_VERSION);
        if already_current {
            return Ok(());
        }

        retry_on_sqlite_busy(|| self.conn.execute_batch("BEGIN IMMEDIATE;"))?;
        let mut migrated_to_v4 = false;
        let migrate_res: Result<(), CatalogError> = (|| {
            self.conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                     version INTEGER PRIMARY KEY,
                     applied_at_utc TEXT NOT NULL
                 );",
            )?;

            let current: i64 = self.conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )?;

            if current < 1 {
                self.conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS backups (
                         backup_id TEXT NOT NULL,
                         target_id TEXT NOT NULL,
                         database_name TEXT NOT NULL,
                         engine TEXT NOT NULL,
                         backup_kind TEXT NOT NULL,
                         is_copy_only INTEGER NOT NULL,
                         created_at_epoch INTEGER NOT NULL,
                         archive_size_bytes INTEGER NOT NULL,
                         archive_sha256 TEXT NOT NULL,
                         rel_path TEXT NOT NULL,
                         verified_worm_level TEXT NOT NULL,
                         manifest_json TEXT NOT NULL,
                         PRIMARY KEY (backup_id, target_id)
                     );
                     CREATE INDEX IF NOT EXISTS idx_backups_db_time
                         ON backups (database_name, created_at_epoch DESC);

                     CREATE TABLE IF NOT EXISTS restore_tests (
                         operation_id TEXT PRIMARY KEY,
                         database_name TEXT NOT NULL,
                         tested_at_utc TEXT NOT NULL,
                         target_point_in_time_utc TEXT NOT NULL,
                         duration_secs INTEGER NOT NULL,
                         files_restored INTEGER NOT NULL,
                         checkdb_passed INTEGER NOT NULL,
                         passed INTEGER NOT NULL,
                         summary TEXT NOT NULL
                     );

                     CREATE TABLE IF NOT EXISTS audit_events (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         timestamp_utc TEXT NOT NULL,
                         operation_id TEXT NOT NULL,
                         action TEXT NOT NULL,
                         outcome TEXT NOT NULL,
                         error_code TEXT,
                         detail TEXT NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events (id DESC);",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![1i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 2 {
                self.conn.execute_batch(
                    "ALTER TABLE backups ADD COLUMN lifecycle_state TEXT NOT NULL DEFAULT 'active';
                     CREATE INDEX IF NOT EXISTS idx_backups_active_db_time
                         ON backups (database_name, lifecycle_state, created_at_epoch DESC);",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![2i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 3 {
                // Schema v3 (#104): cover active-only totals/list queries & restore-test recency,
                // and drop redundant `idx_audit_time` (duplicates `id INTEGER PRIMARY KEY`).
                self.conn.execute_batch(
                    "CREATE INDEX IF NOT EXISTS idx_backups_lifecycle_time
                         ON backups (lifecycle_state, created_at_epoch DESC);
                     CREATE INDEX IF NOT EXISTS idx_restore_tests_time
                         ON restore_tests (tested_at_utc DESC);
                     DROP INDEX IF EXISTS idx_audit_time;",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![3i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 4 {
                // Schema v4: index `audit_events(timestamp_utc)` for fast retention pruning,
                // add covering index `(lifecycle_state, created_at_epoch DESC, archive_size_bytes)`
                // so forecast/totals/cache-stamp queries never touch multi-KB `manifest_json` pages,
                // and drop redundant `idx_backups_db_time` + superseded `idx_backups_lifecycle_time`.
                self.conn.execute_batch(
                    "CREATE INDEX IF NOT EXISTS idx_audit_timestamp
                         ON audit_events (timestamp_utc);
                     CREATE INDEX IF NOT EXISTS idx_backups_lifecycle_time_size
                         ON backups (lifecycle_state, created_at_epoch DESC, archive_size_bytes);
                     DROP INDEX IF EXISTS idx_backups_db_time;
                     DROP INDEX IF EXISTS idx_backups_lifecycle_time;",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![4i64, Utc::now().to_rfc3339()],
                )?;
                migrated_to_v4 = true;
            }
            if current < 5 {
                // Schema v5: track optional LZLab recovery sidecar bytes (`.lzf`/`.lzr`) alongside
                // `archive_size_bytes` so WORM storage totals and exhaustion forecasts include real
                // locked parity space without reading `manifest_json` blobs.
                self.conn.execute_batch(
                    "ALTER TABLE backups ADD COLUMN sidecar_size_bytes INTEGER NOT NULL DEFAULT 0;
                     UPDATE backups
                     SET sidecar_size_bytes = CASE
                         WHEN json_valid(manifest_json)
                         THEN COALESCE(CAST(json_extract(manifest_json, '$.recovery_sidecar.size_bytes') AS INTEGER), 0)
                         ELSE 0
                     END;
                     DROP INDEX IF EXISTS idx_backups_lifecycle_time_size;
                     CREATE INDEX IF NOT EXISTS idx_backups_lifecycle_time_size
                         ON backups (lifecycle_state, created_at_epoch DESC, archive_size_bytes, sidecar_size_bytes);",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![5i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 6 {
                // Schema v6: the server of a restore test, so that a test does not count for a
                // database of the same name on another server.
                self.conn
                    .execute_batch("ALTER TABLE restore_tests ADD COLUMN source_id TEXT;")?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![6i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 7 {
                // Schema v7: duration of the steps and server load of each run.
                self.conn.execute_batch(
                    "CREATE TABLE IF NOT EXISTS run_profiles (
                         operation_id TEXT PRIMARY KEY,
                         started_at_utc TEXT NOT NULL,
                         is_log INTEGER NOT NULL,
                         summary_json TEXT NOT NULL,
                         samples_json TEXT NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_run_profiles_time
                         ON run_profiles (started_at_utc DESC, is_log);",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![7i64, Utc::now().to_rfc3339()],
                )?;
            }
            if current < 8 {
                // Schema v8: the kind of a run, which was only in the summary of the daemon before.
                self.conn.execute_batch(
                    "ALTER TABLE run_profiles ADD COLUMN is_backup INTEGER NOT NULL DEFAULT 1;
                     UPDATE run_profiles SET is_backup = 0
                         WHERE CASE WHEN json_valid(summary_json)
                                    THEN json_extract(summary_json, '$.action') IS 'restore_test'
                                    ELSE 0 END;",
                )?;
                self.conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at_utc) VALUES (?1, ?2)",
                    params![CURRENT_SCHEMA_VERSION, Utc::now().to_rfc3339()],
                )?;
            }
            Ok(())
        })();

        match migrate_res {
            Ok(()) => {
                if let Err(err) = retry_on_sqlite_busy(|| self.conn.execute_batch("COMMIT;")) {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    return Err(err.into());
                }
                // Enable INCREMENTAL auto_vacuum outside the migration transaction (best-effort under concurrent opens).
                if migrated_to_v4 {
                    let auto_vac: i64 = self
                        .conn
                        .query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))
                        .unwrap_or(0);
                    if auto_vac != 2 {
                        let _ = retry_on_sqlite_busy(|| {
                            self.conn
                                .execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")
                        });
                    }
                }
                Ok(())
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn schema_version(&self) -> Result<i64, CatalogError> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?)
    }

    pub fn record_backup(
        &self,
        target_id: &str,
        rel_path: &str,
        manifest: &BackupManifest,
    ) -> Result<(), CatalogError> {
        manifest.validate()?;
        let manifest_json = serde_json::to_string(manifest)?;
        let engine_json = serde_json::to_string(&manifest.engine)?;
        let worm_json = serde_json::to_string(&manifest.worm_level_at_upload)?;

        let sidecar_size_bytes = manifest
            .recovery_sidecar
            .as_ref()
            .map_or(0u64, |s| s.size_bytes);
        self.conn.execute(
            "INSERT INTO backups (
                 backup_id, target_id, database_name, engine, backup_kind, is_copy_only,
                 created_at_epoch, archive_size_bytes, sidecar_size_bytes, archive_sha256,
                 rel_path, verified_worm_level, manifest_json, lifecycle_state
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'active')
             ON CONFLICT(backup_id, target_id) DO UPDATE SET
                 rel_path = excluded.rel_path,
                 archive_size_bytes = excluded.archive_size_bytes,
                 sidecar_size_bytes = excluded.sidecar_size_bytes,
                 archive_sha256 = excluded.archive_sha256,
                 manifest_json = excluded.manifest_json,
                 lifecycle_state = 'active'",
            params![
                manifest.backup_id.to_string(),
                target_id,
                manifest.database_name,
                engine_json,
                manifest.backup_kind.as_str(),
                i32::from(manifest.is_copy_only),
                manifest.created_at_epoch,
                manifest.archive_size_bytes.cast_signed(),
                sidecar_size_bytes.cast_signed(),
                manifest.archive_sha256,
                rel_path,
                worm_json,
                manifest_json,
            ],
        )?;
        Ok(())
    }

    /// Inserts or updates a batch of backup manifests inside a single SQLite `BEGIN IMMEDIATE`
    /// transaction, turning N WAL fsyncs during NAS reconstruction into 1 (#104).
    pub fn record_backups_batch(
        &self,
        items: &[(&str, &str, &BackupManifest)],
    ) -> Result<usize, CatalogError> {
        if items.is_empty() {
            return Ok(0);
        }
        retry_on_sqlite_busy(|| self.conn.execute_batch("BEGIN IMMEDIATE;"))?;
        let batch_res: Result<usize, CatalogError> = (|| {
            let mut stmt = self.conn.prepare(
                "INSERT INTO backups (
                     backup_id, target_id, database_name, engine, backup_kind, is_copy_only,
                     created_at_epoch, archive_size_bytes, sidecar_size_bytes, archive_sha256,
                     rel_path, verified_worm_level, manifest_json, lifecycle_state
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, 'active')
                 ON CONFLICT(backup_id, target_id) DO UPDATE SET
                     rel_path = excluded.rel_path,
                     archive_size_bytes = excluded.archive_size_bytes,
                     sidecar_size_bytes = excluded.sidecar_size_bytes,
                     archive_sha256 = excluded.archive_sha256,
                     manifest_json = excluded.manifest_json,
                     lifecycle_state = 'active'",
            )?;
            for (target_id, rel_path, manifest) in items {
                manifest.validate()?;
                let manifest_json = serde_json::to_string(manifest)?;
                let engine_json = serde_json::to_string(&manifest.engine)?;
                let worm_json = serde_json::to_string(&manifest.worm_level_at_upload)?;
                let sidecar_size_bytes = manifest
                    .recovery_sidecar
                    .as_ref()
                    .map_or(0u64, |s| s.size_bytes);
                stmt.execute(params![
                    manifest.backup_id.to_string(),
                    *target_id,
                    manifest.database_name,
                    engine_json,
                    manifest.backup_kind.as_str(),
                    i32::from(manifest.is_copy_only),
                    manifest.created_at_epoch,
                    manifest.archive_size_bytes.cast_signed(),
                    sidecar_size_bytes.cast_signed(),
                    manifest.archive_sha256,
                    *rel_path,
                    worm_json,
                    manifest_json,
                ])?;
            }
            Ok(items.len())
        })();

        match batch_res {
            Ok(count) => {
                if let Err(err) = retry_on_sqlite_busy(|| self.conn.execute_batch("COMMIT;")) {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    return Err(err.into());
                }
                Ok(count)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    /// Queries lightweight `(created_at_epoch, archive_size_bytes)` tuples for active backups since
    /// `since_epoch` via `idx_backups_lifecycle_time`, avoiding JSON deserialization and row caps (#104).
    pub fn list_forecast_samples_since(
        &self,
        since_epoch: i64,
        target_id: Option<&str>,
    ) -> Result<Vec<(i64, u64)>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT created_at_epoch, archive_size_bytes, sidecar_size_bytes
             FROM backups
             WHERE lifecycle_state = 'active'
               AND created_at_epoch >= ?1
               AND (?2 IS NULL OR LOWER(target_id) = LOWER(?2))
             ORDER BY created_at_epoch DESC",
        )?;
        let rows = stmt.query_map(params![since_epoch, target_id], |row| {
            let epoch: i64 = row.get(0)?;
            let arch_bytes: i64 = row.get(1)?;
            let sidecar_bytes: i64 = row.get(2)?;
            let total = arch_bytes
                .max(0)
                .cast_unsigned()
                .saturating_add(sidecar_bytes.max(0).cast_unsigned());
            Ok((epoch, total))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Fast covering-index stamp `(active_count, max_created_epoch, total_active_bytes, worm_rev)`
    /// for invalidating cached `database_summaries()` without touching `manifest_json` pages.
    /// Keeps `idx_backups_lifecycle_time_size` as a covering index while combining SQLite
    /// `PRAGMA data_version` (cross-process writes) with the local `worm_revision` counter (#40).
    pub fn active_catalog_stamp_with_worm(&self) -> Result<(u64, i64, u64, u64), CatalogError> {
        let (cnt, max_ep, bytes) = self.active_catalog_stamp()?;
        let data_version: i64 = self
            .conn
            .query_row("PRAGMA data_version;", [], |r| r.get(0))
            .unwrap_or(0);
        let local_rev = self
            .worm_revision
            .load(std::sync::atomic::Ordering::Relaxed);
        let combined_rev = (data_version.max(0).cast_unsigned() << 32) ^ (local_rev & 0xffff_ffff);
        Ok((cnt, max_ep, bytes, combined_rev))
    }

    pub fn active_catalog_stamp(&self) -> Result<(u64, i64, u64), CatalogError> {
        let (cnt, max_ep, bytes_f): (i64, i64, f64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(MAX(created_at_epoch), 0), TOTAL(CAST(archive_size_bytes AS REAL) + CAST(sidecar_size_bytes AS REAL))
             FROM backups
             WHERE lifecycle_state = 'active'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok((
            cnt.max(0).cast_unsigned(),
            max_ep,
            total_bytes_f64_to_u64(bytes_f),
        ))
    }

    /// Queries lightweight scalar columns for CSV export directly from SQL without deserializing
    /// `manifest_json` blobs into RAM.
    pub fn list_backup_csv_rows(&self) -> Result<Vec<CsvBackupRow>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT backup_id, database_name, backup_kind, created_at_epoch,
                    archive_size_bytes, archive_sha256, verified_worm_level, rel_path
             FROM backups
             WHERE lifecycle_state = 'active'
             ORDER BY created_at_epoch DESC",
        )?;
        let mapped = stmt.query_map([], |row| {
            let backup_id: String = row.get(0)?;
            let database_name: String = row.get(1)?;
            let backup_kind: String = row.get(2)?;
            let created_at_epoch: i64 = row.get(3)?;
            let archive_size_bytes: i64 = row.get(4)?;
            let archive_sha256: String = row.get(5)?;
            let worm_json: String = row.get(6)?;
            let rel_path: String = row.get(7)?;
            Ok((
                backup_id,
                database_name,
                backup_kind,
                created_at_epoch,
                archive_size_bytes,
                archive_sha256,
                worm_json,
                rel_path,
            ))
        })?;
        let mut out = Vec::new();
        for item in mapped {
            let (
                backup_id,
                database_name,
                backup_kind,
                created_at_epoch,
                archive_size_bytes,
                archive_sha256,
                worm_json,
                rel_path,
            ) = item?;
            let verified_worm_level: WormProtectionLevel = serde_json::from_str(&worm_json)?;
            out.push(CsvBackupRow {
                backup_id,
                database_name,
                backup_kind,
                created_at_epoch,
                archive_size_bytes: archive_size_bytes.max(0).cast_unsigned(),
                archive_sha256,
                verified_worm_level,
                rel_path,
            });
        }
        Ok(out)
    }

    /// Prunes old `audit_events` and `run_profiles`, already-`'deleted'` backup rows, and `restore_tests` (>365d),
    /// then reclaims freed SQLite pages via `incremental_vacuum` and truncates `-wal` (#104).
    pub fn prune_old_records(
        &self,
        audit_keep_days: i64,
        deleted_keep_days: i64,
        now_utc: DateTime<Utc>,
    ) -> Result<(usize, usize), CatalogError> {
        const MAX_KEEP_DAYS: i64 = 365_000;
        let audit_cutoff = (now_utc
            - chrono::Duration::days(audit_keep_days.clamp(1, MAX_KEEP_DAYS)))
        .to_rfc3339();
        let deleted_cutoff_epoch = (now_utc
            - chrono::Duration::days(deleted_keep_days.clamp(1, MAX_KEEP_DAYS)))
        .timestamp();
        let restore_tests_cutoff = (now_utc - chrono::Duration::days(365)).to_rfc3339();
        let audit_pruned = self.conn.execute(
            "DELETE FROM audit_events WHERE timestamp_utc < ?1",
            params![audit_cutoff],
        )?;
        let deleted_pruned = self.conn.execute(
            "DELETE FROM backups WHERE lifecycle_state = 'deleted' AND created_at_epoch < ?1",
            params![deleted_cutoff_epoch],
        )?;
        let restore_pruned = self.conn.execute(
            "DELETE FROM restore_tests WHERE tested_at_utc < ?1",
            params![restore_tests_cutoff],
        )?;
        let profiles_pruned = self.conn.execute(
            "DELETE FROM run_profiles WHERE started_at_utc < ?1",
            params![audit_cutoff],
        )?;
        if audit_pruned + deleted_pruned + restore_pruned + profiles_pruned > 0 {
            let _ = self.reclaim_free_pages();
        }
        Ok((audit_pruned, deleted_pruned))
    }

    /// Returns up to 2,000 free pages to the filesystem and truncates the `-wal` file.
    /// `incremental_vacuum` frees one page per step, so the statement must be stepped to its end;
    /// `execute_batch` would stop after the first page.
    fn reclaim_free_pages(&self) -> Result<(), CatalogError> {
        let mut stmt = self.conn.prepare("PRAGMA incremental_vacuum(2000)")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    /// Updates a catalog row's lifecycle (`active` -> `pending_delete` -> `deleted`) so pruned
    /// archives disappear immediately from restore selection and active storage totals (#30).
    pub fn mark_backup_lifecycle(
        &self,
        backup_id: BackupId,
        target_id: &str,
        lifecycle_state: &str,
    ) -> Result<usize, CatalogError> {
        let updated = self.conn.execute(
            "UPDATE backups SET lifecycle_state = ?1 WHERE backup_id = ?2 AND LOWER(target_id) = LOWER(?3)",
            params![lifecycle_state, backup_id.to_string(), target_id],
        )?;
        Ok(updated)
    }

    /// Lists ONLY `active` backups for a target database without a hard 10k row cap so high-frequency
    /// LOG histories never hide older expired backups, and already-pruned `pending_delete` rows can
    /// NEVER satisfy restore-chain or fresh-FULL safety anchors (#30, #121).
    pub fn list_backups_for_retention(
        &self,
        database_name: &str,
        target_id: &str,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, rel_path, verified_worm_level, manifest_json
             FROM backups
             WHERE ((engine = '\"mssql\"' AND LOWER(database_name) = LOWER(?1)) OR database_name = ?1)
               AND LOWER(target_id) = LOWER(?2)
               AND lifecycle_state = 'active'
             ORDER BY created_at_epoch ASC",
        )?;
        let rows = stmt.query_map(params![database_name, target_id], parse_backup_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Lists `pending_delete` rows whose archive or manifest cleanup was partially interrupted (#30).
    pub fn list_pending_deletes(
        &self,
        database_name: &str,
        target_id: &str,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT target_id, rel_path, verified_worm_level, manifest_json
             FROM backups
             WHERE ((engine = '\"mssql\"' AND LOWER(database_name) = LOWER(?1)) OR database_name = ?1)
               AND LOWER(target_id) = LOWER(?2)
               AND lifecycle_state = 'pending_delete'
             ORDER BY created_at_epoch ASC",
        )?;
        let rows = stmt.query_map(params![database_name, target_id], parse_backup_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Exact SQL aggregate of total active backup count and archive bytes without row-limit truncation (#30).
    /// Uses `TOTAL(...)` instead of `SUM(...)` so huge rows can never trigger SQLite `integer overflow` (#59).
    pub fn active_storage_totals(&self) -> Result<(usize, u64), CatalogError> {
        self.active_storage_totals_for_target(None)
    }

    /// Returns `(count, total_archive_bytes)` of active backups scoped to `target_id` when
    /// provided (case-insensitive), or across all targets when `None`.
    pub fn active_storage_totals_for_target(
        &self,
        target_id: Option<&str>,
    ) -> Result<(usize, u64), CatalogError> {
        let (cnt, bytes_f): (i64, f64) = match target_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tid) => self.conn.query_row(
                "SELECT COUNT(*), TOTAL(CAST(archive_size_bytes AS REAL) + CAST(sidecar_size_bytes AS REAL))
                 FROM backups
                 WHERE lifecycle_state = 'active' AND LOWER(target_id) = LOWER(?1)",
                params![tid],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?,
            None => self.conn.query_row(
                "SELECT COUNT(*), TOTAL(CAST(archive_size_bytes AS REAL) + CAST(sidecar_size_bytes AS REAL))
                 FROM backups
                 WHERE lifecycle_state = 'active'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?,
        };
        Ok((
            usize::try_from(cnt.max(0)).unwrap_or(0),
            total_bytes_f64_to_u64(bytes_f),
        ))
    }

    pub fn update_worm_level(
        &self,
        backup_id: BackupId,
        target_id: &str,
        level: WormProtectionLevel,
    ) -> Result<usize, CatalogError> {
        let worm_json = serde_json::to_string(&level)?;
        let updated = self.conn.execute(
            "UPDATE backups SET verified_worm_level = ?1 WHERE backup_id = ?2 AND LOWER(target_id) = LOWER(?3)",
            params![worm_json, backup_id.to_string(), target_id],
        )?;
        if updated > 0 {
            self.worm_revision
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(updated)
    }

    pub fn list_backups(
        &self,
        database_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let mut out = Vec::new();
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);

        if let Some(db) = database_filter {
            let mut stmt = self.conn.prepare(
                "SELECT target_id, rel_path, verified_worm_level, manifest_json
                 FROM backups
                 WHERE ((engine = '\"mssql\"' AND LOWER(database_name) = LOWER(?1)) OR database_name = ?1)
                   AND lifecycle_state = 'active'
                 ORDER BY created_at_epoch DESC
                 LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![db, lim], parse_backup_row)?;
            for item in rows {
                out.push(item?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT target_id, rel_path, verified_worm_level, manifest_json
                 FROM backups
                 WHERE lifecycle_state = 'active'
                 ORDER BY created_at_epoch DESC
                 LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![lim], parse_backup_row)?;
            for item in rows {
                out.push(item?);
            }
        }
        Ok(out)
    }

    /// Computes exact active backup counts and byte totals for `created_at_epoch >= since_epoch`
    /// across all matching rows without any row-limit truncation.
    pub fn summarize_backups_since(
        &self,
        since_epoch: i64,
    ) -> Result<BackupWindowAggregate, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT backup_kind,
                    COUNT(*),
                    TOTAL(CASE WHEN json_valid(manifest_json)
                          THEN COALESCE(CAST(json_extract(manifest_json, '$.original_size_bytes') AS REAL), 0.0)
                          ELSE 0.0 END),
                    TOTAL(CAST(archive_size_bytes AS REAL) + CAST(sidecar_size_bytes AS REAL))
             FROM backups
             WHERE lifecycle_state = 'active'
               AND created_at_epoch >= ?1
             GROUP BY backup_kind",
        )?;
        let mut agg = BackupWindowAggregate::default();
        let rows = stmt.query_map(params![since_epoch], |row| {
            let kind: String = row.get(0)?;
            let cnt: i64 = row.get(1)?;
            let orig_f: f64 = row.get(2)?;
            let arch_f: f64 = row.get(3)?;
            Ok((kind, cnt, orig_f, arch_f))
        })?;
        for item in rows {
            let (kind, cnt, orig_f, arch_f) = item?;
            let count = usize::try_from(cnt.max(0)).unwrap_or(0);
            agg.total_count = agg.total_count.saturating_add(count);
            if kind.eq_ignore_ascii_case("FULL") {
                agg.full_count = agg.full_count.saturating_add(count);
            } else if kind.eq_ignore_ascii_case("DIFF") {
                agg.diff_count = agg.diff_count.saturating_add(count);
            } else if kind.eq_ignore_ascii_case("LOG") {
                agg.log_count = agg.log_count.saturating_add(count);
            }
            agg.total_original_bytes = agg
                .total_original_bytes
                .saturating_add(total_bytes_f64_to_u64(orig_f));
            agg.total_archive_bytes = agg
                .total_archive_bytes
                .saturating_add(total_bytes_f64_to_u64(arch_f));
        }
        Ok(agg)
    }

    /// Lists up to `limit` newest active backups with `created_at_epoch >= since_epoch`.
    pub fn list_backups_since(
        &self,
        since_epoch: i64,
        limit: usize,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT target_id, rel_path, verified_worm_level, manifest_json
             FROM backups
             WHERE lifecycle_state = 'active'
               AND created_at_epoch >= ?1
             ORDER BY created_at_epoch DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_epoch, lim], parse_backup_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Returns up to `per_kind_limit` newest active backups per
    /// `(target_id, database_name, engine, source_id, backup_kind)` using a SQLite window query
    /// scoped by `scope_target_id` and `scope_subdir` **before** applying `ROW_NUMBER()` so busy
    /// 10-minute LOG databases or other subdirectories can never hide older daily backups (#28).
    pub fn list_recent_per_timeline(
        &self,
        scope_target_id: Option<&str>,
        scope_subdir: Option<&str>,
        per_kind_limit: usize,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        let lim = i64::try_from(per_kind_limit.max(1)).unwrap_or(i64::MAX);
        let mut where_sql = String::from("lifecycle_state = 'active'");
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(tid) = scope_target_id.map(str::trim).filter(|s| !s.is_empty()) {
            bind_vals.push(rusqlite::types::Value::Text(tid.to_string()));
            where_sql.push_str(&format!(
                " AND LOWER(target_id) = LOWER(?{})",
                bind_vals.len()
            ));
        }
        if let Some(raw_sub) = scope_subdir {
            let sub = raw_sub
                .split(['/', '\\'])
                .map(str::trim)
                .filter(|seg| !seg.is_empty() && *seg != ".")
                .collect::<Vec<_>>()
                .join("/");
            if sub.is_empty() {
                // Explicit share-root scan: only `<TIER>/<file>` (1 slash) or `<db>/<TIER>/<file>`
                // (2 slashes) match `reconstruct_all_timelines_with_diagnostics`, so nested subdirs
                // like `DB2WORM/<db>/FULL/<file>` never crowd out root-level rows before ROW_NUMBER().
                where_sql.push_str(
                    " AND (LENGTH(LTRIM(REPLACE(rel_path, '\\', '/'), '/')) \
                       - LENGTH(REPLACE(LTRIM(REPLACE(rel_path, '\\', '/'), '/'), '/', ''))) IN (1, 2)",
                );
            } else {
                let mut escaped = String::with_capacity(sub.len());
                for ch in sub.chars() {
                    if matches!(ch, '!' | '%' | '_') {
                        escaped.push('!');
                    }
                    escaped.push(ch);
                }
                bind_vals.push(rusqlite::types::Value::Text(format!("{escaped}/%")));
                let like_idx = bind_vals.len();
                bind_vals.push(rusqlite::types::Value::Text(sub));
                let eq_idx = bind_vals.len();
                where_sql.push_str(&format!(
                    " AND (LOWER(LTRIM(REPLACE(rel_path, '\\', '/'), '/')) LIKE LOWER(?{like_idx}) ESCAPE '!' \
                       OR LOWER(LTRIM(REPLACE(rel_path, '\\', '/'), '/')) = LOWER(?{eq_idx}))"
                ));
            }
        }
        bind_vals.push(rusqlite::types::Value::Integer(lim));
        let lim_idx = bind_vals.len();
        let sql = format!(
            "SELECT target_id, rel_path, verified_worm_level, manifest_json
             FROM (
                 SELECT target_id, rel_path, verified_worm_level, manifest_json, created_at_epoch,
                        ROW_NUMBER() OVER (
                            PARTITION BY target_id, database_name, engine, COALESCE(json_extract(manifest_json, '$.source_id'), ''), backup_kind
                            ORDER BY created_at_epoch DESC
                        ) AS rn
                 FROM backups
                 WHERE {where_sql}
             )
             WHERE rn <= ?{lim_idx}
             ORDER BY created_at_epoch DESC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind_vals), parse_backup_row)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Lists all active backups for a database without any arbitrary row limit (for restore selection, #30).
    pub fn list_all_active_for_database(
        &self,
        database_name: &str,
    ) -> Result<Vec<CatalogBackupRow>, CatalogError> {
        self.list_backups(Some(database_name), usize::MAX)
    }

    /// Returns the `original_size_bytes` of the most recent active FULL backup for `database_name`
    /// using `idx_backups_active_db_time` first (with case-insensitive fallback) without a 32-row cap
    /// across servers and without cross-pollinating distinct `source_id`s (#98, #121).
    pub fn latest_full_original_size(
        &self,
        database_name: &str,
        source_id: Option<&str>,
    ) -> Result<Option<u64>, CatalogError> {
        self.latest_full_original_size_for_engine(database_name, source_id, None)
    }

    /// Engine-aware variant of `latest_full_original_size`: skips other engines, preserves
    /// PostgreSQL case sensitivity, and prefers an exact `source_id` match across casing fallback
    /// queries before ever falling back to a legacy untagged row (#36, #98, #121).
    pub fn latest_full_original_size_for_engine(
        &self,
        database_name: &str,
        source_id: Option<&str>,
        engine: Option<DatabaseEngine>,
    ) -> Result<Option<u64>, CatalogError> {
        const EXACT_SQL: &str = "SELECT manifest_json FROM backups
             WHERE database_name = ?1
               AND lifecycle_state = 'active'
               AND backup_kind = 'FULL'
             ORDER BY created_at_epoch DESC";
        const LOWER_SQL: &str = "SELECT manifest_json FROM backups
             WHERE LOWER(database_name) = LOWER(?1)
               AND lifecycle_state = 'active'
               AND backup_kind = 'FULL'
             ORDER BY created_at_epoch DESC";

        let queries: &[&str] = if engine == Some(DatabaseEngine::PostgreSql) {
            &[EXACT_SQL]
        } else {
            &[EXACT_SQL, LOWER_SQL]
        };
        let mut legacy_untagged: Option<u64> = None;
        for sql in queries {
            let mut stmt = self.conn.prepare(sql)?;
            let rows = stmt.query_map(params![database_name], |r| r.get::<_, String>(0))?;
            for json_res in rows {
                let json = json_res?;
                let Ok(m) = serde_json::from_str::<BackupManifest>(&json) else {
                    continue;
                };
                if let Some(expected_eng) = engine
                    && m.engine != expected_eng
                {
                    continue;
                }
                if let Some(wanted) = source_id {
                    match m
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        Some(src)
                            if db2worm_core::source_id_key(m.engine, src)
                                == db2worm_core::source_id_key(m.engine, wanted) =>
                        {
                            return Ok(Some(m.original_size_bytes));
                        }
                        None if legacy_untagged.is_none() => {
                            legacy_untagged = Some(m.original_size_bytes);
                        }
                        _ => {}
                    }
                } else {
                    return Ok(Some(m.original_size_bytes));
                }
            }
        }
        Ok(legacy_untagged)
    }

    /// Returns the `backup_set_guid` of DB2WORM's most recent *durably published* (catalog-recorded)
    /// non-copy-only MS SQL anchor for `kind`: `FULL` for `Diff`, or `FULL`/`LOG` for `Log`.
    /// Never falls back across servers so another server's backup cannot hide a foreign gap (#66).
    pub fn latest_published_mssql_anchor_guid(
        &self,
        database_name: &str,
        source_id: Option<&str>,
        kind: BackupKind,
    ) -> Result<Option<String>, CatalogError> {
        // A DIFF bridges a gap in the LOG chain, so it is an anchor for `Log` as well.
        let kind_filter = match kind {
            BackupKind::Diff => "backup_kind = 'FULL'",
            BackupKind::Log => "backup_kind IN ('FULL', 'DIFF', 'LOG')",
            BackupKind::Full => return Ok(None),
        };
        let exact_sql = format!(
            "SELECT manifest_json FROM backups
             WHERE LOWER(database_name) = LOWER(?1)
               AND lifecycle_state = 'active'
               AND {kind_filter}
             ORDER BY created_at_epoch DESC"
        );
        let wanted_source = source_id.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = self.conn.prepare(&exact_sql)?;
        let rows = stmt.query_map(params![database_name], |r| r.get::<_, String>(0))?;
        // Newer DIFFs whose FULL has not come up yet: (own GUID, GUID of the FULL).
        let mut diffs: Vec<(String, String)> = Vec::new();
        let mut newest_other: Option<String> = None;
        for json_res in rows {
            let json = json_res?;
            let Ok(m) = serde_json::from_str::<BackupManifest>(&json) else {
                continue;
            };
            if m.engine != DatabaseEngine::MsSql || m.is_copy_only {
                continue;
            }
            if let Some(wanted) = wanted_source {
                let matches_source = m
                    .source_id
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|src| src.eq_ignore_ascii_case(wanted));
                if !matches_source {
                    continue;
                }
            }
            if let Some(guid) = m
                .mssql_lsn
                .as_ref()
                .map(|l| l.backup_set_guid.trim())
                .filter(|g| !g.is_empty())
            {
                if m.backup_kind == BackupKind::Diff {
                    // Useless without its FULL, so it only counts once that one is found. Behind a
                    // LOG it would be the older anchor.
                    if newest_other.is_none()
                        && let Some(base) = m
                            .mssql_lsn
                            .as_ref()
                            .and_then(|l| l.differential_base_guid.as_deref())
                    {
                        diffs.push((guid.to_string(), base.trim().to_string()));
                    }
                    continue;
                }
                if diffs.is_empty() {
                    return Ok(Some(guid.to_string()));
                }
                if m.backup_kind == BackupKind::Full {
                    let bridging = diffs
                        .iter()
                        .find(|(_, base)| base.eq_ignore_ascii_case(guid))
                        .map(|(own, _)| own.clone());
                    return Ok(Some(
                        bridging
                            .or(newest_other)
                            .unwrap_or_else(|| guid.to_string()),
                    ));
                }
                newest_other.get_or_insert_with(|| guid.to_string());
            }
        }
        Ok(newest_other)
    }

    /// Archive path of the newest active non-copy-only `FULL` of a database on `target_id`, i.e. the
    /// backup that new `DIFF` and `LOG` backups build on.
    pub fn latest_full_rel_path(
        &self,
        database_name: &str,
        source_id: &str,
        target_id: &str,
    ) -> Result<Option<String>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT rel_path, manifest_json FROM backups
             WHERE LOWER(database_name) = LOWER(?1)
               AND LOWER(target_id) = LOWER(?2)
               AND lifecycle_state = 'active'
               AND backup_kind = 'FULL'
               AND is_copy_only = 0
             ORDER BY created_at_epoch DESC",
        )?;
        let mut rows = stmt.query(params![database_name, target_id])?;
        while let Some(row) = rows.next()? {
            let manifest: BackupManifest = serde_json::from_str(&row.get::<_, String>(1)?)?;
            if manifest
                .source_id
                .is_some_and(|src| src.trim().eq_ignore_ascii_case(source_id.trim()))
            {
                return Ok(Some(row.get(0)?));
            }
        }
        Ok(None)
    }

    /// Computes per-database dashboard summaries ("Recoverable up to HH:MM", WORM level, totals).
    /// Streams active backups row-by-row without keeping full manifests or `logical_files` in RAM (#36),
    /// groups strictly by `(engine, catalog_identity_key)` (#36, #103), and computes honest chain recovery (#9).
    pub fn database_summaries(&self) -> Result<Vec<DatabaseSummary>, CatalogError> {
        self.database_summaries_for_target(None)
    }

    /// Like [`Self::database_summaries`], but counts only backups on one storage target. An empty
    /// `target_id` means all targets.
    pub fn database_summaries_for_target(
        &self,
        target_id: Option<&str>,
    ) -> Result<Vec<DatabaseSummary>, CatalogError> {
        self.summarize(target_id, None)
    }

    /// Whether the newest backups of one SQL Server database can be restored. Cheap enough to ask
    /// after every backup, because it reads this database only.
    pub fn mssql_chain_break(
        &self,
        database_name: &str,
        source_id: &str,
        target_id: &str,
    ) -> Result<Option<ChainBreak>, CatalogError> {
        let wanted = db2worm_core::source_id_key(DatabaseEngine::MsSql, source_id);
        Ok(self
            .summarize(Some(target_id), Some(database_name))?
            .into_iter()
            .find(|s| {
                s.engine == DatabaseEngine::MsSql
                    && s.source_id.as_deref().is_some_and(|known| {
                        db2worm_core::source_id_key(DatabaseEngine::MsSql, known) == wanted
                    })
            })
            .and_then(|s| s.chain_break))
    }

    fn summarize(
        &self,
        target_id: Option<&str>,
        database_name: Option<&str>,
    ) -> Result<Vec<DatabaseSummary>, CatalogError> {
        let target_id = target_id.map(str::trim).filter(|s| !s.is_empty());
        let mut stmt = self.conn.prepare(
            "SELECT verified_worm_level, manifest_json
             FROM backups
             WHERE lifecycle_state = 'active'
               AND (?1 IS NULL OR LOWER(target_id) = LOWER(?1))
               AND (?2 IS NULL OR LOWER(database_name) = LOWER(?2))
             ORDER BY created_at_epoch DESC",
        )?;
        let rows = stmt.query_map(params![target_id, database_name], |row| {
            let worm_str: String = row.get(0)?;
            let manifest_str: String = row.get(1)?;
            let worm: WormProtectionLevel = serde_json::from_str(&worm_str).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            let manifest = BackupManifest::from_json(&manifest_str).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            Ok((worm, manifest))
        })?;

        type SummaryBucket = (DatabaseSummary, Vec<SummaryChainItem>);
        let mut grouped: std::collections::BTreeMap<(String, String), SummaryBucket> =
            std::collections::BTreeMap::new();

        for item in rows {
            let (verified_worm_level, m) = item?;
            let engine_key = format!("{:?}", m.engine);
            let identity_key = crate::retention::catalog_identity_key(
                m.engine,
                m.source_id.as_deref(),
                &m.database_name,
            );
            let (entry, items) = grouped
                .entry((engine_key, identity_key))
                .or_insert_with(|| {
                    (
                        DatabaseSummary {
                            database_name: m.database_name.clone(),
                            engine: m.engine,
                            source_id: m.source_id.clone(),
                            latest_full_utc: None,
                            latest_diff_utc: None,
                            latest_log_utc: None,
                            latest_uploaded_utc: None,
                            recoverable_until_utc: None,
                            backup_count: 0,
                            total_archive_bytes: 0,
                            worm_level: verified_worm_level,
                            worm_lock_until_utc: None,
                            pg_physical_pitr: false,
                            chain_break: None,
                        },
                        Vec::new(),
                    )
                });

            entry.backup_count += 1;
            let sidecar_bytes = m.recovery_sidecar.as_ref().map_or(0u64, |s| s.size_bytes);
            entry.total_archive_bytes = entry
                .total_archive_bytes
                .saturating_add(m.archive_size_bytes)
                .saturating_add(sidecar_bytes);

            match m.backup_kind {
                BackupKind::Full => {
                    update_max_time(&mut entry.latest_full_utc, m.created_at_utc);
                }
                BackupKind::Diff => {
                    update_max_time(&mut entry.latest_diff_utc, m.created_at_utc);
                }
                BackupKind::Log => {
                    update_max_time(&mut entry.latest_log_utc, m.created_at_utc);
                }
            }
            update_max_time(&mut entry.latest_uploaded_utc, m.created_at_utc);
            entry.worm_level = weakest_worm_level(entry.worm_level, verified_worm_level);

            let has_raw_lsn = m.mssql_lsn.is_some();
            let header = match m.engine {
                DatabaseEngine::MsSql => m.mssql_lsn.and_then(|lsn| {
                    let (Ok(first), Ok(last), Ok(cp), Ok(db_lsn)) = (
                        lsn.first_lsn.parse::<u128>(),
                        lsn.last_lsn.parse::<u128>(),
                        lsn.checkpoint_lsn.parse::<u128>(),
                        lsn.database_backup_lsn.parse::<u128>(),
                    ) else {
                        return None;
                    };
                    Some(BackupHeaderInfo {
                        file_path: m.archive_file_name.clone(),
                        database_name: m.database_name,
                        backup_kind: m.backup_kind,
                        is_copy_only: m.is_copy_only,
                        is_damaged: lsn.is_damaged,
                        first_lsn: first,
                        last_lsn: last,
                        checkpoint_lsn: cp,
                        database_backup_lsn: db_lsn,
                        backup_set_guid: lsn.backup_set_guid,
                        differential_base_guid: lsn.differential_base_guid,
                        recovery_fork_id: lsn.recovery_fork_id,
                        backup_start_utc: lsn.backup_start_utc.unwrap_or(m.created_at_utc),
                        backup_finish_utc: lsn.backup_finish_utc.unwrap_or(m.created_at_utc),
                        server_utc_offset_minutes: lsn.server_utc_offset_minutes,
                        // Chain resolution never reads `logical_files`; avoid retaining/cloning them (#36).
                        logical_files: Vec::new(),
                        has_backup_checksums: lsn.has_backup_checksums,
                    })
                }),
                DatabaseEngine::PostgreSql | DatabaseEngine::Files => None,
            };
            items.push(SummaryChainItem {
                backup_kind: m.backup_kind,
                created_at_utc: m.created_at_utc,
                archive_file_name: m.archive_file_name,
                verified_worm_level,
                worm_lock_until_utc: m.worm_lock_until_utc,
                mssql_header: header,
                has_raw_mssql_lsn: has_raw_lsn,
                pg_pitr: m.pg_pitr,
            });
        }

        let mut summaries = Vec::with_capacity(grouped.len());
        for (_, (mut summary, items)) in grouped {
            let honest = compute_honest_recoverable_until(&summary, &items);
            summary.recoverable_until_utc = honest.recoverable_until_utc;
            if let Some(level) = honest.chain_worm {
                summary.worm_level = level;
            }
            summary.worm_lock_until_utc = honest.worm_lock_until_utc;
            summary.pg_physical_pitr = honest.pg_physical_pitr;
            summary.chain_break = honest.chain_break;
            summaries.push(summary);
        }
        Ok(summaries)
    }

    pub fn record_restore_test(&self, rec: &RestoreTestRecord) -> Result<(), CatalogError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO restore_tests (
                 operation_id, database_name, tested_at_utc, target_point_in_time_utc,
                 duration_secs, files_restored, checkdb_passed, passed, summary, source_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                rec.operation_id.to_string(),
                rec.database_name,
                rec.tested_at_utc.to_rfc3339(),
                rec.target_point_in_time_utc.to_rfc3339(),
                rec.duration_secs.cast_signed(),
                i64::try_from(rec.files_restored).unwrap_or(0),
                i32::from(rec.checkdb_passed),
                i32::from(rec.passed),
                rec.summary,
                rec.source_id,
            ],
        )?;
        Ok(())
    }

    /// The latest passed restore test of every database. Tests that only checked the archive do
    /// not count.
    pub fn latest_passed_restore_tests(&self) -> Result<Vec<PassedRestoreTest>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT database_name, source_id, MAX(tested_at_utc) FROM restore_tests
             WHERE passed = 1 GROUP BY database_name, source_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get::<_, String>(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (database_name, source_id, tested) = row?;
            if let Ok(tested) = DateTime::parse_from_rfc3339(&tested) {
                out.push(PassedRestoreTest {
                    database_name,
                    source_id,
                    tested_at_utc: tested.with_timezone(&Utc),
                });
            }
        }
        Ok(out)
    }

    /// When the first backup on record was made, also when retention has deleted it since.
    pub fn first_known_backup_utc(&self) -> Result<Option<DateTime<Utc>>, CatalogError> {
        let epoch: Option<i64> =
            self.conn
                .query_row("SELECT MIN(created_at_epoch) FROM backups", [], |row| {
                    row.get(0)
                })?;
        Ok(epoch.and_then(|e| DateTime::from_timestamp(e, 0)))
    }

    pub fn list_restore_tests(&self, limit: usize) -> Result<Vec<RestoreTestRecord>, CatalogError> {
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT operation_id, database_name, tested_at_utc, target_point_in_time_utc,
                    duration_secs, files_restored, checkdb_passed, passed, summary, source_id
             FROM restore_tests
             ORDER BY tested_at_utc DESC
             LIMIT ?1",
        )?;
        let mut out = Vec::new();
        let rows = stmt.query_map(params![lim], |row| {
            let op_str: String = row.get(0)?;
            let tested_str: String = row.get(2)?;
            let target_str: String = row.get(3)?;
            let op_id: OperationId =
                serde_json::from_str(&format!("\"{op_str}\"")).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
            let tested_at_utc = DateTime::parse_from_rfc3339(&tested_str)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
            let target_point_in_time_utc = DateTime::parse_from_rfc3339(&target_str)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        3,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })?;
            let dur: i64 = row.get(4)?;
            let files: i64 = row.get(5)?;
            let checkdb: i32 = row.get(6)?;
            let passed: i32 = row.get(7)?;
            Ok(RestoreTestRecord {
                operation_id: op_id,
                database_name: row.get(1)?,
                tested_at_utc,
                target_point_in_time_utc,
                duration_secs: dur.max(0).cast_unsigned(),
                files_restored: usize::try_from(files.max(0)).unwrap_or(0),
                checkdb_passed: checkdb != 0,
                passed: passed != 0,
                summary: row.get(8)?,
                source_id: row.get(9)?,
            })
        })?;
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Stores the steps and the load of a finished run.
    pub fn record_run_profile(&self, row: &RunProfileRow) -> Result<(), CatalogError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO run_profiles
                 (operation_id, started_at_utc, is_log, is_backup, summary_json, samples_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                row.operation_id,
                row.started_at_utc.to_rfc3339(),
                row.is_log,
                row.is_backup,
                row.summary_json,
                row.samples_json,
            ],
        )?;
        Ok(())
    }

    /// `(operation_id, summary_json)` of the latest runs, newest first: either backups, or
    /// everything else.
    pub fn list_run_profiles(
        &self,
        backups: bool,
        include_logs: bool,
        limit: usize,
    ) -> Result<Vec<(String, String)>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT operation_id, summary_json FROM run_profiles
             WHERE (?1 OR is_log = 0) AND is_backup = ?2
             ORDER BY started_at_utc DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![include_logs, backups, limit as i64], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// `(operation_id, summary_json)` of the latest backup run of a job. `old_name` also finds
    /// runs that were stored without the ID of their job.
    pub fn last_backup_run(
        &self,
        job_id: &str,
        old_name: Option<&str>,
    ) -> Result<Option<(String, String)>, CatalogError> {
        // `CASE` keeps `json_extract` away from damaged rows, which would fail the whole query.
        let mut stmt = self.conn.prepare_cached(
            "SELECT operation_id, summary_json FROM run_profiles
             WHERE is_backup = 1
               AND CASE WHEN json_valid(summary_json) THEN
                       CASE WHEN json_extract(summary_json, '$.job_id') IS NULL
                            THEN json_extract(summary_json, '$.job_name') = ?2
                            ELSE json_extract(summary_json, '$.job_id') = ?1 COLLATE NOCASE
                       END
                   END
             ORDER BY started_at_utc DESC LIMIT 1",
        )?;
        let mut rows = stmt.query_map(params![job_id, old_name], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        Ok(rows.next().transpose()?)
    }

    /// `(summary_json, samples_json)` of one run.
    pub fn run_profile(
        &self,
        operation_id: &str,
    ) -> Result<Option<(String, String)>, CatalogError> {
        let mut stmt = self.conn.prepare(
            "SELECT summary_json, samples_json FROM run_profiles WHERE operation_id = ?1",
        )?;
        let mut rows =
            stmt.query_map(params![operation_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.next().transpose()?)
    }

    /// Whether [`Self::run_profile`] has something to show for a run.
    pub fn has_run_profile(&self, operation_id: &str) -> Result<bool, CatalogError> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT 1 FROM run_profiles WHERE operation_id = ?1")?;
        Ok(stmt.exists(params![operation_id])?)
    }

    pub fn record_audit_event(&self, ev: &AuditEvent) -> Result<(), CatalogError> {
        let outcome_json = serde_json::to_string(&ev.outcome)?;
        self.conn.execute(
            "INSERT INTO audit_events (timestamp_utc, operation_id, action, outcome, error_code, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                ev.timestamp_utc.to_rfc3339(),
                ev.operation_id.to_string(),
                ev.action,
                outcome_json,
                ev.error_code,
                ev.detail,
            ],
        )?;
        Ok(())
    }

    /// Inserts a batch of audit events inside a single SQLite `BEGIN IMMEDIATE` transaction.
    pub fn record_audit_events_batch(&self, events: &[AuditEvent]) -> Result<usize, CatalogError> {
        if events.is_empty() {
            return Ok(0);
        }
        struct TxRollbackGuard<'a> {
            conn: &'a Connection,
            committed: bool,
        }
        impl Drop for TxRollbackGuard<'_> {
            fn drop(&mut self) {
                if !self.committed {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                }
            }
        }
        retry_on_sqlite_busy(|| self.conn.execute_batch("BEGIN IMMEDIATE;"))?;
        let mut guard = TxRollbackGuard {
            conn: &self.conn,
            committed: false,
        };
        {
            let mut stmt = self.conn.prepare(
                "INSERT INTO audit_events (timestamp_utc, operation_id, action, outcome, error_code, detail)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for ev in events {
                let outcome_json = serde_json::to_string(&ev.outcome)?;
                stmt.execute(params![
                    ev.timestamp_utc.to_rfc3339(),
                    ev.operation_id.to_string(),
                    ev.action,
                    outcome_json,
                    ev.error_code,
                    ev.detail,
                ])?;
            }
        }
        retry_on_sqlite_busy(|| self.conn.execute_batch("COMMIT;"))?;
        guard.committed = true;
        Ok(events.len())
    }

    pub fn list_audit_events(
        &self,
        search_query: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, CatalogError> {
        self.query_audit_events(&AuditEventQuery {
            search_query,
            outcome: None,
            sort_by: AuditSortField::Time,
            sort_dir: SortDirection::Desc,
            limit,
        })
    }

    /// Queries `audit_events` with optional search substring, outcome filter, and allowlisted sort order.
    pub fn query_audit_events(
        &self,
        query: &AuditEventQuery<'_>,
    ) -> Result<Vec<AuditEvent>, CatalogError> {
        macro_rules! audit_query_sql {
            ($order:literal) => {
                concat!(
                    "SELECT timestamp_utc, operation_id, action, outcome, error_code, detail ",
                    "FROM audit_events ",
                    "WHERE (?1 IS NULL ",
                    "OR action LIKE ?1 ESCAPE '\\' ",
                    "OR detail LIKE ?1 ESCAPE '\\' ",
                    "OR operation_id LIKE ?1 ESCAPE '\\' ",
                    "OR COALESCE(error_code, '') LIKE ?1 ESCAPE '\\') ",
                    "AND (?2 IS NULL OR outcome = ?2) ",
                    "ORDER BY ",
                    $order,
                    " LIMIT ?3"
                )
            };
        }

        let lim = i64::try_from(query.limit).unwrap_or(i64::MAX);
        let like_pattern = query
            .search_query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| {
                let escaped = q
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_");
                format!("%{escaped}%")
            });
        let outcome_json = match query.outcome {
            Some(outcome) => Some(serde_json::to_string(&outcome)?),
            None => None,
        };
        let sql: &'static str = match (query.sort_by, query.sort_dir) {
            (AuditSortField::Time, SortDirection::Desc) => {
                audit_query_sql!("unixepoch(timestamp_utc, 'subsec') DESC, id DESC")
            }
            (AuditSortField::Time, SortDirection::Asc) => {
                audit_query_sql!("unixepoch(timestamp_utc, 'subsec') ASC, id ASC")
            }
            (AuditSortField::Action, SortDirection::Desc) => {
                audit_query_sql!(
                    "LOWER(action) DESC, unixepoch(timestamp_utc, 'subsec') DESC, id DESC"
                )
            }
            (AuditSortField::Action, SortDirection::Asc) => {
                audit_query_sql!(
                    "LOWER(action) ASC, unixepoch(timestamp_utc, 'subsec') DESC, id DESC"
                )
            }
            (AuditSortField::Outcome, SortDirection::Desc) => {
                audit_query_sql!("outcome DESC, unixepoch(timestamp_utc, 'subsec') DESC, id DESC")
            }
            (AuditSortField::Outcome, SortDirection::Asc) => {
                audit_query_sql!("outcome ASC, unixepoch(timestamp_utc, 'subsec') DESC, id DESC")
            }
            (AuditSortField::OperationId, SortDirection::Desc) => {
                audit_query_sql!(
                    "operation_id DESC, unixepoch(timestamp_utc, 'subsec') DESC, id DESC"
                )
            }
            (AuditSortField::OperationId, SortDirection::Asc) => {
                audit_query_sql!(
                    "operation_id ASC, unixepoch(timestamp_utc, 'subsec') DESC, id DESC"
                )
            }
        };

        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![like_pattern, outcome_json, lim], parse_audit_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Counts all audit events with `timestamp_utc >= since_utc` without any row-limit truncation.
    pub fn count_audit_events_since(
        &self,
        since_utc: DateTime<Utc>,
    ) -> Result<usize, CatalogError> {
        let since_rfc = since_utc.to_rfc3339();
        let cnt: i64 = self.conn.query_row(
            "SELECT COUNT(*)
             FROM audit_events
             WHERE unixepoch(timestamp_utc, 'subsec') >= unixepoch(?1, 'subsec')",
            params![since_rfc],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(cnt.max(0)).unwrap_or(0))
    }

    /// Lists up to `limit` newest audit events with `timestamp_utc >= since_utc`.
    pub fn list_audit_events_since(
        &self,
        since_utc: DateTime<Utc>,
        limit: usize,
    ) -> Result<Vec<AuditEvent>, CatalogError> {
        let since_rfc = since_utc.to_rfc3339();
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT timestamp_utc, operation_id, action, outcome, error_code, detail
             FROM audit_events
             WHERE unixepoch(timestamp_utc, 'subsec') >= unixepoch(?1, 'subsec')
             ORDER BY unixepoch(timestamp_utc, 'subsec') DESC, id DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![since_rfc, lim], parse_audit_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Rebuilds the SQLite catalog completely from `.manifest.json` files stored on a NAS target.
    pub async fn reconstruct_from_storage(
        &self,
        target_id: &str,
        backend: &dyn StorageBackend,
        base_subdir: &str,
    ) -> Result<usize, CatalogError> {
        let root = normalize_rel_path(base_subdir)?;
        let db_dirs = backend.list_dir(&root).await?;
        let mut collected: Vec<(String, BackupManifest)> = Vec::new();

        for db_entry in db_dirs {
            // `_files` is not skipped: older versions stored a database of that name there. File
            // backups are one level deeper, in `_files/<job>/FULL|DIFF`, and are not read here.
            if !db_entry.is_dir || is_internal_storage_dir(&db_entry.name) {
                continue;
            }
            let db_rel = join_rel(&root, &db_entry.name);
            // Inspect both flat `<root>/FULL|DIFF|LOG` and nested `<root>/<db>/FULL|DIFF|LOG`
            // layouts so databases literally named `FULL`, `DIFF`, or `LOG` are never skipped (#36).
            if matches!(db_entry.name.as_str(), "FULL" | "DIFF" | "LOG") {
                collect_tier_manifests(backend, &db_rel, &mut collected).await;
            }
            for kind_dir in ["FULL", "DIFF", "LOG"] {
                let tier_rel = join_rel(&db_rel, kind_dir);
                collect_tier_manifests(backend, &tier_rel, &mut collected).await;
            }
        }

        let batch: Vec<(&str, &str, &BackupManifest)> = collected
            .iter()
            .map(|(rel, m)| (target_id, rel.as_str(), m))
            .collect();
        let imported = self.record_backups_batch(&batch)?;

        info!(
            target_id,
            imported, "Reconstructed catalog from NAS manifests"
        );
        Ok(imported)
    }
}

fn parse_backup_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CatalogBackupRow> {
    let target_id: String = row.get(0)?;
    let rel_path: String = row.get(1)?;
    let worm_str: String = row.get(2)?;
    let manifest_str: String = row.get(3)?;

    let verified_worm_level: WormProtectionLevel =
        serde_json::from_str(&worm_str).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
        })?;
    let manifest = BackupManifest::from_json(&manifest_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(CatalogBackupRow {
        target_id,
        rel_path,
        manifest,
        verified_worm_level,
    })
}

fn parse_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEvent> {
    let ts_str: String = row.get(0)?;
    let op_str: String = row.get(1)?;
    let outcome_str: String = row.get(3)?;
    let timestamp_utc = DateTime::parse_from_rfc3339(&ts_str)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
        })?;
    let operation_id: OperationId =
        serde_json::from_str(&format!("\"{op_str}\"")).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
        })?;
    let outcome: AuditOutcome = serde_json::from_str(&outcome_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(AuditEvent {
        timestamp_utc,
        operation_id,
        action: row.get(2)?,
        outcome,
        error_code: row.get(4)?,
        detail: row.get(5)?,
    })
}

fn update_max_time(slot: &mut Option<DateTime<Utc>>, candidate: DateTime<Utc>) {
    match slot {
        Some(existing) if *existing >= candidate => {}
        _ => *slot = Some(candidate),
    }
}

struct SummaryChainItem {
    backup_kind: BackupKind,
    created_at_utc: DateTime<Utc>,
    archive_file_name: String,
    verified_worm_level: WormProtectionLevel,
    worm_lock_until_utc: Option<DateTime<Utc>>,
    mssql_header: Option<BackupHeaderInfo>,
    has_raw_mssql_lsn: bool,
    pg_pitr: Option<PgPitrMetadata>,
}

async fn collect_tier_manifests(
    backend: &dyn StorageBackend,
    tier_rel: &str,
    collected: &mut Vec<(String, BackupManifest)>,
) {
    let entries = match backend.list_dir(tier_rel).await {
        Ok(e) => e,
        Err(err) => {
            warn!(path = %tier_rel, error = %err, "Skipping unreadable tier directory during catalog reconstruction");
            return;
        }
    };
    // Index non-empty sibling files by exact size so orphaned, truncated, or renamed manifests
    // can never be resurrected or forge storage totals during catalog reconstruction (#59, #121).
    let existing_archives: std::collections::HashMap<&str, u64> = entries
        .iter()
        .filter(|e| !e.is_dir && e.size_bytes > 0)
        .map(|e| (e.name.as_str(), e.size_bytes))
        .collect();
    for file in &entries {
        if file.is_dir || !file.name.ends_with(MANIFEST_FILE_SUFFIX) {
            continue;
        }
        if file.size_bytes > MAX_MANIFEST_BYTES as u64 {
            warn!(path = %file.name, bytes = file.size_bytes, "Skipping oversized manifest during catalog reconstruction (#105)");
            continue;
        }
        let manifest_rel = join_rel(tier_rel, &file.name);
        let raw = match backend
            .read_bytes_capped(&manifest_rel, MAX_MANIFEST_BYTES)
            .await
        {
            Ok(b) if b.len() <= MAX_MANIFEST_BYTES => b,
            Ok(b) => {
                warn!(path = %manifest_rel, bytes = b.len(), "Skipping oversized manifest payload during catalog reconstruction (#105)");
                continue;
            }
            Err(err) => {
                warn!(path = %manifest_rel, error = %err, "Skipping unreadable manifest during catalog reconstruction");
                continue;
            }
        };
        let text = match String::from_utf8(raw) {
            Ok(t) => t,
            Err(err) => {
                warn!(path = %manifest_rel, error = %err, "Skipping non-UTF-8 manifest during catalog reconstruction");
                continue;
            }
        };
        let manifest = match BackupManifest::from_json(&text) {
            Ok(m) => m,
            Err(err) => {
                warn!(path = %manifest_rel, error = %err, "Skipping malformed manifest during catalog reconstruction");
                continue;
            }
        };
        if file.name != manifest.manifest_file_name() {
            warn!(
                path = %manifest_rel,
                expected = %manifest.manifest_file_name(),
                "Skipping manifest whose filename does not match archive_file_name (#59)"
            );
            continue;
        }
        match existing_archives
            .get(manifest.archive_file_name.as_str())
            .copied()
        {
            Some(actual_size) if actual_size == manifest.archive_size_bytes => {}
            Some(actual_size)
                if actual_size > 0
                    && manifest.recovery_sidecar.as_ref().is_some_and(|sc| {
                        existing_archives.get(sc.file_name.as_str()).copied() == Some(sc.size_bytes)
                    }) =>
            {
                warn!(
                    path = %manifest_rel,
                    archive = %manifest.archive_file_name,
                    expected_bytes = manifest.archive_size_bytes,
                    actual_bytes = actual_size,
                    "Retaining size-mismatched archive during catalog reconstruction because intact LZLab recovery sidecar is present for repair on restore"
                );
            }
            Some(actual_size) => {
                warn!(
                    path = %manifest_rel,
                    archive = %manifest.archive_file_name,
                    expected_bytes = manifest.archive_size_bytes,
                    actual_bytes = actual_size,
                    "Skipping manifest whose archive_size_bytes does not match sibling file size (#59)"
                );
                continue;
            }
            None => {
                warn!(
                    path = %manifest_rel,
                    archive = %manifest.archive_file_name,
                    "Skipping orphaned manifest with missing or empty archive during catalog reconstruction (#121)"
                );
                continue;
            }
        }
        let archive_rel = join_rel(tier_rel, &manifest.archive_file_name);
        collected.push((archive_rel, manifest));
    }
}

fn total_bytes_f64_to_u64(total: f64) -> u64 {
    if !total.is_finite() || total <= 0.0 {
        0
    } else if total >= u64::MAX as f64 {
        u64::MAX
    } else {
        total as u64
    }
}

fn combine_chain_worm_lock(
    a: Option<DateTime<Utc>>,
    b: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        _ => None,
    }
}

fn gate_worm_lock_by_level(
    level: WormProtectionLevel,
    until: Option<DateTime<Utc>>,
) -> Option<DateTime<Utc>> {
    if matches!(
        level,
        WormProtectionLevel::Configured | WormProtectionLevel::Verified
    ) {
        until
    } else {
        None
    }
}

struct HonestChainSummary {
    recoverable_until_utc: Option<DateTime<Utc>>,
    chain_worm: Option<WormProtectionLevel>,
    worm_lock_until_utc: Option<DateTime<Utc>>,
    pg_physical_pitr: bool,
    chain_break: Option<ChainBreak>,
}

struct PgPhysicalSummary {
    covered_until_utc: DateTime<Utc>,
    chain_worm: WormProtectionLevel,
    worm_lock_until_utc: Option<DateTime<Utc>>,
    chain_break: Option<ChainBreak>,
    newest_wal_utc: Option<DateTime<Utc>>,
}

/// WAL segments may arrive late, for example right after a base backup. Only what stays unreachable
/// this long is reported as a gap.
const WAL_GAP_GRACE_MINUTES: i64 = 60;

/// Finds out whether the newest SQL Server backups continue the best restorable chain.
fn find_mssql_chain_break(
    headers: &[BackupHeaderInfo],
    best: &BestReachablePlan,
) -> Option<ChainBreak> {
    let last_step = best.plan.steps.last()?;
    // Damaged LOGs count here: they are stored but cannot be restored.
    if headers
        .iter()
        .filter(|h| h.backup_kind == BackupKind::Log)
        .max_by_key(|h| h.backup_finish_utc)
        .is_some_and(|log| {
            log.backup_finish_utc > best.plan.covered_until_utc
                && (!log
                    .recovery_fork_id
                    .eq_ignore_ascii_case(&last_step.recovery_fork_id)
                    || log.last_lsn > last_step.last_lsn)
        })
    {
        return Some(ChainBreak::LogGap);
    }
    let fulls = || {
        headers
            .iter()
            .filter(|h| h.backup_kind == BackupKind::Full && !h.is_copy_only && !h.is_damaged)
    };
    let newest_diff = headers
        .iter()
        .filter(|h| h.backup_kind == BackupKind::Diff)
        .max_by_key(|h| h.backup_finish_utc)?;
    let base = newest_diff.differential_base_guid.as_deref()?;
    (!fulls().any(|f| {
        f.backup_set_guid.eq_ignore_ascii_case(base)
            || f.backup_finish_utc > newest_diff.backup_finish_utc
    }))
    .then_some(ChainBreak::DiffWithoutBase)
}

/// Computes the best intact reachable PostgreSQL physical PITR
/// `(covered_until_utc, weakest_worm, chain_lock_until)` via the shared
/// `db2worm_db_postgres::resolve_pg_best_reachable_chain_with_segsize` Single Source of Truth so
/// catalog summaries, WORM reconstruction, and `--latest-reachable` restores agree 100%.
fn best_pg_physical_pitr_summary(items: &[SummaryChainItem]) -> Option<PgPhysicalSummary> {
    let mut bases: Vec<PgBaseBackupInfo> = Vec::new();
    let mut wals: Vec<PgWalSegmentInfo> = Vec::new();
    let mut worm_by_archive: std::collections::HashMap<&str, WormProtectionLevel> =
        std::collections::HashMap::new();
    let mut lock_by_archive: std::collections::HashMap<&str, Option<DateTime<Utc>>> =
        std::collections::HashMap::new();
    let mut fallback_segsize: Option<(DateTime<Utc>, u64)> = None;

    for item in items {
        worm_by_archive
            .entry(item.archive_file_name.as_str())
            .and_modify(|existing| {
                *existing = weakest_worm_level(*existing, item.verified_worm_level);
            })
            .or_insert(item.verified_worm_level);
        lock_by_archive
            .entry(item.archive_file_name.as_str())
            .and_modify(|existing| {
                *existing = combine_chain_worm_lock(*existing, item.worm_lock_until_utc);
            })
            .or_insert(item.worm_lock_until_utc);
        let Some(pitr) = item.pg_pitr.as_ref() else {
            continue;
        };
        if let Some(sz) = pitr.wal_segsize_bytes
            && fallback_segsize.is_none_or(|(ts, _)| item.created_at_utc > ts)
        {
            fallback_segsize = Some((item.created_at_utc, sz));
        }
        if item.backup_kind == BackupKind::Full
            && let (Some(start_raw), Some(stop_raw)) =
                (pitr.start_wal.as_deref(), pitr.stop_wal.as_deref())
            && parse_wal_filename(start_raw).is_ok()
            && parse_wal_filename(stop_raw).is_ok()
        {
            bases.push(PgBaseBackupInfo {
                backup_id: item.archive_file_name.clone(),
                path: item.archive_file_name.clone(),
                timeline_id: pitr.timeline_id,
                start_wal: start_raw.to_string(),
                stop_wal: stop_raw.to_string(),
                finished_at_utc: item.created_at_utc,
                verified: true,
                system_identifier: pitr.system_identifier,
            });
        } else if item.backup_kind == BackupKind::Log
            && let Some(wal_raw) = pitr.wal_segment_name.as_deref()
            && parse_wal_filename(wal_raw).is_ok()
        {
            wals.push(PgWalSegmentInfo {
                file_name: wal_raw.to_string(),
                path: item.archive_file_name.clone(),
                archived_at_utc: item.created_at_utc,
                last_commit_utc: pitr.last_commit_utc,
                system_identifier: pitr.system_identifier,
                wal_commits_inspected: pitr.wal_commits_inspected,
            });
        }
    }

    if bases.is_empty() {
        return None;
    }
    let segsize = fallback_segsize.map_or(DEFAULT_PG_WAL_SEGSIZE_BYTES, |(_, sz)| sz);
    let best = resolve_pg_best_reachable_chain_with_segsize(&bases, &wals, None, segsize).ok()?;
    let mut chain_worm = worm_by_archive
        .get(best.plan.base_backup.path.as_str())
        .copied()
        .unwrap_or(WormProtectionLevel::Standard);
    let mut chain_lock = lock_by_archive
        .get(best.plan.base_backup.path.as_str())
        .copied()
        .flatten();
    for seg in &best.plan.wal_segments {
        if let Some(&lvl) = worm_by_archive.get(seg.path.as_str()) {
            chain_worm = weakest_worm_level(chain_worm, lvl);
        }
        let seg_lock = lock_by_archive.get(seg.path.as_str()).copied().flatten();
        chain_lock = combine_chain_worm_lock(chain_lock, seg_lock);
    }
    let newest_wal_utc = wals.iter().map(|w| w.archived_at_utc).max();
    let reached_utc = best.plan.archive_current_until_utc();
    let base = &best.plan.base_backup;
    let chain_end = best.plan.wal_segments.last().map_or_else(
        || parse_wal_filename(&base.stop_wal).ok(),
        |seg| parse_wal_filename(&seg.file_name).ok(),
    );
    let is_unreachable = |wal: &PgWalSegmentInfo| {
        let coords = parse_wal_filename(&wal.file_name).ok();
        let continues_chain = coords.is_some_and(|(timeline, _, _)| timeline == base.timeline_id)
            && pg_system_identifiers_compatible(base.system_identifier, wal.system_identifier);
        if continues_chain {
            // Segments can arrive out of order, so their position decides and not their arrival.
            // Older ones are left over from a cluster that was re-initialised.
            coords > chain_end && wal.archived_at_utc > base.finished_at_utc
        } else {
            wal.archived_at_utc > reached_utc
        }
    };
    let first_unreachable_utc = wals
        .iter()
        .filter(|wal| is_unreachable(wal))
        .map(|wal| wal.archived_at_utc)
        .min();
    let has_gap = best.limitation.is_some()
        && first_unreachable_utc.is_some_and(|archived| {
            Utc::now() - archived > chrono::Duration::minutes(WAL_GAP_GRACE_MINUTES)
        });
    Some(PgPhysicalSummary {
        covered_until_utc: best.plan.covered_until_utc,
        chain_worm,
        worm_lock_until_utc: gate_worm_lock_by_level(chain_worm, chain_lock),
        chain_break: has_gap.then_some(ChainBreak::LogGap),
        newest_wal_utc,
    })
}

/// Computes an honest chain summary using real chain/FULL-anchor rules (#9, #29):
/// - MS SQL with LSN metadata: resolves the best reachable intact FULL[+DIFF+LOG] chain and reports the
///   weakest WORM protection level and earliest exact per-object lock deadline across its members.
/// - MS SQL without LSN metadata (legacy): requires at least one FULL backup anchor.
/// - PostgreSQL: compares the latest logical FULL dump against the best intact physical `pg_basebackup`
///   + contiguous WAL PITR chain (failing closed when mandatory `start_wal..=stop_wal` WALs are missing).
fn compute_honest_recoverable_until(
    summary: &DatabaseSummary,
    items: &[SummaryChainItem],
) -> HonestChainSummary {
    match summary.engine {
        DatabaseEngine::PostgreSql => {
            let best_logical = items
                .iter()
                .filter(|item| item.backup_kind == BackupKind::Full && item.pg_pitr.is_none())
                .max_by_key(|item| item.created_at_utc)
                .map(|item| {
                    (
                        item.created_at_utc,
                        item.verified_worm_level,
                        gate_worm_lock_by_level(item.verified_worm_level, item.worm_lock_until_utc),
                    )
                });
            let best_physical = best_pg_physical_pitr_summary(items);
            // Old WAL of a database that has moved on to logical dumps is no gap.
            let chain_break = best_physical.as_ref().and_then(|p| {
                p.chain_break.filter(|_| {
                    best_logical
                        .is_none_or(|(dump, _, _)| p.newest_wal_utc.is_some_and(|wal| wal > dump))
                })
            });
            let best_physical =
                best_physical.map(|p| (p.covered_until_utc, p.chain_worm, p.worm_lock_until_utc));
            match (best_logical, best_physical) {
                (Some((lt, lw, ll)), Some((pt, pw, pl))) => {
                    if pt >= lt {
                        HonestChainSummary {
                            recoverable_until_utc: Some(pt),
                            chain_worm: Some(pw),
                            worm_lock_until_utc: pl,
                            pg_physical_pitr: true,
                            chain_break,
                        }
                    } else {
                        HonestChainSummary {
                            recoverable_until_utc: Some(lt),
                            chain_worm: Some(lw),
                            worm_lock_until_utc: ll,
                            pg_physical_pitr: false,
                            chain_break,
                        }
                    }
                }
                (None, Some((pt, pw, pl))) => HonestChainSummary {
                    recoverable_until_utc: Some(pt),
                    chain_worm: Some(pw),
                    worm_lock_until_utc: pl,
                    pg_physical_pitr: true,
                    chain_break,
                },
                (Some((lt, lw, ll)), None) => HonestChainSummary {
                    recoverable_until_utc: Some(lt),
                    chain_worm: Some(lw),
                    worm_lock_until_utc: ll,
                    pg_physical_pitr: false,
                    chain_break,
                },
                (None, None) => HonestChainSummary {
                    recoverable_until_utc: None,
                    chain_worm: None,
                    worm_lock_until_utc: None,
                    pg_physical_pitr: false,
                    chain_break,
                },
            }
        }
        // A file backup carries no LSN, so the rule for FULL backups without LSN applies.
        DatabaseEngine::MsSql | DatabaseEngine::Files => {
            let mut headers = Vec::new();
            let mut has_any_lsn = false;
            let mut worm_by_archive: std::collections::HashMap<&str, WormProtectionLevel> =
                std::collections::HashMap::new();
            let mut lock_by_archive: std::collections::HashMap<&str, Option<DateTime<Utc>>> =
                std::collections::HashMap::new();
            for item in items {
                worm_by_archive
                    .entry(item.archive_file_name.as_str())
                    .and_modify(|existing| {
                        *existing = weakest_worm_level(*existing, item.verified_worm_level);
                    })
                    .or_insert(item.verified_worm_level);
                lock_by_archive
                    .entry(item.archive_file_name.as_str())
                    .and_modify(|existing| {
                        *existing = combine_chain_worm_lock(*existing, item.worm_lock_until_utc);
                    })
                    .or_insert(item.worm_lock_until_utc);
                if let Some(hdr) = &item.mssql_header {
                    has_any_lsn = true;
                    headers.push(hdr.clone());
                } else if item.has_raw_mssql_lsn {
                    // Fail closed if `mssql_lsn` is present but unparseable so it never masquerades
                    // as a legacy LSN-less FULL backup anchor.
                    has_any_lsn = true;
                }
            }
            if has_any_lsn {
                match resolve_best_reachable_chain(&headers, None) {
                    Ok(best) => {
                        let chain_worm = best
                            .plan
                            .steps
                            .iter()
                            .filter_map(|s| worm_by_archive.get(s.file_path.as_str()).copied())
                            .reduce(weakest_worm_level);
                        let raw_lock = best
                            .plan
                            .steps
                            .iter()
                            .map(|s| lock_by_archive.get(s.file_path.as_str()).copied().flatten())
                            .reduce(combine_chain_worm_lock)
                            .flatten();
                        let effective_worm = chain_worm.unwrap_or(summary.worm_level);
                        HonestChainSummary {
                            chain_break: find_mssql_chain_break(&headers, &best),
                            recoverable_until_utc: Some(best.plan.covered_until_utc),
                            chain_worm,
                            worm_lock_until_utc: gate_worm_lock_by_level(effective_worm, raw_lock),
                            pg_physical_pitr: false,
                        }
                    }
                    Err(_) => HonestChainSummary {
                        recoverable_until_utc: None,
                        chain_worm: None,
                        worm_lock_until_utc: None,
                        pg_physical_pitr: false,
                        chain_break: None,
                    },
                }
            } else {
                // Without LSN headers, never claim a LOG-only database is recoverable!
                let rec = summary.latest_full_utc.map(|full_ts| {
                    summary
                        .latest_uploaded_utc
                        .map_or(full_ts, |up| up.max(full_ts))
                });
                let lock = if rec.is_some() {
                    let raw = items
                        .iter()
                        .map(|i| i.worm_lock_until_utc)
                        .reduce(combine_chain_worm_lock)
                        .flatten();
                    gate_worm_lock_by_level(summary.worm_level, raw)
                } else {
                    None
                };
                HonestChainSummary {
                    recoverable_until_utc: rec,
                    chain_worm: None,
                    worm_lock_until_utc: lock,
                    pg_physical_pitr: false,
                    chain_break: None,
                }
            }
        }
    }
}

fn weakest_worm_level(a: WormProtectionLevel, b: WormProtectionLevel) -> WormProtectionLevel {
    fn rank(level: WormProtectionLevel) -> u8 {
        match level {
            WormProtectionLevel::Standard => 0,
            WormProtectionLevel::SnapshotProtected => 1,
            WormProtectionLevel::Configured => 2,
            WormProtectionLevel::Verified => 3,
        }
    }
    // Report the most conservative (lowest) protection level across backups for honest UX (#29).
    if rank(a) <= rank(b) { a } else { b }
}

fn retry_on_sqlite_busy<T>(mut op: impl FnMut() -> rusqlite::Result<T>) -> rusqlite::Result<T> {
    const MAX_ATTEMPTS: u32 = 25;
    let mut attempt = 0;
    loop {
        match op() {
            Ok(v) => return Ok(v),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if attempt + 1 < MAX_ATTEMPTS
                    && matches!(
                        e.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) =>
            {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(10 * u64::from(attempt)));
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod store_tests {
    use super::*;

    #[test]
    fn latest_passed_restore_test_per_database_ignores_failures() {
        let store = CatalogStore::open_in_memory().unwrap();
        assert_eq!(store.latest_passed_restore_tests().unwrap(), []);
        assert_eq!(store.first_known_backup_utc().unwrap(), None);
        let at = |day: i64| DateTime::from_timestamp(day * 86_400, 0).unwrap();
        for (name, source, day, passed) in [
            ("a", None, 1, true),
            ("a", None, 3, true),
            ("a", None, 5, false),
            ("a", Some("server-2"), 4, true),
            ("b", None, 2, false),
        ] {
            store
                .record_restore_test(&RestoreTestRecord {
                    operation_id: OperationId::new(),
                    database_name: name.to_string(),
                    tested_at_utc: at(day),
                    target_point_in_time_utc: at(day),
                    duration_secs: 1,
                    files_restored: 1,
                    checkdb_passed: passed,
                    passed,
                    summary: String::new(),
                    source_id: source.map(str::to_string),
                })
                .unwrap();
        }
        assert_eq!(
            store.latest_passed_restore_tests().unwrap(),
            [(None, 3), (Some("server-2"), 4)].map(|(source, day)| PassedRestoreTest {
                database_name: "a".to_string(),
                source_id: source.map(str::to_string),
                tested_at_utc: at(day),
            })
        );
    }

    #[test]
    fn retry_on_sqlite_busy_recovers_transient_busy_and_propagates_fatal() {
        let mut calls = 0;
        let ok = retry_on_sqlite_busy(|| {
            calls += 1;
            if calls < 3 {
                Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                    None,
                ))
            } else {
                Ok(42)
            }
        })
        .unwrap();
        assert_eq!(ok, 42);
        assert_eq!(calls, 3);

        let err = retry_on_sqlite_busy::<()>(|| Err(rusqlite::Error::QueryReturnedNoRows));
        assert!(matches!(err, Err(rusqlite::Error::QueryReturnedNoRows)));
    }

    #[test]
    fn restore_test_result_label_separates_archive_only_from_failures() {
        let rec = |passed, checkdb_passed, summary: &str| RestoreTestRecord {
            operation_id: OperationId::new(),
            database_name: "Shop".to_string(),
            tested_at_utc: Utc::now(),
            target_point_in_time_utc: Utc::now(),
            duration_secs: 1,
            files_restored: 1,
            checkdb_passed,
            passed,
            summary: summary.to_string(),
            source_id: None,
        };
        let archive = "Archive verified & decrypted (1 archive(s))";
        assert_eq!(rec(false, false, archive).result_label(), "ARCHIVE ONLY");
        assert_eq!(rec(true, true, archive).result_label(), "PASS");
        assert!(!rec(true, false, archive).is_archive_only());
        assert_eq!(rec(false, true, archive).result_label(), "FAIL");
        assert_eq!(rec(false, false, "Restore failed").result_label(), "FAIL");
    }

    /// Backup `step` of one database covers the LSN range `[first, last]` and ends at minute `step`.
    fn mssql_backup(
        kind: BackupKind,
        step: i64,
        (first, last): (u32, u32),
        base: Option<&str>,
    ) -> BackupManifest {
        let created = DateTime::from_timestamp(1_750_000_000 + step * 60, 0).unwrap();
        serde_json::from_value(serde_json::json!({
            "schema_version": db2worm_core::MANIFEST_SCHEMA_VERSION,
            "backup_id": db2worm_core::BackupId::new(),
            "engine": DatabaseEngine::MsSql,
            "database_name": "shop",
            "backup_kind": kind,
            "is_copy_only": false,
            "created_at_utc": created,
            "created_at_epoch": created.timestamp(),
            "archive_file_name": format!("shop_{step}.7z"),
            "archive_size_bytes": 1,
            "archive_sha256": "a".repeat(64),
            "original_file_name": "shop.bak",
            "original_size_bytes": 1,
            "encrypted": false,
            "header_encrypted": false,
            "compression_level": 0,
            "server_free_bytes": 0,
            "worm_level_at_upload": WormProtectionLevel::Configured,
            "mssql_lsn": {
                "first_lsn": first.to_string(),
                "last_lsn": last.to_string(),
                "checkpoint_lsn": first.to_string(),
                "database_backup_lsn": "100",
                "backup_set_guid": format!("guid-{step}"),
                "differential_base_guid": base,
                "recovery_fork_id": "fork",
                "is_damaged": false,
                "backup_start_utc": created,
                "backup_finish_utc": created
            },
            "tool_version": "test",
            "source_id": "mssql:sql1:default:-:shop"
        }))
        .unwrap()
    }

    fn store_with(backups: &[BackupManifest]) -> CatalogStore {
        let store = CatalogStore::open_in_memory().unwrap();
        for m in backups {
            let rel_path = format!("shop/{}", m.archive_file_name);
            store.record_backup("nas", &rel_path, m).unwrap();
        }
        store
    }

    fn chain_break(store: &CatalogStore) -> Option<ChainBreak> {
        let found = store
            .mssql_chain_break("SHOP", "MSSQL:SQL1:default:-:Shop", "NAS")
            .unwrap();
        let summaries = store.database_summaries().unwrap();
        assert_eq!(summaries[0].chain_break, found);
        found
    }

    #[test]
    fn a_missing_wal_segment_is_reported_once_it_had_time_to_arrive() {
        let pg_backup = |kind: BackupKind, archived: DateTime<Utc>, pitr: serde_json::Value| {
            let mut m = mssql_backup(kind, 0, (1, 2), None);
            m.engine = DatabaseEngine::PostgreSql;
            m.source_id = Some("postgresql:pg1:5432:-:shop".to_string());
            m.mssql_lsn = None;
            m.archive_file_name = format!("{}.7z", m.backup_id);
            m.created_at_utc = archived;
            m.created_at_epoch = archived.timestamp();
            m.pg_pitr = Some(serde_json::from_value(pitr).unwrap());
            m
        };
        // Segment 2 is missing. Both segments behind it arrived within a few minutes, and
        // segment 1 is on time or arrives after them.
        let gap = Some(ChainBreak::LogGap);
        for (minutes_ago, first_after, expected) in
            [(30, 1, None), (30, 9, None), (120, 1, gap), (120, 9, gap)]
        {
            let start = Utc::now() - chrono::Duration::minutes(minutes_ago);
            let after = |minutes| start + chrono::Duration::minutes(minutes);
            let wal = |number: u32, minutes| {
                let name = format!("0000000100000000{number:08X}");
                let pitr = serde_json::json!({
                    "timeline_id": 1, "wal_segment_name": name, "wal_commits_inspected": true
                });
                pg_backup(BackupKind::Log, after(minutes), pitr)
            };
            let first = "000000010000000000000001";
            let base = serde_json::json!({"timeline_id": 1, "start_wal": first, "stop_wal": first});
            let store = store_with(&[
                pg_backup(BackupKind::Full, start, base),
                wal(1, first_after),
                wal(3, 2),
                wal(4, 3),
            ]);
            let summary = &store.database_summaries().unwrap()[0];
            assert_eq!(
                summary.chain_break, expected,
                "{minutes_ago}, {first_after}"
            );
        }
    }

    #[test]
    fn a_missing_log_is_a_chain_break_until_a_diff_or_full_closes_it() {
        use BackupKind::{Diff, Full, Log};
        let full = mssql_backup(Full, 0, (100, 110), None);
        let log = mssql_backup(Log, 1, (90, 200), None);
        assert_eq!(chain_break(&store_with(&[full.clone(), log.clone()])), None);

        // The LOG (200, 300) never reached the catalog.
        let after_gap = mssql_backup(Log, 3, (300, 400), None);
        let store = store_with(&[full, log, after_gap]);
        assert_eq!(chain_break(&store), Some(ChainBreak::LogGap));
        let later = mssql_backup(Log, 4, (400, 500), None);
        store.record_backup("nas", "shop/4", &later).unwrap();
        assert_eq!(chain_break(&store), Some(ChainBreak::LogGap));

        let diff = mssql_backup(Diff, 5, (450, 510), Some("guid-0"));
        store.record_backup("nas", "shop/5", &diff).unwrap();
        assert_eq!(chain_break(&store), None);
        let next_log = mssql_backup(Log, 6, (500, 600), None);
        store.record_backup("nas", "shop/6", &next_log).unwrap();
        assert_eq!(chain_break(&store), None);
    }

    #[test]
    fn a_full_closes_a_log_gap_and_a_copy_only_log_is_no_gap() {
        use BackupKind::{Full, Log};
        let mut copy_only = mssql_backup(Log, 2, (200, 250), None);
        copy_only.is_copy_only = true;
        let store = store_with(&[
            mssql_backup(Full, 0, (100, 110), None),
            mssql_backup(Log, 1, (90, 200), None),
            copy_only,
        ]);
        assert_eq!(chain_break(&store), None);
        // A quiet database logs nothing between two backups.
        for (step, range) in [(3, (200, 300)), (4, (300, 300))] {
            let log = mssql_backup(Log, step, range, None);
            store
                .record_backup("nas", &format!("shop/{step}"), &log)
                .unwrap();
            assert_eq!(chain_break(&store), None);
        }
        let after_gap = mssql_backup(Log, 5, (400, 500), None);
        store.record_backup("nas", "shop/5", &after_gap).unwrap();
        assert_eq!(chain_break(&store), Some(ChainBreak::LogGap));
        let full = mssql_backup(Full, 6, (510, 520), None);
        store.record_backup("nas", "shop/6", &full).unwrap();
        assert_eq!(chain_break(&store), None);
    }

    #[test]
    fn a_diff_on_an_unknown_full_is_a_chain_break_until_the_next_full() {
        use BackupKind::{Diff, Full};
        let store = store_with(&[
            mssql_backup(Full, 0, (100, 110), None),
            mssql_backup(Diff, 1, (300, 310), Some("guid-of-another-program")),
        ]);
        assert_eq!(chain_break(&store), Some(ChainBreak::DiffWithoutBase));
        let full = mssql_backup(Full, 2, (400, 410), None);
        store.record_backup("nas", "shop/2", &full).unwrap();
        assert_eq!(chain_break(&store), None);
    }

    #[test]
    fn a_diff_is_the_log_anchor_only_with_its_full() {
        use BackupKind::{Diff, Full, Log};
        let anchor = |backups: &[BackupManifest]| {
            store_with(backups)
                .latest_published_mssql_anchor_guid("shop", None, Log)
                .unwrap()
        };
        let full = mssql_backup(Full, 0, (100, 110), None);
        let log = mssql_backup(Log, 1, (90, 200), None);
        let good = mssql_backup(Diff, 2, (300, 310), Some("GUID-0"));
        let orphan = mssql_backup(Diff, 3, (400, 410), Some("unknown"));
        let all = [full.clone(), log.clone(), good, orphan.clone()];
        assert_eq!(anchor(&all).as_deref(), Some("guid-2"));
        assert_eq!(anchor(&[full, log, orphan]).as_deref(), Some("guid-1"));
        // An orphan DIFF does not make an older DIFF count more than the LOG after it.
        let chain = [
            mssql_backup(Full, 0, (100, 110), None),
            mssql_backup(Diff, 1, (200, 210), Some("guid-0")),
            mssql_backup(Log, 2, (90, 300), None),
            mssql_backup(Diff, 3, (400, 410), Some("unknown")),
        ];
        assert_eq!(anchor(&chain).as_deref(), Some("guid-2"));
    }

    #[test]
    fn a_damaged_catalog_is_moved_aside_but_other_errors_are_not_hidden() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.db");
        std::fs::write(&path, b"this is no database".repeat(100)).unwrap();
        std::fs::write(dir.path().join("catalog.db-wal"), b"old journal").unwrap();
        let (store, moved) = CatalogStore::open_or_replace_damaged(&path).unwrap();
        assert!(store.database_summaries().unwrap().is_empty());
        let moved = moved.unwrap();
        assert!(std::fs::read(&moved).unwrap().starts_with(b"this is no"));
        store
            .record_backup("nas", "a", &mssql_backup(BackupKind::Full, 0, (1, 2), None))
            .unwrap();
        drop(store);
        let (store, moved) = CatalogStore::open_or_replace_damaged(&path).unwrap();
        assert_eq!(moved, None);
        assert_eq!(store.database_summaries().unwrap().len(), 1);

        // A folder in place of the file is no damaged database.
        let folder = dir.path().join("folder.db");
        std::fs::create_dir(&folder).unwrap();
        assert!(CatalogStore::open_or_replace_damaged(&folder).is_err());
        assert!(folder.is_dir());
    }

    #[test]
    fn a_damaged_page_inside_the_catalog_is_recognized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("catalog.db");
        drop(CatalogStore::open(&path).unwrap());
        // Keep the header, destroy the schema on the first page.
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[100..4000].fill(0xEE);
        std::fs::write(&path, bytes).unwrap();
        assert!(
            CatalogStore::open_or_replace_damaged(&path)
                .unwrap()
                .1
                .is_some()
        );
    }

    #[test]
    fn a_summary_without_the_chain_field_still_loads() {
        let store = store_with(&[mssql_backup(BackupKind::Full, 0, (1, 2), None)]);
        let summary = store.database_summaries().unwrap().remove(0);
        let json = serde_json::to_string(&summary).unwrap();
        assert!(!json.contains("chain_break"));
        assert_eq!(
            serde_json::from_str::<DatabaseSummary>(&json).unwrap(),
            summary
        );
    }
}
