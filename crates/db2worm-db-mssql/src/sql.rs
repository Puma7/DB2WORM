use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use db2worm_core::{BackupKind, MsSqlLogicalFile, sanitize_identifier};
use serde::{Deserialize, Serialize};

use crate::error::MsSqlError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseInfo {
    pub name: String,
    pub recovery_model: String,
    pub state: String,
    pub data_size_bytes: u64,
    /// True if DB is in `FULL` or `BULK_LOGGED` recovery model without a regular FULL base (`last_log_backup_lsn IS NULL`).
    pub is_pseudo_simple: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlServiceInfo {
    pub service_name: String,
    pub service_account: String,
    pub status: String,
    pub startup_type: String,
}

impl SqlServiceInfo {
    /// Returns a non-sensitive static classification of the SQL Server service account so logs
    /// and diagnostics never emit raw identity names (satisfies CodeQL `rust/cleartext-logging`).
    #[must_use]
    pub fn account_class(&self) -> &'static str {
        let lower = self.service_account.trim().to_ascii_lowercase();
        if lower.starts_with(r"nt service\") {
            "NT Service (virtual account)"
        } else if lower.contains("localsystem") || lower == "system" {
            "LocalSystem"
        } else if lower.contains("networkservice") || lower.contains("network service") {
            "NetworkService"
        } else if lower.contains("localservice") || lower.contains("local service") {
            "LocalService"
        } else if lower.is_empty() {
            "unspecified"
        } else {
            "custom domain/local account"
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignBackupRecord {
    pub database_name: String,
    pub backup_type: String,
    pub device_path: String,
    pub finish_date: String,
    pub is_copy_only: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlCompressionArg {
    DoNotCompress,
    Compress,
    ServerDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsSqlBackupOptions {
    pub copy_only: bool,
    pub compression: SqlCompressionArg,
    pub checksum: bool,
    pub verify_after_backup: bool,
}

impl Default for MsSqlBackupOptions {
    fn default() -> Self {
        Self {
            copy_only: false,
            compression: SqlCompressionArg::DoNotCompress,
            checksum: true,
            // Off by default so pure backup logins need ONLY `db_backupoperator` + read-only `msdb`
            // metadata (no `CREATE DATABASE` in `master`). `BACKUP ... WITH CHECKSUM` + 7-Zip test
            // + SHA-256 + dedicated Hotspare `DBCC CHECKDB` verify recoverability without extra grants.
            verify_after_backup: false,
        }
    }
}

/// Permissions probed on MS SQL Server to determine whether least-privilege `msdb` metadata reading
/// and/or optional `RESTORE VERIFYONLY` (`CREATE DATABASE`) are available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MsSqlMetadataPermissions {
    pub can_read_backupset: bool,
    pub can_read_mediafamily: bool,
    pub can_read_backupfile: bool,
    pub can_create_db: bool,
}

impl MsSqlMetadataPermissions {
    /// Returns `true` when the login can read LSN headers and logical filelists via read-only
    /// `SELECT` on `msdb` without requiring `CREATE DATABASE` in `master`.
    #[must_use]
    pub const fn can_read_msdb_metadata(&self) -> bool {
        self.can_read_backupset && self.can_read_mediafamily && self.can_read_backupfile
    }
}

/// Queries read-only `msdb` metadata permissions and `CREATE DATABASE` / `CREATE ANY DATABASE`
/// status in a single round-trip without requiring `VIEW SERVER STATE`.
pub const MSDB_METADATA_PERMS_QUERY: &str = "SELECT \
    CAST(ISNULL(HAS_PERMS_BY_NAME(N'msdb.dbo.backupset', 'OBJECT', 'SELECT'), 0) AS int) AS can_read_backupset, \
    CAST(ISNULL(HAS_PERMS_BY_NAME(N'msdb.dbo.backupmediafamily', 'OBJECT', 'SELECT'), 0) AS int) AS can_read_mediafamily, \
    CAST(ISNULL(HAS_PERMS_BY_NAME(N'msdb.dbo.backupfile', 'OBJECT', 'SELECT'), 0) AS int) AS can_read_backupfile, \
    CAST(CASE \
        WHEN ISNULL(HAS_PERMS_BY_NAME(N'master', 'DATABASE', 'CREATE DATABASE'), 0) = 1 \
          OR ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, 'CREATE ANY DATABASE'), 0) = 1 \
        THEN 1 ELSE 0 \
    END AS int) AS can_create_db;";

/// Reads the backup header for a just-completed backup from `msdb.dbo.backupset` joined to
/// `msdb.dbo.backupmediafamily` (requires only read-only `SELECT`, zero `CREATE DATABASE`).
pub const MSDB_BACKUP_HEADER_QUERY: &str = "SELECT TOP (1) \
    CAST(bs.backup_set_id AS int) AS backup_set_id, \
    CAST(bs.database_name AS nvarchar(128)) AS database_name, \
    CAST(bs.type AS nvarchar(4)) AS backup_type, \
    bs.is_copy_only, \
    bs.is_damaged, \
    bs.first_lsn, \
    bs.last_lsn, \
    bs.checkpoint_lsn, \
    bs.database_backup_lsn, \
    bs.backup_set_uuid, \
    bs.differential_base_guid, \
    bs.last_recovery_fork_guid AS recovery_fork_id, \
    bs.backup_start_date, \
    bs.backup_finish_date, \
    bs.has_backup_checksums \
FROM msdb.dbo.backupset AS bs WITH (NOLOCK) \
INNER JOIN msdb.dbo.backupmediafamily AS bmf WITH (NOLOCK) \
    ON bmf.media_set_id = bs.media_set_id \
WHERE bs.database_name = @P1 \
  AND bmf.physical_device_name = @P2 \
ORDER BY bs.backup_set_id DESC;";

/// Reads logical/physical file metadata for a backup set from `msdb.dbo.backupfile`
/// (requires only read-only `SELECT`, zero `CREATE DATABASE`).
pub const MSDB_BACKUP_FILELIST_QUERY: &str = "SELECT \
    CAST(bf.logical_name AS nvarchar(128)) AS logical_name, \
    CAST(bf.physical_name AS nvarchar(260)) AS physical_name, \
    CAST(bf.file_type AS nvarchar(4)) AS file_type, \
    bf.file_size \
FROM msdb.dbo.backupfile AS bf WITH (NOLOCK) \
WHERE bf.backup_set_id = @P1 \
ORDER BY bf.file_number ASC;";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsSqlVolumeInfo {
    pub volume_mount_point: String,
    pub available_bytes: u64,
    pub total_bytes: u64,
    /// `true` on Linux SQL Server where `sys.dm_os_volume_stats.volume_mount_point` is `NULL`
    /// and `volume_mount_point` was derived from `sys.master_files.physical_name`'s parent dir.
    #[serde(default)]
    pub is_linux_path_fallback: bool,
}

/// Existing allocated physical file of a target SQL Server database from `sys.master_files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsSqlDbFileAllocation {
    pub physical_name: String,
    pub size_bytes: u64,
}

/// Parameterized read-only query returning existing physical file paths and allocated byte sizes
/// (`size * 8192`) for a database in any state (`ONLINE`, `RESTORING`, `STANDBY`, etc.).
pub const DB_FILE_ALLOCATIONS_QUERY: &str = "SELECT \
    CAST(physical_name AS nvarchar(4000)) AS physical_name, \
    CAST(size AS bigint) * 8192 AS size_bytes \
    FROM sys.master_files \
    WHERE database_id = DB_ID(@P1);";

/// Derives a parent directory path from a Linux SQL Server `sys.master_files.physical_name`
/// (e.g. `"/var/opt/mssql/data/master.mdf"` -> `"/var/opt/mssql/data"`) when
/// `sys.dm_os_volume_stats.volume_mount_point` is `NULL`.
#[must_use]
pub fn derive_linux_volume_dir(physical_name: &str) -> String {
    let trimmed = physical_name.trim().replace('\\', "/");
    match trimmed.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((dir, _)) if !dir.is_empty() => dir.to_string(),
        _ => trimmed,
    }
}

/// Extended property stamped on temporary DB2WORM restore-test databases so DB2WORM can prove
/// ownership and refuses to ever drop a foreign `<db>_RestoreTest` database.
pub const RESTORE_TEST_EXTENDED_PROPERTY_NAME: &str = "DB2WORM_MANAGED_RESTORE_TEST";

/// Queries SQL Server volume free space via `sys.dm_os_volume_stats` across all attached database
/// volumes (requires `VIEW SERVER STATE` on SQL 2019 / `VIEW SERVER PERFORMANCE STATE` on SQL 2022+).
/// Falls back to `mf.physical_name` on Linux SQL Server where `vs.volume_mount_point` is `NULL`.
pub const VOLUME_FREE_SPACE_QUERY: &str = "SELECT DISTINCT \
    COALESCE( \
        NULLIF(LTRIM(RTRIM(CAST(vs.volume_mount_point AS nvarchar(256)))), N''), \
        CAST(mf.physical_name AS nvarchar(4000)) \
    ) AS volume_mount_point, \
    CAST(vs.available_bytes AS bigint) AS available_bytes, \
    CAST(vs.total_bytes AS bigint) AS total_bytes, \
    CASE WHEN vs.volume_mount_point IS NULL \
      OR LTRIM(RTRIM(CAST(vs.volume_mount_point AS nvarchar(256)))) = N'' \
      THEN 1 ELSE 0 END AS is_linux_path_fallback \
    FROM sys.master_files AS mf \
    CROSS APPLY sys.dm_os_volume_stats(mf.database_id, mf.file_id) AS vs;";

/// State of a long statement, as SQL Server reports it while the statement runs.
#[derive(Debug, Clone, PartialEq)]
pub struct StatementProgress {
    /// E.g. `RESTORE DATABASE`, or the current part of a `DBCC CHECKDB` like `DBCC TABLE CHECK`.
    pub command: String,
    pub percent: f64,
    pub remaining_ms: Option<u64>,
}

pub(crate) const STATEMENT_PROGRESS_QUERY: &str = "SELECT CAST(command AS nvarchar(64)) AS command, \
    percent_complete, estimated_completion_time \
    FROM sys.dm_exec_requests WHERE session_id = @P1;";

/// Statement for an administrator that gives `login` all rights of a standby or restore login.
///
/// The role `dbcreator` is enough for `RESTORE`, but not for `DBCC CHECKDB` afterwards: a restored
/// database only knows the users of the source server (SQL error 916).
#[must_use]
pub fn grant_restore_role_sql(login: &str) -> String {
    // A line break could start a command of `sqlcmd` in the text that an administrator pastes.
    let login: String = login.chars().filter(|c| !c.is_control()).collect();
    format!(
        "ALTER SERVER ROLE [sysadmin] ADD MEMBER [{}];",
        login.replace(']', "]]")
    )
}

/// Adds the fix to a `DBCC CHECKDB` error caused by missing rights (SQL errors 916 and 7983).
#[must_use]
pub fn explain_checkdb_error(error: &str, login: &str) -> String {
    if !error.contains("code: 916,") && !error.contains("code: 7983,") {
        return error.to_string();
    }
    format!(
        "The backup was restored, but the SQL Server login '{login}' may not check it. Next step: run as administrator on this SQL Server: {} [raw: {error}]",
        grant_restore_role_sql(login)
    )
}

/// Script for an administrator that creates the login of a standby server. It can run again: an
/// existing login gets the new password and the missing rights. Without a password the script
/// carries a placeholder that the administrator replaces.
///
/// Only names that start with `db2worm` are allowed, so no other application loses its password.
pub fn standby_login_script(login: &str, password: Option<&str>) -> Result<String, MsSqlError> {
    let plain = login
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !plain || login.len() > 128 || !login.to_ascii_lowercase().starts_with("db2worm") {
        return Err(MsSqlError::InvalidInput(login.to_string()));
    }
    if password.is_some_and(|p| p.is_empty() || p.chars().any(char::is_control)) {
        return Err(MsSqlError::InvalidInput(
            "the password is empty or contains control characters such as a line break".to_string(),
        ));
    }
    let script = include_str!("standby_login.sql").replace("{login}", login);
    Ok(match password {
        Some(password) => script.replace("{password}", &password.replace('\'', "''")),
        None => script.replace("{password}", "CHANGE_ME_STRONG_PASSWORD"),
    })
}

/// Whether the login can open and check every restored database.
pub const FULL_CONTROL_QUERY: &str = "SELECT CAST(ISNULL(HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER'), 0) AS int) AS full_control;";

/// Free space of the local Windows drives, also of those without a database file, which
/// [`VOLUME_FREE_SPACE_QUERY`] cannot see.
pub const FIXED_DRIVES_QUERY: &str = "SELECT \
    CAST(fixed_drive_path AS nvarchar(256)) AS volume_mount_point, \
    CAST(free_space_in_bytes AS bigint) AS available_bytes \
    FROM sys.dm_os_enumerate_fixed_drives;";

/// Safe column alias for `server_utc_offset_minutes()` (never use reserved T-SQL keyword `off`).
pub const SERVER_UTC_OFFSET_COLUMN: &str = "utc_offset_minutes";

/// Queries SQL Server's exact local UTC offset in minutes via `DATEPART(TZOFFSET, SYSDATETIMEOFFSET())`.
pub const SERVER_UTC_OFFSET_QUERY: &str =
    "SELECT CAST(DATEPART(TZOFFSET, SYSDATETIMEOFFSET()) AS int) AS utc_offset_minutes;";

/// Decodes Microsoft's documented `RESTORE HEADERONLY` `BackupType` (`smallint` / `i16`) safely (#5).
pub fn decode_backup_type_code(raw: i16, file_path: &str) -> Result<BackupKind, MsSqlError> {
    match raw {
        1 => Ok(BackupKind::Full),
        2 => Ok(BackupKind::Log),
        5 => Ok(BackupKind::Diff),
        other => Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: unsupported BackupType={other}"
        ))),
    }
}

/// Decodes Microsoft's documented `msdb.dbo.backupset.type` (`D` = FULL, `I` = DIFF, `L` = LOG).
pub fn decode_msdb_backup_type_char(raw: &str, file_path: &str) -> Result<BackupKind, MsSqlError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "D" => Ok(BackupKind::Full),
        "I" => Ok(BackupKind::Diff),
        "L" => Ok(BackupKind::Log),
        other => Err(MsSqlError::MissingBackupHeader(format!(
            "{file_path}: unsupported msdb backupset.type='{other}'"
        ))),
    }
}

/// Translates common raw SQL Server TDS permission / staging-ACL errors into concise,
/// actionable operator messages with concrete Windows or Linux fix commands.
#[must_use]
pub fn format_mssql_actionable_error(
    raw_error: &str,
    database_name: &str,
    staging_root: &str,
    detected_service_account: Option<&str>,
    is_windows_target: bool,
) -> Option<String> {
    let lower = raw_error.to_ascii_lowercase();

    // 1. OS Error 5 (Windows Access Denied / Zugriff verweigert) or OS Error 13 (Linux EACCES)
    //    on BACKUP device open (SQL Server error 3201).
    let is_device_open_err =
        lower.contains("cannot open backup device") || lower.contains("code: 3201");
    let is_access_denied = lower.contains("error 5(")
        || lower.contains("error 5 ")
        || lower.contains("access is denied")
        || lower.contains("zugriff verweigert")
        || lower.contains("error 13(")
        || lower.contains("permission denied");
    if is_device_open_err && is_access_denied {
        let fix_hint = if is_windows_target {
            let acct = detected_service_account
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(r"NT SERVICE\MSSQLSERVER");
            format!(
                "Grant Modify rights ONLY on the staging folder (keep the parent data/vault folder restricted): PowerShell: icacls '{staging_root}' /grant '{acct}:(OI)(CI)M'"
            )
        } else {
            let acct = detected_service_account
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("mssql");
            format!(
                "Grant traverse (+x) on parent and shared rwx + default ACL on staging ONLY (keep vault files 0600): sudo setfacl -m u:db2worm:rwx,u:{acct}:rwx,m::rwx -d -m u:db2worm:rwx,u:{acct}:rwx,m::rwx '{staging_root}'"
            )
        };
        return Some(format!(
            "SQL Server service account cannot write backup file for '{database_name}' into staging folder '{staging_root}' (OS access denied, SQL error 3201). {fix_hint} [raw: {raw_error}]"
        ));
    }

    // 2. CREATE DATABASE permission denied in master (SQL error 262) from RESTORE *ONLY.
    if lower.contains("create database permission denied") {
        return Some(format!(
            "SQL login lacks `CREATE DATABASE` in `master` required by `RESTORE VERIFYONLY`/`HEADERONLY`/`FILELISTONLY` (SQL error 262). Recommended least-privilege fix: disable `verify_after_backup` on this job (keeps `WITH CHECKSUM` + 7-Zip + SHA-256) and grant read-only `SELECT` on `msdb.dbo.backupset`, `msdb.dbo.backupmediafamily`, and `msdb.dbo.backupfile`. Alternatively, if you explicitly require `RESTORE VERIFYONLY`, run `USE [master]; GRANT CREATE DATABASE TO [<login>];` (never grant `dbcreator` or `sysadmin`). [raw: {raw_error}]"
        ));
    }

    // 3. BACKUP DATABASE / BACKUP LOG permission denied (SQL error 262 / 229).
    if lower.contains("backup database permission denied")
        || lower.contains("backup log permission denied")
    {
        return Some(format!(
            "SQL login lacks backup permission on database '{database_name}'. Grant the database role `db_backupoperator` on [{database_name}] (SSMS: User Mapping / Benutzerzuordnung; keep server role on `public`). [raw: {raw_error}]"
        ));
    }

    None
}

/// Converts a SQL Server naive local `DATETIME` into UTC using the server's UTC offset in minutes (#22).
#[must_use]
pub fn naive_server_local_to_utc(naive: NaiveDateTime, utc_offset_minutes: i32) -> DateTime<Utc> {
    let offset_secs = utc_offset_minutes.saturating_mul(60);
    if let Some(fixed) = FixedOffset::east_opt(offset_secs)
        && let Some(local_dt) = fixed.from_local_datetime(&naive).single()
    {
        return local_dt.with_timezone(&Utc);
    }
    naive.and_utc()
}

/// Converts a SQL Server backup `(BackupStartDate, BackupFinishDate)` naive local pair into UTC
/// using offsets captured before and after `BACKUP` so DST transitions cannot shift the window
/// by ±1h (#23). Handles spring-forward boundary overlap and guarantees `start_utc <= finish_utc`.
#[must_use]
pub fn convert_backup_window_to_utc(
    start_local: NaiveDateTime,
    finish_local: NaiveDateTime,
    start_offset_minutes: i32,
    finish_offset_minutes: i32,
) -> (DateTime<Utc>, DateTime<Utc>) {
    let finish_utc = naive_server_local_to_utc(finish_local, finish_offset_minutes);
    let mut start_utc = naive_server_local_to_utc(start_local, start_offset_minutes);
    // If `start_offset` was sampled just before a spring-forward jump (`+60` -> `+120`) while
    // SQL Server recorded `BackupStartDate` just after it, retry with `finish_offset`.
    if start_utc > finish_utc && start_offset_minutes < finish_offset_minutes {
        start_utc = naive_server_local_to_utc(start_local, finish_offset_minutes);
    }
    if start_utc > finish_utc {
        start_utc = finish_utc;
    }
    (start_utc, finish_utc)
}

/// Escapes `%`, `_`, `[`, and `!` and appends the directory separator so a staging root prefix
/// cannot falsely match sibling directories like `C:\staging_other` (`LIKE ... ESCAPE '!'`, #35, #103).
#[must_use]
pub fn build_sql_like_prefix_pattern(own_staging_root: &str) -> String {
    let sep = if own_staging_root.contains('/') && !own_staging_root.contains('\\') {
        '/'
    } else {
        '\\'
    };
    let trimmed = own_staging_root.trim_end_matches(['\\', '/']);
    let mut escaped = String::with_capacity(trimmed.len() + 5);
    for ch in trimmed.chars() {
        if matches!(ch, '!' | '%' | '_' | '[') {
            escaped.push('!');
        }
        escaped.push(ch);
    }
    if !trimmed.is_empty() || own_staging_root.starts_with('/') {
        escaped.push(sep);
    }
    escaped.push('%');
    escaped
}

/// Quotes a SQL Server identifier safely with brackets (`[foo]]bar]`).
/// Rejects empty strings and all ASCII control characters (`\r`, `\n`, `\0`, ...) to prevent `sqlcmd` `!!` injection (#48).
pub fn quote_ident(name: &str) -> Result<String, MsSqlError> {
    if name.trim().is_empty() || name.chars().any(char::is_control) {
        return Err(MsSqlError::InvalidInput(name.to_string()));
    }
    Ok(format!("[{}]", name.replace(']', "]]")))
}

/// Quotes a Unicode SQL Server string literal safely (`N'...'`).
/// Rejects empty strings and all ASCII control characters (`\r`, `\n`, `\0`, ...) to prevent `sqlcmd` `!!` injection (#48).
pub fn quote_literal(value: &str) -> Result<String, MsSqlError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(MsSqlError::InvalidInput(value.to_string()));
    }
    Ok(format!("N'{}'", value.replace('\'', "''")))
}

/// Live state of a target database on a standby/verification SQL Server instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetDbState {
    NotFound,
    Online,
    Restoring,
    Standby,
    Other(String),
}

impl TargetDbState {
    #[must_use]
    pub fn from_sys_databases(state_desc: &str, is_in_standby: bool) -> Self {
        let upper = state_desc.trim().to_ascii_uppercase();
        if upper == "ONLINE" && is_in_standby {
            return Self::Standby;
        }
        match upper.as_str() {
            "ONLINE" => Self::Online,
            "RESTORING" => Self::Restoring,
            other => Self::Other(other.to_string()),
        }
    }

    /// Returns `true` when incremental `RESTORE DIFF` / `RESTORE LOG` can be applied on top.
    #[must_use]
    pub const fn accepts_incremental_restore(&self) -> bool {
        matches!(self, Self::Restoring | Self::Standby)
    }
}

/// Recovery clause for a single live `RESTORE DATABASE` / `RESTORE LOG` step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsSqlStepRecovery {
    NoRecovery,
    Recovery,
    Standby { undo_file_path: String },
}

/// One diagnostic row returned by `DBCC CHECKDB (...) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDbIssue {
    pub error: i32,
    pub level: i32,
    pub state: i32,
    pub message: String,
    pub repair_level: Option<String>,
}

/// Structured outcome of a live `DBCC CHECKDB` run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckDbReport {
    pub database_name: String,
    pub passed: bool,
    pub issues: Vec<CheckDbIssue>,
    pub summary: String,
}

/// Returns true when a `DBCC CHECKDB ... WITH TABLERESULTS` row represents real physical or
/// logical corruption (shared single source of truth between streaming collection and evaluation, #36).
#[must_use]
pub fn is_checkdb_corruption_row(level: i32, repair_level: Option<&str>) -> bool {
    level >= 11 || repair_level.is_some_and(|rep| !rep.trim().is_empty())
}

/// Evaluates structured `DBCC CHECKDB ... WITH TABLERESULTS` rows.
/// Only rows with `level >= 11` or a non-empty `repair_level` indicate corruption; informational
/// Level <= 10 messages (even with a non-zero SQL message number like 8989) do not cause false alarms (#122).
#[must_use]
pub fn evaluate_checkdb_rows(database_name: &str, rows: Vec<CheckDbIssue>) -> CheckDbReport {
    let errors: Vec<CheckDbIssue> = rows
        .into_iter()
        .filter(|r| is_checkdb_corruption_row(r.level, r.repair_level.as_deref()))
        .collect();
    if errors.is_empty() {
        CheckDbReport {
            database_name: database_name.to_string(),
            passed: true,
            issues: Vec::new(),
            summary: format!(
                "DBCC CHECKDB ({database_name}) passed with 0 physical/logical corruption errors"
            ),
        }
    } else {
        let preview = errors
            .iter()
            .take(3)
            .map(|e| match e.repair_level.as_deref() {
                Some(rep) if !rep.is_empty() => {
                    format!("Err {} (L{}): {} [{}]", e.error, e.level, e.message, rep)
                }
                _ => format!("Err {} (L{}): {}", e.error, e.level, e.message),
            })
            .collect::<Vec<_>>()
            .join(" | ");
        CheckDbReport {
            database_name: database_name.to_string(),
            passed: false,
            summary: format!(
                "DBCC CHECKDB ({database_name}) detected {} corruption error(s): {preview}",
                errors.len()
            ),
            issues: errors,
        }
    }
}

/// Computes a collision-free filesystem stem for `target_db` when generating `WITH MOVE` paths (#122).
/// Preserves clean readable names when `target_db` is already safe ASCII, and appends an 8-hex FNV-1a
/// suffix whenever sanitization altered characters (e.g. `Sales.EU` vs `Sales EU`).
#[must_use]
pub fn build_relocate_file_stem(target_db: &str) -> String {
    let safe_db = sanitize_identifier(target_db);
    if safe_db == target_db {
        safe_db
    } else {
        let mut h: u32 = 0x811c_9dc5;
        for b in target_db.as_bytes() {
            h ^= u32::from(*b);
            h = h.wrapping_mul(0x0100_0193);
        }
        format!("{safe_db}_{h:08x}")
    }
}

/// Builds a `WITH MOVE` destination path for a single logical file entry, handling Data (`D`),
/// Log (`L`), FILESTREAM / In-Memory OLTP (`S`), and Full-Text (`F`) containers cleanly (#122).
#[must_use]
pub fn build_relocate_dest_path(
    target_db: &str,
    idx: usize,
    lf: &MsSqlLogicalFile,
    data_dir: &str,
    log_dir: &str,
    saw_primary_data: &mut bool,
) -> String {
    let is_log = lf.file_type.eq_ignore_ascii_case("L");
    let is_container_dir =
        lf.file_type.eq_ignore_ascii_case("S") || lf.file_type.eq_ignore_ascii_case("F");
    let dir = if is_log { log_dir } else { data_dir };
    let sep = if dir.contains('/') && !dir.contains('\\') {
        '/'
    } else {
        '\\'
    };
    let clean_dir = dir.trim_end_matches(['\\', '/']);
    let stem = build_relocate_file_stem(target_db);
    if is_container_dir {
        format!("{clean_dir}{sep}{stem}_{idx}_fs")
    } else if is_log {
        format!("{clean_dir}{sep}{stem}_{idx}.ldf")
    } else if !*saw_primary_data {
        *saw_primary_data = true;
        format!("{clean_dir}{sep}{stem}_{idx}.mdf")
    } else {
        format!("{clean_dir}{sep}{stem}_{idx}.ndf")
    }
}

/// Builds a single safe T-SQL `RESTORE DATABASE` / `RESTORE LOG` statement for live execution
/// against SQL Server 2019 / 2022 / 2025 with `USE [master];`, optional `CHECKSUM`, optional
/// `WITH MOVE` relocation (including FILESTREAM/In-Memory OLTP containers and DIFF/LOG new files),
/// and exact `NORECOVERY` / `STANDBY` / `RECOVERY` clause (#113, #122).
#[allow(clippy::too_many_arguments)]
pub fn build_mssql_restore_step_sql(
    target_db: &str,
    backup_kind: BackupKind,
    disk_path: &str,
    recovery: &MsSqlStepRecovery,
    allow_replace: bool,
    logical_files: &[MsSqlLogicalFile],
    relocate_data_dir: Option<&str>,
    relocate_log_dir: Option<&str>,
) -> Result<String, MsSqlError> {
    build_mssql_restore_step_sql_with_checksum(
        target_db,
        backup_kind,
        disk_path,
        recovery,
        allow_replace,
        true,
        logical_files,
        relocate_data_dir,
        relocate_log_dir,
    )
}

/// Same as `build_mssql_restore_step_sql`, allowing callers to omit `CHECKSUM` when restoring
/// a backup taken with `checksum = false` (`HasBackupChecksums = 0`, preventing SQL Server Msg 3187, #122).
///
/// NOTE: `logical_files` MUST only be passed for the initial `BackupKind::Full` step (index `0`,
/// primary `.mdf`). Passing newly added `DIFF`/`LOG` files here resets the index counter to `0`
/// and would collide with Step 0's `.mdf` — append those with global indices via `build_relocate_dest_path` (#70).
#[allow(clippy::too_many_arguments)]
pub fn build_mssql_restore_step_sql_with_checksum(
    target_db: &str,
    backup_kind: BackupKind,
    disk_path: &str,
    recovery: &MsSqlStepRecovery,
    allow_replace: bool,
    with_checksum: bool,
    logical_files: &[MsSqlLogicalFile],
    relocate_data_dir: Option<&str>,
    relocate_log_dir: Option<&str>,
) -> Result<String, MsSqlError> {
    let q_db = quote_ident(target_db)?;
    let q_disk = quote_literal(disk_path)?;
    let rec_clause = match recovery {
        MsSqlStepRecovery::NoRecovery => "NORECOVERY".to_string(),
        MsSqlStepRecovery::Recovery => "RECOVERY".to_string(),
        MsSqlStepRecovery::Standby { undo_file_path } => {
            format!("STANDBY = {}", quote_literal(undo_file_path)?)
        }
    };

    let mut clauses = vec![rec_clause];
    if with_checksum {
        clauses.push("CHECKSUM".to_string());
    }
    if backup_kind == BackupKind::Full && allow_replace {
        clauses.push("REPLACE".to_string());
    }
    if !logical_files.is_empty()
        && let Some(data_dir) = relocate_data_dir.map(str::trim).filter(|s| !s.is_empty())
    {
        let log_dir = relocate_log_dir
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(data_dir);
        let mut saw_primary_data = false;
        for (idx, lf) in logical_files.iter().enumerate() {
            let dest = build_relocate_dest_path(
                target_db,
                idx,
                lf,
                data_dir,
                log_dir,
                &mut saw_primary_data,
            );
            clauses.push(format!(
                "MOVE {} TO {}",
                quote_literal(&lf.logical_name)?,
                quote_literal(&dest)?
            ));
        }
    }

    let verb = match backup_kind {
        BackupKind::Full | BackupKind::Diff => "RESTORE DATABASE",
        BackupKind::Log => "RESTORE LOG",
    };
    Ok(format!(
        "USE [master]; {verb} {q_db} FROM DISK = {q_disk} WITH {};",
        clauses.join(", ")
    ))
}

/// Builds `DBCC CHECKDB ([db]) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS;`.
pub fn build_mssql_checkdb_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    Ok(format!(
        "DBCC CHECKDB ({q_db}) WITH NO_INFOMSGS, ALL_ERRORMSGS, DATA_PURITY, TABLERESULTS;"
    ))
}

/// Builds a safe idempotent drop statement for isolated verification databases (`*_DB2WORM_Check`).
/// Executes from `[master]` and guards `SET SINGLE_USER` behind `Status = 'ONLINE'` so databases
/// stuck in `RESTORING` after an aborted mid-chain restore are still dropped cleanly (#113).
pub fn build_mssql_drop_db_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    let q_lit = quote_literal(database_name)?;
    Ok(format!(
        "USE [master]; IF DB_ID({q_lit}) IS NOT NULL BEGIN \
         IF DATABASEPROPERTYEX({q_lit}, 'Status') = 'ONLINE' \
         ALTER DATABASE {q_db} SET SINGLE_USER WITH ROLLBACK IMMEDIATE; \
         DROP DATABASE {q_db}; END;"
    ))
}

/// Builds the `msdb.dbo.backupset` query detecting competing non-copy-only foreign backups (#35, #66).
///
/// Always uses `LEFT JOIN` + `ISNULL(m.physical_device_name, N'')` so third-party VDI/snapshot
/// backups with `NULL` `physical_device_name` are never missed under SQL three-valued logic.
/// When `chain_kind` is `Some(Diff | Log)`, filters strictly to chain-breaking backup types newer
/// than DB2WORM's own most recent non-copy-only anchor so a single foreign backup cannot trigger
/// 24-hour DIFF outages or repeated FULL storms after a healing FULL.
#[must_use]
pub fn build_foreign_backups_query(chain_kind: Option<BackupKind>) -> &'static str {
    // Only backups after our own last anchor can break the chain, however old they are. Without an
    // anchor in msdb the time limit keeps ancient history out.
    macro_rules! chain_query {
        ($breaking:literal, $anchors:literal, $concurrent:literal) => {
            concat!(
                "DECLARE @anchor int = ( \
                   SELECT MAX(b2.backup_set_id) \
                   FROM msdb.dbo.backupset AS b2 WITH (NOLOCK) \
                   WHERE b2.database_name = @P3 AND b2.is_copy_only = 0 AND b2.type IN (",
                $anchors,
                ") \
                     AND @P4 <> N'' \
                     AND b2.backup_set_uuid = TRY_CAST(@P4 AS uniqueidentifier)); \
                 DECLARE @anchor_start datetime, @anchor_lsn numeric(25, 0); \
                 SELECT @anchor_start = b3.backup_start_date, @anchor_lsn = b3.last_lsn \
                   FROM msdb.dbo.backupset AS b3 WITH (NOLOCK) WHERE b3.backup_set_id = @anchor; \
                 SELECT TOP (50) b.database_name, b.type, m.physical_device_name, \
                 CONVERT(nvarchar(30), b.backup_finish_date, 126) AS finish_iso, \
                 CAST(b.is_copy_only AS bit) AS is_copy_only \
                 FROM msdb.dbo.backupset AS b WITH (NOLOCK) \
                 LEFT JOIN msdb.dbo.backupmediafamily AS m WITH (NOLOCK) ON m.media_set_id = b.media_set_id \
                 WHERE (b.backup_set_id > @anchor ",
                $concurrent,
                " \
                        OR (@anchor IS NULL AND b.backup_finish_date > DATEADD(HOUR, -@P1, GETDATE()))) \
                   AND b.is_copy_only = 0 \
                   AND b.type = ",
                $breaking,
                " \
                   AND b.database_name = @P3 \
                   AND ISNULL(m.physical_device_name, N'') NOT LIKE @P2 ESCAPE N'!' \
                 ORDER BY b.backup_finish_date DESC;"
            )
        };
    }
    match chain_kind {
        None | Some(BackupKind::Full) => {
            "SELECT TOP (50) b.database_name, b.type, m.physical_device_name, \
             CONVERT(nvarchar(30), b.backup_finish_date, 126) AS finish_iso, \
             CAST(b.is_copy_only AS bit) AS is_copy_only \
             FROM msdb.dbo.backupset AS b WITH (NOLOCK) \
             LEFT JOIN msdb.dbo.backupmediafamily AS m WITH (NOLOCK) ON m.media_set_id = b.media_set_id \
             WHERE b.backup_finish_date > DATEADD(HOUR, -@P1, GETDATE()) \
               AND b.is_copy_only = 0 \
               AND (@P3 = N'' OR b.database_name = @P3) \
               AND ISNULL(m.physical_device_name, N'') NOT LIKE @P2 ESCAPE N'!' \
             ORDER BY b.backup_finish_date DESC;"
        }
        Some(BackupKind::Diff) => chain_query!("'D'", "'D'", ""),
        // A DIFF after the gap continues the chain as well.
        // Rows are written when a backup ends: a foreign LOG that ran during our own FULL has the
        // lower number, but reaches further. The start keeps rows of an earlier database with the
        // same name out.
        Some(BackupKind::Log) => chain_query!(
            "'L'",
            "'D', 'I', 'L'",
            "OR (b.last_lsn > @anchor_lsn AND b.backup_start_date >= @anchor_start)"
        ),
    }
}

/// Disconnects active user sessions (including cross-DB lock holders via `sys.dm_tran_locks`) on a
/// `STANDBY` / `ONLINE` target DB using per-SPID `KILL` wrapped in `TRY...CATCH` ignoring transient
/// disconnect error `Msg 6106` — NEVER flipping `SET SINGLE_USER` (#113, #71).
pub fn build_mssql_kick_sessions_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_lit = quote_literal(database_name)?;
    Ok(format!(
        "USE [master]; IF DB_ID({q_lit}) IS NOT NULL BEGIN \
         DECLARE @kill nvarchar(max) = N''; \
         SELECT @kill = @kill + N'BEGIN TRY KILL ' + CAST(s.session_id AS nvarchar(10)) + N'; END TRY BEGIN CATCH IF ERROR_NUMBER() <> 6106 THROW; END CATCH;' \
         FROM ( \
             SELECT session_id FROM sys.dm_exec_sessions \
             WHERE database_id = DB_ID({q_lit}) AND session_id <> @@SPID AND is_user_process = 1 \
             UNION \
             SELECT l.request_session_id AS session_id FROM sys.dm_tran_locks AS l \
             JOIN sys.dm_exec_sessions AS es ON es.session_id = l.request_session_id \
             WHERE l.resource_database_id = DB_ID({q_lit}) AND l.request_session_id <> @@SPID AND es.is_user_process = 1 \
         ) AS s; \
         IF LEN(@kill) > 0 EXEC sp_executesql @kill; END;"
    ))
}

/// Promotes a warm-standby (`RESTORING` or `STANDBY`) database to `ONLINE` (`WITH RECOVERY`) from
/// `[master]` and guarantees `MULTI_USER` access so applications can connect immediately (#113).
pub fn build_mssql_promote_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    let q_lit = quote_literal(database_name)?;
    Ok(format!(
        "USE [master]; RESTORE DATABASE {q_db} WITH RECOVERY; \
         IF DATABASEPROPERTYEX({q_lit}, 'UserAccess') <> 'MULTI_USER' \
         ALTER DATABASE {q_db} SET MULTI_USER WITH ROLLBACK IMMEDIATE;"
    ))
}

/// Builds a T-SQL query returning `is_managed = 1` iff `database_name` carries DB2WORM's
/// `DB2WORM_MANAGED_RESTORE_TEST = 'true'` extended property.
pub fn build_mssql_check_restore_test_marker_sql(
    database_name: &str,
) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    let q_prop = quote_literal(RESTORE_TEST_EXTENDED_PROPERTY_NAME)?;
    Ok(format!(
        "SELECT CASE WHEN EXISTS ( \
         SELECT 1 FROM {q_db}.sys.extended_properties \
         WHERE class = 0 AND name = {q_prop} AND CAST(value AS nvarchar(32)) = N'true' \
         ) THEN 1 ELSE 0 END AS is_managed;"
    ))
}

/// Builds an idempotent T-SQL statement stamping `DB2WORM_MANAGED_RESTORE_TEST = 'true'` onto a
/// DB2WORM-created temporary restore-test database.
pub fn build_mssql_mark_restore_test_sql(database_name: &str) -> Result<String, MsSqlError> {
    let q_db = quote_ident(database_name)?;
    let q_prop = quote_literal(RESTORE_TEST_EXTENDED_PROPERTY_NAME)?;
    Ok(format!(
        "IF NOT EXISTS ( \
         SELECT 1 FROM {q_db}.sys.extended_properties \
         WHERE class = 0 AND name = {q_prop} \
         ) EXEC {q_db}.sys.sp_addextendedproperty @name = {q_prop}, @value = N'true';"
    ))
}
