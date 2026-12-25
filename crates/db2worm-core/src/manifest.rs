use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::types::{
    ArchiveCodec, BackupId, BackupKind, DatabaseEngine, LzLabArchiveVariant, LzLabCodec,
    LzLabProfile, RecoveryProtectionStatus, RecoverySidecarFormat, WormProtectionLevel,
};

pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
pub const MANIFEST_SCHEMA_VERSION_V2: u32 = 2;
pub const PART_FILE_SUFFIX: &str = ".part";
pub const MANIFEST_FILE_SUFFIX: &str = ".manifest.json";

/// Reserved internal directory names under the storage subdir that never contain user DB backups (#11).
/// User databases beginning with `_` (e.g. `_ERP` or sanitized `Öl`) are NOT skipped!
pub const INTERNAL_STORAGE_DIRS: &[&str] =
    &["_worm_probes", "_probe", "_staging", "_restore_tests"];

/// Folder below the storage subdir that holds backups of files and folders:
/// `<subdir>/_files/<job>/FULL|DIFF`. Scans for databases do not look this deep.
pub const FILE_BACKUP_DIR: &str = "_files";

#[must_use]
pub fn is_internal_storage_dir(name: &str) -> bool {
    INTERNAL_STORAGE_DIRS
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
}

/// Logical/physical file entry returned by SQL Server `RESTORE FILELISTONLY` for `WITH MOVE` (#41).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsSqlLogicalFile {
    pub logical_name: String,
    pub physical_name: String,
    /// `"D"` for data files (`.mdf`/`.ndf`), `"L"` for transaction log files (`.ldf`), etc.
    pub file_type: String,
    /// Allocated file size in bytes from `RESTORE FILELISTONLY` (`Size` column), used to verify
    /// free space on SQL Server target data/log volumes before executing `RESTORE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

/// Export status for PostgreSQL cluster globals (`pg_dumpall --globals-only`, #72).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum PgGlobalsStatus {
    Included,
    IncludedNoRolePasswords,
    Missing { reason: String },
    Skipped,
}

/// Physical PostgreSQL PITR metadata (`pg_basebackup` + archived WAL segments) embedded in
/// manifests so `db2worm-restore` can reconstruct gap-free WAL chains without SQLite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgPitrMetadata {
    /// PostgreSQL timeline ID (`>= 1`).
    pub timeline_id: u32,
    /// Starting 24-hex WAL segment filename for physical `FULL` (`pg_basebackup`) manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_wal: Option<String>,
    /// Stopping 24-hex WAL segment filename for physical `FULL` (`pg_basebackup`) manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_wal: Option<String>,
    /// Exact 24-hex WAL segment filename for archived `LOG` (WAL) manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_segment_name: Option<String>,
    /// Auxiliary PostgreSQL archive file passed to `archive_command` (`<24-hex>.<8-hex>.backup`
    /// backup-history file, `<24-hex>.partial` last segment of an old timeline, or
    /// `<8-hex>.history` timeline-history file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auxiliary_file_name: Option<String>,
    /// Optional PostgreSQL WAL segment size in bytes (power of two in `1 MiB..=1 GiB`; defaults to 16 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_segsize_bytes: Option<u64>,
    /// Optional verified latest transaction commit timestamp recorded inside this WAL segment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_commit_utc: Option<DateTime<Utc>>,
    /// `true` when `pg_waldump` read this WAL segment completely. Only then does a missing
    /// `last_commit_utc` prove that the segment holds no commit.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wal_commits_inspected: bool,
    /// Aggregate uncompressed byte size across ALL members bundled in a physical `FULL`
    /// `pg_basebackup` archive (`base.tar` + `pg_wal.tar` + `backup_manifest` + `<oid>.tar`
    /// tablespaces) so restore extraction limits and disk checks budget multi-GiB tablespaces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_uncompressed_bytes: Option<u64>,
    /// PostgreSQL cluster `system_identifier`. Tells a re-initialised cluster that repeats WAL
    /// segment names apart from the original one. Absent when it could not be determined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_identifier: Option<u64>,
}

/// SQL Server LSN, recovery-fork, native boundary, timezone offset & filelist metadata embedded
/// in the manifest so a restore chain can be rebuilt from the NAS even after total server loss.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MsSqlLsnMetadata {
    pub first_lsn: String,
    pub last_lsn: String,
    pub checkpoint_lsn: String,
    pub database_backup_lsn: String,
    pub backup_set_guid: String,
    pub differential_base_guid: Option<String>,
    pub recovery_fork_id: String,
    pub is_damaged: bool,
    /// Native SQL Server `BackupStartDate` converted to UTC using server offset (#22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_start_utc: Option<DateTime<Utc>>,
    /// Native SQL Server `BackupFinishDate` converted to UTC using server offset (#22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_finish_utc: Option<DateTime<Utc>>,
    /// Source SQL Server local timezone offset in minutes from UTC (`DATEDIFF(MINUTE, GETUTCDATE(), GETDATE())`, #41).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_utc_offset_minutes: Option<i32>,
    /// Logical database files captured via `RESTORE FILELISTONLY` for safe `WITH MOVE` generation (#41).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logical_files: Vec<MsSqlLogicalFile>,
    /// Native SQL Server `RESTORE HEADERONLY` `HasBackupChecksums` flag so `RESTORE` omits `CHECKSUM`
    /// on backups taken with `checksum = false` (preventing Msg 3187, #122). `None` preserves legacy default (`true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_backup_checksums: Option<bool>,
}

/// Detached parity recovery sidecar metadata recorded in V2 manifests (`.lzf` / `.lzr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySidecarMetadata {
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub format: RecoverySidecarFormat,
    pub parity_k: u8,
    pub tool_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_sha256: Option<String>,
    #[serde(default)]
    pub status: RecoveryProtectionStatus,
}

/// Self-describing backup manifest stored next to every uploaded archive on the NAS.
/// A backup artifact is ONLY considered valid once its matching manifest exists and validates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub schema_version: u32,
    pub backup_id: BackupId,
    pub engine: DatabaseEngine,
    pub database_name: String,
    pub backup_kind: BackupKind,
    pub is_copy_only: bool,
    pub created_at_utc: DateTime<Utc>,
    pub created_at_epoch: i64,
    pub archive_file_name: String,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub original_file_name: String,
    pub original_size_bytes: u64,
    pub encrypted: bool,
    pub header_encrypted: bool,
    pub compression_level: u8,
    pub server_free_bytes: u64,
    pub worm_level_at_upload: WormProtectionLevel,
    pub mssql_lsn: Option<MsSqlLsnMetadata>,
    pub tool_version: String,
    /// Optional stable source identity (`engine:host:port:instance:db`) to disambiguate colliding DB names (#14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    /// Export outcome of PostgreSQL `pg_dumpall --globals-only` (#72).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_globals_status: Option<PgGlobalsStatus>,
    /// Explicit archive container codec (V2 manifests; omitted in V1 for bit-identical serialization).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_codec: Option<ArchiveCodec>,
    /// SHA-256 of the uncompressed original database backup file (required for V2 `LzLabV1` `unpack-verified`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_sha256: Option<String>,
    /// Optional detached parity sidecar metadata (`.lzf` / `.lzr`) recorded in V2 manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_sidecar: Option<RecoverySidecarMetadata>,
    /// Optional LZLab `.lzl` profile & codec variant (V2 manifests; absent on legacy pre-0.7.1 `.lzl` backups).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_variant: Option<LzLabArchiveVariant>,
    /// Optional per-object WORM immutability deadline (`retain_until_utc` from S3 Object Lock `HEAD`
    /// or frozen at upload time from configured `worm_lock_days`; absent on legacy manifests).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_until_utc: Option<DateTime<Utc>>,
    /// Optional physical PostgreSQL PITR metadata (`pg_basebackup` WAL range or archived WAL segment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_pitr: Option<PgPitrMetadata>,
}

impl BackupManifest {
    /// Generates a deterministic, WORM-safe base filename containing DB, kind, UTC timestamp, and ULID.
    #[must_use]
    pub fn build_base_name(
        database_name: &str,
        backup_kind: BackupKind,
        created_at_utc: DateTime<Utc>,
        backup_id: BackupId,
    ) -> String {
        let sanitized_db = sanitize_identifier(database_name);
        let stamp = created_at_utc.format("%Y%m%dT%H%M%SZ");
        format!(
            "{sanitized_db}_{}_{stamp}_{backup_id}",
            backup_kind.as_str()
        )
    }

    #[must_use]
    pub fn manifest_file_name(&self) -> String {
        format!("{}{MANIFEST_FILE_SUFFIX}", self.archive_file_name)
    }

    #[must_use]
    pub fn part_file_name(archive_file_name: &str) -> String {
        format!("{archive_file_name}{PART_FILE_SUFFIX}")
    }

    /// Resolves the archive codec cleanly across V1 (legacy `.7z`/`.zip`/raw only — never guessing
    /// `.lzl` from an unversioned extension) and V2 (explicit `archive_codec`).
    #[must_use]
    pub fn effective_codec(&self) -> ArchiveCodec {
        if let Some(codec) = self.archive_codec {
            return codec;
        }
        let lower = self.archive_file_name.to_ascii_lowercase();
        if lower.ends_with(".7z") {
            ArchiveCodec::SevenZip
        } else if lower.ends_with(".zip") {
            ArchiveCodec::Zip
        } else {
            ArchiveCodec::None
        }
    }

    /// Resolves the LZLab compression codec for `.lzl` backups (legacy pre-0.7.1 `.lzl` manifests
    /// without `lzlab_variant` cleanly default to `LzLabCodec::Zstd`).
    #[must_use]
    pub fn effective_lzlab_codec(&self) -> Option<LzLabCodec> {
        if self.effective_codec() != ArchiveCodec::LzLabV1 {
            return None;
        }
        Some(self.lzlab_variant.map_or(LzLabCodec::Zstd, |v| v.codec))
    }

    /// Resolves the full LZLab `.lzl` profile + codec variant (legacy pre-0.7.1 `.lzl` manifests
    /// without `lzlab_variant` cleanly default to `compact` + `zstd`).
    #[must_use]
    pub fn effective_lzlab_variant(&self) -> Option<LzLabArchiveVariant> {
        if self.effective_codec() != ArchiveCodec::LzLabV1 {
            return None;
        }
        Some(self.lzlab_variant.unwrap_or(LzLabArchiveVariant {
            profile: LzLabProfile::Compact,
            codec: LzLabCodec::Zstd,
        }))
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION
            && self.schema_version != MANIFEST_SCHEMA_VERSION_V2
        {
            return Err(CoreError::InvalidManifest(format!(
                "unsupported schema_version {} (expected {MANIFEST_SCHEMA_VERSION} or {MANIFEST_SCHEMA_VERSION_V2})",
                self.schema_version
            )));
        }
        if self.schema_version == MANIFEST_SCHEMA_VERSION
            && (self.archive_codec.is_some()
                || self.original_sha256.is_some()
                || self.recovery_sidecar.is_some()
                || self.lzlab_variant.is_some())
        {
            return Err(CoreError::InvalidManifest(
                "schema_version 1 must not carry V2 fields (archive_codec, original_sha256, recovery_sidecar, lzlab_variant); use schema_version 2"
                    .to_string(),
            ));
        }
        if self.database_name.trim().is_empty() {
            return Err(CoreError::InvalidManifest(
                "database_name must not be empty".to_string(),
            ));
        }
        validate_single_filename(&self.archive_file_name, "archive_file_name")?;
        validate_single_filename(&self.original_file_name, "original_file_name")?;
        if self.archive_size_bytes == 0 || self.archive_size_bytes > i64::MAX as u64 {
            return Err(CoreError::InvalidManifest(
                "archive_size_bytes must be within 1..=i64::MAX".to_string(),
            ));
        }
        if self.original_size_bytes == 0 || self.original_size_bytes > i64::MAX as u64 {
            return Err(CoreError::InvalidManifest(
                "original_size_bytes must be within 1..=i64::MAX".to_string(),
            ));
        }
        if self.created_at_epoch != self.created_at_utc.timestamp() {
            return Err(CoreError::InvalidManifest(format!(
                "created_at_epoch ({}) does not match created_at_utc ({})",
                self.created_at_epoch,
                self.created_at_utc.timestamp()
            )));
        }
        if self.engine == DatabaseEngine::PostgreSql && self.mssql_lsn.is_some() {
            return Err(CoreError::InvalidManifest(
                "PostgreSQL manifest must not carry mssql_lsn metadata".to_string(),
            ));
        }
        if self.engine == DatabaseEngine::MsSql && self.pg_pitr.is_some() {
            return Err(CoreError::InvalidManifest(
                "MS SQL manifest must not carry pg_pitr metadata".to_string(),
            ));
        }
        if self.engine == DatabaseEngine::Files
            && (self.mssql_lsn.is_some()
                || self.pg_pitr.is_some()
                || self.backup_kind == BackupKind::Log)
        {
            return Err(CoreError::InvalidManifest(
                "a file backup manifest must be FULL or DIFF and carry no database metadata"
                    .to_string(),
            ));
        }
        if let Some(pitr) = &self.pg_pitr {
            validate_pg_pitr_metadata(pitr, self.backup_kind)?;
            if let Some(total) = pitr.total_uncompressed_bytes
                && total < self.original_size_bytes
            {
                return Err(CoreError::InvalidManifest(format!(
                    "pg_pitr.total_uncompressed_bytes ({total}) must be >= original_size_bytes ({})",
                    self.original_size_bytes
                )));
            }
        }
        if !crate::is_valid_sha256_hex(&self.archive_sha256) {
            return Err(CoreError::InvalidManifest(
                "archive_sha256 must be a 64-character hex string".to_string(),
            ));
        }
        if let Some(orig_sha) = self.original_sha256.as_deref()
            && !crate::is_valid_sha256_hex(orig_sha)
        {
            return Err(CoreError::InvalidManifest(
                "original_sha256 must be a 64-character hex string".to_string(),
            ));
        }
        if self.archive_codec == Some(ArchiveCodec::LzLabV1) {
            // Encrypted `.lzl` archives (LZLAB02) also hide the size and the compression methods, so
            // both flags always agree.
            if self.encrypted != self.header_encrypted {
                return Err(CoreError::InvalidManifest(
                    "LZLab (.lzl) archives encrypt content and metadata together; encrypted and header_encrypted must match"
                        .to_string(),
                ));
            }
            if self.original_sha256.is_none() {
                return Err(CoreError::InvalidManifest(
                    "LZLab V1 (.lzl) V2 manifest requires original_sha256 for verified extraction"
                        .to_string(),
                ));
            }
            if !self
                .archive_file_name
                .to_ascii_lowercase()
                .ends_with(".lzl")
            {
                return Err(CoreError::InvalidManifest(
                    "LZLab V1 manifest archive_file_name must end with '.lzl'".to_string(),
                ));
            }
        }
        if let Some(variant) = self.lzlab_variant {
            if self.effective_codec() != ArchiveCodec::LzLabV1 {
                return Err(CoreError::InvalidManifest(
                    "lzlab_variant is only valid when archive_codec is lzlab_v1".to_string(),
                ));
            }
            if let Some(conflict) = variant.profile.codec_conflict(variant.codec) {
                return Err(CoreError::InvalidManifest(conflict.to_string()));
            }
            if variant.profile == LzLabProfile::Hybrid
                && (variant.codec != LzLabCodec::Zstd
                    || self.compression_level != crate::LZLAB_DEFAULT_ZSTD_LEVEL)
            {
                return Err(CoreError::InvalidManifest(format!(
                    "LZLab hybrid profile requires Zstandard level {} (got codec={}, compression_level={})",
                    crate::LZLAB_DEFAULT_ZSTD_LEVEL,
                    variant.codec.as_str(),
                    self.compression_level
                )));
            }
        }
        if let Some(sc) = &self.recovery_sidecar {
            validate_single_filename(&sc.file_name, "recovery_sidecar.file_name")?;
            if sc.file_name.eq_ignore_ascii_case(&self.archive_file_name) {
                return Err(CoreError::InvalidManifest(
                    "recovery_sidecar.file_name must differ from archive_file_name".to_string(),
                ));
            }
            if sc.size_bytes == 0 || sc.size_bytes > i64::MAX as u64 {
                return Err(CoreError::InvalidManifest(
                    "recovery_sidecar.size_bytes must be within 1..=i64::MAX".to_string(),
                ));
            }
            if !crate::is_valid_sha256_hex(&sc.sha256) {
                return Err(CoreError::InvalidManifest(
                    "recovery_sidecar.sha256 must be a 64-character hex string".to_string(),
                ));
            }
            if !crate::is_valid_lzlab_parity_k(sc.parity_k) {
                return Err(CoreError::InvalidManifest(format!(
                    "recovery_sidecar.parity_k must be one of 8, 16, 32, or 64 (got {})",
                    sc.parity_k
                )));
            }
            if sc.tool_version.trim().is_empty() {
                return Err(CoreError::InvalidManifest(
                    "recovery_sidecar.tool_version must not be empty".to_string(),
                ));
            }
            if let Some(tsha) = sc.tool_sha256.as_deref()
                && !crate::is_valid_sha256_hex(tsha)
            {
                return Err(CoreError::InvalidManifest(
                    "recovery_sidecar.tool_sha256 must be a 64-character hex string".to_string(),
                ));
            }
            let expected_ext = format!(".{}", sc.format.file_extension());
            if !sc.file_name.to_ascii_lowercase().ends_with(&expected_ext) {
                return Err(CoreError::InvalidManifest(format!(
                    "recovery_sidecar.file_name '{}' must end with '{expected_ext}' for format {}",
                    sc.file_name,
                    sc.format.as_str()
                )));
            }
            let expected_format = match (self.effective_codec(), self.encrypted) {
                (ArchiveCodec::LzLabV1, false) => RecoverySidecarFormat::Lzlr01,
                (ArchiveCodec::LzLabV1, true) => RecoverySidecarFormat::Lzlr02,
                _ => RecoverySidecarFormat::Lzrf01,
            };
            if sc.format != expected_format {
                return Err(CoreError::InvalidManifest(format!(
                    "this archive needs {} repair data, but the manifest names {} (LZLR01: unencrypted .lzl, LZLR02: encrypted .lzl, LZRF01: every other archive)",
                    expected_format.as_str(),
                    sc.format.as_str()
                )));
            }
        }
        if let Some(lsn) = &self.mssql_lsn {
            if lsn.is_damaged {
                return Err(CoreError::InvalidManifest(
                    "MSSQL backup header reports is_damaged = true".to_string(),
                ));
            }
            let mut parsed_lsns = [0u128; 4];
            for (idx, (field, raw)) in [
                ("first_lsn", lsn.first_lsn.as_str()),
                ("last_lsn", lsn.last_lsn.as_str()),
                ("checkpoint_lsn", lsn.checkpoint_lsn.as_str()),
                ("database_backup_lsn", lsn.database_backup_lsn.as_str()),
            ]
            .into_iter()
            .enumerate()
            {
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(CoreError::InvalidManifest(format!(
                        "mssql_lsn.{field} must contain only ASCII digits (got '{raw}')"
                    )));
                }
                parsed_lsns[idx] = raw.parse::<u128>().map_err(|_| {
                    CoreError::InvalidManifest(format!(
                        "mssql_lsn.{field} must be a valid unsigned integer (got '{raw}')"
                    ))
                })?;
            }
            if parsed_lsns[0] > parsed_lsns[1] {
                return Err(CoreError::InvalidManifest(format!(
                    "mssql_lsn.first_lsn ({}) must not exceed last_lsn ({})",
                    parsed_lsns[0], parsed_lsns[1]
                )));
            }
            if lsn.backup_set_guid.trim().is_empty() || lsn.recovery_fork_id.trim().is_empty() {
                return Err(CoreError::InvalidManifest(
                    "mssql_lsn.backup_set_guid and recovery_fork_id must not be empty".to_string(),
                ));
            }
        }
        Ok(())
    }

    pub fn to_pretty_json(&self) -> Result<String, CoreError> {
        self.validate()?;
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(raw: &str) -> Result<Self, CoreError> {
        let parsed: Self = serde_json::from_str(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }
}

const MIN_PG_WAL_SEGSIZE_BYTES: u64 = 1024 * 1024;
const MAX_PG_WAL_SEGSIZE_BYTES: u64 = 1024 * 1024 * 1024;

fn validate_pg_wal_hex(raw: &str, expected_timeline: u32, field: &str) -> Result<(), CoreError> {
    if raw.len() != 24 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidManifest(format!(
            "pg_pitr.{field} must be a 24-character hex WAL filename (got '{raw}')"
        )));
    }
    let tl = u32::from_str_radix(&raw[..8], 16).map_err(|_| {
        CoreError::InvalidManifest(format!("pg_pitr.{field} has invalid timeline prefix"))
    })?;
    if tl != expected_timeline {
        return Err(CoreError::InvalidManifest(format!(
            "pg_pitr.{field} timeline ({tl}) does not match pg_pitr.timeline_id ({expected_timeline})"
        )));
    }
    Ok(())
}

fn validate_pg_auxiliary_file(raw: &str, expected_timeline: u32) -> Result<(), CoreError> {
    if let Some(stem) = raw.strip_suffix(".history") {
        if stem.len() == 8 && stem.bytes().all(|b| b.is_ascii_hexdigit()) {
            let tl = u32::from_str_radix(stem, 16).map_err(|_| {
                CoreError::InvalidManifest(
                    "pg_pitr.auxiliary_file_name has invalid timeline history prefix".to_string(),
                )
            })?;
            if tl == expected_timeline {
                return Ok(());
            }
            return Err(CoreError::InvalidManifest(format!(
                "pg_pitr.auxiliary_file_name timeline ({tl}) does not match pg_pitr.timeline_id ({expected_timeline})"
            )));
        }
    } else if let Some(wal_part) = raw.strip_suffix(".partial") {
        return validate_pg_wal_hex(wal_part, expected_timeline, "auxiliary_file_name");
    } else if let Some(stem) = raw.strip_suffix(".backup")
        && let Some((wal_part, off_part)) = stem.split_once('.')
        && off_part.len() == 8
        && off_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return validate_pg_wal_hex(wal_part, expected_timeline, "auxiliary_file_name");
    }
    Err(CoreError::InvalidManifest(format!(
        "pg_pitr.auxiliary_file_name must be '<8-hex>.history', '<24-hex>.partial' or '<24-hex>.<8-hex>.backup' (got '{raw}')"
    )))
}

fn validate_pg_pitr_metadata(pitr: &PgPitrMetadata, kind: BackupKind) -> Result<(), CoreError> {
    if pitr.timeline_id == 0 {
        return Err(CoreError::InvalidManifest(
            "pg_pitr.timeline_id must be >= 1".to_string(),
        ));
    }
    if let Some(segsize) = pitr.wal_segsize_bytes
        && (!segsize.is_power_of_two()
            || !(MIN_PG_WAL_SEGSIZE_BYTES..=MAX_PG_WAL_SEGSIZE_BYTES).contains(&segsize))
    {
        return Err(CoreError::InvalidManifest(format!(
            "pg_pitr.wal_segsize_bytes must be a power of two in 1 MiB..=1 GiB (got {segsize})"
        )));
    }
    if let Some(total) = pitr.total_uncompressed_bytes {
        if kind != BackupKind::Full {
            return Err(CoreError::InvalidManifest(
                "pg_pitr.total_uncompressed_bytes is only valid on BackupKind::Full".to_string(),
            ));
        }
        if total == 0 || total > i64::MAX as u64 {
            return Err(CoreError::InvalidManifest(
                "pg_pitr.total_uncompressed_bytes must be within 1..=i64::MAX".to_string(),
            ));
        }
    }
    match kind {
        BackupKind::Full => {
            let (Some(start), Some(stop)) = (pitr.start_wal.as_deref(), pitr.stop_wal.as_deref())
            else {
                return Err(CoreError::InvalidManifest(
                    "pg_pitr on FULL basebackup requires both start_wal and stop_wal".to_string(),
                ));
            };
            if pitr.wal_segment_name.is_some() || pitr.auxiliary_file_name.is_some() {
                return Err(CoreError::InvalidManifest(
                    "pg_pitr on FULL basebackup must not set wal_segment_name or auxiliary_file_name"
                        .to_string(),
                ));
            }
            validate_pg_wal_hex(start, pitr.timeline_id, "start_wal")?;
            validate_pg_wal_hex(stop, pitr.timeline_id, "stop_wal")?;
        }
        BackupKind::Log => {
            if pitr.start_wal.is_some() || pitr.stop_wal.is_some() {
                return Err(CoreError::InvalidManifest(
                    "pg_pitr on LOG archive must not set start_wal or stop_wal".to_string(),
                ));
            }
            match (
                pitr.wal_segment_name.as_deref(),
                pitr.auxiliary_file_name.as_deref(),
            ) {
                (Some(wal), None) => {
                    validate_pg_wal_hex(wal, pitr.timeline_id, "wal_segment_name")?;
                }
                (None, Some(aux)) => {
                    validate_pg_auxiliary_file(aux, pitr.timeline_id)?;
                }
                _ => {
                    return Err(CoreError::InvalidManifest(
                        "pg_pitr on LOG archive requires exactly one of wal_segment_name or auxiliary_file_name"
                            .to_string(),
                    ));
                }
            }
        }
        BackupKind::Diff => {
            return Err(CoreError::InvalidManifest(
                "pg_pitr is only valid for FULL (pg_basebackup) or LOG (WAL/history) backups, not DIFF"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

const WINDOWS_RESERVED_DEVICES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates that `name` is a single safe filename with no traversal, separators, drive/ADS colons,
/// control characters, leading/trailing whitespace, trailing dots (including `.` and `..`),
/// or Windows reserved device names.
pub fn validate_single_filename(name: &str, field: &str) -> Result<(), CoreError> {
    if name.is_empty()
        || name != name.trim()
        || name.ends_with('.')
        || name.chars().any(|c| {
            matches!(c, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*') || c.is_control()
        })
    {
        return Err(CoreError::InvalidManifest(format!(
            "{field} must be a safe single filename without path traversal or control characters"
        )));
    }
    let stem = name.split('.').next().unwrap_or("").trim_end();
    if WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return Err(CoreError::InvalidManifest(format!(
            "{field} must not use a reserved Windows device name"
        )));
    }
    Ok(())
}

/// Replaces unsafe filename characters so database names cannot cause path traversal,
/// collide with Windows reserved device names (`CON`, `AUX`, `NUL`, ...), or collide
/// with internal DB2WORM storage directories (`_staging`, `_probe`, `_worm_probes`, ...).
#[must_use]
pub fn sanitize_identifier(input: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        return "unnamed".to_string();
    }
    if WINDOWS_RESERVED_DEVICES
        .iter()
        .any(|reserved| cleaned.eq_ignore_ascii_case(reserved))
        || is_internal_storage_dir(&cleaned)
        || cleaned.eq_ignore_ascii_case(FILE_BACKUP_DIR)
    {
        return format!("db_{cleaned}");
    }
    cleaned
}
