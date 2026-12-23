pub mod disk;
pub mod error;
pub mod file_index;
pub mod file_job;
pub mod hash;
pub mod i18n;
pub mod manifest;
pub mod observability;
pub mod sftp;
pub mod types;

/// Maximum number of stuck WORM-locked `.part` files before the circuit breaker aborts uploads.
pub const MAX_STUCK_PART_FILES: usize = 3;

/// Tailscale key expiry threshold in days before emitting a proactive warning.
pub const DEFAULT_KEY_EXPIRY_WARNING_DAYS: i64 = 30;

/// Environment variable with the upper limit in hours for one long database or archive command
/// (BACKUP, RESTORE, CHECKDB, `pg_dump`, `pg_basebackup`, compress, test, extract).
pub const LONG_COMMAND_TIMEOUT_ENV: &str = "DB2WORM_LONG_COMMAND_TIMEOUT_HOURS";
const DEFAULT_LONG_COMMAND_TIMEOUT_HOURS: u64 = 4;
const MAX_LONG_COMMAND_TIMEOUT_HOURS: u64 = 7 * 24;

/// Upper limit in seconds for one long database or archive command.
#[must_use]
pub fn long_command_timeout_secs() -> u64 {
    parse_long_command_timeout_hours(std::env::var(LONG_COMMAND_TIMEOUT_ENV).ok().as_deref()) * 3600
}

/// Next step for a timeout message, empty for short commands that the setting does not affect.
#[must_use]
pub fn long_command_timeout_hint(timeout_secs: u64) -> String {
    if timeout_secs < 3600 {
        return String::new();
    }
    format!(
        ". Next step: if the command was still making progress, raise {LONG_COMMAND_TIMEOUT_ENV} (hours, up to {MAX_LONG_COMMAND_TIMEOUT_HOURS}) in the service environment and restart"
    )
}

fn parse_long_command_timeout_hours(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse().ok())
        .filter(|hours| (1..=MAX_LONG_COMMAND_TIMEOUT_HOURS).contains(hours))
        .unwrap_or(DEFAULT_LONG_COMMAND_TIMEOUT_HOURS)
}

pub use disk::{
    DiskCheckResult, DiskGuardConfig, GIB, atomic_replace_file, available_space_bytes,
    check_available_space, required_compression_staging_bytes, required_staging_bytes,
};
pub use error::CoreError;
pub use hash::{
    HASH_BUFFER_SIZE_BYTES, Sha256StreamHasher, sha256_file, sha256_file_until,
    sha256_file_with_cancel, verify_file_sha256,
};
pub use i18n::{Locale, MessageKey, translate};
pub use manifest::{
    BackupManifest, FILE_BACKUP_DIR, INTERNAL_STORAGE_DIRS, MANIFEST_FILE_SUFFIX,
    MANIFEST_SCHEMA_VERSION, MANIFEST_SCHEMA_VERSION_V2, MsSqlLogicalFile, MsSqlLsnMetadata,
    PART_FILE_SUFFIX, PgGlobalsStatus, PgPitrMetadata, RecoverySidecarMetadata,
    is_internal_storage_dir, sanitize_identifier, validate_single_filename,
};
pub use observability::{ActionableError, AuditEvent, AuditOutcome, OperationId};
pub use sftp::{
    SftpTargetFields, SftpTargetProblem, normalize_relative_path, normalize_sftp_base_path,
    normalize_sftp_host_key,
};
pub use types::{
    ArchiveCodec, BackupId, BackupKind, DatabaseEngine, LzLabArchiveVariant, LzLabCodec,
    LzLabProfile, NetworkProfile, RecoveryProtectionStatus, RecoverySidecarFormat,
    RemoteVerifyMode, SecretString, SmbTransportEncryption, WormProtectionLevel,
};

/// Allowed LZLab Reed-Solomon / GF(256) parity group sizes (`K`).
pub const LZLAB_ALLOWED_PARITY_K: [u8; 4] = [8, 16, 32, 64];
/// Recommended LZLab parity group size (`K = 32`, ~6.35% overhead before indices).
pub const LZLAB_DEFAULT_PARITY_K: u8 = 32;
/// Minimum supported LZLab Zstandard compression level.
pub const LZLAB_MIN_ZSTD_LEVEL: u8 = 1;
/// Maximum supported LZLab Zstandard compression level.
pub const LZLAB_MAX_ZSTD_LEVEL: u8 = 19;
/// Recommended LZLab Zstandard compression level for database backups.
pub const LZLAB_DEFAULT_ZSTD_LEVEL: u8 = 2;
/// Maximum supported `--audit-threads` concurrency cap since LZLab 0.7.4 (`0.7.2`–`0.7.3` cap at `2`).
pub const LZLAB_MAX_AUDIT_THREADS: u8 = 6;
/// Maximum supported `--decode-threads` parallel unpack worker count in LZLab 0.7.5+.
pub const LZLAB_MAX_DECODE_THREADS: u8 = 8;
/// Minimum `SAMPLE_BLOCKS` accepted by `lzlab recommend` (`2..=64`).
pub const LZLAB_MIN_RECOMMEND_BLOCKS: u8 = 2;
/// Maximum `SAMPLE_BLOCKS` accepted by `lzlab recommend` (`2..=64`).
pub const LZLAB_MAX_RECOMMEND_BLOCKS: u8 = 64;
/// Independent LZLab data block size (4 MiB).
pub const LZLAB_BLOCK_BYTES: u64 = 4 * 1024 * 1024;
/// Parity row size in LZLab groups (512 KiB = 8 × 64 KiB sectors).
pub const LZLAB_ROW_BYTES: u64 = 512 * 1024;
/// Maximum permitted LZLab index size (64 MiB).
pub const LZLAB_MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// Returns `true` iff `raw` is a syntactically valid 64-character ASCII hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Returns `true` iff `k` is one of the valid LZLab parity group sizes (`8`, `16`, `32`, `64`).
#[must_use]
pub const fn is_valid_lzlab_parity_k(k: u8) -> bool {
    matches!(k, 8 | 16 | 32 | 64)
}

/// Approximate parity storage overhead in basis points (`10_000 = 100%`) including sector tables,
/// used for pre-upload WORM locked-space projections.
#[must_use]
pub const fn lzlab_parity_overhead_bps(parity_k: u8) -> u64 {
    match parity_k {
        8 => 2520,
        16 => 1260,
        32 => 640,
        64 => 325,
        _ => 0,
    }
}

/// Single Source of Truth validation for LZLab job settings across config, Web UI, pipeline,
/// and benchmark flows (defaults to `compact` + `zstd` for callers not specifying codec/profile).
pub fn validate_lzlab_job_settings(
    is_lzlab_archive: bool,
    zstd_level: u8,
    parity_k: Option<u8>,
) -> Result<(), String> {
    validate_lzlab_job_settings_with_codec(
        is_lzlab_archive,
        LzLabProfile::Compact,
        LzLabCodec::Zstd,
        zstd_level,
        parity_k,
    )
}

/// Full Single Source of Truth validation for LZLab job settings including profile & codec.
pub fn validate_lzlab_job_settings_with_codec(
    is_lzlab_archive: bool,
    profile: LzLabProfile,
    codec: LzLabCodec,
    zstd_level: u8,
    parity_k: Option<u8>,
) -> Result<(), String> {
    if is_lzlab_archive {
        if codec == LzLabCodec::Zstd
            && !(LZLAB_MIN_ZSTD_LEVEL..=LZLAB_MAX_ZSTD_LEVEL).contains(&zstd_level)
        {
            return Err(format!(
                "LZLab Zstandard level must be {LZLAB_MIN_ZSTD_LEVEL}..={LZLAB_MAX_ZSTD_LEVEL} (got {zstd_level})"
            ));
        }
        if let Some(conflict) = profile.codec_conflict(codec) {
            return Err(conflict.to_string());
        }
        if profile == LzLabProfile::Hybrid
            && (codec != LzLabCodec::Zstd || zstd_level != LZLAB_DEFAULT_ZSTD_LEVEL)
        {
            return Err(format!(
                "LZLab 'hybrid' profile requires Zstandard level {LZLAB_DEFAULT_ZSTD_LEVEL} (default)"
            ));
        }
    }
    if let Some(k) = parity_k
        && !is_valid_lzlab_parity_k(k)
    {
        return Err(format!(
            "LZLab parity group size K must be 8, 16, 32, or 64 (got {k})"
        ));
    }
    Ok(())
}

/// Computes the exact `.lzf` (`LZRF01`) sidecar size in bytes for an external archive of
/// `archive_bytes` protected with parity group size `parity_k`, using checked integer arithmetic.
pub fn estimate_lzlab_lzf_bytes(archive_bytes: u64, parity_k: u8) -> Result<u64, String> {
    if archive_bytes == 0 {
        return Err("LZLab .lzf protection requires a non-empty archive".to_string());
    }
    if !is_valid_lzlab_parity_k(parity_k) {
        return Err(format!("invalid LZLab parity K={parity_k}"));
    }
    let k = u64::from(parity_k);
    let group_bytes = k
        .checked_mul(LZLAB_ROW_BYTES)
        .ok_or_else(|| "group size overflow".to_string())?;
    let groups = archive_bytes.div_ceil(group_bytes);
    let index_bytes = 80u64
        .checked_add(
            32u64
                .checked_mul(groups)
                .ok_or_else(|| "index size overflow".to_string())?,
        )
        .ok_or_else(|| "index size overflow".to_string())?;
    if index_bytes > LZLAB_MAX_INDEX_BYTES {
        return Err(format!(
            "LZLab .lzf index ({index_bytes} B) exceeds 64 MiB limit"
        ));
    }
    let per_group = 1_048_576u64
        .checked_add(
            512u64
                .checked_mul(k + 2)
                .ok_or_else(|| "table size overflow".to_string())?,
        )
        .ok_or_else(|| "group parity overflow".to_string())?;
    let two_indices = index_bytes
        .checked_mul(2)
        .ok_or_else(|| "sidecar size overflow".to_string())?;
    let group_payload = groups
        .checked_mul(per_group)
        .ok_or_else(|| "sidecar payload overflow".to_string())?;
    two_indices
        .checked_add(group_payload)
        .ok_or_else(|| "sidecar total overflow".to_string())
}

/// Computes conservative upper bounds `(archive_lzl_max_bytes, recovery_lzr_max_bytes)` for
/// packing a source file of `source_bytes` into `.lzl` (`LZLAB01`) + `.lzr` (`LZLR01`) with `parity_k`,
/// enforcing the 64 MiB index ceiling with checked integer arithmetic.
pub fn estimate_lzlab_lzl_and_lzr_upper_bounds(
    source_bytes: u64,
    parity_k: u8,
) -> Result<(u64, u64), String> {
    if !is_valid_lzlab_parity_k(parity_k) {
        return Err(format!("invalid LZLab parity K={parity_k}"));
    }
    let k = u64::from(parity_k);
    let blocks = source_bytes.div_ceil(LZLAB_BLOCK_BYTES);
    let block_headers = 17u64
        .checked_mul(blocks)
        .ok_or_else(|| "LZLab archive header overflow".to_string())?;
    let archive_upper = 20u64
        .checked_add(source_bytes)
        .and_then(|v| v.checked_add(block_headers))
        .ok_or_else(|| "LZLab archive size overflow".to_string())?;
    let group_bytes = k
        .checked_mul(LZLAB_ROW_BYTES)
        .ok_or_else(|| "group size overflow".to_string())?;
    let groups = archive_upper.div_ceil(group_bytes);
    let block_index = 36u64
        .checked_mul(blocks)
        .ok_or_else(|| "LZLab block index overflow".to_string())?;
    let group_index = 32u64
        .checked_mul(groups)
        .ok_or_else(|| "LZLab group index overflow".to_string())?;
    let index_bytes = 80u64
        .checked_add(block_index)
        .and_then(|v| v.checked_add(group_index))
        .ok_or_else(|| "LZLab index size overflow".to_string())?;
    if index_bytes > LZLAB_MAX_INDEX_BYTES {
        return Err(format!(
            "LZLab .lzr index ({index_bytes} B) exceeds 64 MiB limit"
        ));
    }
    let per_group = 1_048_576u64
        .checked_add(
            512u64
                .checked_mul(k + 2)
                .ok_or_else(|| "table size overflow".to_string())?,
        )
        .ok_or_else(|| "group parity overflow".to_string())?;
    let two_indices = index_bytes
        .checked_mul(2)
        .ok_or_else(|| "recovery size overflow".to_string())?;
    let group_payload = groups
        .checked_mul(per_group)
        .ok_or_else(|| "recovery payload overflow".to_string())?;
    let recovery_upper = two_indices
        .checked_add(group_payload)
        .ok_or_else(|| "recovery total overflow".to_string())?;
    Ok((archive_upper, recovery_upper))
}

/// Single Source of Truth validation for `storage.smb_transport_encryption` across config save,
/// Web UI storage tests, wizards, and runtime SMB3 connections.
pub fn validate_smb_transport_encryption_policy(
    network_profile: NetworkProfile,
    encryption: SmbTransportEncryption,
    smb_target_is_active: bool,
    smb_target_is_literal_tailscale_ip: bool,
) -> Result<(), String> {
    if encryption == SmbTransportEncryption::AutoInTailscale {
        if network_profile != NetworkProfile::TailscaleStrict {
            return Err(
                "storage.smb_transport_encryption = auto_in_tailscale requires network_profile = tailscale_strict (OfflineLan must keep smb_transport_encryption = required)"
                    .to_string(),
            );
        }
        if smb_target_is_active && !smb_target_is_literal_tailscale_ip {
            return Err(
                "storage.smb_transport_encryption = auto_in_tailscale requires storage.smb_unc to target a literal Tailscale IP (100.64.0.0/10 or fd7a:115c:a1e0::/48) so SMB traffic is guaranteed to traverse WireGuard"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Single Source of Truth runtime decision for `Smb3Config::require_encryption`:
/// returns `false` (`EncryptionMode::Allowed`) ONLY when `AutoInTailscale` is selected AND passes
/// [`validate_smb_transport_encryption_policy`] for an active literal Tailscale IP SMB target.
#[must_use]
pub fn smb_transport_requires_encryption(
    network_profile: NetworkProfile,
    encryption: SmbTransportEncryption,
    smb_target_is_literal_tailscale_ip: bool,
) -> bool {
    !(encryption == SmbTransportEncryption::AutoInTailscale
        && validate_smb_transport_encryption_policy(
            network_profile,
            encryption,
            true,
            smb_target_is_literal_tailscale_ip,
        )
        .is_ok())
}

/// Normalizes a database instance endpoint tuple so loopback aliases (`127.0.0.1`, `localhost`,
/// `::1`, `.`, `(local)`) and default ports compare identically (#27).
#[must_use]
pub fn normalize_db_instance_key(
    engine: DatabaseEngine,
    host: &str,
    port: Option<u16>,
    instance_name: Option<&str>,
) -> (DatabaseEngine, String, u16, String) {
    let h = host.trim().to_ascii_lowercase();
    let canon_host = match h.as_str() {
        "localhost" | "127.0.0.1" | "::1" | "." | "(local)" => "localhost".to_string(),
        _ => h,
    };
    let inst = if engine == DatabaseEngine::MsSql {
        instance_name
            .map(str::trim)
            .unwrap_or("")
            .to_ascii_lowercase()
    } else {
        String::new()
    };
    let eff_port = match port {
        Some(p) if p > 0 => p,
        _ if engine == DatabaseEngine::PostgreSql => 5432,
        _ if !inst.is_empty() => 0,
        _ => 1433,
    };
    (engine, canon_host, eff_port, inst)
}

/// Compares two database names using engine semantics (PostgreSQL quoted identifiers are
/// case-sensitive; MS SQL Server default collation is case-insensitive).
#[must_use]
pub fn db_names_match(engine: DatabaseEngine, a: &str, b: &str) -> bool {
    match engine {
        DatabaseEngine::MsSql => a.eq_ignore_ascii_case(b),
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => a == b,
    }
}

/// Whether a database belongs to the server itself. SQL Server keeps logins in `master` and Agent
/// jobs in `msdb`; both need FULL backups only.
#[must_use]
pub fn is_system_database(engine: DatabaseEngine, name: &str) -> bool {
    let names: &[&str] = match engine {
        DatabaseEngine::MsSql => &["master", "model", "msdb", "tempdb"],
        DatabaseEngine::PostgreSql => &["postgres", "template0", "template1"],
        DatabaseEngine::Files => &[],
    };
    names
        .iter()
        .any(|system| db_names_match(engine, system, name.trim()))
}

/// Returns a canonical lookup key for a database name respecting engine case sensitivity:
/// ASCII-lowercased for MS SQL, case-preserved for PostgreSQL (#65).
#[must_use]
pub fn db_name_key(engine: DatabaseEngine, raw: &str) -> String {
    match engine {
        DatabaseEngine::MsSql => raw.trim().to_ascii_lowercase(),
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => raw.trim().to_string(),
    }
}

/// Returns a canonical lookup key for a `source_id` (`engine:host:port:instance:db`):
/// ASCII-lowercased entirely for MS SQL, and prefix-lowercased with case-preserved database
/// segment for PostgreSQL (#65).
#[must_use]
pub fn source_id_key(engine: DatabaseEngine, raw: &str) -> String {
    let trimmed = raw.trim();
    match engine {
        DatabaseEngine::MsSql => trimmed.to_ascii_lowercase(),
        DatabaseEngine::PostgreSql => match trimmed.rsplit_once(':') {
            Some((prefix, db_part)) => format!("{}:{db_part}", prefix.to_ascii_lowercase()),
            None => trimmed.to_string(),
        },
        DatabaseEngine::Files => trimmed.to_string(),
    }
}

/// Selects the SQL Server UTC offset for `STOPAT` from the backup step bracketing `stop_at_utc`
/// instead of blindly using `last_step`, flagging ambiguous transitions spanning any DST change (#23, #40).
/// Each tuple is `(backup_start_utc, backup_finish_utc, server_utc_offset_minutes)`.
#[must_use]
pub fn select_stopat_offset_minutes(
    windows: &[(
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
        Option<i32>,
    )],
    stop_at_utc: Option<chrono::DateTime<chrono::Utc>>,
    cli_override: Option<i32>,
) -> (Option<i32>, bool) {
    if let Some(override_mins) = cli_override {
        return (Some(override_mins), false);
    }
    if let Some(target) = stop_at_utc {
        if let Some((_, _, off)) = windows
            .iter()
            .find(|(start, finish, off)| off.is_some() && *start <= target && target <= *finish)
        {
            return (*off, false);
        }
        let before = windows
            .iter()
            .filter(|(_, finish, off)| off.is_some() && *finish <= target)
            .max_by_key(|(_, finish, _)| *finish);
        let after = windows
            .iter()
            .filter(|(start, _, off)| off.is_some() && *start >= target)
            .min_by_key(|(start, _, _)| *start);
        if let (Some((_, _, Some(b_off))), Some((_, _, Some(a_off)))) = (before, after)
            && b_off != a_off
        {
            return (Some(*b_off), true);
        }
        if let Some((_, _, off)) = before {
            return (*off, false);
        }
        if let Some((_, _, off)) = after {
            return (*off, false);
        }
    }
    let fallback = windows
        .last()
        .and_then(|(_, _, off)| *off)
        .or_else(|| windows.first().and_then(|(_, _, off)| *off));
    (fallback, false)
}

/// Shared Single Source of Truth safety guard refusing any Hotspare / standby restore task that
/// would overwrite an active backup source database on the same DBMS instance (#27).
/// Compares PostgreSQL identifiers case-sensitively and MS SQL identifiers case-insensitively,
/// and evaluates wildcard `*` custom targets as `{prefix}_` prefixes matching `disambiguate_standby_targets`.
#[must_use]
pub fn evaluate_hotspare_source_collision(
    engine: DatabaseEngine,
    same_instance_all_non_system: bool,
    active_source_dbs: &[&str],
    source_database: &str,
    target_database_name: Option<&str>,
) -> Option<String> {
    if !same_instance_all_non_system && active_source_dbs.is_empty() {
        return None;
    }
    if same_instance_all_non_system {
        return Some(
            "Safety guard: Hotspare target points to a database instance with an active 'All Non-System Databases' backup job. Overwriting databases on that same instance risks dropping live production databases — point the Hotspare task at a separate Server B or switch the backup job to Selected Databases with a distinct Target Database Name.".to_string(),
        );
    }
    let trimmed_target = target_database_name
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let src_trimmed = source_database.trim();
    if src_trimmed == "*" || src_trimmed.is_empty() {
        let Some(prefix) = trimmed_target else {
            return Some(
                "Safety guard: Hotspare target points to the same database instance as an active backup source. Wildcard '*' mirroring without a target prefix would overwrite live production databases — point the Hotspare task at a separate Server B or set a distinct Target Database Prefix (e.g. 'Mirror').".to_string(),
            );
        };
        let full_prefix = format!("{prefix}_");
        let full_prefix_lower = full_prefix.to_ascii_lowercase();
        if let Some(colliding_src) = active_source_dbs.iter().find(|src| match engine {
            DatabaseEngine::MsSql => src.to_ascii_lowercase().starts_with(&full_prefix_lower),
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => src.starts_with(&full_prefix),
        }) {
            return Some(format!(
                "Safety guard: Wildcard '*' Hotspare prefix '{prefix}_' can collide with active backup source '{colliding_src}' on the same database instance. Choose a prefix that does not match any backed-up database name."
            ));
        }
        return None;
    }
    let effective_target = trimmed_target.unwrap_or_else(|| source_database.trim());
    if active_source_dbs
        .iter()
        .any(|src| db_names_match(engine, src, effective_target))
    {
        return Some(format!(
            "Safety guard: Hotspare target database '{effective_target}' collides with an active backup source on the same database instance. Enter a distinct Target Database Name (e.g. '{}_Standby') that is not backed up by this instance.",
            source_database.trim()
        ));
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn long_command_timeout_accepts_one_hour_to_one_week() {
        for (raw, hours) in [
            (None, 4),
            (Some("1"), 1),
            (Some(" 24 "), 24),
            (Some("168"), 168),
            (Some("169"), 4),
            (Some("0"), 4),
            (Some("abc"), 4),
        ] {
            assert_eq!(parse_long_command_timeout_hours(raw), hours, "{raw:?}");
        }
        assert_eq!(long_command_timeout_hint(3599), "");
        assert!(long_command_timeout_hint(3600).contains(LONG_COMMAND_TIMEOUT_ENV));
    }

    fn valid_manifest() -> BackupManifest {
        let now = Utc::now();
        let id = BackupId::default();
        let base = BackupManifest::build_base_name("eazybusiness", BackupKind::Full, now, id);
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
            engine: DatabaseEngine::MsSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: format!("{base}.7z"),
            archive_size_bytes: 1024,
            archive_sha256: "a".repeat(64),
            original_file_name: "eazybusiness.bak".to_string(),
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
            tool_version: "0.1.0-poc".to_string(),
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

    #[test]
    fn types_and_secret_string_behave_as_specified() {
        let secret = SecretString::new("super-secret-password");
        assert_eq!(format!("{secret:?}"), "SecretString([REDACTED])");
        assert_eq!(secret.expose(), "super-secret-password");
        assert!(!secret.is_empty());
        assert!(SecretString::new("").is_empty());

        assert_eq!(BackupKind::Full.as_str(), "FULL");
        assert_eq!(BackupKind::Diff.as_str(), "DIFF");
        assert_eq!(BackupKind::Log.as_str(), "LOG");
        assert_eq!(BackupKind::Full.native_mssql_extension(), "bak");
        assert_eq!(BackupKind::Diff.native_mssql_extension(), "bak");
        assert_eq!(BackupKind::Log.native_mssql_extension(), "trn");

        let id = BackupId::new();
        assert_eq!(id.to_string(), id.as_ulid().to_string());

        for level in [
            WormProtectionLevel::Verified,
            WormProtectionLevel::Configured,
            WormProtectionLevel::SnapshotProtected,
            WormProtectionLevel::Standard,
        ] {
            assert_eq!(level.to_string(), level.label(Locale::En));
            assert_ne!(level.label(Locale::En), level.label(Locale::De));
        }
    }

    #[test]
    fn manifest_roundtrip_and_exhaustive_validation() {
        let manifest = valid_manifest();
        let json = manifest.to_pretty_json().unwrap();
        assert!(!json.contains("worm_lock_until_utc"));
        let decoded = BackupManifest::from_json(&json).unwrap();
        assert_eq!(decoded, manifest);
        assert!(decoded.manifest_file_name().ends_with(".7z.manifest.json"));

        // Optional per-object `worm_lock_until_utc` roundtrips cleanly when set
        let mut locked_manifest = manifest.clone();
        let lock_until = manifest.created_at_utc + chrono::Duration::days(30);
        locked_manifest.worm_lock_until_utc = Some(lock_until);
        let locked_json = locked_manifest.to_pretty_json().unwrap();
        assert!(locked_json.contains("worm_lock_until_utc"));
        let locked_decoded = BackupManifest::from_json(&locked_json).unwrap();
        assert_eq!(locked_decoded.worm_lock_until_utc, Some(lock_until));
        assert_eq!(
            BackupManifest::part_file_name("sample.7z"),
            "sample.7z.part"
        );

        // Wrong schema version
        let mut bad = manifest.clone();
        bad.schema_version = 99;
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Empty database_name
        let mut bad = manifest.clone();
        bad.database_name = "   ".to_string();
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Path traversal / separators / colons / control chars / reserved names on archive & original filenames
        for evil in [
            "",
            "   ",
            " lead.7z",
            "trail.7z ",
            ".",
            "..",
            "trailing.",
            "../evil.7z",
            "sub/evil.7z",
            r"sub\evil.7z",
            "C:evil.7z",
            "a.7z:ads",
            "bad\nname.7z",
            "bad\0name.7z",
            "CON",
            "nul.bak",
            "com1.7z",
            "LPT9.trn",
        ] {
            let mut bad_arch = manifest.clone();
            bad_arch.archive_file_name = evil.to_string();
            assert!(
                matches!(bad_arch.validate(), Err(CoreError::InvalidManifest(_))),
                "archive_file_name '{evil:?}' should be rejected"
            );

            let mut bad_orig = manifest.clone();
            bad_orig.original_file_name = evil.to_string();
            assert!(
                matches!(bad_orig.validate(), Err(CoreError::InvalidManifest(_))),
                "original_file_name '{evil:?}' should be rejected"
            );
        }
        assert!(validate_single_filename("orders_FULL.bak", "original_file_name").is_ok());

        // Zero size
        let mut bad = manifest.clone();
        bad.archive_size_bytes = 0;
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Invalid SHA-256 length or non-hex char
        for bad_hash in ["a".repeat(63), "g".repeat(64)] {
            let mut bad = manifest.clone();
            bad.archive_sha256 = bad_hash;
            assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));
        }

        // Damaged MS SQL header rejected
        let mut bad = manifest.clone();
        bad.mssql_lsn.as_mut().unwrap().is_damaged = true;
        assert!(matches!(bad.validate(), Err(CoreError::InvalidManifest(_))));

        // Malformed / non-numeric / overflowing LSNs & empty GUIDs rejected (#12)
        for mutate in [
            (|l: &mut MsSqlLsnMetadata| l.first_lsn = "bad".to_string())
                as fn(&mut MsSqlLsnMetadata),
            |l| l.last_lsn = "999999999999999999999999999999999999999999".to_string(),
            |l| l.checkpoint_lsn = "-1".to_string(),
            |l| l.database_backup_lsn = String::new(),
            |l| l.backup_set_guid = "   ".to_string(),
            |l| l.recovery_fork_id = String::new(),
        ] {
            let mut m = manifest.clone();
            mutate(m.mssql_lsn.as_mut().unwrap());
            assert!(matches!(m.validate(), Err(CoreError::InvalidManifest(_))));
        }

        // Legitimate equal FirstLSN == LastLSN quiet-night log stays valid (#12)
        let mut quiet = manifest.clone();
        quiet.mssql_lsn.as_mut().unwrap().last_lsn = "100".to_string();
        assert!(quiet.validate().is_ok());

        // Reserved internal storage dirs vs user underscore-prefixed DB dirs (#11)
        assert!(is_internal_storage_dir("_worm_probes"));
        assert!(is_internal_storage_dir("_PROBE"));
        assert!(!is_internal_storage_dir("_ERP"));
        assert!(!is_internal_storage_dir("_l"));

        // Identifier sanitization & deterministic base filename builder
        assert_eq!(
            sanitize_identifier("erp-db_01/with:bad*chars"),
            "erp-db_01_with_bad_chars"
        );
        assert_eq!(sanitize_identifier(""), "unnamed");
        // Windows reserved device names & internal storage dirs are prefixed cleanly (#120)
        assert_eq!(sanitize_identifier("CON"), "db_CON");
        assert_eq!(sanitize_identifier("aux"), "db_aux");
        assert_eq!(sanitize_identifier("_staging"), "db__staging");
        assert_eq!(sanitize_identifier(" probe"), "db__probe");
        assert!(validate_single_filename("CON .7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad*name.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad<name>.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad\"name.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad|name.7z", "archive_file_name").is_err());
        assert!(validate_single_filename("bad?name.7z", "archive_file_name").is_err());

        let fixed_ts = chrono::DateTime::parse_from_rfc3339("2026-12-16T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let id = BackupId::new();
        assert_eq!(
            BackupManifest::build_base_name("erp-db", BackupKind::Full, fixed_ts, id),
            format!("erp-db_FULL_20261216T120000Z_{id}")
        );
    }

    #[test]
    fn sha256_streaming_empty_valid_and_missing_file() {
        assert_eq!(HASH_BUFFER_SIZE_BYTES, 262_144);
        let dir = tempdir().unwrap();

        let empty_path = dir.path().join("empty.bin");
        std::fs::write(&empty_path, b"").unwrap();
        let (empty_hash, empty_len) = sha256_file(&empty_path).unwrap();
        assert_eq!(empty_len, 0);
        assert_eq!(
            empty_hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );

        let file_path = dir.path().join("sample.bin");
        std::fs::write(&file_path, b"db2worm-integrity-check").unwrap();
        let (digest, len) = sha256_file(&file_path).unwrap();
        assert_eq!(len, 23);
        assert_eq!(digest.len(), 64);
        assert!(verify_file_sha256(&file_path, &digest.to_uppercase()).unwrap());
        assert!(!verify_file_sha256(&file_path, &"0".repeat(64)).unwrap());

        let missing = dir.path().join("does-not-exist.bin");
        assert!(matches!(sha256_file(&missing), Err(CoreError::Io { .. })));
    }

    #[test]
    fn disk_guard_covers_all_tiers_and_nonexistent_child_paths() {
        let cfg = DiskGuardConfig::default();
        assert_eq!(
            required_staging_bytes(10 * GIB, BackupKind::Full, &cfg),
            35 * GIB
        );
        assert_eq!(
            required_staging_bytes(10 * GIB, BackupKind::Diff, &cfg),
            25 * GIB
        );
        assert_eq!(
            required_staging_bytes(10 * GIB, BackupKind::Log, &cfg),
            5 * GIB
        );
        // Saturation check (no overflow panic)
        assert!(required_staging_bytes(u64::MAX, BackupKind::Full, &cfg) > 0);

        // Pre-compression remaining-space calculation & server.min_free_disk_gb adapter
        let custom_guard = DiskGuardConfig::with_min_free_gb(50, 150);
        assert_eq!(custom_guard.full_reserve_bytes, 50 * GIB);
        assert_eq!(custom_guard.diff_reserve_bytes, 50 * GIB);
        assert_eq!(custom_guard.log_reserve_bytes, 5 * GIB);
        assert_eq!(custom_guard.emergency_floor_bytes(), 5 * GIB);
        assert_eq!(
            required_compression_staging_bytes(100 * GIB, BackupKind::Full, 1, &cfg),
            70 * GIB
        );
        assert_eq!(
            required_compression_staging_bytes(100 * GIB, BackupKind::Full, 0, &cfg),
            120 * GIB
        );
        assert_eq!(
            required_compression_staging_bytes(10 * GIB, BackupKind::Log, 1, &cfg),
            10 * GIB
        );
        let zero_min = DiskGuardConfig::with_min_free_gb(0, 150);
        assert_eq!(zero_min.emergency_floor_bytes(), 0);
        assert_eq!(zero_min.log_reserve_bytes, 0);
        let small_min = DiskGuardConfig::with_min_free_gb(2, 200);
        assert_eq!(small_min.full_reserve_bytes, 2 * GIB);
        assert_eq!(small_min.log_reserve_bytes, 2 * GIB);
        assert_eq!(small_min.emergency_floor_bytes(), 2 * GIB);

        assert_eq!(HASH_BUFFER_SIZE_BYTES, 262_144);
        let dir = tempdir().unwrap();
        let nested_uncreated = dir.path().join("not-yet-created").join("child");
        let res = check_available_space(&nested_uncreated, 1).unwrap();
        assert!(res.is_sufficient());
        assert!(available_space_bytes(&nested_uncreated).unwrap() > 0);

        let impossible = check_available_space(dir.path(), u64::MAX);
        assert!(matches!(
            impossible,
            Err(CoreError::InsufficientDiskSpace { .. })
        ));

        // Relative non-existent path resolves cleanly via cwd (#50)
        assert!(
            available_space_bytes(std::path::Path::new("nonexistent_rel_staging/child")).unwrap()
                > 0
        );

        // Windows verbatim UNC & drive prefixes normalized properly (#50)
        assert_eq!(
            disk::normalize_mount_string(r"\\?\UNC\nas.local\sqlbackup\sub"),
            r"\\nas.local\sqlbackup\sub"
        );
        assert_eq!(
            disk::normalize_mount_string(r"\\?\C:\SQLBackup"),
            r"C:\SQLBackup"
        );

        // Component-boundary mount prefix matching: `/var2/staging` must NOT match `/var` (#50)
        assert!(disk::path_is_on_mount(
            std::path::Path::new("/var/staging"),
            std::path::Path::new("/var")
        ));
        assert!(!disk::path_is_on_mount(
            std::path::Path::new("/var2/staging"),
            std::path::Path::new("/var")
        ));
        assert!(!disk::path_is_on_mount(
            std::path::Path::new("/var/staging"),
            std::path::Path::new("")
        ));

        // Atomic file replacement preserves live target & overwrites cleanly (#99)
        let target = dir.path().join("live.toml");
        std::fs::write(&target, b"v1").unwrap();
        let tmp = dir.path().join(".live.toml.tmp");
        std::fs::write(&tmp, b"v2").unwrap();
        atomic_replace_file(&tmp, &target).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v2");
        assert!(!tmp.exists());

        // Atomic file replacement error path cleans up temp file on failure
        let blocking_dir = dir.path().join("cannot_overwrite_dir");
        std::fs::create_dir_all(&blocking_dir).unwrap();
        let bad_tmp = dir.path().join(".bad.tmp");
        std::fs::write(&bad_tmp, b"fail").unwrap();
        assert!(atomic_replace_file(&bad_tmp, &blocking_dir).is_err());
        assert!(!bad_tmp.exists());

        // available_space_bytes & relative non-existent child path & sha256_file on directory
        assert!(available_space_bytes(dir.path()).unwrap() > 0);
        assert!(
            check_available_space(std::path::Path::new("nonexistent_rel_staging_probe_xyz"), 0)
                .is_ok()
        );
        // u128 overflow clamping keeps Full staging requirement >= db_data_bytes (#34).
        let huge_cfg = DiskGuardConfig {
            staging_multiplier_percent: 120,
            full_reserve_bytes: 0,
            ..Default::default()
        };
        assert_eq!(
            required_staging_bytes(u64::MAX - 10, BackupKind::Full, &huge_cfg),
            u64::MAX
        );
        // Manifest rejects `+100` LSN and `first_lsn > last_lsn` (#34).
        let mut plus_m = valid_manifest();
        plus_m.mssql_lsn = Some(MsSqlLsnMetadata {
            first_lsn: "+100".to_string(),
            last_lsn: "200".to_string(),
            checkpoint_lsn: "100".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g".to_string(),
            recovery_fork_id: "f".to_string(),
            ..Default::default()
        });
        assert!(plus_m.validate().is_err());
        let mut inv_lsn = valid_manifest();
        inv_lsn.mssql_lsn = Some(MsSqlLsnMetadata {
            first_lsn: "300".to_string(),
            last_lsn: "200".to_string(),
            checkpoint_lsn: "200".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g".to_string(),
            recovery_fork_id: "f".to_string(),
            ..Default::default()
        });
        assert!(inv_lsn.validate().is_err());
        assert!(sha256_file(dir.path()).is_err());

        let sample = dir.path().join("hash_cancel.bin");
        std::fs::write(&sample, b"hello cancelable sha256").unwrap();
        let (expected, expected_len) = sha256_file(&sample).unwrap();
        let flag_false = std::sync::atomic::AtomicBool::new(false);
        assert_eq!(
            sha256_file_with_cancel(&sample, Some(&flag_false)).unwrap(),
            Some((expected, expected_len))
        );
        let flag_true = std::sync::atomic::AtomicBool::new(true);
        assert_eq!(
            sha256_file_with_cancel(&sample, Some(&flag_true)).unwrap(),
            None
        );
    }

    #[test]
    fn observability_operation_id_actionable_error_and_audit_event() {
        let op = OperationId::default();
        assert_eq!(op.to_string(), op.as_ulid().to_string());

        let err = ActionableError::new(
            op,
            "E_WORM_LOCK",
            "Upload halted by circuit breaker.",
            "Inspect NAS Auto-Lock timer and remove unlocked .part files.",
        );
        let rendered = err.to_string();
        assert!(rendered.contains("[E_WORM_LOCK]"));
        assert!(rendered.contains("Upload halted by circuit breaker."));
        assert!(rendered.contains("Next step:"));
        assert!(rendered.contains(&format!("operation_id={op}")));

        let ok_ev = AuditEvent::success(op, "backup.full", "Completed");
        assert_eq!(ok_ev.outcome, AuditOutcome::Success);
        assert!(ok_ev.error_code.is_none());

        let fail_ev = AuditEvent::failure(op, "backup.full", "E_DISK", "Insufficient disk");
        assert_eq!(fail_ev.outcome, AuditOutcome::Failure);
        assert_eq!(fail_ev.error_code.as_deref(), Some("E_DISK"));
    }

    #[test]
    fn i18n_locale_parsing_and_all_message_keys_have_en_and_de() {
        assert_eq!(Locale::default(), Locale::En);
        assert_eq!(Locale::parse_or_default("en"), Locale::En);
        assert_eq!(Locale::parse_or_default("en-US"), Locale::En);
        assert_eq!(Locale::parse_or_default("de"), Locale::De);
        assert_eq!(Locale::parse_or_default("de-DE"), Locale::De);
        assert_eq!(Locale::parse_or_default("de_AT"), Locale::De);
        assert_eq!(Locale::parse_or_default("fr-FR"), Locale::En);
        assert_eq!(Locale::parse_or_default(""), Locale::En);
        assert_eq!(Locale::En.code(), "en");
        assert_eq!(Locale::De.code(), "de");

        let all_keys = [
            MessageKey::WormLevelVerified,
            MessageKey::WormLevelConfigured,
            MessageKey::WormLevelSnapshotProtected,
            MessageKey::WormLevelStandard,
            MessageKey::SelfTestPassed,
            MessageKey::NextStepCheckLogs,
            MessageKey::NextStepCheckTailscale,
            MessageKey::NextStepCheckWormConfig,
            MessageKey::NextStepCheckMssqlAuth,
        ];
        for key in all_keys {
            let en = translate(Locale::En, key);
            let de = translate(Locale::De, key);
            assert!(!en.is_empty());
            assert!(!de.is_empty());
            assert_ne!(en, de);
        }
    }

    #[test]
    fn instance_normalization_and_hotspare_collision_guard_work() {
        let a = normalize_db_instance_key(DatabaseEngine::MsSql, "127.0.0.1", None, None);
        let b = normalize_db_instance_key(DatabaseEngine::MsSql, "(LOCAL)", Some(1433), None);
        assert_eq!(a, b);
        assert_eq!(
            normalize_db_instance_key(DatabaseEngine::PostgreSql, "::1", Some(0), None),
            normalize_db_instance_key(DatabaseEngine::PostgreSql, "localhost", None, None)
        );
        assert_eq!(
            normalize_db_instance_key(DatabaseEngine::MsSql, ".", None, Some("WAWI")).2,
            0
        );

        assert!(
            evaluate_hotspare_source_collision(DatabaseEngine::MsSql, false, &[], "Sales", None)
                .is_none()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::MsSql,
                true,
                &[],
                "Sales",
                Some("Sales_SB")
            )
            .is_some()
        );
        assert!(
            evaluate_hotspare_source_collision(DatabaseEngine::MsSql, false, &["ERP"], "*", None)
                .is_some()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::MsSql,
                false,
                &["Sales"],
                "*",
                Some("Mirror")
            )
            .is_none()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::MsSql,
                false,
                &["mirror_sales"],
                "*",
                Some("Mirror")
            )
            .is_some()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::PostgreSql,
                false,
                &["mirror_sales"],
                "*",
                Some("Mirror")
            )
            .is_none()
        );
        assert!(
            evaluate_hotspare_source_collision(DatabaseEngine::MsSql, false, &["ERP"], "erp", None)
                .is_some()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::PostgreSql,
                false,
                &["Sales"],
                "sales",
                None
            )
            .is_none()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::PostgreSql,
                false,
                &["Sales"],
                "Sales",
                None
            )
            .is_some()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::MsSql,
                false,
                &["ERP"],
                "Sales",
                None
            )
            .is_none()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::MsSql,
                false,
                &["ERP"],
                "ERP",
                Some("ERP_Standby")
            )
            .is_none()
        );
        assert!(db_names_match(DatabaseEngine::MsSql, "Sales", "sales"));
        assert!(!db_names_match(
            DatabaseEngine::PostgreSql,
            "Sales",
            "sales"
        ));
        assert!(db_names_match(DatabaseEngine::PostgreSql, "Sales", "Sales"));

        use chrono::TimeZone as _;
        let t0 = Utc.with_ymd_and_hms(2026, 3, 29, 0, 40, 0).unwrap();
        let t1 = Utc.with_ymd_and_hms(2026, 3, 29, 0, 50, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2026, 3, 29, 1, 20, 0).unwrap();
        let t3 = Utc.with_ymd_and_hms(2026, 3, 29, 1, 30, 0).unwrap();
        let wins = [(t0, t1, Some(60)), (t2, t3, Some(120))];
        assert_eq!(
            select_stopat_offset_minutes(&wins, Some(t0), None),
            (Some(60), false)
        );
        assert_eq!(
            select_stopat_offset_minutes(
                &wins,
                Some(Utc.with_ymd_and_hms(2026, 3, 29, 1, 5, 0).unwrap()),
                None
            ),
            (Some(60), true)
        );
        assert_eq!(
            select_stopat_offset_minutes(&wins, Some(t2), Some(180)),
            (Some(180), false)
        );
        assert_eq!(
            select_stopat_offset_minutes(&wins, None, None),
            (Some(120), false)
        );
    }

    #[test]
    fn manifest_validate_enforces_size_epoch_and_engine_bounds() {
        let now = Utc::now();
        let id = BackupId::new();
        let base = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
            engine: DatabaseEngine::MsSql,
            database_name: "Orders".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "orders.7z".to_string(),
            archive_size_bytes: i64::MAX as u64,
            archive_sha256: "a".repeat(64),
            original_file_name: "orders.bak".to_string(),
            original_size_bytes: i64::MAX as u64,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 1,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        assert!(base.validate().is_ok());

        let mut bad_arch_max = base.clone();
        bad_arch_max.archive_size_bytes = i64::MAX as u64 + 1;
        assert!(bad_arch_max.validate().is_err());

        let mut bad_orig_zero = base.clone();
        bad_orig_zero.original_size_bytes = 0;
        assert!(bad_orig_zero.validate().is_err());

        let mut bad_orig_max = base.clone();
        bad_orig_max.original_size_bytes = i64::MAX as u64 + 1;
        assert!(bad_orig_max.validate().is_err());

        let mut bad_epoch = base.clone();
        bad_epoch.created_at_epoch += 1;
        assert!(bad_epoch.validate().is_err());

        let mut bad_pg_lsn = base.clone();
        bad_pg_lsn.engine = DatabaseEngine::PostgreSql;
        bad_pg_lsn.mssql_lsn = Some(MsSqlLsnMetadata {
            backup_set_guid: "guid-1".to_string(),
            first_lsn: "10".to_string(),
            last_lsn: "20".to_string(),
            checkpoint_lsn: "15".to_string(),
            database_backup_lsn: "0".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            is_damaged: false,
            backup_start_utc: Some(now),
            backup_finish_utc: Some(now),
            server_utc_offset_minutes: Some(0),
            logical_files: Vec::new(),
            has_backup_checksums: Some(true),
        });
        assert!(bad_pg_lsn.validate().is_err());

        // PgPitrMetadata validation: reject on MS SQL, Diff, timeline 0, bad segsize, mismatched kind/timeline/hex
        let mut mssql_with_pitr = base.clone();
        mssql_with_pitr.original_size_bytes = 4096;
        mssql_with_pitr.archive_size_bytes = 2048;
        mssql_with_pitr.pg_pitr = Some(PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("000000010000000000000002".to_string()),
            stop_wal: Some("000000010000000000000003".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: Some(4096 + 4096),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        assert!(mssql_with_pitr.validate().is_err());

        let mut pg_full = mssql_with_pitr;
        pg_full.engine = DatabaseEngine::PostgreSql;
        assert!(pg_full.validate().is_ok());

        for ok_total in [pg_full.original_size_bytes, i64::MAX as u64] {
            let mut m = pg_full.clone();
            m.pg_pitr.as_mut().unwrap().total_uncompressed_bytes = Some(ok_total);
            assert!(
                m.validate().is_ok(),
                "expected total_uncompressed_bytes {ok_total} to pass"
            );
        }

        for bad_total in [0u64, pg_full.original_size_bytes - 1, (i64::MAX as u64) + 1] {
            let mut m = pg_full.clone();
            m.pg_pitr.as_mut().unwrap().total_uncompressed_bytes = Some(bad_total);
            assert!(
                m.validate().is_err(),
                "expected total_uncompressed_bytes {bad_total} to fail"
            );
        }

        let mut pg_zero_tl = pg_full.clone();
        pg_zero_tl.pg_pitr.as_mut().unwrap().timeline_id = 0;
        assert!(pg_zero_tl.validate().is_err());

        for bad_segsize in [0u64, 512 * 1024, 3 * 1024 * 1024, 2 * 1024 * 1024 * 1024] {
            let mut m = pg_full.clone();
            m.pg_pitr.as_mut().unwrap().wal_segsize_bytes = Some(bad_segsize);
            assert!(
                m.validate().is_err(),
                "expected segsize {bad_segsize} to fail"
            );
        }
        for ok_segsize in [1024 * 1024, 16 * 1024 * 1024, 1024 * 1024 * 1024] {
            let mut m = pg_full.clone();
            m.pg_pitr.as_mut().unwrap().wal_segsize_bytes = Some(ok_segsize);
            assert!(
                m.validate().is_ok(),
                "expected segsize {ok_segsize} to pass"
            );
        }

        let mut pg_full_missing_stop = pg_full.clone();
        pg_full_missing_stop.pg_pitr.as_mut().unwrap().stop_wal = None;
        assert!(pg_full_missing_stop.validate().is_err());

        let mut pg_full_extra_wal = pg_full.clone();
        pg_full_extra_wal.pg_pitr.as_mut().unwrap().wal_segment_name =
            Some("000000010000000000000002".to_string());
        assert!(pg_full_extra_wal.validate().is_err());

        let mut pg_full_extra_aux = pg_full.clone();
        pg_full_extra_aux
            .pg_pitr
            .as_mut()
            .unwrap()
            .auxiliary_file_name = Some("00000001.history".to_string());
        assert!(pg_full_extra_aux.validate().is_err());

        // Test BOTH wrong length AND 24-char non-hex (kills `||` -> `&&` in `validate_pg_wal_hex`)!
        let mut pg_full_bad_len = pg_full.clone();
        pg_full_bad_len.pg_pitr.as_mut().unwrap().start_wal = Some("short".to_string());
        assert!(pg_full_bad_len.validate().is_err());

        let mut pg_full_non_hex = pg_full.clone();
        pg_full_non_hex.pg_pitr.as_mut().unwrap().start_wal =
            Some("0000000100000000000000ZZ".to_string());
        assert!(pg_full_non_hex.validate().is_err());

        let mut pg_full_wrong_tl = pg_full.clone();
        pg_full_wrong_tl.pg_pitr.as_mut().unwrap().stop_wal =
            Some("000000020000000000000003".to_string());
        assert!(pg_full_wrong_tl.validate().is_err());

        let mut pg_diff = pg_full.clone();
        pg_diff.backup_kind = BackupKind::Diff;
        assert!(pg_diff.validate().is_err());

        let mut pg_log = pg_full.clone();
        pg_log.backup_kind = BackupKind::Log;
        pg_log.pg_pitr = Some(PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000000000004".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: None,
            last_commit_utc: Some(now),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        assert!(pg_log.validate().is_ok());

        let mut pg_log_with_total = pg_log.clone();
        pg_log_with_total
            .pg_pitr
            .as_mut()
            .unwrap()
            .total_uncompressed_bytes = Some(pg_log.original_size_bytes);
        assert!(pg_log_with_total.validate().is_err());

        // Valid auxiliary `.history` and `.backup` files + negative validation guards
        let mut pg_hist = pg_log.clone();
        pg_hist.pg_pitr = Some(PgPitrMetadata {
            timeline_id: 2,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: None,
            auxiliary_file_name: Some("00000002.history".to_string()),
            wal_segsize_bytes: None,
            last_commit_utc: None,
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        assert!(pg_hist.validate().is_ok());

        let mut pg_hist_wrong_tl = pg_hist.clone();
        pg_hist_wrong_tl
            .pg_pitr
            .as_mut()
            .unwrap()
            .auxiliary_file_name = Some("00000001.history".to_string());
        assert!(pg_hist_wrong_tl.validate().is_err());

        let mut pg_hist_bad_hex = pg_hist.clone();
        pg_hist_bad_hex
            .pg_pitr
            .as_mut()
            .unwrap()
            .auxiliary_file_name = Some("0000000Z.history".to_string());
        assert!(pg_hist_bad_hex.validate().is_err());

        let mut pg_hist_short = pg_hist.clone();
        pg_hist_short.pg_pitr.as_mut().unwrap().auxiliary_file_name =
            Some("0002.history".to_string());
        assert!(pg_hist_short.validate().is_err());

        let mut pg_bkp = pg_log.clone();
        pg_bkp.pg_pitr = Some(PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: None,
            auxiliary_file_name: Some("0000000100001234000055CD.007C9330.backup".to_string()),
            wal_segsize_bytes: None,
            last_commit_utc: None,
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        assert!(pg_bkp.validate().is_ok());
        let mut pg_partial = pg_bkp.clone();
        pg_partial.pg_pitr.as_mut().unwrap().auxiliary_file_name =
            Some("0000000100001234000055CD.partial".to_string());
        assert!(pg_partial.validate().is_ok());

        for bad_aux in [
            "0000000200001234000055CD.partial",
            "55CD.partial",
            "0000000100001234000055CD.007C.backup",
            "0000000100001234000055CD.007C933Z.backup",
            "0000000200001234000055CD.007C9330.backup",
            "0000000100001234000055CD.backup",
            "random.txt",
        ] {
            let mut m = pg_bkp.clone();
            m.pg_pitr.as_mut().unwrap().auxiliary_file_name = Some(bad_aux.to_string());
            assert!(m.validate().is_err(), "expected aux {bad_aux:?} to fail");
        }

        let mut pg_log_missing_wal = pg_log.clone();
        pg_log_missing_wal
            .pg_pitr
            .as_mut()
            .unwrap()
            .wal_segment_name = None;
        assert!(pg_log_missing_wal.validate().is_err());

        let mut pg_log_both = pg_log.clone();
        pg_log_both.pg_pitr.as_mut().unwrap().auxiliary_file_name =
            Some("00000001.history".to_string());
        assert!(pg_log_both.validate().is_err());

        let mut pg_log_with_start = pg_log.clone();
        pg_log_with_start.pg_pitr.as_mut().unwrap().start_wal =
            Some("000000010000000000000002".to_string());
        assert!(pg_log_with_start.validate().is_err());

        let mut pg_log_with_stop = pg_log.clone();
        pg_log_with_stop.pg_pitr.as_mut().unwrap().stop_wal =
            Some("000000010000000000000003".to_string());
        assert!(pg_log_with_stop.validate().is_err());

        let mut pg_log_bad_tl = pg_log;
        pg_log_bad_tl.pg_pitr.as_mut().unwrap().wal_segment_name =
            Some("000000020000000000000004".to_string());
        assert!(pg_log_bad_tl.validate().is_err());
    }

    #[test]
    fn evaluate_hotspare_source_collision_treats_blank_source_as_wildcard() {
        assert!(
            evaluate_hotspare_source_collision(DatabaseEngine::MsSql, false, &["ERP"], "", None,)
                .is_some()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::MsSql,
                false,
                &["ERP"],
                "   ",
                Some("ERP_SB"),
            )
            .is_none()
        );
        assert!(
            evaluate_hotspare_source_collision(
                DatabaseEngine::MsSql,
                false,
                &["Standby_ERP"],
                "   ",
                Some("Standby"),
            )
            .is_some()
        );
    }

    #[test]
    fn db_name_key_and_source_id_key_respect_engine_case_rules() {
        assert_eq!(db_name_key(DatabaseEngine::MsSql, " SalesDb "), "salesdb");
        assert_eq!(db_name_key(DatabaseEngine::PostgreSql, " Shop "), "Shop");
        assert_ne!(
            db_name_key(DatabaseEngine::PostgreSql, "Shop"),
            db_name_key(DatabaseEngine::PostgreSql, "shop")
        );
        assert_eq!(
            source_id_key(DatabaseEngine::MsSql, "MSSQL:Srv1:1433:-:Sales"),
            "mssql:srv1:1433:-:sales"
        );
        assert_eq!(
            source_id_key(DatabaseEngine::PostgreSql, "Postgres:Srv1:5432:-:Shop"),
            "postgres:srv1:5432:-:Shop"
        );
        assert_ne!(
            source_id_key(DatabaseEngine::PostgreSql, "postgres:srv1:5432:-:Shop"),
            source_id_key(DatabaseEngine::PostgreSql, "postgres:srv1:5432:-:shop")
        );
        assert_eq!(
            source_id_key(DatabaseEngine::PostgreSql, " PlainPg "),
            "PlainPg"
        );
    }

    #[test]
    fn normalize_db_instance_key_ignores_instance_name_for_postgres() {
        let with_inst = normalize_db_instance_key(
            DatabaseEngine::PostgreSql,
            "127.0.0.1",
            None,
            Some("SQLEXPRESS"),
        );
        let without_inst =
            normalize_db_instance_key(DatabaseEngine::PostgreSql, "localhost", Some(5432), None);
        assert_eq!(with_inst, without_inst);
        assert_eq!(with_inst.3, "");

        let mssql_with =
            normalize_db_instance_key(DatabaseEngine::MsSql, "127.0.0.1", None, Some("SQL2022"));
        assert_eq!(mssql_with.2, 0);
        assert_eq!(mssql_with.3, "sql2022");
    }

    #[test]
    fn smb_transport_encryption_and_remote_verify_mode_single_source_of_truth() {
        // Parse & as_str coverage (kills core mutants)
        assert_eq!(
            SmbTransportEncryption::parse_or_default("auto_in_tailscale"),
            SmbTransportEncryption::AutoInTailscale
        );
        assert_eq!(
            SmbTransportEncryption::parse_or_default("  AUTO_IN_TAILSCALE "),
            SmbTransportEncryption::AutoInTailscale
        );
        assert_eq!(
            SmbTransportEncryption::parse_or_default("required"),
            SmbTransportEncryption::Required
        );
        assert_eq!(
            SmbTransportEncryption::parse_or_default("other"),
            SmbTransportEncryption::Required
        );
        assert_eq!(SmbTransportEncryption::Required.as_str(), "required");
        assert_eq!(
            SmbTransportEncryption::AutoInTailscale.as_str(),
            "auto_in_tailscale"
        );

        assert_eq!(
            RemoteVerifyMode::parse_or_default("size_and_manifest_only"),
            RemoteVerifyMode::SizeAndManifestOnly
        );
        assert_eq!(
            RemoteVerifyMode::parse_or_default(" SIZE_AND_MANIFEST_ONLY "),
            RemoteVerifyMode::SizeAndManifestOnly
        );
        assert_eq!(
            RemoteVerifyMode::parse_or_default("full_sha256"),
            RemoteVerifyMode::FullSha256
        );
        assert_eq!(
            RemoteVerifyMode::parse_or_default("unknown"),
            RemoteVerifyMode::FullSha256
        );
        assert_eq!(RemoteVerifyMode::FullSha256.as_str(), "full_sha256");
        assert_eq!(
            RemoteVerifyMode::SizeAndManifestOnly.as_str(),
            "size_and_manifest_only"
        );

        // Policy validation matrix
        assert!(
            validate_smb_transport_encryption_policy(
                NetworkProfile::OfflineLan,
                SmbTransportEncryption::Required,
                true,
                false,
            )
            .is_ok()
        );
        assert!(
            validate_smb_transport_encryption_policy(
                NetworkProfile::TailscaleStrict,
                SmbTransportEncryption::AutoInTailscale,
                true,
                true,
            )
            .is_ok()
        );
        assert!(
            validate_smb_transport_encryption_policy(
                NetworkProfile::TailscaleStrict,
                SmbTransportEncryption::AutoInTailscale,
                false,
                false,
            )
            .is_ok()
        );
        assert!(
            validate_smb_transport_encryption_policy(
                NetworkProfile::OfflineLan,
                SmbTransportEncryption::AutoInTailscale,
                true,
                true,
            )
            .unwrap_err()
            .contains("tailscale_strict")
        );
        assert!(
            validate_smb_transport_encryption_policy(
                NetworkProfile::TailscaleStrict,
                SmbTransportEncryption::AutoInTailscale,
                true,
                false,
            )
            .unwrap_err()
            .contains("literal Tailscale IP")
        );

        // Runtime require_encryption decision derived from the same policy
        assert!(!smb_transport_requires_encryption(
            NetworkProfile::TailscaleStrict,
            SmbTransportEncryption::AutoInTailscale,
            true,
        ));
        assert!(smb_transport_requires_encryption(
            NetworkProfile::TailscaleStrict,
            SmbTransportEncryption::Required,
            true,
        ));
        assert!(smb_transport_requires_encryption(
            NetworkProfile::OfflineLan,
            SmbTransportEncryption::AutoInTailscale,
            true,
        ));
        assert!(smb_transport_requires_encryption(
            NetworkProfile::TailscaleStrict,
            SmbTransportEncryption::AutoInTailscale,
            false,
        ));
    }

    #[test]
    fn lzlab_types_validation_and_space_formulas_are_exact() {
        // ArchiveCodec
        assert_eq!(ArchiveCodec::SevenZip.as_str(), "seven_zip");
        assert_eq!(ArchiveCodec::Zip.as_str(), "zip");
        assert_eq!(ArchiveCodec::None.as_str(), "none");
        assert_eq!(ArchiveCodec::LzLabV1.as_str(), "lzlab_v1");
        assert_eq!(ArchiveCodec::SevenZip.file_extension(), Some("7z"));
        assert_eq!(ArchiveCodec::Zip.file_extension(), Some("zip"));
        assert_eq!(ArchiveCodec::None.file_extension(), None);
        assert_eq!(ArchiveCodec::LzLabV1.file_extension(), Some("lzl"));
        assert_eq!(ArchiveCodec::default(), ArchiveCodec::SevenZip);

        // LzLabProfile
        assert_eq!(LzLabProfile::default(), LzLabProfile::Compact);
        assert_eq!(LzLabProfile::Compact.as_str(), "compact");
        assert_eq!(LzLabProfile::Lean.as_str(), "lean");
        assert_eq!(LzLabProfile::Ratio.as_str(), "ratio");
        assert_eq!(LzLabProfile::parse_or_default(" LEAN "), LzLabProfile::Lean);
        assert_eq!(LzLabProfile::parse_or_default("Ratio"), LzLabProfile::Ratio);
        assert_eq!(
            LzLabProfile::parse_or_default("compact"),
            LzLabProfile::Compact
        );
        assert_eq!(
            LzLabProfile::parse_or_default("unknown"),
            LzLabProfile::Compact
        );

        // RecoverySidecarFormat & RecoveryProtectionStatus
        assert_eq!(RecoverySidecarFormat::Lzrf01.as_str(), "LZRF01");
        assert_eq!(RecoverySidecarFormat::Lzlr01.as_str(), "LZLR01");
        assert_eq!(RecoverySidecarFormat::Lzrf01.file_extension(), "lzf");
        assert_eq!(RecoverySidecarFormat::Lzlr01.file_extension(), "lzr");
        assert_eq!(RecoverySidecarFormat::Lzlr02.as_str(), "LZLR02");
        assert_eq!(RecoverySidecarFormat::Lzlr02.file_extension(), "lzr");
        assert_eq!(
            serde_json::to_string(&RecoverySidecarFormat::Lzrf01).unwrap(),
            "\"LZRF01\""
        );
        assert_eq!(
            serde_json::to_string(&RecoverySidecarFormat::Lzlr01).unwrap(),
            "\"LZLR01\""
        );
        assert_eq!(
            RecoveryProtectionStatus::default(),
            RecoveryProtectionStatus::Verified
        );
        assert_eq!(RecoveryProtectionStatus::Verified.as_str(), "verified");
        assert_eq!(RecoveryProtectionStatus::Degraded.as_str(), "degraded");
        assert_eq!(RecoveryProtectionStatus::Pending.as_str(), "pending");
        assert_eq!(RecoveryProtectionStatus::Missing.as_str(), "missing");

        // SHA-256 hex validator
        assert!(is_valid_sha256_hex(&"a".repeat(64)));
        assert!(is_valid_sha256_hex(&"0123456789ABCDEF".repeat(4)));
        assert!(!is_valid_sha256_hex(&"a".repeat(63)));
        assert!(!is_valid_sha256_hex(&"a".repeat(65)));
        assert!(!is_valid_sha256_hex(&format!("{}g", "a".repeat(63))));

        // Parity K helpers
        for k in LZLAB_ALLOWED_PARITY_K {
            assert!(is_valid_lzlab_parity_k(k));
            assert!(lzlab_parity_overhead_bps(k) > 0);
        }
        assert_eq!(lzlab_parity_overhead_bps(8), 2520);
        assert_eq!(lzlab_parity_overhead_bps(16), 1260);
        assert_eq!(lzlab_parity_overhead_bps(32), 640);
        assert_eq!(lzlab_parity_overhead_bps(64), 325);
        for bad_k in [0u8, 1, 4, 7, 15, 24, 31, 33, 63, 65, 128] {
            assert!(!is_valid_lzlab_parity_k(bad_k));
            assert_eq!(lzlab_parity_overhead_bps(bad_k), 0);
        }

        // Single Source of Truth job settings validation
        assert!(validate_lzlab_job_settings(false, 3, None).is_ok());
        assert!(validate_lzlab_job_settings(true, 0, Some(32)).is_err());
        assert!(validate_lzlab_job_settings(true, 20, Some(32)).is_err());
        assert!(validate_lzlab_job_settings(true, 1, Some(32)).is_ok());
        assert!(validate_lzlab_job_settings(true, 19, Some(32)).is_ok());
        assert!(validate_lzlab_job_settings(false, 3, Some(32)).is_ok());
        assert!(validate_lzlab_job_settings(false, 3, Some(12)).is_err());
        assert!(validate_lzlab_job_settings(true, 2, Some(12)).is_err());

        // Exact .lzf size formula (K=32, 1 group = 16 MiB):
        // G = 1, N = 80 + 32 = 112, size = 2*112 + 1*(1048576 + 512*34) = 224 + 1065984 = 1066208
        assert!(estimate_lzlab_lzf_bytes(0, 32).is_err());
        assert!(estimate_lzlab_lzf_bytes(1024, 12).is_err());
        assert_eq!(estimate_lzlab_lzf_bytes(1, 32).unwrap(), 1_066_208);
        assert_eq!(
            estimate_lzlab_lzf_bytes(32 * LZLAB_ROW_BYTES, 32).unwrap(),
            1_066_208
        );
        // Crossing 16 MiB -> 2 groups: N = 80 + 64 = 144, size = 288 + 2*1065984 = 2132256
        assert_eq!(
            estimate_lzlab_lzf_bytes(32 * LZLAB_ROW_BYTES + 1, 32).unwrap(),
            2_132_256
        );
        // 140 GiB archive with K=32 fits comfortably within 64 MiB index limit (~8.9 GiB sidecar)
        let lzf_140g = estimate_lzlab_lzf_bytes(140 * GIB, 32).unwrap();
        assert!(lzf_140g > 8 * GIB && lzf_140g < 10 * GIB);
        // Exceeding 64 MiB index ceiling must error cleanly
        let huge_groups = (LZLAB_MAX_INDEX_BYTES / 32) + 10;
        let huge_archive = huge_groups * 8 * LZLAB_ROW_BYTES;
        assert!(estimate_lzlab_lzf_bytes(huge_archive, 8).is_err());
        assert!(estimate_lzlab_lzf_bytes(u64::MAX, 8).is_err());

        // Conservative .lzl + .lzr upper bounds
        assert!(estimate_lzlab_lzl_and_lzr_upper_bounds(1024, 12).is_err());
        let (a0, r0) = estimate_lzlab_lzl_and_lzr_upper_bounds(0, 32).unwrap();
        assert_eq!(a0, 20);
        // G = 1, B = 0 -> N = 80 + 32 = 112 -> R = 224 + 1065984 = 1066208
        assert_eq!(r0, 1_066_208);
        // 4 MiB exact -> B = 1, A_max = 20 + 4 MiB + 17 = 4_194_341, G = 1, N = 80 + 36 + 32 = 148
        let (a4m, r4m) = estimate_lzlab_lzl_and_lzr_upper_bounds(LZLAB_BLOCK_BYTES, 32).unwrap();
        assert_eq!(a4m, 20 + LZLAB_BLOCK_BYTES + 17);
        assert_eq!(r4m, 2 * 148 + (1_048_576 + 512 * 34));
        // 4 MiB + 1 -> B = 2
        let (a4m1, _) = estimate_lzlab_lzl_and_lzr_upper_bounds(LZLAB_BLOCK_BYTES + 1, 32).unwrap();
        assert_eq!(a4m1, 20 + LZLAB_BLOCK_BYTES + 1 + 34);
        // 140 GiB source with K=32 fits within 64 MiB index ceiling
        let (a140g, r140g) = estimate_lzlab_lzl_and_lzr_upper_bounds(140 * GIB, 32).unwrap();
        assert!(a140g > 140 * GIB);
        assert!(r140g > 8 * GIB && r140g < 10 * GIB);
        // Huge source exceeding 64 MiB index ceiling or overflowing u64 must error cleanly
        let huge_src = ((LZLAB_MAX_INDEX_BYTES / 36) + 10) * LZLAB_BLOCK_BYTES;
        assert!(estimate_lzlab_lzl_and_lzr_upper_bounds(huge_src, 32).is_err());
        assert!(estimate_lzlab_lzl_and_lzr_upper_bounds(u64::MAX, 32).is_err());
    }

    #[test]
    fn manifest_v1_v2_codec_and_recovery_sidecar_validation() {
        // V1 stays bit-identical without V2 keys
        let v1 = valid_manifest();
        assert!(v1.validate().is_ok());
        assert_eq!(v1.effective_codec(), ArchiveCodec::SevenZip);
        let v1_json = serde_json::to_string(&v1).unwrap();
        assert!(!v1_json.contains("archive_codec"));
        assert!(!v1_json.contains("original_sha256"));
        assert!(!v1_json.contains("recovery_sidecar"));

        // V1 effective_codec recognizes .zip and raw, but NEVER guesses LzLabV1 from extension
        let mut v1_zip = v1.clone();
        v1_zip.archive_file_name = "db.zip".to_string();
        assert_eq!(v1_zip.effective_codec(), ArchiveCodec::Zip);
        let mut v1_raw = v1.clone();
        v1_raw.archive_file_name = "db.bak".to_string();
        assert_eq!(v1_raw.effective_codec(), ArchiveCodec::None);
        let mut v1_lzl = v1.clone();
        v1_lzl.archive_file_name = "db.lzl".to_string();
        assert_eq!(v1_lzl.effective_codec(), ArchiveCodec::None);

        // V1 rejects any V2 field
        let mut bad_v1_codec = v1.clone();
        bad_v1_codec.archive_codec = Some(ArchiveCodec::SevenZip);
        assert!(bad_v1_codec.validate().is_err());
        let mut bad_v1_orig = v1.clone();
        bad_v1_orig.original_sha256 = Some("b".repeat(64));
        assert!(bad_v1_orig.validate().is_err());
        let mut bad_v1_sc = v1.clone();
        bad_v1_sc.recovery_sidecar = Some(RecoverySidecarMetadata {
            file_name: format!("{}.lzf", v1.archive_file_name),
            size_bytes: 1024,
            sha256: "c".repeat(64),
            format: RecoverySidecarFormat::Lzrf01,
            parity_k: 32,
            tool_version: "0.5.0".to_string(),
            tool_sha256: None,
            status: RecoveryProtectionStatus::Verified,
        });
        assert!(bad_v1_sc.validate().is_err());

        // Unsupported schema version
        let mut bad_ver = v1.clone();
        bad_ver.schema_version = 3;
        assert!(bad_ver.validate().is_err());

        // Valid V2 encrypted 7z + .lzf (LZRF01)
        let mut v2_7z = v1.clone();
        v2_7z.schema_version = MANIFEST_SCHEMA_VERSION_V2;
        v2_7z.archive_codec = Some(ArchiveCodec::SevenZip);
        v2_7z.original_sha256 = Some("b".repeat(64));
        v2_7z.recovery_sidecar = Some(RecoverySidecarMetadata {
            file_name: format!("{}.lzf", v2_7z.archive_file_name),
            size_bytes: 1_066_208,
            sha256: "c".repeat(64),
            format: RecoverySidecarFormat::Lzrf01,
            parity_k: 32,
            tool_version: "0.5.0".to_string(),
            tool_sha256: Some("d".repeat(64)),
            status: RecoveryProtectionStatus::Verified,
        });
        assert!(v2_7z.validate().is_ok());
        let roundtrip: BackupManifest =
            serde_json::from_str(&serde_json::to_string(&v2_7z).unwrap()).unwrap();
        assert_eq!(roundtrip, v2_7z);

        // Valid V2 unencrypted .lzl + .lzr (LZLR01)
        let mut v2_lzl = v1.clone();
        v2_lzl.schema_version = MANIFEST_SCHEMA_VERSION_V2;
        v2_lzl.archive_file_name = "eazybusiness_full_20261220T010000Z_01.lzl".to_string();
        v2_lzl.encrypted = false;
        v2_lzl.header_encrypted = false;
        v2_lzl.compression_level = 2;
        v2_lzl.archive_codec = Some(ArchiveCodec::LzLabV1);
        v2_lzl.original_sha256 = Some("e".repeat(64));
        v2_lzl.recovery_sidecar = Some(RecoverySidecarMetadata {
            file_name: "eazybusiness_full_20261220T010000Z_01.lzr".to_string(),
            size_bytes: 1_066_208,
            sha256: "f".repeat(64),
            format: RecoverySidecarFormat::Lzlr01,
            parity_k: 32,
            tool_version: "0.5.0".to_string(),
            tool_sha256: None,
            status: RecoveryProtectionStatus::Verified,
        });
        assert_eq!(v2_lzl.effective_codec(), ArchiveCodec::LzLabV1);
        assert!(v2_lzl.validate().is_ok());

        // Valid V2 encrypted .lzl + .lzr (LZLR02)
        let mut v2_sealed = v2_lzl.clone();
        v2_sealed.encrypted = true;
        v2_sealed.header_encrypted = true;
        v2_sealed.recovery_sidecar.as_mut().unwrap().format = RecoverySidecarFormat::Lzlr02;
        assert!(v2_sealed.validate().is_ok());
        let json = v2_sealed.to_pretty_json().unwrap();
        assert!(json.contains("\"LZLR02\""));
        assert_eq!(BackupManifest::from_json(&json).unwrap(), v2_sealed);
        // The repair format has to match the encryption state in both directions.
        let mut wrong = v2_sealed.clone();
        wrong.recovery_sidecar.as_mut().unwrap().format = RecoverySidecarFormat::Lzlr01;
        assert!(wrong.validate().is_err());
        let mut wrong = v2_lzl.clone();
        wrong.recovery_sidecar.as_mut().unwrap().format = RecoverySidecarFormat::Lzlr02;
        assert!(wrong.validate().is_err());

        // V2 .lzl failure cases (without repair data, so only the flags can be at fault)
        let mut bad_lzl = v2_lzl.clone();
        bad_lzl.recovery_sidecar = None;
        bad_lzl.encrypted = true;
        assert!(bad_lzl.validate().is_err());

        let mut bad_lzl = v2_lzl.clone();
        bad_lzl.recovery_sidecar = None;
        bad_lzl.header_encrypted = true;
        assert!(bad_lzl.validate().is_err());

        let mut bad_lzl = v2_lzl.clone();
        bad_lzl.original_sha256 = None;
        assert!(bad_lzl.validate().is_err());

        let mut bad_lzl = v2_lzl.clone();
        bad_lzl.original_sha256 = Some("not-hex".to_string());
        assert!(bad_lzl.validate().is_err());

        let mut bad_lzl = v2_lzl.clone();
        bad_lzl.archive_file_name = "wrong.7z".to_string();
        assert!(bad_lzl.validate().is_err());

        // Sidecar validation failure cases
        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().file_name = "../escape.lzf".to_string();
        assert!(bad_sc.validate().is_err());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().file_name = bad_sc.archive_file_name.clone();
        assert!(bad_sc.validate().is_err());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().size_bytes = 0;
        assert!(bad_sc.validate().is_err());

        let mut ok_max_sc = v2_7z.clone();
        ok_max_sc.recovery_sidecar.as_mut().unwrap().size_bytes = i64::MAX as u64;
        assert!(ok_max_sc.validate().is_ok());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().size_bytes = i64::MAX as u64 + 1;
        assert!(bad_sc.validate().is_err());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().sha256 = "bad".to_string();
        assert!(bad_sc.validate().is_err());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().parity_k = 12;
        assert!(bad_sc.validate().is_err());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().tool_version = "  ".to_string();
        assert!(bad_sc.validate().is_err());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().tool_sha256 = Some("bad".to_string());
        assert!(bad_sc.validate().is_err());

        let mut bad_sc = v2_7z.clone();
        bad_sc.recovery_sidecar.as_mut().unwrap().file_name = "mismatch.lzr".to_string();
        assert!(bad_sc.validate().is_err());

        // Pairing mismatch: LZLR01 on 7z, LZRF01 on .lzl
        let mut bad_pair_1 = v2_7z.clone();
        bad_pair_1.recovery_sidecar.as_mut().unwrap().format = RecoverySidecarFormat::Lzlr01;
        bad_pair_1.recovery_sidecar.as_mut().unwrap().file_name = "pair.lzr".to_string();
        assert!(bad_pair_1.validate().is_err());

        let mut bad_pair_2 = v2_lzl.clone();
        bad_pair_2.recovery_sidecar.as_mut().unwrap().format = RecoverySidecarFormat::Lzrf01;
        bad_pair_2.recovery_sidecar.as_mut().unwrap().file_name = "pair.lzf".to_string();
        assert!(bad_pair_2.validate().is_err());

        // LZLab 0.7.2 variant & codec checks (kills manifest.rs mutants and verifies backwards compat)
        assert_eq!(v2_7z.effective_lzlab_codec(), None);
        assert_eq!(v2_lzl.effective_lzlab_codec(), Some(LzLabCodec::Zstd));

        let mut v2_lz4 = v2_lzl.clone();
        v2_lz4.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Compact,
            codec: LzLabCodec::Lz4,
        });
        assert_eq!(v2_lz4.effective_lzlab_codec(), Some(LzLabCodec::Lz4));
        assert!(v2_lz4.validate().is_ok());

        let mut v1_bad_var = v1.clone();
        v1_bad_var.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Compact,
            codec: LzLabCodec::Zstd,
        });
        assert!(v1_bad_var.validate().is_err());

        let mut bad_7z_var = v2_7z.clone();
        bad_7z_var.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Compact,
            codec: LzLabCodec::Zstd,
        });
        assert!(bad_7z_var.validate().is_err());

        let mut bad_ratio_lz4 = v2_lzl.clone();
        bad_ratio_lz4.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Ratio,
            codec: LzLabCodec::Lz4,
        });
        assert!(bad_ratio_lz4.validate().is_err());

        let mut ok_ratio_zstd = v2_lzl.clone();
        ok_ratio_zstd.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Ratio,
            codec: LzLabCodec::Zstd,
        });
        assert!(ok_ratio_zstd.validate().is_ok());

        // LZLab 0.7.3–0.7.5 adaptive & hybrid profile validation and LZ4 method gating
        assert_eq!(
            LzLabProfile::parse("adaptive"),
            Some(LzLabProfile::Adaptive)
        );
        assert_eq!(LzLabProfile::parse("hybrid"), Some(LzLabProfile::Hybrid));
        assert_eq!(LzLabProfile::parse("unknown"), None);
        assert_eq!(LzLabProfile::Adaptive.as_str(), "adaptive");
        assert_eq!(LzLabProfile::Hybrid.as_str(), "hybrid");
        assert!(
            !LzLabArchiveVariant {
                profile: LzLabProfile::Compact,
                codec: LzLabCodec::Zstd,
            }
            .requires_lz4_methods()
        );
        assert!(
            !LzLabArchiveVariant {
                profile: LzLabProfile::Adaptive,
                codec: LzLabCodec::ZstdFast1,
            }
            .requires_lz4_methods()
        );
        assert!(
            LzLabArchiveVariant {
                profile: LzLabProfile::Compact,
                codec: LzLabCodec::Lz4,
            }
            .requires_lz4_methods()
        );
        assert!(
            LzLabArchiveVariant {
                profile: LzLabProfile::Hybrid,
                codec: LzLabCodec::Zstd,
            }
            .requires_lz4_methods()
        );
        assert_eq!(v2_7z.effective_lzlab_variant(), None);
        assert_eq!(
            v2_lzl.effective_lzlab_variant(),
            Some(LzLabArchiveVariant {
                profile: LzLabProfile::Compact,
                codec: LzLabCodec::Zstd,
            })
        );

        let file_backup = BackupManifest {
            engine: DatabaseEngine::Files,
            backup_kind: BackupKind::Diff,
            mssql_lsn: None,
            pg_pitr: None,
            ..v2_7z.clone()
        };
        assert!(file_backup.validate().is_ok());
        let log_of_files = BackupManifest {
            backup_kind: BackupKind::Log,
            ..file_backup.clone()
        };
        assert!(log_of_files.validate().is_err());
        let mssql_with_lsn = BackupManifest {
            engine: DatabaseEngine::MsSql,
            mssql_lsn: valid_manifest().mssql_lsn,
            ..file_backup
        };
        let files_with_lsn = BackupManifest {
            engine: DatabaseEngine::Files,
            ..mssql_with_lsn.clone()
        };
        assert!(mssql_with_lsn.validate().is_ok());
        assert!(files_with_lsn.validate().is_err());

        let mut ok_hybrid = v2_lzl.clone();
        ok_hybrid.compression_level = LZLAB_DEFAULT_ZSTD_LEVEL;
        ok_hybrid.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Hybrid,
            codec: LzLabCodec::Zstd,
        });
        assert!(ok_hybrid.validate().is_ok());
        assert_eq!(ok_hybrid.effective_lzlab_variant(), ok_hybrid.lzlab_variant);

        let mut bad_hybrid_level = ok_hybrid.clone();
        bad_hybrid_level.compression_level = 3;
        assert!(bad_hybrid_level.validate().is_err());

        let mut bad_hybrid_codec = ok_hybrid.clone();
        bad_hybrid_codec.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Hybrid,
            codec: LzLabCodec::Lz4,
        });
        assert!(bad_hybrid_codec.validate().is_err());

        let mut ok_adaptive = v2_lzl;
        ok_adaptive.lzlab_variant = Some(LzLabArchiveVariant {
            profile: LzLabProfile::Adaptive,
            codec: LzLabCodec::ZstdFast1,
        });
        assert!(ok_adaptive.validate().is_ok());

        let mut stream_hasher = Sha256StreamHasher::default();
        assert_eq!(stream_hasher.bytes_hashed(), 0);
        stream_hasher.update(b"a");
        stream_hasher.update(b"bc");
        assert_eq!(stream_hasher.bytes_hashed(), 3);
        let (abc_hex, abc_len) = stream_hasher.finalize_hex();
        assert_eq!(abc_len, 3);
        assert_eq!(
            abc_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        assert_eq!(LzLabCodec::parse("zstd"), Some(LzLabCodec::Zstd));
        assert_eq!(LzLabCodec::parse("default"), Some(LzLabCodec::Zstd));
        assert_eq!(LzLabCodec::parse("fast1"), Some(LzLabCodec::ZstdFast1));
        assert_eq!(LzLabCodec::parse("zstd_fast1"), Some(LzLabCodec::ZstdFast1));
        assert_eq!(LzLabCodec::parse("-1"), Some(LzLabCodec::ZstdFast1));
        assert_eq!(LzLabCodec::parse("lz4"), Some(LzLabCodec::Lz4));
        assert_eq!(LzLabCodec::parse("nope"), None);
        assert_eq!(LzLabCodec::parse_or_default("nope"), LzLabCodec::Zstd);
        assert_eq!(LzLabCodec::Zstd.as_str(), "zstd");
        assert_eq!(LzLabCodec::ZstdFast1.as_str(), "zstd_fast1");
        assert_eq!(LzLabCodec::Lz4.as_str(), "lz4");
        assert_eq!(LzLabCodec::Zstd.cli_token(2), "2");
        assert_eq!(LzLabCodec::ZstdFast1.cli_token(2), "fast1");
        assert_eq!(LzLabCodec::Lz4.cli_token(2), "lz4");
        assert!(!LzLabCodec::Zstd.requires_lz4_methods());
        assert!(!LzLabCodec::ZstdFast1.requires_lz4_methods());
        assert!(LzLabCodec::Lz4.requires_lz4_methods());

        assert!(
            validate_lzlab_job_settings_with_codec(
                true,
                LzLabProfile::Ratio,
                LzLabCodec::Lz4,
                2,
                Some(32),
            )
            .is_err()
        );
        assert!(
            validate_lzlab_job_settings_with_codec(
                true,
                LzLabProfile::Hybrid,
                LzLabCodec::Zstd,
                2,
                Some(32),
            )
            .is_ok()
        );
        assert!(
            validate_lzlab_job_settings_with_codec(
                true,
                LzLabProfile::Hybrid,
                LzLabCodec::Zstd,
                3,
                Some(32),
            )
            .is_err()
        );
        assert!(
            validate_lzlab_job_settings_with_codec(
                true,
                LzLabProfile::Hybrid,
                LzLabCodec::Lz4,
                2,
                Some(32),
            )
            .is_err()
        );
        assert!(
            validate_lzlab_job_settings_with_codec(
                true,
                LzLabProfile::Adaptive,
                LzLabCodec::ZstdFast1,
                2,
                Some(32),
            )
            .is_ok()
        );
        assert!(
            validate_lzlab_job_settings_with_codec(
                true,
                LzLabProfile::Compact,
                LzLabCodec::Lz4,
                2,
                Some(32),
            )
            .is_ok()
        );
        assert!(
            validate_lzlab_job_settings_with_codec(
                true,
                LzLabProfile::Lean,
                LzLabCodec::ZstdFast1,
                2,
                Some(32),
            )
            .is_ok()
        );
    }

    #[test]
    fn lzlab_plain_and_utf16_profiles_roundtrip_and_check_their_codec() {
        for (profile, name) in [
            (LzLabProfile::Plain, "plain"),
            (LzLabProfile::Utf16, "utf16"),
        ] {
            assert_eq!(profile.as_str(), name);
            assert_eq!(LzLabProfile::parse(name), Some(profile));
            assert_eq!(
                serde_json::to_string(&profile).unwrap(),
                format!("\"{name}\"")
            );
            assert_eq!(profile.codec_conflict(LzLabCodec::Zstd), None);
            assert_eq!(profile.codec_conflict(LzLabCodec::ZstdFast1), None);
        }
        assert_eq!(LzLabProfile::Plain.codec_conflict(LzLabCodec::Lz4), None);
        let conflict = LzLabProfile::Utf16.codec_conflict(LzLabCodec::Lz4).unwrap();
        assert!(conflict.contains("utf16"));
        for codec in [LzLabCodec::ZstdFast1, LzLabCodec::Lz4] {
            assert!(LzLabProfile::Ratio.codec_conflict(codec).is_some());
        }
    }
}
