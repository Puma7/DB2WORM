use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Timelike, Utc};
use db2worm_archiver::{LzLabArchiver, SevenZipArchiver};
use db2worm_catalog::{CatalogStore, RestoreTestRecord};
use db2worm_core::{
    AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MsSqlLogicalFile,
    OperationId, PgGlobalsStatus, SecretString, available_space_bytes, sanitize_identifier,
};
use db2worm_db_mssql::{
    BackupHeaderInfo, CheckDbReport, MsSqlDbFileAllocation, MsSqlStepRecovery, MsSqlVolumeInfo,
    RestorePlan, TargetDbState, build_mssql_restore_step_sql_with_checksum,
    build_relocate_dest_path, quote_ident, quote_literal,
};
use db2worm_db_postgres::{PgHotspareStatus, PgRestorePurpose, PgTargetDbOwnership};
use db2worm_restore::{
    MsSqlRecoveryClause, MsSqlRestoreScriptOptions, PgRestoreStrategy, RestoreError,
    RestorePhaseCallback, RestorePidCallback, RestoreStageHooks, RestoreWarningCallback,
    build_mssql_best_reachable_from_manifests, build_mssql_plan_from_manifests,
    generate_mssql_restore_script_with_options, generate_postgres_restore_script_with_options,
    manifests_to_mssql_headers, reconstruct_all_timelines_with_diagnostics,
    select_postgres_restore_strategy, stage_and_decrypt_chain_with_hooks,
    stage_and_decrypt_postgres_dump_with_hooks,
};
use db2worm_storage::{StorageBackend, TransferProgressCallback, normalize_rel_path};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tracing::{info, warn};

use crate::config::DaemonConfig;
use crate::jobs::{DbmsConnectionConfig, RestoreMirrorMode, RestoreMirrorTaskConfig};
use crate::run_profile::{PHASE_PG_CHECK, PHASE_PROMOTING};
use crate::schedule_clock::ScheduleClock;

/// Host-level admin opt-in environment variable specifying the confined directory for OS scripts (#93).
pub const SCRIPTS_DIR_ENV: &str = "DB2WORM_SCRIPTS_DIR";

/// Maximum captured stdout/stderr bytes per custom OS script invocation (#93).
const MAX_SCRIPT_OUTPUT_BYTES: u64 = 64 * 1024;

/// Cooldown in hours before retrying a failed isolated `DBCC CHECKDB` / PG check on the same FULL backup (#113).
const FAILED_CHECKDB_COOLDOWN_HOURS: i64 = 6;

/// Serialises standby syncs with failover promotion: both change the target database and
/// `standby_state.json`. Promotion takes only this lock, so a long backup never delays it.
pub(crate) static STANDBY_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Deterministic 32-bit FNV-1a hash for bounded disambiguation suffixes.
fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in input.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Builds a bounded, collision-resistant isolated verification database name guaranteed to:
/// - Stay strictly within PostgreSQL `NAMEDATALEN - 1` (63 bytes) or MS SQL `sysname` (128 chars),
/// - Preserve the requested `suffix` (e.g., `_RestoreTest` or `_DB2WORM_Check`),
/// - Never equal `base_db` (preventing PG 63-byte identifier truncation from dropping the live DB, #114).
#[must_use]
pub fn build_safe_verification_db_name(
    base_db: &str,
    engine: DatabaseEngine,
    suffix: &str,
) -> String {
    let max_len = match engine {
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => 63usize,
        DatabaseEngine::MsSql => 128usize,
    };
    let clean_suffix: String = suffix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let effective_suffix = if clean_suffix.is_empty() {
        "_RestoreTest".to_string()
    } else {
        clean_suffix
    };
    let clean_base: String = match engine {
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            let mut s: String = base_db
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '_'
                    }
                })
                .collect();
            while s.starts_with('-') {
                s.remove(0);
            }
            if s.is_empty() { "db".to_string() } else { s }
        }
        DatabaseEngine::MsSql => {
            let s = sanitize_identifier(base_db);
            if s.is_empty() { "db".to_string() } else { s }
        }
    };
    let direct = format!("{clean_base}{effective_suffix}");
    if direct.len() <= max_len && !direct.eq_ignore_ascii_case(base_db.trim()) {
        return direct;
    }
    let hash_hex = format!("{:08x}", fnv1a_32(base_db));
    let overhead = 1 + hash_hex.len() + effective_suffix.len();
    let max_prefix = max_len.saturating_sub(overhead);
    let prefix: String = clean_base.chars().take(max_prefix).collect();
    let mut candidate = if prefix.is_empty() {
        format!("db_{hash_hex}{effective_suffix}")
    } else {
        format!("{prefix}_{hash_hex}{effective_suffix}")
    };
    if candidate.len() > max_len {
        candidate.truncate(max_len);
    }
    if candidate.eq_ignore_ascii_case(base_db.trim()) {
        let alt_hash = format!("{:08x}", fnv1a_32(&format!("{base_db}#verify")));
        let alt_prefix: String = clean_base
            .chars()
            .take(max_len.saturating_sub(1 + alt_hash.len() + effective_suffix.len()))
            .collect();
        candidate = format!("{alt_prefix}_{alt_hash}{effective_suffix}");
    }
    candidate
}

/// Computes deterministic, collision-free standby target DB names (#113):
/// - Wildcard `*` tasks ALWAYS treat `custom_target` as a prefix (`{prefix}_{source_db}`) so adding or
///   removing a second database never flips existing target names.
/// - Same-named databases from distinct servers (`source_key`) automatically get a deterministic hash
///   suffix so Server B never overwrites Server A's standby database.
fn clamp_target_with_suffix(base: &str, suffix: &str, engine: DatabaseEngine) -> String {
    match engine {
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            // PostgreSQL NAMEDATALEN - 1 = 63 UTF-8 bytes; trim base on char boundary so suffix stays intact (#65).
            const PG_MAX_BYTES: usize = 63;
            let budget = PG_MAX_BYTES.saturating_sub(suffix.len());
            let mut end = 0usize;
            for (idx, ch) in base.char_indices() {
                if idx + ch.len_utf8() > budget {
                    break;
                }
                end = idx + ch.len_utf8();
            }
            format!("{}{suffix}", &base[..end])
        }
        DatabaseEngine::MsSql => {
            const MSSQL_MAX_CHARS: usize = 128;
            let budget = MSSQL_MAX_CHARS.saturating_sub(suffix.chars().count());
            let trimmed: String = base.chars().take(budget).collect();
            format!("{trimmed}{suffix}")
        }
    }
}

fn disambiguate_standby_targets(
    engine: DatabaseEngine,
    wildcard: bool,
    custom_target: Option<&str>,
    items: &[(String, String)],
) -> Vec<String> {
    let raw_targets: Vec<String> = items
        .iter()
        .map(|(_, source_db)| match (wildcard, custom_target) {
            (false, Some(t)) => t.to_string(),
            (true, Some(prefix)) => format!("{prefix}_{source_db}"),
            (_, None) => source_db.clone(),
        })
        .collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    for t in &raw_targets {
        *counts
            .entry(db2worm_core::db_name_key(engine, t))
            .or_insert(0) += 1;
    }
    raw_targets
        .into_iter()
        .enumerate()
        .map(|(idx, t)| {
            if counts
                .get(&db2worm_core::db_name_key(engine, &t))
                .copied()
                .unwrap_or(0)
                > 1
            {
                let canon_key = db2worm_core::source_id_key(engine, &items[idx].0);
                let hash = fnv1a_32(&canon_key) & 0x00ff_ffff;
                let suffix = format!("_{hash:06x}");
                clamp_target_with_suffix(&t, &suffix, engine)
            } else {
                t
            }
        })
        .collect()
}

mod disaster;
mod executor;
mod host_health;
mod planner;
mod promotion;
mod state;
mod takeover;
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;

pub use self::disaster::{
    DisasterRestoreOutcome, DisasterRestoreRequest,
    execute_one_time_disaster_restore_with_executor,
    execute_one_time_disaster_restore_with_executor_and_lzlab,
    execute_one_time_disaster_restore_with_executor_and_progress,
};
pub(crate) use self::executor::{
    NEEDS_REBUILD, append_mssql_move_clauses, check_found_errors, discover_added_step_files,
    reports_corruption, validate_mssql_relocated_moves,
};
pub use self::executor::{
    StandbyDbRunResult, StandbyPromoteSummary, StandbyTargetExecutor, StandbyTaskRunSummary,
    execute_standby_task_with_executor, execute_standby_task_with_executor_and_lzlab,
    execute_standby_task_with_executor_and_progress, execute_standby_task_with_executor_opt,
    promote_standby_task_with_executor,
};
pub use self::host_health::{
    HostHealthSnapshot, collect_host_health_snapshot, configured_scripts_dir, detect_local_ip,
    is_sensitive_env_key, resolve_script_invocation, run_custom_os_script,
    run_custom_os_script_in_dir, validate_script_path_in_root,
};
pub use self::planner::{
    StandbyRestorePlan, StandbySyncDecision, build_standby_restore_plan, build_standby_undo_path,
    plan_incremental_standby_sync, render_pg_pitr_prepare_runbook, should_run_checkdb,
    standby_task_is_due, validate_mssql_restore_volume_space,
    validate_mssql_restore_volume_space_with_existing,
};
pub(crate) use self::promotion::{OUTAGE_GRACE, PromotionRequest, unless_failover_waits};
pub use self::state::{
    OWNED_RESTORE_TEST_DBS_FILE, RestoreTestOwnershipStore, STANDBY_STATE_FILE, SeedFailure,
    StandbyDbState, StandbyStateStore,
};

pub use self::takeover::{TakeoverRequest, restore_point_and_take_over};

#[cfg(test)]
use self::disaster::attach_mssql_stopat_clause;
#[cfg(test)]
use self::executor::{
    CORRUPTION_FOUND, DAMAGE_STILL_OPEN, begin_mssql_reseed, execute_single_mssql_standby_db,
    execute_single_postgres_standby_db, execute_single_postgres_standby_db_with_progress,
    resolve_mssql_relocate_dirs, step_recovery_for_mode,
};
use self::executor::{
    RESTORED_AND_CHECKED, StandbyProgressScopeGuard, StandbyWorkGuard,
    enter_restore_point_of_no_return, make_transfer_progress_cb, record_standby_restore_test,
    save_standby_state_logged, validate_mssql_disaster_relocated_moves,
};
use self::planner::{
    ABSENT_TARGET_REASON, MIRROR_AGAIN_HINT, check_mssql_target_volume_space,
    check_volume_space_before_download, ensure_mssql_restore_rights, follow_seeded_chain,
    has_active_checkdb_failure, newer_backup_expected_by, opt_eq_ignore_ascii_case,
    seed_retry_not_before,
};
use self::promotion::{
    drop_interrupted_check, is_waiting_elsewhere, is_waiting_for, unless_check_must_end,
    unless_failover_waits_elsewhere,
};
