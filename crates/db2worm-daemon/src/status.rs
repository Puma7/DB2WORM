use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use db2worm_catalog::{CatalogBackupRow, CatalogStore, DatabaseSummary, RestoreTestRecord};
use db2worm_core::{
    ArchiveCodec, BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, Locale,
    NetworkProfile, WormProtectionLevel, source_id_key,
};
use serde::{Deserialize, Serialize};

use crate::benchmark::CompressionBenchmarkStore;
use crate::config::{
    DaemonConfig, OperatingMode, PostgreSqlBackupMode, StorageKind, is_loopback_bind,
};
use crate::config_history::list_config_snapshots;
use crate::executor::load_worm_probe_state;
use crate::health_verdict::{
    HealthFacts, HealthLevel, HealthVerdict, RestoreTestHistory, judge_health, nas_link_relayed,
    worm_check,
};
use crate::jobs::{ServerRole, estimate_daemon_worm_locked_space};
use crate::local_time::DisplayClock;
use crate::pipeline::{
    ObservedTailscaleLinkState, UploadBenchmarkStore, list_pending_uploads,
    load_observed_tailscale_link_state_for_config,
};
use crate::schedule_clock::next_run;
use crate::scheduler::ScheduledAction;
use crate::secrets::{SecretSource, resolve_admin_token_with};
use crate::standby::{StandbyStateStore, collect_host_health_snapshot};
use crate::{is_tailscale_bind, validate_bind_addr_for_profile};
use db2worm_notify::AlertState;

/// Default filename written by the optional `db2worm-watch` auditor (`--state-dir`).
pub const WATCHER_STATUS_FILENAME: &str = "watcher_status.json";
/// Hard upper bound on `watcher_status.json` read size to keep daemon status collection O(1) RAM.
const MAX_WATCHER_STATUS_BYTES: u64 = 512 * 1024;
/// A report that takes longer to read counts as unreadable.
const WATCHER_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Optional parsed snapshot from `db2worm-watch` (`watcher_status.json`).
/// Returns `None` whenever no watcher status file exists so standalone daemons stay unaffected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatcherStatusSnapshot {
    pub checked_at_utc: DateTime<Utc>,
    #[serde(default)]
    pub manifests_total: usize,
    #[serde(default)]
    pub manifests_verified_now: usize,
    #[serde(default)]
    pub worm_readonly_archives: usize,
    #[serde(default)]
    pub worm_immutable_archives: usize,
    #[serde(default)]
    pub orphaned_archives: usize,
    #[serde(default)]
    pub degraded_sidecars: usize,
    /// Oldest last check of the contents of all archives. Missing in reports of older versions.
    #[serde(default)]
    pub oldest_check_at_utc: Option<DateTime<Utc>>,
    /// The watcher was told not to read the archives (`--s3-skip-scrub`).
    #[serde(default)]
    pub contents_not_checked: bool,
    #[serde(default)]
    pub total_used_bytes: u64,
    #[serde(default)]
    pub problems: Vec<String>,
    pub healthy: bool,
    #[serde(default)]
    pub alert_decision: String,
}

/// Loads the optional `db2worm-watch` status JSON from `cfg.watcher_status_path` (or
/// `<data_dir>/watcher_status.json` when unset). Silently returns `None` when absent, oversized,
/// or unreadable so the daemon never requires `db2worm-watch` to be installed.
#[must_use]
pub fn load_watcher_status_snapshot(cfg: &DaemonConfig) -> Option<WatcherStatusSnapshot> {
    match cfg.watcher_report_path() {
        Some(path) => within(WATCHER_READ_TIMEOUT, path, read_watcher_status),
        None => read_watcher_status(&cfg.data_dir.join(WATCHER_STATUS_FILENAME)),
    }
}

/// Reads that have not come back yet, by file, with their start.
static PENDING_READS: Mutex<BTreeMap<PathBuf, Instant>> = Mutex::new(BTreeMap::new());

fn pending_reads() -> MutexGuard<'static, BTreeMap<PathBuf, Instant>> {
    PENDING_READS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `read`, but gives up after `limit`. A file on a dead network drive can block forever, so the
/// read gets a thread of its own, and no second one starts for the same file until it is back.
fn within<T: Send + 'static>(
    limit: Duration,
    path: PathBuf,
    read: impl FnOnce(&Path) -> Option<T> + Send + 'static,
) -> Option<T> {
    let asked = Instant::now();
    loop {
        let mut pending = pending_reads();
        match pending.get(&path) {
            None => {
                pending.insert(path.clone(), asked);
                break;
            }
            Some(started) if started.elapsed() >= limit => return None,
            Some(_) => {}
        }
        drop(pending);
        std::thread::sleep(Duration::from_millis(10));
    }
    let (done, result) = std::sync::mpsc::channel();
    let file = path.clone();
    let reader = std::thread::Builder::new()
        .name("watcher-report".to_string())
        .spawn(move || {
            let value = read(&file);
            pending_reads().remove(&file);
            let _ = done.send(value);
        });
    if reader.is_err() {
        pending_reads().remove(&path);
        return None;
    }
    result.recv_timeout(limit).ok().flatten()
}

fn read_watcher_status(path: &Path) -> Option<WatcherStatusSnapshot> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_WATCHER_STATUS_BYTES {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<WatcherStatusSnapshot>(&raw).ok()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainGenerationSummary {
    pub full_backup_id: String,
    /// Backups of this generation, the full backup first.
    #[serde(skip)]
    pub member_ids: Vec<BackupId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub full_created_utc: DateTime<Utc>,
    pub is_copy_only: bool,
    pub diff_count: usize,
    pub log_count: usize,
    pub covered_until_utc: DateTime<Utc>,
    pub total_archive_bytes: u64,
    pub storage_share_pct: u8,
    pub worm_level: WormProtectionLevel,
    /// Per-object WORM lock expiry of the FULL anchor (taken directly from `manifest.worm_lock_until_utc`
    /// when recorded at upload/S3 `HEAD`, or estimated from the current `worm_lock_days` policy on legacy manifests).
    pub worm_lock_expires_utc: DateTime<Utc>,
    /// True when `worm_lock_expires_utc` was estimated from the current `worm_lock_days` policy
    /// (legacy manifests lacking per-object `worm_lock_until_utc`), false when exact per-object data exists.
    pub worm_lock_is_estimated: bool,
    /// Remaining WORM-locked days of the FULL anchor (0 when expired or non-WORM).
    pub worm_locked_remaining_days: i64,
    /// True when the FULL anchor is still within its WORM lock window
    /// and carries `Configured` or `Verified` file-level WORM protection.
    pub is_worm_locked: bool,
    /// True when the FULL anchor's WORM lock has expired while newer DIFF/LOG members
    /// in this generation are still within their lock window (partial chain protection).
    pub is_partially_worm_locked: bool,
    pub has_lsn_gap: bool,
    pub codec_summary: String,
}

fn row_stored_bytes(m: &BackupManifest) -> u64 {
    let sidecar_bytes = m.recovery_sidecar.as_ref().map_or(0u64, |s| s.size_bytes);
    m.archive_size_bytes.saturating_add(sidecar_bytes)
}

fn worm_level_rank(level: WormProtectionLevel) -> u8 {
    match level {
        WormProtectionLevel::Standard => 0,
        WormProtectionLevel::SnapshotProtected => 1,
        WormProtectionLevel::Configured => 2,
        WormProtectionLevel::Verified => 3,
    }
}

/// Groups a database's active catalog rows into FULL-anchored backup generations partitioned by
/// source identity, with storage share, truthful WORM lock status (never marking `Standard`
/// mutable storage as locked), and MS SQL LSN continuity gap detection (newest first).
#[must_use]
pub fn build_database_chain_overview(
    rows: &[CatalogBackupRow],
    worm_lock_days: u32,
    now_utc: DateTime<Utc>,
) -> Vec<ChainGenerationSummary> {
    if rows.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<&CatalogBackupRow> = rows.iter().collect();
    sorted.sort_by(|a, b| {
        a.manifest
            .created_at_utc
            .cmp(&b.manifest.created_at_utc)
            .then_with(|| {
                a.manifest
                    .backup_id
                    .to_string()
                    .cmp(&b.manifest.backup_id.to_string())
            })
    });

    // Pass 1: create one generation per active FULL anchor (preserving chronological order),
    // recording physical PG basebackup WAL ranges so pre-completion WALs (`start_wal..=stop_wal`)
    // archived while `pg_basebackup` was still running group with THEIR basebackup rather than the
    // chronologically preceding generation.
    let mut generations: Vec<Vec<&CatalogBackupRow>> = Vec::new();
    let mut full_index_for_sorted_pos: Vec<Option<usize>> = vec![None; sorted.len()];
    let mut pg_physical_fulls: Vec<(usize, String, u32, String, String)> = Vec::new();
    for (pos, row) in sorted.iter().enumerate() {
        let m = &row.manifest;
        if m.backup_kind == BackupKind::Full {
            let gen_idx = generations.len();
            generations.push(vec![row]);
            full_index_for_sorted_pos[pos] = Some(gen_idx);
            if m.engine == DatabaseEngine::PostgreSql
                && let Some(pitr) = m.pg_pitr.as_ref()
                && let (Some(start_wal), Some(stop_wal)) =
                    (pitr.start_wal.as_deref(), pitr.stop_wal.as_deref())
            {
                let src_key = m
                    .source_id
                    .as_deref()
                    .map(|sid| source_id_key(m.engine, sid))
                    .unwrap_or_default();
                pg_physical_fulls.push((
                    gen_idx,
                    src_key,
                    pitr.timeline_id,
                    start_wal.to_ascii_uppercase(),
                    stop_wal.to_ascii_uppercase(),
                ));
            }
        }
    }

    // Pass 2: attach DIFF and LOG/WAL members to their rightful FULL anchor (exclusive storage
    // attribution), while also indexing shared PG physical WAL inventory per `(src_key, timeline)`
    // so overlapping physical FULLs (`02..03` and `03..04`) validate and calculate chain protection
    // cleanly without false gaps or missed shared-WAL lock expiry.
    let mut shared_pg_wals_by_src_tl: HashMap<(String, u32), Vec<&CatalogBackupRow>> =
        HashMap::new();
    let mut current_regular_by_source: HashMap<(DatabaseEngine, String), usize> = HashMap::new();
    let mut current_any_full_by_source: HashMap<(DatabaseEngine, String), usize> = HashMap::new();
    let lsn_position = |m: &BackupManifest| -> Option<(String, u128)> {
        let lsn = m.mssql_lsn.as_ref()?;
        Some((
            lsn.recovery_fork_id.to_ascii_lowercase(),
            lsn.last_lsn.parse().ok()?,
        ))
    };
    let mssql_fulls: Vec<(usize, usize, String, String, u128)> = sorted
        .iter()
        .enumerate()
        .filter(|(_, row)| !row.manifest.is_copy_only)
        .filter_map(|(pos, row)| {
            let gen_idx = full_index_for_sorted_pos[pos]?;
            let (fork, end) = lsn_position(&row.manifest)?;
            let src_key = row
                .manifest
                .source_id
                .as_deref()
                .map(|sid| source_id_key(row.manifest.engine, sid))
                .unwrap_or_default();
            Some((pos, gen_idx, src_key, fork, end))
        })
        .collect();
    for (pos, row) in sorted.iter().enumerate() {
        let m = &row.manifest;
        let src_key = m
            .source_id
            .as_deref()
            .map(|sid| source_id_key(m.engine, sid))
            .unwrap_or_default();
        let partition_key = (m.engine, src_key.clone());
        match m.backup_kind {
            BackupKind::Full => {
                if let Some(idx) = full_index_for_sorted_pos[pos] {
                    current_any_full_by_source.insert(partition_key.clone(), idx);
                    if !m.is_copy_only {
                        current_regular_by_source.insert(partition_key, idx);
                    }
                }
            }
            BackupKind::Diff => {
                if let Some(&idx) = current_regular_by_source.get(&partition_key) {
                    generations[idx].push(row);
                }
            }
            BackupKind::Log => {
                if m.engine == DatabaseEngine::PostgreSql
                    && let Some(pitr) = m.pg_pitr.as_ref()
                {
                    if let Some(wal_raw) = pitr.wal_segment_name.as_deref() {
                        shared_pg_wals_by_src_tl
                            .entry((src_key.clone(), pitr.timeline_id))
                            .or_default()
                            .push(row);
                        let wal_upper = wal_raw.to_ascii_uppercase();
                        // Attribute WAL storage strictly by monotonic WAL coordinates (not
                        // `last_commit_utc`, which may precede the FULL manifest timestamp while
                        // post-backup verification finishes): match the latest physical FULL on the
                        // same source/timeline whose `start_wal <= wal` (preferring an explicit
                        // `start_wal..=stop_wal` span match when present).
                        let target_gen = pg_physical_fulls
                            .iter()
                            .rev()
                            .find(|(_, f_src, f_tl, start_w, stop_w)| {
                                *f_src == src_key
                                    && *f_tl == pitr.timeline_id
                                    && (start_w.as_str()..=stop_w.as_str())
                                        .contains(&wal_upper.as_str())
                            })
                            .or_else(|| {
                                pg_physical_fulls.iter().rev().find(
                                    |(_, f_src, f_tl, start_w, _)| {
                                        *f_src == src_key
                                            && *f_tl == pitr.timeline_id
                                            && start_w.as_str() <= wal_upper.as_str()
                                    },
                                )
                            })
                            .map(|(gen_idx, ..)| *gen_idx);
                        if let Some(idx) = target_gen {
                            generations[idx].push(row);
                        }
                    } else if let Some((idx, ..)) = pg_physical_fulls
                        .iter()
                        .rev()
                        .find(|(_, f_src, ..)| *f_src == src_key)
                    {
                        generations[*idx].push(row);
                    }
                } else if let Some((fork, end)) = lsn_position(m)
                    // A FULL is dated after its check. A LOG made during that check looks older, but
                    // the FULL needs it.
                    && let Some(&(_, idx, ..)) = mssql_fulls.iter().rev().find(
                        |(full_pos, _, f_src, f_fork, full_end)| {
                            *full_pos > pos
                                && *f_src == src_key
                                && *f_fork == fork
                                && *full_end < end
                        },
                    )
                {
                    generations[idx].push(row);
                } else if let Some(&idx) = current_regular_by_source
                    .get(&partition_key)
                    .or_else(|| current_any_full_by_source.get(&partition_key))
                {
                    generations[idx].push(row);
                }
            }
        }
    }

    let grand_total_bytes: u128 = generations
        .iter()
        .flat_map(|g| g.iter())
        .map(|r| u128::from(row_stored_bytes(&r.manifest)))
        .sum();

    let mut out = Vec::with_capacity(generations.len());
    for group in generations {
        let Some(&first_row) = group.first() else {
            continue;
        };
        let full = &first_row.manifest;
        let mut diff_count = 0usize;
        let mut log_count = 0usize;
        let mut total_archive_bytes = 0u64;
        let mut latest_member_utc = full.created_at_utc;
        let mut has_lzlab = false;
        let mut has_non_lzlab = false;
        let mut any_encrypted = false;

        for r in &group {
            let m = &r.manifest;
            match m.backup_kind {
                BackupKind::Full => {}
                BackupKind::Diff => diff_count += 1,
                BackupKind::Log => log_count += 1,
            }
            total_archive_bytes = total_archive_bytes.saturating_add(row_stored_bytes(m));
            if m.created_at_utc > latest_member_utc {
                latest_member_utc = m.created_at_utc;
            }
            if m.archive_codec == Some(ArchiveCodec::LzLabV1) {
                has_lzlab = true;
            } else {
                has_non_lzlab = true;
            }
            if m.encrypted {
                any_encrypted = true;
            }
        }

        // Use native chain resolvers for BOTH MS SQL LSN chains and PostgreSQL physical PITR
        // (`pg_basebackup` + contiguous WAL segments) so coverage uses real commit/finish
        // timestamps, WAL gaps are honestly flagged, AND chain WORM protection covers every
        // required shared WAL selected by the resolved recovery plan.
        let mut pg_plan_protection_members: Option<Vec<&CatalogBackupRow>> = None;
        let (covered_until_utc, has_lsn_gap) = if full.engine == DatabaseEngine::MsSql
            && group.iter().any(|r| r.manifest.mssql_lsn.is_some())
        {
            let owned: Vec<BackupManifest> = group.iter().map(|r| r.manifest.clone()).collect();
            match db2worm_restore::build_mssql_best_reachable_from_manifests(&owned, None) {
                Ok(best) => (best.plan.covered_until_utc, best.limitation.is_some()),
                Err(_) => (full.created_at_utc, true),
            }
        } else if full.engine == DatabaseEngine::PostgreSql
            && let Some(pitr) = full.pg_pitr.as_ref()
        {
            let full_src_key = full
                .source_id
                .as_deref()
                .map(|sid| source_id_key(full.engine, sid))
                .unwrap_or_default();
            let shared_wals = shared_pg_wals_by_src_tl
                .get(&(full_src_key, pitr.timeline_id))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let mut validation_set: Vec<BackupManifest> = Vec::with_capacity(1 + shared_wals.len());
            validation_set.push(full.clone());
            validation_set.extend(shared_wals.iter().map(|r| r.manifest.clone()));
            match db2worm_restore::build_postgres_pitr_best_reachable_from_manifests(
                &validation_set,
                None,
            ) {
                Ok(best) => {
                    let selected_wal_paths: std::collections::HashSet<&str> = best
                        .plan
                        .wal_segments
                        .iter()
                        .map(|seg| seg.path.as_str())
                        .collect();
                    let mut members: Vec<&CatalogBackupRow> =
                        Vec::with_capacity(1 + selected_wal_paths.len());
                    members.push(first_row);
                    for wal_row in shared_wals {
                        if selected_wal_paths.contains(wal_row.manifest.archive_file_name.as_str())
                        {
                            members.push(wal_row);
                        }
                    }
                    pg_plan_protection_members = Some(members);
                    (best.plan.covered_until_utc, best.limitation.is_some())
                }
                Err(_) => (full.created_at_utc, true),
            }
        } else {
            (latest_member_utc, false)
        };

        let protection_members: &[&CatalogBackupRow] =
            pg_plan_protection_members.as_deref().unwrap_or(&group);
        let weakest_worm = protection_members
            .iter()
            .map(|r| r.verified_worm_level)
            .min_by_key(|lvl| worm_level_rank(*lvl))
            .unwrap_or(first_row.verified_worm_level);

        let storage_share_pct = (u128::from(total_archive_bytes) * 100)
            .checked_div(grand_total_bytes)
            .map_or(0, |pct| pct.min(100) as u8);
        // Whole-chain WORM protection depends on EVERY required member in the chain:
        // S3 Object Lock and NAS WriteOnce set per-object retention independently, so lowering
        // `worm_lock_days` between a FULL and a subsequent DIFF/LOG (or a shared physical WAL
        // archived under a newer generation) can leave a required member expiring BEFORE the FULL
        // anchor. Take the earliest member expiry as the whole-chain deadline, and the latest
        // member expiry to detect partial protection regardless of which member expired first.
        let lock_duration = chrono::Duration::days(i64::from(worm_lock_days));
        let member_lock_expiry = |m: &BackupManifest| -> (DateTime<Utc>, bool) {
            match m.worm_lock_until_utc {
                Some(exact) => (exact, false),
                None => (m.created_at_utc + lock_duration, true),
            }
        };
        let worm_lock_expires_utc = protection_members
            .iter()
            .map(|r| member_lock_expiry(&r.manifest).0)
            .min()
            .unwrap_or_else(|| member_lock_expiry(full).0);
        let worm_lock_is_estimated = protection_members
            .iter()
            .any(|r| r.manifest.worm_lock_until_utc.is_none());
        let latest_member_lock_expires_utc = protection_members
            .iter()
            .map(|r| member_lock_expiry(&r.manifest).0)
            .max()
            .unwrap_or(worm_lock_expires_utc);
        let earliest_remaining_secs = (worm_lock_expires_utc - now_utc).num_seconds();
        let latest_remaining_secs = (latest_member_lock_expires_utc - now_utc).num_seconds();
        let has_file_worm = matches!(
            weakest_worm,
            WormProtectionLevel::Configured | WormProtectionLevel::Verified
        );
        let is_worm_locked = has_file_worm && earliest_remaining_secs > 0;
        let is_partially_worm_locked =
            has_file_worm && !is_worm_locked && latest_remaining_secs > 0;
        let worm_locked_remaining_days = if is_worm_locked {
            (earliest_remaining_secs + 86_399) / 86_400
        } else {
            0
        };
        let codec_summary = match (has_lzlab, has_non_lzlab) {
            (true, false) => "LZLab (.lzl)".to_string(),
            (true, true) => "Mixed (7z + LZLab)".to_string(),
            (false, _) if any_encrypted => "7z AES-256".to_string(),
            (false, _) => "7z / ZIP".to_string(),
        };

        out.push(ChainGenerationSummary {
            full_backup_id: full.backup_id.to_string(),
            member_ids: group.iter().map(|r| r.manifest.backup_id).collect(),
            source_id: full
                .source_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            full_created_utc: full.created_at_utc,
            is_copy_only: full.is_copy_only,
            diff_count,
            log_count,
            covered_until_utc,
            total_archive_bytes,
            storage_share_pct,
            worm_level: weakest_worm,
            worm_lock_expires_utc,
            worm_lock_is_estimated,
            worm_locked_remaining_days,
            is_worm_locked,
            is_partially_worm_locked,
            has_lsn_gap,
            codec_summary,
        });
    }
    out.reverse();
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusDbRow {
    pub database_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub engine: String,
    pub backup_count: usize,
    pub latest_full_utc: Option<DateTime<Utc>>,
    pub latest_diff_utc: Option<DateTime<Utc>>,
    pub latest_log_utc: Option<DateTime<Utc>>,
    pub recoverable_until_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worm_lock_until_utc: Option<DateTime<Utc>>,
    #[serde(default)]
    pub pg_physical_pitr: bool,
    pub worm_level: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusNextRun {
    pub label: String,
    pub next_run_utc: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusSmbStreaming {
    pub adaptive_large_mtu: bool,
    pub parallel_streams: u8,
    pub transport_encryption: String,
    pub remote_verify_mode: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusUploadBenchmarkSummary {
    pub created_at_utc: DateTime<Utc>,
    pub backend_kind: String,
    pub profile_b_mb_per_sec: f64,
    pub profile_b_mbit_per_sec: f64,
    pub speedup_factor: f64,
    pub diagnosis_code: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusCompressionBenchmarkSummary {
    pub created_at_utc: DateTime<Utc>,
    pub recommended_label: String,
    pub projected_archive_gb: Option<f64>,
    pub projected_duration_minutes: Option<f64>,
}

/// Computes sorted upcoming scheduled actions honoring `server.role` (`Hotspare` skips source
/// backup schedules), enabled `[[jobs]]`, and legacy `[[databases]]` / default schedules.
/// Shared by both `db2wormd status` and the Web UI Dashboard as a Single Source of Truth.
#[must_use]
pub fn compute_next_runs(cfg: &DaemonConfig, now_utc: DateTime<Utc>) -> Vec<StatusNextRun> {
    let candidate_actions: &[ScheduledAction] = match cfg.mode {
        OperatingMode::Test => &[ScheduledAction::FullCopyOnly, ScheduledAction::RestoreTest],
        OperatingMode::Production => &[
            ScheduledAction::FullRegular,
            ScheduledAction::Diff,
            ScheduledAction::Log,
            ScheduledAction::RestoreTest,
        ],
    };
    let mut next_runs = Vec::new();
    if cfg.server.role != ServerRole::Hotspare {
        for job in cfg.jobs.iter().filter(|j| j.enabled) {
            if let Some((ts, act)) = candidate_actions
                .iter()
                .filter_map(|&a| job.next_run(cfg, a, now_utc).map(|t| (t, a)))
                .min_by_key(|(t, _)| *t)
            {
                next_runs.push(StatusNextRun {
                    label: format!("job:{} ({act:?})", job.name),
                    next_run_utc: ts,
                });
            }
        }
        for job in cfg.file_jobs.iter().filter(|j| j.enabled) {
            if let Some(ts) = crate::file_jobs::next_run(job, cfg, now_utc) {
                next_runs.push(StatusNextRun {
                    label: format!("files:{}", job.name),
                    next_run_utc: ts,
                });
            }
        }
        if cfg.runs_legacy_schedule()
            && let Some((ts, act)) = candidate_actions
                .iter()
                .filter_map(|&a| {
                    next_run(&cfg.schedule, cfg.mode, a, cfg.schedule_clock(), now_utc)
                        .map(|t| (t, a))
                })
                .min_by_key(|(t, _)| *t)
        {
            next_runs.push(StatusNextRun {
                label: format!("default ({act:?})"),
                next_run_utc: ts,
            });
        }
    }
    next_runs.sort_by_key(|r| r.next_run_utc);
    next_runs
}

#[derive(Debug, Clone, Serialize)]
pub struct DaemonStatusReport {
    pub generated_at_utc: DateTime<Utc>,
    pub server_name: String,
    pub server_role: String,
    pub mode: String,
    pub timezone: String,
    pub bind_addr: String,
    pub bind_scope: String,
    pub bind_policy_ok: bool,
    pub bind_policy_error: Option<String>,
    pub network_profile: String,
    #[serde(default)]
    pub tailscale_require_direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_link: Option<ObservedTailscaleLinkState>,
    pub admin_auth_source: String,
    pub storage_target: String,
    pub storage_used_bytes: u64,
    pub storage_quota_bytes: u64,
    pub storage_usage_percent: u8,
    pub worm_locked_estimate_bytes: u64,
    pub smb_streaming: Option<StatusSmbStreaming>,
    pub lzlab_in_use: bool,
    pub active_backup_count: u64,
    pub configured_connections: usize,
    pub configured_jobs: usize,
    pub enabled_standby_tasks: usize,
    pub pending_uploads: usize,
    pub databases: Vec<StatusDbRow>,
    pub last_restore_test: Option<RestoreTestRecord>,
    pub standby_synced_count: usize,
    pub standby_error_count: usize,
    pub standby_state_error: Option<String>,
    pub latest_upload_benchmark: Option<StatusUploadBenchmarkSummary>,
    pub latest_compression_benchmark: Option<StatusCompressionBenchmarkSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_ca_cert_path: Option<String>,
    #[serde(default)]
    pub pg_physical_pitr_jobs: usize,
    #[serde(default)]
    pub config_history_snapshots: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watcher_status: Option<WatcherStatusSnapshot>,
    pub next_runs: Vec<StatusNextRun>,
    /// The same verdict as the status light in the web UI.
    pub health: HealthVerdict,
}

/// Collects a complete headless operational status snapshot from `cfg`, `catalog.db`,
/// `standby_state.json`, `pending_uploads/`, and admin auth configuration (zero network I/O).
pub fn collect_daemon_status(
    cfg: &DaemonConfig,
    now_utc: DateTime<Utc>,
    locale: Locale,
) -> Result<DaemonStatusReport, Box<dyn std::error::Error>> {
    collect_daemon_status_with_env(cfg, now_utc, locale, |k| std::env::var(k).ok())
}

pub fn collect_daemon_status_with_env<F>(
    cfg: &DaemonConfig,
    now_utc: DateTime<Utc>,
    locale: Locale,
    env_lookup: F,
) -> Result<DaemonStatusReport, Box<dyn std::error::Error>>
where
    F: Fn(&str) -> Option<String>,
{
    let db_path = cfg.data_dir.join("catalog.db");
    let catalog_store = if db_path.is_file() {
        Some(CatalogStore::open(&db_path)?)
    } else {
        None
    };
    collect_daemon_status_from_store(cfg, catalog_store.as_ref(), now_utc, locale, env_lookup)
}

/// Collects a daemon status snapshot using an already-open [`CatalogStore`] (used by both the
/// CLI `status` command and the `/metrics` HTTP endpoint without opening a second SQLite handle).
pub fn collect_daemon_status_from_store<F>(
    cfg: &DaemonConfig,
    catalog_store: Option<&CatalogStore>,
    now_utc: DateTime<Utc>,
    locale: Locale,
    env_lookup: F,
) -> Result<DaemonStatusReport, Box<dyn std::error::Error>>
where
    F: Fn(&str) -> Option<String>,
{
    let (summaries, on_target, active_backup_count, storage_used_bytes, last_restore_test) =
        if let Some(store) = catalog_store {
            let mut summaries = store.database_summaries()?;
            for s in &mut summaries {
                s.worm_level = cfg.storage.shown_worm_level(s.worm_level);
            }
            // Backups on an earlier target do not protect the databases on this one.
            let on_target = store.database_summaries_for_target(Some(&cfg.storage.target_id))?;
            let (cnt, used) =
                store.active_storage_totals_for_target(Some(&cfg.storage.target_id))?;
            let last_rt = store.list_restore_tests(1)?.into_iter().next();
            (summaries, on_target, cnt, used, last_rt)
        } else {
            (Vec::new(), Vec::new(), 0, 0, None)
        };

    let (sb_state, standby_state_error) = match StandbyStateStore::load_checked(&cfg.data_dir) {
        Ok(store) => (store, None),
        Err(err) => (StandbyStateStore::default(), Some(err)),
    };
    let standby_synced_count = sb_state
        .entries
        .values()
        .filter(|e| {
            e.last_sync_utc.is_some()
                && e.last_error.is_none()
                && e.last_checkdb_passed != Some(false)
        })
        .count();
    let standby_error_count = sb_state
        .entries
        .values()
        .filter(|e| e.last_error.is_some() || e.last_checkdb_passed == Some(false))
        .count();

    let pending_uploads = list_pending_uploads(&cfg.data_dir, None).len();
    let bind_scope = if is_loopback_bind(&cfg.bind_addr) {
        "loopback"
    } else if is_tailscale_bind(&cfg.bind_addr) {
        "tailscale"
    } else {
        "lan_or_wildcard"
    }
    .to_string();

    let mut bind_policy_error =
        validate_bind_addr_for_profile(&cfg.bind_addr, cfg.network_profile).err();
    let admin_auth_source = match resolve_admin_token_with(&cfg.data_dir, env_lookup) {
        Ok(Some((_, SecretSource::Env))) => "env",
        Ok(Some((_, SecretSource::Vault))) => "vault",
        Ok(_) => {
            if bind_policy_error.is_none() && !is_loopback_bind(&cfg.bind_addr) {
                bind_policy_error = Some(format!(
                    "Non-loopback bind_addr '{}' requires an admin token (`db2wormd auth set` or DB2WORM_ADMIN_TOKEN)",
                    cfg.bind_addr
                ));
            }
            "none"
        }
        Err(err) => {
            if bind_policy_error.is_none() {
                bind_policy_error = Some(format!(
                    "Encrypted Secret Vault unreadable while checking admin auth: {err}"
                ));
            }
            "vault_error"
        }
    }
    .to_string();

    let storage_target = if let Some(local) = &cfg.storage.local_path {
        format!("local:{}", local.display())
    } else if let Some(s3) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let bucket = cfg.storage.s3_bucket.as_deref().unwrap_or("-");
        format!("s3:{s3}/{bucket}/{}", cfg.storage.subdir)
    } else if cfg.storage.kind() == StorageKind::Sftp {
        format!("sftp:{}/{}", cfg.storage.sftp_address(), cfg.storage.subdir)
    } else if let Some(unc) = cfg
        .storage
        .smb_unc
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        format!("smb:{unc}/{}", cfg.storage.subdir)
    } else {
        "unconfigured".to_string()
    };

    let storage_quota_bytes = cfg.storage.quota_gb.saturating_mul(GIB);
    let storage_usage_percent = storage_used_bytes
        .saturating_mul(100)
        .checked_div(storage_quota_bytes)
        .unwrap_or(0)
        .min(100) as u8;

    let comp_benchmarks = CompressionBenchmarkStore::load(&cfg.data_dir).unwrap_or_default();
    let worm_proj = estimate_daemon_worm_locked_space(cfg, None, catalog_store, &comp_benchmarks);
    let watcher_status = load_watcher_status_snapshot(cfg);
    let tailscale_link = load_observed_tailscale_link_state_for_config(cfg);
    let host = collect_host_health_snapshot(cfg);
    let health = judge_health(
        cfg,
        &HealthFacts {
            summaries: &on_target,
            alerts: &AlertState::load(&cfg.data_dir.join("daemon_alert_state.json"))
                .unwrap_or_default(),
            standby: &sb_state,
            standby_state_error: standby_state_error.as_deref(),
            known_databases: &crate::coverage::KnownDatabases::load(&cfg.data_dir),
            lzl: &crate::lzl_health::LzlHealth::load(&cfg.data_dir),
            last_restore_test: last_restore_test.as_ref(),
            restore_tests: &catalog_store
                .map(RestoreTestHistory::load)
                .unwrap_or_default(),
            // `status` cannot tell whether a running job occupies the space right now.
            staging_shortages: &[],
            watcher: watcher_status.as_ref(),
            pending_uploads,
            low_disk_gb: host.low_disk_gb(),
            worm_over_quota: worm_proj.estimate.exceeds_total_quota,
            nas_link_relayed: nas_link_relayed(cfg, tailscale_link.as_ref()),
            worm_check: worm_check(
                cfg,
                load_worm_probe_state(&cfg.data_dir, &cfg.storage.target_id).as_ref(),
                now_utc,
            ),
            job_running: None,
        },
        now_utc,
        locale,
    );
    let databases = summaries
        .into_iter()
        .map(|s| summary_to_status_row(s, locale))
        .collect();
    let worm_locked_estimate_bytes = worm_proj.estimate.estimated_locked_bytes;
    let smb_streaming = if cfg.storage.kind() == StorageKind::Smb
        && cfg
            .storage
            .smb_unc
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
    {
        Some(StatusSmbStreaming {
            adaptive_large_mtu: cfg.storage.smb_adaptive_large_mtu,
            parallel_streams: cfg.storage.smb_parallel_streams,
            transport_encryption: cfg.storage.smb_transport_encryption.as_str().to_string(),
            remote_verify_mode: cfg.storage.remote_verify_mode.as_str().to_string(),
        })
    } else {
        None
    };
    let latest_upload_benchmark =
        UploadBenchmarkStore::latest(&cfg.data_dir).map(|b| StatusUploadBenchmarkSummary {
            created_at_utc: b.created_at_utc,
            backend_kind: b.backend_kind,
            profile_b_mb_per_sec: b.profile_b.mb_per_sec,
            profile_b_mbit_per_sec: b.profile_b.mbit_per_sec,
            speedup_factor: b.speedup_factor,
            diagnosis_code: b.diagnosis.map(|d| d.code),
        });
    // `CompressionBenchmarkStore::load` returns newest-first (append_record inserts at index 0).
    let latest_compression_benchmark = comp_benchmarks.first().map(|b| {
        let rec_row = b.suggested_row();
        StatusCompressionBenchmarkSummary {
            created_at_utc: b.created_at_utc,
            recommended_label: b.suggested_label(),
            projected_archive_gb: rec_row.map(|r| r.projected_archive_gb),
            projected_duration_minutes: rec_row.map(|r| r.projected_duration_minutes),
        }
    });

    let next_runs = compute_next_runs(cfg, now_utc);
    let s3_ca_cert_path = cfg
        .storage
        .s3_ca_cert_path
        .as_ref()
        .map(|p| p.display().to_string())
        .filter(|s| !s.trim().is_empty());
    let pg_physical_pitr_jobs = cfg
        .jobs
        .iter()
        .filter(|j| {
            j.enabled && j.options.pg_backup_mode == PostgreSqlBackupMode::PhysicalBaseAndWal
        })
        .count()
        + cfg
            .databases
            .iter()
            .filter(|d| {
                d.enabled
                    && d.engine == DatabaseEngine::PostgreSql
                    && d.pg_backup_mode == PostgreSqlBackupMode::PhysicalBaseAndWal
            })
            .count();
    let config_history_snapshots = list_config_snapshots(&cfg.data_dir)
        .map(|snaps| snaps.len())
        .unwrap_or(0);

    Ok(DaemonStatusReport {
        generated_at_utc: now_utc,
        server_name: cfg.server.server_name.clone(),
        server_role: cfg.server.role.as_str().to_string(),
        mode: match cfg.mode {
            OperatingMode::Test => "TEST",
            OperatingMode::Production => "PRODUCTION",
        }
        .to_string(),
        timezone: cfg.server.timezone.clone(),
        bind_addr: cfg.bind_addr.clone(),
        bind_scope,
        bind_policy_ok: bind_policy_error.is_none(),
        bind_policy_error,
        network_profile: match cfg.network_profile {
            NetworkProfile::TailscaleStrict => "tailscale_strict",
            NetworkProfile::OfflineLan => "offline_lan",
        }
        .to_string(),
        tailscale_require_direct: cfg.tailscale_require_direct,
        tailscale_link,
        admin_auth_source,
        storage_target,
        storage_used_bytes,
        storage_quota_bytes,
        storage_usage_percent,
        worm_locked_estimate_bytes,
        smb_streaming,
        lzlab_in_use: cfg.uses_lzlab(),
        active_backup_count: active_backup_count as u64,
        configured_connections: cfg.connections.iter().filter(|c| c.enabled).count(),
        configured_jobs: cfg.jobs.iter().filter(|j| j.enabled).count(),
        enabled_standby_tasks: cfg.restore_tasks.iter().filter(|t| t.enabled).count(),
        pending_uploads,
        databases,
        last_restore_test,
        standby_synced_count,
        standby_error_count,
        standby_state_error,
        latest_upload_benchmark,
        latest_compression_benchmark,
        s3_ca_cert_path,
        pg_physical_pitr_jobs,
        config_history_snapshots,
        watcher_status,
        next_runs,
        health,
    })
}

fn summary_to_status_row(s: DatabaseSummary, locale: Locale) -> StatusDbRow {
    let source_id = s
        .source_id
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    StatusDbRow {
        database_name: s.database_name,
        source_id,
        engine: format!("{:?}", s.engine),
        backup_count: s.backup_count,
        latest_full_utc: s.latest_full_utc,
        latest_diff_utc: s.latest_diff_utc,
        latest_log_utc: s.latest_log_utc,
        recoverable_until_utc: s.recoverable_until_utc,
        worm_lock_until_utc: s.worm_lock_until_utc,
        pg_physical_pitr: s.pg_physical_pitr,
        worm_level: s.worm_level.label(locale).to_string(),
    }
}

fn fmt_opt_ts(clock: &DisplayClock, ts: Option<DateTime<Utc>>) -> String {
    ts.map_or_else(|| "-".to_string(), |t| clock.minute(t))
}

/// Formats a byte count into a compact human-readable binary unit (`B`, `KiB`, `MiB`, `GiB`).
#[must_use]
pub fn format_bytes_human(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

fn fmt_bytes(bytes: u64) -> String {
    format_bytes_human(bytes)
}

/// Renders a compact, scannable terminal dashboard suitable for headless Linux SSH sessions.
#[must_use]
pub fn render_status_text(
    report: &DaemonStatusReport,
    config_path: &Path,
    locale: Locale,
) -> String {
    let clock = DisplayClock::for_zone(&report.timezone, locale);
    let is_de = locale == Locale::De;
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "DB2WORM Status — {} [{} | {}]",
        report.server_name, report.server_role, report.mode
    );
    let _ = writeln!(out, "{}", "=".repeat(72));
    let sign = match report.health.level {
        HealthLevel::Ok | HealthLevel::Hint => "OK",
        HealthLevel::Warning => "!",
        HealthLevel::Problem => "!!",
    };
    let _ = writeln!(out, "[{sign}] {}", report.health.headline);
    if !report.health.detail.is_empty() {
        let _ = writeln!(out, "     {}", report.health.detail);
    }
    // The headline already names the most urgent warning.
    let named = usize::from(report.health.level >= HealthLevel::Warning);
    for finding in report.health.findings.iter().skip(named) {
        let _ = writeln!(out, "     - {}", finding.text);
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<18} {}",
        if is_de { "Konfiguration:" } else { "Config:" },
        config_path.display()
    );
    let _ = writeln!(
        out,
        "{:<18} {} ({}, {}, Auth: {})",
        "Web UI:",
        report.bind_addr,
        report.bind_scope,
        report.network_profile,
        report.admin_auth_source
    );
    if let Some(err) = &report.bind_policy_error {
        let _ = writeln!(
            out,
            "{:<18} [BLOCKED] {}",
            if is_de { "Bind-Schutz:" } else { "Bind Guard:" },
            err
        );
    }
    if let Some(err) = &report.standby_state_error {
        let _ = writeln!(
            out,
            "{:<18} [FAIL] {}",
            if is_de {
                "Standby-Status:"
            } else {
                "Standby State:"
            },
            err
        );
    }
    let _ = writeln!(
        out,
        "{:<18} {} ({} / {} — {}%, {} {})",
        if is_de { "Speicher:" } else { "Storage:" },
        report.storage_target,
        fmt_bytes(report.storage_used_bytes),
        fmt_bytes(report.storage_quota_bytes),
        report.storage_usage_percent,
        report.active_backup_count,
        if is_de { "Archive" } else { "archives" }
    );
    let _ = writeln!(
        out,
        "{:<18} {} {} | {} {} | {} {} | {} {}",
        if is_de { "Topologie:" } else { "Topology:" },
        report.configured_connections,
        if is_de { "Verbindungen" } else { "connections" },
        report.configured_jobs,
        if is_de { "Jobs" } else { "jobs" },
        report.enabled_standby_tasks,
        if is_de { "Standby" } else { "standby" },
        report.pending_uploads,
        if is_de {
            "offene Uploads"
        } else {
            "pending uploads"
        }
    );

    if let Some(rt) = &report.last_restore_test {
        let _ = writeln!(
            out,
            "{:<18} {} ({} | CHECKDB={} | {})",
            if is_de {
                "Restore-Test:"
            } else {
                "Restore Test:"
            },
            rt.result_label(),
            rt.database_name,
            if rt.checkdb_passed {
                "OK"
            } else if rt.is_archive_only() {
                "n/a"
            } else {
                "FAIL"
            },
            clock.minute(rt.tested_at_utc)
        );
    }
    if report.worm_locked_estimate_bytes > 0 {
        let _ = writeln!(
            out,
            "{:<18} ~{}",
            if is_de {
                "WORM-Sperrprogn.:"
            } else {
                "WORM Lock Est.:"
            },
            fmt_bytes(report.worm_locked_estimate_bytes)
        );
    }
    if report.network_profile == "tailscale_strict" {
        let guard_str = if report.tailscale_require_direct {
            if is_de {
                "Direct-Pflicht: AN"
            } else {
                "require_direct: ON"
            }
        } else if is_de {
            "Direct-Pflicht: aus"
        } else {
            "require_direct: off"
        };
        let link_str = match &report.tailscale_link {
            Some(ts) if ts.is_relayed => format!("[DERP RELAY!] {}", ts.link_mode_label),
            Some(ts) => ts.link_mode_label.clone(),
            None => {
                if is_de {
                    "noch nicht geprüft".to_string()
                } else {
                    "not probed yet".to_string()
                }
            }
        };
        let _ = writeln!(out, "{:<18} {} ({})", "Tailscale:", link_str, guard_str);
    }
    if let Some(ref smb) = report.smb_streaming {
        let _ = writeln!(
            out,
            "{:<18} LargeMTU={} | Streams={} | Enc={} | Verify={}",
            "SMB3 Tuning:",
            smb.adaptive_large_mtu,
            smb.parallel_streams,
            smb.transport_encryption,
            smb.remote_verify_mode
        );
    }
    if report.lzlab_in_use {
        let _ = writeln!(
            out,
            "{:<18} {}",
            "LZLab:",
            if is_de { "in Benutzung" } else { "in use" }
        );
    }
    if let Some(ref ca) = report.s3_ca_cert_path {
        let _ = writeln!(out, "{:<18} {}", "S3 CA Cert:", ca);
    }
    if report.pg_physical_pitr_jobs > 0 {
        let _ = writeln!(
            out,
            "{:<18} {} {}",
            "PG Physical PITR:",
            report.pg_physical_pitr_jobs,
            if is_de {
                "aktive(r) Cluster-Job(s)"
            } else {
                "active cluster job(s)"
            }
        );
    }
    if report.config_history_snapshots > 0 {
        let _ = writeln!(
            out,
            "{:<18} {} {}",
            if is_de {
                "Konfig-Verlauf:"
            } else {
                "Config History:"
            },
            report.config_history_snapshots,
            if is_de { "Snapshots" } else { "snapshots" }
        );
    }
    if let Some(ref ub) = report.latest_upload_benchmark {
        let _ = writeln!(
            out,
            "{:<18} {:.1} MB/s ({:.1} Mbit/s, {:.2}x, {}, {})",
            if is_de {
                "Upload-Benchmark:"
            } else {
                "Upload Benchmark:"
            },
            ub.profile_b_mb_per_sec,
            ub.profile_b_mbit_per_sec,
            ub.speedup_factor,
            ub.diagnosis_code.as_deref().unwrap_or("ok"),
            clock.minute(ub.created_at_utc)
        );
    }
    if let Some(ref cb) = report.latest_compression_benchmark {
        let _ = writeln!(
            out,
            "{:<18} {} ({})",
            if is_de {
                "Pack-Benchmark:"
            } else {
                "Pack Benchmark:"
            },
            cb.recommended_label,
            clock.minute(cb.created_at_utc)
        );
    }
    if let Some(ref ws) = report.watcher_status {
        let state_label = if ws.healthy {
            "OK"
        } else if is_de {
            "ALARM"
        } else {
            "ALERT"
        };
        let _ = writeln!(
            out,
            "{:<18} {} | {} {} | {} {} | {} {} ({})",
            "Watcher:",
            state_label,
            ws.manifests_total,
            if is_de { "Manifeste" } else { "manifests" },
            ws.problems.len(),
            if is_de { "Probleme" } else { "problems" },
            ws.degraded_sidecars,
            if is_de {
                "Sidecar-Warn."
            } else {
                "degraded sidecars"
            },
            clock.minute(ws.checked_at_utc)
        );
    }
    if report.enabled_standby_tasks > 0
        || report.standby_synced_count > 0
        || report.standby_error_count > 0
    {
        let _ = writeln!(
            out,
            "{:<18} {} {} | {} {}",
            "Hotspare:",
            report.standby_synced_count,
            if is_de { "synchronisiert" } else { "synced" },
            report.standby_error_count,
            if is_de { "Fehler" } else { "errors" }
        );
    }

    let _ = writeln!(out);
    if report.databases.is_empty() {
        let _ = writeln!(
            out,
            "{}",
            if is_de {
                "Datenbanken: keine katalogisierten Backups vorhanden."
            } else {
                "Databases: no cataloged backups yet."
            }
        );
    } else {
        let _ = writeln!(
            out,
            "{:<22} {:<10} {:<18} {:<18} WORM",
            if is_de { "Datenbank" } else { "Database" },
            "Engine",
            if is_de { "Letztes FULL" } else { "Latest FULL" },
            if is_de {
                "Wiederherstellbar"
            } else {
                "Recoverable Until"
            }
        );
        let _ = writeln!(out, "{}", "-".repeat(72));
        for db in &report.databases {
            let display_name = match db.source_id.as_deref() {
                Some(sid) => format!("{} ({sid})", db.database_name),
                None => db.database_name.clone(),
            };
            let engine_col = if db.pg_physical_pitr {
                format!("{} (PITR)", db.engine)
            } else {
                db.engine.clone()
            };
            let worm_col = match db.worm_lock_until_utc {
                Some(until) => format!(
                    "{} ({} {})",
                    db.worm_level,
                    if is_de {
                        "gesperrt bis"
                    } else {
                        "locked until"
                    },
                    clock.day(until)
                ),
                None => db.worm_level.clone(),
            };
            let _ = writeln!(
                out,
                "{:<22} {:<10} {:<18} {:<18} {}",
                display_name,
                engine_col,
                fmt_opt_ts(&clock, db.latest_full_utc),
                fmt_opt_ts(&clock, db.recoverable_until_utc),
                worm_col
            );
        }
    }

    if !report.next_runs.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            if is_de {
                "Nächste geplante Läufe:"
            } else {
                "Next Scheduled Runs:"
            }
        );
        for nr in report.next_runs.iter().take(5) {
            let _ = writeln!(out, "  - {} -> {}", clock.minute(nr.next_run_utc), nr.label);
        }
    }

    if report.bind_scope == "loopback" {
        let port = report
            .bind_addr
            .parse::<std::net::SocketAddr>()
            .map(|a| a.port())
            .unwrap_or(8742);
        let os_hint = if cfg!(windows) { "Windows" } else { "Linux" };
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "{}",
            if is_de {
                format!(
                    "Remote-Zugriff ({os_hint}): ssh -L {port}:127.0.0.1:{port} <user>@<host>  oder  tailscale serve --bg {port}"
                )
            } else {
                format!(
                    "Remote Access ({os_hint}): ssh -L {port}:127.0.0.1:{port} <user>@<host>  or  tailscale serve --bg {port}"
                )
            }
        );
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::TimeZone;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, MANIFEST_SCHEMA_VERSION, OperationId,
        WormProtectionLevel,
    };

    use super::*;
    use crate::config::DatabaseTargetConfig;
    use crate::jobs::{BackupJobConfig, RestoreMirrorTaskConfig};
    use crate::secrets::save_admin_token_in_vault;
    use crate::standby::StandbyDbState;

    #[test]
    fn a_report_on_a_dead_network_drive_holds_nobody_up() {
        let limit = Duration::from_millis(200);
        let path = PathBuf::from("/dead-drive/watcher_status.json");
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let hangs = move |_: &Path| {
            let _ = blocked.recv();
            Some(1)
        };
        assert_eq!(within(limit, path.clone(), hangs), None);
        // Nobody waits for the same file again, and no second thread gets stuck on it.
        let asked = Instant::now();
        assert_eq!(
            within(limit, path.clone(), |_| -> Option<i32> {
                panic!("read twice")
            }),
            None
        );
        assert!(asked.elapsed() < limit);
        // Another file and the drive after its return are read as usual.
        assert_eq!(within(limit, PathBuf::from("/fine"), |_| Some(2)), Some(2));
        release.send(()).unwrap();
        while pending_reads().contains_key(&path) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(within(limit, path, |_| Some(3)), Some(3));
    }

    #[test]
    fn status_collects_and_renders_en_de_with_catalog_standby_and_bind_guard() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        save_admin_token_in_vault(&data_dir, "super-secure-token-123456").unwrap();

        let store = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let now = Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "erp_prod".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now - chrono::Duration::hours(2),
            created_at_epoch: (now - chrono::Duration::hours(2)).timestamp(),
            archive_file_name: "erp.7z".to_string(),
            archive_size_bytes: 2 * GIB,
            archive_sha256: "a".repeat(64),
            original_file_name: "erp.bak".to_string(),
            original_size_bytes: 4 * GIB,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 100 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: Some("mssql:sql01:1433:-:erp_prod".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        store
            .record_backup("nas", "DB2WORM/erp_prod/FULL/erp.7z", &manifest)
            .unwrap();
        store
            .record_restore_test(&RestoreTestRecord {
                operation_id: OperationId::new(),
                database_name: "erp_prod".to_string(),
                tested_at_utc: now - chrono::Duration::hours(1),
                target_point_in_time_utc: now - chrono::Duration::hours(2),
                duration_secs: 18,
                files_restored: 1,
                checkdb_passed: true,
                passed: true,
                summary: "ok".to_string(),
                source_id: None,
            })
            .unwrap();
        drop(store);

        let mut sb = StandbyStateStore::default();
        sb.entries.insert(
            "t1::erp_prod".to_string(),
            StandbyDbState {
                task_id: "t1".to_string(),
                source_key: "erp_prod".to_string(),
                source_database: "erp_prod".to_string(),
                target_database: "erp_prod_sb".to_string(),
                engine: DatabaseEngine::MsSql,
                applied_full_guid: None,
                applied_recovery_fork_id: None,
                applied_last_lsn: None,
                applied_backup_id: None,
                covered_until_utc: Some(now - chrono::Duration::minutes(5)),
                last_sync_utc: Some(now - chrono::Duration::minutes(5)),
                last_checkdb_utc: None,
                last_checkdb_passed: Some(true),
                last_checkdb_summary: None,
                verified_full_guid: None,
                last_applied_steps: 1,
                last_error: None,
                promoted_at_utc: None,
                last_attempted_checkdb_full_guid: None,
                last_attempted_checkdb_utc: None,
                applied_restore_mode: None,
                applied_logical_files: Vec::new(),
                pg_write_protected: false,
                newer_backup_expected_by_utc: None,
                seed_failure: None,
                requires_absent_target: false,
                takeover_candidate_since_utc: None,
            },
        );
        sb.save(&data_dir).unwrap();

        let mut cfg = DaemonConfig {
            data_dir: data_dir.clone(),
            mode: OperatingMode::Production,
            bind_addr: "127.0.0.1:8742".to_string(),
            ..Default::default()
        };
        cfg.storage.local_path = Some(dir.path().join("worm"));
        cfg.storage.quota_gb = 100;
        cfg.databases.push(DatabaseTargetConfig {
            name: "erp_prod".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            username: Some("sa".to_string()),
            password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            msdb_cleanup_retention_days: None,
            sql_compress: true,
            sql_server_staging_dir: None,
            enabled: true,
        });
        cfg.jobs.push(BackupJobConfig {
            id: "j1".to_string(),
            name: "Nightly".to_string(),
            enabled: true,
            ..Default::default()
        });
        cfg.restore_tasks.push(RestoreMirrorTaskConfig {
            id: "t1".to_string(),
            name: "Hotspare".to_string(),
            enabled: true,
            ..Default::default()
        });

        cfg.storage.target_id = "nas".to_string();
        let report = collect_daemon_status_with_env(&cfg, now, Locale::En, |_| None).unwrap();
        assert_eq!(report.admin_auth_source, "vault");
        assert_eq!(report.bind_scope, "loopback");
        assert!(report.bind_policy_ok);
        assert_eq!(report.databases.len(), 1);
        assert_eq!(report.standby_synced_count, 1);
        assert_eq!(report.storage_usage_percent, 2);
        assert!(!report.next_runs.is_empty());

        // The verdict counts only backups on the storage target in use.
        let verdict_on = |target: &str| {
            let mut cfg = cfg.clone();
            cfg.storage.target_id = target.to_string();
            cfg.databases[0].host = "sql01".to_string();
            let report = collect_daemon_status_with_env(&cfg, now, Locale::En, |_| None).unwrap();
            assert_eq!(report.databases.len(), 1);
            assert_eq!(report.storage_usage_percent > 0, target == "nas");
            report.health.headline
        };
        assert!(!verdict_on("nas").contains("No backup yet"));
        assert!(verdict_on("new-nas").contains("No backup yet of 'erp_prod'"));

        let en_text = render_status_text(&report, &dir.path().join("db2worm.toml"), Locale::En);
        assert!(en_text.contains("DB2WORM Status"));
        assert!(en_text.contains("erp_prod (mssql:sql01:1433:-:erp_prod)"));
        assert!(en_text.contains("PASS"));
        assert!(en_text.contains("tailscale serve --bg 8742"));

        let de_text = render_status_text(&report, &dir.path().join("db2worm.toml"), Locale::De);
        assert!(de_text.contains("Konfiguration:"));
        assert!(de_text.contains("Nächste geplante Läufe:"));
        assert!(de_text.contains("1 synchronisiert | 0 Fehler"));
        assert!(en_text.contains("1 synced | 0 errors"));

        // Exercise non-loopback Tailscale vs blocked wildcard + S3/SMB/unconfigured targets + empty catalog.
        let mut bad_cfg = DaemonConfig {
            data_dir: dir.path().join("empty_data"),
            bind_addr: "0.0.0.0:8742".to_string(),
            network_profile: NetworkProfile::TailscaleStrict,
            ..Default::default()
        };
        bad_cfg.storage.local_path = None;
        bad_cfg.storage.smb_unc = None;
        bad_cfg.storage.s3_endpoint = Some("https://100.64.0.10:9000".to_string());
        bad_cfg.storage.s3_bucket = Some("worm".to_string());
        let bad_rep = collect_daemon_status_with_env(&bad_cfg, now, Locale::En, |k| {
            (k == "DB2WORM_ADMIN_TOKEN").then(|| "env-token-0123456789".to_string())
        })
        .unwrap();
        assert_eq!(bad_rep.admin_auth_source, "env");
        assert_eq!(bad_rep.bind_scope, "lan_or_wildcard");
        assert!(!bad_rep.bind_policy_ok);
        assert!(bad_rep.storage_target.starts_with("s3:"));
        let blocked_txt = render_status_text(&bad_rep, Path::new("db2worm.toml"), Locale::En);
        assert!(blocked_txt.contains("[BLOCKED]"));
        assert!(blocked_txt.contains("no cataloged backups yet."));

        // Test mode leaves RestoreTest opt-in by default; once enabled, surfaces it before next FULL!
        // 2026-03-29 is Sunday; restore_test_weekday = Sun at 03:00 UTC, full at 01:05 UTC.
        let sun_02 = Utc.with_ymd_and_hms(2026, 3, 29, 2, 0, 0).unwrap();
        let mut test_mode_cfg = DaemonConfig {
            data_dir: dir.path().join("test_mode_data"),
            mode: OperatingMode::Test,
            ..Default::default()
        };
        test_mode_cfg.schedule.restore_test_weekday = 7;
        test_mode_cfg.schedule.restore_test_hour_utc = 3;
        test_mode_cfg.schedule.full_hour_utc = 1;
        test_mode_cfg.schedule.full_minute_utc = 5;
        let tm_default_rep =
            collect_daemon_status_with_env(&test_mode_cfg, sun_02, Locale::En, |_| None).unwrap();
        assert!(
            tm_default_rep
                .next_runs
                .iter()
                .all(|r| !r.label.contains("RestoreTest")),
            "Default opt-in config must NOT schedule RestoreTest: {:?}",
            tm_default_rep.next_runs
        );
        test_mode_cfg.schedule.restore_test_enabled = true;
        let tm_rep =
            collect_daemon_status_with_env(&test_mode_cfg, sun_02, Locale::En, |_| None).unwrap();
        assert_eq!(tm_rep.next_runs.len(), 1);
        assert!(
            tm_rep.next_runs[0].label.contains("RestoreTest"),
            "Test-mode status must surface upcoming RestoreTest before next FULL: {:?}",
            tm_rep.next_runs
        );

        // Verify failed CHECKDB does not double-count into standby_synced_count (#39).
        let mut sb = StandbyStateStore::default();
        sb.upsert(StandbyDbState {
            task_id: "t-chk".to_string(),
            source_key: "erp".to_string(),
            source_database: "erp".to_string(),
            target_database: "erp_standby".to_string(),
            engine: DatabaseEngine::MsSql,
            applied_full_guid: None,
            applied_recovery_fork_id: None,
            applied_last_lsn: None,
            applied_backup_id: None,
            covered_until_utc: None,
            last_sync_utc: Some(now),
            last_checkdb_utc: Some(now),
            last_checkdb_passed: Some(false),
            last_checkdb_summary: None,
            verified_full_guid: None,
            last_applied_steps: 1,
            last_error: None,
            promoted_at_utc: None,
            last_attempted_checkdb_full_guid: None,
            last_attempted_checkdb_utc: None,
            applied_restore_mode: None,
            applied_logical_files: Vec::new(),
            pg_write_protected: false,
            newer_backup_expected_by_utc: None,
            seed_failure: None,
            requires_absent_target: false,
            takeover_candidate_since_utc: None,
        });
        sb.save(&test_mode_cfg.data_dir).unwrap();
        let sb_rep =
            collect_daemon_status_with_env(&test_mode_cfg, sun_02, Locale::En, |_| None).unwrap();
        assert_eq!(sb_rep.standby_synced_count, 0);
        assert_eq!(sb_rep.standby_error_count, 1);

        // Corrupt vault surfaces vault_error + blocked bind policy in status output.
        std::fs::create_dir_all(&test_mode_cfg.data_dir).unwrap();
        std::fs::write(test_mode_cfg.data_dir.join("secrets.enc.json"), "{corrupt").unwrap();
        let corrupt_rep =
            collect_daemon_status_with_env(&test_mode_cfg, sun_02, Locale::En, |_| None).unwrap();
        assert_eq!(corrupt_rep.admin_auth_source, "vault_error");
        assert!(!corrupt_rep.bind_policy_ok);

        // Exercise Tailscale bind + SMB/unconfigured storage + byte formatting tiers.
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(4096), "4.0 KiB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(
            fmt_opt_ts(&DisplayClock::new(chrono_tz::Tz::UTC, Locale::En), None),
            "-"
        );

        bad_cfg.bind_addr = "100.64.0.5:8742".to_string();
        bad_cfg.storage.s3_endpoint = None;
        bad_cfg.storage.smb_unc = Some(r"\\100.64.0.10\backup".to_string());
        bad_cfg.storage.quota_gb = 0;
        let ts_rep_no_auth =
            collect_daemon_status_with_env(&bad_cfg, now, Locale::De, |_| None).unwrap();
        assert_eq!(ts_rep_no_auth.bind_scope, "tailscale");
        assert!(
            !ts_rep_no_auth.bind_policy_ok,
            "non-loopback Tailscale bind without admin token must fail bind_policy_ok (#39)"
        );
        let ts_rep = collect_daemon_status_with_env(&bad_cfg, now, Locale::De, |k| {
            (k == "DB2WORM_ADMIN_TOKEN").then(|| "test-admin-token-1234567890".to_string())
        })
        .unwrap();
        assert_eq!(ts_rep.bind_scope, "tailscale");
        assert!(ts_rep.bind_policy_ok);
        assert!(ts_rep.storage_target.starts_with("smb:"));
        let de_empty = render_status_text(&ts_rep, Path::new("db2worm.toml"), Locale::De);
        assert!(de_empty.contains("keine katalogisierten Backups vorhanden."));

        bad_cfg.storage.smb_unc = None;
        let uncfg_rep =
            collect_daemon_status_with_env(&bad_cfg, now, Locale::En, |_| None).unwrap();
        assert_eq!(uncfg_rep.storage_target, "unconfigured");
        assert_eq!(uncfg_rep.admin_auth_source, "none");

        // Issue #74: corrupt standby_state.json must surface `standby_state_error` and `[FAIL]`.
        std::fs::create_dir_all(&bad_cfg.data_dir).unwrap();
        std::fs::write(bad_cfg.data_dir.join("standby_state.json"), b"{broken-json").unwrap();
        let corrupt_sb =
            collect_daemon_status_with_env(&bad_cfg, now, Locale::En, |_| None).unwrap();
        assert!(corrupt_sb.standby_state_error.is_some());
        let corrupt_txt = render_status_text(&corrupt_sb, Path::new("db2worm.toml"), Locale::En);
        assert!(corrupt_txt.contains("Standby State:"));
        assert!(corrupt_txt.contains("[FAIL]"));

        // Issue #67: disabled legacy [[databases]] alongside an active [[jobs]] entry must NOT schedule legacy runs.
        let mut mig_cfg = DaemonConfig {
            data_dir: dir.path().join("mig"),
            mode: OperatingMode::Production,
            ..Default::default()
        };
        std::fs::create_dir_all(&mig_cfg.data_dir).unwrap();
        mig_cfg.storage.local_path = Some(dir.path().join("worm"));
        mig_cfg.databases.push(DatabaseTargetConfig {
            name: "old_db".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            username: Some("sa".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            require_pg_globals: false,
            pg_backup_mode: Default::default(),
            msdb_cleanup_retention_days: None,
            sql_compress: false,
            sql_server_staging_dir: None,
            enabled: false,
        });
        mig_cfg.jobs.push(crate::jobs::BackupJobConfig {
            id: "j1".to_string(),
            name: "Named Job".to_string(),
            connection_id: "c1".to_string(),
            enabled: true,
            ..Default::default()
        });
        let mig_rep = collect_daemon_status_with_env(&mig_cfg, now, Locale::En, |_| None).unwrap();
        assert!(
            !mig_rep
                .next_runs
                .iter()
                .any(|r| r.label.starts_with("default (")),
            "disabled legacy databases must not schedule legacy runs when [[jobs]] exists (#67)"
        );

        // CompressionBenchmarkStore stores newest-first; status must report index 0 (newest), not oldest.
        let sample_bytes = 16 * 1024 * 1024;
        let old_res = vec![crate::benchmark::compute_profile_metrics(
            crate::jobs::ArchiveFormat::Zip,
            1,
            sample_bytes,
            12 * 1024 * 1024,
            1000,
            50,
        )];
        let new_res = vec![crate::benchmark::compute_profile_metrics(
            crate::jobs::ArchiveFormat::SevenZip,
            3,
            sample_bytes,
            7 * 1024 * 1024,
            1200,
            50,
        )];
        let older_rec = crate::benchmark::CompressionBenchmarkRecord {
            id: db2worm_core::OperationId::new(),
            created_at_utc: now - chrono::Duration::days(7),
            server_name: "SRV".to_string(),
            os: "linux".to_string(),
            cpu_count: 4,
            job_id: None,
            job_name: None,
            seven_zip_version: "26.06".to_string(),
            seven_zip_sha256_prefix: "aaaa".to_string(),
            sample_source: crate::benchmark::BenchmarkSampleSource::SyntheticDbPages,
            sample_size_bytes: sample_bytes,
            projected_db_gb: 50,
            threads: 2,
            priority: crate::jobs::CompressionPriority::BelowNormal,
            encrypted: true,
            recommendation: crate::benchmark::select_recommendation(&old_res, 50),
            results: old_res,
            fastest: None,
            upload_speed: None,
            chosen: None,
            lzlab_version: None,
            lzlab_sha256_prefix: None,
            lzlab_simd_path: None,
            matrix: None,
            real_backup: None,
        };
        let newer_ts = now - chrono::Duration::hours(1);
        let newer_rec = crate::benchmark::CompressionBenchmarkRecord {
            id: db2worm_core::OperationId::new(),
            created_at_utc: newer_ts,
            recommendation: crate::benchmark::select_recommendation(&new_res, 50),
            results: new_res,
            ..older_rec.clone()
        };
        CompressionBenchmarkStore::append_record(&mig_cfg.data_dir, older_rec).unwrap();
        CompressionBenchmarkStore::append_record(&mig_cfg.data_dir, newer_rec).unwrap();
        let comp_rep = collect_daemon_status_with_env(&mig_cfg, now, Locale::En, |_| None).unwrap();
        let latest_comp = comp_rep
            .latest_compression_benchmark
            .expect("latest compression benchmark must be populated");
        assert_eq!(latest_comp.created_at_utc, newer_ts);
        assert_eq!(
            latest_comp.recommended_label, "7z L3",
            "must select newest compression benchmark, got {}",
            latest_comp.recommended_label
        );

        // Optional watcher_status.json detection + custom loopback port hint + separate source_id
        assert!(comp_rep.watcher_status.is_none());
        let ws_path = mig_cfg.data_dir.join(WATCHER_STATUS_FILENAME);
        std::fs::write(
            &ws_path,
            serde_json::json!({
                "checked_at_utc": now,
                "manifests_total": 14,
                "manifests_verified_now": 2,
                "worm_readonly_archives": 14,
                "worm_immutable_archives": 14,
                "orphaned_archives": 0,
                "degraded_sidecars": 1,
                "total_used_bytes": 4096,
                "problems": ["sidecar missing on ERP"],
                "healthy": false,
                "alert_decision": "send_new_alert"
            })
            .to_string(),
        )
        .unwrap();
        mig_cfg.bind_addr = "127.0.0.1:9942".to_string();
        let ws_rep = collect_daemon_status_with_env(&mig_cfg, now, Locale::De, |_| None).unwrap();
        let ws = ws_rep
            .watcher_status
            .as_ref()
            .expect("watcher_status.json must be auto-loaded when present");
        assert!(!ws.healthy);
        assert_eq!(ws.manifests_total, 14);
        assert_eq!(ws.degraded_sidecars, 1);
        let ws_txt_de =
            render_status_text(&ws_rep, Path::new("/etc/db2worm/db2worm.toml"), Locale::De);
        assert!(ws_txt_de.contains("Watcher:"));
        assert!(ws_txt_de.contains("ALARM"));
        assert!(ws_txt_de.contains("9942:127.0.0.1:9942"));
        let ws_txt_en =
            render_status_text(&ws_rep, Path::new("/etc/db2worm/db2worm.toml"), Locale::En);
        assert!(ws_txt_en.contains("ALERT"));
        assert!(ws_txt_en.contains("tailscale serve --bg 9942"));
    }

    #[test]
    fn chain_overview_groups_generations_detects_lsn_gaps_and_worm_expiry() {
        use db2worm_core::MsSqlLsnMetadata;

        let now = Utc.with_ymd_and_hms(2026, 12, 21, 12, 0, 0).unwrap();
        assert!(build_database_chain_overview(&[], 30, now).is_empty());

        let mk_row = |kind: BackupKind,
                      created: DateTime<Utc>,
                      size: u64,
                      copy_only: bool,
                      lsn: Option<MsSqlLsnMetadata>,
                      codec: Option<ArchiveCodec>,
                      encrypted: bool| {
            let id = BackupId::new();
            CatalogBackupRow {
                target_id: "nas".to_string(),
                rel_path: format!("db/{id}.7z"),
                manifest: BackupManifest {
                    schema_version: MANIFEST_SCHEMA_VERSION,
                    backup_id: id,
                    engine: DatabaseEngine::MsSql,
                    database_name: "erp".to_string(),
                    backup_kind: kind,
                    is_copy_only: copy_only,
                    created_at_utc: created,
                    created_at_epoch: created.timestamp(),
                    archive_file_name: format!("{id}.7z"),
                    archive_size_bytes: size,
                    archive_sha256: "a".repeat(64),
                    original_file_name: "erp.bak".to_string(),
                    original_size_bytes: size * 2,
                    encrypted,
                    header_encrypted: encrypted,
                    compression_level: 3,
                    server_free_bytes: 100 * GIB,
                    worm_level_at_upload: WormProtectionLevel::Verified,
                    mssql_lsn: lsn,
                    tool_version: "1.0.0-rc.22".to_string(),
                    source_id: None,
                    pg_globals_status: None,
                    archive_codec: codec,
                    original_sha256: None,
                    recovery_sidecar: None,
                    lzlab_variant: None,
                    worm_lock_until_utc: None,
                    pg_pitr: None,
                },
                verified_worm_level: WormProtectionLevel::Verified,
            }
        };

        // Older unlocked generation (40 days ago, copy-only, LZLab)
        let old_full = mk_row(
            BackupKind::Full,
            now - chrono::Duration::days(40),
            100,
            true,
            None,
            Some(ArchiveCodec::LzLabV1),
            false,
        );
        // Current intact regular FULL + DIFF + LOG (1 day ago -> locked for ~29d under 30d WORM)
        let f_ts = now - chrono::Duration::days(1);
        let d_ts = f_ts + chrono::Duration::hours(4);
        let l_ts = d_ts + chrono::Duration::hours(1);
        let cur_full = mk_row(
            BackupKind::Full,
            f_ts,
            500,
            false,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "g-full".to_string(),
                database_backup_lsn: "100".to_string(),
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "100".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                backup_start_utc: Some(f_ts),
                backup_finish_utc: Some(f_ts),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            None,
            true,
        );
        let cur_diff = mk_row(
            BackupKind::Diff,
            d_ts,
            200,
            false,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "g-diff".to_string(),
                database_backup_lsn: "100".to_string(),
                first_lsn: "200".to_string(),
                last_lsn: "300".to_string(),
                checkpoint_lsn: "200".to_string(),
                differential_base_guid: Some("g-full".to_string()),
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                backup_start_utc: Some(d_ts),
                backup_finish_utc: Some(d_ts),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            Some(ArchiveCodec::LzLabV1),
            false,
        );
        // Disconnected LOG with LSN gap (first_lsn 999 > diff last_lsn 300)
        let gap_log = mk_row(
            BackupKind::Log,
            l_ts,
            200,
            false,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "g-log".to_string(),
                database_backup_lsn: "100".to_string(),
                first_lsn: "999".to_string(),
                last_lsn: "1050".to_string(),
                checkpoint_lsn: "999".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                backup_start_utc: Some(l_ts),
                backup_finish_utc: Some(l_ts),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            None,
            true,
        );

        let chains =
            build_database_chain_overview(&[gap_log, cur_full, old_full, cur_diff], 30, now);
        assert_eq!(chains.len(), 2);
        // Newest first
        assert_eq!(chains[0].diff_count, 1);
        assert_eq!(chains[0].log_count, 1);
        assert_eq!(chains[0].total_archive_bytes, 900);
        assert_eq!(chains[0].storage_share_pct, 90);
        assert!(chains[0].is_worm_locked);
        assert!(chains[0].worm_locked_remaining_days >= 29);
        assert!(chains[0].has_lsn_gap);
        assert_eq!(chains[0].codec_summary, "Mixed (7z + LZLab)");

        // Older copy-only generation
        assert!(chains[1].is_copy_only);
        assert!(!chains[1].is_worm_locked);
        assert_eq!(chains[1].worm_locked_remaining_days, 0);
        assert_eq!(chains[1].storage_share_pct, 10);
        assert_eq!(chains[1].codec_summary, "LZLab (.lzl)");

        // Unencrypted 7z/ZIP & zero-byte edge case + Standard & SnapshotProtected must NOT report file-level WORM lock!
        let mut std_row = mk_row(BackupKind::Full, now, 0, false, None, None, false);
        std_row.verified_worm_level = WormProtectionLevel::Standard;
        let zero_chains = build_database_chain_overview(&[std_row], 30, now);
        assert_eq!(zero_chains[0].storage_share_pct, 0);
        assert_eq!(zero_chains[0].codec_summary, "7z / ZIP");
        assert!(!zero_chains[0].is_worm_locked);
        assert_eq!(zero_chains[0].worm_locked_remaining_days, 0);
        assert_eq!(zero_chains[0].worm_level, WormProtectionLevel::Standard);

        let mut snap_row = mk_row(BackupKind::Full, now, 256, false, None, None, true);
        snap_row.verified_worm_level = WormProtectionLevel::SnapshotProtected;
        let snap_chains = build_database_chain_overview(&[snap_row], 30, now);
        assert!(!snap_chains[0].is_worm_locked);
        assert_eq!(snap_chains[0].worm_locked_remaining_days, 0);
        assert_eq!(
            snap_chains[0].worm_level,
            WormProtectionLevel::SnapshotProtected
        );

        // Healthy LOG-ending chain where native `backup_start_utc < created_at_utc` MUST NOT flag LSN gap!
        let hf_ts = now - chrono::Duration::hours(3);
        let hl_start = now - chrono::Duration::minutes(20);
        let hl_created = now - chrono::Duration::minutes(10);
        let healthy_full = mk_row(
            BackupKind::Full,
            hf_ts,
            400,
            false,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "hg-full".to_string(),
                database_backup_lsn: "100".to_string(),
                first_lsn: "100".to_string(),
                last_lsn: "200".to_string(),
                checkpoint_lsn: "100".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-h".to_string(),
                is_damaged: false,
                backup_start_utc: Some(hf_ts - chrono::Duration::minutes(2)),
                backup_finish_utc: Some(hf_ts),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            None,
            true,
        );
        let healthy_log = mk_row(
            BackupKind::Log,
            hl_created,
            100,
            false,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "hg-log".to_string(),
                database_backup_lsn: "100".to_string(),
                first_lsn: "200".to_string(),
                last_lsn: "250".to_string(),
                checkpoint_lsn: "200".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-h".to_string(),
                is_damaged: false,
                backup_start_utc: Some(hl_start),
                backup_finish_utc: Some(hl_start + chrono::Duration::seconds(30)),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            None,
            true,
        );
        let healthy = [healthy_full, healthy_log];
        let healthy_chains = build_database_chain_overview(&healthy, 30, now);
        assert_eq!(healthy_chains.len(), 1);
        assert!(!healthy_chains[0].has_lsn_gap);
        assert_eq!(healthy_chains[0].log_count, 1);

        // The next FULL ended before that LOG, but its check took longer, so it is dated later.
        let [healthy_full, bridge_log] = healthy;
        let mut next_full = healthy_full.clone();
        next_full.manifest.backup_id = BackupId::new();
        next_full.manifest.created_at_utc = hl_created + chrono::Duration::minutes(5);
        let mut next_log = bridge_log.clone();
        next_log.manifest.backup_id = BackupId::new();
        next_log.manifest.archive_file_name = "next_log.7z".to_string();
        next_log.manifest.created_at_utc = hl_created + chrono::Duration::minutes(8);
        for (row, guid, first, last) in [
            (&mut next_full, "hg-full-2", "210", "230"),
            (&mut next_log, "hg-log-2", "250", "300"),
        ] {
            let lsn = row.manifest.mssql_lsn.as_mut().unwrap();
            lsn.backup_set_guid = guid.to_string();
            lsn.first_lsn = first.to_string();
            lsn.last_lsn = last.to_string();
        }
        next_full.manifest.archive_file_name = "next_full.7z".to_string();
        let mut foreign_log = bridge_log.clone();
        foreign_log.manifest.backup_id = BackupId::new();
        foreign_log.manifest.archive_file_name = "foreign_log.7z".to_string();
        foreign_log.manifest.source_id = Some("mssql:other:1433:-:erp".to_string());
        let rows = [healthy_full, bridge_log, next_full, next_log, foreign_log];
        let bridged = build_database_chain_overview(&rows, 30, now);
        assert_eq!(bridged.len(), 2);
        assert_eq!((bridged[0].log_count, bridged[1].log_count), (2, 0));
        assert!(!bridged[0].has_lsn_gap && !bridged[1].has_lsn_gap);

        // Two distinct SQL servers backing up the same DB name must partition generations by source_id!
        let mut s1_full = mk_row(BackupKind::Full, hf_ts, 300, false, None, None, true);
        s1_full.manifest.source_id = Some("mssql:sql01:1433:-:erp".to_string());
        let mut s2_full = mk_row(
            BackupKind::Full,
            hf_ts + chrono::Duration::minutes(5),
            300,
            false,
            None,
            None,
            true,
        );
        s2_full.manifest.source_id = Some("mssql:sql02:1433:-:erp".to_string());
        let mut s1_diff = mk_row(
            BackupKind::Diff,
            hf_ts + chrono::Duration::minutes(10),
            100,
            false,
            None,
            None,
            true,
        );
        s1_diff.manifest.source_id = Some("mssql:sql01:1433:-:erp".to_string());
        let multi = build_database_chain_overview(&[s1_full, s2_full, s1_diff], 30, now);
        assert_eq!(multi.len(), 2);
        let g_sql01 = multi
            .iter()
            .find(|g| g.source_id.as_deref() == Some("mssql:sql01:1433:-:erp"))
            .unwrap();
        let g_sql02 = multi
            .iter()
            .find(|g| g.source_id.as_deref() == Some("mssql:sql02:1433:-:erp"))
            .unwrap();
        assert_eq!(g_sql01.diff_count, 1);
        assert_eq!(g_sql02.diff_count, 0);

        // Expired FULL (35d old) + fresh LOG (1d old) under 30d lock => partial lock, NOT fully locked!
        let expired_full = mk_row(
            BackupKind::Full,
            now - chrono::Duration::days(35),
            500,
            false,
            None,
            None,
            true,
        );
        let fresh_log = mk_row(
            BackupKind::Log,
            now - chrono::Duration::days(1),
            100,
            false,
            None,
            None,
            true,
        );
        let partial = build_database_chain_overview(&[expired_full, fresh_log], 30, now);
        assert_eq!(partial.len(), 1);
        assert!(!partial[0].is_worm_locked);
        assert!(partial[0].is_partially_worm_locked);
        assert_eq!(partial[0].worm_locked_remaining_days, 0);

        // COPY_ONLY FULL-only source still attaches subsequent LOGs (and excludes DIFFs) for continuity & bytes!
        let co_full = mk_row(
            BackupKind::Full,
            hf_ts,
            400,
            true,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "co-full".to_string(),
                database_backup_lsn: "500".to_string(),
                first_lsn: "500".to_string(),
                last_lsn: "600".to_string(),
                checkpoint_lsn: "500".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-co".to_string(),
                is_damaged: false,
                backup_start_utc: Some(hf_ts - chrono::Duration::minutes(1)),
                backup_finish_utc: Some(hf_ts),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            None,
            true,
        );
        let co_diff_ignored = mk_row(
            BackupKind::Diff,
            hf_ts + chrono::Duration::minutes(5),
            999,
            false,
            None,
            None,
            true,
        );
        let co_log_gap = mk_row(
            BackupKind::Log,
            hf_ts + chrono::Duration::minutes(10),
            120,
            false,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "co-log-gap".to_string(),
                database_backup_lsn: "500".to_string(),
                first_lsn: "750".to_string(),
                last_lsn: "800".to_string(),
                checkpoint_lsn: "750".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-co".to_string(),
                is_damaged: false,
                backup_start_utc: Some(hf_ts + chrono::Duration::minutes(9)),
                backup_finish_utc: Some(hf_ts + chrono::Duration::minutes(10)),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            None,
            true,
        );
        let co_chains =
            build_database_chain_overview(&[co_full, co_diff_ignored, co_log_gap], 30, now);
        assert_eq!(co_chains.len(), 1);
        assert!(co_chains[0].is_copy_only);
        assert_eq!(co_chains[0].diff_count, 0);
        assert_eq!(co_chains[0].log_count, 1);
        assert_eq!(co_chains[0].total_archive_bytes, 520);
        assert!(co_chains[0].has_lsn_gap);

        // Detached LZLab recovery sidecar bytes MUST be included in generation totals & share %.
        let mut with_sidecar = mk_row(BackupKind::Full, hf_ts, 400, false, None, None, true);
        with_sidecar.manifest.recovery_sidecar = Some(db2worm_core::RecoverySidecarMetadata {
            file_name: "erp.7z.lzf".to_string(),
            size_bytes: 100,
            sha256: "e".repeat(64),
            format: db2worm_core::RecoverySidecarFormat::Lzrf01,
            parity_k: 4,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: db2worm_core::RecoveryProtectionStatus::Verified,
        });
        let without_sidecar = mk_row(
            BackupKind::Full,
            hf_ts + chrono::Duration::minutes(1),
            500,
            false,
            None,
            None,
            true,
        );
        let sidecar_chains =
            build_database_chain_overview(&[with_sidecar, without_sidecar], 30, now);
        assert_eq!(sidecar_chains.len(), 2);
        assert_eq!(sidecar_chains[0].total_archive_bytes, 500);
        assert_eq!(sidecar_chains[0].storage_share_pct, 50);
        assert_eq!(sidecar_chains[1].total_archive_bytes, 500);
        assert_eq!(sidecar_chains[1].storage_share_pct, 50);

        // Single-FULL MS SQL generation MUST report native header `backup_finish_utc` rather than
        // later manifest creation time (when verification/upload ran minutes after backup finished).
        let native_finish = hf_ts - chrono::Duration::minutes(7);
        let single_full = mk_row(
            BackupKind::Full,
            hf_ts,
            400,
            false,
            Some(MsSqlLsnMetadata {
                backup_set_guid: "single-full".to_string(),
                database_backup_lsn: "900".to_string(),
                first_lsn: "900".to_string(),
                last_lsn: "950".to_string(),
                checkpoint_lsn: "900".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-single".to_string(),
                is_damaged: false,
                backup_start_utc: Some(native_finish - chrono::Duration::minutes(2)),
                backup_finish_utc: Some(native_finish),
                server_utc_offset_minutes: None,
                has_backup_checksums: Some(true),
                logical_files: vec![],
            }),
            None,
            true,
        );
        let single_chains = build_database_chain_overview(&[single_full], 30, now);
        assert_eq!(single_chains.len(), 1);
        assert_eq!(single_chains[0].covered_until_utc, native_finish);
        assert!(!single_chains[0].has_lsn_gap);
        assert!(single_chains[0].worm_lock_is_estimated);

        // Exact per-object `worm_lock_until_utc` MUST NOT drift when `worm_lock_days` policy changes!
        let mut exact_full = mk_row(
            BackupKind::Full,
            now - chrono::Duration::days(10),
            400,
            false,
            None,
            None,
            true,
        );
        // Originally uploaded with 7d lock -> already expired 3d ago even though policy is now 30d!
        exact_full.manifest.worm_lock_until_utc = Some(now - chrono::Duration::days(3));
        let mut exact_log = mk_row(
            BackupKind::Log,
            now - chrono::Duration::days(1),
            100,
            false,
            None,
            None,
            true,
        );
        exact_log.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(6));
        let exact_partial = build_database_chain_overview(&[exact_full, exact_log], 30, now);
        assert_eq!(exact_partial.len(), 1);
        assert!(!exact_partial[0].worm_lock_is_estimated);
        assert!(!exact_partial[0].is_worm_locked);
        assert!(exact_partial[0].is_partially_worm_locked);
        assert_eq!(
            exact_partial[0].worm_lock_expires_utc,
            now - chrono::Duration::days(3)
        );

        let mut exact_locked = mk_row(
            BackupKind::Full,
            now - chrono::Duration::days(20),
            400,
            false,
            None,
            None,
            true,
        );
        // Originally uploaded with 30d lock -> still locked 10d even when current policy is lowered to 7d!
        exact_locked.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(10));
        let exact_ok = build_database_chain_overview(&[exact_locked], 7, now);
        assert!(!exact_ok[0].worm_lock_is_estimated);
        assert!(exact_ok[0].is_worm_locked);
        assert_eq!(exact_ok[0].worm_locked_remaining_days, 10);

        // Shortened retention between FULL (+20d) and required LOG (-1d expired):
        // whole-chain lock MUST NOT stay green just because the FULL is still locked!
        let mut long_full = mk_row(
            BackupKind::Full,
            now - chrono::Duration::days(10),
            400,
            false,
            None,
            None,
            true,
        );
        long_full.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(20));
        let mut expired_log = mk_row(
            BackupKind::Log,
            now - chrono::Duration::days(8),
            100,
            false,
            None,
            None,
            true,
        );
        expired_log.manifest.worm_lock_until_utc = Some(now - chrono::Duration::days(1));
        let log_expired_chain =
            build_database_chain_overview(&[long_full.clone(), expired_log], 30, now);
        assert!(!log_expired_chain[0].worm_lock_is_estimated);
        assert!(!log_expired_chain[0].is_worm_locked);
        assert!(log_expired_chain[0].is_partially_worm_locked);
        assert_eq!(
            log_expired_chain[0].worm_lock_expires_utc,
            now - chrono::Duration::days(1)
        );

        // FULL (+20d) + LOG (+7d): whole chain is locked only until the earliest member (+7d).
        let mut shorter_log = mk_row(
            BackupKind::Log,
            now - chrono::Duration::days(1),
            100,
            false,
            None,
            None,
            true,
        );
        shorter_log.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(7));
        let earliest_member_chain =
            build_database_chain_overview(&[long_full, shorter_log], 30, now);
        assert!(!earliest_member_chain[0].worm_lock_is_estimated);
        assert!(earliest_member_chain[0].is_worm_locked);
        assert!(!earliest_member_chain[0].is_partially_worm_locked);
        assert_eq!(earliest_member_chain[0].worm_locked_remaining_days, 7);
        assert_eq!(
            earliest_member_chain[0].worm_lock_expires_utc,
            now + chrono::Duration::days(7)
        );

        // PostgreSQL physical PITR generation: groups pre-completion `start_wal..=stop_wal` WALs
        // with their own physical FULL, uses `pg_pitr.last_commit_utc` (not WAL arrival time),
        // and flags WAL gaps as `has_lsn_gap = true`!
        let mut pg_full = mk_row(
            BackupKind::Full,
            now - chrono::Duration::hours(2),
            400,
            false,
            None,
            None,
            true,
        );
        pg_full.manifest.engine = DatabaseEngine::PostgreSql;
        pg_full.manifest.database_name = "pg_cluster".to_string();
        pg_full.manifest.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("000000010000000000000002".to_string()),
            stop_wal: Some("000000010000000000000002".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: Some(4096),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let mut pg_wal2_pre = mk_row(
            BackupKind::Log,
            // Archived BEFORE `pg_full` finished!
            now - chrono::Duration::hours(2) - chrono::Duration::minutes(5),
            100,
            false,
            None,
            None,
            true,
        );
        pg_wal2_pre.manifest.engine = DatabaseEngine::PostgreSql;
        pg_wal2_pre.manifest.database_name = "pg_cluster".to_string();
        pg_wal2_pre.manifest.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000000000002".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: Some(now - chrono::Duration::hours(2) - chrono::Duration::minutes(6)),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let commit_ts = now - chrono::Duration::minutes(30);
        let mut pg_wal3 = mk_row(
            BackupKind::Log,
            now - chrono::Duration::minutes(10),
            100,
            false,
            None,
            None,
            true,
        );
        pg_wal3.manifest.engine = DatabaseEngine::PostgreSql;
        pg_wal3.manifest.database_name = "pg_cluster".to_string();
        pg_wal3.manifest.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000000000003".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: Some(commit_ts),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let intact_pg = build_database_chain_overview(
            &[pg_wal2_pre, pg_full.clone(), pg_wal3.clone()],
            30,
            now,
        );
        assert_eq!(intact_pg.len(), 1);
        assert_eq!(intact_pg[0].log_count, 2);
        assert!(!intact_pg[0].has_lsn_gap);
        assert_eq!(intact_pg[0].covered_until_utc, commit_ts);

        // Missing mandatory `wal2` -> flagged as `has_lsn_gap = true`!
        let gapped_pg = build_database_chain_overview(&[pg_full.clone(), pg_wal3.clone()], 30, now);
        assert_eq!(gapped_pg.len(), 1);
        assert!(gapped_pg[0].has_lsn_gap);

        // Overlapping physical FULL A (`02..03`, +20d lock) and FULL B (`03..04`, +20d lock):
        // shared WAL `03` is attributed once to FULL B for storage accounting, yet BOTH generations
        // validate intact AND FULL A inherits WAL `03`'s expired lock (`-1d`) in chain protection!
        let mut pg_full_a = pg_full.clone();
        pg_full_a.manifest.backup_id = db2worm_core::BackupId::new();
        pg_full_a.manifest.archive_file_name = "full_a.7z".to_string();
        pg_full_a.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(20));
        pg_full_a.manifest.pg_pitr.as_mut().unwrap().stop_wal =
            Some("000000010000000000000003".to_string());
        let mut pg_full_b = pg_full;
        pg_full_b.manifest.backup_id = db2worm_core::BackupId::new();
        pg_full_b.manifest.archive_file_name = "full_b.7z".to_string();
        pg_full_b.manifest.created_at_utc = now - chrono::Duration::hours(1);
        pg_full_b.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(20));
        pg_full_b.manifest.pg_pitr.as_mut().unwrap().start_wal =
            Some("000000010000000000000003".to_string());
        pg_full_b.manifest.pg_pitr.as_mut().unwrap().stop_wal =
            Some("000000010000000000000004".to_string());
        let mut pg_wal2_ov = pg_wal3.clone();
        pg_wal2_ov.manifest.backup_id = db2worm_core::BackupId::new();
        pg_wal2_ov.manifest.archive_file_name = "wal02.wal".to_string();
        pg_wal2_ov.manifest.created_at_utc = now - chrono::Duration::hours(2);
        pg_wal2_ov.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(20));
        pg_wal2_ov
            .manifest
            .pg_pitr
            .as_mut()
            .unwrap()
            .wal_segment_name = Some("000000010000000000000002".to_string());
        pg_wal2_ov
            .manifest
            .pg_pitr
            .as_mut()
            .unwrap()
            .last_commit_utc = Some(now - chrono::Duration::hours(2));
        let mut pg_wal3_shared = pg_wal3.clone();
        pg_wal3_shared.manifest.archive_file_name = "wal03.wal".to_string();
        pg_wal3_shared.manifest.worm_lock_until_utc = Some(now - chrono::Duration::days(1));
        let mut pg_wal4 = pg_wal3.clone();
        pg_wal4.manifest.backup_id = db2worm_core::BackupId::new();
        pg_wal4.manifest.archive_file_name = "wal04.wal".to_string();
        pg_wal4.manifest.created_at_utc = now - chrono::Duration::minutes(5);
        pg_wal4.manifest.worm_lock_until_utc = Some(now + chrono::Duration::days(20));
        pg_wal4.manifest.pg_pitr.as_mut().unwrap().wal_segment_name =
            Some("000000010000000000000004".to_string());
        pg_wal4.manifest.pg_pitr.as_mut().unwrap().last_commit_utc =
            Some(now - chrono::Duration::minutes(5));
        let overlap_pg = build_database_chain_overview(
            &[
                pg_full_a,
                pg_full_b.clone(),
                pg_wal2_ov,
                pg_wal3_shared,
                pg_wal4,
            ],
            30,
            now,
        );
        assert_eq!(overlap_pg.len(), 2);
        assert!(
            !overlap_pg[0].has_lsn_gap && !overlap_pg[1].has_lsn_gap,
            "overlapping physical FULLs sharing WAL 03 must both validate intact"
        );
        // FULL A must inherit shared WAL `03`'s expired `-1d` lock (not report fully WORM-locked!).
        assert!(!overlap_pg[0].is_worm_locked);
        assert!(overlap_pg[0].is_partially_worm_locked);
        assert_eq!(
            overlap_pg[0].worm_lock_expires_utc,
            now - chrono::Duration::days(1)
        );

        // Post-stop WAL (`05`) whose `last_commit_utc` precedes the FULL manifest timestamp must
        // still be attributed to FULL B for storage accounting (`log_count == 1`).
        let mut pg_wal5_early_commit = pg_wal3;
        pg_wal5_early_commit.manifest.backup_id = db2worm_core::BackupId::new();
        pg_wal5_early_commit.manifest.archive_file_name = "wal05.wal".to_string();
        pg_wal5_early_commit.manifest.created_at_utc = now - chrono::Duration::minutes(30);
        pg_wal5_early_commit
            .manifest
            .pg_pitr
            .as_mut()
            .unwrap()
            .wal_segment_name = Some("000000010000000000000005".to_string());
        pg_wal5_early_commit
            .manifest
            .pg_pitr
            .as_mut()
            .unwrap()
            .last_commit_utc = Some(now - chrono::Duration::hours(2));
        let post_stop_attr =
            build_database_chain_overview(&[pg_full_b, pg_wal5_early_commit], 30, now);
        assert_eq!(post_stop_attr.len(), 1);
        assert_eq!(post_stop_attr[0].log_count, 1);
    }

    #[test]
    fn status_surfaces_s3_ca_pg_pitr_config_history_and_worm_lock_until() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.path().join("db2worm.toml");

        let mut cfg = DaemonConfig::for_config_path(&cfg_path, Some(data_dir.clone()));
        cfg.storage.smb_unc = None;
        cfg.storage.s3_endpoint = Some("https://s3.internal:9000".to_string());
        cfg.storage.s3_bucket = Some("worm".to_string());
        cfg.storage.s3_ca_cert_path = Some(std::path::PathBuf::from("/etc/db2worm/s3-ca.pem"));
        cfg.databases.push(DatabaseTargetConfig {
            name: "pg_cluster".to_string(),
            engine: DatabaseEngine::PostgreSql,
            host: "127.0.0.1".to_string(),
            port: Some(5432),
            instance_name: None,
            username: Some("db2worm_backup".to_string()),
            password_env: None,
            windows_auth: false,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            msdb_cleanup_retention_days: None,
            require_pg_globals: false,
            pg_backup_mode: PostgreSqlBackupMode::PhysicalBaseAndWal,
            sql_compress: false,
            enabled: true,
        });
        let raw_toml = toml::to_string_pretty(&cfg).unwrap();
        std::fs::write(&cfg_path, &raw_toml).unwrap();
        crate::config_history::capture_config_snapshot_if_changed(
            &data_dir, &cfg_path, "# next", "test",
        )
        .unwrap();

        let now = Utc.with_ymd_and_hms(2026, 12, 21, 10, 0, 0).unwrap();
        let lock_until = now + chrono::Duration::days(30);
        let store = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
        let mut base = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "pg_cluster".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now - chrono::Duration::hours(1),
            created_at_epoch: (now - chrono::Duration::hours(1)).timestamp(),
            archive_file_name: "pg_base.7z".to_string(),
            archive_size_bytes: 2 * GIB,
            archive_sha256: "a".repeat(64),
            original_file_name: "base.tar".to_string(),
            original_size_bytes: 4 * GIB,
            encrypted: true,
            header_encrypted: true,
            compression_level: 1,
            server_free_bytes: 50 * GIB,
            worm_level_at_upload: WormProtectionLevel::Verified,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.24".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: Some(lock_until),
            pg_pitr: Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000002".to_string()),
                stop_wal: Some("000000010000000000000002".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4 * GIB),
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        };
        store
            .record_backup("s3", "DB2WORM/pg_cluster/FULL/pg_base.7z", &base)
            .unwrap();
        base.backup_id = BackupId::new();
        base.backup_kind = BackupKind::Log;
        base.archive_file_name = "000000010000000000000002.wal".to_string();
        base.pg_pitr = Some(db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000000000002".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: Some(now - chrono::Duration::minutes(5)),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        });
        store
            .record_backup(
                "s3",
                "DB2WORM/pg_cluster/LOG/000000010000000000000002.wal",
                &base,
            )
            .unwrap();
        drop(store);

        let report = collect_daemon_status_with_env(&cfg, now, Locale::En, |_| None).unwrap();
        assert_eq!(
            report.s3_ca_cert_path.as_deref(),
            Some("/etc/db2worm/s3-ca.pem")
        );
        assert_eq!(report.pg_physical_pitr_jobs, 1);
        assert_eq!(report.config_history_snapshots, 1);
        assert_eq!(report.databases.len(), 1);
        assert!(report.databases[0].pg_physical_pitr);
        assert_eq!(report.databases[0].worm_lock_until_utc, Some(lock_until));

        let text_en = render_status_text(&report, &cfg_path, Locale::En);
        assert!(text_en.contains("S3 CA Cert:"));
        assert!(text_en.contains("/etc/db2worm/s3-ca.pem"));
        assert!(text_en.contains("PG Physical PITR:"));
        assert!(text_en.contains("Config History:"));
        assert!(text_en.contains("PostgreSql (PITR)"));
        assert!(text_en.contains("locked until 2027-01-20"));

        let text_de = render_status_text(&report, &cfg_path, Locale::De);
        assert!(text_de.contains("Konfig-Verlauf:"));
        assert!(text_de.contains("gesperrt bis 2027-01-20"));
    }

    #[test]
    fn next_runs_name_only_what_really_runs() {
        let mut cfg = DaemonConfig {
            mode: OperatingMode::Production,
            ..Default::default()
        };
        let mut job = crate::jobs::BackupJobConfig {
            name: "pg".to_string(),
            connection_id: "pg".to_string(),
            enabled: true,
            ..Default::default()
        };
        job.schedule.log_enabled = true;
        cfg.jobs = vec![job];
        cfg.file_jobs = vec![crate::file_jobs::FileJobConfig {
            name: "Images".to_string(),
            ..Default::default()
        }];
        // A fixed time, because several kinds of backup can be due in the same minute.
        let now: DateTime<Utc> = "2026-12-23T12:06:00Z".parse().unwrap();
        let labels = |cfg: &DaemonConfig| {
            let mut labels: Vec<String> = compute_next_runs(cfg, now)
                .into_iter()
                .map(|run| run.label)
                .collect();
            labels.sort();
            labels
        };
        assert_eq!(labels(&cfg), ["files:Images", "job:pg (Log)"]);
        cfg.connections = vec![
            toml::from_str("id = 'pg'\nname = 'PG'\nengine = 'postgresql'\nhost = 'db'").unwrap(),
        ];
        cfg.jobs[0].schedule.restore_test_enabled = false;
        assert_eq!(labels(&cfg), ["files:Images", "job:pg (FullRegular)"]);
        cfg.jobs.clear();
        assert_eq!(
            labels(&cfg),
            ["files:Images"],
            "no made-up default schedule"
        );
    }
}
