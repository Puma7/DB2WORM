use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use db2worm_core::file_index::base_id_of_diff;
use db2worm_core::{BackupId, BackupKind, BackupManifest, DatabaseEngine};
use serde::{Deserialize, Serialize};

pub const DEFAULT_FRESH_FULL_MAX_HOURS: i64 = 48;
const MAX_POLICY_DAYS: u32 = 365_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub retention_days: u32,
    pub worm_lock_days: u32,
    pub require_fresh_full_hours: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            retention_days: 35,
            worm_lock_days: 30,
            require_fresh_full_hours: DEFAULT_FRESH_FULL_MAX_HOURS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPlan {
    pub deletable: Vec<BackupManifest>,
    pub protected_by_worm: usize,
    pub protected_by_chain: usize,
    pub aborted_no_fresh_full: bool,
}

fn same_fork(a: &BackupManifest, b: &BackupManifest) -> bool {
    match (&a.mssql_lsn, &b.mssql_lsn) {
        (Some(la), Some(lb)) => la
            .recovery_fork_id
            .eq_ignore_ascii_case(&lb.recovery_fork_id),
        _ => true,
    }
}

fn diff_matches_full(diff: &BackupManifest, full: &BackupManifest) -> bool {
    if !same_fork(diff, full) {
        return false;
    }
    if diff.engine == DatabaseEngine::Files
        && let Some(base) = base_id_of_diff(diff)
    {
        return full.backup_id.to_string() == base;
    }
    match (&diff.mssql_lsn, &full.mssql_lsn) {
        (Some(ld), Some(lf)) => ld
            .differential_base_guid
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(&lf.backup_set_guid)),
        _ => true,
    }
}

fn parse_lsn(raw: &str) -> Option<u128> {
    raw.parse::<u128>().ok()
}

/// Protects PostgreSQL physical PITR (`pg_basebackup` + WAL + `.history`) chain dependencies:
/// 1. Any retained physical WAL segment protects its latest preceding completed physical FULL
///    (`created_at_utc <= min(last_commit_utc, wal.created_at_utc)` and `start_wal <= wal`, same
///    timeline) plus all expired bridge WAL segments in `start_wal..=wal`.
/// 2. If the earliest in-window physical FULL finished strictly after `retention_cutoff`, targets
///    in `[retention_cutoff, first_in_window.created_at_utc)` cannot use that newer base, so the
///    preceding completed physical FULL and its bridge WALs are preserved until those targets expire.
/// 3. Any kept physical FULL (`retained` or `chain_protected`) protects all expired WAL segments
///    within its own `start_wal..=stop_wal` range (preventing `WalGapDetected` when retention cuts
///    between pre-completion WAL archival and basebackup finish time).
/// 4. Any kept physical FULL protects expired `.history` timeline-history files on the timeline.
fn protect_pg_pitr_dependencies(
    db_manifests: &[&BackupManifest],
    retained_ids: &HashSet<BackupId>,
    expired_regular_logs: &[usize],
    retention_cutoff: DateTime<Utc>,
    chain_protected_ids: &mut HashSet<BackupId>,
) {
    let mut physical_fulls: Vec<(&BackupManifest, u32, String, String)> = Vec::new();
    for m in db_manifests {
        if m.backup_kind == BackupKind::Full
            && let Some(pitr) = &m.pg_pitr
            && let (Some(start_wal), Some(stop_wal)) =
                (pitr.start_wal.as_deref(), pitr.stop_wal.as_deref())
        {
            physical_fulls.push((
                m,
                pitr.timeline_id,
                start_wal.to_ascii_uppercase(),
                stop_wal.to_ascii_uppercase(),
            ));
        }
    }
    if physical_fulls.is_empty() {
        return;
    }

    let mut required_wal_ranges: Vec<(u32, String, String)> = Vec::new();
    for m in db_manifests {
        if !retained_ids.contains(&m.backup_id) {
            continue;
        }
        let Some(pitr) = &m.pg_pitr else {
            continue;
        };
        let Some(wal_raw) = pitr.wal_segment_name.as_deref() else {
            continue;
        };
        let wal_upper = wal_raw.to_ascii_uppercase();
        let wal_effective_ts = pitr
            .last_commit_utc
            .map_or(m.created_at_utc, |c| c.min(m.created_at_utc));
        if let Some((base_m, tl, start_wal, _)) =
            physical_fulls.iter().rev().find(|(bm, tl, start_wal, _)| {
                *tl == pitr.timeline_id
                    && bm.created_at_utc <= wal_effective_ts
                    && start_wal.as_str() <= wal_upper.as_str()
            })
        {
            chain_protected_ids.insert(base_m.backup_id);
            required_wal_ranges.push((*tl, start_wal.clone(), wal_upper));
        }
    }

    if let Some((prev_m, prev_tl, prev_start, _)) = physical_fulls
        .iter()
        .rev()
        .find(|(m, _, _, _)| m.created_at_utc <= retention_cutoff)
        && physical_fulls
            .last()
            .is_some_and(|(m, _, _, _)| m.created_at_utc > prev_m.created_at_utc)
    {
        chain_protected_ids.insert(prev_m.backup_id);
        required_wal_ranges.push((
            *prev_tl,
            prev_start.clone(),
            format!("{prev_tl:08X}FFFFFFFFFFFFFFFF"),
        ));
    }

    let mut any_kept_physical_full = false;
    for (full_m, tl, start_wal, stop_wal) in &physical_fulls {
        if retained_ids.contains(&full_m.backup_id)
            || chain_protected_ids.contains(&full_m.backup_id)
        {
            any_kept_physical_full = true;
            required_wal_ranges.push((*tl, start_wal.clone(), stop_wal.clone()));
        }
    }

    for &cand_idx in expired_regular_logs {
        let cand = db_manifests[cand_idx];
        let Some(pitr) = &cand.pg_pitr else {
            continue;
        };
        if let Some(wal_raw) = pitr.wal_segment_name.as_deref() {
            let cand_wal = wal_raw.to_ascii_uppercase();
            let needed = required_wal_ranges.iter().any(|(tl, lo, hi)| {
                *tl == pitr.timeline_id && (lo.as_str()..=hi.as_str()).contains(&cand_wal.as_str())
            });
            if needed {
                chain_protected_ids.insert(cand.backup_id);
            }
        } else if any_kept_physical_full
            && pitr
                .auxiliary_file_name
                .as_deref()
                .is_some_and(|a| a.ends_with(".history"))
        {
            chain_protected_ids.insert(cand.backup_id);
        }
    }
}

/// Checks whether a backup artifact is still protected by WORM immutability at `now_utc`.
/// When the manifest records an explicit per-object `worm_lock_until_utc` deadline (e.g. from
/// S3 Object Lock `HEAD` or frozen at upload time), that exact timestamp takes precedence over
/// the current mutable `policy.worm_lock_days` setting; legacy manifests fall back to `worm_cutoff`.
fn is_protected_by_worm(
    manifest: &BackupManifest,
    worm_cutoff: DateTime<Utc>,
    now_utc: DateTime<Utc>,
) -> bool {
    match manifest.worm_lock_until_utc {
        Some(lock_until) => lock_until > now_utc,
        None => manifest.created_at_utc >= worm_cutoff,
    }
}

/// Computes a canonical grouping key matching database case-sensitivity rules:
/// MS SQL identifiers are case-insensitive; PostgreSQL identifiers preserve case (#36).
#[must_use]
pub fn catalog_identity_key(
    engine: db2worm_core::DatabaseEngine,
    source_id: Option<&str>,
    database_name: &str,
) -> String {
    let raw = source_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(database_name);
    match engine {
        db2worm_core::DatabaseEngine::MsSql => raw.to_ascii_lowercase(),
        db2worm_core::DatabaseEngine::PostgreSql | db2worm_core::DatabaseEngine::Files => {
            raw.to_string()
        }
    }
}

/// Evaluates which backups may be safely purged without breaking any retained
/// FULL -> DIFF -> LOG restore chain (including bridge LOGs crossing the retention cutoff, #8),
/// violating active WORM lock timers, or stalling Test-mode COPY_ONLY pruning (#67).
#[must_use]
pub fn plan_retention(
    manifests: &[BackupManifest],
    policy: &RetentionPolicy,
    now_utc: DateTime<Utc>,
) -> RetentionPlan {
    // Group strictly by `(engine, normalized_identity)` matching `CatalogStore::database_summaries`
    // so multi-engine DBs, blank `source_id`, and MS SQL/PG casing rules stay exact (#36, #121).
    let mut by_db: HashMap<(DatabaseEngine, String), Vec<&BackupManifest>> = HashMap::new();
    for m in manifests {
        let identity = catalog_identity_key(m.engine, m.source_id.as_deref(), &m.database_name);
        by_db.entry((m.engine, identity)).or_default().push(m);
    }

    let fresh_hours = policy
        .require_fresh_full_hours
        .clamp(0, i64::from(MAX_POLICY_DAYS) * 24);
    let fresh_cutoff = now_utc - Duration::hours(fresh_hours);
    let retention_cutoff =
        now_utc - Duration::days(i64::from(policy.retention_days.min(MAX_POLICY_DAYS)));
    let worm_cutoff =
        now_utc - Duration::days(i64::from(policy.worm_lock_days.min(MAX_POLICY_DAYS)));

    let mut deletable = Vec::new();
    let mut protected_by_worm = 0usize;
    let mut protected_by_chain = 0usize;
    let mut any_aborted = false;

    for db_manifests in by_db.values_mut() {
        db_manifests.sort_by_key(|m| m.created_at_utc);

        let has_regular_backups = db_manifests.iter().any(|m| !m.is_copy_only);
        let has_fresh_regular_full = db_manifests.iter().any(|m| {
            m.backup_kind == BackupKind::Full
                && !m.is_copy_only
                && m.created_at_utc >= fresh_cutoff
                && (m.created_at_utc >= retention_cutoff
                    || is_protected_by_worm(m, worm_cutoff, now_utc))
        });
        let has_fresh_copy_only_full = db_manifests.iter().any(|m| {
            m.backup_kind == BackupKind::Full
                && m.is_copy_only
                && m.created_at_utc >= fresh_cutoff
                && (m.created_at_utc >= retention_cutoff
                    || is_protected_by_worm(m, worm_cutoff, now_utc))
        });

        // Self-contained copy-only FULLs may prune in Test mode once a fresh copy-only (or regular) FULL exists (#67).
        if !has_fresh_regular_full && !has_fresh_copy_only_full {
            any_aborted = true;
            continue;
        }
        if has_regular_backups && !has_fresh_regular_full {
            any_aborted = true;
        }

        // First determine which backups MUST stay because they are within retention or WORM lock,
        // and pre-index regular FULLs, DIFFs, expired LOGs, and parsed LSNs once (`O(N)` instead of `O(N^2)`).
        let mut retained_ids: HashSet<BackupId> = HashSet::new();
        let mut regular_fulls: Vec<usize> = Vec::new();
        let mut regular_diffs: Vec<usize> = Vec::new();
        let mut expired_regular_logs: Vec<usize> = Vec::new();
        let mut has_expired_regular = false;
        let mut parsed_lsns: Vec<(Option<u128>, Option<u128>)> =
            Vec::with_capacity(db_manifests.len());

        for (idx, m) in db_manifests.iter().enumerate() {
            let first_lsn = m.mssql_lsn.as_ref().and_then(|l| parse_lsn(&l.first_lsn));
            let last_lsn = m.mssql_lsn.as_ref().and_then(|l| parse_lsn(&l.last_lsn));
            parsed_lsns.push((first_lsn, last_lsn));

            let is_retained = m.created_at_utc >= retention_cutoff
                || is_protected_by_worm(m, worm_cutoff, now_utc);
            if is_retained {
                retained_ids.insert(m.backup_id);
            } else if !m.is_copy_only || m.pg_pitr.is_some() {
                has_expired_regular = true;
                if m.backup_kind == BackupKind::Log {
                    expired_regular_logs.push(idx);
                }
            }
            if !m.is_copy_only {
                match m.backup_kind {
                    BackupKind::Full => regular_fulls.push(idx),
                    BackupKind::Diff => regular_diffs.push(idx),
                    BackupKind::Log => {}
                }
            }
        }

        // Dependency protection (#8): for EVERY retained regular DIFF/LOG, protect its base FULL,
        // matching DIFF base, and ALL intervening expired bridge LOGs on the same recovery fork.
        // Skip the scan altogether when no regular backup is old enough to be pruned.
        let mut chain_protected_ids: HashSet<BackupId> = HashSet::new();
        if has_expired_regular {
            // Group retained LOG requirements per `(anchor_idx, fork_key)` so bridge-LOG evaluation
            // runs once per unique anchor instead of once per retained LOG (`O(N)`).
            type LogBridgeKey = (usize, Option<String>);
            type LogBridgeWindow<'a> = (&'a BackupManifest, Option<u128>, bool);
            let mut log_bridge_windows: HashMap<LogBridgeKey, LogBridgeWindow<'_>> = HashMap::new();

            for (idx, m) in db_manifests.iter().enumerate() {
                if !retained_ids.contains(&m.backup_id)
                    || m.backup_kind == BackupKind::Full
                    || m.is_copy_only
                    || m.pg_pitr.is_some()
                {
                    continue;
                }
                let m_last_lsn = parsed_lsns[idx].1;
                let base_full_idx = regular_fulls.iter().rev().copied().find(|&cand_idx| {
                    let cand = db_manifests[cand_idx];
                    let lsn_ok = match (parsed_lsns[cand_idx].1, m_last_lsn) {
                        (Some(cand_last), Some(target_last)) => cand_last <= target_last,
                        _ => true,
                    };
                    cand.created_at_utc <= m.created_at_utc
                        && lsn_ok
                        && if m.backup_kind == BackupKind::Diff {
                            diff_matches_full(m, cand)
                        } else {
                            same_fork(m, cand)
                        }
                });
                let Some(full_idx) = base_full_idx else {
                    // Fail closed (#8): if dependencies cannot be established, protect older regular backups.
                    for older in db_manifests.iter() {
                        if !older.is_copy_only && older.created_at_utc <= m.created_at_utc {
                            chain_protected_ids.insert(older.backup_id);
                        }
                    }
                    continue;
                };
                let full = db_manifests[full_idx];
                chain_protected_ids.insert(full.backup_id);

                if m.backup_kind == BackupKind::Log {
                    let base_diff_idx = regular_diffs.iter().rev().copied().find(|&cand_idx| {
                        let cand = db_manifests[cand_idx];
                        let lsn_ok = match (parsed_lsns[cand_idx].1, m_last_lsn) {
                            (Some(cand_last), Some(target_last)) => cand_last <= target_last,
                            _ => true,
                        };
                        cand.created_at_utc >= full.created_at_utc
                            && cand.created_at_utc <= m.created_at_utc
                            && lsn_ok
                            && diff_matches_full(cand, full)
                    });
                    let anchor_idx = if let Some(diff_idx) = base_diff_idx {
                        chain_protected_ids.insert(db_manifests[diff_idx].backup_id);
                        diff_idx
                    } else {
                        full_idx
                    };
                    if !expired_regular_logs.is_empty() {
                        let fork_key = m
                            .mssql_lsn
                            .as_ref()
                            .map(|l| l.recovery_fork_id.to_ascii_lowercase());
                        let target_first = parsed_lsns[idx].0;
                        let entry = log_bridge_windows
                            .entry((anchor_idx, fork_key))
                            .or_insert((m, None, false));
                        match target_first {
                            Some(t_lsn) => {
                                entry.1 = Some(entry.1.map_or(t_lsn, |cur| cur.max(t_lsn)));
                            }
                            None => {
                                entry.2 = true;
                            }
                        }
                    }
                }
            }

            // Protect ALL expired bridge LOGs between each referenced anchor and its retained LOGs (#8).
            for ((anchor_idx, _), (rep_manifest, max_target_first, any_missing_target_lsn)) in
                log_bridge_windows
            {
                let anchor = db_manifests[anchor_idx];
                let anchor_last_lsn = parsed_lsns[anchor_idx].1;
                for &cand_idx in &expired_regular_logs {
                    let cand = db_manifests[cand_idx];
                    if !same_fork(cand, rep_manifest) {
                        continue;
                    }
                    let (cand_first, cand_last) = parsed_lsns[cand_idx];
                    let effective_target_first = if any_missing_target_lsn {
                        None
                    } else {
                        max_target_first
                    };
                    let bridges_anchor = if let (Some(a_lsn), Some(t_lsn), Some(cf), Some(cl)) = (
                        anchor_last_lsn,
                        effective_target_first,
                        cand_first,
                        cand_last,
                    ) {
                        cf <= t_lsn
                            && (cl > a_lsn
                                || (cl == a_lsn && cand.created_at_utc >= anchor.created_at_utc))
                    } else {
                        cand.created_at_utc >= anchor.created_at_utc
                    };

                    if bridges_anchor {
                        chain_protected_ids.insert(cand.backup_id);
                    }
                }
            }

            protect_pg_pitr_dependencies(
                db_manifests,
                &retained_ids,
                &expired_regular_logs,
                retention_cutoff,
                &mut chain_protected_ids,
            );
        }

        for m in db_manifests.iter() {
            if m.created_at_utc >= retention_cutoff {
                continue;
            }
            if !m.is_copy_only && !has_fresh_regular_full {
                continue;
            }
            if is_protected_by_worm(m, worm_cutoff, now_utc) {
                protected_by_worm += 1;
                continue;
            }
            if chain_protected_ids.contains(&m.backup_id) {
                protected_by_chain += 1;
                continue;
            }
            deletable.push((*m).clone());
        }
    }

    deletable.sort_by_key(|m| m.created_at_utc);
    RetentionPlan {
        deletable,
        protected_by_worm,
        protected_by_chain,
        aborted_no_fresh_full: any_aborted,
    }
}
