use std::collections::HashMap;

use chrono::{DateTime, Utc};
use db2worm_core::{BackupKind, BackupManifest, DatabaseEngine};
use serde::{Deserialize, Serialize};

use crate::error::PgError;

/// Default PostgreSQL WAL segment size (16 MiB).
pub const DEFAULT_PG_WAL_SEGSIZE_BYTES: u64 = 16 * 1024 * 1024;
type WalCoords = (u32, u32, u32);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgBaseBackupInfo {
    pub backup_id: String,
    pub path: String,
    pub timeline_id: u32,
    pub start_wal: String,
    pub stop_wal: String,
    pub finished_at_utc: DateTime<Utc>,
    pub verified: bool,
    /// Cluster `system_identifier`, unknown for backups taken before it was recorded.
    #[serde(default)]
    pub system_identifier: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgWalSegmentInfo {
    pub file_name: String,
    pub path: String,
    /// When the WAL file arrived in the archive store (NOT transaction commit time!).
    pub archived_at_utc: DateTime<Utc>,
    /// Verified latest transaction commit timestamp recorded inside this WAL segment (#19).
    #[serde(default)]
    pub last_commit_utc: Option<DateTime<Utc>>,
    /// Whether the segment was read completely, see `PgPitrMetadata::wal_commits_inspected`.
    #[serde(default)]
    pub wal_commits_inspected: bool,
    /// Cluster `system_identifier` from the segment header, unknown for older archives.
    #[serde(default)]
    pub system_identifier: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRestorePlan {
    pub base_backup: PgBaseBackupInfo,
    pub wal_segments: Vec<PgWalSegmentInfo>,
    pub covered_until_utc: DateTime<Utc>,
    /// `recovery_target_time` to render. `None` means "replay every staged WAL segment": either no
    /// target was requested, or no commit after the target is archived. PostgreSQL only stops at a
    /// commit *later* than the target and refuses to start when it never sees one.
    pub target_utc: Option<DateTime<Utc>>,
    /// True only when commit timestamps confirm coverage beyond the base backup finish boundary (#19).
    pub commit_coverage_verified: bool,
}

impl PgRestorePlan {
    /// Latest point in time for which the archive demonstrably kept up. Trailing segments that were
    /// read completely and hold no commit prove that archiving works on an idle cluster, so their
    /// arrival time counts. A trailing segment that contains commits counts only up to its last
    /// commit, and one that could not be read counts for nothing, which keeps delayed archiving
    /// visible (#19).
    #[must_use]
    pub fn archive_current_until_utc(&self) -> DateTime<Utc> {
        self.wal_segments
            .last()
            .filter(|seg| seg.wal_commits_inspected && seg.last_commit_utc.is_none())
            .map_or(self.covered_until_utc, |seg| {
                self.covered_until_utc.max(seg.archived_at_utc)
            })
    }
}

/// Best reachable consistent PostgreSQL physical PITR recovery point (stopping honestly before
/// any post-base WAL gap or falling back to an older intact base backup when a newer base backup
/// is missing mandatory `start_wal..=stop_wal` segments), accompanied by an explicit `limitation`
/// diagnostic whenever a gap, fallback, or unreached target constrained recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgBestReachablePlan {
    pub plan: PgRestorePlan,
    pub limitation: Option<String>,
}

/// Extracts PostgreSQL physical PITR chain inputs `(bases, wals, wal_segsize_bytes)` directly from
/// a slice of `BackupManifest`s so catalog, watcher, restore, and daemon status share one
/// deterministic Single Source of Truth.
#[must_use]
pub fn extract_pg_pitr_chain_inputs(
    manifests: &[BackupManifest],
) -> (Vec<PgBaseBackupInfo>, Vec<PgWalSegmentInfo>, u64) {
    let mut bases = Vec::new();
    let mut wals = Vec::new();
    let mut segsize_latest: Option<(DateTime<Utc>, u64)> = None;

    for m in manifests {
        if m.engine != DatabaseEngine::PostgreSql {
            continue;
        }
        let Some(pitr) = m.pg_pitr.as_ref() else {
            continue;
        };
        if let Some(sz) = pitr.wal_segsize_bytes
            && segsize_latest.is_none_or(|(ts, _)| m.created_at_utc > ts)
        {
            segsize_latest = Some((m.created_at_utc, sz));
        }
        match m.backup_kind {
            BackupKind::Full => {
                if let (Some(start_wal), Some(stop_wal)) =
                    (pitr.start_wal.as_ref(), pitr.stop_wal.as_ref())
                {
                    bases.push(PgBaseBackupInfo {
                        backup_id: m.backup_id.to_string(),
                        path: m.archive_file_name.clone(),
                        timeline_id: pitr.timeline_id,
                        start_wal: start_wal.clone(),
                        stop_wal: stop_wal.clone(),
                        finished_at_utc: m.created_at_utc,
                        verified: true,
                        system_identifier: pitr.system_identifier,
                    });
                }
            }
            BackupKind::Log => {
                if let Some(wal_name) = pitr.wal_segment_name.as_ref() {
                    wals.push(PgWalSegmentInfo {
                        file_name: wal_name.clone(),
                        path: m.archive_file_name.clone(),
                        archived_at_utc: m.created_at_utc,
                        last_commit_utc: pitr.last_commit_utc,
                        system_identifier: pitr.system_identifier,
                        wal_commits_inspected: pitr.wal_commits_inspected,
                    });
                }
            }
            BackupKind::Diff => {}
        }
    }

    let segsize = segsize_latest.map_or(DEFAULT_PG_WAL_SEGSIZE_BYTES, |(_, sz)| sz);
    (bases, wals, segsize)
}

/// Parses a standard 24-hex-digit PostgreSQL WAL segment filename (`TTTTTTTTLLLLLLLLSSSSSSSS`).
pub fn parse_wal_filename(name: &str) -> Result<(u32, u32, u32), PgError> {
    let trimmed = name.trim();
    if trimmed.len() != 24 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PgError::InvalidWalFilename(name.to_string()));
    }
    let timeline = u32::from_str_radix(&trimmed[0..8], 16)
        .map_err(|_| PgError::InvalidWalFilename(name.to_string()))?;
    let log_id = u32::from_str_radix(&trimmed[8..16], 16)
        .map_err(|_| PgError::InvalidWalFilename(name.to_string()))?;
    let seg_id = u32::from_str_radix(&trimmed[16..24], 16)
        .map_err(|_| PgError::InvalidWalFilename(name.to_string()))?;
    Ok((timeline, log_id, seg_id))
}

#[must_use]
pub fn format_wal_filename(timeline: u32, log_id: u32, seg_id: u32) -> String {
    format!("{timeline:08X}{log_id:08X}{seg_id:08X}")
}

/// Advances a PostgreSQL WAL segment coordinate by one for a given `wal_segsize_bytes`
/// (power-of-two in `1 MiB..=1 GiB`; defaults to 16 MiB where wrap occurs at `0xFF`).
#[must_use]
pub const fn next_wal_coords_with_segsize(
    timeline: u32,
    log_id: u32,
    seg_id: u32,
    wal_segsize_bytes: u64,
) -> (u32, u32, u32) {
    let segs_per_log: u64 = if wal_segsize_bytes == 0 || wal_segsize_bytes > 0x1_0000_0000 {
        0x100
    } else {
        0x1_0000_0000 / wal_segsize_bytes
    };
    let max_seg = (segs_per_log.saturating_sub(1)) as u32;
    if seg_id >= max_seg {
        (timeline, log_id.saturating_add(1), 0)
    } else {
        (timeline, log_id, seg_id + 1)
    }
}

/// Advances a standard 16 MiB PostgreSQL WAL segment coordinate by one (wrapping `seg_id` at `0xFF`).
#[must_use]
pub const fn next_wal_coords(timeline: u32, log_id: u32, seg_id: u32) -> (u32, u32, u32) {
    next_wal_coords_with_segsize(timeline, log_id, seg_id, DEFAULT_PG_WAL_SEGSIZE_BYTES)
}

/// Resolves a gap-free PostgreSQL physical PITR chain (`pg_basebackup` + contiguous WAL segments)
/// using the standard 16 MiB WAL segment size.
/// Never treats delayed WAL arrival (`archived_at_utc`) as proof of transaction commit coverage (#19):
/// recovery coverage advances strictly on `last_commit_utc` when available.
pub fn resolve_pg_pitr_chain(
    base_backups: &[PgBaseBackupInfo],
    wal_segments: &[PgWalSegmentInfo],
    target_utc: Option<DateTime<Utc>>,
) -> Result<PgRestorePlan, PgError> {
    resolve_pg_pitr_chain_with_segsize(
        base_backups,
        wal_segments,
        target_utc,
        DEFAULT_PG_WAL_SEGSIZE_BYTES,
    )
}

/// False only when both identifiers are known and differ, so archives written before the
/// identifier was recorded stay usable.
#[must_use]
pub fn pg_system_identifiers_compatible(a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

/// Returns the newest WAL segment archived after the newest base backup that no base backup can
/// replay, because the cluster switched its timeline (failover) or was re-initialised. Point-in-time
/// recovery does not cover such WAL until a new `pg_basebackup` exists.
#[must_use]
pub fn find_unanchored_pg_wal<'a>(
    base_backups: &[PgBaseBackupInfo],
    wal_segments: &'a [PgWalSegmentInfo],
) -> Option<&'a PgWalSegmentInfo> {
    let newest_base = base_backups.iter().map(|b| b.finished_at_utc).max()?;
    wal_segments
        .iter()
        .filter(|wal| wal.archived_at_utc > newest_base)
        .filter(|wal| {
            parse_wal_filename(&wal.file_name).is_ok_and(|(timeline, _, _)| {
                !base_backups.iter().any(|b| {
                    b.timeline_id == timeline
                        && pg_system_identifiers_compatible(
                            b.system_identifier,
                            wal.system_identifier,
                        )
                })
            })
        })
        .max_by_key(|wal| wal.archived_at_utc)
}

fn parse_sorted_wals(
    wal_segments: &[PgWalSegmentInfo],
) -> Result<Vec<(WalCoords, &PgWalSegmentInfo)>, PgError> {
    let mut parsed = wal_segments
        .iter()
        .map(|wal| Ok((parse_wal_filename(&wal.file_name)?, wal)))
        .collect::<Result<Vec<_>, PgError>>()?;
    parsed.sort_by_key(|(coords, _)| *coords);
    Ok(parsed)
}

/// Shared base+WAL walker used by both strict PITR resolution and best-reachable prefix selection.
/// Returns `(plan, post_stop_gap)` where `post_stop_gap` is `Some((expected_wal, next_available_wal))`
/// whenever a detached WAL exists beyond a gap after `stop_wal`.
fn walk_pg_base_chain(
    base: &PgBaseBackupInfo,
    sorted_wals: &[(WalCoords, &PgWalSegmentInfo)],
    target_utc: Option<DateTime<Utc>>,
    wal_segsize_bytes: u64,
) -> Result<(PgRestorePlan, Option<(String, String)>), PgError> {
    let (start_tl, start_log, start_seg) = parse_wal_filename(&base.start_wal)?;
    let (stop_tl, stop_log, stop_seg) = parse_wal_filename(&base.stop_wal)?;
    if start_tl != base.timeline_id || stop_tl != base.timeline_id {
        return Err(PgError::InvalidWalFilename(base.start_wal.clone()));
    }

    let limit = target_utc.unwrap_or(DateTime::<Utc>::MAX_UTC);
    let total_wal_count = sorted_wals.len();
    let timeline_wals: Vec<(WalCoords, &PgWalSegmentInfo)> = sorted_wals
        .iter()
        .filter(|(coords, wal)| {
            coords.0 == base.timeline_id
                && pg_system_identifiers_compatible(base.system_identifier, wal.system_identifier)
        })
        .copied()
        .collect();
    let mut wal_by_coords: HashMap<WalCoords, &PgWalSegmentInfo> = HashMap::new();
    for (coords, wal) in &timeline_wals {
        // A re-initialised cluster repeats segment names: prefer the exact cluster match, and
        // among equal matches the last copy.
        let slot = wal_by_coords.entry(*coords).or_insert(wal);
        if wal.system_identifier == base.system_identifier
            || slot.system_identifier != base.system_identifier
        {
            *slot = wal;
        }
    }

    let mut chosen = Vec::new();
    let mut cur = (start_tl, start_log, start_seg);
    let mut covered_until = base.finished_at_utc;
    let mut any_commit_ts = false;

    // 1) Require every WAL segment from start_wal through stop_wal (mandatory for consistent basebackup recovery).
    let mut reached_stop = false;
    for _ in 0..=total_wal_count {
        let Some(seg) = wal_by_coords.get(&cur) else {
            let next_avail = timeline_wals
                .iter()
                .find(|(c, _)| cur.cmp(c).is_lt())
                .map_or_else(|| "<none>".to_string(), |(_, w)| w.file_name.clone());
            return Err(PgError::WalGapDetected {
                timeline: base.timeline_id,
                expected: format_wal_filename(cur.0, cur.1, cur.2),
                next_available: next_avail,
            });
        };
        chosen.push((*seg).clone());
        if let Some(commit_ts) = seg.last_commit_utc {
            covered_until = covered_until.max(commit_ts);
            if commit_ts > base.finished_at_utc {
                any_commit_ts = true;
            }
        }
        if cur == (stop_tl, stop_log, stop_seg) {
            reached_stop = true;
            break;
        }
        cur = next_wal_coords_with_segsize(cur.0, cur.1, cur.2, wal_segsize_bytes);
    }
    if !reached_stop {
        return Err(PgError::WalGapDetected {
            timeline: base.timeline_id,
            expected: format_wal_filename(cur.0, cur.1, cur.2),
            next_available: "<none>".to_string(),
        });
    }

    // 2) Walk contiguous WAL beyond stop_wal until a commit *later* than the target is staged:
    // PostgreSQL stops recovery only when it reads such a commit. If the archive ends (or has a gap)
    // before one appears, fall back to the segments that reach the target and replay them fully.
    let mut post_gap: Option<(String, String)> = None;
    let mut len_reaching_target: Option<usize> = None;
    let mut next_cur = next_wal_coords_with_segsize(cur.0, cur.1, cur.2, wal_segsize_bytes);
    for _ in 0..=total_wal_count {
        if covered_until > limit {
            break;
        }
        if covered_until == limit {
            // Several segments can end with a commit at exactly this time; all of them count.
            let is_new = chosen
                .last()
                .is_some_and(|seg| seg.last_commit_utc == Some(limit));
            if is_new || len_reaching_target.is_none() {
                len_reaching_target = Some(chosen.len());
            }
        }
        if let Some(seg) = wal_by_coords.get(&next_cur) {
            chosen.push((*seg).clone());
            if let Some(commit_ts) = seg.last_commit_utc {
                covered_until = covered_until.max(commit_ts);
                if commit_ts > base.finished_at_utc {
                    any_commit_ts = true;
                }
            }
            next_cur =
                next_wal_coords_with_segsize(next_cur.0, next_cur.1, next_cur.2, wal_segsize_bytes);
        } else {
            if let Some((_, detached)) = timeline_wals.iter().find(|(c, _)| next_cur.cmp(c).is_lt())
            {
                post_gap = Some((
                    format_wal_filename(next_cur.0, next_cur.1, next_cur.2),
                    detached.file_name.clone(),
                ));
            }
            break;
        }
    }
    let mut recovery_target = target_utc;
    if covered_until == limit
        && let Some(len) = len_reaching_target
    {
        // Replaying everything is only exact when no unread segment can hide a later commit.
        // Otherwise the target stays: PostgreSQL then refuses to start rather than replay too much.
        // A gap behind it is the reason why, so it stays as well.
        if chosen[..len].iter().all(|seg| seg.wal_commits_inspected) {
            post_gap = None;
            chosen.truncate(len);
            recovery_target = None;
        }
    }

    Ok((
        PgRestorePlan {
            base_backup: base.clone(),
            wal_segments: chosen,
            covered_until_utc: covered_until,
            target_utc: recovery_target,
            commit_coverage_verified: any_commit_ts || target_utc == Some(base.finished_at_utc),
        },
        post_gap,
    ))
}

/// Resolves a gap-free PostgreSQL physical PITR chain honoring a custom `wal_segsize_bytes`
/// (e.g., 64 MiB or 1 GiB) and setting `commit_coverage_verified` only from commits strictly
/// beyond `base.finished_at_utc` (#36).
pub fn resolve_pg_pitr_chain_with_segsize(
    base_backups: &[PgBaseBackupInfo],
    wal_segments: &[PgWalSegmentInfo],
    target_utc: Option<DateTime<Utc>>,
    wal_segsize_bytes: u64,
) -> Result<PgRestorePlan, PgError> {
    let limit = target_utc.unwrap_or(DateTime::<Utc>::MAX_UTC);
    let mut bases: Vec<&PgBaseBackupInfo> = base_backups
        .iter()
        .filter(|b| b.verified && b.finished_at_utc <= limit)
        .collect();
    bases.sort_by_key(|b| std::cmp::Reverse(b.finished_at_utc));
    let sorted_wals = parse_sorted_wals(wal_segments)?;

    // An older base backup can reach a given time as well when WAL of the newest one is missing.
    // Without a time, the newest state is wanted: an older one must not be used silently.
    if target_utc.is_none() {
        bases.truncate(1);
    }
    let mut newest_error = None;
    for base in bases {
        match plan_from_base(base, &sorted_wals, target_utc, wal_segsize_bytes) {
            Ok(plan) => return Ok(plan),
            Err(err) => {
                newest_error.get_or_insert(err);
            }
        }
    }
    Err(newest_error.unwrap_or(PgError::NoBaseBackupFound))
}

/// A plan from this base backup, or an error if it does not reach the requested time without a gap.
fn plan_from_base(
    base: &PgBaseBackupInfo,
    sorted_wals: &[(WalCoords, &PgWalSegmentInfo)],
    target_utc: Option<DateTime<Utc>>,
    wal_segsize_bytes: u64,
) -> Result<PgRestorePlan, PgError> {
    let (plan, post_gap) = walk_pg_base_chain(base, sorted_wals, target_utc, wal_segsize_bytes)?;

    if let Some((expected, next_available)) = post_gap {
        return Err(PgError::WalGapDetected {
            timeline: base.timeline_id,
            expected,
            next_available,
        });
    }

    if let Some(requested) = target_utc
        && plan.covered_until_utc < requested
    {
        return Err(PgError::TargetTimeNotCovered {
            covered_until: plan.covered_until_utc.to_rfc3339(),
            requested: requested.to_rfc3339(),
        });
    }

    Ok(plan)
}

/// Resolves the best reachable consistent PostgreSQL physical PITR prefix using the standard
/// 16 MiB WAL segment size.
pub fn resolve_pg_best_reachable_chain(
    base_backups: &[PgBaseBackupInfo],
    wal_segments: &[PgWalSegmentInfo],
    target_utc: Option<DateTime<Utc>>,
) -> Result<PgBestReachablePlan, PgError> {
    resolve_pg_best_reachable_chain_with_segsize(
        base_backups,
        wal_segments,
        target_utc,
        DEFAULT_PG_WAL_SEGSIZE_BYTES,
    )
}

/// Single-Source-of-Truth best-reachable PostgreSQL physical PITR resolver shared by catalog
/// summaries, WORM timeline reconstruction, daemon chain overview, and `--latest-reachable`
/// restores:
/// - Fails closed on any base backup missing its mandatory `start_wal..=stop_wal` consistency span.
/// - Stops honestly before any post-`stop_wal` WAL gap and falls back to an older intact base
///   backup when a newer base backup is incomplete, surfacing the exact cause in `limitation`.
pub fn resolve_pg_best_reachable_chain_with_segsize(
    base_backups: &[PgBaseBackupInfo],
    wal_segments: &[PgWalSegmentInfo],
    target_utc: Option<DateTime<Utc>>,
    wal_segsize_bytes: u64,
) -> Result<PgBestReachablePlan, PgError> {
    let limit = target_utc.unwrap_or(DateTime::<Utc>::MAX_UTC);
    let mut eligible_bases: Vec<&PgBaseBackupInfo> = base_backups
        .iter()
        .filter(|b| b.verified && b.finished_at_utc <= limit)
        .collect();
    if eligible_bases.is_empty() {
        return Err(PgError::NoBaseBackupFound);
    }
    eligible_bases.sort_by_key(|b| std::cmp::Reverse(b.finished_at_utc));

    let sorted_wals = parse_sorted_wals(wal_segments)?;
    let mut best: Option<(PgRestorePlan, Option<(String, String)>)> = None;
    let mut first_base_err: Option<(DateTime<Utc>, PgError)> = None;

    for base in eligible_bases {
        match walk_pg_base_chain(base, &sorted_wals, target_utc, wal_segsize_bytes) {
            Ok((plan, post_gap)) => {
                let replace = match &best {
                    None => true,
                    Some((cur_plan, cur_gap)) => {
                        plan.covered_until_utc > cur_plan.covered_until_utc
                            || (plan.covered_until_utc == cur_plan.covered_until_utc
                                && post_gap.is_none()
                                && cur_gap.is_some())
                    }
                };
                if replace {
                    best = Some((plan, post_gap));
                }
            }
            Err(err) => {
                if first_base_err.is_none() {
                    first_base_err = Some((base.finished_at_utc, err));
                }
            }
        }
    }

    let Some((mut plan, post_gap)) = best else {
        return Err(first_base_err.map_or(PgError::NoBaseBackupFound, |(_, err)| err));
    };

    let limitation = if let Some(req) = target_utc
        && plan.covered_until_utc < req
    {
        // Clear unreachable `target_utc` so generated `postgresql.auto.conf` promotes cleanly at
        // the end of the staged WAL prefix instead of failing recovery waiting for absent WAL.
        plan.target_utc = None;
        match post_gap {
            Some((expected, detached)) => Some(format!(
                "WAL gap detected on timeline {} (expected {expected}, next available {detached}); best reachable PITR point is {} (before requested {})",
                plan.base_backup.timeline_id,
                plan.covered_until_utc.to_rfc3339(),
                req.to_rfc3339()
            )),
            None => Some(format!(
                "Requested target {} exceeds latest covered PITR point {}",
                req.to_rfc3339(),
                plan.covered_until_utc.to_rfc3339()
            )),
        }
    } else if let Some((expected, detached)) = post_gap {
        Some(format!(
            "WAL gap detected on timeline {} (expected {expected}, next available {detached}); best reachable PITR point is {}",
            plan.base_backup.timeline_id,
            plan.covered_until_utc.to_rfc3339()
        ))
    } else if let Some((err_ts, newer_err)) = first_base_err
        && err_ts > plan.base_backup.finished_at_utc
    {
        Some(format!(
            "Newer PostgreSQL base backup is incomplete ({newer_err}); falling back to intact base backup '{}' covering up to {}",
            plan.base_backup.backup_id,
            plan.covered_until_utc.to_rfc3339()
        ))
    } else if target_utc.is_none()
        && let Some(wal) = find_unanchored_pg_wal(base_backups, wal_segments)
    {
        Some(format!(
            "WAL segment {} archived at {} belongs to a new timeline or a re-initialised cluster without a base backup; best reachable PITR point is {}",
            wal.file_name,
            wal.archived_at_utc.to_rfc3339(),
            plan.covered_until_utc.to_rfc3339()
        ))
    } else {
        None
    };

    Ok(PgBestReachablePlan { plan, limitation })
}

const MIN_PG_WAL_SEGSIZE_BYTES: u64 = 1024 * 1024;
const MAX_PG_WAL_SEGSIZE_BYTES: u64 = 1024 * 1024 * 1024;
const PG_MAX_IDENT_BYTES: usize = 63;

#[must_use]
const fn effective_pg_wal_segsize(wal_segsize_bytes: u64) -> u64 {
    if wal_segsize_bytes.is_power_of_two()
        && wal_segsize_bytes >= MIN_PG_WAL_SEGSIZE_BYTES
        && wal_segsize_bytes <= MAX_PG_WAL_SEGSIZE_BYTES
    {
        wal_segsize_bytes
    } else {
        DEFAULT_PG_WAL_SEGSIZE_BYTES
    }
}

/// Parses a PostgreSQL LSN string (`"HI/LO"`, e.g. `"0/2000028"`) into a 64-bit byte offset.
pub fn parse_pg_lsn(raw: &str) -> Result<u64, PgError> {
    let trimmed = raw.trim();
    let Some((hi_raw, lo_raw)) = trimmed.split_once('/') else {
        return Err(PgError::InvalidConfig(format!(
            "invalid PostgreSQL LSN '{trimmed}' (expected HI/LO hex)"
        )));
    };
    if hi_raw.len() > 8 || lo_raw.len() > 8 {
        return Err(PgError::InvalidConfig(format!(
            "invalid PostgreSQL LSN '{trimmed}'"
        )));
    }
    let hi = u32::from_str_radix(hi_raw, 16)
        .map_err(|_| PgError::InvalidConfig(format!("invalid PostgreSQL LSN '{trimmed}'")))?;
    let lo = u32::from_str_radix(lo_raw, 16)
        .map_err(|_| PgError::InvalidConfig(format!("invalid PostgreSQL LSN '{trimmed}'")))?;
    Ok((u64::from(hi) << 32) + u64::from(lo))
}

/// Converts a PostgreSQL `(timeline, lsn)` pair into its 24-hex WAL segment filename using
/// PostgreSQL's `XLByteToSeg` / `XLByteToPrevSeg` rules (`is_end_boundary = true` treats exact
/// segment boundaries as belonging to the preceding segment).
pub fn lsn_to_wal_filename(
    timeline: u32,
    lsn: u64,
    wal_segsize_bytes: u64,
    is_end_boundary: bool,
) -> Result<String, PgError> {
    if timeline == 0 {
        return Err(PgError::InvalidWalFilename(
            "timeline_id must be >= 1".to_string(),
        ));
    }
    let segsize = effective_pg_wal_segsize(wal_segsize_bytes);
    let eff_lsn = if is_end_boundary && lsn > 0 {
        lsn - 1
    } else {
        lsn
    };
    let seg_no = eff_lsn / segsize;
    let segs_per_log = 0x1_0000_0000u64 / segsize;
    let log_id = (seg_no / segs_per_log) as u32;
    let seg_id = (seg_no % segs_per_log) as u32;
    Ok(format_wal_filename(timeline, log_id, seg_id))
}

#[derive(Debug, Deserialize)]
struct PgManifestWalRange {
    #[serde(rename = "Timeline")]
    timeline: u32,
    #[serde(rename = "Start-LSN")]
    start_lsn: String,
    #[serde(rename = "End-LSN")]
    end_lsn: String,
}

/// Extracts `(timeline_id, start_wal, stop_wal)` from a PostgreSQL 13+ `backup_manifest` JSON
/// payload (or a trailing tail window containing `"WAL-Ranges"`).
pub fn parse_pg_backup_manifest_wal_range(
    manifest_tail: &str,
    wal_segsize_bytes: u64,
) -> Result<(u32, String, String), PgError> {
    let Some(key_pos) = manifest_tail.rfind("\"WAL-Ranges\"") else {
        return Err(PgError::InvalidConfig(
            "backup_manifest is missing \"WAL-Ranges\" metadata".to_string(),
        ));
    };
    let after_key = &manifest_tail[key_pos..];
    let Some(arr_start) = after_key.find('[') else {
        return Err(PgError::InvalidConfig(
            "backup_manifest \"WAL-Ranges\" is missing array start".to_string(),
        ));
    };
    let rest = &after_key[arr_start..];
    let Some(arr_end) = rest.find(']') else {
        return Err(PgError::InvalidConfig(
            "backup_manifest \"WAL-Ranges\" is missing array end".to_string(),
        ));
    };
    let arr_json = &rest[..=arr_end];
    let ranges: Vec<PgManifestWalRange> = serde_json::from_str(arr_json).map_err(|e| {
        PgError::InvalidConfig(format!("failed parsing backup_manifest WAL-Ranges: {e}"))
    })?;
    let Some(last) = ranges.last() else {
        return Err(PgError::InvalidConfig(
            "backup_manifest \"WAL-Ranges\" array is empty".to_string(),
        ));
    };
    let start_lsn = parse_pg_lsn(&last.start_lsn)?;
    let end_lsn = parse_pg_lsn(&last.end_lsn)?;
    if end_lsn < start_lsn {
        return Err(PgError::InvalidConfig(format!(
            "backup_manifest WAL-Ranges End-LSN ({}) precedes Start-LSN ({})",
            last.end_lsn, last.start_lsn
        )));
    }
    let start_wal = lsn_to_wal_filename(last.timeline, start_lsn, wal_segsize_bytes, false)?;
    let stop_wal = if end_lsn > start_lsn {
        lsn_to_wal_filename(last.timeline, end_lsn, wal_segsize_bytes, true)?
    } else {
        start_wal.clone()
    };
    Ok((last.timeline, start_wal, stop_wal))
}

fn parse_pg_commit_timestamp(after_commit: &str) -> Option<DateTime<Utc>> {
    let mut parts = after_commit.split_whitespace();
    let date = parts.next()?;
    let time_raw = parts.next()?.trim_end_matches([';', ',']);
    let candidate = format!("{date} {time_raw}");
    if let Ok(dt) = DateTime::parse_from_str(&candidate, "%Y-%m-%d %H:%M:%S%.f%#z") {
        return Some(dt.with_timezone(&Utc));
    }
    let tz_word = parts.next()?.trim_end_matches([';', ',']);
    if tz_word.eq_ignore_ascii_case("UTC") || tz_word.eq_ignore_ascii_case("GMT") {
        let naive =
            chrono::NaiveDateTime::parse_from_str(&candidate, "%Y-%m-%d %H:%M:%S%.f").ok()?;
        return Some(naive.and_utc());
    }
    None
}

/// Parses `pg_waldump -r Transaction` output and returns the latest verified transaction `COMMIT`
/// timestamp recorded inside the WAL segment (never fabricating arrival timestamps, #19).
#[must_use]
pub fn parse_pg_waldump_last_commit_utc(stdout: &str) -> Option<DateTime<Utc>> {
    let mut latest: Option<DateTime<Utc>> = None;
    for line in stdout.lines() {
        if let Some((_, rest)) = line.split_once("COMMIT ")
            && let Some(ts) = parse_pg_commit_timestamp(rest)
        {
            latest = Some(match latest {
                Some(prev) => prev.max(ts),
                None => ts,
            });
        }
    }
    latest
}

/// Builds a PostgreSQL-safe staging/swap database identifier bounded to `NAMEDATALEN` (63 bytes)
/// on UTF-8 boundaries, appending a deterministic 32-bit FNV-1a hash suffix when truncation occurs
/// so long database names sharing a prefix never collide.
#[must_use]
pub fn build_pg_staging_db_name(target_db: &str, suffix: &str) -> String {
    if target_db.len() + suffix.len() <= PG_MAX_IDENT_BYTES {
        return format!("{target_db}{suffix}");
    }
    let mut hash: u32 = 0x811c_9dc5;
    for b in target_db.as_bytes() {
        hash ^= u32::from(*b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let tag = format!("_{hash:08x}");
    let max_prefix = PG_MAX_IDENT_BYTES.saturating_sub(tag.len() + suffix.len());
    let cut = target_db
        .char_indices()
        .map(|(i, ch)| i + ch.len_utf8())
        .take_while(|&end| end <= max_prefix)
        .last()
        .unwrap_or(0);
    format!("{}{tag}{suffix}", &target_db[..cut])
}

/// Renders safe PostgreSQL PITR recovery directives (`restore_command`, `recovery_target_timeline`,
/// optional `recovery_target_time`, and `recovery_target_action = 'promote'`) suitable for
/// appending to `postgresql.auto.conf` alongside `recovery.signal`.
pub fn render_pg_pitr_auto_conf(
    wal_archive_dir: &str,
    timeline_id: u32,
    stop_at_utc: Option<DateTime<Utc>>,
    windows: bool,
) -> Result<String, PgError> {
    if timeline_id == 0 {
        return Err(PgError::InvalidConfig(
            "timeline_id must be >= 1 for PostgreSQL PITR recovery config".to_string(),
        ));
    }
    let trimmed = wal_archive_dir.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(PgError::InvalidConfig(
            "wal_archive_dir must be non-empty and must not contain newlines or NUL bytes"
                .to_string(),
        ));
    }
    let restore_cmd_shell = if windows {
        if trimmed
            .chars()
            .any(|c| matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '%' | '!'))
        {
            return Err(PgError::InvalidConfig(
                "Windows wal_archive_dir contains unsafe cmd.exe metacharacters".to_string(),
            ));
        }
        let clean = trimmed.replace('/', "\\");
        let clean = clean.trim_end_matches('\\');
        format!(r#"copy "{clean}\%f" "%p""#)
    } else {
        let clean = trimmed.trim_end_matches('/');
        let base = if clean.is_empty() { "/" } else { clean };
        let sh_escaped = base.replace('\'', r"'\''");
        let sep = if base == "/" { "" } else { "/" };
        format!("cp '{sh_escaped}{sep}%f' '%p'")
    };
    // PostgreSQL's GUC parser (`DeescapeQuotedString`) interprets backslash escapes even inside
    // single-quoted literals, so backslashes MUST be doubled before doubling single quotes.
    let pg_escaped_cmd = restore_cmd_shell.replace('\\', r"\\").replace('\'', "''");
    let mut conf = String::new();
    conf.push_str("# Generated by DB2WORM PostgreSQL physical PITR prepare\n");
    // The base backup carries the production archive_command. Without this override the promoted
    // copy would archive a new timeline into the production WAL archive and block it later.
    conf.push_str(
        "# WAL archiving stays off in the restored copy. Before you use it as the new production\n\
         # cluster, give it its own DB2WORM source, set archive_mode = 'on' and restart PostgreSQL.\n\
         archive_mode = 'off'\n",
    );
    conf.push_str(&format!("restore_command = '{pg_escaped_cmd}'\n"));
    conf.push_str(&format!("recovery_target_timeline = '{timeline_id}'\n"));
    if let Some(ts) = stop_at_utc {
        conf.push_str(
            "# PostgreSQL refuses to start when the WAL ends before this time. If that happens, the target\n# is the last archived commit: remove the next two lines to replay all staged WAL.\n",
        );
        conf.push_str(&format!(
            "recovery_target_time = '{}'\n",
            ts.format("%Y-%m-%d %H:%M:%S%.f+00")
        ));
        conf.push_str("recovery_target_inclusive = 'true'\n");
    }
    conf.push_str("recovery_target_action = 'promote'\n");
    Ok(conf)
}

/// Classification of a valid filename passed by PostgreSQL to `archive_command` (`%f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgArchiveFileKind {
    WalSegment {
        timeline_id: u32,
        log_id: u32,
        seg_id: u32,
        canonical_name: String,
    },
    /// Backup-history file (`<24-hex-wal>.<8-hex-offset>.backup`).
    BackupHistory {
        timeline_id: u32,
        canonical_name: String,
    },
    /// Last, incomplete segment of the old timeline, archived once after a standby promotion
    /// (`<24-hex-wal>.partial`). Kept for forensics, never replayed automatically.
    PartialSegment {
        timeline_id: u32,
        canonical_name: String,
    },
    /// Timeline-history file (`<8-hex-timeline>.history`).
    TimelineHistory {
        timeline_id: u32,
        canonical_name: String,
    },
}

impl PgArchiveFileKind {
    #[must_use]
    pub const fn timeline_id(&self) -> u32 {
        match self {
            Self::WalSegment { timeline_id, .. }
            | Self::BackupHistory { timeline_id, .. }
            | Self::PartialSegment { timeline_id, .. }
            | Self::TimelineHistory { timeline_id, .. } => *timeline_id,
        }
    }

    #[must_use]
    pub fn canonical_name(&self) -> &str {
        match self {
            Self::WalSegment { canonical_name, .. }
            | Self::BackupHistory { canonical_name, .. }
            | Self::PartialSegment { canonical_name, .. }
            | Self::TimelineHistory { canonical_name, .. } => canonical_name,
        }
    }
}

/// Parses and validates any PostgreSQL `archive_command` `%f` filename:
/// 24-hex WAL segment, `<24-hex>.partial` last segment of an old timeline,
/// `<24-hex>.<8-hex>.backup` backup-history file, or `<8-hex>.history` timeline-history file
/// (rejecting traversal, timeline 0, or arbitrary filenames).
pub fn parse_pg_archive_filename(name: &str) -> Result<PgArchiveFileKind, PgError> {
    let trimmed = name.trim();
    if let Ok((tl, log_id, seg_id)) = parse_wal_filename(trimmed) {
        if tl == 0 {
            return Err(PgError::InvalidWalFilename(name.to_string()));
        }
        return Ok(PgArchiveFileKind::WalSegment {
            timeline_id: tl,
            log_id,
            seg_id,
            canonical_name: format_wal_filename(tl, log_id, seg_id),
        });
    }
    if let Some(stem) = trimmed.strip_suffix(".history")
        && stem.len() == 8
        && stem.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let tl = u32::from_str_radix(stem, 16)
            .map_err(|_| PgError::InvalidWalFilename(name.to_string()))?;
        if tl == 0 {
            return Err(PgError::InvalidWalFilename(name.to_string()));
        }
        return Ok(PgArchiveFileKind::TimelineHistory {
            timeline_id: tl,
            canonical_name: format!("{tl:08X}.history"),
        });
    }
    if let Some(stem) = trimmed.strip_suffix(".partial")
        && let Ok((tl, log_id, seg_id)) = parse_wal_filename(stem)
        && tl > 0
    {
        return Ok(PgArchiveFileKind::PartialSegment {
            timeline_id: tl,
            canonical_name: format!("{}.partial", format_wal_filename(tl, log_id, seg_id)),
        });
    }
    if let Some(stem) = trimmed.strip_suffix(".backup")
        && let Some((wal_part, off_part)) = stem.split_once('.')
        && off_part.len() == 8
        && off_part.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok((tl, log_id, seg_id)) = parse_wal_filename(wal_part)
        && tl > 0
    {
        return Ok(PgArchiveFileKind::BackupHistory {
            timeline_id: tl,
            canonical_name: format!(
                "{}.{}.backup",
                format_wal_filename(tl, log_id, seg_id),
                off_part.to_ascii_uppercase()
            ),
        });
    }
    Err(PgError::InvalidWalFilename(name.to_string()))
}

/// Parses `psql -t -A -c "SELECT setting::bigint FROM pg_settings WHERE name = 'wal_segment_size';"`
/// output into a validated power-of-two byte count in `1 MiB..=1 GiB`.
#[must_use]
pub fn parse_pg_wal_segment_size_bytes(stdout: &str) -> Option<u64> {
    let bytes = stdout.trim().parse::<u64>().ok()?;
    if bytes.is_power_of_two()
        && (MIN_PG_WAL_SEGSIZE_BYTES..=MAX_PG_WAL_SEGSIZE_BYTES).contains(&bytes)
    {
        Some(bytes)
    } else {
        None
    }
}
