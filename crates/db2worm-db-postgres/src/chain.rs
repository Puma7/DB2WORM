use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::PgError;

/// Default PostgreSQL WAL segment size (16 MiB).
pub const DEFAULT_PG_WAL_SEGSIZE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgBaseBackupInfo {
    pub backup_id: String,
    pub path: String,
    pub timeline_id: u32,
    pub start_wal: String,
    pub stop_wal: String,
    pub finished_at_utc: DateTime<Utc>,
    pub verified: bool,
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgRestorePlan {
    pub base_backup: PgBaseBackupInfo,
    pub wal_segments: Vec<PgWalSegmentInfo>,
    pub covered_until_utc: DateTime<Utc>,
    pub target_utc: Option<DateTime<Utc>>,
    /// True only when commit timestamps confirm coverage beyond the base backup finish boundary (#19).
    pub commit_coverage_verified: bool,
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

    let base = base_backups
        .iter()
        .filter(|b| b.verified && b.finished_at_utc <= limit)
        .max_by_key(|b| b.finished_at_utc)
        .ok_or(PgError::NoBaseBackupFound)?;

    let (start_tl, start_log, start_seg) = parse_wal_filename(&base.start_wal)?;
    let (stop_tl, stop_log, stop_seg) = parse_wal_filename(&base.stop_wal)?;
    if start_tl != base.timeline_id || stop_tl != base.timeline_id {
        return Err(PgError::InvalidWalFilename(base.start_wal.clone()));
    }

    let mut wal_by_coords: HashMap<(u32, u32, u32), &PgWalSegmentInfo> = HashMap::new();
    let mut timeline_wals: Vec<((u32, u32, u32), &PgWalSegmentInfo)> = Vec::new();
    for wal in wal_segments {
        let coords = parse_wal_filename(&wal.file_name)?;
        if coords.0 == base.timeline_id {
            wal_by_coords.insert(coords, wal);
            timeline_wals.push((coords, wal));
        }
    }
    timeline_wals.sort_by_key(|(coords, _)| *coords);

    let mut chosen = Vec::new();
    let mut cur = (start_tl, start_log, start_seg);
    let mut covered_until = base.finished_at_utc;
    let mut any_commit_ts = false;

    // 1) Require every WAL segment from start_wal through stop_wal (mandatory for consistent basebackup recovery).
    let mut reached_stop = false;
    for _ in 0..=wal_segments.len() {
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

    // 2) Walk contiguous WAL segments beyond stop_wal up to limit (or latest contiguous WAL).
    let mut next_cur = next_wal_coords_with_segsize(cur.0, cur.1, cur.2, wal_segsize_bytes);
    for _ in 0..=wal_segments.len() {
        if covered_until >= limit {
            break;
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
                return Err(PgError::WalGapDetected {
                    timeline: base.timeline_id,
                    expected: format_wal_filename(next_cur.0, next_cur.1, next_cur.2),
                    next_available: detached.file_name.clone(),
                });
            }
            break;
        }
    }

    if let Some(requested) = target_utc
        && covered_until < requested
    {
        return Err(PgError::TargetTimeNotCovered {
            covered_until: covered_until.to_rfc3339(),
            requested: requested.to_rfc3339(),
        });
    }

    Ok(PgRestorePlan {
        base_backup: base.clone(),
        wal_segments: chosen,
        covered_until_utc: covered_until,
        target_utc,
        commit_coverage_verified: any_commit_ts || target_utc == Some(base.finished_at_utc),
    })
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
    conf.push_str(&format!("restore_command = '{pg_escaped_cmd}'\n"));
    conf.push_str(&format!("recovery_target_timeline = '{timeline_id}'\n"));
    if let Some(ts) = stop_at_utc {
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
            | Self::TimelineHistory { timeline_id, .. } => *timeline_id,
        }
    }

    #[must_use]
    pub fn canonical_name(&self) -> &str {
        match self {
            Self::WalSegment { canonical_name, .. }
            | Self::BackupHistory { canonical_name, .. }
            | Self::TimelineHistory { canonical_name, .. } => canonical_name,
        }
    }
}

/// Parses and validates any PostgreSQL `archive_command` `%f` filename:
/// 24-hex WAL segment, `<24-hex>.<8-hex>.backup` backup-history file, or `<8-hex>.history`
/// timeline-history file (rejecting traversal, timeline 0, `.partial`, or arbitrary filenames).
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
