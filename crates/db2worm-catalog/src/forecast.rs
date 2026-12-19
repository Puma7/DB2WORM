use chrono::{DateTime, Duration, Utc};
use db2worm_core::BackupManifest;
use serde::{Deserialize, Serialize};

/// Rolling observation window in days used to compute daily backup growth.
pub const FORECAST_WINDOW_DAYS: i64 = 14;

/// Warn and require explicit confirmation when a schedule locks at least this percentage of free NAS quota.
pub const WORM_LOCK_WARN_FREE_QUOTA_PERCENT: u16 = 50;

/// Input parameters for estimating how much WORM storage a schedule will lock before files expire.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormScheduleInput {
    pub worm_lock_days: u32,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub full_archive_bytes: u64,
    pub full_interval_hours: u32,
    pub active_weekdays_per_week: u32,
    pub days_of_month_count: u32,
    pub diff_enabled: bool,
    pub diffs_per_day: u32,
    pub diff_archive_bytes: u64,
    pub log_enabled: bool,
    pub logs_per_day: u32,
    pub log_archive_bytes: u64,
}

/// Estimated bytes locked simultaneously on WORM storage across `worm_lock_days`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormLockedSpaceEstimate {
    pub worm_lock_days: u32,
    pub full_count: u64,
    pub diff_count: u64,
    pub log_count: u64,
    pub full_locked_bytes: u64,
    pub diff_locked_bytes: u64,
    pub log_locked_bytes: u64,
    pub estimated_locked_bytes: u64,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub free_quota_bytes: u64,
    pub pct_of_free_quota: u16,
    pub pct_of_total_quota: u16,
    pub exceeds_warn_threshold: bool,
    pub exceeds_free_quota: bool,
    pub exceeds_total_quota: bool,
}

/// Counts DIFF backup executions per active day across `[start_hour, end_hour]` (inclusive),
/// supporting overnight wrap-around windows such as `22..=4`.
#[must_use]
pub fn count_diff_runs_per_day(start_hour: u32, end_hour: u32, interval_hours: u32) -> u32 {
    if interval_hours == 0 || start_hour > 23 || end_hour > 23 {
        return 0;
    }
    let span = if end_hour >= start_hour {
        end_hour - start_hour
    } else {
        (24 - start_hour) + end_hour
    };
    (span / interval_hours) + 1
}

/// Counts daily LOG backup executions matching the scheduler's minute-of-day modulo rule
/// `(minute_of_day % interval_minutes) == (offset_minute % interval_minutes)` for `0..1440`.
#[must_use]
pub fn count_log_runs_per_day(interval_minutes: u32, offset_minute: u32) -> u32 {
    if interval_minutes == 0 {
        return 0;
    }
    let first = offset_minute % interval_minutes;
    if first >= 1440 {
        return 0;
    }
    ((1439 - first) / interval_minutes) + 1
}

fn pct_u16(part: u64, whole: u64) -> u16 {
    let Some(pct) = u128::from(part)
        .saturating_mul(100)
        .checked_div(u128::from(whole))
    else {
        return u16::MAX;
    };
    u16::try_from(pct.min(u128::from(u16::MAX))).unwrap_or(u16::MAX)
}

/// Default per-run DIFF archive size fallback when no DIFF history exists yet (`10%` of FULL).
#[must_use]
pub fn fallback_diff_archive_bytes(full_archive_bytes: u64) -> u64 {
    full_archive_bytes / 10
}

/// Default per-run LOG archive size fallback when no LOG history exists yet
/// (`5%` of FULL spread across daily LOG runs, with a `1 MiB` per-run floor).
#[must_use]
pub fn fallback_log_archive_bytes(full_archive_bytes: u64, logs_per_day: u16) -> u64 {
    if logs_per_day == 0 {
        0
    } else {
        (full_archive_bytes / 20)
            .div_ceil(u64::from(logs_per_day))
            .max(1024 * 1024)
    }
}

/// Estimates how many bytes a schedule will lock undeletably on WORM storage over `worm_lock_days`
/// before the first archive unlocks. Used before saving jobs, switching modes, on the dashboard,
/// and in `doctor` so operators never accidentally fill a WORM share during initial onboarding.
#[must_use]
pub fn estimate_worm_locked_space(input: &WormScheduleInput) -> WormLockedSpaceEstimate {
    let free_quota_bytes = input.quota_bytes.saturating_sub(input.used_bytes);
    if input.worm_lock_days == 0 || input.full_archive_bytes == 0 {
        return WormLockedSpaceEstimate {
            worm_lock_days: input.worm_lock_days,
            full_count: 0,
            diff_count: 0,
            log_count: 0,
            full_locked_bytes: 0,
            diff_locked_bytes: 0,
            log_locked_bytes: 0,
            estimated_locked_bytes: 0,
            quota_bytes: input.quota_bytes,
            used_bytes: input.used_bytes,
            free_quota_bytes,
            pct_of_free_quota: 0,
            pct_of_total_quota: 0,
            exceeds_warn_threshold: false,
            exceeds_free_quota: false,
            exceeds_total_quota: false,
        };
    }

    let lock_days = u64::from(input.worm_lock_days);
    let has_dom = input.days_of_month_count >= 1 && input.days_of_month_count <= 29;
    let strict_weekday_subset =
        input.active_weekdays_per_week >= 1 && input.active_weekdays_per_week <= 6;
    let active_days = if has_dom {
        lock_days
            .saturating_mul(u64::from(input.days_of_month_count))
            .div_ceil(30)
    } else if strict_weekday_subset {
        lock_days
            .saturating_mul(u64::from(input.active_weekdays_per_week))
            .div_ceil(7)
    } else {
        lock_days
    };

    let interval_h = if input.full_interval_hours == 0 {
        24u64
    } else {
        u64::from(input.full_interval_hours)
    };
    let use_calendar_anchor =
        (interval_h == 168 && (strict_weekday_subset || has_dom)) || (interval_h >= 672 && has_dom);
    let full_count = if interval_h <= 24 {
        active_days.saturating_mul(24u64.div_ceil(interval_h))
    } else if use_calendar_anchor {
        // Matches `job_action_matches_at` calendar-anchor semantics: weekly (168h) with a strict
        // weekday subset or days-of-month, and monthly (>=672h) with days-of-month fire a FULL
        // on every matching calendar day.
        active_days
    } else {
        // Matches `job_action_matches_at`, which rounds multi-day FULL intervals up to whole days.
        let interval_days = interval_h.div_ceil(24);
        lock_days.div_ceil(interval_days)
    };
    let full_locked_bytes = full_count.saturating_mul(input.full_archive_bytes);

    let (diff_count, diff_locked_bytes) = if input.diff_enabled {
        let count = active_days.saturating_mul(u64::from(input.diffs_per_day));
        let per_diff = if input.diff_archive_bytes > 0 {
            input.diff_archive_bytes
        } else {
            fallback_diff_archive_bytes(input.full_archive_bytes)
        };
        (count, count.saturating_mul(per_diff))
    } else {
        (0, 0)
    };

    let (log_count, log_locked_bytes) = if input.log_enabled && input.logs_per_day > 0 {
        let count = active_days.saturating_mul(u64::from(input.logs_per_day));
        let per_log = if input.log_archive_bytes > 0 {
            input.log_archive_bytes
        } else {
            fallback_log_archive_bytes(input.full_archive_bytes, input.logs_per_day)
        };
        (count, count.saturating_mul(per_log))
    } else {
        (0, 0)
    };

    let estimated_locked_bytes = full_locked_bytes
        .saturating_add(diff_locked_bytes)
        .saturating_add(log_locked_bytes);
    let pct_of_free_quota = pct_u16(estimated_locked_bytes, free_quota_bytes);
    let pct_of_total_quota = pct_u16(estimated_locked_bytes, input.quota_bytes);
    let exceeds_warn_threshold = u128::from(estimated_locked_bytes).saturating_mul(100)
        >= u128::from(free_quota_bytes)
            .saturating_mul(u128::from(WORM_LOCK_WARN_FREE_QUOTA_PERCENT));
    let exceeds_free_quota = estimated_locked_bytes > free_quota_bytes;
    let exceeds_total_quota = estimated_locked_bytes > input.quota_bytes;

    WormLockedSpaceEstimate {
        worm_lock_days: input.worm_lock_days,
        full_count,
        diff_count,
        log_count,
        full_locked_bytes,
        diff_locked_bytes,
        log_locked_bytes,
        estimated_locked_bytes,
        quota_bytes: input.quota_bytes,
        used_bytes: input.used_bytes,
        free_quota_bytes,
        pct_of_free_quota,
        pct_of_total_quota,
        exceeds_warn_threshold,
        exceeds_free_quota,
        exceeds_total_quota,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageForecast {
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub free_bytes: u64,
    pub usage_percent: u8,
    pub avg_daily_bytes: u64,
    pub estimated_days_remaining: Option<u64>,
    pub retention_days: u32,
    pub projected_retention_bytes: u64,
    pub recommended_extra_bytes: u64,
}

/// Computes storage capacity exhaustion forecast from lightweight `(created_at_epoch, archive_size_bytes)`
/// SQL samples without deserializing full manifest JSON (#104).
#[must_use]
pub fn compute_storage_forecast_from_samples(
    samples: &[(i64, u64)],
    used_bytes: u64,
    quota_bytes: u64,
    retention_days: u32,
    now_utc: DateTime<Utc>,
) -> StorageForecast {
    let free_bytes = quota_bytes.saturating_sub(used_bytes);
    let usage_percent = u128::from(used_bytes)
        .saturating_mul(100)
        .checked_div(u128::from(quota_bytes))
        .map_or(100, |pct| u8::try_from(pct.min(100)).unwrap_or(100));

    let now_epoch = now_utc.timestamp();
    let window_start_epoch = (now_utc - Duration::days(FORECAST_WINDOW_DAYS)).timestamp();
    let recent: Vec<(i64, u64)> = samples
        .iter()
        .copied()
        .filter(|&(ts, _)| ts >= window_start_epoch && ts <= now_epoch)
        .collect();

    let avg_daily_bytes = if recent.is_empty() {
        0
    } else {
        let total_recent: u64 = recent
            .iter()
            .fold(0u64, |acc, &(_, sz)| acc.saturating_add(sz));
        let earliest_epoch = recent
            .iter()
            .map(|&(ts, _)| ts)
            .min()
            .unwrap_or(window_start_epoch);
        let span_secs = (now_epoch - earliest_epoch).max(86_400);
        let span_days = (span_secs as f64) / 86_400.0;
        ((total_recent as f64) / span_days).round() as u64
    };

    let estimated_days_remaining = free_bytes.checked_div(avg_daily_bytes);

    let projected_retention_bytes = avg_daily_bytes.saturating_mul(u64::from(retention_days));
    let recommended_extra_bytes = projected_retention_bytes.saturating_sub(quota_bytes);

    StorageForecast {
        used_bytes,
        quota_bytes,
        free_bytes,
        usage_percent,
        avg_daily_bytes,
        estimated_days_remaining,
        retention_days,
        projected_retention_bytes,
        recommended_extra_bytes,
    }
}

/// Computes storage capacity exhaustion forecast from real manifest sizes.
/// Especially important for WORM storage where locked backups cannot be freed early.
#[must_use]
pub fn compute_storage_forecast(
    manifests: &[BackupManifest],
    used_bytes: u64,
    quota_bytes: u64,
    retention_days: u32,
    now_utc: DateTime<Utc>,
) -> StorageForecast {
    let samples: Vec<(i64, u64)> = manifests
        .iter()
        .map(|m| (m.created_at_utc.timestamp(), m.archive_size_bytes))
        .collect();
    compute_storage_forecast_from_samples(
        &samples,
        used_bytes,
        quota_bytes,
        retention_days,
        now_utc,
    )
}
