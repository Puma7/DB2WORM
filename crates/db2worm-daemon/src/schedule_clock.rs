//! Evaluates backup schedules on the server's wall clock.
//!
//! The rules in `jobs` and `scheduler` work on plain `DateTime<Utc>` fields. This module feeds them
//! wall-clock times and maps the result back to real moments, including both daylight-saving
//! changes. LOG backups repeat every few minutes and always stay on the UTC clock, so a clock
//! change never opens a gap in the chain.

use chrono::{DateTime, Duration, LocalResult, NaiveDateTime, TimeZone, Timelike, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};

use crate::config::{DaemonConfig, OperatingMode, ScheduleConfig};
use crate::jobs::{
    JobScheduleConfig, LATE_CHECK_MINUTES, MISSED_FULL_DAYS, due_job_actions_at,
    due_job_actions_in_range, next_job_action_after,
};
use crate::scheduler::{
    ScheduledAction, due_actions_at, due_actions_in_range, next_due_action_after,
};

/// Which clock the hours in `[schedule]`, `[[jobs]]` and `[[restore_tasks]]` refer to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleTimeBasis {
    /// Configurations from before local schedules existed keep their exact run times.
    #[default]
    Utc,
    /// Hours, weekdays and days of the month are wall-clock times in `server.timezone`.
    Local,
}

/// Clock that schedule hours are evaluated on.
///
/// Wall-clock times are passed around as `DateTime<Utc>` values whose fields show local time, so
/// the schedule rules need no second implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleClock {
    Utc,
    Local(Tz),
}

impl ScheduleClock {
    /// Wall-clock reading of the schedule clock at `utc`.
    #[must_use]
    pub fn to_wall(self, utc: DateTime<Utc>) -> DateTime<Utc> {
        match self {
            Self::Utc => utc,
            Self::Local(tz) => utc.with_timezone(&tz).naive_local().and_utc(),
        }
    }

    /// Moment at which the wall clock first shows `wall`. A time that the spring change skips maps
    /// to the first moment after the gap; an hour that the autumn change repeats maps to its first
    /// pass, so a run is neither lost nor done twice.
    #[must_use]
    pub fn from_wall(self, wall: DateTime<Utc>) -> DateTime<Utc> {
        let Self::Local(tz) = self else {
            return wall;
        };
        let naive = wall.naive_utc();
        match tz.from_local_datetime(&naive) {
            LocalResult::Single(t) | LocalResult::Ambiguous(t, _) => t.with_timezone(&Utc),
            LocalResult::None => first_moment_after_gap(tz, naive).unwrap_or(wall),
        }
    }

    /// Next run after `after_utc`, where `next_wall` finds the next run on the wall clock.
    pub fn next_after(
        self,
        after_utc: DateTime<Utc>,
        next_wall: impl Fn(DateTime<Utc>) -> Option<DateTime<Utc>>,
    ) -> Option<DateTime<Utc>> {
        let mut wall = self.to_wall(after_utc);
        // During the repeated autumn hour the wall clock shows times whose runs are already done.
        // An hour holds at most 60 minute slots; two passes cover zones with longer changes.
        for _ in 0..240 {
            wall = next_wall(wall)?;
            let due = self.from_wall(wall);
            if due > after_utc {
                return Some(due);
            }
        }
        None
    }
}

/// The spring change skips whole minutes, so stepping by minutes finds the exact end of the gap.
fn first_moment_after_gap(tz: Tz, naive: NaiveDateTime) -> Option<DateTime<Utc>> {
    let minute = naive.with_second(0)?.with_nanosecond(0)?;
    (1..=1440).find_map(|m| {
        tz.from_local_datetime(&(minute + Duration::minutes(m)))
            .earliest()
            .map(|t| t.with_timezone(&Utc))
    })
}

/// Next run of `target` in a named backup job after `after_utc`.
#[must_use]
pub fn next_job_run(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    target: ScheduledAction,
    clock: ScheduleClock,
    after_utc: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    if clock == ScheduleClock::Utc || target == ScheduledAction::Log {
        return next_job_action_after(sched, mode, target, after_utc);
    }
    let mut on_wall = sched.clone();
    on_wall.first_full_start_utc = sched.first_full_start_utc.map(|t| clock.to_wall(t));
    // In the repeated autumn hour the wall clock alone could pass the first start too early.
    let after_utc = sched.first_full_start_utc.map_or(after_utc, |first| {
        after_utc.max(first - Duration::nanoseconds(1))
    });
    clock.next_after(after_utc, |wall| {
        next_job_action_after(&on_wall, mode, target, wall)
    })
}

/// Next run of `target` in the top-level `[schedule]` after `after_utc`.
#[must_use]
pub fn next_run(
    sched: &ScheduleConfig,
    mode: OperatingMode,
    target: ScheduledAction,
    clock: ScheduleClock,
    after_utc: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    if clock == ScheduleClock::Utc || target == ScheduledAction::Log {
        return next_due_action_after(sched, mode, target, after_utc);
    }
    clock.next_after(after_utc, |wall| {
        next_due_action_after(sched, mode, target, wall)
    })
}

/// Actions of a named backup job that became due since `last_check` (or in this very minute).
#[must_use]
pub fn due_job_runs(
    sched: &JobScheduleConfig,
    mode: OperatingMode,
    clock: ScheduleClock,
    last_check: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    if clock == ScheduleClock::Utc {
        return last_check.map_or_else(
            || due_job_actions_at(sched, mode, now_utc),
            |prev| due_job_actions_in_range(sched, mode, prev, now_utc),
        );
    }
    due_runs(
        mode,
        last_check,
        now_utc,
        sched.run_missed_backups,
        |action, after| next_job_run(sched, mode, action, clock, after),
    )
}

/// Actions of the top-level `[schedule]` that became due since `last_check` (or in this minute).
#[must_use]
pub fn due_schedule_runs(
    sched: &ScheduleConfig,
    mode: OperatingMode,
    clock: ScheduleClock,
    last_check: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
) -> Vec<ScheduledAction> {
    if clock == ScheduleClock::Utc {
        return last_check.map_or_else(
            || due_actions_at(sched, mode, now_utc),
            |prev| due_actions_in_range(sched, mode, prev, now_utc),
        );
    }
    due_runs(mode, last_check, now_utc, true, |action, after| {
        next_run(sched, mode, action, clock, after)
    })
}

/// Same window as the UTC functions: whole minutes, at most the last 24 hours, for a FULL longer.
fn due_runs(
    mode: OperatingMode,
    last_check: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
    catch_up: bool,
    next: impl Fn(ScheduledAction, DateTime<Utc>) -> Option<DateTime<Utc>>,
) -> Vec<ScheduledAction> {
    let minute = |t: DateTime<Utc>| t.timestamp().div_euclid(60);
    if last_check.is_some_and(|prev| minute(prev) >= minute(now_utc)) {
        return Vec::new();
    }
    let window = |action| match last_check {
        Some(_) if catch_up && action == scheduled_full(mode) => Duration::days(MISSED_FULL_DAYS),
        Some(_) if catch_up => Duration::hours(24),
        Some(_) => Duration::minutes(LATE_CHECK_MINUTES),
        None => Duration::minutes(1),
    };
    let after = |action| {
        let earliest = now_utc - window(action);
        last_check.map_or(earliest, |prev| prev.max(earliest))
    };
    [
        scheduled_full(mode),
        ScheduledAction::Diff,
        ScheduledAction::Log,
        ScheduledAction::RestoreTest,
    ]
    .into_iter()
    .filter(|&action| next(action, after(action)).is_some_and(|due| due <= now_utc))
    .collect()
}

fn scheduled_full(mode: OperatingMode) -> ScheduledAction {
    match mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    }
}

/// Moves all schedules from UTC to the server's wall clock without changing when they run now.
///
/// Later clock changes then move the runs with the local time, which is what `Local` means. LOG
/// schedules and `first_full_start_utc` are real moments and stay as they are.
///
/// Returns the names of standby tasks whose integrity check starts less than an hour earlier: it is
/// set in whole hours, which zones like Asia/Kolkata (+5:30) cannot keep.
///
/// # Errors
/// Returns the name of a job whose FULL days cannot be kept: not every month has the new day, or
/// only some of its runs on a day move across midnight. `cfg` is unusable then.
pub fn switch_schedules_to_local_time(
    cfg: &mut DaemonConfig,
    now_utc: DateTime<Utc>,
) -> Result<Vec<String>, String> {
    if cfg.server.schedule_time_basis == ScheduleTimeBasis::Local {
        return Ok(Vec::new());
    }
    cfg.server.schedule_time_basis = ScheduleTimeBasis::Local;
    let mode = cfg.mode;
    let clock = cfg.schedule_clock();
    let offset = (clock.to_wall(now_utc) - now_utc).num_minutes();

    let s = &mut cfg.schedule;
    shift_time(offset, &mut s.full_hour_utc, &mut s.full_minute_utc);
    shift_diff_window(
        offset,
        &mut s.diff_start_hour_utc,
        &mut s.diff_end_hour_utc,
        &mut s.diff_minute_utc,
    );
    let day = shift_time(
        offset,
        &mut s.restore_test_hour_utc,
        &mut s.restore_test_minute_utc,
    );
    s.restore_test_weekday = shift_weekday(s.restore_test_weekday, day);

    for job in &mut cfg.jobs {
        let s = &mut job.schedule;
        let before = s.clone();
        let next_full = next_job_run(s, mode, scheduled_full(mode), ScheduleClock::Utc, now_utc);
        let day = shift_time(offset, &mut s.full_hour_utc, &mut s.full_minute_utc);
        for weekday in &mut s.run_weekdays {
            *weekday = shift_weekday(*weekday, day);
        }
        for day_of_month in &mut s.days_of_month {
            *day_of_month =
                shift_day_of_month(*day_of_month, day).ok_or_else(|| job.name.clone())?;
        }
        shift_diff_window(
            offset,
            &mut s.diff_start_hour_utc,
            &mut s.diff_end_hour_utc,
            &mut s.diff_minute_utc,
        );
        let day = shift_time(
            offset,
            &mut s.restore_test_hour_utc,
            &mut s.restore_test_minute_utc,
        );
        s.restore_test_weekday = shift_weekday(s.restore_test_weekday, day);
        if let Some(next) = next_full {
            keep_run_days(s, mode, clock, now_utc, next + Duration::minutes(offset));
        }
        if !same_fulls(&before, s, mode, clock, now_utc, Duration::minutes(offset)) {
            return Err(job.name.clone());
        }
    }

    let mut earlier_checks = Vec::new();
    for task in &mut cfg.restore_tasks {
        if let Some(hour) = &mut task.checkdb_hour_utc {
            let mut minute = 0;
            shift_time(offset, hour, &mut minute);
            if minute != 0 && task.verify_checkdb {
                earlier_checks.push(task.name.clone());
            }
        }
    }
    Ok(earlier_checks)
}

/// Whether `after` starts the same FULLs on the wall clock as `before` on the UTC clock. The
/// offset stays fixed here, so a clock change in the next weeks does not count as a difference.
fn same_fulls(
    before: &JobScheduleConfig,
    after: &JobScheduleConfig,
    mode: OperatingMode,
    clock: ScheduleClock,
    now_utc: DateTime<Utc>,
    offset: Duration,
) -> bool {
    let next = |s: &JobScheduleConfig, t| next_job_action_after(s, mode, scheduled_full(mode), t);
    let mut on_wall = after.clone();
    on_wall.first_full_start_utc = after.first_full_start_utc.map(|t| {
        if t > now_utc {
            t + offset
        } else {
            clock.to_wall(t)
        }
    });
    // Two months cover every combination of weekdays and days of the month that people use.
    let end = now_utc + Duration::days(62);
    let mut at = now_utc;
    while at < end {
        let due = next(before, at);
        if next(&on_wall, at + offset) != due.map(|t| t + offset) {
            return false;
        }
        let Some(due) = due else { break };
        at = due;
    }
    true
}

/// A FULL every few days counts its days from a fixed date. When its time moved across midnight,
/// this starts the count at a run day again, so that the next FULL stays on `next_wall`.
fn keep_run_days(
    sched: &mut JobScheduleConfig,
    mode: OperatingMode,
    clock: ScheduleClock,
    now_utc: DateTime<Utc>,
    next_wall: DateTime<Utc>,
) {
    let stays = |s: &JobScheduleConfig| {
        next_job_run(s, mode, scheduled_full(mode), clock, now_utc).map(|t| clock.to_wall(t))
            == Some(next_wall)
    };
    if sched.full_interval_hours <= 24 || stays(sched) {
        return;
    }
    // A job that already runs must not pause until its next FULL, so it counts from the last one.
    let not_started = sched.first_full_start_utc.is_some_and(|t| t > now_utc);
    let days = if not_started {
        0
    } else {
        i64::from(sched.full_interval_hours.div_ceil(24))
    };
    let mut moved = sched.clone();
    moved.first_full_start_utc = Some(clock.from_wall(next_wall - Duration::days(days)));
    if stays(&moved) {
        *sched = moved;
    }
}

/// Adds `offset` minutes to a time of day and returns by how many days it moved.
fn shift_time(offset: i64, hour: &mut u32, minute: &mut u32) -> i64 {
    let total = i64::from(*hour) * 60 + i64::from(*minute) + offset;
    let of_day = u32::try_from(total.rem_euclid(1440)).unwrap_or(0);
    *hour = of_day / 60;
    *minute = of_day % 60;
    total.div_euclid(1440)
}

/// Both window ends share one minute, so they move by the same number of whole hours.
fn shift_diff_window(offset: i64, start: &mut u32, end: &mut u32, minute: &mut u32) {
    let mut end_minute = *minute;
    shift_time(offset, end, &mut end_minute);
    shift_time(offset, start, minute);
}

fn shift_weekday(weekday: u32, days: i64) -> u32 {
    let moved = (i64::from(weekday) - 1 + days).rem_euclid(7) + 1;
    u32::try_from(moved).unwrap_or(weekday)
}

/// `None` at the end of a month, where the neighbouring day has no fixed number.
fn shift_day_of_month(day: u32, days: i64) -> Option<u32> {
    if days == 0 {
        return Some(day);
    }
    let moved = u32::try_from(i64::from(day) + days).ok()?;
    ((1..=28).contains(&day) && (1..=28).contains(&moved)).then_some(moved)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const BERLIN: ScheduleClock = ScheduleClock::Local(Tz::Europe__Berlin);
    const PROD: OperatingMode = OperatingMode::Production;
    const FULL: ScheduledAction = ScheduledAction::FullRegular;

    fn utc(raw: &str) -> DateTime<Utc> {
        raw.parse().unwrap()
    }

    fn full_at(hour: u32, minute: u32) -> JobScheduleConfig {
        JobScheduleConfig {
            full_interval_hours: 24,
            full_hour_utc: hour,
            full_minute_utc: minute,
            ..JobScheduleConfig::default()
        }
    }

    fn next_full(sched: &JobScheduleConfig, after: &str) -> DateTime<Utc> {
        next_job_run(sched, PROD, FULL, BERLIN, utc(after)).unwrap()
    }

    #[test]
    fn daily_runs_keep_their_wall_clock_time_all_year() {
        let sched = full_at(1, 5);
        assert_eq!(
            next_full(&sched, "2026-01-10T12:00:00Z"),
            utc("2026-01-11T00:05:00Z")
        );
        assert_eq!(
            next_full(&sched, "2026-07-10T12:00:00Z"),
            utc("2026-07-10T23:05:00Z")
        );
        assert_eq!(
            next_job_run(
                &sched,
                PROD,
                FULL,
                ScheduleClock::Utc,
                utc("2026-07-10T12:00:00Z")
            ),
            Some(utc("2026-07-11T01:05:00Z"))
        );
        let legacy = ScheduleConfig {
            full_hour_utc: 1,
            full_minute_utc: 5,
            ..ScheduleConfig::default()
        };
        assert_eq!(
            next_run(&legacy, PROD, FULL, BERLIN, utc("2026-07-10T12:00:00Z")),
            Some(utc("2026-07-10T23:05:00Z"))
        );
    }

    #[test]
    fn spring_gap_runs_once_right_after_the_change() {
        let sched = full_at(2, 30);
        let first = next_full(&sched, "2026-03-28T12:00:00Z");
        assert_eq!(first, utc("2026-03-29T01:00:00Z"));
        assert_eq!(
            next_full(&sched, "2026-03-29T01:00:00Z"),
            utc("2026-03-30T00:30:00Z")
        );
        assert!(
            due_job_runs(
                &sched,
                PROD,
                BERLIN,
                Some(first - Duration::minutes(1)),
                first
            )
            .contains(&FULL)
        );
    }

    #[test]
    fn repeated_autumn_hour_runs_only_the_first_time() {
        let sched = full_at(2, 30);
        assert_eq!(
            next_full(&sched, "2026-10-24T12:00:00Z"),
            utc("2026-10-25T00:30:00Z")
        );
        // Also at 02:10 on the second pass: today's 02:30 is already done.
        for after in ["2026-10-25T00:30:00Z", "2026-10-25T01:10:00Z"] {
            assert_eq!(next_full(&sched, after), utc("2026-10-26T01:30:00Z"));
        }
        let second_pass = utc("2026-10-25T01:30:00Z");
        assert!(!due_job_runs(&sched, PROD, BERLIN, None, second_pass).contains(&FULL));
    }

    #[test]
    fn log_backups_never_pause_at_a_clock_change() {
        let sched = JobScheduleConfig {
            log_interval_minutes: 10,
            log_offset_minute: 0,
            ..full_at(1, 5)
        };
        for start in ["2026-03-29T00:00:00Z", "2026-10-25T00:00:00Z"] {
            let runs = (0..180)
                .map(|m| utc(start) + Duration::minutes(m))
                .filter(|&t| {
                    due_job_runs(&sched, PROD, BERLIN, Some(t - Duration::minutes(1)), t)
                        .contains(&ScheduledAction::Log)
                })
                .count();
            assert_eq!(runs, 18, "{start}");
        }
    }

    #[test]
    fn a_search_without_result_ends() {
        let t = utc("2026-01-01T12:00:00Z");
        assert_eq!(BERLIN.next_after(t, |_| None), None);
        // A rule that never moves on must not hang.
        assert_eq!(BERLIN.next_after(t, |_| Some(t - Duration::days(1))), None);
    }

    #[test]
    fn missed_runs_are_caught_up_for_one_day_only_when_wanted() {
        let mut sched = full_at(1, 5);
        let now = utc("2026-07-10T06:00:20Z");
        let night_before = Some(utc("2026-07-09T20:00:00Z"));
        assert!(due_job_runs(&sched, PROD, BERLIN, night_before, now).contains(&FULL));
        assert!(
            !due_job_runs(&sched, PROD, BERLIN, Some(utc("2026-07-10T05:00:00Z")), now)
                .contains(&FULL)
        );
        assert_eq!(due_job_runs(&sched, PROD, BERLIN, Some(now), now), []);
        sched.run_missed_backups = false;
        assert!(!due_job_runs(&sched, PROD, BERLIN, night_before, now).contains(&FULL));
        let on_time = utc("2026-07-09T23:05:40Z");
        assert!(due_job_runs(&sched, PROD, BERLIN, night_before, on_time).contains(&FULL));

        let legacy = ScheduleConfig {
            full_hour_utc: 1,
            full_minute_utc: 5,
            ..ScheduleConfig::default()
        };
        for clock in [BERLIN, ScheduleClock::Utc] {
            assert!(due_schedule_runs(&legacy, PROD, clock, night_before, now).contains(&FULL));
            assert!(!due_schedule_runs(&legacy, PROD, clock, None, now).contains(&FULL));
        }
    }

    #[test]
    fn the_first_start_is_a_real_moment() {
        let mut sched = full_at(1, 5);
        sched.first_full_start_utc = Some(utc("2026-07-11T23:05:00Z"));
        assert_eq!(
            next_full(&sched, "2026-07-01T00:00:00Z"),
            utc("2026-07-11T23:05:00Z")
        );
    }

    #[test]
    fn a_first_start_in_the_second_pass_of_the_repeated_hour_is_not_early() {
        let mut sched = full_at(2, 30);
        sched.first_full_start_utc = Some(utc("2026-10-25T01:30:00Z"));
        assert_eq!(
            next_full(&sched, "2026-10-24T12:00:00Z"),
            utc("2026-10-26T01:30:00Z")
        );
        sched.first_full_start_utc = Some(utc("2026-10-25T00:30:00Z"));
        assert_eq!(
            next_full(&sched, "2026-10-24T12:00:00Z"),
            utc("2026-10-25T00:30:00Z")
        );
    }

    #[test]
    fn days_at_the_end_of_a_month_cannot_move_to_the_next_day() {
        let now = utc("2026-04-29T12:00:00Z");
        for (day, hour, works) in [(30, 23, false), (30, 20, true), (15, 23, true)] {
            let mut cfg = DaemonConfig::default();
            cfg.server.timezone = "Europe/Berlin".to_string();
            cfg.jobs.push(crate::jobs::BackupJobConfig {
                name: "Monthly".to_string(),
                schedule: JobScheduleConfig {
                    full_interval_hours: 720,
                    days_of_month: vec![day],
                    ..full_at(hour, 0)
                },
                ..Default::default()
            });
            let next = |cfg: &DaemonConfig| {
                next_job_run(&cfg.jobs[0].schedule, PROD, FULL, cfg.schedule_clock(), now)
            };
            let before = next(&cfg);
            let switched = switch_schedules_to_local_time(&mut cfg, now);
            if works {
                assert_eq!((switched, next(&cfg)), (Ok(Vec::new()), before));
            } else {
                assert_eq!(switched, Err("Monthly".to_string()));
            }
        }
    }

    #[test]
    fn several_runs_a_day_on_chosen_days_only_switch_when_all_can_stay() {
        let now = utc("2026-07-12T00:00:00Z");
        for (interval, hour, weekdays, works) in [
            (12, 23, vec![7], false),
            (12, 8, vec![7], true),
            (12, 23, vec![], true),
            (24, 23, vec![7], true),
        ] {
            let mut cfg = DaemonConfig::default();
            cfg.server.timezone = "Europe/Berlin".to_string();
            cfg.jobs.push(crate::jobs::BackupJobConfig {
                name: "Sunday".to_string(),
                schedule: JobScheduleConfig {
                    full_interval_hours: interval,
                    run_weekdays: weekdays.clone(),
                    ..full_at(hour, 0)
                },
                ..Default::default()
            });
            let switched = switch_schedules_to_local_time(&mut cfg, now);
            assert_eq!(
                switched.is_ok(),
                works,
                "{interval} h, {hour}:00, {weekdays:?}"
            );
        }
    }

    #[test]
    fn a_check_that_cannot_keep_its_minutes_is_named() {
        for (zone, hour, named) in [("Asia/Kolkata", 8, true), ("Europe/Berlin", 5, false)] {
            let mut cfg = DaemonConfig::default();
            cfg.server.timezone = zone.to_string();
            for (name, verify_checkdb) in [("ERP mirror", true), ("No check", false)] {
                cfg.restore_tasks
                    .push(crate::jobs::RestoreMirrorTaskConfig {
                        name: name.to_string(),
                        verify_checkdb,
                        checkdb_hour_utc: Some(3),
                        ..Default::default()
                    });
            }
            let moved = switch_schedules_to_local_time(&mut cfg, utc("2026-07-08T12:00:00Z"));
            let expected: &[&str] = if named { &["ERP mirror"] } else { &[] };
            assert_eq!(moved.unwrap(), expected, "{zone}");
            assert_eq!(cfg.restore_tasks[0].checkdb_hour_utc, Some(hour));
        }
    }

    #[test]
    fn switching_to_local_time_keeps_the_next_runs() {
        for (zone, now) in [
            ("Europe/Berlin", "2026-07-08T12:00:00Z"),
            ("Asia/Kolkata", "2026-07-08T12:00:00Z"),
            ("America/New_York", "2026-01-07T12:00:00Z"),
        ] {
            let now = utc(now);
            let mut cfg = DaemonConfig::default();
            cfg.server.timezone = zone.to_string();
            let schedule = JobScheduleConfig {
                full_interval_hours: 168,
                run_weekdays: vec![7],
                restore_test_enabled: true,
                restore_test_weekday: 1,
                ..full_at(23, 5)
            };
            cfg.jobs.push(crate::jobs::BackupJobConfig {
                schedule,
                ..Default::default()
            });
            let runs = |cfg: &DaemonConfig| {
                [
                    FULL,
                    ScheduledAction::Diff,
                    ScheduledAction::Log,
                    ScheduledAction::RestoreTest,
                ]
                .map(|a| {
                    (
                        next_job_run(&cfg.jobs[0].schedule, PROD, a, cfg.schedule_clock(), now),
                        next_run(&cfg.schedule, PROD, a, cfg.schedule_clock(), now),
                    )
                })
            };
            let before = runs(&cfg);
            assert!(before.iter().all(|(job, _)| job.is_some()));
            switch_schedules_to_local_time(&mut cfg, now).unwrap();
            assert_eq!(cfg.schedule_clock(), ScheduleClock::Local(cfg.time_zone()));
            assert_eq!(runs(&cfg), before, "{zone}");
            let switched = cfg.clone();
            switch_schedules_to_local_time(&mut cfg, now).unwrap();
            assert_eq!(
                cfg.to_pretty_toml().unwrap(),
                switched.to_pretty_toml().unwrap()
            );
        }
    }

    #[test]
    fn switching_keeps_the_run_days_of_schedules_over_several_days() {
        let now = utc("2026-07-08T12:00:00Z");
        for mode in [OperatingMode::Test, PROD] {
            for (interval, weekdays, first) in [
                (48, vec![], None),
                (72, vec![], None),
                (336, vec![7], None),
                (336, vec![3], Some("2026-07-01T10:00:00Z")),
                (48, vec![], Some("2026-07-01T10:00:00Z")),
                (48, vec![], Some("2026-07-20T10:00:00Z")),
            ] {
                let mut cfg = DaemonConfig {
                    mode,
                    ..DaemonConfig::default()
                };
                cfg.server.timezone = "Europe/Berlin".to_string();
                cfg.jobs.push(crate::jobs::BackupJobConfig {
                    schedule: JobScheduleConfig {
                        full_interval_hours: interval,
                        run_weekdays: weekdays.clone(),
                        first_full_start_utc: first.map(utc),
                        ..full_at(23, 0)
                    },
                    ..Default::default()
                });
                let runs = |cfg: &DaemonConfig| {
                    let mut after = now;
                    [(); 4].map(|()| {
                        after = next_job_run(
                            &cfg.jobs[0].schedule,
                            mode,
                            scheduled_full(mode),
                            cfg.schedule_clock(),
                            after,
                        )
                        .unwrap();
                        after
                    })
                };
                let before = runs(&cfg);
                let running = first.is_none_or(|t| utc(t) <= now);
                switch_schedules_to_local_time(&mut cfg, now).unwrap();
                assert_eq!(runs(&cfg), before, "{interval} h, {weekdays:?}, {first:?}");
                let start = cfg.jobs[0].schedule.first_full_start_utc;
                assert_eq!(start.is_none_or(|t| t <= now), running);
            }
        }
    }

    #[test]
    fn days_move_with_the_time() {
        let (mut hour, mut minute) = (23, 30);
        assert_eq!(shift_time(60, &mut hour, &mut minute), 1);
        assert_eq!((hour, minute), (0, 30));
        assert_eq!(shift_time(-60, &mut hour, &mut minute), -1);
        assert_eq!((hour, minute), (23, 30));
        assert_eq!([shift_weekday(7, 1), shift_weekday(1, -1)], [1, 7]);
        assert_eq!(
            [(31, 0), (27, 1), (28, 1), (1, -1), (2, -1), (29, -1)]
                .map(|(day, days)| shift_day_of_month(day, days)),
            [Some(31), Some(28), None, None, Some(1), None]
        );
        let (mut start, mut end, mut minute) = (5, 21, 45);
        shift_diff_window(330, &mut start, &mut end, &mut minute);
        assert_eq!((start, end, minute), (11, 3, 15));
    }

    #[test]
    fn long_pauses_and_late_checks_lose_no_full() {
        let mut sched = JobScheduleConfig {
            full_hour_utc: 2,
            full_minute_utc: 0,
            run_weekdays: vec![7],
            ..JobScheduleConfig::default()
        };
        // Off from Friday to Monday, FULL on Sunday.
        let (friday, monday) = (utc("2026-12-18T18:00:00Z"), utc("2026-12-21T08:00:00Z"));
        for clock in [ScheduleClock::Utc, BERLIN] {
            let due = due_job_runs(&sched, PROD, clock, Some(friday), monday);
            assert_eq!(due.iter().filter(|a| **a == FULL).count(), 1, "{clock:?}");
            // The next look does not start it again.
            let later = monday + Duration::minutes(1);
            assert!(!due_job_runs(&sched, PROD, clock, Some(monday), later).contains(&FULL));
        }

        sched.run_missed_backups = false;
        for clock in [ScheduleClock::Utc, BERLIN] {
            let sunday = clock.from_wall(utc("2026-12-20T02:00:00Z"));
            let due = |before: i64, after: i64| {
                let last = sunday - Duration::minutes(before);
                due_job_runs(
                    &sched,
                    PROD,
                    clock,
                    Some(last),
                    sunday + Duration::minutes(after),
                )
                .contains(&FULL)
            };
            assert!(due(1, 0) && due(1, 3), "{clock:?}");
            assert!(!due(60, 30), "{clock:?}");
        }
    }
}
