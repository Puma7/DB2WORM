use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::NotifyError;

pub const DEFAULT_REMINDER_HOURS: i64 = 6;
/// Upper bound on alert reminder interval (1 year) preventing `chrono::Duration::hours` overflow panics (#118).
pub const MAX_REMINDER_HOURS: i64 = 8_760;

/// Structured problem identity used for stable alert deduplication immune to ULIDs, paths & archive names (#69).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProblemKey {
    pub source: String,
    pub action: String,
    pub error_code: String,
}

impl ProblemKey {
    #[must_use]
    pub fn new(
        source: impl Into<String>,
        action: impl Into<String>,
        error_code: impl Into<String>,
    ) -> Self {
        Self {
            source: source.into(),
            action: action.into(),
            error_code: error_code.into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedIncident {
    pub active_fingerprint: Option<String>,
    /// `None` while nobody could be told, so the next run tries again.
    pub last_notified_utc: Option<DateTime<Utc>>,
    /// The last run that failed. Files from before 1.0.0-rc.29 lack it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_failed_utc: Option<DateTime<Utc>>,
    /// The operator switched alerts off for this job: shown, but not reported anywhere.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_silent: bool,
    /// What `active_fingerprint` stands for, so a run for some databases settles only its own part.
    /// Empty in files from before 1.0.0-rc.35.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<ProblemKey>,
}

impl ScopedIncident {
    /// `true` if nobody could be told about some of the listed problems yet.
    fn has_unreported_problems(&self) -> bool {
        !self.problems.is_empty()
            && (self.last_notified_utc.is_none()
                || self.active_fingerprint != Some(fingerprint_problem_keys(&self.problems)))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertState {
    pub active_fingerprint: Option<String>,
    pub last_notified_utc: Option<DateTime<Utc>>,
    /// Per-scope incident tracker so an unrelated or skipped action never clears an unresolved alert (#17).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub scoped: BTreeMap<String, ScopedIncident>,
}

impl AlertState {
    /// Whether an open incident forbids the dead-man's-switch ping.
    #[must_use]
    pub fn blocks_heartbeat(&self) -> bool {
        self.scoped.values().any(|incident| !incident.is_silent)
    }

    /// Records a failure of a job whose alerts are switched off.
    pub fn mark_silent(&mut self, scope: &str) {
        if let Some(incident) = self.scoped.get_mut(scope) {
            incident.is_silent = true;
            incident.last_notified_utc = None;
        }
    }

    /// Corrects a planned transition whose message reached nobody. A failure is recorded and
    /// reported again by the next run, a recovered incident stays open until the all-clear arrives.
    /// What was delivered before stays recorded, so its recipients still get the all-clear.
    pub fn mark_undelivered(&mut self, previous: &Self, scope: &str) {
        if let Some(incident) = self.scoped.get_mut(scope) {
            incident.last_notified_utc = None;
            if let Some(told) = previous
                .scoped
                .get(scope)
                .filter(|told| told.last_notified_utc.is_some())
            {
                incident
                    .active_fingerprint
                    .clone_from(&told.active_fingerprint);
                incident.last_notified_utc = told.last_notified_utc;
            }
        } else if let Some(open) = previous.scoped.get(scope) {
            self.scoped.insert(scope.to_string(), open.clone());
        }
    }

    pub fn load(path: &Path) -> Result<Self, NotifyError> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Saves alert state atomically via sibling temp file + sync + rename so crashes never corrupt JSON (#52).
    pub fn save(&self, path: &Path) -> Result<(), NotifyError> {
        if let Some(parent) = non_empty_parent(path) {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("alert_state.json");
        let tmp_name = format!(".{file_name}.{}.tmp", db2worm_core::OperationId::new());
        let tmp_path = match non_empty_parent(path) {
            Some(parent) => parent.join(tmp_name),
            None => Path::new(&tmp_name).to_path_buf(),
        };
        let written = std::fs::File::create(&tmp_path)
            .and_then(|mut file| {
                use std::io::Write;
                file.write_all(json.as_bytes())?;
                file.sync_all()
            })
            .map_err(NotifyError::from)
            .and_then(|()| Ok(db2worm_core::atomic_replace_file(&tmp_path, path)?));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp_path);
        }
        written
    }
}

/// Returns `Some(parent)` only when `path` has a non-empty parent directory (prevents `create_dir_all("")` errors).
#[must_use]
pub fn non_empty_parent(path: &Path) -> Option<&Path> {
    path.parent().filter(|p| !p.as_os_str().is_empty())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertDecision {
    /// New or changed problem set: alert immediately.
    SendNewAlert { fingerprint: String },
    /// Same ongoing problem, reminder interval elapsed: send reminder.
    SendReminder { fingerprint: String },
    /// Same problem already reported within reminder window: suppress spam.
    SuppressDuplicate,
    /// Previous alarm cleared completely: send ALL CLEAR / recovery notice.
    SendRecovery,
    /// Healthy before and healthy now: nothing to send.
    HealthyNoOp,
}

/// Computes a deterministic fingerprint over structured `(source, action, error_code)` keys (#69).
#[must_use]
pub fn fingerprint_problem_keys(keys: &[ProblemKey]) -> String {
    let mut sorted: Vec<String> = keys
        .iter()
        .map(|k| {
            format!(
                "{}|{}|{}",
                k.source.trim(),
                k.action.trim(),
                k.error_code.trim()
            )
        })
        .collect();
    sorted.sort();
    sorted.dedup();
    let mut hasher = Sha256::new();
    for line in sorted {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Computes a stable fingerprint over problem lines by normalizing numbers, units/percentages,
/// timestamps, and 26-char ULIDs so volatile staging paths & counters never trigger alert storms (#52, #69).
#[must_use]
pub fn fingerprint_problems(problems: &[String]) -> String {
    fingerprint_lines(problems.iter().map(|p| normalize_volatile_tokens(p)))
}

/// Like [`fingerprint_problems`], but keeps names in single quotes verbatim. Audit problems quote
/// stable identities (database names, archives on WORM storage), and `'shop_2024'` failing is a
/// different incident than `'shop_2025'` failing.
#[must_use]
pub fn fingerprint_audit_problems(problems: &[String]) -> String {
    fingerprint_lines(problems.iter().map(|p| normalize_outside_quotes(p)))
}

fn fingerprint_lines(lines: impl Iterator<Item = String>) -> String {
    let mut normalized: Vec<String> = lines.collect();
    normalized.sort();
    normalized.dedup();
    let mut hasher = Sha256::new();
    for line in normalized {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// A quote opens after a non-alphanumeric character and closes before one, so apostrophes inside
/// words ("doesn't") are plain text.
fn normalize_outside_quotes(input: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut plain = String::new();
    let mut quoted: Option<String> = None;
    let mut prev = ' ';
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        let word_follows = chars.peek().is_some_and(|n| n.is_alphanumeric());
        match quoted.take() {
            None if c == '\'' && !prev.is_alphanumeric() => {
                out.push(normalize_volatile_tokens(&std::mem::take(&mut plain)));
                quoted = Some(String::new());
            }
            None => plain.push(c),
            Some(name) if c == '\'' && !word_follows => out.push(format!("'{name}'")),
            Some(mut name) => {
                name.push(c);
                quoted = Some(name);
            }
        }
        prev = c;
    }
    // An unclosed quote is plain text.
    plain.push_str(&quoted.unwrap_or_default());
    out.push(normalize_volatile_tokens(&plain));
    out.join(" ")
}

fn is_ulid_token(tok: &str) -> bool {
    tok.len() == 26
        && tok.bytes().all(|b| b.is_ascii_alphanumeric())
        && tok.bytes().any(|b| b.is_ascii_digit())
        && tok.bytes().any(|b| b.is_ascii_uppercase())
}

fn is_iso_timestamp_token(tok: &str) -> bool {
    if tok.len() == 16 && tok.ends_with('Z') && tok.as_bytes()[8] == b'T' {
        return tok[..8].bytes().all(|b| b.is_ascii_digit())
            && tok[9..15].bytes().all(|b| b.is_ascii_digit());
    }
    chrono::DateTime::parse_from_rfc3339(tok).is_ok()
}

fn is_ip_or_socket_addr_literal(tok: &str) -> bool {
    let trimmed = tok.trim_end_matches('.');
    trimmed.parse::<std::net::IpAddr>().is_ok()
        || trimmed.parse::<std::net::SocketAddr>().is_ok()
        || trimmed
            .strip_suffix(':')
            .is_some_and(|s| s.parse::<std::net::IpAddr>().is_ok())
}

fn is_error_code_prefix(prev_tok: Option<&str>) -> bool {
    prev_tok.is_some_and(|p| {
        matches!(
            p.trim_end_matches(':').to_ascii_lowercase().as_str(),
            "http" | "status" | "code" | "err" | "error" | "msg" | "errno"
        )
    })
}

fn is_numeric_or_timestamp_token(tok: &str) -> bool {
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    if !has_digit || is_ip_or_socket_addr_literal(tok) {
        return false;
    }
    let numeric_like = tok
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'%' | b'-' | b'+' | b':'));
    numeric_like || is_iso_timestamp_token(tok)
}

fn normalize_token(tok: &str, prev_tok: Option<&str>) -> String {
    if is_ulid_token(tok) {
        return "ULID".to_string();
    }
    if let Some((stem, rest)) = tok.split_once('.')
        && is_ulid_token(stem)
    {
        return format!("ULID.{rest}");
    }
    // Preserve integer status/error codes (e.g. HTTP 401/503, `HTTP 401.`, SQL Err 8939) while
    // still collapsing volatile quantities like `240 GB` / `92%` (#35, #76).
    let code_tok = tok.trim_end_matches(['.', ':', ',', ';', '!']);
    if is_error_code_prefix(prev_tok)
        && !code_tok.is_empty()
        && code_tok.bytes().all(|b| b.is_ascii_digit())
    {
        return code_tok.to_string();
    }
    if is_numeric_or_timestamp_token(tok) {
        return "N".to_string();
    }
    tok.to_string()
}

fn normalize_volatile_tokens(input: &str) -> String {
    let mut prev: Option<&str> = None;
    let mut out = Vec::new();
    for tok in input
        .split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '/' | '\\' | '\'' | '"' | '(' | ')' | ',' | ';' | '_' | '='
                )
        })
        .filter(|tok| !tok.is_empty())
    {
        out.push(normalize_token(tok, prev));
        prev = Some(tok);
    }
    out.join(" ")
}

fn evaluate_incident(
    current: Option<&ScopedIncident>,
    fp: Option<String>,
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> (AlertDecision, Option<ScopedIncident>) {
    let clamped_hours = reminder_hours.clamp(1, MAX_REMINDER_HOURS);
    let Some(fingerprint) = fp else {
        // Nobody waits for the all-clear of a failure that was never reported.
        if current.is_some_and(|c| c.active_fingerprint.is_some() && c.last_notified_utc.is_some())
        {
            return (AlertDecision::SendRecovery, None);
        }
        return (AlertDecision::HealthyNoOp, None);
    };

    let same_problem =
        current.and_then(|c| c.active_fingerprint.as_deref()) == Some(fingerprint.as_str());
    let last_notified_utc = current.and_then(|c| c.last_notified_utc);
    let incident = |last_notified_utc| {
        Some(ScopedIncident {
            active_fingerprint: Some(fingerprint.clone()),
            last_notified_utc,
            last_failed_utc: Some(now_utc),
            is_silent: false,
            problems: Vec::new(),
        })
    };
    if !same_problem {
        let next = incident(Some(now_utc));
        return (AlertDecision::SendNewAlert { fingerprint }, next);
    }
    let reminder_due = last_notified_utc
        .is_none_or(|last| (now_utc - last).abs() >= Duration::hours(clamped_hours));
    if reminder_due {
        let next = incident(Some(now_utc));
        (AlertDecision::SendReminder { fingerprint }, next)
    } else {
        (
            AlertDecision::SuppressDuplicate,
            incident(last_notified_utc),
        )
    }
}

/// Non-mutating alert transition planner so callers persist `next_state` ONLY after delivery succeeds (#34).
#[must_use]
pub fn plan_alert_transition(
    current: &AlertState,
    problems: &[String],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> (AlertDecision, AlertState) {
    let cur_inc = ScopedIncident {
        active_fingerprint: current.active_fingerprint.clone(),
        last_notified_utc: current.last_notified_utc,
        ..ScopedIncident::default()
    };
    let fp = (!problems.is_empty()).then(|| fingerprint_audit_problems(problems));
    let (decision, next_inc) = evaluate_incident(Some(&cur_inc), fp, reminder_hours, now_utc);
    let mut next = current.clone();
    match &decision {
        AlertDecision::SendRecovery => {
            next.active_fingerprint = None;
            next.last_notified_utc = Some(now_utc);
        }
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. } => {
            if let Some(inc) = next_inc {
                next.active_fingerprint = inc.active_fingerprint;
                next.last_notified_utc = inc.last_notified_utc;
            }
        }
        AlertDecision::HealthyNoOp => next.active_fingerprint = None,
        AlertDecision::SuppressDuplicate => {}
    }
    (decision, next)
}

/// Evaluates alert deduplication and updates `state` in-place (legacy convenience wrapper).
pub fn evaluate_alert_state(
    state: &mut AlertState,
    problems: &[String],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> AlertDecision {
    let (decision, next) = plan_alert_transition(state, problems, reminder_hours, now_utc);
    *state = next;
    decision
}

/// Per-scope non-mutating alert transition planner using structured `ProblemKey` fingerprints (#17, #34, #69).
/// Updating one scope (e.g. `Log`) never clears or suppresses an unresolved incident in another scope (e.g. `FullRegular`).
#[must_use]
pub fn plan_scoped_alert_transition(
    current: &AlertState,
    scope: &str,
    problem_keys: &[ProblemKey],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> (AlertDecision, AlertState) {
    let cur = current.scoped.get(scope);
    let fp = (!problem_keys.is_empty()).then(|| fingerprint_problem_keys(problem_keys));
    let (decision, next_inc) = evaluate_incident(cur, fp, reminder_hours, now_utc);
    let mut next = current.clone();
    match next_inc {
        Some(mut inc) => {
            inc.problems = problem_keys.to_vec();
            next.scoped.insert(scope.to_string(), inc);
        }
        None => {
            next.scoped.remove(scope);
        }
    }
    (decision, next)
}

/// Stands for the databases of an incident that was saved without a list of them.
const UNKNOWN_SOURCE: &str = "*";

/// Like [`plan_scoped_alert_transition`] for a run that covered only some databases. Problems of
/// databases that were not part of it stay open and are not reported again.
#[must_use]
pub fn plan_partial_alert_transition(
    current: &AlertState,
    scope: &str,
    succeeded: &[String],
    problem_keys: &[ProblemKey],
    reminder_hours: i64,
    now_utc: DateTime<Utc>,
) -> (AlertDecision, AlertState) {
    let open = current.scoped.get(scope);
    let is_retried = |old: &ProblemKey| {
        succeeded.contains(&old.source) || problem_keys.iter().any(|new| new.source == old.source)
    };
    let mut remaining: Vec<ProblemKey> = open
        .iter()
        .flat_map(|incident| &incident.problems)
        .filter(|old| !is_retried(old))
        .cloned()
        .collect();
    if problem_keys.is_empty()
        && let Some(incident) = open
        // Nobody knows which databases an incident without a list belongs to.
        && (incident.problems.is_empty() || !remaining.is_empty())
    {
        let mut next = current.clone();
        if let Some(kept) = next.scoped.get_mut(scope)
            && !remaining.is_empty()
        {
            if !kept.has_unreported_problems() {
                kept.active_fingerprint = Some(fingerprint_problem_keys(&remaining));
            }
            kept.problems = remaining;
        }
        return (AlertDecision::HealthyNoOp, next);
    }
    // Such an incident stays open beside the new problems until a run of the whole job settles it.
    if open.is_some_and(|incident| incident.problems.is_empty()) {
        remaining.push(ProblemKey::new(UNKNOWN_SOURCE, scope, "E_EARLIER_RUN"));
    }
    let keeps_unreported =
        !remaining.is_empty() && open.is_some_and(ScopedIncident::has_unreported_problems);
    remaining.extend_from_slice(problem_keys);
    let (decision, mut next) =
        plan_scoped_alert_transition(current, scope, &remaining, reminder_hours, now_utc);
    // The message names only the problems of this run, so the others must not count as reported.
    if keeps_unreported && let Some(incident) = next.scoped.get_mut(scope) {
        incident.active_fingerprint = Some(fingerprint_problem_keys(problem_keys));
    }
    (decision, next)
}

/// Night-window-aware maximum age for DIFF backups supporting both standard (`start <= end`)
/// and midnight-wraparound (`start > end`) active daytime windows (#52, #71).
#[must_use]
pub const fn diff_max_age_minutes_in_window(
    utc_hour: u32,
    daytime_start_hour: u32,
    daytime_end_hour: u32,
    daytime_max_minutes: i64,
    night_max_minutes: i64,
) -> i64 {
    let is_daytime = if daytime_start_hour <= daytime_end_hour {
        utc_hour >= daytime_start_hour && utc_hour <= daytime_end_hour
    } else {
        utc_hour >= daytime_start_hour || utc_hour <= daytime_end_hour
    };
    if is_daytime {
        daytime_max_minutes
    } else {
        night_max_minutes
    }
}

/// Night-window-aware maximum age for DIFF backups using default evening cutoff `21:00 UTC` (#52).
#[must_use]
pub const fn diff_max_age_minutes(
    utc_hour: u32,
    daytime_start_hour: u32,
    daytime_max_minutes: i64,
    night_max_minutes: i64,
) -> i64 {
    diff_max_age_minutes_in_window(
        utc_hour,
        daytime_start_hour,
        21,
        daytime_max_minutes,
        night_max_minutes,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn undelivered_messages_keep_the_incident_for_the_next_run() {
        let now = Utc::now();
        let keys = [ProblemKey::new("db", "Log", "E_X")];
        let plan = |state: &AlertState, keys: &[ProblemKey], minutes| {
            plan_scoped_alert_transition(state, "Log", keys, 6, now + Duration::minutes(minutes))
        };
        let healthy = AlertState::default();
        let (_, mut failed) = plan(&healthy, &keys, 0);
        failed.mark_undelivered(&healthy, "Log");
        assert_eq!(failed.scoped["Log"].last_notified_utc, None);
        assert_eq!(failed.scoped["Log"].last_failed_utc, Some(now));
        assert!(failed.blocks_heartbeat());

        // The next run tries again long before the reminder is due.
        let (decision, told) = plan(&failed, &keys, 10);
        assert!(matches!(decision, AlertDecision::SendReminder { .. }));
        assert_eq!(plan(&told, &keys, 20).0, AlertDecision::SuppressDuplicate);

        // Nobody knows about the failure, so nobody waits for the all-clear.
        let (decision, recovered) = plan(&failed, &[], 10);
        assert_eq!(decision, AlertDecision::HealthyNoOp);
        assert!(recovered.scoped.is_empty());
        let (_, mut recovered) = plan(&told, &[], 20);
        recovered.mark_undelivered(&told, "Log");
        assert_eq!(recovered.scoped, told.scoped);
    }

    #[test]
    fn a_partial_run_settles_only_its_own_databases() {
        let now = Utc::now();
        let key = |db: &str| ProblemKey::new(db, "Full", "E_X");
        let full = |state: &AlertState, keys: &[ProblemKey]| {
            plan_scoped_alert_transition(state, "Full", keys, 6, now)
        };
        let partial = |state: &AlertState, ok: &[&str], keys: &[ProblemKey]| {
            let ok: Vec<String> = ok.iter().map(ToString::to_string).collect();
            plan_partial_alert_transition(state, "Full", &ok, keys, 6, now)
        };
        let healthy = AlertState::default();
        assert_eq!(
            partial(&healthy, &["a"], &[]),
            (AlertDecision::HealthyNoOp, healthy.clone())
        );

        // "b" still fails after "a" was repeated, and the next full run does not report it anew.
        let (_, both) = full(&healthy, &[key("a"), key("b")]);
        let (decision, only_b) = partial(&both, &["a"], &[]);
        assert_eq!(decision, AlertDecision::HealthyNoOp);
        assert_eq!(only_b.scoped["Full"].problems, [key("b")]);
        assert_eq!(
            full(&only_b, &[key("b")]).0,
            AlertDecision::SuppressDuplicate
        );
        let (decision, settled) = partial(&only_b, &["b"], &[]);
        assert_eq!(decision, AlertDecision::SendRecovery);
        assert!(settled.scoped.is_empty());

        // A failure is added to what is open; the same one again is no news.
        let (decision, added) = partial(&only_b, &[], &[key("c")]);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));
        assert_eq!(added.scoped["Full"].problems, [key("b"), key("c")]);
        assert_eq!(
            partial(&added, &[], &[key("c")]).0,
            AlertDecision::SuppressDuplicate
        );

        // "c" could not be reported, so the success of others does not make it old news.
        let (_, mut undelivered) = partial(&only_b, &[], &[key("c")]);
        undelivered.mark_undelivered(&only_b, "Full");
        let (_, waiting) = partial(&undelivered, &["d"], &[]);
        assert_eq!(waiting.scoped["Full"].problems, [key("b"), key("c")]);
        let (decision, _) = partial(&waiting, &[], &[key("c")]);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));

        // Neither does a message about another database.
        let (decision, about_d) = partial(&undelivered, &[], &[key("d")]);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));
        let (decision, _) = partial(&about_d, &[], &[key("c")]);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));
        let (decision, all) = full(&about_d, &[key("b"), key("c"), key("d")]);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));
        assert_eq!(
            partial(&all, &[], &[key("c")]).0,
            AlertDecision::SuppressDuplicate
        );

        // An incident of an older version names no databases, so it waits for a full run.
        let mut old = both;
        if let Some(incident) = old.scoped.get_mut("Full") {
            incident.problems.clear();
        }
        assert_eq!(
            partial(&old, &["a", "b"], &[]),
            (AlertDecision::HealthyNoOp, old.clone())
        );
        // A new failure is reported, but its repair does not settle the old incident.
        let (decision, failed) = partial(&old, &[], &[key("a")]);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));
        let (decision, repaired) = partial(&failed, &["a"], &[]);
        assert_eq!(decision, AlertDecision::HealthyNoOp);
        assert!(repaired.blocks_heartbeat());
        let (decision, settled) = full(&repaired, &[]);
        assert_eq!(decision, AlertDecision::SendRecovery);
        assert!(settled.scoped.is_empty());
    }

    #[test]
    fn a_failed_follow_up_is_retried_and_keeps_the_all_clear() {
        let now = Utc::now();
        let plan = |state: &AlertState, code: Option<&str>, hours| {
            let keys: Vec<_> = code
                .iter()
                .map(|c| ProblemKey::new("db", "Log", *c))
                .collect();
            plan_scoped_alert_transition(state, "Log", &keys, 6, now + Duration::hours(hours))
        };
        let (_, told) = plan(&AlertState::default(), Some("E_X"), 0);

        // The reminder fails.
        let (decision, mut state) = plan(&told, Some("E_X"), 7);
        assert!(matches!(decision, AlertDecision::SendReminder { .. }));
        state.mark_undelivered(&told, "Log");
        let last_failed = state.scoped["Log"].last_failed_utc;
        assert_eq!(last_failed, Some(now + Duration::hours(7)));
        let (decision, _) = plan(&state, Some("E_X"), 8);
        assert!(matches!(decision, AlertDecision::SendReminder { .. }));
        assert_eq!(plan(&state, None, 8).0, AlertDecision::SendRecovery);

        // The message about another failure of the same job fails.
        let (_, mut state) = plan(&told, Some("E_Y"), 1);
        state.mark_undelivered(&told, "Log");
        let (decision, _) = plan(&state, Some("E_Y"), 2);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));
        assert_eq!(plan(&state, None, 2).0, AlertDecision::SendRecovery);
    }

    #[test]
    fn silent_incidents_are_recorded_without_blocking_the_heartbeat() {
        let keys = [ProblemKey::new("db", "Log", "E_X")];
        let now = Utc::now();
        let (_, mut state) =
            plan_scoped_alert_transition(&AlertState::default(), "Log", &keys, 6, now);
        state.mark_silent("Log");
        assert!(state.scoped.contains_key("Log") && !state.blocks_heartbeat());
        // Alerts switched on again: the next failure is reported.
        let (decision, next) = plan_scoped_alert_transition(&state, "Log", &keys, 6, now);
        assert!(matches!(decision, AlertDecision::SendReminder { .. }));
        assert!(next.blocks_heartbeat());

        let old: AlertState = serde_json::from_str(
            r#"{"active_fingerprint":null,"last_notified_utc":null,
                "scoped":{"Log":{"active_fingerprint":"a","last_notified_utc":null}}}"#,
        )
        .unwrap();
        assert!(old.blocks_heartbeat());
    }

    #[test]
    fn audit_fingerprint_keeps_quoted_names_and_drops_volatile_text() {
        let fp = |p: &str| fingerprint_audit_problems(&[p.to_string()]);
        // Another database or another archive is another incident.
        assert_ne!(
            fp("Database 'shop_2024': last FULL is 30h old"),
            fp("Database 'shop_2025': last FULL is 30h old")
        );
        assert_ne!(
            fp("Missing backup archive for manifest 'a/2026.json': 'x_1.7z'"),
            fp("Missing backup archive for manifest 'a/2026.json': 'x_2.7z'")
        );
        // Ages and operation IDs change with every run.
        assert_eq!(
            fp(
                "Database 'shop_2024': last FULL is 30 h old (operation_id=01JZX3V5T8QW4RK7M2N9P6B1CD)"
            ),
            fp(
                "Database 'shop_2024': last FULL is 31 h old (operation_id=01JZX3V5T8QW4RK7M2N9P6B1CE)"
            )
        );
        // Apostrophes inside words neither open nor close a name.
        assert_eq!(
            fp("Server doesn't answer after 5 s, can't reach 'nas_1'"),
            fp("Server doesn't answer after 6 s, can't reach 'nas_1'")
        );
        assert_ne!(fp("Name 'it's 1' failed"), fp("Name 'it's 2' failed"));
        // An unclosed quote is plain text.
        assert_eq!(fp("Broken 'quote 5"), fp("Broken 'quote 6"));
        // The transition used by the watcher applies the same rule.
        let now = Utc::now();
        let (_, state) = plan_alert_transition(
            &AlertState::default(),
            &["Database 'db_1' failed".to_string()],
            24,
            now,
        );
        let (decision, _) =
            plan_alert_transition(&state, &["Database 'db_2' failed".to_string()], 24, now);
        assert!(matches!(decision, AlertDecision::SendNewAlert { .. }));
    }
}
