//! Steps, duration and server load of single runs: a list in the history and a page per run.

use super::*;
use crate::run_profile::{
    LoadSample, LoadTotals, PHASE_BENCHMARK, PHASE_CHECKDB, PHASE_LOCAL_COPY,
    PHASE_LZLAB_RECOMMEND, PHASE_LZLAB_SELF_TEST, PHASE_PACKING_FILES, PHASE_PG_CHECK,
    PHASE_PROMOTING, PHASE_RESTORE_DIFF, PHASE_RESTORE_FILES, PHASE_RESTORE_FINISH,
    PHASE_RESTORE_FULL, PHASE_RESTORE_LOG, PHASE_SCANNING_FILES, PHASE_TEST_UPLOAD,
    PHASE_UPLOAD_BENCHMARK, PHASE_WORM_PROBE, RunKind, RunProfile, RunStep, UPLOAD_PHASES,
};
use crate::scheduler::ScheduledAction;
use db2worm_restore::files::PHASE_WRITING_FILES;

/// Runs listed on the history page.
const MAX_LISTED_RUNS: usize = 15;
/// Shorter steps without data are not worth a row.
const MIN_SHOWN_STEP_MS: u64 = 100;

const BACKUP_PHASES: &[&str] = &["sql_backup", "sql_verify", PHASE_PACKING_FILES];
const PACK_PHASES: &[&str] = &[
    "hashing_source",
    "compressing",
    "compressing_and_verifying",
    "verifying",
    "protecting",
    "auditing_parity",
];
const DOWNLOAD_PHASES: &[&str] = &["reconstructing", "downloading"];
const UNPACK_PHASES: &[&str] = &["verifying", "repairing", "extracting"];
const RESTORE_PHASES: &[&str] = &[
    "restoring_db",
    PHASE_RESTORE_FILES,
    PHASE_RESTORE_FULL,
    PHASE_RESTORE_DIFF,
    PHASE_RESTORE_LOG,
    PHASE_RESTORE_FINISH,
    PHASE_PROMOTING,
    PHASE_WRITING_FILES,
];
const CHECK_PHASES: &[&str] = &[PHASE_CHECKDB, PHASE_PG_CHECK];

pub(super) struct RunRowView {
    pub(super) url: String,
    pub(super) started: String,
    /// `–` while the run is active.
    pub(super) ended: String,
    pub(super) name: String,
    pub(super) kind: String,
    pub(super) is_backup: bool,
    pub(super) state: String,
    pub(super) state_class: &'static str,
    pub(super) total: String,
    pub(super) backup: String,
    pub(super) pack: String,
    pub(super) upload: DeliveryView,
    /// The copy in a folder of this server.
    pub(super) copy: DeliveryView,
    pub(super) download: String,
    pub(super) unpack: String,
    pub(super) restore: String,
    pub(super) check: String,
    pub(super) cpu_max: String,
    pub(super) mem_max: String,
}

/// Where a backup was stored, how long that took and whether it worked.
pub(super) struct DeliveryView {
    /// `–` when the run did not get that far or the job has no such target.
    pub(super) duration: String,
    /// Empty when the result is not known.
    pub(super) state: String,
    pub(super) state_class: &'static str,
    /// Amount and speed, or what went wrong.
    pub(super) detail: String,
}

struct StepRowView {
    database: String,
    label: String,
    /// Empty when the step worked or was not checked.
    error: String,
    started: String,
    /// `–` while the step runs.
    ended: String,
    duration: String,
    share: String,
    bytes: String,
    speed: String,
    cpu: String,
    mem: String,
    disk: String,
    net: String,
}

struct NowView {
    step: String,
    /// E.g. `43 % · about 25 min left`.
    progress: String,
    percent: Option<String>,
}

#[derive(Template)]
#[template(path = "history_run.html")]
struct RunTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    /// Zone of every time on the page, e.g. `Europe/Berlin`.
    time_zone: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    csrf_token: String,
    auth_active: bool,
    operation_id: String,
    is_live: bool,
    run: Option<RunRowView>,
    /// The step that is running and how far it is.
    now: Option<NowView>,
    /// What took longest and whether the server was at its limit then.
    findings: Vec<String>,
    has_several_databases: bool,
    steps: Vec<StepRowView>,
    /// Data of the chart as JSON.
    chart: String,
}

fn duration_label(ms: u64, locale: Locale) -> String {
    let secs = ms / 1000;
    if ms < 60_000 {
        decimal(ms as f64 / 1000.0, locale) + " s"
    } else if secs < 3600 {
        format!("{} min {:02} s", secs / 60, secs % 60)
    } else {
        format!("{} h {:02} min", secs / 3600, secs / 60 % 60)
    }
}

fn decimal(value: f64, locale: Locale) -> String {
    let text = format!("{value:.1}");
    match locale {
        Locale::De => text.replace('.', ","),
        Locale::En => text,
    }
}

fn size_label(bytes: u64, locale: Locale) -> String {
    let text = crate::status::format_bytes_human(bytes);
    match locale {
        Locale::De => text.replace('.', ","),
        Locale::En => text,
    }
}

/// Amount per second, in MB like the upload speeds elsewhere.
fn speed_label(bytes: u64, ms: u64, locale: Locale) -> String {
    if ms == 0 {
        return "–".to_string();
    }
    decimal(bytes as f64 / 1000.0 / ms as f64, locale) + " MB/s"
}

fn phase_label(phase: &str, encrypted: bool, locale: Locale) -> String {
    let (de, en) = match (phase, encrypted) {
        ("preflight", _) => ("Vorbereitung", "Preparation"),
        ("discovering", _) => ("Datenbanken suchen", "Find databases"),
        ("sql_backup", _) => ("Datenbank sichern", "Back up the database"),
        ("sql_verify", _) => ("Prüfung durch SQL Server", "Check by SQL Server"),
        ("hashing_source", _) => ("Prüfsumme der Sicherung", "Checksum of the backup"),
        ("compressing", true) => ("Packen und verschlüsseln", "Compress and encrypt"),
        ("compressing", false) => ("Packen", "Compress"),
        ("compressing_and_verifying", true) => (
            "Packen, verschlüsseln und prüfen",
            "Compress, encrypt and check",
        ),
        ("compressing_and_verifying", false) => ("Packen und prüfen", "Compress and check"),
        ("verifying", _) => ("Archiv prüfen", "Check the archive"),
        ("protecting", _) => ("Reparaturdaten erzeugen", "Create repair data"),
        ("auditing_parity", _) => ("Reparaturdaten prüfen", "Check repair data"),
        ("copying_sample", _) => (
            "Probe für den Kompressionstest kopieren",
            "Copy a sample for the compression test",
        ),
        ("uploading", _) => ("Hochladen", "Upload"),
        ("verifying_remote", _) => ("Zur Kontrolle zurücklesen", "Read back to check"),
        ("local_copy", _) => ("Zweite Kopie schreiben", "Write the second copy"),
        ("cleanup", _) => ("Aufräumen", "Clean up"),
        ("finishing", _) => ("Abschluss", "Finish"),
        ("reconstructing", _) => ("Sicherungen auf dem Speicher suchen", "Scan the storage"),
        ("downloading", _) => ("Herunterladen", "Download"),
        ("extracting", _) => ("Entpacken", "Extract"),
        ("repairing", _) => ("Reparieren", "Repair"),
        ("restoring_db", _) => ("Datenbank wiederherstellen", "Restore the database"),
        (PHASE_RESTORE_FILES, _) => ("Datenbankdateien anlegen", "Create the database files"),
        (PHASE_RESTORE_FULL, _) => ("Vollsicherung einspielen", "Restore the full backup"),
        (PHASE_RESTORE_DIFF, _) => (
            "Differenzsicherung einspielen",
            "Restore the differential backup",
        ),
        (PHASE_RESTORE_LOG, _) => ("Protokollsicherungen einspielen", "Restore the log backups"),
        (PHASE_RESTORE_FINISH, _) => ("Einspielen abschließen", "Complete the restore"),
        (PHASE_SCANNING_FILES, _) => ("Dateien suchen", "Find files"),
        (PHASE_PACKING_FILES, _) => ("Dateien lesen", "Read the files"),
        (PHASE_WRITING_FILES, _) => ("Dateien schreiben", "Write the files"),
        (PHASE_PROMOTING, _) => (
            "Datenbank in Betrieb nehmen",
            "Bring the database into service",
        ),
        ("archiving_wal", _) => ("WAL-Datei archivieren", "Archive the WAL file"),
        (PHASE_UPLOAD_BENCHMARK, _) => ("Upload messen", "Measure the upload"),
        (PHASE_LZLAB_RECOMMEND, _) => ("LZLab-Einstellungen messen", "Measure LZLab settings"),
        (PHASE_LZLAB_SELF_TEST, _) => ("Selbsttest von LZLab", "Self-test of LZLab"),
        (PHASE_WORM_PROBE, _) => ("Löschschutz prüfen", "Check the deletion protection"),
        (PHASE_TEST_UPLOAD, _) => ("Testdatei hochladen", "Upload a test file"),
        (PHASE_PG_CHECK, _) => (
            "Probeweise einspielen und prüfen (pg_restore)",
            "Restore a test copy and check it (pg_restore)",
        ),
        (PHASE_CHECKDB, _) => ("Datenbank prüfen (CHECKDB)", "Check the database (CHECKDB)"),
        ("restore_test", _) => ("Restore-Test", "Restore test"),
        (PHASE_BENCHMARK, _) => ("Kompressionstest", "Compression test"),
        (other, _) => return other.to_string(),
    };
    match locale {
        Locale::De => de,
        Locale::En => en,
    }
    .to_string()
}

fn state_label(state: &str, locale: Locale) -> (String, &'static str) {
    let (de, en, class) = match state {
        "completed" => ("Fertig", "Done", "badge-ok"),
        "running" => ("Läuft", "Running", "badge-info"),
        "cancelled" => ("Abgebrochen", "Cancelled", "badge-warn"),
        _ => ("Fehlgeschlagen", "Failed", "badge-err"),
    };
    let label = match locale {
        Locale::De => de,
        Locale::En => en,
    };
    (label.to_string(), class)
}

fn kind_label(profile: &RunProfile, locale: Locale) -> String {
    let (de, en) = match profile.kind() {
        RunKind::Backup => match profile.action {
            ScheduledAction::Diff => ("DIFF", "DIFF"),
            ScheduledAction::Log => ("LOG", "LOG"),
            _ => ("FULL", "FULL"),
        },
        RunKind::FileBackup => ("Dateien", "Files"),
        RunKind::RestoreTest => ("Restore-Test", "Restore test"),
        RunKind::Restore => ("Wiederherstellung", "Restore"),
        RunKind::Standby => ("Hotspare", "Hotspare"),
        RunKind::Takeover => ("Notfall-Übernahme", "Emergency takeover"),
        RunKind::Failover => ("Failover", "Failover"),
        RunKind::Benchmark => ("Test der Geschwindigkeit", "Speed test"),
        RunKind::Check => ("Prüfung", "Check"),
        RunKind::Catalog => ("Katalog neu aufbauen", "Rebuild the catalog"),
    };
    say!(locale, "{de}", "{en}")
}

/// Name of the job without the prefix that says what [`kind_label`] already says.
fn run_name(profile: &RunProfile, locale: Locale) -> String {
    let name = profile.job_name.as_deref().unwrap_or_default();
    // Jobs have English names, and a stored name must not depend on the language of that day.
    if name == crate::CUTOVER_JOB_NAME {
        return say!(
            locale,
            "Vom Testbetrieb zum Produktivbetrieb",
            "From Test to Production"
        );
    }
    if [RunKind::Benchmark, RunKind::Check].contains(&profile.kind()) {
        let step = profile.steps.iter().rfind(|step| {
            [
                PHASE_BENCHMARK,
                PHASE_UPLOAD_BENCHMARK,
                PHASE_LZLAB_RECOMMEND,
                PHASE_LZLAB_SELF_TEST,
                PHASE_WORM_PROBE,
                PHASE_TEST_UPLOAD,
            ]
            .contains(&step.phase.as_str())
        });
        return step.map_or_else(String::new, |step| phase_label(&step.phase, false, locale));
    }
    match profile.kind() {
        RunKind::Restore => name
            .strip_prefix("Disaster Restore (")
            .and_then(|rest| rest.strip_suffix(')')),
        RunKind::Standby => name.strip_prefix("Hotspare: "),
        RunKind::Takeover => name.strip_prefix("Takeover: "),
        RunKind::Failover => [crate::FAILOVER_JOB_PREFIX, crate::CATCH_UP_JOB_PREFIX]
            .iter()
            .find_map(|prefix| name.strip_prefix(prefix)),
        RunKind::Catalog => Some(""),
        _ => None,
    }
    .unwrap_or(name)
    .to_string()
}

fn now_view(profile: &RunProfile, locale: Locale) -> Option<NowView> {
    // The step that runs beside the upload is not the one that the run waits for.
    let step =
        profile.steps.iter().rev().find(|step| {
            step.end_ms.is_none() && step.phase != crate::run_profile::PHASE_LOCAL_COPY
        })?;
    let mut parts = Vec::new();
    if let Some(percent) = profile.progress.percent {
        // Rounded down like in `app.js`, so that 100 % is not shown before the end.
        parts.push(format!("{:.0} %", percent.floor()));
    }
    if let Some(secs) = profile.progress.remaining_secs {
        let time = rough_duration(secs, locale);
        parts.push(say!(locale, "noch etwa {time}", "about {time} left"));
    }
    let time = duration_label(step.duration_ms(profile.duration_ms), locale);
    parts.push(say!(locale, "seit {time}", "for {time}"));
    if step.phase == PHASE_RESTORE_FILES {
        parts.push(say!(
            locale,
            "SQL Server reserviert zuerst den Platz und meldet dabei noch keinen Fortschritt",
            "SQL Server reserves the space first and reports no progress meanwhile",
        ));
    }
    Some(NowView {
        step: phase_label(&step.phase, profile.encrypted, locale),
        progress: parts.join(" · "),
        percent: profile.progress.percent.map(|p| format!("{p:.1}")),
    })
}

/// The estimate of SQL Server changes all the time, so seconds would only pretend to be exact.
fn rough_duration(secs: u64, locale: Locale) -> String {
    match secs {
        0..60 => say!(locale, "1 Minute", "1 minute"),
        60..5400 => format!("{} min", secs.div_ceil(60)),
        _ => format!("{} h {:02} min", secs / 3600, secs / 60 % 60),
    }
}

fn percent_of(part: u64, whole: u64) -> Option<f64> {
    (whole > 0).then_some(part as f64 * 100.0 / whole as f64)
}

/// Sums up the steps that bring the backups of a run to one target.
fn delivery(profile: &RunProfile, phases: &[&str], locale: Locale) -> DeliveryView {
    let steps: Vec<&RunStep> = profile
        .steps
        .iter()
        .filter(|step| phases.contains(&step.phase.as_str()))
        .collect();
    let time = |step: &&RunStep| step.duration_ms(profile.duration_ms);
    let ms: u64 = steps.iter().map(time).sum();
    // Reading the archive back moves the same data again.
    let transfers = || steps.iter().filter(|step| step.phase == phases[0]);
    // Only a finished transfer has an amount. One backup can take several steps, for example for
    // its repair data; the last one then carries the whole amount.
    let is_done = |step: &RunStep| {
        transfers()
            .rfind(|other| other.database == step.database)
            .is_some_and(|last| last.bytes.is_some())
    };
    let bytes: Option<u64> = transfers()
        .all(|step| is_done(step))
        .then(|| transfers().filter_map(|step| step.bytes).sum());
    let amount = |bytes: u64| {
        let speed = speed_label(bytes, transfers().map(time).sum(), locale);
        format!("{} · {speed}", size_label(bytes, locale))
    };
    let failed: Vec<String> = steps
        .iter()
        .filter_map(|step| {
            let error = step.error.as_deref()?;
            Some(match step.database.as_deref() {
                Some(database) => format!("{database}: {error}"),
                None => error.to_string(),
            })
        })
        .collect();
    let is_active = profile.state == "running" && steps.iter().any(|step| step.end_ms.is_none());
    let (state, state_class, detail) = if !failed.is_empty() {
        let state = say!(locale, "Fehlgeschlagen", "Failed");
        (state, "badge-err", failed.join(" · "))
    } else if is_active {
        (
            say!(locale, "Läuft", "Running"),
            "badge-info",
            String::new(),
        )
    } else if let Some(bytes) = bytes.filter(|_| !steps.is_empty()) {
        ("OK".to_string(), "badge-ok", amount(bytes))
    } else {
        (String::new(), "", String::new())
    };
    DeliveryView {
        duration: match ms {
            _ if steps.is_empty() => "–".to_string(),
            0..100 => format!("< {} s", decimal(0.1, locale)),
            _ => duration_label(ms, locale),
        },
        state,
        state_class,
        detail,
    }
}

fn run_row(
    operation_id: &str,
    profile: &RunProfile,
    chrome: &UiChrome,
    clock: &DisplayClock,
    locale: Locale,
) -> RunRowView {
    let time_in = |phases: &[&str]| {
        let ms: u64 = profile
            .steps
            .iter()
            .filter(|step| phases.contains(&step.phase.as_str()))
            .map(|step| step.duration_ms(profile.duration_ms))
            .sum();
        if ms == 0 {
            "–".to_string()
        } else {
            duration_label(ms, locale)
        }
    };
    let is_measured = profile.load.measured_ms > 0;
    let (state, state_class) = state_label(&profile.state, locale);
    RunRowView {
        url: format!(
            "/history/run/{}?lang={}&theme={}",
            percent_encode_query_value(operation_id),
            chrome.lang,
            chrome.theme
        ),
        started: clock.format(profile.started_at_utc, "%Y-%m-%d %H:%M"),
        ended: ended_label(profile, clock),
        name: run_name(profile, locale),
        kind: kind_label(profile, locale),
        is_backup: profile.is_backup(),
        state,
        state_class,
        total: duration_label(profile.duration_ms, locale),
        backup: time_in(BACKUP_PHASES),
        pack: time_in(PACK_PHASES),
        upload: delivery(profile, UPLOAD_PHASES, locale),
        copy: delivery(profile, &[PHASE_LOCAL_COPY], locale),
        download: time_in(DOWNLOAD_PHASES),
        unpack: time_in(UNPACK_PHASES),
        restore: time_in(RESTORE_PHASES),
        check: time_in(CHECK_PHASES),
        cpu_max: if is_measured {
            format!("{:.0} %", profile.load.cpu_max)
        } else {
            "–".to_string()
        },
        mem_max: percent_of(profile.load.mem_max, profile.memory_total)
            .filter(|_| is_measured)
            .map_or_else(|| "–".to_string(), |percent| format!("{percent:.0} %")),
    }
}

fn time_in_run(profile: &RunProfile, ms: u64) -> DateTime<Utc> {
    profile.started_at_utc + chrono::Duration::milliseconds(i64::try_from(ms).unwrap_or(0))
}

fn ended_label(profile: &RunProfile, clock: &DisplayClock) -> String {
    if profile.state == "running" {
        "–".to_string()
    } else {
        clock.format(time_in_run(profile, profile.duration_ms), "%Y-%m-%d %H:%M")
    }
}

/// The latest run of a job in the list of jobs.
pub(super) struct LastRunView {
    pub(super) url: String,
    pub(super) kind: String,
    pub(super) state: String,
    pub(super) state_class: &'static str,
    pub(super) started: String,
    pub(super) ended: String,
}

/// `old_name` also finds runs that rc.31 stored without the ID of their job.
pub(super) fn last_run_of_job(
    state: &AppState,
    job_id: &str,
    old_name: Option<&str>,
    chrome: &UiChrome,
    clock: &DisplayClock,
    locale: Locale,
) -> Option<LastRunView> {
    let live = state
        .coordinator
        .live_run_profiles()
        .into_iter()
        .find(|(_, run)| run.is_backup_of(job_id));
    let (id, profile) = live.or_else(|| {
        let catalog = state.catalog.lock().ok()?;
        let (id, summary) = catalog.last_backup_run(job_id, old_name).ok()??;
        Some((id, serde_json::from_str(&summary).ok()?))
    })?;
    let row = run_row(&id, &profile, chrome, clock, locale);
    Some(LastRunView {
        url: row.url,
        kind: row.kind,
        state: row.state,
        state_class: row.state_class,
        started: row.started,
        ended: row.ended,
    })
}

/// All steps of one kind for one database.
struct StepSum<'a> {
    database: Option<&'a str>,
    phase: &'a str,
    error: Option<&'a str>,
    /// First start and last end; `None` while a step of this kind runs.
    start_ms: u64,
    end_ms: Option<u64>,
    duration_ms: u64,
    bytes: Option<u64>,
    load: LoadTotals,
}

/// Adds up repeated steps, in the order in which they first ran.
fn sum_steps(steps: &[RunStep], now_ms: u64) -> Vec<StepSum<'_>> {
    let mut sums: Vec<StepSum<'_>> = Vec::new();
    for step in steps {
        let database = step.database.as_deref();
        let index = sums
            .iter()
            .position(|sum| sum.phase == step.phase && sum.database == database)
            .unwrap_or_else(|| {
                sums.push(StepSum {
                    database,
                    phase: &step.phase,
                    error: None,
                    start_ms: step.start_ms,
                    end_ms: step.end_ms,
                    duration_ms: 0,
                    bytes: None,
                    load: LoadTotals::default(),
                });
                sums.len() - 1
            });
        let sum = &mut sums[index];
        sum.duration_ms += step.duration_ms(now_ms);
        sum.start_ms = sum.start_ms.min(step.start_ms);
        sum.end_ms = sum.end_ms.zip(step.end_ms).map(|(a, b)| a.max(b));
        sum.error = sum.error.or(step.error.as_deref());
        if let Some(bytes) = step.bytes {
            sum.bytes = Some(sum.bytes.unwrap_or(0) + bytes);
        }
        sum.load.merge(&step.load);
    }
    sums.retain(|sum| {
        sum.duration_ms >= MIN_SHOWN_STEP_MS || sum.bytes.is_some() || sum.error.is_some()
    });
    sums
}

fn step_row(
    sum: &StepSum<'_>,
    profile: &RunProfile,
    clock: &DisplayClock,
    locale: Locale,
) -> StepRowView {
    let time = |ms: u64| clock.format(time_in_run(profile, ms), "%Y-%m-%d %H:%M:%S");
    let load = &sum.load;
    let measured = |text: String| {
        if load.measured_ms > 0 {
            text
        } else {
            "–".to_string()
        }
    };
    let rate = |bytes: u64| speed_label(bytes, load.measured_ms, locale);
    StepRowView {
        database: sum.database.unwrap_or_default().to_string(),
        label: phase_label(sum.phase, profile.encrypted, locale),
        error: sum.error.unwrap_or_default().to_string(),
        started: time(sum.start_ms),
        ended: match sum.end_ms {
            Some(ms) => time(ms),
            None if profile.state == "running" => "–".to_string(),
            // The run ended in the middle of this step.
            None => time(profile.duration_ms),
        },
        duration: duration_label(sum.duration_ms, locale),
        share: percent_of(sum.duration_ms, profile.duration_ms)
            .map_or_else(String::new, |share| format!("{share:.0} %")),
        bytes: sum
            .bytes
            .map_or_else(|| "–".to_string(), |bytes| size_label(bytes, locale)),
        speed: sum.bytes.map_or_else(
            || "–".to_string(),
            |bytes| speed_label(bytes, sum.duration_ms, locale),
        ),
        cpu: load.cpu_average().map_or_else(
            || "–".to_string(),
            |average| format!("{average:.0} % / {:.0} %", load.cpu_max),
        ),
        mem: measured(size_label(load.mem_max, locale)),
        disk: measured(format!(
            "{} / {}",
            rate(load.disk_read_bytes),
            rate(load.disk_write_bytes)
        )),
        net: measured(format!(
            "{} / {}",
            rate(load.net_in_bytes),
            rate(load.net_out_bytes)
        )),
    }
}

fn findings(profile: &RunProfile, sums: &[StepSum<'_>], locale: Locale) -> Vec<String> {
    let mut found = Vec::new();
    let mut by_phase: Vec<(&str, u64, LoadTotals)> = Vec::new();
    // The second copy runs beside the upload and does not make the run longer by its own time.
    for sum in sums.iter().filter(|sum| sum.phase != "local_copy") {
        match by_phase.iter_mut().find(|(phase, ..)| *phase == sum.phase) {
            Some((_, ms, load)) => {
                *ms += sum.duration_ms;
                load.merge(&sum.load);
            }
            None => by_phase.push((sum.phase, sum.duration_ms, sum.load)),
        }
    }
    if let Some((phase, ms, load)) = by_phase.iter().max_by_key(|(_, ms, _)| *ms)
        && let Some(share) = percent_of(*ms, profile.duration_ms)
    {
        let step = phase_label(phase, profile.encrypted, locale);
        let time = duration_label(*ms, locale);
        found.push(say!(
            locale,
            "Am längsten dauerte „{step}“: {time}, das sind {share:.0} % der Zeit.",
            "“{step}” took longest: {time}, that is {share:.0} % of the time.",
        ));
        if load.cpu_average().is_some_and(|cpu| cpu >= 85.0) {
            found.push(say!(
                locale,
                "Der Prozessor war dabei fast voll ausgelastet und bremst diesen Schritt vermutlich.",
                "The processor was almost fully busy during it and probably limits this step.",
            ));
        }
    }
    if let Some((_, ms, _)) = by_phase
        .iter()
        .find(|(phase, ..)| *phase == PHASE_RESTORE_FILES)
        && *ms >= 60_000
        && percent_of(*ms, profile.duration_ms).is_some_and(|share| share >= 15.0)
    {
        let time = duration_label(*ms, locale);
        found.push(say!(
            locale,
            "SQL Server brauchte {time}, um die leeren Datenbankdateien anzulegen. Unter Windows geht das bei den Datendateien fast sofort, wenn das Dienstkonto von SQL Server das Recht „Durchführen von Volumewartungsaufgaben“ hat. Die Protokolldatei wird immer vollständig beschrieben.",
            "SQL Server needed {time} to create the empty database files. On Windows this is almost immediate for the data files if the service account of SQL Server has the right “Perform volume maintenance tasks”. The log file is always written completely.",
        ));
    }
    if percent_of(profile.load.mem_max, profile.memory_total).is_some_and(|mem| mem >= 95.0) {
        found.push(say!(
            locale,
            "Der Arbeitsspeicher war zeitweise fast voll. SQL Server belegt ohne eingestellte Obergrenze oft fast alles; das ist normal, lässt anderen Programmen aber wenig Platz.",
            "Memory was almost full at times. Without a limit, SQL Server often takes nearly all of it. That is normal, but leaves little room for other programs.",
        ));
    }
    found
}

fn chart_json(profile: &RunProfile, locale: Locale) -> String {
    let steps: Vec<_> = profile
        .steps
        .iter()
        .filter(|step| {
            step.bytes.is_some() || step.duration_ms(profile.duration_ms) >= MIN_SHOWN_STEP_MS
        })
        .map(|step| {
            serde_json::json!({
                "label": phase_label(&step.phase, profile.encrypted, locale),
                "database": step.database,
                "start": step.start_ms,
                "end": step.end_ms.unwrap_or(profile.duration_ms),
            })
        })
        .collect();
    serde_json::json!({
        "started": profile.started_at_utc,
        "duration": profile.duration_ms,
        "memoryTotal": profile.memory_total,
        "steps": steps,
        "samples": profile.samples,
    })
    .to_string()
}

/// Active runs and the latest finished ones for the history page.
pub(super) fn load_run_rows(
    state: &AppState,
    backups: bool,
    include_logs: bool,
) -> Vec<(String, RunProfile)> {
    let mut runs = state.coordinator.live_run_profiles();
    runs.retain(|(_, run)| {
        run.is_backup() == backups && (include_logs || run.action != ScheduledAction::Log)
    });
    let finished = state
        .catalog
        .lock()
        .ok()
        .and_then(|cat| {
            cat.list_run_profiles(backups, include_logs, MAX_LISTED_RUNS)
                .ok()
        })
        .unwrap_or_default();
    for (id, summary) in finished {
        // A run that is just being stored is in both lists.
        if runs.iter().all(|(live_id, _)| *live_id != id)
            && let Ok(profile) = serde_json::from_str(&summary)
        {
            runs.push((id, profile));
        }
    }
    runs
}

pub(super) fn run_rows(
    runs: &[(String, RunProfile)],
    chrome: &UiChrome,
    clock: &DisplayClock,
    locale: Locale,
) -> Vec<RunRowView> {
    runs.iter()
        .map(|(id, profile)| run_row(id, profile, chrome, clock, locale))
        .collect()
}

fn load_stored_run(catalog: &Mutex<CatalogStore>, id: &str) -> Option<RunProfile> {
    let (summary, samples) = catalog.lock().ok()?.run_profile(id).ok()??;
    let mut profile: RunProfile = serde_json::from_str(&summary).ok()?;
    profile.samples = serde_json::from_str::<Vec<LoadSample>>(&samples).unwrap_or_default();
    Some(profile)
}

pub(super) async fn run_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(params): Query<UiParams>,
) -> Response {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(&cfg, locale, theme);
    let clock = cfg.display_clock(locale);

    let st_bg = Arc::clone(&state);
    let id_bg = id.clone();
    let (profile, is_live) =
        tokio::task::spawn_blocking(move || match st_bg.coordinator.live_run_profile(&id_bg) {
            Some(profile) => (Some(profile), true),
            None => (load_stored_run(&st_bg.catalog, &id_bg), false),
        })
        .await
        .unwrap_or((None, false));

    let status = if profile.is_some() {
        StatusCode::OK
    } else {
        StatusCode::NOT_FOUND
    };
    let sums = profile
        .as_ref()
        .map(|p| sum_steps(&p.steps, p.duration_ms))
        .unwrap_or_default();
    let databases: HashSet<_> = sums.iter().filter_map(|sum| sum.database).collect();
    let page = render_template(RunTemplate {
        is_de: locale == Locale::De,
        run: profile
            .as_ref()
            .map(|p| run_row(&id, p, &chrome, &clock, locale)),
        now: profile
            .as_ref()
            .filter(|_| is_live)
            .and_then(|p| now_view(p, locale)),
        findings: profile
            .as_ref()
            .filter(|_| !is_live)
            .map(|p| findings(p, &sums, locale))
            .unwrap_or_default(),
        has_several_databases: databases.len() > 1,
        steps: profile
            .as_ref()
            .map(|p| {
                sums.iter()
                    .map(|sum| step_row(sum, p, &clock, locale))
                    .collect()
            })
            .unwrap_or_default(),
        chart: profile
            .as_ref()
            .map(|p| chart_json(p, locale))
            .unwrap_or_default(),
        is_live,
        current_path: format!("/history/run/{}", percent_encode_query_value(&id)),
        operation_id: id,
        page_title: say!(locale, "Ablauf und Serverlast", "Steps and Server Load"),
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        time_zone: chrome.time_zone,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_standby: chrome.nav_standby,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
    });
    (status, page).into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod unit_tests {
    use super::*;
    use crate::run_profile::StepProgress;

    fn step(phase: &str, database: &str, start_ms: u64, end_ms: u64) -> RunStep {
        RunStep {
            phase: phase.to_string(),
            database: Some(database.to_string()),
            start_ms,
            end_ms: Some(end_ms),
            bytes: None,
            error: None,
            load: LoadTotals::default(),
        }
    }

    fn profile(steps: Vec<RunStep>) -> RunProfile {
        RunProfile {
            action: ScheduledAction::FullRegular,
            kind: None,
            job_id: None,
            job_name: Some("Nightly".to_string()),
            started_at_utc: Utc::now(),
            duration_ms: 100_000,
            state: "completed".to_string(),
            encrypted: true,
            memory_total: 100,
            load: LoadTotals::default(),
            steps,
            samples: Vec::new(),
            progress: StepProgress::default(),
        }
    }

    #[test]
    fn repeated_steps_run_from_the_first_start_to_the_last_end() {
        let clock = DisplayClock::for_zone("Europe/Berlin", Locale::De);
        let mut run = profile(vec![
            step("restore_log", "shop", 1_000, 2_000),
            step("checkdb", "shop", 2_000, 3_000),
            step("restore_log", "shop", 5_000, 9_000),
        ]);
        run.started_at_utc = "2026-12-22T23:00:00Z".parse().unwrap();
        let row = |run: &RunProfile| {
            let sums = sum_steps(&run.steps, run.duration_ms);
            let row = step_row(&sums[0], run, &clock, Locale::De);
            (row.started, row.ended)
        };
        let started = "2026-12-23 00:00:01".to_string();
        assert_eq!(row(&run), (started.clone(), "2026-12-23 00:00:09".into()));

        // A run that failed in the middle of a step ended together with it.
        run.steps[2].end_ms = None;
        assert_eq!(row(&run), (started.clone(), "2026-12-23 00:01:40".into()));
        assert_eq!(ended_label(&run, &clock), "2026-12-23 00:01");
        run.state = "running".to_string();
        assert_eq!(row(&run), (started, "–".into()));
        assert_eq!(ended_label(&run, &clock), "–");
    }

    #[test]
    fn upload_and_second_copy_show_their_own_result() {
        let done = |phase: &str, start, end| RunStep {
            bytes: Some(200_000_000),
            ..step(phase, "shop", start, end)
        };
        let failed = |phase: &str, error: &str| RunStep {
            error: Some(error.to_string()),
            ..step(phase, "shop", 0, 20)
        };
        let view = |steps: Vec<RunStep>, phases| {
            let v = delivery(&profile(steps), phases, Locale::De);
            (v.duration, v.state, v.detail)
        };
        let copy: &[&str] = &[PHASE_LOCAL_COPY];
        let expect = |a: &str, b: &str, c: &str| (a.to_string(), b.to_string(), c.to_string());

        let steps = vec![
            done("uploading", 0, 2_000),
            done("verifying_remote", 2_000, 3_000),
            failed("local_copy", "Ordner voll"),
        ];
        let (duration, state, detail) = view(steps.clone(), UPLOAD_PHASES);
        assert_eq!((duration.as_str(), state.as_str()), ("3,0 s", "OK"));
        assert!(detail.ends_with("100,0 MB/s"), "{detail}");
        assert_eq!(
            view(steps, copy),
            expect("< 0,1 s", "Fehlgeschlagen", "shop: Ordner voll")
        );

        // An archive and its repair data are one backup; the amount is noted at the end.
        let two_files = vec![
            step("uploading", "shop", 0, 1_000),
            step("verifying_remote", "shop", 1_000, 1_500),
            done("uploading", 1_500, 2_500),
            done("verifying_remote", 2_500, 3_000),
        ];
        let (_, state, detail) = view(two_files, UPLOAD_PHASES);
        assert_eq!(state, "OK");
        assert!(detail.ends_with("100,0 MB/s"), "{detail}");
        let half = vec![
            done("uploading", 0, 1_000),
            step("uploading", "erp", 1_000, 2_000),
        ];
        assert_eq!(view(half, UPLOAD_PHASES).1, "");

        // One failed database is enough, and an older run says nothing about the result.
        let mixed = vec![done("local_copy", 0, 500), failed("local_copy", "weg")];
        assert_eq!(view(mixed, copy).1, "Fehlgeschlagen");
        assert_eq!(view(Vec::new(), copy), expect("–", "", ""));
        let old = vec![step("uploading", "shop", 0, 2_000)];
        assert_eq!(view(old, UPLOAD_PHASES), expect("2,0 s", "", ""));

        let mut running = profile(vec![step("uploading", "shop", 0, 2_000)]);
        running.state = "running".to_string();
        running.steps[0].end_ms = None;
        assert_eq!(
            delivery(&running, UPLOAD_PHASES, Locale::En).state,
            "Running"
        );
    }

    #[test]
    fn ages_are_rounded_down() {
        let now = Utc::now();
        for (minutes, de, en) in [
            (-3, "gerade eben", "just now"),
            (0, "gerade eben", "just now"),
            (59, "vor 59 Min.", "59 min ago"),
            (60, "vor 1 Std.", "1 h ago"),
            (47 * 60 + 59, "vor 47 Std.", "47 h ago"),
            (48 * 60, "vor 2 Tagen", "2 days ago"),
        ] {
            let at = now - chrono::Duration::minutes(minutes);
            assert_eq!(age_label(at, now, Locale::De), de);
            assert_eq!(age_label(at, now, Locale::En), en);
        }
    }

    #[test]
    fn durations_and_speeds_are_readable() {
        assert_eq!(duration_label(3_240, Locale::De), "3,2 s");
        assert_eq!(duration_label(59_999, Locale::En), "60.0 s");
        assert_eq!(duration_label(60_000, Locale::En), "1 min 00 s");
        assert_eq!(duration_label(3_900_000, Locale::De), "1 h 05 min");
        assert_eq!(speed_label(250_000_000, 2_000, Locale::De), "125,0 MB/s");
        assert_eq!(speed_label(1, 0, Locale::De), "–");
    }

    #[test]
    fn repeated_steps_are_added_up_per_database() {
        let mut upload = step("uploading", "a", 1_000, 2_000);
        upload.bytes = Some(10);
        let mut second_file = step("uploading", "a", 3_000, 3_500);
        second_file.bytes = Some(5);
        let mut quick = step("compressing", "a", 0, 1);
        quick.bytes = Some(7);
        let steps = [
            step("preflight", "a", 0, 50),
            quick,
            upload,
            step("verifying_remote", "a", 2_000, 3_000),
            second_file,
            step("uploading", "b", 4_000, 5_000),
        ];
        let sums: Vec<_> = sum_steps(&steps, 5_000)
            .into_iter()
            .map(|s| (s.phase, s.database, s.duration_ms, s.bytes))
            .collect();
        assert_eq!(
            sums,
            [
                ("compressing", Some("a"), 1, Some(7)),
                ("uploading", Some("a"), 1_500, Some(15)),
                ("verifying_remote", Some("a"), 1_000, None),
                ("uploading", Some("b"), 1_000, None),
            ]
        );
    }

    #[test]
    fn a_running_restore_shows_its_step_and_the_time_left() {
        let mut current = step(PHASE_RESTORE_FULL, "shop", 40_000, 0);
        current.end_ms = None;
        let mut run = profile(vec![step("downloading", "shop", 0, 40_000), current]);
        run.action = ScheduledAction::RestoreTest;
        run.kind = Some(RunKind::Restore);
        run.job_name = Some("Disaster Restore (shop)".to_string());
        run.progress = StepProgress {
            percent: Some(42.6),
            remaining_secs: Some(1_490),
        };
        assert_eq!(run_name(&run, Locale::De), "shop");
        assert_eq!(kind_label(&run, Locale::De), "Wiederherstellung");
        let now = now_view(&run, Locale::De).unwrap();
        assert_eq!(now.step, "Vollsicherung einspielen");
        assert_eq!(now.progress, "42 % · noch etwa 25 min · seit 1 min 00 s");
        assert_eq!(now.percent.as_deref(), Some("42.6"));

        run.steps[1].phase = PHASE_RESTORE_FILES.to_string();
        run.progress = StepProgress::default();
        let now = now_view(&run, Locale::En).unwrap();
        assert!(
            now.progress.contains("reserves the space first"),
            "{}",
            now.progress
        );
        assert!(now.percent.is_none());
        run.steps[1].end_ms = Some(100_000);
        let sums = sum_steps(&run.steps, run.duration_ms);
        let found = findings(&run, &sums, Locale::De);
        assert!(found[1].contains("leeren Datenbankdateien"), "{found:?}");
    }

    #[test]
    fn names_say_which_mirror_and_follow_the_language_of_the_page() {
        let mut run = profile(vec![step(PHASE_UPLOAD_BENCHMARK, "", 0, 1_000)]);
        let mut name = |kind, job_name: Option<&str>, locale| {
            run.kind = Some(kind);
            run.job_name = job_name.map(str::to_string);
            run_name(&run, locale)
        };
        for (job_name, expected) in [
            ("Hotspare Failover Promote: erp", "erp"),
            ("Catch up and take over: erp", "erp"),
        ] {
            assert_eq!(
                name(RunKind::Failover, Some(job_name), Locale::En),
                expected
            );
        }
        // The first release candidates stored the name in the language of the page.
        for stored in [None, Some("Upload-Test")] {
            assert_eq!(
                name(RunKind::Benchmark, stored, Locale::En),
                "Measure the upload"
            );
            assert_eq!(
                name(RunKind::Benchmark, stored, Locale::De),
                "Upload messen"
            );
        }
        assert_eq!(
            name(RunKind::Backup, Some("Guided Cutover"), Locale::De),
            "Vom Testbetrieb zum Produktivbetrieb"
        );
    }

    #[test]
    fn rough_times_have_no_seconds() {
        assert_eq!(rough_duration(5, Locale::De), "1 Minute");
        assert_eq!(rough_duration(61, Locale::En), "2 min");
        assert_eq!(rough_duration(7_260, Locale::En), "2 h 01 min");
    }

    #[test]
    fn findings_name_the_longest_step_and_a_busy_server() {
        let mut pack = step("compressing", "a", 0, 60_000);
        pack.load = LoadTotals {
            measured_ms: 60_000,
            cpu_ms: 90.0 * 60_000.0,
            cpu_max: 100.0,
            ..LoadTotals::default()
        };
        let mut run = profile(vec![pack, step("local_copy", "a", 0, 90_000)]);
        run.load.mem_max = 95;
        let sums = sum_steps(&run.steps, run.duration_ms);
        let found = findings(&run, &sums, Locale::De);
        assert_eq!(found.len(), 3, "{found:?}");
        assert!(found[0].contains("„Packen und verschlüsseln“: 1 min 00 s, das sind 60 %"));
        assert!(found[1].contains("Prozessor"));
        assert!(found[2].contains("Arbeitsspeicher"));

        let run = profile(vec![step("uploading", "a", 0, 60_000)]);
        let sums = sum_steps(&run.steps, run.duration_ms);
        assert_eq!(findings(&run, &sums, Locale::En).len(), 1);
    }
}
