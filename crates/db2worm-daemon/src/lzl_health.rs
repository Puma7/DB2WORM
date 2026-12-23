//! Keeps an eye on whether `.lzl` archives can really be unpacked again.
//!
//! Every pack, unpack and repair of the service ends up in `lzl_health.json`. Once a day, and after
//! every change of the LZLab program, the service also packs, damages, repairs and unpacks fresh
//! data with the settings of the jobs, and unpacks archives that older LZLab versions wrote. A
//! failed check and every damaged archive raise an alert and show on the overview.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};
use db2worm_archiver::lzlab_reference::{
    REFERENCE_ARCHIVES, REFERENCE_PASSWORD, REFERENCE_SHA256, daily_backup, reference_backup,
};
use db2worm_archiver::{
    ArchiveProgressHooks, LzLabArchiver, LzLabError, LzLabEvent, LzLabObserver, LzLabStep,
};
use db2worm_core::{
    AuditEvent, LZLAB_DEFAULT_PARITY_K, LZLAB_DEFAULT_ZSTD_LEVEL, LzLabCodec, LzLabProfile,
    OperationId, SecretString, atomic_replace_file, sha256_file,
};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, ProblemKey,
    plan_scoped_alert_transition,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::{
    DaemonConfig, LZLAB_MISSING, LZLAB_SELFTEST_CACHE_FILE, ensure_lzlab_self_tested,
    resolve_lzlab_archiver,
};
use crate::executor::hydrated_notify_config;
use crate::jobs::ArchiveFormat;
use crate::web::AppState;

pub const LZL_HEALTH_FILE: &str = "lzl_health.json";
/// Alert scope of the daily check.
pub const CHECK_SCOPE: &str = "lzlab.check";

const CHECK_EVERY_HOURS: i64 = 24;
const RETRY_AFTER_MINUTES: i64 = 60;
const REPORT_RETRY_MINUTES: i64 = 10;
const WORK_DIR_PREFIX: &str = "lzl_check_";
/// Without a finished check for this long the overview says so.
const CHECK_OVERDUE_DAYS: i64 = 3;
/// A damaged archive stays on the overview for this long after it was last seen.
const DAMAGE_SHOWN_DAYS: i64 = 14;
const MAX_DAMAGES: usize = 50;

/// Lanes run at the same time and share the file. A `run-once` in another process can still
/// overwrite an entry; that only costs one count.
static FILE_LOCK: Mutex<()> = Mutex::new(());

/// How often something went well, and when last.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub count: u64,
    pub last_utc: Option<DateTime<Utc>>,
}

impl Tally {
    fn add(&mut self, now: DateTime<Utc>) {
        self.count = self.count.saturating_add(1);
        self.last_utc = Some(now);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DamageKind {
    /// The new archive did not pass its check and was thrown away.
    BadPack,
    /// Damaged in the storage or on the way, and restored from its repair data.
    Repaired,
    /// Damaged beyond repair.
    Lost,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Damage {
    pub file_name: String,
    pub kind: DamageKind,
    pub seen_at_utc: DateTime<Utc>,
    pub detail: String,
    /// Whether the operator was told.
    pub is_reported: bool,
    /// Whether the history has it. It is written there even if no notification gets through.
    #[serde(default)]
    pub is_logged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Passed,
    Failed,
    /// Something else was in the way, such as a full disk.
    NotRun,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LzlCheck {
    pub at_utc: DateTime<Utc>,
    pub outcome: CheckOutcome,
    /// SHA-256 of the program. Another program is checked at once.
    pub program_sha256: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LzlHealth {
    /// New archives that were checked completely right after packing.
    pub packed: Tally,
    /// Archives that were unpacked completely, byte for byte equal to the backup.
    pub unpacked: Tally,
    pub damages: Vec<Damage>,
    pub last_check: Option<LzlCheck>,
    pub last_passed_utc: Option<DateTime<Utc>>,
    /// When the first check was due, so that a check that never runs is noticed.
    pub watched_since_utc: Option<DateTime<Utc>>,
}

impl LzlHealth {
    /// An absent or unreadable file only means that nothing is known yet.
    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        std::fs::read_to_string(data_dir.join(LZL_HEALTH_FILE))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(data_dir)?;
        let tmp = data_dir.join(format!(".{LZL_HEALTH_FILE}.{}.tmp", OperationId::new()));
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)?;
        atomic_replace_file(&tmp, &data_dir.join(LZL_HEALTH_FILE)).map_err(std::io::Error::other)
    }

    /// Damaged archives that are still worth showing, newest first.
    #[must_use]
    pub fn recent_damages(&self, now: DateTime<Utc>) -> Vec<&Damage> {
        let mut recent: Vec<&Damage> = self
            .damages
            .iter()
            .filter(|d| now - d.seen_at_utc < Duration::days(DAMAGE_SHOWN_DAYS))
            .collect();
        recent.sort_by_key(|d| std::cmp::Reverse(d.seen_at_utc));
        recent
    }

    #[must_use]
    pub fn has_failed_check(&self) -> bool {
        self.last_check
            .as_ref()
            .is_some_and(|c| c.outcome == CheckOutcome::Failed)
    }

    /// Whether the daily check should have finished long ago.
    #[must_use]
    pub fn is_check_overdue(&self, now: DateTime<Utc>) -> bool {
        self.last_passed_utc
            .max(self.watched_since_utc)
            .is_some_and(|at| now - at > Duration::days(CHECK_OVERDUE_DAYS))
    }

    /// Whether this server has to do with `.lzl` archives at all.
    #[must_use]
    pub fn is_shown(&self, cfg: &DaemonConfig) -> bool {
        self.packed.count > 0
            || self.unpacked.count > 0
            || cfg
                .jobs
                .iter()
                .any(|j| j.enabled && j.compression.format == ArchiveFormat::LzLab)
            || cfg
                .file_jobs
                .iter()
                .any(|j| j.enabled && j.format == ArchiveFormat::LzLab)
    }

    fn record(&mut self, event: LzLabEvent, now: DateTime<Utc>) {
        let (kind, detail) = match (event.step, event.outcome) {
            (LzLabStep::Pack, Ok(())) => return self.packed.add(now),
            (LzLabStep::Unpack, Ok(())) => {
                self.unpacked.add(now);
                // A second try went well, for example after a bad download.
                self.damages
                    .retain(|d| d.file_name != event.file_name || d.kind != DamageKind::Lost);
                return;
            }
            (LzLabStep::Repair, Ok(())) => (DamageKind::Repaired, String::new()),
            (LzLabStep::Pack, Err(detail)) => (DamageKind::BadPack, detail),
            (LzLabStep::Unpack | LzLabStep::Repair, Err(detail)) => (DamageKind::Lost, detail),
        };
        let (was_reported, was_logged) = self
            .damages
            .iter()
            .find(|d| d.file_name == event.file_name && d.kind == kind)
            .map_or((false, false), |d| (d.is_reported, d.is_logged));
        self.damages.retain(|d| d.file_name != event.file_name);
        self.damages.push(Damage {
            file_name: event.file_name,
            kind,
            seen_at_utc: now,
            detail,
            // The failed backup job reports itself.
            is_reported: was_reported || kind == DamageKind::BadPack,
            is_logged: was_logged || kind == DamageKind::BadPack,
        });
        let surplus = self.damages.len().saturating_sub(MAX_DAMAGES);
        self.damages.drain(..surplus);
    }
}

/// Changes the stored state. A failed write is logged and never stops a backup.
fn update(data_dir: &Path, change: impl FnOnce(&mut LzlHealth)) {
    let _guard = FILE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let before = LzlHealth::load(data_dir);
    let mut health = before.clone();
    change(&mut health);
    if health != before
        && let Err(err) = health.save(data_dir)
    {
        warn!(error = %err, "Could not save {LZL_HEALTH_FILE}");
    }
}

/// Records what the archiver reports in `<data_dir>/lzl_health.json`.
#[must_use]
pub fn recorder(data_dir: &Path) -> LzLabObserver {
    let data_dir = data_dir.to_path_buf();
    LzLabObserver::new(move |event| update(&data_dir, |h| h.record(event, Utc::now())))
}

/// Whether the daily check runs here: a job uses LZLab, or this server unpacks backups of another.
#[must_use]
pub fn is_checked(cfg: &DaemonConfig) -> bool {
    cfg.uses_lzlab() || !cfg.restore_tasks.is_empty()
}

/// Settings of one check run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Variant {
    profile: LzLabProfile,
    codec: LzLabCodec,
    level: u8,
    parity_k: u8,
    is_encrypted: bool,
}

const DEFAULT_VARIANT: Variant = Variant {
    profile: LzLabProfile::Compact,
    codec: LzLabCodec::Zstd,
    level: LZLAB_DEFAULT_ZSTD_LEVEL,
    parity_k: LZLAB_DEFAULT_PARITY_K,
    is_encrypted: false,
};

/// Every combination that an enabled job packs with, or the default when there is none.
fn variants(cfg: &DaemonConfig) -> Vec<Variant> {
    let mut found: Vec<Variant> = Vec::new();
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        let options = &job.compression;
        let variant = Variant {
            profile: options.lzlab_profile,
            codec: options.lzlab_codec,
            level: options.lzlab_zstd_level,
            parity_k: options.recovery_parity_k.unwrap_or(LZLAB_DEFAULT_PARITY_K),
            is_encrypted: options.encrypt,
        };
        if options.format == ArchiveFormat::LzLab && !found.contains(&variant) {
            found.push(variant);
        }
    }
    for job in cfg.file_jobs.iter().filter(|j| j.enabled) {
        // File backups always use the default settings.
        let variant = Variant {
            is_encrypted: job.encrypt,
            ..DEFAULT_VARIANT
        };
        if job.format == ArchiveFormat::LzLab && !found.contains(&variant) {
            found.push(variant);
        }
    }
    if found.is_empty() {
        found.push(DEFAULT_VARIANT);
    }
    found
}

#[derive(Debug, PartialEq, Eq)]
enum CheckError {
    Failed(String),
    NotRun(String),
}

impl CheckError {
    fn new(what: &str, err: &LzLabError) -> Self {
        let text = format!("{what}: {err}");
        let is_program_fault = err.is_damage()
            || matches!(
                err,
                LzLabError::DecryptionFailed
                    | LzLabError::BinaryHashMismatch { .. }
                    | LzLabError::ContractMismatch(_)
                    | LzLabError::CapabilitiesParse(_)
            );
        if is_program_fault {
            Self::Failed(text)
        } else {
            Self::NotRun(text)
        }
    }
}

impl From<std::io::Error> for CheckError {
    fn from(err: std::io::Error) -> Self {
        Self::NotRun(err.to_string())
    }
}

/// Unpacks the archives of older versions, then packs, damages, repairs and unpacks new data.
/// Returns a summary.
async fn check_program(
    lzlab: &LzLabArchiver,
    variants: &[Variant],
    seed: u64,
    data_dir: &Path,
) -> Result<String, CheckError> {
    // The receipt of an earlier self-test would hide a program that works no longer.
    let _ = std::fs::remove_file(data_dir.join(LZLAB_SELFTEST_CACHE_FILE));
    let program = ensure_lzlab_self_tested(data_dir, lzlab)
        .await
        .map_err(|err| CheckError::Failed(format!("self-test: {err}")))?
        .capabilities;

    remove_leftovers(data_dir);
    let dir = tempfile::Builder::new()
        .prefix(WORK_DIR_PREFIX)
        .tempdir_in(data_dir)?;
    let path = |name: &str| dir.path().join(name);
    let hooks = ArchiveProgressHooks::default();
    let password = SecretString::new(REFERENCE_PASSWORD);
    let out = path("unpacked.bak");

    // Programs before 0.9.0 were never bundled and do not know all methods.
    let references: &[_] = if program.reports_pack_receipt() {
        REFERENCE_ARCHIVES
    } else {
        &[]
    };
    let reference_bytes = reference_backup().len() as u64;
    for reference in references {
        let archive = path("reference.lzl");
        std::fs::write(&archive, reference.bytes)?;
        let what = format!(
            "archive of LZLab {} ({})",
            reference.version, reference.name
        );
        lzlab
            .unpack_verified_for_variant(
                &archive,
                &out,
                reference_bytes,
                REFERENCE_SHA256,
                None,
                reference.is_encrypted.then_some(&password),
                &hooks,
            )
            .await
            .map_err(|err| CheckError::new(&what, &err))?;
    }

    let source = path("source.bak");
    std::fs::write(&source, daily_backup(seed))?;
    let (sha256, size) = sha256_file(&source).map_err(|e| CheckError::NotRun(e.to_string()))?;
    for variant in variants {
        let label = format!(
            "{} {}{}",
            variant.profile.as_str(),
            variant.codec.cli_token(variant.level),
            if variant.is_encrypted {
                " encrypted"
            } else {
                ""
            }
        );
        let step = |name: &str, err: &LzLabError| {
            CheckError::new(&format!("{name} ({label}, data {seed})"), err)
        };
        let password = variant.is_encrypted.then_some(&password);
        let [archive, parity, fixed] = ["new.lzl", "new.lzr", "fixed.lzl"].map(path);
        let packed = lzlab
            .pack_verified_with_codec(
                &source,
                &archive,
                &parity,
                variant.profile,
                variant.codec,
                variant.level,
                variant.parity_k,
                password,
                &hooks,
            )
            .await
            .map_err(|err| step("packing", &err))?;
        let unpack = |archive: PathBuf| {
            let (lzlab, out, sha256, hooks) = (&lzlab, &out, &sha256, &hooks);
            async move {
                lzlab
                    .unpack_verified_for_variant(&archive, out, size, sha256, None, password, hooks)
                    .await
            }
        };
        unpack(archive.clone())
            .await
            .map_err(|err| step("unpacking", &err))?;

        flip_middle_byte(&archive)?;
        if unpack(archive.clone()).await.is_ok() {
            return Err(CheckError::Failed(format!(
                "a damaged archive was unpacked without an error ({label}, data {seed})"
            )));
        }
        lzlab
            .repair_archive(&archive, &parity, &fixed, &packed.archive_sha256, &hooks)
            .await
            .map_err(|err| step("repairing", &err))?;
        unpack(fixed.clone())
            .await
            .map_err(|err| step("unpacking the repaired archive", &err))?;
        for file in [&archive, &parity, &fixed] {
            std::fs::remove_file(file)?;
        }
    }
    Ok(format!(
        "LZLab {}: {} setting(s) packed, damaged, repaired and unpacked; {} archives of shipped versions unpacked",
        program.version,
        variants.len(),
        references.len()
    ))
}

/// Removes the working folders of checks that a stopped service left behind.
fn remove_leftovers(data_dir: &Path) {
    for entry in std::fs::read_dir(data_dir).into_iter().flatten().flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(WORK_DIR_PREFIX)
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

fn flip_middle_byte(path: &Path) -> std::io::Result<()> {
    let mut bytes = std::fs::read(path)?;
    let middle = bytes.len() / 2;
    if let Some(byte) = bytes.get_mut(middle) {
        *byte ^= 0x01;
    }
    std::fs::write(path, bytes)
}

/// Checks the program that jobs and restores would use, and records the result.
pub(crate) async fn run_check(cfg: &DaemonConfig, now: DateTime<Utc>) -> LzlCheck {
    let data_dir = &cfg.data_dir;
    let mut program_sha256 = String::new();
    let result = match resolve_lzlab_archiver(cfg, None, true) {
        Ok(Some(found)) => {
            // Without the recorder: check archives are not backups.
            match LzLabArchiver::new(found.config().clone()) {
                Ok(lzlab) => {
                    program_sha256 = file_sha256(&lzlab.config().binary_path).await;
                    let seed = u64::try_from(now.timestamp()).unwrap_or_default();
                    check_program(&lzlab, &variants(cfg), seed, data_dir).await
                }
                Err(err) => Err(CheckError::new("program", &err)),
            }
        }
        Ok(None) if cfg.uses_lzlab() => Err(CheckError::Failed(LZLAB_MISSING.to_string())),
        Ok(None) => Err(CheckError::NotRun(LZLAB_MISSING.to_string())),
        Err(err) => Err(CheckError::Failed(err)),
    };
    let (outcome, detail) = match result {
        Ok(summary) => (CheckOutcome::Passed, summary),
        Err(CheckError::Failed(detail)) => (CheckOutcome::Failed, detail),
        Err(CheckError::NotRun(detail)) => (CheckOutcome::NotRun, detail),
    };
    let check = LzlCheck {
        at_utc: now,
        outcome,
        program_sha256,
        detail,
    };
    let stored = check.clone();
    update(data_dir, |health| {
        if outcome == CheckOutcome::Passed {
            health.last_passed_utc = Some(now);
        }
        // An interrupted check does not settle a failed one.
        if outcome != CheckOutcome::NotRun || !health.has_failed_check() {
            health.last_check = Some(stored);
        }
    });
    check
}

async fn file_sha256(path: &Path) -> String {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || sha256_file(&path).map(|(sha, _)| sha).unwrap_or_default())
        .await
        .unwrap_or_default()
}

fn is_check_due(health: &LzlHealth, now: DateTime<Utc>) -> bool {
    health.last_check.as_ref().is_none_or(|check| {
        let wait = if check.outcome == CheckOutcome::Passed {
            Duration::hours(CHECK_EVERY_HOURS)
        } else {
            Duration::minutes(RETRY_AFTER_MINUTES)
        };
        (now - check.at_utc).abs() >= wait
    })
}

/// Runs the daily check and reports damaged archives until the service stops.
pub(crate) async fn watch(state: Arc<AppState>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    let mut progress = Progress::default();
    loop {
        tokio::select! {
            () = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
            _ = shutdown.changed() => return,
        }
        let cfg = state.config_snapshot();
        tokio::select! {
            () = tick(&state, &cfg, &mut progress, Utc::now()) => {}
            _ = shutdown.changed() => return,
        }
    }
}

/// What the watch remembers between two rounds.
#[derive(Debug, Default)]
struct Progress {
    /// The program whose SHA-256 was compared with the last check.
    program: Option<ProgramFile>,
    last_check: Option<DateTime<Utc>>,
    last_report: Option<DateTime<Utc>>,
}

/// A program file as it was seen. An update can replace it under the same path.
#[derive(Debug, PartialEq, Eq)]
struct ProgramFile {
    path: PathBuf,
    size: Option<u64>,
    modified: Option<std::time::SystemTime>,
}

impl ProgramFile {
    fn new(path: PathBuf) -> Self {
        let meta = std::fs::metadata(&path).ok();
        Self {
            size: meta.as_ref().map(std::fs::Metadata::len),
            modified: meta.and_then(|m| m.modified().ok()),
            path,
        }
    }
}

async fn tick(state: &AppState, cfg: &DaemonConfig, progress: &mut Progress, now: DateTime<Utc>) {
    let was_recent = |at: Option<DateTime<Utc>>, minutes: i64| {
        at.is_some_and(|at| (now - at).abs() < Duration::minutes(minutes))
    };
    if is_checked(cfg) {
        update(&cfg.data_dir, |h| {
            h.watched_since_utc.get_or_insert(now);
        });
        let health = LzlHealth::load(&cfg.data_dir);
        let program = resolve_lzlab_archiver(cfg, None, true)
            .ok()
            .flatten()
            .map(|lz| ProgramFile::new(lz.config().binary_path.clone()));
        let is_new_program = if progress.program == program {
            false
        } else {
            let sha256 = match &program {
                Some(program) => file_sha256(&program.path).await,
                None => String::new(),
            };
            health
                .last_check
                .as_ref()
                .is_some_and(|check| check.program_sha256 != sha256)
        };
        progress.program = program;
        // `last_check` keeps a failure, so the time of an attempt without result is only known here.
        let was_just_tried = was_recent(progress.last_check, RETRY_AFTER_MINUTES);
        if is_new_program || (is_check_due(&health, now) && !was_just_tried) {
            progress.last_check = Some(now);
            let check = run_check(cfg, now).await;
            finish_check(state, cfg, &check).await;
        }
    }
    log_damages(state, cfg);
    // An unreachable channel is not asked every minute.
    if !was_recent(progress.last_report, REPORT_RETRY_MINUTES) && !report_damages(cfg).await {
        progress.last_report = Some(now);
    }
}

async fn finish_check(state: &AppState, cfg: &DaemonConfig, check: &LzlCheck) {
    let op_id = OperationId::new();
    match check.outcome {
        CheckOutcome::Passed => info!(operation_id = %op_id, "{}", check.detail),
        CheckOutcome::NotRun => {
            warn!(operation_id = %op_id, "The daily LZLab check could not run: {}", check.detail);
            return;
        }
        CheckOutcome::Failed => {
            warn!(operation_id = %op_id, "The daily LZLab check failed: {}", check.detail);
            if let Ok(catalog) = state.catalog.lock() {
                let _ = catalog.record_audit_event(&AuditEvent::failure(
                    op_id,
                    CHECK_SCOPE,
                    "E_LZLAB_CHECK",
                    check.detail.clone(),
                ));
            }
        }
    }
    report_check(cfg, op_id, check).await;
}

/// Opens or closes the alert of the daily check.
async fn report_check(cfg: &DaemonConfig, op_id: OperationId, check: &LzlCheck) {
    let _alert_guard = crate::lanes::ALERT_STATE_LOCK.lock().await;
    let path = cfg.data_dir.join("daemon_alert_state.json");
    let current = AlertState::load(&path).unwrap_or_default();
    let keys = if check.outcome == CheckOutcome::Failed {
        vec![ProblemKey::new("lzlab", "check", "E_LZLAB_CHECK")]
    } else {
        Vec::new()
    };
    let (decision, mut next) = plan_scoped_alert_transition(
        &current,
        CHECK_SCOPE,
        &keys,
        cfg.notify.reminder_hours,
        Utc::now(),
    );
    let message = match decision {
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. } => {
            Some(NotificationMessage {
                operation_id: op_id,
                severity: "CRITICAL".to_string(),
                title: "DB2WORM: the daily LZLab check failed".to_string(),
                body: format!(
                    "{}\n\nEvery backup is still checked on its own before the upload. Next step: switch the .lzl jobs to 7-Zip until the cause is found, then check the memory and the disk of this server and reinstall DB2WORM.",
                    check.detail
                ),
            })
        }
        AlertDecision::SendRecovery => Some(NotificationMessage {
            operation_id: op_id,
            severity: "RECOVERY".to_string(),
            title: "ALL CLEAR: the daily LZLab check passed again".to_string(),
            body: check.detail.clone(),
        }),
        AlertDecision::SuppressDuplicate | AlertDecision::HealthyNoOp => None,
    };
    if let Some(message) = message
        && !deliver(cfg, &message).await
    {
        next.mark_undelivered(&current, CHECK_SCOPE);
    }
    if next != current {
        let _ = next.save(&path);
    }
}

async fn deliver(cfg: &DaemonConfig, message: &NotificationMessage) -> bool {
    let Ok(notifier) = Notifier::new(hydrated_notify_config(cfg)) else {
        return false;
    };
    let report = notifier.dispatch_report(message).await;
    notifier.confirms_delivery(&report)
}

fn describe(damage: &Damage) -> String {
    match damage.kind {
        DamageKind::Repaired => format!(
            "{}: damaged when it was read, repaired from its repair data and used",
            damage.file_name
        ),
        DamageKind::Lost | DamageKind::BadPack => {
            format!("{}: {}", damage.file_name, damage.detail)
        }
    }
}

/// Writes every damaged archive once into the history, whether or not a notification gets through.
fn log_damages(state: &AppState, cfg: &DaemonConfig) {
    let mut logged: Vec<Damage> = LzlHealth::load(&cfg.data_dir).damages;
    logged.retain(|d| !d.is_logged);
    if logged.is_empty() {
        return;
    }
    if let Ok(catalog) = state.catalog.lock() {
        logged.retain(|damage| {
            catalog
                .record_audit_event(&AuditEvent::failure(
                    OperationId::new(),
                    "lzlab.archive",
                    "E_LZLAB_ARCHIVE",
                    describe(damage),
                ))
                .is_ok()
        });
    } else {
        return;
    }
    update(&cfg.data_dir, |health| {
        for damage in &mut health.damages {
            if logged.contains(damage) {
                damage.is_logged = true;
            }
        }
    });
}

/// Tells the operator once about every damaged archive. Returns `false` when nobody could be told.
async fn report_damages(cfg: &DaemonConfig) -> bool {
    let open: Vec<Damage> = LzlHealth::load(&cfg.data_dir)
        .damages
        .into_iter()
        .filter(|d| !d.is_reported)
        .collect();
    if open.is_empty() {
        return true;
    }
    let op_id = OperationId::new();
    let is_lost = open.iter().any(|d| d.kind == DamageKind::Lost);
    let lines: Vec<String> = open.iter().map(describe).collect();
    let message = NotificationMessage {
        operation_id: op_id,
        severity: if is_lost { "CRITICAL" } else { "WARNING" }.to_string(),
        title: if is_lost {
            "DB2WORM: a backup archive is damaged and could not be repaired"
        } else {
            "DB2WORM: a damaged backup archive was repaired"
        }
        .to_string(),
        body: format!(
            "{}\n\nNext step: make a new full backup of this database and check the storage, for example its disks and its scrub.",
            lines.join("\n")
        ),
    };
    if !deliver(cfg, &message).await {
        return false;
    }
    update(&cfg.data_dir, |health| {
        for damage in &mut health.damages {
            if open.contains(damage) {
                damage.is_reported = true;
            }
        }
    });
    true
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::jobs::BackupJobConfig;

    fn event(step: LzLabStep, file: &str, outcome: Result<(), &str>) -> LzLabEvent {
        LzLabEvent {
            step,
            file_name: file.to_string(),
            outcome: outcome.map_err(str::to_string),
        }
    }

    fn now() -> DateTime<Utc> {
        "2026-12-23T10:00:00Z".parse().unwrap()
    }

    #[test]
    fn every_outcome_is_remembered() {
        let mut health = LzlHealth::default();
        health.record(event(LzLabStep::Pack, "a.lzl", Ok(())), now());
        health.record(event(LzLabStep::Unpack, "a.lzl", Ok(())), now());
        assert_eq!((health.packed.count, health.unpacked.count), (1, 1));
        assert_eq!(health.unpacked.last_utc, Some(now()));
        assert!(health.damages.is_empty());

        // A lost archive that can be read later was only a bad download.
        health.record(event(LzLabStep::Unpack, "b.lzl", Err("hash")), now());
        assert_eq!(health.damages[0].kind, DamageKind::Lost);
        assert!(!health.damages[0].is_reported);
        health.record(event(LzLabStep::Unpack, "b.lzl", Ok(())), now());
        assert!(health.damages.is_empty());

        // The stored file stays damaged after a repair, so unpacking the repaired copy changes nothing.
        health.record(event(LzLabStep::Repair, "c.lzl", Ok(())), now());
        health.record(event(LzLabStep::Unpack, "c.lzl", Ok(())), now());
        assert_eq!(health.damages[0].kind, DamageKind::Repaired);

        // Reading it again is no news, but losing it is.
        health.damages[0].is_reported = true;
        health.record(event(LzLabStep::Repair, "c.lzl", Ok(())), now());
        assert!(health.damages[0].is_reported);
        health.record(event(LzLabStep::Repair, "c.lzl", Err("too much")), now());
        assert_eq!(health.damages.len(), 1);
        assert!(!health.damages[0].is_reported);

        // The failed job already reports a bad pack.
        health.record(event(LzLabStep::Pack, "d.lzl", Err("changed")), now());
        assert!(health.damages[1].is_reported);
    }

    #[test]
    fn old_damages_are_hidden_and_the_list_stays_short() {
        let mut health = LzlHealth::default();
        for i in 0..60 {
            let at = now() + Duration::days(i);
            health.record(event(LzLabStep::Repair, &format!("{i}.lzl"), Ok(())), at);
        }
        assert_eq!(health.damages.len(), MAX_DAMAGES);
        let shown = health.recent_damages(now() + Duration::days(59));
        assert_eq!(shown.len(), 14);
        assert_eq!(shown[0].file_name, "59.lzl");
    }

    #[test]
    fn the_check_is_due_daily_and_sooner_after_a_failure() {
        let mut health = LzlHealth::default();
        assert!(is_check_due(&health, now()));
        let mut set = |outcome| {
            health.last_check = Some(LzlCheck {
                at_utc: now(),
                outcome,
                program_sha256: String::new(),
                detail: String::new(),
            });
            health.clone()
        };
        let passed = set(CheckOutcome::Passed);
        assert!(!is_check_due(&passed, now() + Duration::hours(23)));
        assert!(is_check_due(&passed, now() + Duration::hours(24)));
        for outcome in [CheckOutcome::Failed, CheckOutcome::NotRun] {
            let health = set(outcome);
            assert_eq!(health.has_failed_check(), outcome == CheckOutcome::Failed);
            assert!(!is_check_due(&health, now() + Duration::minutes(59)));
            assert!(is_check_due(&health, now() + Duration::minutes(60)));
        }
    }

    #[test]
    fn a_check_that_never_finishes_is_noticed() {
        let mut health = LzlHealth::default();
        assert!(!health.is_check_overdue(now()));
        health.watched_since_utc = Some(now());
        assert!(!health.is_check_overdue(now() + Duration::days(3)));
        assert!(health.is_check_overdue(now() + Duration::days(4)));
        health.last_passed_utc = Some(now() + Duration::days(2));
        assert!(!health.is_check_overdue(now() + Duration::days(4)));
    }

    fn lzl_job(encrypt: bool, profile: LzLabProfile) -> BackupJobConfig {
        let mut job = BackupJobConfig {
            enabled: true,
            ..BackupJobConfig::default()
        };
        job.compression.format = ArchiveFormat::LzLab;
        job.compression.encrypt = encrypt;
        job.compression.lzlab_profile = profile;
        job
    }

    #[test]
    fn the_check_uses_the_settings_of_the_jobs() {
        let mut cfg = DaemonConfig::default();
        assert!(!is_checked(&cfg));
        assert_eq!(variants(&cfg).len(), 1);

        cfg.jobs = vec![
            lzl_job(true, LzLabProfile::Utf16),
            lzl_job(true, LzLabProfile::Utf16),
            lzl_job(false, LzLabProfile::Plain),
            BackupJobConfig::default(),
        ];
        let mut off = lzl_job(false, LzLabProfile::Lean);
        off.enabled = false;
        cfg.jobs.push(off);
        assert!(is_checked(&cfg));
        let found = variants(&cfg);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].profile, LzLabProfile::Utf16);
        assert!(found[0].is_encrypted && !found[1].is_encrypted);
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    mod with_the_bundled_program {
        use super::*;

        fn bundled() -> PathBuf {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vendor/lzlab/linux-x64/lzlab")
                .canonicalize()
                .unwrap()
        }

        fn config(dir: &Path, program: PathBuf) -> DaemonConfig {
            let mut cfg = DaemonConfig {
                data_dir: dir.to_path_buf(),
                jobs: vec![lzl_job(true, LzLabProfile::Compact)],
                ..DaemonConfig::default()
            };
            cfg.lzlab.binary_path = Some(program);
            cfg
        }

        /// Writes a shell script and makes it executable. Another process writes the file: if this one did,
        /// a program that a parallel test starts at that moment could inherit the open file, and running
        /// the script would fail with "Text file busy".
        fn write_script(path: &Path, text: &str) {
            let status = std::process::Command::new("sh")
                .args(["-c", r#"printf %s "$1" > "$0" && chmod 755 "$0""#])
                .arg(path)
                .arg(text)
                .status()
                .unwrap();
            assert!(status.success(), "{status}");
        }

        /// The bundled program, but `command` (a shell pattern) runs `body` instead.
        fn broken(dir: &Path, command: &str, body: &str) -> PathBuf {
            let script = dir.join("lzlab-broken");
            let real = bundled();
            write_script(
                &script,
                &format!(
                    "#!/bin/sh\ncase \"$1\" in {command}) {body} ;; esac\nexec '{}' \"$@\"\n",
                    real.display()
                ),
            );
            script
        }

        #[tokio::test]
        async fn the_daily_check_passes_and_leaves_nothing_behind() {
            let dir = tempfile::tempdir().unwrap();
            let cfg = config(dir.path(), bundled());
            std::fs::create_dir(dir.path().join("lzl_check_old")).unwrap();
            let check = run_check(&cfg, now()).await;
            assert_eq!(check.outcome, CheckOutcome::Passed, "{}", check.detail);
            assert_eq!(check.program_sha256.len(), 64);
            let health = LzlHealth::load(dir.path());
            assert_eq!(health.last_passed_utc, Some(now()));
            // Test data does not count as a backup.
            assert_eq!((health.packed.count, health.unpacked.count), (0, 0));
            let mut left: Vec<_> = std::fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            left.sort();
            assert_eq!(left, [LZL_HEALTH_FILE, LZLAB_SELFTEST_CACHE_FILE]);
        }

        /// `command` stops working, then the disk is full, then everything is fine again.
        async fn fails_until_repaired(command: &str, body: &str, expected: &str) {
            let dir = tempfile::tempdir().unwrap();
            let cfg = config(dir.path(), broken(dir.path(), command, body));
            let check = run_check(&cfg, now()).await;
            assert_eq!(check.outcome, CheckOutcome::Failed, "{}", check.detail);
            assert!(check.detail.contains(expected), "{}", check.detail);
            assert!(LzlHealth::load(dir.path()).has_failed_check());

            // A check that cannot run does not settle the failure.
            let body = "echo 'no space left' >&2; exit 3";
            let full = config(dir.path(), broken(dir.path(), "pack-*", body));
            let check = run_check(&full, now()).await;
            assert_eq!(check.outcome, CheckOutcome::NotRun, "{}", check.detail);
            assert!(LzlHealth::load(dir.path()).has_failed_check());

            let check = run_check(&config(dir.path(), bundled()), now()).await;
            assert_eq!(check.outcome, CheckOutcome::Passed, "{}", check.detail);
            assert!(!LzlHealth::load(dir.path()).has_failed_check());
        }

        #[tokio::test]
        async fn a_failing_self_test_fails_the_check() {
            fails_until_repaired("self-test", "exit 4", "self-test").await;
        }

        #[tokio::test]
        async fn unreadable_old_archives_fail_the_check() {
            let body = "echo broken >&2; exit 4";
            fails_until_repaired("unpack-verified", body, "archive of LZLab 0.9.0").await;
        }

        #[tokio::test]
        async fn a_repair_that_does_not_work_fails_the_check() {
            fails_until_repaired("repair", "echo broken >&2; exit 7", "repairing (compact").await;
        }

        #[tokio::test]
        async fn the_watch_checks_alerts_and_reports_damage_once() {
            let dir = tempfile::tempdir().unwrap();
            let state = AppState::new(
                config(dir.path(), bundled()),
                db2worm_catalog::CatalogStore::open_in_memory().unwrap(),
                dir.path().join("db2worm.toml"),
            );
            let alerts = || {
                AlertState::load(&dir.path().join("daemon_alert_state.json"))
                    .unwrap_or_default()
                    .scoped
            };
            let failures = || {
                state
                    .catalog
                    .lock()
                    .unwrap()
                    .list_audit_events(None, 50)
                    .unwrap()
                    .into_iter()
                    .map(|e| e.action)
                    .collect::<Vec<_>>()
            };
            let mut progress = Progress::default();
            let bad = config(dir.path(), broken(dir.path(), "repair", "exit 7"));
            tick(&state, &bad, &mut progress, now()).await;
            assert!(alerts().contains_key(CHECK_SCOPE));
            assert_eq!(failures(), [CHECK_SCOPE]);
            // Not again in the next minute.
            tick(&state, &bad, &mut progress, now() + Duration::minutes(1)).await;
            assert_eq!(failures().len(), 1);

            // Another program is checked at once and closes the alert.
            let good = config(dir.path(), bundled());
            tick(&state, &good, &mut progress, now() + Duration::minutes(2)).await;
            assert!(alerts().is_empty());

            // The same path with another file is another program, too.
            let checked_at = || LzlHealth::load(dir.path()).last_check.unwrap().at_utc;
            let replaced = config(dir.path(), broken(dir.path(), "none", ":"));
            tick(
                &state,
                &replaced,
                &mut progress,
                now() + Duration::minutes(3),
            )
            .await;
            assert_eq!(checked_at(), now() + Duration::minutes(3));
            broken(dir.path(), "never", "exit 1");
            tick(
                &state,
                &replaced,
                &mut progress,
                now() + Duration::minutes(4),
            )
            .await;
            assert_eq!(checked_at(), now() + Duration::minutes(4));
            tick(
                &state,
                &replaced,
                &mut progress,
                now() + Duration::minutes(5),
            )
            .await;
            assert_eq!(checked_at(), now() + Duration::minutes(4));

            let recorder = resolve_lzlab_archiver(&good, None, true).unwrap().unwrap();
            let archive = dir.path().join("Kunden_FULL.lzl");
            std::fs::write(&archive, REFERENCE_ARCHIVES[0].bytes).unwrap();
            flip_middle_byte(&archive).unwrap();
            let size = reference_backup().len() as u64;
            recorder
                .unpack_verified(
                    &archive,
                    &dir.path().join("out.bak"),
                    size,
                    REFERENCE_SHA256,
                    &ArchiveProgressHooks::default(),
                )
                .await
                .unwrap_err();
            // The history has the damage even while nobody can be told, and only once.
            let mut unreachable = good.clone();
            unreachable.notify.webhook_urls = vec!["http://127.0.0.1:9/".to_string()];
            let logged = || failures().iter().filter(|a| *a == "lzlab.archive").count();
            let is_reported = || LzlHealth::load(dir.path()).damages[0].is_reported;
            for (cfg, minute, told) in [
                (&unreachable, 6, false),
                (&unreachable, 7, false),
                (&good, 6 + REPORT_RETRY_MINUTES, true),
            ] {
                let at = now() + Duration::minutes(minute);
                tick(&state, cfg, &mut progress, at).await;
                assert_eq!((logged(), is_reported()), (1, told), "minute {minute}");
            }
            let health = LzlHealth::load(dir.path());
            assert_eq!(health.damages[0].file_name, "Kunden_FULL.lzl");
            assert!(health.damages[0].is_reported);
        }
    }
}
