//! Duration of every step of a run and the load on this server while it ran.
//!
//! The coordinator starts one [`RunRecorder`] per run. Steps come from the progress handle, load
//! samples from a thread that ends together with the recorder.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use db2worm_storage::TransferDirection;
use serde::{Deserialize, Serialize};
use sysinfo::{
    CpuRefreshKind, DiskRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessRefreshKind,
    ProcessesToUpdate, RefreshKind, System,
};
use tracing::warn;

use crate::scheduler::ScheduledAction;

/// A longer run keeps fewer, averaged points, so that a stored run stays below about 100 KB.
const MAX_SAMPLES: usize = 480;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// The first sample comes early, so that a short LOG backup has one too.
const FIRST_SAMPLE_AFTER: Duration = Duration::from_millis(250);
/// Listing all processes costs more than reading a few known ones.
const PROCESS_SCAN_EVERY: u32 = 2;

/// Copy into the extra folder; it runs beside the upload.
pub const PHASE_LOCAL_COPY: &str = "local_copy";
/// Check of the finished native backup by the database server.
pub const PHASE_SQL_VERIFY: &str = "sql_verify";
/// Alerts and other work after the last database.
const PHASE_FINISHING: &str = "finishing";
const PHASE_PREFLIGHT: &str = "preflight";
/// SQL Server creates the files of the database before it writes the first page.
pub const PHASE_RESTORE_FILES: &str = "restore_files";
pub const PHASE_SCANNING_FILES: &str = "scanning_files";
pub const PHASE_PACKING_FILES: &str = "packing_files";
pub const PHASE_RESTORE_FULL: &str = "restore_full";
pub const PHASE_RESTORE_DIFF: &str = "restore_diff";
pub const PHASE_RESTORE_LOG: &str = "restore_log";
/// All pages of a full backup are written; SQL Server still completes the restore.
pub const PHASE_RESTORE_FINISH: &str = "restore_finish";
/// Restore of a database whose steps are not known, or not known yet.
pub const PHASE_RESTORING_DB: &str = "restoring_db";
pub const PHASE_CHECKDB: &str = "checkdb";
/// Restore of a PostgreSQL dump into a database of its own to check it, with `amcheck` if available.
pub const PHASE_PG_CHECK: &str = "pg_check";
/// A restored or mirrored database becomes the main database.
pub const PHASE_PROMOTING: &str = "promoting";
pub const PHASE_BENCHMARK: &str = "benchmark";
pub const PHASE_UPLOAD_BENCHMARK: &str = "upload_benchmark";
pub const PHASE_LZLAB_RECOMMEND: &str = "lzlab_recommend";
pub const PHASE_LZLAB_SELF_TEST: &str = "lzlab_self_test";
pub const PHASE_WORM_PROBE: &str = "worm_probe";
pub const PHASE_TEST_UPLOAD: &str = "test_upload";
pub const PHASE_UPLOADING: &str = "uploading";
pub const PHASE_VERIFYING_REMOTE: &str = "verifying_remote";
/// Everything that brings a backup to the storage.
pub const UPLOAD_PHASES: &[&str] = &[PHASE_UPLOADING, PHASE_VERIFYING_REMOTE];

/// What a run was started for. [`ScheduledAction`] has one value for everything but backups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunKind {
    Backup,
    /// Files and folders.
    FileBackup,
    RestoreTest,
    Restore,
    Standby,
    Takeover,
    Failover,
    Benchmark,
    /// A test of the storage or of a tool that an operator started.
    Check,
    Catalog,
}

impl RunKind {
    /// Reads the kind from the key that keeps the coordinator from running the same work twice.
    pub(crate) fn of(action: ScheduledAction, dedup_key: &str) -> Self {
        match dedup_key.split(':').next().unwrap_or_default() {
            "files" => Self::FileBackup,
            "disaster" | "file-restore" => Self::Restore,
            "standby" => Self::Standby,
            "takeover" => Self::Takeover,
            "promote" | "catch-up" => Self::Failover,
            "benchmark" => Self::Benchmark,
            "catalog" => Self::Catalog,
            _ if action == ScheduledAction::RestoreTest => Self::RestoreTest,
            _ => Self::Backup,
        }
    }
}

/// How far the current step is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct StepProgress {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
}

/// CPU in percent of the whole server and memory in bytes of a group of processes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ProcessLoad {
    pub cpu: f64,
    pub mem: u64,
}

/// Load at one moment. Rates are bytes per second since the previous sample.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LoadSample {
    /// Milliseconds since the start of the run.
    pub t: u64,
    pub cpu: f64,
    pub mem: u64,
    pub disk_read: u64,
    pub disk_write: u64,
    pub net_in: u64,
    pub net_out: u64,
    /// SQL Server or PostgreSQL on this server.
    pub db: ProcessLoad,
    /// 7-Zip or LZLab.
    pub pack: ProcessLoad,
    /// DB2WORM itself.
    pub own: ProcessLoad,
    /// Percent of the current step, where known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progress: Option<f64>,
}

impl LoadSample {
    /// Average of `samples` at the time of the last one.
    fn average(samples: &[Self]) -> Option<Self> {
        let last = samples.last()?;
        let n = samples.len();
        let cpu = |of: fn(&Self) -> f64| round1(samples.iter().map(of).sum::<f64>() / n as f64);
        let bytes = |of: fn(&Self) -> u64| {
            (samples.iter().map(|s| u128::from(of(s))).sum::<u128>() / n as u128) as u64
        };
        Some(Self {
            t: last.t,
            cpu: cpu(|s| s.cpu),
            mem: bytes(|s| s.mem),
            disk_read: bytes(|s| s.disk_read),
            disk_write: bytes(|s| s.disk_write),
            net_in: bytes(|s| s.net_in),
            net_out: bytes(|s| s.net_out),
            db: ProcessLoad {
                cpu: cpu(|s| s.db.cpu),
                mem: bytes(|s| s.db.mem),
            },
            pack: ProcessLoad {
                cpu: cpu(|s| s.pack.cpu),
                mem: bytes(|s| s.pack.mem),
            },
            own: ProcessLoad {
                cpu: cpu(|s| s.own.cpu),
                mem: bytes(|s| s.own.mem),
            },
            // Not an average: the next step starts again at 0, or has no progress at all.
            progress: last.progress,
        })
    }
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

/// Sum over the samples of a step, or of several steps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LoadTotals {
    pub measured_ms: u64,
    /// CPU percent times milliseconds; see [`Self::cpu_average`].
    pub cpu_ms: f64,
    pub cpu_max: f64,
    pub mem_max: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub net_in_bytes: u64,
    pub net_out_bytes: u64,
}

impl LoadTotals {
    fn add_sample(&mut self, sample: &LoadSample, interval_ms: u64) {
        let bytes = |rate: u64| (u128::from(rate) * u128::from(interval_ms) / 1000) as u64;
        self.merge(&Self {
            measured_ms: interval_ms,
            cpu_ms: sample.cpu * interval_ms as f64,
            cpu_max: sample.cpu,
            mem_max: sample.mem,
            disk_read_bytes: bytes(sample.disk_read),
            disk_write_bytes: bytes(sample.disk_write),
            net_in_bytes: bytes(sample.net_in),
            net_out_bytes: bytes(sample.net_out),
        });
    }

    pub fn merge(&mut self, other: &Self) {
        self.measured_ms += other.measured_ms;
        self.cpu_ms += other.cpu_ms;
        self.cpu_max = self.cpu_max.max(other.cpu_max);
        self.mem_max = self.mem_max.max(other.mem_max);
        self.disk_read_bytes += other.disk_read_bytes;
        self.disk_write_bytes += other.disk_write_bytes;
        self.net_in_bytes += other.net_in_bytes;
        self.net_out_bytes += other.net_out_bytes;
    }

    /// `None` when the step was too short to be measured.
    #[must_use]
    pub fn cpu_average(&self) -> Option<f64> {
        (self.measured_ms > 0).then_some(self.cpu_ms / self.measured_ms as f64)
    }
}

/// One step of a run, in milliseconds since its start.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunStep {
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    pub start_ms: u64,
    /// `None` while the step runs.
    pub end_ms: Option<u64>,
    /// Data that the step worked on, where known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    /// Why the step failed. Only recorded for the upload and the second copy; steps that rc.32
    /// stored have none either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub load: LoadTotals,
}

impl RunStep {
    #[must_use]
    pub fn duration_ms(&self, now_ms: u64) -> u64 {
        self.end_ms.unwrap_or(now_ms).saturating_sub(self.start_ms)
    }

    /// Milliseconds of `from..to` in which the step ran.
    fn overlap_ms(&self, from: u64, to: u64) -> u64 {
        self.end_ms
            .unwrap_or(to)
            .min(to)
            .saturating_sub(self.start_ms.max(from))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunProfile {
    pub action: ScheduledAction,
    /// Missing in runs that rc.30 stored.
    #[serde(default)]
    pub(crate) kind: Option<RunKind>,
    /// ID of a database job, or [`FILE_JOB_SCOPE`](crate::file_jobs::FILE_JOB_SCOPE) and the ID
    /// of a file job. Missing in runs that rc.31 stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    pub job_name: Option<String>,
    pub started_at_utc: DateTime<Utc>,
    /// Length of the run, or its age while it is running.
    pub duration_ms: u64,
    /// Final state of the run (`completed`, `failed`, `cancelled`), or `running`.
    pub state: String,
    pub encrypted: bool,
    pub memory_total: u64,
    pub load: LoadTotals,
    pub steps: Vec<RunStep>,
    /// Stored in a column of its own, so that the list of runs does not read it.
    #[serde(skip)]
    pub samples: Vec<LoadSample>,
    /// Only while the run is active.
    #[serde(skip)]
    pub progress: StepProgress,
}

impl RunProfile {
    #[must_use]
    pub fn kind(&self) -> RunKind {
        self.kind.unwrap_or_else(|| RunKind::of(self.action, ""))
    }

    /// Everything that is not a backup runs as [`ScheduledAction::RestoreTest`].
    #[must_use]
    pub fn is_backup(&self) -> bool {
        self.action != ScheduledAction::RestoreTest
    }

    /// Standby tasks have IDs of their own, so one can have the ID of a backup job.
    #[must_use]
    pub fn is_backup_of(&self, job_id: &str) -> bool {
        self.is_backup()
            && self
                .job_id
                .as_deref()
                .is_some_and(|id| id.eq_ignore_ascii_case(job_id))
    }

    /// Runs that come many times a day and are hidden in the history at first: LOG backups, and
    /// syncs that found nothing or only LOG backups.
    #[must_use]
    pub fn is_minor(&self) -> bool {
        self.action == ScheduledAction::Log
            || (self.kind() == RunKind::Standby
                && self.state == "completed"
                && !self.steps.iter().any(|step| {
                    [
                        PHASE_RESTORE_FILES,
                        PHASE_RESTORE_FULL,
                        PHASE_RESTORE_DIFF,
                        PHASE_CHECKDB,
                        PHASE_PG_CHECK,
                        PHASE_RESTORING_DB,
                    ]
                    .contains(&step.phase.as_str())
                }))
    }
}

#[derive(Debug)]
struct Recording {
    profile: RunProfile,
    database: Option<String>,
    /// Index of the step that the run is in; side steps run beside it.
    current: usize,
    /// Samples that become one stored point once there are `samples_per_point`.
    pending: Vec<LoadSample>,
    samples_per_point: usize,
    last_sample_ms: u64,
    /// Position in the file that is being downloaded.
    downloaded: u64,
    /// While SQL Server creates the files of a full restore.
    creating_files: Option<CreatingFiles>,
}

#[derive(Debug, Clone, Copy)]
struct CreatingFiles {
    /// Size of the backup, which belongs to the step after this one.
    backup_bytes: Option<u64>,
    /// When SQL Server last said that it had not restored anything yet.
    last_seen_ms: u64,
}

impl Recording {
    fn new(
        action: ScheduledAction,
        kind: RunKind,
        job_name: Option<String>,
        now_utc: DateTime<Utc>,
    ) -> Self {
        let mut recording = Self {
            profile: RunProfile {
                action,
                kind: Some(kind),
                job_id: None,
                job_name,
                started_at_utc: now_utc,
                duration_ms: 0,
                state: "running".to_string(),
                encrypted: false,
                memory_total: 0,
                load: LoadTotals::default(),
                steps: Vec::new(),
                samples: Vec::new(),
                progress: StepProgress::default(),
            },
            database: None,
            current: 0,
            pending: Vec::new(),
            samples_per_point: 1,
            last_sample_ms: 0,
            downloaded: 0,
            creating_files: None,
        };
        recording.push_step(PHASE_PREFLIGHT, 0);
        recording
    }

    fn push_step(&mut self, phase: &str, now_ms: u64) {
        self.profile.steps.push(RunStep {
            phase: phase.to_string(),
            database: self.database.clone(),
            start_ms: now_ms,
            end_ms: None,
            bytes: None,
            error: None,
            load: LoadTotals::default(),
        });
    }

    fn enter(&mut self, phase: &str, now_ms: u64) {
        self.close_unseen_full_restore(now_ms);
        if let Some(step) = self.profile.steps.get_mut(self.current) {
            if step.phase == phase && step.database == self.database {
                return;
            }
            let is_named_now = step.phase == PHASE_RESTORING_DB
                && step.database == self.database
                && [PHASE_RESTORE_FULL, PHASE_RESTORE_DIFF, PHASE_RESTORE_LOG].contains(&phase);
            if is_named_now {
                step.phase = phase.to_string();
                return;
            }
            // `end_step` may have closed it already.
            step.end_ms.get_or_insert(now_ms);
        }
        self.current = self.profile.steps.len();
        self.profile.progress = StepProgress::default();
        self.push_step(phase, now_ms);
    }

    /// A small backup can be restored between two looks. The time after the last look that saw no
    /// progress then counts as the restore, so that the backup is not charged to the empty files.
    fn close_unseen_full_restore(&mut self, now_ms: u64) {
        let Some(creating) = self.creating_files.take() else {
            return;
        };
        let Some(files) = self.profile.steps.get_mut(self.current) else {
            return;
        };
        files.end_ms = Some(creating.last_seen_ms);
        let restore = RunStep {
            phase: PHASE_RESTORE_FULL.to_string(),
            database: files.database.clone(),
            start_ms: creating.last_seen_ms,
            end_ms: Some(now_ms),
            bytes: creating.backup_bytes,
            error: None,
            load: LoadTotals::default(),
        };
        self.current = self.profile.steps.len();
        self.profile.steps.push(restore);
    }

    /// Splits the restore of a full backup by what SQL Server reports: it stays at 0 % while it
    /// creates the files, and at 100 % while it completes the restore.
    fn enter_full_restore_stage(&mut self, percent: f64, now_ms: u64) {
        let Some(step) = self.profile.steps.get_mut(self.current) else {
            return;
        };
        if step.phase == PHASE_RESTORE_FULL
            && percent <= 0.0
            && self.profile.progress.percent.is_none()
        {
            step.phase = PHASE_RESTORE_FILES.to_string();
            self.creating_files = Some(CreatingFiles {
                backup_bytes: step.bytes.take(),
                last_seen_ms: now_ms,
            });
        } else if step.phase == PHASE_RESTORE_FILES {
            if percent <= 0.0 {
                if let Some(ref mut creating) = self.creating_files {
                    creating.last_seen_ms = now_ms;
                }
            } else if percent >= 100.0 {
                self.enter(PHASE_RESTORE_FINISH, now_ms);
            } else {
                let bytes = self.creating_files.take().and_then(|c| c.backup_bytes);
                self.enter(PHASE_RESTORE_FULL, now_ms);
                self.profile.steps[self.current].bytes = bytes;
            }
        }
        if percent >= 100.0 && self.profile.steps[self.current].phase == PHASE_RESTORE_FULL {
            self.enter(PHASE_RESTORE_FINISH, now_ms);
        }
    }

    fn current_phase(&self) -> &str {
        self.profile
            .steps
            .get(self.current)
            .map_or("", |step| step.phase.as_str())
    }

    fn set_database(&mut self, database: Option<String>, now_ms: u64) {
        if self.database == database {
            return;
        }
        let next = if database.is_some() {
            PHASE_PREFLIGHT
        } else {
            PHASE_FINISHING
        };
        self.database = database;
        self.enter(next, now_ms);
    }

    /// Reading the archive back is part of the upload phase, but it is a step of its own here.
    fn on_transfer(&mut self, direction: TransferDirection, bytes_done: u64, now_ms: u64) {
        let phase = match direction {
            TransferDirection::Upload => PHASE_UPLOADING,
            TransferDirection::VerifyRead => PHASE_VERIFYING_REMOTE,
            TransferDirection::Download => {
                // Every file of the backup chain starts again at 0.
                let new = bytes_done
                    .checked_sub(self.downloaded)
                    .unwrap_or(bytes_done);
                self.downloaded = bytes_done;
                let step = self.profile.steps.get_mut(self.current);
                if let Some(step) = step.filter(|step| step.phase == "downloading") {
                    step.bytes = Some(step.bytes.unwrap_or(0).saturating_add(new));
                }
                return;
            }
        };
        let is_upload = self.profile.steps.get(self.current).is_some_and(|step| {
            [PHASE_UPLOADING, PHASE_VERIFYING_REMOTE].contains(&step.phase.as_str())
        });
        if is_upload {
            self.enter(phase, now_ms);
        }
    }

    fn end_step(&mut self, phase: &str, now_ms: u64) {
        if let Some(step) = self
            .profile
            .steps
            .iter_mut()
            .rev()
            .find(|step| step.phase == phase && step.end_ms.is_none())
        {
            step.end_ms = Some(now_ms);
        }
    }

    /// The latest step of the current database with one of `phases`.
    fn latest_step(&mut self, phases: &[&str]) -> Option<&mut RunStep> {
        let database = &self.database;
        self.profile
            .steps
            .iter_mut()
            .rev()
            .find(|step| phases.contains(&step.phase.as_str()) && step.database == *database)
    }

    fn add_bytes(&mut self, phases: &[&str], bytes: u64) {
        if let Some(step) = self.latest_step(phases) {
            step.bytes = Some(step.bytes.unwrap_or(0).saturating_add(bytes));
        }
    }

    fn fail_step(&mut self, phases: &[&str], error: &str) {
        if let Some(step) = self.latest_step(phases) {
            step.error = Some(error.to_string());
        }
    }

    fn add_sample(&mut self, mut sample: LoadSample) {
        sample.progress = self.profile.progress.percent.map(round1);
        let (from, to) = (self.last_sample_ms, sample.t);
        let interval_ms = to.saturating_sub(from);
        if interval_ms == 0 {
            return;
        }
        self.last_sample_ms = to;
        self.profile.load.add_sample(&sample, interval_ms);
        // A sample covers the time since the previous one. A step that only touches it is not
        // charged with the load of its neighbor.
        for step in &mut self.profile.steps {
            if step.overlap_ms(from, to) * 2 > interval_ms {
                step.load.add_sample(&sample, interval_ms);
            }
        }
        self.pending.push(sample);
        if self.pending.len() >= self.samples_per_point {
            self.flush_pending();
        }
    }

    fn flush_pending(&mut self) {
        let Some(point) = LoadSample::average(&self.pending) else {
            return;
        };
        self.pending.clear();
        let samples = &mut self.profile.samples;
        samples.push(point);
        if samples.len() >= MAX_SAMPLES {
            *samples = samples.chunks(2).filter_map(LoadSample::average).collect();
            self.samples_per_point *= 2;
        }
    }

    fn finish(&mut self, state: &str, now_ms: u64) {
        self.flush_pending();
        if state == "completed" {
            self.close_unseen_full_restore(now_ms);
        }
        for step in &mut self.profile.steps {
            step.end_ms.get_or_insert(now_ms);
        }
        self.profile.state = state.to_string();
        self.profile.progress = StepProgress::default();
        self.profile.duration_ms = now_ms;
    }
}

/// Records one run. All methods are cheap; measuring happens in a thread of its own.
#[derive(Debug)]
pub(crate) struct RunRecorder {
    started: Instant,
    finished: AtomicBool,
    recording: Mutex<Recording>,
}

impl RunRecorder {
    pub(crate) fn start(
        action: ScheduledAction,
        kind: RunKind,
        job_id: Option<String>,
        job_name: Option<String>,
    ) -> Arc<Self> {
        let mut recording = Recording::new(action, kind, job_name, Utc::now());
        recording.profile.job_id = job_id;
        let recorder = Arc::new(Self {
            started: Instant::now(),
            finished: AtomicBool::new(false),
            recording: Mutex::new(recording),
        });
        let weak = Arc::downgrade(&recorder);
        let sampling = std::thread::Builder::new()
            .name("db2worm-load".to_string())
            .spawn(move || {
                let mut meter = LoadMeter::new();
                let mut pause = FIRST_SAMPLE_AFTER;
                loop {
                    std::thread::sleep(pause);
                    pause = SAMPLE_INTERVAL;
                    let Some(recorder) = weak.upgrade() else {
                        return;
                    };
                    if recorder.finished.load(Ordering::Acquire) {
                        return;
                    }
                    let sample = meter.measure();
                    recorder.add_sample(sample, meter.system.total_memory());
                }
            });
        if let Err(err) = sampling {
            warn!(error = %err, "Cannot measure the server load of this run; its steps are still timed");
        }
        recorder
    }

    fn lock(&self) -> MutexGuard<'_, Recording> {
        self.recording.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn add_sample(&self, mut sample: LoadSample, memory_total: u64) {
        let mut recording = self.lock();
        sample.t = self.now_ms();
        recording.profile.memory_total = memory_total;
        recording.add_sample(sample);
    }

    pub(crate) fn enter(&self, phase: &str) {
        self.lock().enter(phase, self.now_ms());
    }

    pub(crate) fn set_database(&self, database: Option<String>) {
        self.lock().set_database(database, self.now_ms());
    }

    pub(crate) fn on_transfer(&self, direction: TransferDirection, bytes_done: u64) {
        self.lock()
            .on_transfer(direction, bytes_done, self.now_ms());
    }

    pub(crate) fn set_progress(&self, progress: StepProgress) {
        self.lock().profile.progress = progress;
    }

    /// Notes the percentage of a running restore of a full backup. Returns the step it is in now.
    pub(crate) fn on_full_restore(&self, percent: f64) -> String {
        let mut recording = self.lock();
        recording.enter_full_restore_stage(percent, self.now_ms());
        recording.current_phase().to_string()
    }

    /// Starts a step that runs beside the current one.
    pub(crate) fn begin_side_step(&self, phase: &str) {
        self.lock().push_step(phase, self.now_ms());
    }

    pub(crate) fn end_step(&self, phase: &str) {
        self.lock().end_step(phase, self.now_ms());
    }

    /// Adds the amount of data to the latest step of the current database with one of `phases`.
    pub(crate) fn add_bytes(&self, phases: &[&str], bytes: u64) {
        self.lock().add_bytes(phases, bytes);
    }

    /// Notes why the latest step of the current database with one of `phases` failed.
    pub(crate) fn fail_step(&self, phases: &[&str], error: &str) {
        self.lock().fail_step(phases, error);
    }

    pub(crate) fn set_encrypted(&self, encrypted: bool) {
        self.lock().profile.encrypted = encrypted;
    }

    /// The run so far.
    pub(crate) fn snapshot(&self) -> RunProfile {
        let mut profile = self.lock().profile.clone();
        profile.duration_ms = self.now_ms();
        profile
    }

    /// Closes all steps and ends the measuring.
    pub(crate) fn finish(&self, state: &str) -> RunProfile {
        self.finished.store(true, Ordering::Release);
        let mut recording = self.lock();
        recording.finish(state, self.now_ms());
        recording.profile.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessGroup {
    SqlServer,
    Postgres,
    Packer,
}

fn process_group(name: &str) -> Option<ProcessGroup> {
    let name = name.to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    match stem {
        "sqlservr" => Some(ProcessGroup::SqlServer),
        "postgres" | "postmaster" | "pg_dump" | "pg_basebackup" | "pg_restore" => {
            Some(ProcessGroup::Postgres)
        }
        "7z" | "7za" | "7zr" | "7zz" | "7zzs" | "lzlab" => Some(ProcessGroup::Packer),
        _ => None,
    }
}

/// Loopback traffic never leaves the server.
fn is_loopback(interface: &str) -> bool {
    interface == "lo" || interface.to_ascii_lowercase().starts_with("loopback")
}

/// Reads the counters of the operating system.
struct LoadMeter {
    system: System,
    disks: Disks,
    networks: Networks,
    last: Instant,
    measured: u32,
}

impl LoadMeter {
    fn new() -> Self {
        // Otherwise sysinfo keeps one open file per process on Linux.
        sysinfo::set_open_files_limit(0);
        let mut system = System::new_with_specifics(
            RefreshKind::nothing()
                .with_cpu(CpuRefreshKind::nothing().with_cpu_usage())
                .with_memory(MemoryRefreshKind::nothing().with_ram()),
        );
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, Self::process_refresh());
        Self {
            system,
            disks: Disks::new_with_refreshed_list_specifics(Self::disk_refresh()),
            networks: Networks::new_with_refreshed_list(),
            last: Instant::now(),
            measured: 0,
        }
    }

    fn process_refresh() -> ProcessRefreshKind {
        ProcessRefreshKind::nothing().with_cpu().with_memory()
    }

    fn disk_refresh() -> DiskRefreshKind {
        DiskRefreshKind::nothing().with_io_usage()
    }

    /// The load since the previous call. `t` is left to the caller.
    fn measure(&mut self) -> LoadSample {
        self.system.refresh_cpu_usage();
        self.system
            .refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        self.refresh_processes();
        self.disks.refresh_specifics(true, Self::disk_refresh());
        self.networks.refresh(true);
        let now = Instant::now();
        let secs = now.duration_since(self.last).as_secs_f64().max(0.001);
        self.last = now;

        let rate = |bytes: u64| (bytes as f64 / secs) as u64;
        // The same volume can be mounted more than once.
        let mut seen = std::collections::HashSet::new();
        let (mut read, mut written) = (0u64, 0u64);
        for disk in self.disks.list() {
            if seen.insert(disk.name()) {
                let usage = disk.usage();
                read = read.saturating_add(usage.read_bytes);
                written = written.saturating_add(usage.written_bytes);
            }
        }
        // VPN and virtual adapters count the traffic of the real one again, so the busiest
        // adapter is closer to the truth than the sum.
        let busiest = |of: fn(&sysinfo::NetworkData) -> u64| {
            self.networks
                .iter()
                .filter(|(name, _)| !is_loopback(name))
                .map(|(_, data)| of(data))
                .max()
                .unwrap_or(0)
        };
        let mut sample = LoadSample {
            cpu: round1(f64::from(self.system.global_cpu_usage()).clamp(0.0, 100.0)),
            mem: self.system.used_memory(),
            disk_read: rate(read),
            disk_write: rate(written),
            net_in: rate(busiest(sysinfo::NetworkData::received)),
            net_out: rate(busiest(sysinfo::NetworkData::transmitted)),
            ..LoadSample::default()
        };
        self.add_process_load(&mut sample);
        sample
    }

    fn refresh_processes(&mut self) {
        let known: Vec<_> = self.system.processes().keys().copied().collect();
        let scan_all = self.measured.is_multiple_of(PROCESS_SCAN_EVERY);
        self.measured = self.measured.wrapping_add(1);
        let own = sysinfo::get_current_pid().ok();
        let relevant: Vec<_> = known
            .into_iter()
            .filter(|pid| {
                Some(*pid) == own
                    || self.system.process(*pid).is_some_and(|process| {
                        process_group(&process.name().to_string_lossy()).is_some()
                    })
            })
            .collect();
        let which = if scan_all {
            ProcessesToUpdate::All
        } else {
            ProcessesToUpdate::Some(&relevant)
        };
        self.system
            .refresh_processes_specifics(which, true, Self::process_refresh());
    }

    fn add_process_load(&self, sample: &mut LoadSample) {
        let cpus = self.system.cpus().len().max(1) as f64;
        let own_pid = sysinfo::get_current_pid().ok();
        for (pid, process) in self.system.processes() {
            // On Linux the threads of a process are listed too.
            if process.thread_kind().is_some() {
                continue;
            }
            let group = process_group(&process.name().to_string_lossy());
            let load = match group {
                _ if Some(*pid) == own_pid => &mut sample.own,
                Some(ProcessGroup::SqlServer | ProcessGroup::Postgres) => &mut sample.db,
                Some(ProcessGroup::Packer) => &mut sample.pack,
                None => continue,
            };
            load.cpu += f64::from(process.cpu_usage()) / cpus;
            load.mem = if group == Some(ProcessGroup::Postgres) {
                // Every PostgreSQL process reports the shared memory of all of them.
                load.mem.max(process.memory())
            } else {
                load.mem.saturating_add(process.memory())
            };
        }
        for load in [&mut sample.db, &mut sample.pack, &mut sample.own] {
            load.cpu = round1(load.cpu.clamp(0.0, 100.0));
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn recording() -> Recording {
        Recording::new(
            ScheduledAction::FullRegular,
            RunKind::Backup,
            None,
            Utc::now(),
        )
    }

    #[test]
    fn a_standby_task_with_the_id_of_a_job_is_not_its_backup() {
        let mut backup = recording().profile;
        backup.job_id = Some("shop".to_string());
        assert!(backup.is_backup_of("Shop"));
        assert!(!backup.is_backup_of("erp"));
        let sync = RunProfile {
            action: ScheduledAction::RestoreTest,
            kind: Some(RunKind::Standby),
            ..backup
        };
        assert!(!sync.is_backup_of("shop"));
    }

    fn sample(t: u64, cpu: f64) -> LoadSample {
        LoadSample {
            t,
            cpu,
            mem: 1000,
            disk_read: 500,
            ..LoadSample::default()
        }
    }

    fn times(r: &Recording) -> Vec<(&str, Option<&str>, u64, Option<u64>)> {
        r.profile
            .steps
            .iter()
            .map(|s| {
                (
                    s.phase.as_str(),
                    s.database.as_deref(),
                    s.start_ms,
                    s.end_ms,
                )
            })
            .collect()
    }

    #[test]
    fn a_full_restore_is_split_by_what_sql_server_reports() {
        let mut r = recording();
        r.enter(PHASE_RESTORE_FULL, 100);
        r.add_bytes(&[PHASE_RESTORE_FULL], 77);
        r.enter_full_restore_stage(0.0, 1_000);
        r.enter_full_restore_stage(0.0, 2_000);
        r.enter_full_restore_stage(12.0, 3_000);
        r.profile.progress.percent = Some(12.0);
        r.add_sample(sample(3_500, 1.0));
        r.enter_full_restore_stage(100.0, 4_000);
        assert_eq!(r.profile.progress, StepProgress::default());
        r.finish("completed", 5_000);
        assert_eq!(
            times(&r)[1..],
            [
                (PHASE_RESTORE_FILES, None, 100, Some(3_000)),
                (PHASE_RESTORE_FULL, None, 3_000, Some(4_000)),
                (PHASE_RESTORE_FINISH, None, 4_000, Some(5_000)),
            ]
        );
        let bytes: Vec<_> = r.profile.steps[1..].iter().map(|s| s.bytes).collect();
        assert_eq!(bytes, [None, Some(77), None]);
        assert_eq!(r.profile.samples[0].progress, Some(12.0));

        // The restore was over before SQL Server reported any progress.
        for next in [PHASE_CHECKDB, PHASE_RESTORE_LOG] {
            let mut r = recording();
            r.set_database(Some("shop".to_string()), 50);
            r.enter(PHASE_RESTORE_FULL, 100);
            r.add_bytes(&[PHASE_RESTORE_FULL], 77);
            r.enter_full_restore_stage(0.0, 1_000);
            assert_eq!(r.profile.steps.last().unwrap().bytes, None);
            r.enter_full_restore_stage(0.0, 2_000);
            r.enter(next, 2_600);
            r.finish("completed", 5_000);
            let shop = Some("shop");
            assert_eq!(
                times(&r)[2..],
                [
                    (PHASE_RESTORE_FILES, shop, 100, Some(2_000)),
                    (PHASE_RESTORE_FULL, shop, 2_000, Some(2_600)),
                    (next, shop, 2_600, Some(5_000)),
                ]
            );
            assert_eq!(r.profile.steps[3].bytes, Some(77));
        }
        let restore_until = |state: &str| {
            let mut r = recording();
            r.enter(PHASE_RESTORE_FULL, 100);
            r.enter_full_restore_stage(0.0, 1_000);
            r.finish(state, 1_500);
            r.current_phase().to_string()
        };
        assert_eq!(restore_until("completed"), PHASE_RESTORE_FULL);
        assert_eq!(restore_until("failed"), PHASE_RESTORE_FILES);

        // Without VIEW SERVER STATE nothing is reported, and the restore stays one step.
        let mut r = recording();
        r.enter(PHASE_RESTORE_FULL, 100);
        r.finish("completed", 200);
        assert_eq!(r.profile.steps[1].phase, PHASE_RESTORE_FULL);
    }

    #[test]
    fn downloaded_bytes_add_up_over_the_files_of_a_chain() {
        let mut r = recording();
        r.enter("downloading", 10);
        for done in [40, 100, 30, 50] {
            r.on_transfer(TransferDirection::Download, done, 20);
        }
        assert_eq!(r.profile.steps[1].bytes, Some(150));
    }

    #[test]
    fn kinds_are_known_and_frequent_small_runs_are_minor() {
        let test = ScheduledAction::RestoreTest;
        for (key, kind) in [
            ("disaster:sql:shop", RunKind::Restore),
            ("standby:t1:false", RunKind::Standby),
            ("takeover:t1", RunKind::Takeover),
            ("promote:t1", RunKind::Failover),
            ("catch-up:t1", RunKind::Failover),
            ("benchmark:compression", RunKind::Benchmark),
            ("catalog:reconstruct", RunKind::Catalog),
            ("legacy:RestoreTest:false", RunKind::RestoreTest),
        ] {
            assert_eq!(RunKind::of(test, key), kind, "{key}");
        }
        assert_eq!(
            RunKind::of(ScheduledAction::Diff, "job:erp:Diff:false"),
            RunKind::Backup
        );

        let mut sync = Recording::new(test, RunKind::Standby, None, Utc::now());
        // The restore is announced before its first backup is known.
        sync.enter(PHASE_RESTORING_DB, 5);
        sync.enter(PHASE_RESTORE_LOG, 10);
        sync.finish("completed", 20);
        assert!(sync.profile.is_minor());
        sync.profile.state = "failed".to_string();
        assert!(!sync.profile.is_minor());
        sync.profile.state = "completed".to_string();
        sync.enter(PHASE_CHECKDB, 30);
        assert!(!sync.profile.is_minor());

        // PostgreSQL restores the whole database without reporting steps.
        let mut dump = Recording::new(test, RunKind::Standby, None, Utc::now());
        dump.enter(PHASE_RESTORING_DB, 5);
        dump.finish("completed", 20);
        assert!(!dump.profile.is_minor());
    }

    #[test]
    fn profiles_of_rc30_can_still_be_read() {
        let mut value = serde_json::to_value(recording().profile).unwrap();
        value.as_object_mut().unwrap().remove("kind");
        let old: RunProfile = serde_json::from_value(value).unwrap();
        assert_eq!(old.kind(), RunKind::Backup);
    }

    #[test]
    fn steps_follow_phases_databases_and_transfer_direction() {
        let mut r = recording();
        r.set_database(None, 5);
        r.set_database(Some("a".to_string()), 10);
        r.enter("sql_backup", 20);
        // The same phase with another detail text is the same step.
        r.enter("sql_backup", 25);
        // Only an upload has a read-back part.
        r.on_transfer(TransferDirection::VerifyRead, 0, 30);
        r.enter("uploading", 40);
        r.push_step(PHASE_LOCAL_COPY, 45);
        r.on_transfer(TransferDirection::Upload, 0, 50);
        r.on_transfer(TransferDirection::Download, 0, 55);
        r.on_transfer(TransferDirection::VerifyRead, 0, 60);
        // The read-back ends before the slower local copy.
        r.end_step(PHASE_VERIFYING_REMOTE, 63);
        r.end_step(PHASE_LOCAL_COPY, 65);
        r.set_database(None, 70);
        r.finish("completed", 80);
        let a = Some("a");
        assert_eq!(
            times(&r),
            [
                ("preflight", None, 0, Some(10)),
                ("preflight", a, 10, Some(20)),
                ("sql_backup", a, 20, Some(40)),
                ("uploading", a, 40, Some(60)),
                ("local_copy", a, 45, Some(65)),
                ("verifying_remote", a, 60, Some(63)),
                ("finishing", None, 70, Some(80)),
            ]
        );
        assert_eq!(r.profile.state, "completed");
        assert_eq!(r.profile.duration_ms, 80);
    }

    #[test]
    fn bytes_go_to_the_latest_matching_step_of_the_database() {
        let mut r = recording();
        r.set_database(Some("a".to_string()), 1);
        r.enter("compressing", 2);
        r.enter("verifying", 3);
        r.add_bytes(&["compressing", "compressing_and_verifying"], 10);
        r.add_bytes(&["compressing"], 5);
        r.set_database(Some("b".to_string()), 4);
        r.add_bytes(&["compressing"], 99);
        let bytes: Vec<_> = r.profile.steps.iter().filter_map(|s| s.bytes).collect();
        assert_eq!(bytes, [15]);
    }

    #[test]
    fn load_is_charged_to_the_steps_that_ran_most_of_the_interval() {
        let mut r = recording();
        r.add_sample(sample(1000, 10.0));
        r.enter("compressing", 1100);
        r.add_sample(sample(2000, 90.0));
        r.enter("cleanup", 2900);
        r.add_sample(sample(3000, 70.0));
        // A second sample at the same time covers nothing.
        r.add_sample(sample(3000, 100.0));
        let load = |phase: &str| {
            r.profile
                .steps
                .iter()
                .find(|s| s.phase == phase)
                .unwrap()
                .load
        };
        assert_eq!(load("preflight").cpu_average(), Some(10.0));
        let pack = load("compressing");
        assert_eq!(pack.cpu_average(), Some(80.0));
        assert_eq!(pack.cpu_max, 90.0);
        assert_eq!(pack.mem_max, 1000);
        assert_eq!(pack.disk_read_bytes, 1000);
        assert_eq!(load("cleanup").cpu_average(), None);
        assert_eq!(r.profile.load.measured_ms, 3000);
    }

    #[test]
    fn long_runs_keep_a_bounded_number_of_averaged_points() {
        let mut r = recording();
        let seconds = 10 * 3600;
        for second in 1..=seconds {
            r.add_sample(sample(
                second * 1000,
                if second % 2 == 0 { 20.0 } else { 40.0 },
            ));
        }
        r.finish("completed", seconds * 1000);
        let samples = &r.profile.samples;
        assert!((MAX_SAMPLES / 2 - 1..=MAX_SAMPLES).contains(&samples.len()));
        assert_eq!(samples.last().unwrap().t, seconds * 1000);
        assert!(samples.windows(2).all(|w| w[0].t < w[1].t));
        assert!((samples[10].cpu - 30.0).abs() < 0.2);
        // The peak survives in the totals.
        assert_eq!(r.profile.load.cpu_max, 40.0);
    }

    #[test]
    fn progress_does_not_leak_into_the_next_step() {
        let mut r = recording();
        r.samples_per_point = 2;
        r.enter(PHASE_RESTORE_FULL, 0);
        r.profile.progress.percent = Some(80.0);
        r.add_sample(sample(1_000, 1.0));
        r.enter("cleanup", 1_100);
        r.add_sample(sample(2_000, 1.0));
        assert_eq!(r.profile.samples[0].progress, None);
    }

    #[test]
    fn processes_and_adapters_are_recognized_by_name() {
        assert_eq!(process_group("sqlservr.exe"), Some(ProcessGroup::SqlServer));
        assert_eq!(process_group("postgres"), Some(ProcessGroup::Postgres));
        assert_eq!(process_group("7zz"), Some(ProcessGroup::Packer));
        assert_eq!(process_group("LZLab.exe"), Some(ProcessGroup::Packer));
        assert_eq!(process_group("explorer.exe"), None);
        assert!(is_loopback("lo"));
        assert!(is_loopback("Loopback Pseudo-Interface 1"));
        assert!(!is_loopback("eth0"));
    }

    #[test]
    fn the_meter_sees_work_of_this_process() {
        fn work(ms: u64) {
            let until = Instant::now() + Duration::from_millis(ms);
            let mut x = 0u64;
            while Instant::now() < until {
                x = std::hint::black_box(x.wrapping_add(1));
            }
        }
        // sysinfo reports 0 % for a process that had no CPU time at the first reading. A test
        // that runs in its own process starts that way, so it works a little beforehand.
        work(100);
        let mut meter = LoadMeter::new();
        work(400);
        let sample = meter.measure();
        assert!(sample.cpu > 0.0 && sample.own.cpu > 0.0);
        assert!(sample.own.mem > 0 && sample.mem > sample.own.mem);
    }
}
