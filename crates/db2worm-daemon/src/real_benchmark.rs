//! Compression benchmark with real data, and the comparison of a benchmark with earlier backups.
//!
//! The uncompressed backup only exists for a few minutes while a job runs. An operator therefore asks
//! for the measurement in advance: the next full backup of the job copies blocks spread over the
//! whole file, and the benchmark starts when the backup is done. The copy holds customer data, so
//! [`RealSample`] deletes it as soon as nobody needs it any more.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use chrono::{DateTime, Utc};
use db2worm_catalog::CatalogStore;
use db2worm_core::{
    ArchiveCodec, BackupKind, BackupManifest, DatabaseEngine, GIB, LZLAB_DEFAULT_PARITY_K,
    LzLabCodec, OperationId, atomic_replace_file, available_space_bytes,
};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::benchmark::{
    BenchmarkProfileResult, BenchmarkProfileSpec, CompressionBenchmarkRecord, copy_sample_slice,
};
use crate::jobs::{ArchiveFormat, CompressionOptions, CompressionPriority};
use crate::pipeline::UPLOAD_BENCHMARK_TMP_PREFIX;
use crate::run_profile::RunProfile;

/// The waiting measurement inside `<data_dir>/`; it survives a restart of the service.
const REQUEST_FILE: &str = "benchmark_request.json";
/// Default sample. Large enough to keep 16 threads busy for a few seconds.
pub const DEFAULT_REAL_SAMPLE_MIB: u64 = 1024;
const MIB: u64 = 1024 * 1024;
/// Smaller backups say little about speed.
const MIN_COMPARED_BYTES: u64 = GIB;
const MAX_COMPARED_BACKUPS: usize = 3;
/// Steps of a run that belong to packing.
const PACK_PHASES: [&str; 6] = [
    "hashing_source",
    "compressing",
    "compressing_and_verifying",
    "verifying",
    "protecting",
    "auditing_parity",
];

static REQUEST_LOCK: Mutex<()> = Mutex::new(());

/// The backup behind a measurement with real data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealBackupInfo {
    pub database: String,
    pub engine: DatabaseEngine,
    /// Tells databases of the same name on different servers apart.
    pub source_id: Option<String>,
    pub size_bytes: u64,
}

impl RealBackupInfo {
    pub(crate) fn of(manifest: &BackupManifest) -> Self {
        Self {
            database: manifest.database_name.clone(),
            engine: manifest.engine,
            source_id: manifest.source_id.clone(),
            size_bytes: manifest.original_size_bytes,
        }
    }

    fn is_same_database(&self, other: &Self) -> bool {
        self.database == other.database
            && self.engine == other.engine
            && self.source_id == other.source_id
    }
}

/// A measurement that waits for the next full backup of a job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RealBenchmarkRequest {
    /// Tells a request from a later one for the same job.
    pub id: OperationId,
    pub job_id: String,
    pub job_name: String,
    pub requested_at_utc: DateTime<Utc>,
    /// Every method and level instead of the common ones.
    pub full: bool,
    pub sample_mib: u64,
    /// `None` finds the best number.
    pub threads: Option<u8>,
    pub priority: CompressionPriority,
    pub encrypted: bool,
    pub include_lzlab: bool,
    pub upload_mbit_s: Option<f64>,
    /// Why the last backup could not provide a sample.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

impl RealBenchmarkRequest {
    /// `None` when nothing waits, or when the file cannot be read.
    #[must_use]
    pub fn load(data_dir: &Path) -> Option<Self> {
        let raw = std::fs::read_to_string(data_dir.join(REQUEST_FILE)).ok()?;
        serde_json::from_str(&raw)
            .inspect_err(|err| warn!(error = %err, "Cannot read the waiting benchmark"))
            .ok()
    }

    /// Replaces an earlier request.
    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        let _guard = REQUEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        self.write(data_dir)
    }

    fn write(&self, data_dir: &Path) -> Result<(), String> {
        let tmp = data_dir.join(format!(".{REQUEST_FILE}.{}.tmp", OperationId::new()));
        serde_json::to_string_pretty(self)
            .map_err(std::io::Error::other)
            .and_then(|json| std::fs::write(&tmp, json))
            .and_then(|()| atomic_replace_file(&tmp, &data_dir.join(REQUEST_FILE)))
            .map_err(|err| {
                let _ = std::fs::remove_file(&tmp);
                format!("save the waiting benchmark: {err}")
            })
    }

    /// Returns whether something waited.
    pub fn remove(data_dir: &Path) -> Result<bool, String> {
        let _guard = REQUEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        match std::fs::remove_file(data_dir.join(REQUEST_FILE)) {
            Ok(()) => Ok(true),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(format!("remove the waiting benchmark: {err}")),
        }
    }

    /// Applies `change` unless the request was cancelled or replaced in the meantime.
    fn if_still_waiting(
        &self,
        data_dir: &Path,
        change: impl FnOnce(&Path) -> Result<(), String>,
    ) -> bool {
        let _guard = REQUEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        if Self::load(data_dir).is_none_or(|current| current.id != self.id) {
            return false;
        }
        if let Err(err) = change(data_dir) {
            warn!(error = %err, "Cannot update the waiting benchmark");
        }
        true
    }
}

/// Blocks of a real backup on the disk of this server. Dropping it deletes them.
#[derive(Debug)]
pub struct RealSample {
    dir: PathBuf,
    pub path: PathBuf,
    pub backup: RealBackupInfo,
}

impl Drop for RealSample {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.dir) {
            warn!(path = %self.dir.display(), error = %err, "Cannot delete the benchmark sample; the next start of the service deletes it");
        }
    }
}

impl RealSample {
    fn copy(
        data_dir: &Path,
        backup_file: &Path,
        backup: RealBackupInfo,
        max_bytes: u64,
        floor_bytes: u64,
    ) -> Result<Self, String> {
        let root = data_dir.join("benchmark_tmp");
        std::fs::create_dir_all(&root).map_err(|e| format!("create the sample folder: {e}"))?;
        // The packed copies of the benchmark need room as well.
        let needed = max_bytes
            .min(backup.size_bytes)
            .saturating_mul(3)
            .saturating_add(floor_bytes);
        let free = available_space_bytes(&root).map_err(|e| e.to_string())?;
        if free < needed {
            return Err(format!(
                "not enough free disk space for the sample ({} MiB free, {} MiB needed)",
                free / MIB,
                needed / MIB
            ));
        }
        let dir = root.join(format!(
            "{}{}",
            UPLOAD_BENCHMARK_TMP_PREFIX.as_str(),
            OperationId::new()
        ));
        create_private_dir(&dir).map_err(|e| format!("create the sample folder: {e}"))?;
        let sample = Self {
            path: dir.join("sample.bak"),
            dir,
            backup,
        };
        copy_sample_slice(backup_file, &sample.path, max_bytes)?;
        Ok(sample)
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(dir)
    }
}

/// Handed to a full backup whose job has a waiting measurement.
#[derive(Debug)]
pub struct RealSampleSlot {
    request: RealBenchmarkRequest,
    data_dir: PathBuf,
    sample: Mutex<Option<RealSample>>,
    problem: Mutex<Option<String>>,
}

impl RealSampleSlot {
    /// `None` unless a measurement waits for `job_id`.
    #[must_use]
    pub fn for_job(data_dir: &Path, job_id: &str) -> Option<Self> {
        let request = RealBenchmarkRequest::load(data_dir)?;
        request
            .job_id
            .eq_ignore_ascii_case(job_id.trim())
            .then(|| Self {
                request,
                data_dir: data_dir.to_path_buf(),
                sample: Mutex::default(),
                problem: Mutex::default(),
            })
    }

    /// Copies the sample from a finished backup file. A job with several databases keeps the sample
    /// of the largest one. Problems never fail the backup.
    pub(crate) fn offer(&self, backup_file: &Path, backup: RealBackupInfo, floor_bytes: u64) {
        let mut slot = self.sample.lock().unwrap_or_else(PoisonError::into_inner);
        if slot
            .as_ref()
            .is_some_and(|s| s.backup.size_bytes >= backup.size_bytes)
        {
            return;
        }
        let database = backup.database.clone();
        let max_bytes = self.request.sample_mib.saturating_mul(MIB);
        match RealSample::copy(&self.data_dir, backup_file, backup, max_bytes, floor_bytes) {
            Ok(sample) => {
                info!(db = %database, "Copied a benchmark sample from the backup");
                *slot = Some(sample);
            }
            Err(err) => {
                warn!(operation_id = %self.request.id, db = %database, error = %err, "No benchmark sample from this backup");
                *self.problem.lock().unwrap_or_else(PoisonError::into_inner) = Some(err);
            }
        }
    }

    /// Ends the wait and returns the sample. `None` when the backup provided none, which keeps the
    /// request for the next backup, or when the operator cancelled the measurement.
    pub(crate) fn finish(&self) -> Option<(RealBenchmarkRequest, RealSample)> {
        let sample = self
            .sample
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(sample) = sample else {
            let problem = self
                .problem
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if problem.is_some() {
                let request = RealBenchmarkRequest {
                    problem,
                    ..self.request.clone()
                };
                request.if_still_waiting(&self.data_dir, |dir| request.write(dir));
            }
            return None;
        };
        let was_waiting = self.request.if_still_waiting(&self.data_dir, |dir| {
            std::fs::remove_file(dir.join(REQUEST_FILE)).map_err(|e| e.to_string())
        });
        was_waiting.then(|| (self.request.clone(), sample))
    }
}

/// The benchmark row that stands for the setting of a job.
#[must_use]
pub fn spec_of_job(options: &CompressionOptions) -> Option<BenchmarkProfileSpec> {
    match options.format {
        ArchiveFormat::None => None,
        ArchiveFormat::LzLab => Some(lzlab_row(
            options.lzlab_profile,
            options.lzlab_codec,
            options.lzlab_zstd_level,
        )),
        format => Some(BenchmarkProfileSpec::simple(format, options.level)),
    }
}

const fn lzlab_row(
    profile: db2worm_core::LzLabProfile,
    codec: LzLabCodec,
    level: u8,
) -> BenchmarkProfileSpec {
    BenchmarkProfileSpec {
        format: ArchiveFormat::LzLab,
        // The level only means something for Zstandard; the matrix lists the others with the default.
        level: match codec {
            LzLabCodec::Zstd => level,
            _ => db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL,
        },
        lzlab_profile: Some(profile),
        lzlab_codec: Some(codec),
        parity_k: Some(LZLAB_DEFAULT_PARITY_K),
    }
}

/// `None` for archives that no benchmark row describes.
fn spec_of_backup(manifest: &BackupManifest) -> Option<BenchmarkProfileSpec> {
    let name = manifest.archive_file_name.to_ascii_lowercase();
    if manifest.effective_codec() == ArchiveCodec::LzLabV1 {
        let variant = manifest.lzlab_variant.as_ref()?;
        return Some(BenchmarkProfileSpec {
            // Other repair data has another size, so it must not be compared.
            parity_k: manifest.recovery_sidecar.as_ref().map(|s| s.parity_k),
            ..lzlab_row(variant.profile, variant.codec, manifest.compression_level)
        });
    }
    let format = if name.ends_with(".7z") {
        ArchiveFormat::SevenZip
    } else if name.ends_with(".zip") {
        ArchiveFormat::Zip
    } else {
        return None;
    };
    Some(BenchmarkProfileSpec::simple(
        format,
        manifest.compression_level,
    ))
}

/// What a real backup needed, beside what the benchmark expects for the same setting and size.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BackupComparison {
    pub label: String,
    pub database: String,
    pub created_at_utc: DateTime<Utc>,
    pub size_gb: f64,
    pub savings_percent: f64,
    pub expected_savings_percent: f64,
    /// `None` when the times of the run were not recorded.
    pub pack_minutes: Option<f64>,
    pub expected_pack_minutes: f64,
}

fn compare(
    manifest: &BackupManifest,
    row: &BenchmarkProfileResult,
    pack_ms: Option<u64>,
) -> BackupComparison {
    let size = manifest.original_size_bytes.max(1) as f64;
    // Benchmark rows of LZLab include the repair data, those of 7-Zip and ZIP do not.
    let sidecar = match row.format {
        ArchiveFormat::LzLab => manifest
            .recovery_sidecar
            .as_ref()
            .map_or(0, |s| s.size_bytes),
        _ => 0,
    };
    let stored = manifest.archive_size_bytes.saturating_add(sidecar) as f64;
    BackupComparison {
        label: row.label.clone(),
        database: manifest.database_name.clone(),
        created_at_utc: manifest.created_at_utc,
        size_gb: size / GIB as f64,
        savings_percent: (1.0 - stored / size) * 100.0,
        expected_savings_percent: row.space_savings_percent,
        pack_minutes: pack_ms.map(|ms| ms as f64 / 60_000.0),
        expected_pack_minutes: size / MIB as f64 / row.throughput_mib_per_sec.max(0.01) / 60.0,
    }
}

/// Time that packing `manifest` took, from the steps of its run.
fn pack_ms(manifest: &BackupManifest, runs: &[RunProfile]) -> Option<u64> {
    let run = runs.iter().find(|run| {
        let age = manifest.created_at_utc - run.started_at_utc;
        let ran = chrono::Duration::milliseconds(run.duration_ms.min(i64::MAX as u64) as i64);
        age >= chrono::Duration::zero() && age <= ran
    })?;
    let total: u64 = run
        .steps
        .iter()
        .filter(|step| {
            step.database.as_deref() == Some(manifest.database_name.as_str())
                && PACK_PHASES.contains(&step.phase.as_str())
        })
        .map(|step| step.duration_ms(run.duration_ms))
        .sum();
    (total > 0).then_some(total)
}

/// The latest full backup of each setting that `record` has measured as well, newest first.
pub fn compare_with_backups(
    record: &CompressionBenchmarkRecord,
    catalog: &CatalogStore,
) -> Result<Vec<BackupComparison>, String> {
    let rows = catalog
        .list_recent_per_timeline(None, None, 24)
        .map_err(|e| e.to_string())?;
    let mut fulls: Vec<BackupManifest> = rows
        .into_iter()
        .map(|row| row.manifest)
        .filter(|m| {
            m.backup_kind == BackupKind::Full
                && m.original_size_bytes >= MIN_COMPARED_BYTES
                && record
                    .real_backup
                    .as_ref()
                    .is_none_or(|b| b.is_same_database(&RealBackupInfo::of(m)))
        })
        .collect();
    fulls.sort_by_key(|m| std::cmp::Reverse(m.created_at_utc));
    let runs: Vec<RunProfile> = catalog
        .list_run_profiles(true, false, 200)
        .map_err(|e| e.to_string())?
        .iter()
        .filter_map(|(_, json)| serde_json::from_str(json).ok())
        .collect();
    let mut seen = Vec::new();
    let mut found = Vec::new();
    for manifest in fulls {
        let Some(spec) = spec_of_backup(&manifest) else {
            continue;
        };
        let source = RealBackupInfo::of(&manifest);
        if seen
            .iter()
            .any(|(s, other): &(RealBackupInfo, _)| *other == spec && s.is_same_database(&source))
        {
            continue;
        }
        let Some(row) = record.results.iter().find(|r| r.matches_spec(&spec)) else {
            continue;
        };
        found.push(compare(&manifest, row, pack_ms(&manifest, &runs)));
        seen.push((source, spec));
        if found.len() == MAX_COMPARED_BACKUPS {
            break;
        }
    }
    Ok(found)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use db2worm_catalog::RunProfileRow;
    use db2worm_core::{
        BackupId, LzLabArchiveVariant, LzLabProfile, MANIFEST_SCHEMA_VERSION,
        RecoveryProtectionStatus, RecoverySidecarFormat, RecoverySidecarMetadata,
        WormProtectionLevel,
    };

    use super::*;
    use crate::benchmark::{
        BenchmarkSampleSource, compute_profile_metrics, format_spec_label, select_recommendation,
    };

    const UTF16_L2: BenchmarkProfileSpec = lzlab_row(LzLabProfile::Utf16, LzLabCodec::Zstd, 2);

    fn backup(database: &str, name: &str, created: DateTime<Utc>) -> BackupManifest {
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: database.to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: true,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: name.to_string(),
            archive_size_bytes: 45 * GIB,
            archive_sha256: "a".repeat(64),
            original_file_name: "x.bak".to_string(),
            original_size_bytes: 100 * GIB,
            encrypted: false,
            header_encrypted: false,
            compression_level: 1,
            server_free_bytes: GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        }
    }

    fn sidecar(parity_k: u8) -> RecoverySidecarMetadata {
        RecoverySidecarMetadata {
            file_name: "new.lzr".to_string(),
            size_bytes: GIB,
            sha256: "c".repeat(64),
            format: RecoverySidecarFormat::Lzlr01,
            parity_k,
            tool_version: "0.9.4".to_string(),
            tool_sha256: None,
            status: RecoveryProtectionStatus::default(),
        }
    }

    /// Saves 71% with LZLab and 78% with 7-Zip at 100 MiB/s.
    fn record(real: Option<&str>) -> CompressionBenchmarkRecord {
        let row = |spec: BenchmarkProfileSpec, stored: u64| BenchmarkProfileResult {
            label: format_spec_label(&spec),
            lzlab_profile: spec.lzlab_profile,
            lzlab_codec: spec.lzlab_codec,
            parity_k: spec.parity_k,
            ..compute_profile_metrics(spec.format, spec.level, 100 * MIB, stored * MIB, 1000, 100)
        };
        let results = vec![
            row(UTF16_L2, 29),
            row(BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 1), 22),
        ];
        CompressionBenchmarkRecord {
            id: OperationId::new(),
            created_at_utc: Utc::now(),
            server_name: "s".to_string(),
            os: "linux".to_string(),
            cpu_count: 8,
            job_id: None,
            job_name: None,
            seven_zip_version: "26.06".to_string(),
            seven_zip_sha256_prefix: String::new(),
            sample_source: BenchmarkSampleSource::SyntheticDbPages,
            sample_size_bytes: 100 * MIB,
            projected_db_gb: 100,
            threads: 8,
            priority: CompressionPriority::BelowNormal,
            encrypted: false,
            recommendation: select_recommendation(&results, 100),
            results,
            fastest: None,
            upload_speed: None,
            chosen: None,
            lzlab_version: None,
            lzlab_sha256_prefix: None,
            lzlab_simd_path: None,
            matrix: None,
            real_backup: real.map(|database| RealBackupInfo {
                database: database.to_string(),
                engine: DatabaseEngine::MsSql,
                source_id: None,
                size_bytes: 100 * GIB,
            }),
        }
    }

    #[test]
    fn earlier_backups_show_how_far_the_benchmark_is_off() {
        let catalog = CatalogStore::open_in_memory().unwrap();
        let start: DateTime<Utc> = "2026-12-23T07:40:00Z".parse().unwrap();
        let packed_at = start + chrono::Duration::minutes(4);
        let lzl = BackupManifest {
            lzlab_variant: Some(LzLabArchiveVariant {
                profile: LzLabProfile::Utf16,
                codec: LzLabCodec::Zstd,
            }),
            archive_codec: Some(ArchiveCodec::LzLabV1),
            original_sha256: Some("b".repeat(64)),
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
            compression_level: 2,
            archive_size_bytes: 44 * GIB,
            recovery_sidecar: Some(sidecar(32)),
            ..backup("shop", "new.lzl", packed_at)
        };
        let other_parity = BackupManifest {
            backup_id: BackupId::new(),
            created_at_utc: start + chrono::Duration::days(1),
            created_at_epoch: (start + chrono::Duration::days(1)).timestamp(),
            recovery_sidecar: Some(sidecar(8)),
            ..lzl.clone()
        };
        let day = chrono::Duration::days(1);
        let small = BackupManifest {
            original_size_bytes: MIB,
            archive_size_bytes: MIB,
            ..backup("shop", "small.7z", packed_at)
        };
        let other_server = BackupManifest {
            source_id: Some("other".to_string()),
            ..backup("crm", "crm2.7z", start - day * 4)
        };
        for (path, manifest) in [
            ("a", &lzl),
            ("a8", &other_parity),
            ("b", &backup("shop", "seven.7z", start - day)),
            ("c", &backup("shop", "older.7z", start - day * 2)),
            ("d", &backup("crm", "crm.7z", start - day * 3)),
            ("e", &backup("shop", "raw.bak", start)),
            ("f", &small),
            ("g", &other_server),
        ] {
            catalog
                .record_backup("nas", &format!("shop/FULL/{path}"), manifest)
                .unwrap();
        }
        let step = |phase: &str, from: u64, to: u64| {
            serde_json::json!({
                "phase": phase, "database": "shop",
                "start_ms": from * 60_000, "end_ms": to * 60_000,
            })
        };
        let run = serde_json::json!({
            "action": "full_copy_only", "job_name": null, "started_at_utc": start,
            "duration_ms": 40 * 60_000, "state": "completed", "encrypted": false,
            "memory_total": 0, "load": crate::run_profile::LoadTotals::default(),
            "steps": [step("sql_backup", 0, 4), step("hashing_source", 4, 5),
                step("compressing_and_verifying", 5, 10), step("uploading", 10, 40)],
        });
        catalog
            .record_run_profile(&RunProfileRow {
                operation_id: "op".to_string(),
                started_at_utc: start,
                is_log: false,
                is_backup: true,
                summary_json: run.to_string(),
                samples_json: "[]".to_string(),
            })
            .unwrap();

        let found = compare_with_backups(&record(None), &catalog).unwrap();
        let names: Vec<_> = found
            .iter()
            .map(|b| (b.label.as_str(), b.database.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("LZLab utf16 Zstd L2 +K32", "shop"),
                ("7z L1", "shop"),
                ("7z L1", "crm")
            ]
        );
        assert!((found[0].savings_percent - 55.0).abs() < 0.01);
        assert!((found[0].expected_savings_percent - 71.0).abs() < 0.01);
        assert_eq!(found[0].pack_minutes, Some(6.0));
        assert!((found[0].expected_pack_minutes - 17.07).abs() < 0.01);
        assert_eq!(found[1].pack_minutes, None);

        // A measurement of one database is only compared with backups of that database.
        let found = compare_with_backups(&record(Some("crm")), &catalog).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].created_at_utc, start - day * 3);
        let mut other = record(Some("crm"));
        other.real_backup.as_mut().unwrap().source_id = Some("other".to_string());
        let found = compare_with_backups(&other, &catalog).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].created_at_utc, start - day * 4);
    }

    #[test]
    fn setting_of_a_job_finds_its_row() {
        let mut options = CompressionOptions {
            format: ArchiveFormat::LzLab,
            lzlab_profile: LzLabProfile::Utf16,
            recovery_parity_k: Some(64),
            level: 9,
            ..CompressionOptions::default()
        };
        assert_eq!(spec_of_job(&options), Some(UTF16_L2));
        options.lzlab_codec = LzLabCodec::Lz4;
        options.lzlab_zstd_level = 7;
        assert_eq!(spec_of_job(&options).unwrap().level, 2);
        options.format = ArchiveFormat::Zip;
        assert_eq!(
            spec_of_job(&options),
            Some(BenchmarkProfileSpec::simple(ArchiveFormat::Zip, 9))
        );
        options.format = ArchiveFormat::None;
        assert_eq!(spec_of_job(&options), None);
    }
}
