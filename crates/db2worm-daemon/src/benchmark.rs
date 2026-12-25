use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use db2worm_archiver::{
    ArchiveFormatKind, ArchiveProgressHooks, LzLabArchiver, SevenZipArchiver, SevenZipConfig,
};
use db2worm_core::{
    LZLAB_DEFAULT_PARITY_K, LZLAB_MAX_ZSTD_LEVEL, LZLAB_MIN_ZSTD_LEVEL, Locale, LzLabCodec,
    LzLabProfile, OperationId, SecretString, atomic_replace_file, available_space_bytes,
    is_valid_lzlab_parity_k,
};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::benchmark_matrix::{
    BenchmarkMatrix, MATRIX_BUDGET, PackFamily, find_sweet_spot, run_matrix, sweet_spot_text,
};
use crate::config::DaemonConfig;
use crate::config::ensure_lzlab_self_tested;
use crate::jobs::{ArchiveFormat, CompressionPriority};
use crate::pipeline::{UploadSpeedEstimate, UploadSpeedSource, latest_upload_speed};
use crate::real_benchmark::RealBackupInfo;

/// Persistent JSON history file stored inside `<data_dir>/`.
pub const COMPRESSION_BENCHMARKS_FILE: &str = "compression_benchmarks.json";
/// Maximum number of historical benchmark runs kept in `compression_benchmarks.json`.
pub const MAX_BENCHMARK_HISTORY_ENTRIES: usize = 50;
/// Default synthetic sample size in MiB for CLI & UI benchmark runs.
pub const DEFAULT_SAMPLE_MIB: u64 = 32;
pub const MIN_SAMPLE_MIB: u64 = 1;
/// Default sample size of the full benchmark. Smaller samples keep only a few threads busy.
pub const DEFAULT_FULL_SAMPLE_MIB: u64 = 256;
/// Maximum sample size allowed from the CLI (`--sample-mib`) and the Web UI.
pub const MAX_SAMPLE_MIB: u64 = 1024;
/// Fastest upload that can be entered by hand, in Mbit/s.
pub const MAX_UPLOAD_MBIT_S: f64 = 100_000.0;
/// Default target database size (GiB) used to project archive size and wall-clock duration.
pub const DEFAULT_PROJECTED_DB_GB: u64 = 120;
pub const MIN_PROJECTED_DB_GB: u64 = 1;
pub const MAX_PROJECTED_DB_GB: u64 = 100_000;
/// Threshold (minutes) above which a projected full compression warns about the 4-hour 7-Zip timeout.
pub const TIMEOUT_WARNING_MINUTES: f64 = 210.0;
/// Maximum projected full compression duration (minutes) eligible for automatic recommendation.
pub const RECOMMENDATION_MAX_MINUTES: f64 = 90.0;
/// Per-profile safety timeout so a single slow level never hangs a benchmark indefinitely.
/// Samples above [`TIMEOUT_SAMPLE_MIB`] get proportionally more.
pub const MAX_BENCHMARK_PROFILE_TIMEOUT_SECS: u64 = 180;
/// Maximum thread count permitted from the Web UI benchmark endpoint.
pub const MAX_WEB_BENCHMARK_THREADS: u8 = 8;

/// Largest sample that has to be packed within [`MAX_BENCHMARK_PROFILE_TIMEOUT_SECS`].
const TIMEOUT_SAMPLE_MIB: u64 = 128;

const MIB: u64 = 1024 * 1024;
const SAMPLE_PAGE_BYTES: usize = 8 * 1024;
const IO_SLICE_BYTES: usize = 64 * 1024;
/// Block size in which a sample is taken from an existing file; also the block size of LZLab.
const SAMPLE_BLOCK_BYTES: u64 = 4 * MIB;
const EPHEMERAL_BENCHMARK_KEY_PREFIX: &str = "DB2WORM-BENCH-";

static STORE_LOCK: Mutex<()> = Mutex::new(());

/// Describes the origin of the benchmarked data (never stores absolute server paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BenchmarkSampleSource {
    SyntheticDbPages,
    ExistingFile { file_name: String },
}

/// One compression format + level pair (with optional LZLab profile/codec/parity K) executed during a benchmark run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkProfileSpec {
    pub format: ArchiveFormat,
    pub level: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_profile: Option<LzLabProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_codec: Option<LzLabCodec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity_k: Option<u8>,
}

impl BenchmarkProfileSpec {
    #[must_use]
    pub const fn simple(format: ArchiveFormat, level: u8) -> Self {
        Self {
            format,
            level,
            lzlab_profile: None,
            lzlab_codec: None,
            parity_k: None,
        }
    }
}

/// Default balanced benchmark matrix comparing 7-Zip (`0, 1, 3, 5`) against ZIP (`1, 3`).
#[must_use]
pub fn default_benchmark_profiles() -> Vec<BenchmarkProfileSpec> {
    vec![
        BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 0),
        BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 1),
        BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 3),
        BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 5),
        BenchmarkProfileSpec::simple(ArchiveFormat::Zip, 1),
        BenchmarkProfileSpec::simple(ArchiveFormat::Zip, 3),
    ]
}

/// Additional LZLab benchmark profiles, appended when the run includes LZLab:
/// compares `7z L1 + .lzf K=32` against LZLab (`compact` Zstd L2 / Zstd Fast 1 / LZ4
/// and `lean` Zstd L2, each with paired `.lzr` K=32).
#[must_use]
pub fn default_lzlab_profiles() -> Vec<BenchmarkProfileSpec> {
    vec![
        BenchmarkProfileSpec {
            format: ArchiveFormat::SevenZip,
            level: 1,
            lzlab_profile: None,
            lzlab_codec: None,
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        },
        BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Compact),
            lzlab_codec: Some(LzLabCodec::Zstd),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        },
        BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Compact),
            lzlab_codec: Some(LzLabCodec::ZstdFast1),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        },
        BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Compact),
            lzlab_codec: Some(LzLabCodec::Lz4),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        },
        BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Lean),
            lzlab_codec: Some(LzLabCodec::Zstd),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        },
    ]
}

/// Capability-aware LZLab benchmark matrix: starts from `0.7.2`-compatible profiles (filtered to
/// advertised `fast1`/`lz4` codecs) and automatically includes `adaptive` (`0.7.3+`) and `hybrid` (`0.7.5+`)
/// Zstd L2 profiles when supported by the verified `lzlab` binary.
#[must_use]
pub fn lzlab_profiles_for_caps(
    caps: &db2worm_archiver::LzLabCapabilities,
) -> Vec<BenchmarkProfileSpec> {
    let mut profiles = vec![
        BenchmarkProfileSpec {
            format: ArchiveFormat::SevenZip,
            level: 1,
            lzlab_profile: None,
            lzlab_codec: None,
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        },
        BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Compact),
            lzlab_codec: Some(LzLabCodec::Zstd),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        },
    ];
    if caps.supports_fast1() {
        profiles.push(BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Compact),
            lzlab_codec: Some(LzLabCodec::ZstdFast1),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        });
    }
    if caps.supports_lz4() {
        profiles.push(BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Compact),
            lzlab_codec: Some(LzLabCodec::Lz4),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        });
    }
    profiles.push(BenchmarkProfileSpec {
        format: ArchiveFormat::LzLab,
        level: 2,
        lzlab_profile: Some(LzLabProfile::Lean),
        lzlab_codec: Some(LzLabCodec::Zstd),
        parity_k: Some(LZLAB_DEFAULT_PARITY_K),
    });
    if caps.supports_adaptive() {
        profiles.push(BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Adaptive),
            lzlab_codec: Some(LzLabCodec::Zstd),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        });
    }
    if caps.supports_hybrid() {
        profiles.push(BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Hybrid),
            lzlab_codec: Some(LzLabCodec::Zstd),
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
        });
    }
    for (profile, supported) in [
        (LzLabProfile::Plain, caps.supports_plain()),
        (LzLabProfile::Utf16, caps.supports_utf16()),
    ] {
        if supported {
            profiles.push(BenchmarkProfileSpec {
                format: ArchiveFormat::LzLab,
                level: 2,
                lzlab_profile: Some(profile),
                lzlab_codec: Some(LzLabCodec::Zstd),
                parity_k: Some(LZLAB_DEFAULT_PARITY_K),
            });
        }
    }
    profiles
}

/// Measured output and full-DB projections for one format/level profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkProfileResult {
    pub format: ArchiveFormat,
    pub level: u8,
    pub label: String,
    pub archive_size_bytes: u64,
    pub compression_ratio_percent: f64,
    pub space_savings_percent: f64,
    pub duration_ms: u64,
    pub throughput_mib_per_sec: f64,
    pub projected_archive_gb: f64,
    pub projected_duration_minutes: f64,
    pub exceeds_timeout_budget: bool,
    #[serde(default)]
    pub is_beta: bool,
    /// Whether a job can store this profile encrypted. Older history entries lack it for `.lzl`.
    #[serde(default)]
    pub can_encrypt: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_profile: Option<LzLabProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_codec: Option<LzLabCodec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity_k: Option<u8>,
    #[serde(default)]
    pub sidecar_size_bytes: u64,
    #[serde(default)]
    pub audit_ms: u64,
    /// Threads of this row, if they differ from the rest of the run (full benchmark).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u8>,
    /// Average CPU load of the whole server while packing (full benchmark).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
}

/// Automatic recommendation derived from benchmark metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkRecommendation {
    pub format: ArchiveFormat,
    pub level: u8,
    pub reason_en: String,
    pub reason_de: String,
}

/// Profile that is done first when packing and upload are added up, LZLab included.
/// Shown beside [`BenchmarkRecommendation`], which only considers 7-Zip and ZIP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastestBenchmarkProfile {
    #[serde(flatten)]
    pub spec: BenchmarkProfileSpec,
    pub label: String,
    /// `false` for `.lzl` when the LZLab program in use cannot encrypt.
    pub can_encrypt: bool,
    pub reason_en: String,
    pub reason_de: String,
}

/// Records which compression setting the operator chose from a historical benchmark run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChosenBenchmarkSetting {
    pub format: ArchiveFormat,
    pub level: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_profile: Option<LzLabProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_codec: Option<LzLabCodec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity_k: Option<u8>,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub job_name: Option<String>,
    pub chosen_at_utc: DateTime<Utc>,
}

/// One persisted compression benchmark record (captures 7-Zip version & hash for historical comparison).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompressionBenchmarkRecord {
    pub id: OperationId,
    pub created_at_utc: DateTime<Utc>,
    pub server_name: String,
    pub os: String,
    pub cpu_count: usize,
    #[serde(default)]
    pub job_id: Option<String>,
    #[serde(default)]
    pub job_name: Option<String>,
    pub seven_zip_version: String,
    pub seven_zip_sha256_prefix: String,
    pub sample_source: BenchmarkSampleSource,
    pub sample_size_bytes: u64,
    pub projected_db_gb: u64,
    pub threads: u8,
    pub priority: CompressionPriority,
    pub encrypted: bool,
    pub results: Vec<BenchmarkProfileResult>,
    pub recommendation: BenchmarkRecommendation,
    /// `None` when `recommendation` is the fastest profile as well, and in older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest: Option<FastestBenchmarkProfile>,
    /// Upload speed behind the time estimates, if one was measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_speed: Option<UploadSpeedEstimate>,
    #[serde(default)]
    pub chosen: Option<ChosenBenchmarkSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_sha256_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lzlab_simd_path: Option<String>,
    /// Set by the full benchmark.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matrix: Option<BenchmarkMatrix>,
    /// The backup that the sample was taken from, for a measurement with real data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_backup: Option<RealBackupInfo>,
}

impl CompressionBenchmarkRecord {
    /// The row that this run suggests first: the sweet spot of a full benchmark, otherwise the
    /// recommendation.
    #[must_use]
    pub fn suggested_row(&self) -> Option<&BenchmarkProfileResult> {
        match self.matrix.as_ref().and_then(|m| m.sweet_spot.as_ref()) {
            Some(spec) => self.results.iter().find(|r| r.matches_spec(spec)),
            None => self.results.iter().find(|r| {
                !r.is_beta
                    && r.format == self.recommendation.format
                    && r.level == self.recommendation.level
            }),
        }
    }

    #[must_use]
    pub fn suggested_label(&self) -> String {
        match &self.matrix {
            Some(_) => self.suggested_row().map(|r| r.label.clone()),
            None => None,
        }
        .unwrap_or_else(|| {
            format_profile_label(self.recommendation.format, self.recommendation.level)
        })
    }
}

/// Input parameters for a compression benchmark run.
#[derive(Debug, Clone)]
pub struct CompressionBenchmarkRequest {
    pub sample_mib: u64,
    pub projected_db_gb: u64,
    pub threads: u8,
    pub priority: CompressionPriority,
    pub encrypted: bool,
    pub job_id: Option<String>,
    pub job_name: Option<String>,
    pub server_name: String,
    /// CLI-only path to an existing local backup file to slice read-only (never accepted over HTTP).
    pub sample_file: Option<PathBuf>,
    pub profiles: Vec<BenchmarkProfileSpec>,
    /// Optional LZLab adapter used for `.lzf` and `.lzl` benchmark rows.
    pub lzlab: Option<LzLabArchiver>,
    /// When `true` and `lzlab` is `Some`, appends the standard LZLab comparison matrix (Zstd 2 / Fast 1 / LZ4).
    pub include_lzlab: bool,
    /// Measures the matrix of methods and levels instead of `profiles`.
    pub full: bool,
    /// Limits a full benchmark to the settings that are worth considering for most databases.
    pub common_only: bool,
    /// The setting of the job; always measured by a full benchmark.
    pub current: Option<BenchmarkProfileSpec>,
    /// Describes the backup behind `sample_file` when DB2WORM took the sample itself.
    pub real_backup: Option<RealBackupInfo>,
    /// Finds the thread count itself instead of using `threads` (full benchmark only).
    pub auto_threads: bool,
    /// Upload speed entered by hand in Mbit/s; replaces a measured one.
    pub upload_mbit_s: Option<f64>,
}

/// Progress reports and cancellation of a benchmark run.
#[derive(Default)]
pub struct BenchmarkControl<'a> {
    pub cancel: Option<&'a crate::JobCancelHandle>,
    pub on_progress: Option<&'a (dyn Fn(String) + Send + Sync)>,
}

impl BenchmarkControl<'_> {
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel
            .is_some_and(crate::JobCancelHandle::is_cancelled)
    }

    pub(crate) fn report(&self, detail: String) {
        if let Some(report) = self.on_progress {
            report(detail);
        }
    }

    fn hooks(&self) -> ArchiveProgressHooks<'static> {
        ArchiveProgressHooks {
            cancel_flag: self.cancel.map(crate::JobCancelHandle::cancel_flag),
            cancel_notify: self.cancel.map(crate::JobCancelHandle::cancel_notify),
            ..ArchiveProgressHooks::default()
        }
    }
}

impl Default for CompressionBenchmarkRequest {
    fn default() -> Self {
        Self {
            sample_mib: DEFAULT_SAMPLE_MIB,
            projected_db_gb: DEFAULT_PROJECTED_DB_GB,
            threads: 2,
            priority: CompressionPriority::BelowNormal,
            encrypted: true,
            job_id: None,
            job_name: None,
            server_name: "DB2WORM-Server".to_string(),
            sample_file: None,
            profiles: default_benchmark_profiles(),
            lzlab: None,
            include_lzlab: false,
            full: false,
            common_only: false,
            current: None,
            real_backup: None,
            auto_threads: false,
            upload_mbit_s: None,
        }
    }
}

/// Validates benchmark request parameters against strict resource bounds.
pub fn validate_benchmark_request(
    req: &CompressionBenchmarkRequest,
    max_sample_mib: u64,
) -> Result<(), String> {
    if !(MIN_SAMPLE_MIB..=max_sample_mib).contains(&req.sample_mib) {
        return Err(format!(
            "sample_mib ({}) must be between {MIN_SAMPLE_MIB} and {max_sample_mib}",
            req.sample_mib
        ));
    }
    if !(MIN_PROJECTED_DB_GB..=MAX_PROJECTED_DB_GB).contains(&req.projected_db_gb) {
        return Err(format!(
            "projected_db_gb ({}) must be between {MIN_PROJECTED_DB_GB} and {MAX_PROJECTED_DB_GB}",
            req.projected_db_gb
        ));
    }
    if !(1..=16).contains(&req.threads) {
        return Err(format!(
            "threads ({}) must be between 1 and 16",
            req.threads
        ));
    }
    if let Some(mbit) = req.upload_mbit_s {
        manual_upload_speed(mbit)?;
    }
    if req.profiles.is_empty() && !req.full {
        return Err("at least one compression profile is required".to_string());
    }
    for p in &req.profiles {
        match p.format {
            ArchiveFormat::SevenZip | ArchiveFormat::Zip => {
                if p.level > 9 {
                    return Err(format!(
                        "benchmark compression level {} out of range (0..=9)",
                        p.level
                    ));
                }
            }
            ArchiveFormat::LzLab => {
                let codec = p.lzlab_codec.unwrap_or_default();
                let prof = p.lzlab_profile.unwrap_or_default();
                if let Some(conflict) = prof.codec_conflict(codec) {
                    return Err(conflict.to_string());
                }
                if prof == LzLabProfile::Hybrid
                    && (codec != LzLabCodec::Zstd
                        || p.level != db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL)
                {
                    return Err(format!(
                        "LZLab 'hybrid' profile requires Zstandard level {} (default)",
                        db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL
                    ));
                }
                if codec == LzLabCodec::Zstd
                    && !(LZLAB_MIN_ZSTD_LEVEL..=LZLAB_MAX_ZSTD_LEVEL).contains(&p.level)
                {
                    return Err(format!(
                        "LZLab benchmark Zstandard level {} out of range ({LZLAB_MIN_ZSTD_LEVEL}..={LZLAB_MAX_ZSTD_LEVEL})",
                        p.level
                    ));
                }
            }
            ArchiveFormat::None => {
                return Err(format!(
                    "unsupported benchmark format '{:?}' (expected seven_zip, zip, or lz_lab)",
                    p.format
                ));
            }
        }
        if let Some(k) = p.parity_k
            && !is_valid_lzlab_parity_k(k)
        {
            return Err(format!(
                "LZLab benchmark parity K must be 8, 16, 32, or 64 (got {k})"
            ));
        }
    }
    Ok(())
}

const FIRST_NAMES: [&str; 16] = [
    "Anna",
    "Bernd",
    "Claudia",
    "Dieter",
    "Elif",
    "Frank",
    "Greta",
    "Hannes",
    "Ines",
    "Jürgen",
    "Katharina",
    "Lukas",
    "Mehmet",
    "Nora",
    "Oliver",
    "Petra",
];
const LAST_NAMES: [&str; 16] = [
    "Schmidt",
    "Müller",
    "Yılmaz",
    "Hoffmann",
    "Wagner",
    "Kowalski",
    "Becker",
    "Schulz",
    "Krüger",
    "Hartmann",
    "Lange",
    "Vogel",
    "Friedrich",
    "Keller",
    "Günther",
    "Weiß",
];
const PRODUCT_WORDS: [&str; 24] = [
    "Kabel",
    "Adapter",
    "schwarz",
    "Edelstahl",
    "Schraube",
    "Set",
    "Halter",
    "klein",
    "groß",
    "Lampe",
    "LED",
    "Filter",
    "Ersatzteil",
    "Original",
    "Dichtung",
    "weiß",
    "Motor",
    "Pumpe",
    "Rohr",
    "flexibel",
    "Gehäuse",
    "Aluminium",
    "Sensor",
    "Batterie",
];

/// Small xorshift generator: the sample must be the same on every server.
struct SampleRng(u64);

impl SampleRng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, limit: u64) -> u64 {
        (self.next() >> 16) % limit
    }

    fn pick(&mut self, words: &[&'static str]) -> &'static str {
        words[self.below(words.len() as u64) as usize]
    }
}

fn push_utf16(row: &mut Vec<u8>, text: &str) {
    row.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
}

/// Writes a sample that is laid out like the data files of SQL Server: 8 KiB pages with header, rows
/// and slot array, filled with order lines, addresses and articles in UTF-16, index keys, GUIDs and
/// images. Profiles and levels differ on it, unlike on [`generate_realistic_db_sample`], whose
/// numbers older runs were measured with.
pub fn generate_sql_sample(path: &Path, size_bytes: u64) -> Result<(), String> {
    const PAGE_HEADER: usize = 96;
    let file = File::create(path).map_err(|e| format!("create sample file: {e}"))?;
    let mut file = std::io::BufWriter::with_capacity(MIB as usize, file);
    let mut rng = SampleRng(0x5EED_2026_1223_CAFE);
    let mut page = [0u8; SAMPLE_PAGE_BYTES];
    let mut row = Vec::with_capacity(512);
    let mut row_id: u32 = 100_000;
    let mut clock: u32 = 40_000_000;
    let mut table = 0u64;
    let mut written = 0u64;
    let mut page_no: u32 = 0;
    while written < size_bytes {
        // Tables are stored in extents of eight pages.
        if page_no.is_multiple_of(8) {
            table = rng.below(20);
        }
        page.fill(0);
        page[0] = 1;
        page[1] = if table < 16 { 1 } else { 2 };
        page[24..28].copy_from_slice(&((table as u32 + 1) * 7_919).to_le_bytes());
        page[32..36].copy_from_slice(&page_no.to_le_bytes());
        // Checksum of the page.
        page[60..64].copy_from_slice(&(rng.next() as u32).to_le_bytes());
        let mut slots: usize = 0;
        let mut pos = PAGE_HEADER;
        // Pages are rarely full; a few are empty.
        let fill = if rng.below(25) == 0 {
            0
        } else {
            70 + rng.below(31) as usize
        };
        let limit = PAGE_HEADER + (SAMPLE_PAGE_BYTES - PAGE_HEADER) * fill / 100;
        loop {
            row.clear();
            row_id = row_id.wrapping_add(1);
            match table {
                // Order lines: mostly numbers.
                0..=7 => {
                    clock = clock.wrapping_add(rng.below(90) as u32);
                    row.extend([0x10, 0x00, 0x34, 0x00]);
                    row.extend(row_id.to_le_bytes());
                    row.extend((row_id / 3).to_le_bytes());
                    row.extend((rng.below(60_000) as u32).to_le_bytes());
                    row.extend(clock.to_le_bytes());
                    row.extend((46_000 + clock / 86_400).to_le_bytes());
                    row.extend(((rng.below(400) * 50 + 99) as i64 * 100).to_le_bytes());
                    row.extend((1 + rng.below(6) as u32).to_le_bytes());
                    row.extend([19, rng.below(4) as u8, 0, 0, 0x09, 0, 0, 0]);
                }
                // Customers with addresses.
                8..=11 => {
                    row.extend([0x30, 0x00, 0x10, 0x00]);
                    row.extend(row_id.to_le_bytes());
                    row.extend((10_000 + rng.below(89_000) as u32).to_le_bytes());
                    let first = rng.pick(&FIRST_NAMES);
                    let last = rng.pick(&LAST_NAMES);
                    push_utf16(&mut row, first);
                    push_utf16(&mut row, last);
                    push_utf16(&mut row, &format!("{last}straße {}", 1 + rng.below(180)));
                    push_utf16(
                        &mut row,
                        &format!("{first}.{last}{}@example.com", rng.below(999)),
                    );
                    push_utf16(
                        &mut row,
                        &format!("+49 {}", 1_500_000_000 + rng.below(199_999_999)),
                    );
                }
                // Articles with descriptions and a GUID.
                12..=14 => {
                    row.extend([0x30, 0x00, 0x20, 0x00]);
                    row.extend(row_id.to_le_bytes());
                    row.extend(rng.next().to_le_bytes());
                    row.extend(rng.next().to_le_bytes());
                    push_utf16(&mut row, &format!("ART-{:06}", rng.below(400_000)));
                    for _ in 0..6 + rng.below(14) {
                        push_utf16(&mut row, rng.pick(&PRODUCT_WORDS));
                        push_utf16(&mut row, " ");
                    }
                }
                // Images and other data that is compressed already.
                15 => {
                    while row.len() < 1_000 {
                        row.extend(rng.next().to_le_bytes());
                    }
                }
                // Index pages: a sorted key and the row it points to.
                _ => {
                    row.push(0x16);
                    row.extend(row_id.to_le_bytes());
                    row.extend((rng.below(3_000_000) as u32).to_le_bytes());
                    row.extend([1, 0, (row_id % 200) as u8, 0]);
                }
            }
            slots += 1;
            let slot_at = SAMPLE_PAGE_BYTES - 2 * slots;
            if pos + row.len() > limit.min(slot_at) {
                break;
            }
            page[pos..pos + row.len()].copy_from_slice(&row);
            page[slot_at..slot_at + 2].copy_from_slice(&(pos as u16).to_le_bytes());
            pos += row.len();
        }
        page[22..24].copy_from_slice(&((slots - 1) as u16).to_le_bytes());
        let to_write = (size_bytes - written).min(SAMPLE_PAGE_BYTES as u64) as usize;
        file.write_all(&page[..to_write])
            .map_err(|e| format!("write sample page: {e}"))?;
        written += to_write as u64;
        page_no += 1;
    }
    file.flush().map_err(|e| format!("flush sample file: {e}"))
}

/// Upload speed entered by hand.
pub fn manual_upload_speed(mbit_s: f64) -> Result<UploadSpeedEstimate, String> {
    if !(1.0..=MAX_UPLOAD_MBIT_S).contains(&mbit_s) {
        return Err(format!(
            "upload_mbit_s ({mbit_s}) must be between 1 and {MAX_UPLOAD_MBIT_S:.0}"
        ));
    }
    Ok(UploadSpeedEstimate {
        mb_per_sec: mbit_s / 8.0,
        source: UploadSpeedSource::Manual,
        measured_at_utc: Utc::now(),
    })
}

/// Streams a deterministic realistic database page sample (8 KiB pages: 50% relational text/numeric,
/// 25% B-tree index/integer pages, 25% pseudo-random GUID/blob entropy) in ~64 KiB peak RAM.
pub fn generate_realistic_db_sample(path: &Path, size_bytes: u64) -> Result<(), String> {
    if size_bytes == 0 {
        return Err("sample size must be > 0 bytes".to_string());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create sample dir: {e}"))?;
    }
    let mut file = File::create(path).map_err(|e| format!("create sample file: {e}"))?;
    let mut page = [0u8; SAMPLE_PAGE_BYTES];
    let mut state: u64 = 0x5EED_2026_1219_CAFE;
    let mut written: u64 = 0;
    let mut page_idx: u64 = 0;

    while written < size_bytes {
        match page_idx % 4 {
            0 | 1 => {
                // Relational row page: structured invoice/customer text + repeating SQL slack bytes.
                let header = format!(
                    "PAGE:{page_idx:08}|TABLE:dbo.Orders|TENANT:ACME_GMBH|STATUS:PAID|CURRENCY:EUR|"
                );
                let mut cursor = 0usize;
                while cursor < SAMPLE_PAGE_BYTES {
                    let row = format!(
                        "{header}ID={};AMOUNT={}.{:02};SKU=ART-{:05};NOTE=Standard invoice booking        \n",
                        page_idx.wrapping_mul(100) + cursor as u64,
                        (page_idx.wrapping_mul(17) + cursor as u64) % 9500,
                        cursor % 100,
                        (page_idx + cursor as u64) % 50_000
                    );
                    let bytes = row.as_bytes();
                    let take = bytes.len().min(SAMPLE_PAGE_BYTES - cursor);
                    page[cursor..cursor + take].copy_from_slice(&bytes[..take]);
                    cursor += take;
                }
            }
            2 => {
                // B-tree index/numeric page: monotonic keys, timestamps, and sparse zero padding.
                page.fill(0);
                let mut pos = 0usize;
                while pos + 16 <= SAMPLE_PAGE_BYTES {
                    let key = page_idx.wrapping_mul(512) + (pos / 16) as u64;
                    let slot_page = (key / 7).wrapping_add(1024);
                    page[pos..pos + 8].copy_from_slice(&key.to_le_bytes());
                    page[pos + 8..pos + 16].copy_from_slice(&slot_page.to_le_bytes());
                    pos += 32;
                }
            }
            _ => {
                // Pseudo-random GUID / compressed attachment / encrypted column page.
                for chunk in page.as_chunks_mut::<8>().0 {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    chunk.copy_from_slice(&state.to_le_bytes());
                }
            }
        }
        let to_write = (size_bytes - written).min(SAMPLE_PAGE_BYTES as u64) as usize;
        file.write_all(&page[..to_write])
            .map_err(|e| format!("write sample page: {e}"))?;
        written += to_write as u64;
        page_idx += 1;
    }
    file.flush()
        .map_err(|e| format!("flush sample file: {e}"))?;
    Ok(())
}

/// Streams at most `max_bytes` from an existing regular non-empty file read-only into `dst`.
/// Takes blocks spread evenly over the file: the start of a backup says little about the rest.
/// Returns `(copied_bytes, basename)`.
pub fn copy_sample_slice(src: &Path, dst: &Path, max_bytes: u64) -> Result<(u64, String), String> {
    let meta = fs::metadata(src).map_err(|e| format!("stat sample file: {e}"))?;
    if !meta.is_file() {
        return Err("sample file path must be a regular file".to_string());
    }
    if meta.len() == 0 {
        return Err("sample file is empty".to_string());
    }
    let file_name = src
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("sample.bak")
        .to_string();
    let mut reader = File::open(src).map_err(|e| format!("open sample file: {e}"))?;
    let mut writer = File::create(dst).map_err(|e| format!("create sample slice: {e}"))?;
    let mut buf = vec![0u8; IO_SLICE_BYTES];
    let limit = meta.len().min(max_bytes);
    let last_block = limit.div_ceil(SAMPLE_BLOCK_BYTES).saturating_sub(1);
    let skipped = meta.len() - limit;
    let mut copied: u64 = 0;

    while copied < limit {
        if copied.is_multiple_of(SAMPLE_BLOCK_BYTES) && last_block > 0 {
            let block = copied / SAMPLE_BLOCK_BYTES;
            let gap = (u128::from(skipped) * u128::from(block) / u128::from(last_block)) as u64;
            // Whole pages, so that the sample looks like a backup to the block filters.
            let gap = gap - gap % SAMPLE_PAGE_BYTES as u64;
            reader
                .seek(SeekFrom::Start(copied + gap))
                .map_err(|e| format!("seek in sample file: {e}"))?;
        }
        let want = (limit - copied).min(buf.len() as u64) as usize;
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| format!("read sample file: {e}"))?;
        if n == 0 {
            break;
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| format!("write sample slice: {e}"))?;
        copied += n as u64;
    }
    writer
        .flush()
        .map_err(|e| format!("flush sample slice: {e}"))?;
    Ok((copied, file_name))
}

/// Formats a human-readable profile label such as `"7z L3"`, `"zip L1"`, or `"LZLab L2"`.
#[must_use]
pub fn format_profile_label(format: ArchiveFormat, level: u8) -> String {
    let prefix = match format {
        ArchiveFormat::SevenZip => "7z",
        ArchiveFormat::Zip => "zip",
        ArchiveFormat::None => "none",
        ArchiveFormat::LzLab => "LZLab",
    };
    format!("{prefix} L{level}")
}

/// Formats a rich label for a `BenchmarkProfileSpec`, including LZLab profile, codec & parity K tags.
#[must_use]
pub fn format_spec_label(spec: &BenchmarkProfileSpec) -> String {
    match spec.format {
        ArchiveFormat::LzLab => {
            let prof = spec.lzlab_profile.unwrap_or_default().as_str();
            let codec = spec.lzlab_codec.unwrap_or_default();
            let k = spec.parity_k.unwrap_or(LZLAB_DEFAULT_PARITY_K);
            match codec {
                LzLabCodec::Zstd => format!("LZLab {prof} Zstd L{} +K{k}", spec.level),
                LzLabCodec::ZstdFast1 => format!("LZLab {prof} Fast1 +K{k}"),
                LzLabCodec::Lz4 => format!("LZLab {prof} LZ4 +K{k}"),
            }
        }
        _ => {
            let base = format_profile_label(spec.format, spec.level);
            if let Some(k) = spec.parity_k {
                format!("{base} +.lzf K{k}")
            } else {
                base
            }
        }
    }
}

/// Computes compression ratio, savings, throughput, and full-DB projections from one measured run.
#[must_use]
pub fn compute_profile_metrics(
    format: ArchiveFormat,
    level: u8,
    sample_bytes: u64,
    archive_bytes: u64,
    duration_ms: u64,
    projected_db_gb: u64,
) -> BenchmarkProfileResult {
    let safe_sample = sample_bytes.max(1) as f64;
    let safe_ms = duration_ms.max(1) as f64;
    let ratio = archive_bytes as f64 / safe_sample;
    let ratio_pct = ratio * 100.0;
    let savings_pct = (1.0 - ratio) * 100.0;
    let throughput = (safe_sample / MIB as f64) / (safe_ms / 1000.0);
    let projected_db_mib = projected_db_gb as f64 * 1024.0;
    let projected_archive_gb = projected_db_gb as f64 * ratio;
    let projected_minutes = (projected_db_mib / throughput.max(0.01)) / 60.0;
    let exceeds_timeout_budget = projected_minutes >= TIMEOUT_WARNING_MINUTES;

    BenchmarkProfileResult {
        format,
        level,
        label: format_profile_label(format, level),
        archive_size_bytes: archive_bytes,
        compression_ratio_percent: ratio_pct,
        space_savings_percent: savings_pct,
        duration_ms,
        throughput_mib_per_sec: throughput,
        projected_archive_gb,
        projected_duration_minutes: projected_minutes,
        exceeds_timeout_budget,
        is_beta: format == ArchiveFormat::LzLab,
        can_encrypt: format != ArchiveFormat::LzLab,
        lzlab_profile: None,
        lzlab_codec: None,
        parity_k: None,
        sidecar_size_bytes: 0,
        audit_ms: 0,
        threads: None,
        cpu_percent: None,
    }
}

/// Selects the best profile maximizing space savings within `RECOMMENDATION_MAX_MINUTES`,
/// falling back to the fastest profile if every tested option exceeds that runtime target.
#[must_use]
pub fn select_recommendation(
    results: &[BenchmarkProfileResult],
    projected_db_gb: u64,
) -> BenchmarkRecommendation {
    let fallback = BenchmarkRecommendation {
        format: ArchiveFormat::SevenZip,
        level: 3,
        reason_en: "Default recommendation (no benchmark results available).".to_string(),
        reason_de: "Standard-Empfehlung (keine Benchmark-Ergebnisse vorhanden).".to_string(),
    };
    let Some(first) = results.first() else {
        return fallback;
    };
    // Leave LZLab rows out of the automatic recommendation. They are displayed side-by-side,
    // and choosing them stays a decision of the operator.
    let stable_pool: Vec<&BenchmarkProfileResult> = results.iter().filter(|r| !r.is_beta).collect();
    let candidates: Vec<&BenchmarkProfileResult> = if stable_pool.is_empty() {
        results.iter().collect()
    } else {
        stable_pool
    };

    let within_budget: Vec<&BenchmarkProfileResult> = candidates
        .iter()
        .copied()
        .filter(|r| r.projected_duration_minutes <= RECOMMENDATION_MAX_MINUTES)
        .collect();

    if let Some(best_savings) = within_budget.iter().copied().max_by(|a, b| {
        a.space_savings_percent
            .total_cmp(&b.space_savings_percent)
            .then_with(|| b.duration_ms.cmp(&a.duration_ms))
    }) {
        // Practical time/size sweet-spot: if a faster profile achieves virtually identical space
        // savings (within 1.5 percentage points) while running >= 20% faster AND saving >= 2 min
        // (e.g. `7z L1` 71.9% in 42 min vs `7z L3` 72.0% in 69 min on a 140 GiB DB), recommend
        // the faster profile so large production backup windows stay lean.
        const NEAR_OPTIMAL_SAVINGS_MARGIN_PCT: f64 = 1.5;
        const FASTER_RUNTIME_RATIO_THRESHOLD: f64 = 0.80;
        const MIN_MINUTES_SAVED_FOR_SPEED_PREFERENCE: f64 = 2.0;

        if let Some(sweet_spot) = within_budget
            .iter()
            .copied()
            .filter(|r| {
                (r.format != best_savings.format || r.level != best_savings.level)
                    && r.space_savings_percent
                        >= best_savings.space_savings_percent - NEAR_OPTIMAL_SAVINGS_MARGIN_PCT
                    && r.projected_duration_minutes
                        <= best_savings.projected_duration_minutes * FASTER_RUNTIME_RATIO_THRESHOLD
                    && (best_savings.projected_duration_minutes - r.projected_duration_minutes)
                        >= MIN_MINUTES_SAVED_FOR_SPEED_PREFERENCE
            })
            .min_by(|a, b| {
                a.projected_duration_minutes
                    .total_cmp(&b.projected_duration_minutes)
                    .then_with(|| b.space_savings_percent.total_cmp(&a.space_savings_percent))
            })
        {
            let saved_min = (best_savings.projected_duration_minutes
                - sweet_spot.projected_duration_minutes)
                .max(0.0);
            let savings_diff_pp =
                (best_savings.space_savings_percent - sweet_spot.space_savings_percent).max(0.0);
            return BenchmarkRecommendation {
                format: sweet_spot.format,
                level: sweet_spot.level,
                reason_en: format!(
                    "Best speed/size balance ({:.1}% savings, ~{:.1} GiB, ~{:.0} min for {projected_db_gb} GiB) — saves ~{:.0} min vs {} ({:.1}% savings) for only {:.1} pp size difference.",
                    sweet_spot.space_savings_percent,
                    sweet_spot.projected_archive_gb,
                    sweet_spot.projected_duration_minutes,
                    saved_min,
                    best_savings.label,
                    best_savings.space_savings_percent,
                    savings_diff_pp
                ),
                reason_de: format!(
                    "Bestes Zeit-/Größen-Verhältnis ({:.1}% Ersparnis, ~{:.1} GiB, ~{:.0} Min. für {projected_db_gb} GiB) — spart ~{:.0} Min. ggü. {} ({:.1}% Ersparnis) bei nur {:.1} Prozentpunkten Größenunterschied.",
                    sweet_spot.space_savings_percent,
                    sweet_spot.projected_archive_gb,
                    sweet_spot.projected_duration_minutes,
                    saved_min,
                    best_savings.label,
                    best_savings.space_savings_percent,
                    savings_diff_pp
                ),
            };
        }

        return BenchmarkRecommendation {
            format: best_savings.format,
            level: best_savings.level,
            reason_en: format!(
                "Best savings ({:.1}%) within {:.0} min target for {projected_db_gb} GiB (~{:.1} GiB archive, ~{:.0} min).",
                best_savings.space_savings_percent,
                RECOMMENDATION_MAX_MINUTES,
                best_savings.projected_archive_gb,
                best_savings.projected_duration_minutes
            ),
            reason_de: format!(
                "Beste Ersparnis ({:.1}%) innerhalb von {:.0} Min. Ziel für {projected_db_gb} GiB (~{:.1} GiB Archiv, ~{:.0} Min.).",
                best_savings.space_savings_percent,
                RECOMMENDATION_MAX_MINUTES,
                best_savings.projected_archive_gb,
                best_savings.projected_duration_minutes
            ),
        };
    }

    let fastest = candidates
        .into_iter()
        .min_by_key(|r| r.duration_ms)
        .unwrap_or(first);
    BenchmarkRecommendation {
        format: fastest.format,
        level: fastest.level,
        reason_en: format!(
            "All profiles exceed {:.0} min for {projected_db_gb} GiB; fastest option is {} (~{:.0} min, {:.1}% savings).",
            RECOMMENDATION_MAX_MINUTES,
            fastest.label,
            fastest.projected_duration_minutes,
            fastest.space_savings_percent
        ),
        reason_de: format!(
            "Alle Stufen liegen über {:.0} Min. für {projected_db_gb} GiB; schnellste Option ist {} (~{:.0} Min., {:.1}% Ersparnis).",
            RECOMMENDATION_MAX_MINUTES,
            fastest.label,
            fastest.projected_duration_minutes,
            fastest.space_savings_percent
        ),
    }
}

impl BenchmarkProfileResult {
    /// `true` when this row was measured with exactly the settings in `spec`.
    #[must_use]
    pub fn matches_spec(&self, spec: &BenchmarkProfileSpec) -> bool {
        self.spec() == *spec
    }

    /// The settings this row was measured with.
    #[must_use]
    pub fn spec(&self) -> BenchmarkProfileSpec {
        BenchmarkProfileSpec {
            format: self.format,
            level: self.level,
            lzlab_profile: self.lzlab_profile,
            lzlab_codec: self.lzlab_codec,
            parity_k: self.parity_k,
        }
    }

    fn set_duration(&mut self, duration_ms: u64, sample_bytes: u64, projected_db_gb: u64) {
        let timed = compute_profile_metrics(
            self.format,
            self.level,
            sample_bytes,
            self.archive_size_bytes,
            duration_ms,
            projected_db_gb,
        );
        self.duration_ms = duration_ms;
        self.throughput_mib_per_sec = timed.throughput_mib_per_sec;
        self.projected_duration_minutes = timed.projected_duration_minutes;
        self.exceeds_timeout_budget = timed.exceeds_timeout_budget;
    }

    /// Projected minutes for packing plus upload. Without a known speed only packing counts.
    fn total_minutes(&self, speed: Option<&UploadSpeedEstimate>) -> f64 {
        self.projected_duration_minutes
            + speed.map_or(0.0, |s| s.minutes_for_gib(self.projected_archive_gb))
    }

    /// "packing ~17 min + upload ~22 min = ~39 min" in English and German.
    fn describe_total(&self, speed: Option<&UploadSpeedEstimate>) -> (String, String) {
        let pack = self.projected_duration_minutes;
        let Some(speed) = speed else {
            return (
                format!("packing ~{pack:.0} min"),
                format!("Packen ~{pack:.0} Min."),
            );
        };
        let upload = speed.minutes_for_gib(self.projected_archive_gb);
        let total = self.total_minutes(Some(speed));
        (
            format!("packing ~{pack:.0} min + upload ~{upload:.0} min = ~{total:.0} min"),
            format!("Packen ~{pack:.0} Min. + Upload ~{upload:.0} Min. = ~{total:.0} Min."),
        )
    }
}

/// Totals this close to the best one count as equally fast. A repeated run differs by as much.
const EQUALLY_FAST_FACTOR: f64 = 1.05;
/// Archives this close to the smallest one count as equally small.
pub(crate) const EQUALLY_SMALL_FACTOR: f64 = 1.01;
/// Without a known upload speed, larger archives than this are no candidates for the fastest
/// profile: their upload would eat up the time saved while packing.
pub(crate) const MAX_SIZE_FACTOR_WITHOUT_SPEED: f64 = 1.25;

/// Adds the upload time to `recommendation` and names the profile with the shortest total time.
///
/// Profiles that would hit the time limit of the archiver are never named. Among equally fast
/// profiles the smallest archive wins, then the order of measurement. Returns
/// `None` when the recommended profile is among the fastest, so nobody gives up encryption for a
/// minute.
#[must_use]
pub fn add_time_estimates(
    results: &[BenchmarkProfileResult],
    recommendation: &mut BenchmarkRecommendation,
    speed: Option<&UploadSpeedEstimate>,
) -> Option<FastestBenchmarkProfile> {
    let recommended = results.iter().find(|r| {
        !r.is_beta && r.format == recommendation.format && r.level == recommendation.level
    })?;
    let in_time = || results.iter().filter(|r| !r.exceeds_timeout_budget);
    let smallest_gb = in_time()
        .map(|r| r.projected_archive_gb)
        .fold(f64::INFINITY, f64::min);
    let candidates: Vec<&BenchmarkProfileResult> = in_time()
        .filter(|r| {
            speed.is_some() || r.projected_archive_gb <= smallest_gb * MAX_SIZE_FACTOR_WITHOUT_SPEED
        })
        .collect();
    let best_total = candidates
        .iter()
        .map(|r| r.total_minutes(speed))
        .fold(f64::INFINITY, f64::min);

    let (source_en, source_de) = match speed {
        Some(s) => {
            let (from_en, from_de) = match s.source {
                UploadSpeedSource::Backup => ("the last large backup", "letztes großes Backup"),
                UploadSpeedSource::Benchmark => ("the upload benchmark", "Upload-Benchmark"),
                UploadSpeedSource::Manual => ("your entry", "deine Angabe"),
            };
            (
                format!("Upload at {:.0} MB/s ({from_en}).", s.mb_per_sec),
                format!("Upload mit {:.0} MB/s ({from_de}).", s.mb_per_sec),
            )
        }
        None => (
            "Upload time unknown until a large backup or the upload benchmark has run.".to_string(),
            "Upload-Zeit unbekannt, bis ein großes Backup oder der Upload-Benchmark gelaufen ist."
                .to_string(),
        ),
    };
    let (time_en, time_de) = recommended.describe_total(speed);
    recommendation
        .reason_en
        .push_str(&format!(" Time: {time_en}. {source_en}"));
    recommendation
        .reason_de
        .push_str(&format!(" Zeit: {time_de} {source_de}"));

    let limit = best_total * EQUALLY_FAST_FACTOR;
    if recommended.total_minutes(speed) <= limit {
        return None;
    }
    let equally_fast: Vec<&BenchmarkProfileResult> = candidates
        .into_iter()
        .filter(|r| r.total_minutes(speed) <= limit)
        .collect();
    let smallest_fast_gb = equally_fast
        .iter()
        .map(|r| r.projected_archive_gb)
        .fold(f64::INFINITY, f64::min);
    let fastest = equally_fast
        .into_iter()
        .find(|r| r.projected_archive_gb <= smallest_fast_gb * EQUALLY_SMALL_FACTOR)?;

    let can_encrypt = fastest.can_encrypt || fastest.format != ArchiveFormat::LzLab;
    let saved = recommended.total_minutes(speed) - fastest.total_minutes(speed);
    let (time_en, time_de) = fastest.describe_total(speed);
    let (warning_en, warning_de) = if can_encrypt {
        ("", "")
    } else {
        (
            " Not encrypted: whoever can read the storage can read the backup. Encryption must be turned off for the job.",
            " Nicht verschlüsselt: Wer den Speicher lesen kann, kann das Backup lesen. Im Job muss die Verschlüsselung ausgeschaltet sein.",
        )
    };
    Some(FastestBenchmarkProfile {
        spec: fastest.spec(),
        label: fastest.label.clone(),
        can_encrypt,
        reason_en: format!(
            "Time: {time_en}, ~{:.1} GiB. Saves ~{saved:.0} min vs {}.{warning_en}",
            fastest.projected_archive_gb, recommended.label
        ),
        reason_de: format!(
            "Zeit: {time_de}, ~{:.1} GiB. Spart ~{saved:.0} Min. gegenüber {}.{warning_de}",
            fastest.projected_archive_gb, recommended.label
        ),
    })
}

/// Atomic JSON store persisting compression benchmark history (`compression_benchmarks.json`).
pub struct CompressionBenchmarkStore;

impl CompressionBenchmarkStore {
    #[must_use]
    pub fn file_path(data_dir: &Path) -> PathBuf {
        data_dir.join(COMPRESSION_BENCHMARKS_FILE)
    }

    /// Loads persisted records newest-first; returns an empty list if the file does not exist yet.
    pub fn load(data_dir: &Path) -> Result<Vec<CompressionBenchmarkRecord>, String> {
        let path = Self::file_path(data_dir);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let raw =
            fs::read_to_string(&path).map_err(|e| format!("read benchmark history file: {e}"))?;
        let records: Vec<CompressionBenchmarkRecord> =
            serde_json::from_str(&raw).map_err(|e| format!("parse benchmark history JSON: {e}"))?;
        Ok(records)
    }

    /// Explicit newest-first loader matching `UploadBenchmarkStore::load_newest_first` so callers
    /// never accidentally double-reverse compression history (`append_record` already prepends at index 0).
    pub fn load_newest_first(data_dir: &Path) -> Result<Vec<CompressionBenchmarkRecord>, String> {
        Self::load(data_dir)
    }

    /// Atomically writes `records` (truncated to `MAX_BENCHMARK_HISTORY_ENTRIES`).
    pub fn save(data_dir: &Path, records: &[CompressionBenchmarkRecord]) -> Result<(), String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("create benchmark data_dir: {e}"))?;
        let capped: Vec<&CompressionBenchmarkRecord> =
            records.iter().take(MAX_BENCHMARK_HISTORY_ENTRIES).collect();
        let json = serde_json::to_string_pretty(&capped)
            .map_err(|e| format!("serialize benchmark history JSON: {e}"))?;
        let path = Self::file_path(data_dir);
        let tmp = data_dir.join(format!(
            ".{COMPRESSION_BENCHMARKS_FILE}.{}.tmp",
            OperationId::new()
        ));
        {
            let mut f =
                File::create(&tmp).map_err(|e| format!("create temp benchmark history: {e}"))?;
            f.write_all(json.as_bytes())
                .map_err(|e| format!("write temp benchmark history: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync temp benchmark history: {e}"))?;
        }
        atomic_replace_file(&tmp, &path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("replace benchmark history file: {e}")
        })?;
        Ok(())
    }

    /// Prepends `record`, caps history at `MAX_BENCHMARK_HISTORY_ENTRIES`, and persists atomically.
    pub fn append_record(
        data_dir: &Path,
        record: CompressionBenchmarkRecord,
    ) -> Result<(), String> {
        let _guard = STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut records = Self::load(data_dir)?;
        records.insert(0, record);
        records.truncate(MAX_BENCHMARK_HISTORY_ENTRIES);
        Self::save(data_dir, &records)
    }

    /// Marks which format & level the operator selected from historical benchmark `benchmark_id`.
    pub fn mark_chosen(
        data_dir: &Path,
        benchmark_id: OperationId,
        format: ArchiveFormat,
        level: u8,
        job_id: Option<String>,
        job_name: Option<String>,
    ) -> Result<CompressionBenchmarkRecord, String> {
        Self::mark_chosen_by_id(
            data_dir,
            &benchmark_id.to_string(),
            format,
            level,
            job_id,
            job_name,
        )
    }

    /// String-ID variant avoiding untrusted JSON deserialization in HTTP handlers.
    pub fn mark_chosen_by_id(
        data_dir: &Path,
        benchmark_id: &str,
        format: ArchiveFormat,
        level: u8,
        job_id: Option<String>,
        job_name: Option<String>,
    ) -> Result<CompressionBenchmarkRecord, String> {
        Self::mark_chosen_by_id_with_options(
            data_dir,
            benchmark_id,
            format,
            level,
            None,
            None,
            None,
            job_id,
            job_name,
        )
    }

    /// Extended string-ID variant preserving optional LZLab profile, codec & parity-K selection.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_chosen_by_id_with_options(
        data_dir: &Path,
        benchmark_id: &str,
        format: ArchiveFormat,
        level: u8,
        lzlab_profile: Option<LzLabProfile>,
        lzlab_codec: Option<LzLabCodec>,
        parity_k: Option<u8>,
        job_id: Option<String>,
        job_name: Option<String>,
    ) -> Result<CompressionBenchmarkRecord, String> {
        let trimmed = benchmark_id.trim();
        if trimmed.len() != 26 || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err("Invalid benchmark_id".to_string());
        }
        let eff_codec = lzlab_codec.unwrap_or_default();
        let eff_profile = lzlab_profile.unwrap_or_default();
        if format == ArchiveFormat::LzLab
            && let Some(conflict) = eff_profile.codec_conflict(eff_codec)
        {
            return Err(conflict.to_string());
        }
        if format == ArchiveFormat::LzLab
            && eff_profile == LzLabProfile::Hybrid
            && (eff_codec != LzLabCodec::Zstd || level != db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL)
        {
            return Err(format!(
                "LZLab 'hybrid' profile requires Zstandard level {} (default)",
                db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL
            ));
        }
        let max_level = if format == ArchiveFormat::LzLab {
            LZLAB_MAX_ZSTD_LEVEL
        } else {
            9
        };
        if level > max_level
            || (format == ArchiveFormat::LzLab
                && eff_codec == LzLabCodec::Zstd
                && level < LZLAB_MIN_ZSTD_LEVEL)
        {
            return Err(format!("compression level {level} out of range"));
        }
        if let Some(k) = parity_k
            && !is_valid_lzlab_parity_k(k)
        {
            return Err(format!("LZLab parity K must be 8, 16, 32, or 64 (got {k})"));
        }
        let _guard = STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut records = Self::load(data_dir)?;
        let Some(entry) = records
            .iter_mut()
            .find(|r| r.id.to_string().eq_ignore_ascii_case(trimmed))
        else {
            return Err(format!("benchmark record '{trimmed}' not found"));
        };
        entry.chosen = Some(ChosenBenchmarkSetting {
            format,
            level,
            lzlab_profile: if format == ArchiveFormat::LzLab {
                Some(eff_profile)
            } else {
                None
            },
            lzlab_codec: if format == ArchiveFormat::LzLab {
                Some(eff_codec)
            } else {
                None
            },
            parity_k,
            job_id,
            job_name,
            chosen_at_utc: Utc::now(),
        });
        let updated = entry.clone();
        Self::save(data_dir, &records)?;
        Ok(updated)
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// At least a fifth of the measured time stays: on a tiny sample both numbers are mostly chance.
fn without_startup(duration_ms: u64, startup_ms: u64) -> u64 {
    duration_ms
        .saturating_sub(startup_ms)
        .max(duration_ms / 5)
        .max(1)
}

/// The sample and the programs that pack it.
pub(crate) struct PackBench {
    work_dir: PathBuf,
    sample_path: PathBuf,
    sample_size_bytes: u64,
    projected_db_gb: u64,
    low_priority: bool,
    timeout: Duration,
    password: Option<SecretString>,
    lzlab: Option<LzLabArchiver>,
    lzlab_can_encrypt: bool,
    seven_zip: Option<SevenZipConfig>,
    /// Time in ms that a program needs whatever the size: process start, self-check, key derivation.
    startup_ms: Vec<(StartupKind, u64)>,
}

/// Runs with the same fixed cost: the archive format, and whether LZLab adds repair data to it.
type StartupKind = (ArchiveFormat, bool);

const fn startup_kind(spec: &BenchmarkProfileSpec) -> StartupKind {
    (spec.format, spec.parity_k.is_some())
}

impl PackBench {
    /// Measures how long the programs behind `specs` need for next to no data. Projected from a
    /// sample to a whole database, a start of 0.3 s would otherwise count thousands of times.
    async fn measure_startup(
        &mut self,
        specs: &[BenchmarkProfileSpec],
        threads: u8,
        control: &BenchmarkControl<'_>,
    ) -> Result<(), String> {
        let tiny_path = self.work_dir.join("startup_sample.bak");
        fs::write(&tiny_path, [0u8; SAMPLE_PAGE_BYTES])
            .map_err(|e| format!("create startup sample: {e}"))?;
        let sample_path = std::mem::replace(&mut self.sample_path, tiny_path);
        for spec in specs {
            let kind = startup_kind(spec);
            if self.startup_ms.iter().any(|(known, _)| *known == kind) {
                continue;
            }
            let probe = BenchmarkProfileSpec {
                parity_k: spec.parity_k,
                format: spec.format,
                ..PackFamily::of(spec.format).test_spec()
            };
            let mut fastest = u64::MAX;
            for _ in 0..2 {
                // A program that fails here fails again below, where the error is reported.
                if let Ok(run) = self.pack_once(&probe, threads, control).await {
                    fastest = fastest.min(run.duration_ms);
                }
            }
            if control.is_cancelled() {
                break;
            }
            self.startup_ms
                .push((kind, if fastest == u64::MAX { 0 } else { fastest }));
        }
        self.sample_path = sample_path;
        Ok(())
    }

    /// Packs the sample once with `spec`. The start of the program does not count.
    pub(crate) async fn measure(
        &self,
        spec: &BenchmarkProfileSpec,
        threads: u8,
        control: &BenchmarkControl<'_>,
    ) -> Result<BenchmarkProfileResult, String> {
        let mut result = self.pack_once(spec, threads, control).await?;
        let startup_ms = self
            .startup_ms
            .iter()
            .find(|(kind, _)| *kind == startup_kind(spec))
            .map_or(0, |(_, ms)| *ms);
        result.set_duration(
            without_startup(result.duration_ms, startup_ms),
            self.sample_size_bytes,
            self.projected_db_gb,
        );
        Ok(result)
    }

    /// Packs the sample once with `spec` and deletes the archive again.
    async fn pack_once(
        &self,
        spec: &BenchmarkProfileSpec,
        threads: u8,
        control: &BenchmarkControl<'_>,
    ) -> Result<BenchmarkProfileResult, String> {
        let hooks = control.hooks();
        if spec.format == ArchiveFormat::LzLab {
            let lz = self.lzlab.as_ref().ok_or_else(|| {
                "LZLab archiver unavailable for LZLab benchmark profile".to_string()
            })?;
            let mut lzlab_cfg = lz.config().clone();
            lzlab_cfg.max_threads = Some(threads);
            lzlab_cfg.command_timeout = self.timeout;
            let lz =
                LzLabArchiver::new(lzlab_cfg).map_err(|e| format!("init LZLab archiver: {e}"))?;
            let profile = spec.lzlab_profile.unwrap_or(LzLabProfile::Compact);
            let codec = spec.lzlab_codec.unwrap_or(LzLabCodec::Zstd);
            let k = spec.parity_k.unwrap_or(LZLAB_DEFAULT_PARITY_K);
            let out_lzl = self
                .work_dir
                .join(format!("out_{}_l{}.lzl", codec.as_str(), spec.level));
            let out_lzr = self
                .work_dir
                .join(format!("out_{}_l{}.lzr", codec.as_str(), spec.level));
            let started = Instant::now();
            let packed = lz
                .pack_verified_with_codec(
                    &self.sample_path,
                    &out_lzl,
                    &out_lzr,
                    profile,
                    codec,
                    spec.level,
                    k,
                    self.password.as_ref().filter(|_| self.lzlab_can_encrypt),
                    &hooks,
                )
                .await
                .map_err(|e| {
                    let _ = fs::remove_file(&out_lzl);
                    let _ = fs::remove_file(&out_lzr);
                    format!("benchmark profile {} failed: {e}", format_spec_label(spec))
                })?;
            // Opening the archive again takes as long for the whole database as for the sample.
            let duration_ms = (started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64)
                .saturating_sub(packed.reopen_duration_ms);
            let _ = fs::remove_file(&out_lzl);
            let _ = fs::remove_file(&out_lzr);

            let total_bytes = packed
                .archive_size_bytes
                .saturating_add(packed.sidecar_size_bytes);
            let mut m = compute_profile_metrics(
                ArchiveFormat::LzLab,
                spec.level,
                self.sample_size_bytes,
                total_bytes,
                duration_ms,
                self.projected_db_gb,
            );
            m.label = format_spec_label(spec);
            m.is_beta = true;
            m.can_encrypt = self.lzlab_can_encrypt;
            m.lzlab_profile = Some(profile);
            m.lzlab_codec = Some(codec);
            m.parity_k = Some(k);
            m.sidecar_size_bytes = packed.sidecar_size_bytes;
            m.audit_ms = packed
                .audit_duration_ms
                .saturating_sub(packed.reopen_duration_ms);
            return Ok(m);
        }

        let base_cfg = self
            .seven_zip
            .as_ref()
            .ok_or_else(|| "7-Zip config missing for 7z/zip benchmark profile".to_string())?;
        let mut cfg = base_cfg.clone();
        cfg.format = match spec.format {
            ArchiveFormat::Zip => ArchiveFormatKind::Zip,
            ArchiveFormat::SevenZip | ArchiveFormat::None | ArchiveFormat::LzLab => {
                ArchiveFormatKind::SevenZip
            }
        };
        cfg.compression_level = spec.level;
        cfg.max_threads = Some(threads);
        cfg.low_priority = self.low_priority;
        cfg.encrypt_headers = spec.format == ArchiveFormat::SevenZip;
        cfg.command_timeout = self.timeout;
        let archiver = SevenZipArchiver::new(cfg)
            .map_err(|e| format!("init archiver for {:?} L{}: {e}", spec.format, spec.level))?;

        let ext = match spec.format {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::SevenZip | ArchiveFormat::None | ArchiveFormat::LzLab => "7z",
        };
        let out_archive = self.work_dir.join(format!("out_l{}.{ext}", spec.level));
        let started = Instant::now();
        let packed = archiver
            .compress_files_with_hooks(
                &self.sample_path,
                &[],
                &out_archive,
                self.password.as_ref(),
                &hooks,
            )
            .await
            .map_err(|e| {
                let _ = fs::remove_file(&out_archive);
                format!("benchmark profile {} failed: {e}", format_spec_label(spec))
            })?;

        let mut total_bytes = packed.archive_size_bytes;
        let mut sidecar_bytes = 0u64;
        let mut audit_ms = 0u64;
        if let Some(k) = spec.parity_k {
            let lz = self.lzlab.as_ref().ok_or_else(|| {
                let _ = fs::remove_file(&out_archive);
                "LZLab archiver unavailable for .lzf benchmark profile".to_string()
            })?;
            let out_lzf = self.work_dir.join(format!("out_l{}.{ext}.lzf", spec.level));
            let sc = lz
                .protect_file(&out_archive, &out_lzf, k, &packed.archive_sha256, &hooks)
                .await
                .map_err(|e| {
                    let _ = fs::remove_file(&out_archive);
                    let _ = fs::remove_file(&out_lzf);
                    format!("benchmark profile {} failed: {e}", format_spec_label(spec))
                })?;
            let _ = fs::remove_file(&out_lzf);
            sidecar_bytes = sc.sidecar_size_bytes;
            audit_ms = sc.audit_duration_ms;
            total_bytes = total_bytes.saturating_add(sidecar_bytes);
        }
        let duration_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let _ = fs::remove_file(&out_archive);

        let mut m = compute_profile_metrics(
            spec.format,
            spec.level,
            self.sample_size_bytes,
            total_bytes,
            duration_ms,
            self.projected_db_gb,
        );
        m.label = format_spec_label(spec);
        m.is_beta = spec.parity_k.is_some();
        m.parity_k = spec.parity_k;
        m.sidecar_size_bytes = sidecar_bytes;
        m.audit_ms = audit_ms;
        Ok(m)
    }
}

/// Runs all requested compression profiles sequentially, deletes temporary archives immediately,
/// and appends the complete record (including 7-Zip version & hash prefix) to persistent history.
/// Without an entered upload speed only one that fits the storage and connection settings in `cfg`
/// is used.
pub async fn run_compression_benchmark(
    cfg: &DaemonConfig,
    req: &CompressionBenchmarkRequest,
) -> Result<CompressionBenchmarkRecord, String> {
    run_compression_benchmark_with_control(cfg, req, &BenchmarkControl::default()).await
}

/// Like [`run_compression_benchmark`], with progress reports and cancellation.
pub async fn run_compression_benchmark_with_control(
    cfg: &DaemonConfig,
    req: &CompressionBenchmarkRequest,
    control: &BenchmarkControl<'_>,
) -> Result<CompressionBenchmarkRecord, String> {
    let data_dir = cfg.data_dir.as_path();
    validate_benchmark_request(req, MAX_SAMPLE_MIB)?;
    let op_id = OperationId::new();
    // The sample can hold real, unencrypted data.
    let work_root = data_dir.join("benchmark_tmp");
    let work_dir = work_root.join(format!(
        "{}{op_id}",
        crate::pipeline::UPLOAD_BENCHMARK_TMP_PREFIX.as_str()
    ));
    for dir in [&work_root, &work_dir] {
        crate::secrets::create_private_dir_all(dir)
            .map_err(|e| format!("create benchmark work dir: {e}"))?;
    }
    let _cleanup = TempDirGuard(work_dir.clone());
    // The sample, its archive, and room for a second archive while a result is checked.
    let needed_bytes = req.sample_mib.saturating_mul(3 * MIB);
    let free_bytes = available_space_bytes(&work_dir).map_err(|e| e.to_string())?;
    if free_bytes < needed_bytes {
        return Err(format!(
            "The benchmark needs {} MiB of free space in the data directory, but only {} MiB are free. Choose a smaller sample or free up space.",
            needed_bytes / MIB,
            free_bytes / MIB
        ));
    }

    let mut effective_profiles = if req.full {
        let mut specs = crate::benchmark_matrix::seven_zip_specs();
        if req.common_only {
            specs.retain(crate::benchmark_matrix::is_common);
        }
        if let Some(current) = req.current
            && current.format != ArchiveFormat::LzLab
            && !specs.contains(&current)
        {
            specs.push(current);
        }
        specs
    } else {
        req.profiles.clone()
    };
    let wants_lzlab_profiles = (req.include_lzlab && req.lzlab.is_some())
        || effective_profiles
            .iter()
            .any(|p| p.format == ArchiveFormat::LzLab || p.parity_k.is_some());

    let mut lzlab_can_encrypt = false;
    let (lzlab_runner, lzlab_version, lzlab_sha256_prefix, lzlab_simd_path) =
        if wants_lzlab_profiles {
            let base_lz = req
                .lzlab
                .as_ref()
                .ok_or_else(|| crate::config::LZLAB_MISSING.to_string())?;
            let mut lcfg = base_lz.config().clone();
            lcfg.max_threads = Some(req.threads);
            lcfg.low_priority = matches!(
                req.priority,
                CompressionPriority::Low | CompressionPriority::BelowNormal
            );
            let lz = LzLabArchiver::new(lcfg).map_err(|e| format!("init LZLab archiver: {e}"))?;
            let st = ensure_lzlab_self_tested(data_dir, &lz).await?;
            lzlab_can_encrypt = st.capabilities.supports_encryption();
            if req.full {
                let mut specs = crate::benchmark_matrix::lzlab_specs(&st.capabilities);
                if req.common_only {
                    specs.retain(crate::benchmark_matrix::is_common);
                }
                if let Some(current) = req.current
                    && current.format == ArchiveFormat::LzLab
                    && !specs.contains(&current)
                {
                    specs.push(current);
                }
                specs.append(&mut effective_profiles);
                effective_profiles = specs;
            } else if req.include_lzlab {
                for lzlab_spec in lzlab_profiles_for_caps(&st.capabilities) {
                    if !effective_profiles.contains(&lzlab_spec) {
                        effective_profiles.push(lzlab_spec);
                    }
                }
            }
            let sha_pref: String = st.binary_sha256.chars().take(16).collect();
            (
                Some(lz),
                Some(st.capabilities.version.clone()),
                Some(sha_pref),
                Some(st.capabilities.simd_summary()),
            )
        } else {
            (None, None, None, None)
        };

    let needs_7z = effective_profiles
        .iter()
        .any(|p| matches!(p.format, ArchiveFormat::SevenZip | ArchiveFormat::Zip));

    let (base_cfg_opt, version_str, sha_prefix) = if needs_7z {
        let base_cfg =
            SevenZipConfig::discover().map_err(|e| format!("discover 7-Zip binary: {e}"))?;
        let base_archiver = SevenZipArchiver::new(base_cfg.clone())
            .map_err(|e| format!("init 7-Zip archiver: {e}"))?;
        let verify_archiver = base_archiver.clone();
        let full_sha = tokio::task::spawn_blocking(move || verify_archiver.verify_binary())
            .await
            .map_err(|e| format!("7-Zip verification task failed: {e}"))?
            .map_err(|e| format!("7-Zip binary verification failed: {e}"))?;
        let sha_prefix: String = full_sha.chars().take(16).collect();
        let version_str = match base_archiver.detect_version().await {
            Ok(Some((maj, min))) => format!("{maj}.{min:02}"),
            _ => "unknown".to_string(),
        };
        (Some(base_cfg), version_str, sha_prefix)
    } else {
        (None, "n/a".to_string(), String::new())
    };

    control.report("sample".to_string());
    let full = req.full;
    let sample_path = work_dir.join("benchmark_sample.bak");
    let max_bytes = req.sample_mib.saturating_mul(MIB);
    let (sample_size_bytes, sample_source) = match req.sample_file.clone() {
        Some(src) => {
            let dst = sample_path.clone();
            let (copied, fname) =
                tokio::task::spawn_blocking(move || copy_sample_slice(&src, &dst, max_bytes))
                    .await
                    .map_err(|e| format!("sample slice task failed: {e}"))??;
            let file_name = req
                .real_backup
                .as_ref()
                .map_or(fname, |b| b.database.clone());
            (copied, BenchmarkSampleSource::ExistingFile { file_name })
        }
        None => {
            let dst = sample_path.clone();
            tokio::task::spawn_blocking(move || {
                if full {
                    generate_sql_sample(&dst, max_bytes)
                } else {
                    generate_realistic_db_sample(&dst, max_bytes)
                }
            })
            .await
            .map_err(|e| format!("sample generation task failed: {e}"))??;
            (max_bytes, BenchmarkSampleSource::SyntheticDbPages)
        }
    };

    let ephemeral_pw = req
        .encrypted
        .then(|| SecretString::new(format!("{EPHEMERAL_BENCHMARK_KEY_PREFIX}{op_id}")));
    let mut tools = PackBench {
        work_dir: work_dir.clone(),
        sample_path,
        sample_size_bytes,
        projected_db_gb: req.projected_db_gb,
        low_priority: matches!(
            req.priority,
            CompressionPriority::Low | CompressionPriority::BelowNormal
        ),
        timeout: Duration::from_secs(
            MAX_BENCHMARK_PROFILE_TIMEOUT_SECS * req.sample_mib.div_ceil(TIMEOUT_SAMPLE_MIB),
        ),
        password: ephemeral_pw,
        lzlab: lzlab_runner,
        lzlab_can_encrypt,
        seven_zip: base_cfg_opt,
        startup_ms: Vec::new(),
    };
    tools
        .measure_startup(&effective_profiles, req.threads, control)
        .await?;
    let mut threads = req.threads;
    let mut matrix = None;
    let results = if req.full {
        let fixed_threads = (!req.auto_threads).then_some(req.threads);
        let run = run_matrix(
            &tools,
            &effective_profiles,
            fixed_threads,
            req.common_only,
            MATRIX_BUDGET,
            control,
        )
        .await?;
        threads = run.threads;
        matrix = Some(run.matrix);
        run.results
    } else {
        let mut results = Vec::with_capacity(effective_profiles.len());
        for (idx, spec) in effective_profiles.iter().enumerate() {
            control.report(format!(
                "{}/{} · {}",
                idx + 1,
                effective_profiles.len(),
                format_spec_label(spec)
            ));
            results.push(tools.measure(spec, threads, control).await?);
        }
        results
    };

    let mut recommendation = select_recommendation(&results, req.projected_db_gb);
    let upload_speed = match req.upload_mbit_s {
        Some(mbit) => Some(manual_upload_speed(mbit)?),
        None => {
            let speed_cfg = cfg.clone();
            tokio::task::spawn_blocking(move || latest_upload_speed(&speed_cfg))
                .await
                .map_err(|e| format!("load upload speed task failed: {e}"))?
        }
    };
    let fastest = add_time_estimates(&results, &mut recommendation, upload_speed.as_ref());
    if let Some(matrix) = matrix.as_mut() {
        matrix.sweet_spot = find_sweet_spot(
            &results,
            req.projected_db_gb,
            upload_speed.as_ref(),
            req.encrypted,
        );
    }
    let cpu_count = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let record = CompressionBenchmarkRecord {
        id: op_id,
        created_at_utc: Utc::now(),
        server_name: req.server_name.clone(),
        os: std::env::consts::OS.to_string(),
        cpu_count,
        job_id: req.job_id.clone(),
        job_name: req.job_name.clone(),
        seven_zip_version: version_str,
        seven_zip_sha256_prefix: sha_prefix,
        sample_source,
        sample_size_bytes,
        projected_db_gb: req.projected_db_gb,
        threads,
        priority: req.priority,
        encrypted: req.encrypted,
        results,
        recommendation,
        fastest,
        upload_speed,
        chosen: None,
        lzlab_version,
        lzlab_sha256_prefix,
        lzlab_simd_path,
        matrix,
        real_backup: req.real_backup.clone(),
    };

    let dd = data_dir.to_path_buf();
    let saved = record.clone();
    tokio::task::spawn_blocking(move || CompressionBenchmarkStore::append_record(&dd, saved))
        .await
        .map_err(|e| format!("save benchmark history task failed: {e}"))??;

    info!(
        operation_id = %op_id,
        seven_zip = %record.seven_zip_version,
        profiles = record.results.len(),
        recommended = %record.suggested_label(),
        "Compression benchmark completed and saved to history"
    );
    Ok(record)
}

/// Renders a compact terminal table summarizing one benchmark record (EN/DE).
#[must_use]
pub fn render_benchmark_text(record: &CompressionBenchmarkRecord, locale: Locale) -> String {
    let mut out = String::new();
    let is_de = locale == Locale::De;
    let source_label = match &record.sample_source {
        BenchmarkSampleSource::SyntheticDbPages => {
            if is_de {
                "Synthetische DB-Pages".to_string()
            } else {
                "Synthetic DB pages".to_string()
            }
        }
        BenchmarkSampleSource::ExistingFile { file_name } => file_name.clone(),
    };
    let sample_mib = record.sample_size_bytes as f64 / MIB as f64;
    if is_de {
        out.push_str(&format!(
            "DB2WORM Kompressions-Benchmark ({})\n",
            record.created_at_utc.format("%Y-%m-%d %H:%M UTC")
        ));
        out.push_str(&format!(
            "Server: {} ({}, {} Kerne) | 7-Zip: v{} ({}){}\n",
            record.server_name,
            record.os,
            record.cpu_count,
            record.seven_zip_version,
            record.seven_zip_sha256_prefix,
            record
                .lzlab_version
                .as_deref()
                .map(|v| format!(
                    " | LZLab: v{v} ({})",
                    record.lzlab_simd_path.as_deref().unwrap_or("portable")
                ))
                .unwrap_or_default()
        ));
        out.push_str(&format!(
            "Stichprobe: {:.1} MiB ({source_label}) | Ziel-DB: {} GiB | Threads: {} | AES-256: {}\n\n",
            sample_mib,
            record.projected_db_gb,
            record.threads,
            if record.encrypted { "ja" } else { "nein" }
        ));
        out.push_str("Profil   | Ratio  | Ersparnis | Durchsatz   | Prognose Archiv | Prognose Zeit | Hinweis\n");
    } else {
        out.push_str(&format!(
            "DB2WORM Compression Benchmark ({})\n",
            record.created_at_utc.format("%Y-%m-%d %H:%M UTC")
        ));
        out.push_str(&format!(
            "Server: {} ({}, {} cores) | 7-Zip: v{} ({}){}\n",
            record.server_name,
            record.os,
            record.cpu_count,
            record.seven_zip_version,
            record.seven_zip_sha256_prefix,
            record
                .lzlab_version
                .as_deref()
                .map(|v| format!(
                    " | LZLab: v{v} ({})",
                    record.lzlab_simd_path.as_deref().unwrap_or("portable")
                ))
                .unwrap_or_default()
        ));
        out.push_str(&format!(
            "Sample: {:.1} MiB ({source_label}) | Target DB: {} GiB | Threads: {} | AES-256: {}\n\n",
            sample_mib,
            record.projected_db_gb,
            record.threads,
            if record.encrypted { "yes" } else { "no" }
        ));
        out.push_str("Profile  | Ratio  | Savings   | Throughput  | Est. Archive    | Est. Time     | Note\n");
    }
    out.push_str("---------+--------+-----------+-------------+-----------------+---------------+---------\n");
    for r in &record.results {
        let mut note = String::new();
        // A full run names its picks below the matrix instead.
        let is_quick = record.matrix.is_none();
        if is_quick
            && !r.is_beta
            && r.format == record.recommendation.format
            && r.level == record.recommendation.level
        {
            note.push_str(if is_de { "EMPFOHLEN" } else { "RECOMMENDED" });
        }
        if is_quick
            && record
                .fastest
                .as_ref()
                .is_some_and(|f| r.matches_spec(&f.spec))
        {
            note.push_str(if is_de { "AM SCHNELLSTEN" } else { "FASTEST" });
        }
        if r.exceeds_timeout_budget {
            if !note.is_empty() {
                note.push(' ');
            }
            note.push_str(">3.5h!");
        }
        out.push_str(&format!(
            "{:<8} | {:>5.1}% | {:>8.1}% | {:>7.1} MiB/s | {:>11.1} GiB | {:>9.1} min | {note}\n",
            r.label,
            r.compression_ratio_percent,
            r.space_savings_percent,
            r.throughput_mib_per_sec,
            r.projected_archive_gb,
            r.projected_duration_minutes,
        ));
    }
    out.push('\n');
    if let Some(text) = sweet_spot_text(record, locale) {
        out.push_str(&text);
        return out;
    }
    if is_de {
        out.push_str(&format!(
            "Empfehlung: {}\n",
            record.recommendation.reason_de
        ));
    } else {
        out.push_str(&format!(
            "Recommendation: {}\n",
            record.recommendation.reason_en
        ));
    }
    if let Some(fastest) = &record.fastest {
        let (title, reason) = if is_de {
            ("Am schnellsten", &fastest.reason_de)
        } else {
            ("Fastest", &fastest.reason_en)
        };
        out.push_str(&format!("{title}: {} - {reason}\n", fastest.label));
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn program_start_is_not_projected_to_the_whole_database() {
        assert_eq!(without_startup(940, 300), 640);
        assert_eq!(without_startup(310, 300), 62);
        assert_eq!(without_startup(0, 300), 1);
        let mut row =
            compute_profile_metrics(ArchiveFormat::LzLab, 2, 256 * MIB, 90 * MIB, 940, 100);
        row.set_duration(640, 256 * MIB, 100);
        assert!((row.throughput_mib_per_sec - 400.0).abs() < 0.1);
        assert!((row.projected_duration_minutes - 4.27).abs() < 0.01);
    }

    #[test]
    fn sample_from_a_file_covers_the_whole_file() {
        let tmp = TempDir::new().unwrap();
        let (src, dst) = (tmp.path().join("big.bak"), tmp.path().join("sample"));
        let blocks: Vec<u8> = (0..10u8)
            .flat_map(|n| vec![n; SAMPLE_BLOCK_BYTES as usize])
            .collect();
        fs::write(&src, blocks).unwrap();
        let (copied, _) = copy_sample_slice(&src, &dst, 3 * SAMPLE_BLOCK_BYTES).unwrap();
        assert_eq!(copied, 3 * SAMPLE_BLOCK_BYTES);
        let sample = fs::read(&dst).unwrap();
        assert_eq!(sample.first(), Some(&0));
        assert_eq!(sample.last(), Some(&9));
    }

    #[test]
    fn sql_sample_is_repeatable_and_differs_from_noise() {
        let tmp = TempDir::new().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        generate_sql_sample(&a, MIB + 100).unwrap();
        generate_sql_sample(&b, MIB + 100).unwrap();
        let a = fs::read(a).unwrap();
        assert_eq!(a.len() as u64, MIB + 100);
        assert_eq!(a, fs::read(b).unwrap());
        let zeros = a.iter().filter(|v| **v == 0).count();
        assert!((a.len() / 5..a.len() * 4 / 5).contains(&zeros), "{zeros}");
    }

    #[test]
    fn validate_benchmark_request_enforces_bounds_and_profiles() {
        let ok = CompressionBenchmarkRequest::default();
        assert!(validate_benchmark_request(&ok, MAX_SAMPLE_MIB).is_ok());

        let mut bad_sample = ok.clone();
        bad_sample.sample_mib = 0;
        assert!(validate_benchmark_request(&bad_sample, MAX_SAMPLE_MIB).is_err());
        bad_sample.sample_mib = MAX_SAMPLE_MIB + 1;
        assert!(validate_benchmark_request(&bad_sample, MAX_SAMPLE_MIB).is_err());

        let mut bad_db = ok.clone();
        bad_db.projected_db_gb = 0;
        assert!(validate_benchmark_request(&bad_db, MAX_SAMPLE_MIB).is_err());

        let mut bad_threads = ok.clone();
        bad_threads.threads = 0;
        assert!(validate_benchmark_request(&bad_threads, MAX_SAMPLE_MIB).is_err());
        bad_threads.threads = 17;
        assert!(validate_benchmark_request(&bad_threads, MAX_SAMPLE_MIB).is_err());

        let mut empty_profiles = ok.clone();
        empty_profiles.profiles.clear();
        assert!(validate_benchmark_request(&empty_profiles, MAX_SAMPLE_MIB).is_err());

        let mut bad_fmt = ok.clone();
        bad_fmt.profiles = vec![BenchmarkProfileSpec::simple(ArchiveFormat::None, 0)];
        assert!(validate_benchmark_request(&bad_fmt, MAX_SAMPLE_MIB).is_err());

        let mut bad_lvl = ok.clone();
        bad_lvl.profiles = vec![BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 10)];
        assert!(validate_benchmark_request(&bad_lvl, MAX_SAMPLE_MIB).is_err());

        let mut bad_lz_low = ok.clone();
        bad_lz_low.profiles = vec![BenchmarkProfileSpec::simple(ArchiveFormat::LzLab, 0)];
        assert!(validate_benchmark_request(&bad_lz_low, MAX_SAMPLE_MIB).is_err());

        let mut bad_lz_high = ok.clone();
        bad_lz_high.profiles = vec![BenchmarkProfileSpec::simple(ArchiveFormat::LzLab, 20)];
        assert!(validate_benchmark_request(&bad_lz_high, MAX_SAMPLE_MIB).is_err());

        let mut bad_parity = ok.clone();
        bad_parity.profiles = vec![BenchmarkProfileSpec {
            format: ArchiveFormat::SevenZip,
            level: 1,
            lzlab_profile: None,
            lzlab_codec: None,
            parity_k: Some(12),
        }];
        assert!(validate_benchmark_request(&bad_parity, MAX_SAMPLE_MIB).is_err());

        let mut bad_ratio_lz4 = ok.clone();
        bad_ratio_lz4.profiles = vec![BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Ratio),
            lzlab_codec: Some(LzLabCodec::Lz4),
            parity_k: Some(32),
        }];
        assert!(validate_benchmark_request(&bad_ratio_lz4, MAX_SAMPLE_MIB).is_err());

        let mut valid_lz = ok;
        valid_lz.profiles = vec![BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 2,
            lzlab_profile: Some(LzLabProfile::Compact),
            lzlab_codec: Some(LzLabCodec::Lz4),
            parity_k: Some(32),
        }];
        assert!(validate_benchmark_request(&valid_lz, MAX_SAMPLE_MIB).is_ok());

        assert_eq!(format_profile_label(ArchiveFormat::LzLab, 2), "LZLab L2");
        assert_eq!(
            format_spec_label(&BenchmarkProfileSpec {
                format: ArchiveFormat::SevenZip,
                level: 1,
                lzlab_profile: None,
                lzlab_codec: None,
                parity_k: Some(32),
            }),
            "7z L1 +.lzf K32"
        );
        assert_eq!(
            format_spec_label(&BenchmarkProfileSpec::simple(ArchiveFormat::Zip, 1)),
            "zip L1"
        );
        assert_eq!(
            format_spec_label(&BenchmarkProfileSpec {
                format: ArchiveFormat::LzLab,
                level: 2,
                lzlab_profile: None,
                lzlab_codec: None,
                parity_k: None,
            }),
            "LZLab compact Zstd L2 +K32"
        );
        assert_eq!(
            format_spec_label(&BenchmarkProfileSpec {
                format: ArchiveFormat::LzLab,
                level: 2,
                lzlab_profile: Some(LzLabProfile::Compact),
                lzlab_codec: Some(LzLabCodec::ZstdFast1),
                parity_k: Some(32),
            }),
            "LZLab compact Fast1 +K32"
        );
        assert_eq!(
            format_spec_label(&BenchmarkProfileSpec {
                format: ArchiveFormat::LzLab,
                level: 2,
                lzlab_profile: Some(LzLabProfile::Compact),
                lzlab_codec: Some(LzLabCodec::Lz4),
                parity_k: Some(32),
            }),
            "LZLab compact LZ4 +K32"
        );
    }

    #[test]
    fn synthetic_sample_and_slice_copy_behave_deterministically() {
        let tmp = TempDir::new().unwrap();
        let a = tmp.path().join("nested").join("a.bak");
        let b = tmp.path().join("b.bak");
        let size = 64 * 1024;
        generate_realistic_db_sample(&a, size).unwrap();
        generate_realistic_db_sample(&b, size).unwrap();
        let ba = fs::read(&a).unwrap();
        let bb = fs::read(&b).unwrap();
        assert_eq!(ba.len(), size as usize);
        assert_eq!(ba, bb);
        assert!(generate_realistic_db_sample(&a, 0).is_err());

        let trunc = tmp.path().join("trunc.bak");
        let (n, fname) = copy_sample_slice(&a, &trunc, 12_345).unwrap();
        assert_eq!(n, 12_345);
        assert_eq!(fname, "a.bak");
        assert_eq!(fs::metadata(&trunc).unwrap().len(), 12_345);

        let full = tmp.path().join("full.bak");
        let (nf, _) = copy_sample_slice(&a, &full, 1_000_000).unwrap();
        assert_eq!(nf, size);

        let empty = tmp.path().join("empty.bak");
        fs::write(&empty, b"").unwrap();
        assert!(copy_sample_slice(&empty, &full, 1024).is_err());
        assert!(copy_sample_slice(tmp.path(), &full, 1024).is_err());
        assert!(copy_sample_slice(&tmp.path().join("missing.bak"), &full, 1024).is_err());
    }

    #[test]
    fn metrics_recommendation_and_rendering_cover_normal_and_timeout_paths() {
        let store_overhead = compute_profile_metrics(
            ArchiveFormat::SevenZip,
            0,
            10 * MIB,
            10 * MIB + 512,
            100,
            120,
        );
        assert_eq!(store_overhead.label, "7z L0");
        assert!(store_overhead.space_savings_percent < 0.0);
        assert!(!store_overhead.exceeds_timeout_budget);

        let fast_small =
            compute_profile_metrics(ArchiveFormat::SevenZip, 3, 10 * MIB, 3 * MIB, 250, 120);
        assert!((fast_small.compression_ratio_percent - 30.0).abs() < 0.1);
        assert!((fast_small.space_savings_percent - 70.0).abs() < 0.1);
        assert!((fast_small.projected_archive_gb - 36.0).abs() < 0.2);
        assert!(!fast_small.exceeds_timeout_budget);

        let too_slow =
            compute_profile_metrics(ArchiveFormat::SevenZip, 5, 10 * MIB, 2 * MIB, 15_000, 120);
        assert!(too_slow.exceeds_timeout_budget);

        let rec = select_recommendation(
            &[store_overhead.clone(), fast_small.clone(), too_slow.clone()],
            120,
        );
        assert_eq!(rec.format, ArchiveFormat::SevenZip);
        assert_eq!(rec.level, 3);
        assert!(rec.reason_en.contains("70.0%"));
        assert!(rec.reason_de.contains("70.0%"));

        // When every profile exceeds 90 minutes, recommendation falls back to the fastest option.
        let slow_fast =
            compute_profile_metrics(ArchiveFormat::Zip, 1, 10 * MIB, 5 * MIB, 8_000, 500);
        let slow_ultra =
            compute_profile_metrics(ArchiveFormat::SevenZip, 5, 10 * MIB, 2 * MIB, 20_000, 500);
        let rec_slow = select_recommendation(&[slow_fast, slow_ultra], 500);
        assert_eq!(rec_slow.format, ArchiveFormat::Zip);
        assert_eq!(rec_slow.level, 1);

        let empty_rec = select_recommendation(&[], 120);
        assert_eq!(empty_rec.level, 3);

        // Real-world 140 GiB case: `7z L1` (71.9%, ~42 min) beats `7z L3` (72.0%, ~69 min) because
        // it saves ~27 min (>= 20% faster & >= 2 min) for only 0.1 pp size difference!
        let sample_32 = 32 * MIB;
        let l1_140 = compute_profile_metrics(
            ArchiveFormat::SevenZip,
            1,
            sample_32,
            (sample_32 as f64 * 0.281) as u64,
            566,
            140,
        );
        let l3_140 = compute_profile_metrics(
            ArchiveFormat::SevenZip,
            3,
            sample_32,
            (sample_32 as f64 * 0.280) as u64,
            925,
            140,
        );
        let zip1_140 = compute_profile_metrics(
            ArchiveFormat::Zip,
            1,
            sample_32,
            (sample_32 as f64 * 0.328) as u64,
            400,
            140,
        );
        let rec_140 = select_recommendation(&[l1_140, l3_140, zip1_140], 140);
        assert_eq!(rec_140.format, ArchiveFormat::SevenZip);
        assert_eq!(rec_140.level, 1);
        assert!(rec_140.reason_en.contains("saves ~"));
        assert!(rec_140.reason_de.contains("spart ~"));

        // For a small 1 GiB DB where runtime difference is < 2 min, highest savings (`7z L5`) still wins.
        let l1_1g = compute_profile_metrics(
            ArchiveFormat::SevenZip,
            1,
            sample_32,
            (sample_32 as f64 * 0.281) as u64,
            566,
            1,
        );
        let l5_1g = compute_profile_metrics(
            ArchiveFormat::SevenZip,
            5,
            sample_32,
            (sample_32 as f64 * 0.271) as u64,
            2160,
            1,
        );
        let rec_1g = select_recommendation(&[l1_1g, l5_1g], 1);
        assert_eq!(rec_1g.format, ArchiveFormat::SevenZip);
        assert_eq!(rec_1g.level, 5);

        assert_eq!(format_profile_label(ArchiveFormat::None, 0), "none L0");

        let record = CompressionBenchmarkRecord {
            id: OperationId::new(),
            created_at_utc: Utc::now(),
            server_name: "WIN-SQL-2019".to_string(),
            os: "windows".to_string(),
            cpu_count: 8,
            job_id: Some("job-1".to_string()),
            job_name: Some("ERP".to_string()),
            seven_zip_version: "26.06".to_string(),
            seven_zip_sha256_prefix: "abcdef0123456789".to_string(),
            sample_source: BenchmarkSampleSource::ExistingFile {
                file_name: "ERP_FULL.bak".to_string(),
            },
            sample_size_bytes: 10 * MIB,
            projected_db_gb: 120,
            threads: 2,
            priority: CompressionPriority::BelowNormal,
            encrypted: true,
            results: vec![store_overhead, fast_small, too_slow],
            recommendation: rec,
            fastest: None,
            upload_speed: None,
            chosen: None,
            lzlab_version: None,
            lzlab_sha256_prefix: None,
            lzlab_simd_path: None,
            matrix: None,
            real_backup: None,
        };
        let en = render_benchmark_text(&record, Locale::En);
        let de = render_benchmark_text(&record, Locale::De);
        assert!(en.contains("RECOMMENDED") && en.contains(">3.5h!") && en.contains("v26.06"));
        assert!(de.contains("EMPFOHLEN") && de.contains(">3.5h!") && de.contains("ERP_FULL.bak"));
    }

    #[test]
    fn fastest_profile_counts_the_upload_and_says_when_it_is_not_encrypted() {
        let row = |format, level, ratio: f64, mib_per_sec: f64| {
            let sample = 32 * MIB;
            compute_profile_metrics(
                format,
                level,
                sample,
                (sample as f64 * ratio) as u64,
                (32_000.0 / mib_per_sec) as u64,
                138,
            )
        };
        let lzl = |profile, codec, ratio, mib_per_sec| {
            let mut r = row(ArchiveFormat::LzLab, 2, ratio, mib_per_sec);
            r.lzlab_profile = Some(profile);
            r.lzlab_codec = Some(codec);
            r.parity_k = Some(32);
            r.label = format!("LZLab {} {}", profile.as_str(), codec.as_str());
            r
        };
        let speed = |mb_per_sec, source| UploadSpeedEstimate {
            mb_per_sec,
            source,
            measured_at_utc: Utc::now(),
        };
        let seven_zip = vec![
            row(ArchiveFormat::SevenZip, 0, 1.0, 273.5),
            row(ArchiveFormat::SevenZip, 1, 0.281, 57.6),
            row(ArchiveFormat::SevenZip, 3, 0.280, 32.8),
        ];
        let mut all = seven_zip.clone();
        all.extend([
            lzl(LzLabProfile::Compact, LzLabCodec::ZstdFast1, 0.316, 146.8),
            lzl(LzLabProfile::Compact, LzLabCodec::Zstd, 0.309, 138.5),
            lzl(LzLabProfile::Hybrid, LzLabCodec::Zstd, 0.3085, 142.9),
            lzl(LzLabProfile::Compact, LzLabCodec::Lz4, 0.339, 155.3),
        ]);

        // The recommendation stays encrypted. Among equally fast rows the smallest archive wins,
        // and among equally small ones the first, so noise does not change the answer.
        let mut rec = select_recommendation(&all, 138);
        let nas = speed(34.0, UploadSpeedSource::Backup);
        let fastest = add_time_estimates(&all, &mut rec, Some(&nas)).unwrap();
        assert_eq!((rec.format, rec.level), (ArchiveFormat::SevenZip, 1));
        assert!(
            rec.reason_en.ends_with(
                " Time: packing ~41 min + upload ~20 min = ~61 min. Upload at 34 MB/s (the last large backup)."
            ),
            "{}",
            rec.reason_en
        );
        assert!(rec.reason_de.contains("= ~61 Min. Upload mit 34 MB/s"));
        assert_eq!(fastest.label, "LZLab compact zstd");
        assert!(all[4].matches_spec(&fastest.spec));
        assert_eq!(
            all.iter().filter(|r| r.matches_spec(&fastest.spec)).count(),
            1
        );
        assert!(!fastest.can_encrypt);
        assert!(
            fastest.reason_en.starts_with(
                "Time: packing ~17 min + upload ~22 min = ~39 min, ~42.6 GiB. Saves ~22 min vs 7z L1. Not encrypted"
            ),
            "{}",
            fastest.reason_en
        );
        assert!(
            fastest
                .reason_de
                .contains("Spart ~22 Min. gegenüber 7z L1. Nicht verschlüsselt")
        );

        // On a very fast link storing without compression wins, and that can be encrypted.
        let mut rec = select_recommendation(&seven_zip, 138);
        let lan = speed(1_000.0, UploadSpeedSource::Benchmark);
        let store = add_time_estimates(&seven_zip, &mut rec, Some(&lan)).unwrap();
        assert_eq!(store.spec.level, 0);
        assert!(store.can_encrypt);
        assert!(!store.reason_en.contains("Not encrypted"));
        assert!(rec.reason_en.contains("the upload benchmark"));

        // Without a known speed the uncompressed archive is no candidate and the text says why.
        let mut rec = select_recommendation(&seven_zip, 138);
        assert_eq!(add_time_estimates(&seven_zip, &mut rec, None), None);
        assert!(
            rec.reason_en
                .contains("packing ~41 min. Upload time unknown")
        );
        assert!(rec.reason_de.contains("Upload-Zeit unbekannt"));
        let mut rec = select_recommendation(&all, 138);
        let unknown = add_time_estimates(&all, &mut rec, None).unwrap();
        assert_eq!(unknown.label, "LZLab compact lz4");
        assert!(
            unknown
                .reason_en
                .starts_with("Time: packing ~15 min, ~46.8 GiB.")
        );

        // Nobody has to give up encryption for a minute.
        let close = vec![
            row(ArchiveFormat::SevenZip, 1, 0.281, 100.0),
            lzl(LzLabProfile::Compact, LzLabCodec::Zstd, 0.30, 110.0),
        ];
        let mut rec = select_recommendation(&close, 138);
        assert_eq!(add_time_estimates(&close, &mut rec, Some(&nas)), None);
        assert_eq!(add_time_estimates(&[], &mut rec, Some(&nas)), None);

        // On a very slow link the smallest archive would win, but its packing hits the time limit.
        let slow = vec![
            row(ArchiveFormat::SevenZip, 1, 0.281, 57.6),
            row(ArchiveFormat::SevenZip, 5, 0.1, 10.0),
        ];
        assert!(slow[1].exceeds_timeout_budget);
        let link = speed(0.5, UploadSpeedSource::Backup);
        assert!(slow[1].total_minutes(Some(&link)) < slow[0].total_minutes(Some(&link)));
        let mut rec = select_recommendation(&slow, 138);
        assert_eq!(add_time_estimates(&slow, &mut rec, Some(&link)), None);
        assert_eq!(add_time_estimates(&slow[1..], &mut rec, Some(&link)), None);

        // The stored form is flat, and records without the new fields still load.
        let json = serde_json::to_value(&fastest).unwrap();
        assert_eq!(json["format"], "lz_lab");
        assert_eq!(json["lzlab_profile"], "compact");
        assert_eq!(
            serde_json::from_value::<FastestBenchmarkProfile>(json).unwrap(),
            fastest
        );
    }

    #[test]
    fn store_persists_caps_at_50_and_marks_chosen_setting() {
        let tmp = TempDir::new().unwrap();
        assert!(
            CompressionBenchmarkStore::load(tmp.path())
                .unwrap()
                .is_empty()
        );

        let mut last_id = OperationId::new();
        for i in 0..(MAX_BENCHMARK_HISTORY_ENTRIES + 5) {
            let id = OperationId::new();
            last_id = id;
            let rec = CompressionBenchmarkRecord {
                id,
                created_at_utc: Utc::now(),
                server_name: format!("SRV-{i}"),
                os: "linux".to_string(),
                cpu_count: 4,
                job_id: None,
                job_name: None,
                seven_zip_version: if i < 20 {
                    "24.09".to_string()
                } else {
                    "26.06".to_string()
                },
                seven_zip_sha256_prefix: "0123456789abcdef".to_string(),
                sample_source: BenchmarkSampleSource::SyntheticDbPages,
                sample_size_bytes: MIB,
                projected_db_gb: 120,
                threads: 2,
                priority: CompressionPriority::BelowNormal,
                encrypted: false,
                results: Vec::new(),
                recommendation: select_recommendation(&[], 120),
                fastest: None,
                upload_speed: None,
                chosen: None,
                lzlab_version: None,
                lzlab_sha256_prefix: None,
                lzlab_simd_path: None,
                matrix: None,
                real_backup: None,
            };
            CompressionBenchmarkStore::append_record(tmp.path(), rec).unwrap();
        }

        let loaded = CompressionBenchmarkStore::load(tmp.path()).unwrap();
        assert_eq!(loaded.len(), MAX_BENCHMARK_HISTORY_ENTRIES);
        assert_eq!(loaded[0].id, last_id);

        let updated = CompressionBenchmarkStore::mark_chosen(
            tmp.path(),
            last_id,
            ArchiveFormat::Zip,
            1,
            Some("job-erp".to_string()),
            Some("ERP".to_string()),
        )
        .unwrap();
        assert_eq!(updated.chosen.as_ref().unwrap().format, ArchiveFormat::Zip);
        assert_eq!(updated.chosen.as_ref().unwrap().level, 1);

        assert!(
            CompressionBenchmarkStore::mark_chosen(
                tmp.path(),
                last_id,
                ArchiveFormat::Zip,
                10,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            CompressionBenchmarkStore::mark_chosen_by_id(
                tmp.path(),
                "not-a-valid-ulid",
                ArchiveFormat::SevenZip,
                3,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            CompressionBenchmarkStore::mark_chosen(
                tmp.path(),
                OperationId::new(),
                ArchiveFormat::SevenZip,
                3,
                None,
                None,
            )
            .is_err()
        );

        let last_id_str = last_id.to_string();
        assert!(
            CompressionBenchmarkStore::mark_chosen_by_id_with_options(
                tmp.path(),
                &last_id_str,
                ArchiveFormat::LzLab,
                0,
                None,
                None,
                Some(32),
                None,
                None,
            )
            .is_err()
        );
        assert!(
            CompressionBenchmarkStore::mark_chosen_by_id_with_options(
                tmp.path(),
                &last_id_str,
                ArchiveFormat::LzLab,
                20,
                None,
                None,
                Some(32),
                None,
                None,
            )
            .is_err()
        );
        assert!(
            CompressionBenchmarkStore::mark_chosen_by_id_with_options(
                tmp.path(),
                &last_id_str,
                ArchiveFormat::LzLab,
                2,
                Some(LzLabProfile::Ratio),
                Some(LzLabCodec::Lz4),
                Some(32),
                None,
                None,
            )
            .is_err()
        );
        assert!(
            CompressionBenchmarkStore::mark_chosen_by_id_with_options(
                tmp.path(),
                &last_id_str,
                ArchiveFormat::LzLab,
                2,
                Some(LzLabProfile::Compact),
                Some(LzLabCodec::Zstd),
                Some(12),
                None,
                None,
            )
            .is_err()
        );
        let lz_default_prof = CompressionBenchmarkStore::mark_chosen_by_id_with_options(
            tmp.path(),
            &last_id_str,
            ArchiveFormat::LzLab,
            2,
            None,
            None,
            Some(32),
            Some("job-lz".to_string()),
            Some("LZ".to_string()),
        )
        .unwrap();
        let chosen_lz = lz_default_prof.chosen.unwrap();
        assert_eq!(chosen_lz.format, ArchiveFormat::LzLab);
        assert_eq!(chosen_lz.lzlab_profile, Some(LzLabProfile::Compact));
        assert_eq!(chosen_lz.lzlab_codec, Some(LzLabCodec::Zstd));
        assert_eq!(chosen_lz.parity_k, Some(32));

        let lz_lean = CompressionBenchmarkStore::mark_chosen_by_id_with_options(
            tmp.path(),
            &last_id_str,
            ArchiveFormat::LzLab,
            3,
            Some(LzLabProfile::Lean),
            Some(LzLabCodec::ZstdFast1),
            Some(16),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            lz_lean.chosen.as_ref().unwrap().lzlab_profile,
            Some(LzLabProfile::Lean)
        );
        assert_eq!(
            lz_lean.chosen.as_ref().unwrap().lzlab_codec,
            Some(LzLabCodec::ZstdFast1)
        );
        assert_eq!(lz_lean.chosen.as_ref().unwrap().parity_k, Some(16));

        let sz_lzf = CompressionBenchmarkStore::mark_chosen_by_id_with_options(
            tmp.path(),
            &last_id_str,
            ArchiveFormat::SevenZip,
            1,
            Some(LzLabProfile::Ratio),
            Some(LzLabCodec::Lz4),
            Some(32),
            None,
            None,
        )
        .unwrap();
        assert_eq!(sz_lzf.chosen.as_ref().unwrap().lzlab_profile, None);
        assert_eq!(sz_lzf.chosen.as_ref().unwrap().lzlab_codec, None);
        assert_eq!(sz_lzf.chosen.as_ref().unwrap().parity_k, Some(32));
    }

    fn cfg_in(data_dir: &Path) -> DaemonConfig {
        DaemonConfig {
            data_dir: data_dir.to_path_buf(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn run_compression_benchmark_executes_real_7zip_and_cleans_temp_files() {
        if SevenZipConfig::discover().is_err() {
            return;
        }
        let tmp = TempDir::new().unwrap();
        let req = CompressionBenchmarkRequest {
            sample_mib: 1,
            projected_db_gb: 120,
            threads: 2,
            priority: CompressionPriority::Low,
            encrypted: true,
            job_id: Some("job-ci".to_string()),
            job_name: Some("CI Test".to_string()),
            server_name: "CI-HOST".to_string(),
            sample_file: None,
            profiles: vec![
                BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 1),
                BenchmarkProfileSpec::simple(ArchiveFormat::Zip, 1),
            ],
            lzlab: None,
            include_lzlab: false,
            full: false,
            common_only: false,
            current: None,
            real_backup: None,
            auto_threads: false,
            upload_mbit_s: None,
        };
        let rec = run_compression_benchmark(&cfg_in(tmp.path()), &req)
            .await
            .unwrap();
        assert_eq!(rec.results.len(), 2);
        assert!(rec.results.iter().all(|r| r.archive_size_bytes > 0));
        assert!(!rec.seven_zip_sha256_prefix.is_empty());
        assert_eq!(
            CompressionBenchmarkStore::load(tmp.path()).unwrap().len(),
            1
        );
        assert!(
            !tmp.path()
                .join("benchmark_tmp")
                .join(rec.id.to_string())
                .exists()
        );

        // Exercise ExistingFile slicing path as well.
        let src_file = tmp.path().join("real_sample.bak");
        generate_realistic_db_sample(&src_file, 2 * MIB).unwrap();
        let req_file = CompressionBenchmarkRequest {
            sample_file: Some(src_file),
            encrypted: false,
            profiles: vec![BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 0)],
            ..req
        };
        let rec2 = run_compression_benchmark(&cfg_in(tmp.path()), &req_file)
            .await
            .unwrap();
        assert_eq!(
            rec2.sample_source,
            BenchmarkSampleSource::ExistingFile {
                file_name: "real_sample.bak".to_string()
            }
        );
        assert_eq!(
            CompressionBenchmarkStore::load(tmp.path()).unwrap().len(),
            2
        );
    }

    #[tokio::test]
    async fn failing_thread_tests_and_the_time_limit_keep_the_other_results() {
        let Ok(seven_zip) = SevenZipConfig::discover() else {
            return;
        };
        let tmp = TempDir::new().unwrap();
        let sample_path = tmp.path().join("sample.bak");
        generate_sql_sample(&sample_path, MIB).unwrap();
        let bench = PackBench {
            work_dir: tmp.path().to_path_buf(),
            sample_path,
            sample_size_bytes: MIB,
            projected_db_gb: 100,
            low_priority: false,
            timeout: Duration::from_secs(60),
            password: None,
            // Every LZLab run fails.
            lzlab: None,
            lzlab_can_encrypt: false,
            seven_zip: Some(seven_zip),
            startup_ms: Vec::new(),
        };
        let specs = [
            PackFamily::LzLab.test_spec(),
            BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 1),
        ];
        let steps = Mutex::new(Vec::new());
        let report = |detail| steps.lock().unwrap().push(detail);
        let control = BenchmarkControl {
            on_progress: Some(&report),
            ..BenchmarkControl::default()
        };

        let run = run_matrix(&bench, &specs, None, false, MATRIX_BUDGET, &control)
            .await
            .unwrap();
        assert_eq!(run.results.len(), 1);
        assert_eq!(run.results[0].format, ArchiveFormat::SevenZip);
        let tests = &run.matrix.thread_tests;
        assert!(!tests.is_empty());
        assert!(tests.iter().all(|t| t.family == PackFamily::SevenZip));
        // One entry per thread count, and one for the profile itself.
        assert_eq!(run.matrix.skipped.len(), tests.len() + 1);

        // ZIP, 7z and 7z with repair data have different fixed costs.
        let mut bench = bench;
        let zip = BenchmarkProfileSpec::simple(ArchiveFormat::Zip, 3);
        let with_parity = BenchmarkProfileSpec {
            parity_k: Some(LZLAB_DEFAULT_PARITY_K),
            ..specs[1]
        };
        let all = [specs[1], zip, zip, with_parity];
        bench.measure_startup(&all, 1, &control).await.unwrap();
        let kinds: Vec<_> = bench.startup_ms.iter().map(|(kind, _)| *kind).collect();
        assert_eq!(
            kinds,
            [
                (ArchiveFormat::SevenZip, false),
                (ArchiveFormat::Zip, false),
                (ArchiveFormat::SevenZip, true)
            ]
        );
        assert!(bench.startup_ms[0].1 > 0 && bench.startup_ms[1].1 > 0);

        steps.lock().unwrap().clear();
        let err = run_matrix(&bench, &specs, None, false, Duration::ZERO, &control)
            .await
            .err()
            .unwrap();
        assert!(err.contains("time limit"), "{err}");
        assert!(steps.lock().unwrap().is_empty(), "nothing was started");
    }

    #[tokio::test]
    async fn full_benchmark_measures_the_matrix_and_can_be_cancelled() {
        use db2worm_archiver::{LzLabArchiver, LzLabConfig, lzlab::mock_lzlab};
        if SevenZipConfig::discover().is_err() {
            return;
        }
        let tmp = TempDir::new().unwrap();
        let bin = mock_lzlab::build_mock_lzlab_binary();
        let req = CompressionBenchmarkRequest {
            sample_mib: 1,
            projected_db_gb: 100,
            encrypted: false,
            lzlab: Some(LzLabArchiver::new(LzLabConfig::new(bin)).unwrap()),
            include_lzlab: true,
            full: true,
            threads: 2,
            upload_mbit_s: Some(300.0),
            ..CompressionBenchmarkRequest::default()
        };
        let steps = Mutex::new(Vec::new());
        let report = |detail| steps.lock().unwrap().push(detail);
        let control = BenchmarkControl {
            on_progress: Some(&report),
            ..BenchmarkControl::default()
        };
        let cfg = cfg_in(tmp.path());
        let rec = run_compression_benchmark_with_control(&cfg, &req, &control)
            .await
            .unwrap();
        let matrix = rec.matrix.as_ref().unwrap();
        assert!(matrix.skipped.is_empty(), "{:?}", matrix.skipped);
        // Given threads are used as they are.
        assert!(matrix.thread_tests.is_empty());
        assert!(rec.results.iter().all(|r| r.threads == Some(2)));
        // 7z 0 to 5, ZIP 1/3/5, and at least compact, lean and ratio of LZLab.
        assert!(rec.results.len() >= 9 + 19, "{}", rec.results.len());
        assert!(rec.suggested_row().is_some());
        assert_eq!(rec.upload_speed.as_ref().unwrap().mb_per_sec, 37.5);
        assert!(
            render_benchmark_text(&rec, Locale::De).contains("Upload mit 300 Mbit/s"),
            "the terminal shows the matrix"
        );
        assert!(steps.lock().unwrap().iter().any(|s| s.contains("7z L5")));
        // Read back from the history, as the web UI does.
        let stored = CompressionBenchmarkStore::load(tmp.path()).unwrap();
        assert_eq!(stored[0].matrix, rec.matrix);

        let cancel = crate::JobCancelHandle::new();
        cancel.request_cancel();
        let cancelled = BenchmarkControl {
            cancel: Some(&cancel),
            ..BenchmarkControl::default()
        };
        assert!(
            run_compression_benchmark_with_control(&cfg, &req, &cancelled)
                .await
                .is_err()
        );
        assert_eq!(
            CompressionBenchmarkStore::load(tmp.path()).unwrap().len(),
            1
        );

        let too_slow = CompressionBenchmarkRequest {
            upload_mbit_s: Some(0.0),
            ..req
        };
        assert!(validate_benchmark_request(&too_slow, MAX_SAMPLE_MIB).is_err());
    }

    #[tokio::test]
    async fn run_compression_benchmark_with_lzlab_records_sidecars_and_simd() {
        use db2worm_archiver::{LzLabArchiver, LzLabConfig, lzlab::mock_lzlab};

        let bin = mock_lzlab::build_mock_lzlab_binary();
        let lzlab = LzLabArchiver::new(LzLabConfig::new(bin)).unwrap();
        let tmp = TempDir::new().unwrap();
        let req = CompressionBenchmarkRequest {
            sample_mib: 1,
            projected_db_gb: 120,
            threads: 2,
            priority: CompressionPriority::Low,
            encrypted: false,
            job_id: Some("job-lz".to_string()),
            job_name: Some("LZLab Bench".to_string()),
            server_name: "CI-LZLAB".to_string(),
            sample_file: None,
            profiles: vec![
                BenchmarkProfileSpec {
                    format: ArchiveFormat::LzLab,
                    level: 2,
                    lzlab_profile: Some(LzLabProfile::Compact),
                    lzlab_codec: Some(LzLabCodec::Zstd),
                    parity_k: Some(32),
                },
                BenchmarkProfileSpec {
                    format: ArchiveFormat::LzLab,
                    level: 2,
                    lzlab_profile: Some(LzLabProfile::Compact),
                    lzlab_codec: Some(LzLabCodec::ZstdFast1),
                    parity_k: Some(32),
                },
                BenchmarkProfileSpec {
                    format: ArchiveFormat::LzLab,
                    level: 2,
                    lzlab_profile: Some(LzLabProfile::Compact),
                    lzlab_codec: Some(LzLabCodec::Lz4),
                    parity_k: Some(32),
                },
            ],
            lzlab: Some(lzlab),
            include_lzlab: false,
            full: false,
            common_only: false,
            current: None,
            real_backup: None,
            auto_threads: false,
            upload_mbit_s: None,
        };
        let rec = run_compression_benchmark(&cfg_in(tmp.path()), &req)
            .await
            .unwrap();
        assert_eq!(rec.results.len(), 3);
        assert!(
            rec.results
                .iter()
                .all(|r| r.is_beta && r.sidecar_size_bytes > 0)
        );
        assert_eq!(rec.lzlab_version.as_deref(), Some("0.7.2"));
        assert!(
            rec.lzlab_simd_path
                .as_deref()
                .unwrap_or("")
                .contains("avx2")
        );
        let txt_en = render_benchmark_text(&rec, Locale::En);
        let txt_de = render_benchmark_text(&rec, Locale::De);
        assert!(txt_en.contains("LZLab: v0.7.2"));
        assert!(txt_de.contains("LZLab: v0.7.2"));

        // Requesting LZLab profiles without a configured external binary fails cleanly.
        let missing_lz_req = CompressionBenchmarkRequest {
            lzlab: None,
            ..req.clone()
        };
        assert!(
            run_compression_benchmark(&cfg_in(tmp.path()), &missing_lz_req)
                .await
                .is_err()
        );

        // When 7-Zip is present, exercise `include_lzlab: true` (default_lzlab_profiles + Path 1 `.lzf` + Path 2 `.lzl` across Zstd2/Fast1/LZ4)!
        if SevenZipConfig::discover().is_ok() {
            let mixed_req = CompressionBenchmarkRequest {
                profiles: vec![BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 1)],
                encrypted: true,
                include_lzlab: true,
                full: false,
                auto_threads: false,
                upload_mbit_s: None,
                ..req
            };
            let mixed = run_compression_benchmark(&cfg_in(tmp.path()), &mixed_req)
                .await
                .unwrap();
            assert_eq!(mixed.results.len(), 6);
            assert!(
                mixed
                    .results
                    .iter()
                    .any(|r| r.format == ArchiveFormat::SevenZip
                        && r.parity_k == Some(32)
                        && r.is_beta
                        && r.sidecar_size_bytes > 0)
            );
            assert_eq!(mixed.recommendation.format, ArchiveFormat::SevenZip);
            assert!(render_benchmark_text(&mixed, Locale::En).contains("7z L1 +.lzf K32"));
            assert!(render_benchmark_text(&mixed, Locale::De).contains("7z L1 +.lzf K32"));
        }

        // Verify `load_newest_first` preserves newest-first ordering across appended records.
        let order_tmp = tempfile::tempdir().unwrap();
        let mut older = rec.clone();
        older.id = OperationId::new();
        older.seven_zip_version = "older-entry".to_string();
        let mut newer = rec;
        newer.id = OperationId::new();
        newer.seven_zip_version = "newer-entry".to_string();
        CompressionBenchmarkStore::append_record(order_tmp.path(), older).unwrap();
        CompressionBenchmarkStore::append_record(order_tmp.path(), newer).unwrap();
        let loaded = CompressionBenchmarkStore::load_newest_first(order_tmp.path()).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].seven_zip_version, "newer-entry");
        assert_eq!(loaded[1].seven_zip_version, "older-entry");
    }

    #[tokio::test]
    async fn run_compression_benchmark_with_lzlab_075_includes_adaptive_and_hybrid() {
        use db2worm_archiver::{LzLabArchiver, LzLabConfig, lzlab::mock_lzlab};

        let bin_075 = mock_lzlab::build_mock_lzlab_075_binary();
        let lzlab = LzLabArchiver::new(LzLabConfig::new(bin_075)).unwrap();
        let st = lzlab.run_self_test().await.unwrap();
        let caps_profiles = lzlab_profiles_for_caps(&st.capabilities);
        assert_eq!(caps_profiles.len(), 7);
        assert!(
            caps_profiles
                .iter()
                .any(|p| p.lzlab_profile == Some(LzLabProfile::Adaptive))
        );
        assert!(
            caps_profiles
                .iter()
                .any(|p| p.lzlab_profile == Some(LzLabProfile::Hybrid))
        );

        let tmp = TempDir::new().unwrap();
        let req = CompressionBenchmarkRequest {
            sample_mib: 1,
            projected_db_gb: 60,
            threads: 2,
            priority: CompressionPriority::Low,
            encrypted: false,
            job_id: None,
            job_name: None,
            server_name: "CI-LZLAB-075".to_string(),
            sample_file: None,
            profiles: vec![
                BenchmarkProfileSpec {
                    format: ArchiveFormat::LzLab,
                    level: 2,
                    lzlab_profile: Some(LzLabProfile::Adaptive),
                    lzlab_codec: Some(LzLabCodec::Zstd),
                    parity_k: Some(32),
                },
                BenchmarkProfileSpec {
                    format: ArchiveFormat::LzLab,
                    level: 2,
                    lzlab_profile: Some(LzLabProfile::Hybrid),
                    lzlab_codec: Some(LzLabCodec::Zstd),
                    parity_k: Some(32),
                },
            ],
            lzlab: Some(lzlab),
            include_lzlab: false,
            full: false,
            common_only: false,
            current: None,
            real_backup: None,
            auto_threads: false,
            upload_mbit_s: None,
        };
        let rec = run_compression_benchmark(&cfg_in(tmp.path()), &req)
            .await
            .unwrap();
        assert_eq!(rec.lzlab_version.as_deref(), Some("0.7.5"));
        assert_eq!(rec.results.len(), 2);
        assert!(rec.results[0].label.contains("adaptive"));
        assert!(rec.results[1].label.contains("hybrid"));

        // Hybrid rejects invalid level in validate_benchmark_request and mark_chosen
        let mut bad_hybrid = req.clone();
        bad_hybrid.profiles = vec![BenchmarkProfileSpec {
            format: ArchiveFormat::LzLab,
            level: 3,
            lzlab_profile: Some(LzLabProfile::Hybrid),
            lzlab_codec: Some(LzLabCodec::Zstd),
            parity_k: Some(32),
        }];
        assert!(validate_benchmark_request(&bad_hybrid, MAX_SAMPLE_MIB).is_err());
        assert!(
            CompressionBenchmarkStore::mark_chosen_by_id_with_options(
                tmp.path(),
                &rec.id.to_string(),
                ArchiveFormat::LzLab,
                3,
                Some(LzLabProfile::Hybrid),
                Some(LzLabCodec::Zstd),
                Some(32),
                None,
                None,
            )
            .is_err()
        );
    }
}
