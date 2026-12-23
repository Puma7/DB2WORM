//! Full compression benchmark: finds the useful thread count, measures every method at every
//! level, and works out which combination has the backup on the storage soonest.
//!
//! [`build_matrix_view`] is the only place that turns measurements into total times and
//! suggestions, for any database size and upload speed, without measuring again.

use std::time::{Duration, Instant};

use db2worm_archiver::LzLabCapabilities;
use db2worm_core::{
    LZLAB_DEFAULT_PARITY_K, LZLAB_DEFAULT_ZSTD_LEVEL, Locale, LzLabCodec, LzLabProfile,
};
use serde::{Deserialize, Serialize};
use sysinfo::{CpuRefreshKind, RefreshKind, System};

use crate::benchmark::{
    BenchmarkControl, BenchmarkProfileResult, BenchmarkProfileSpec, CompressionBenchmarkRecord,
    EQUALLY_SMALL_FACTOR, MAX_SIZE_FACTOR_WITHOUT_SPEED, PackBench, TIMEOUT_WARNING_MINUTES,
    format_spec_label,
};
use crate::jobs::ArchiveFormat;
use crate::pipeline::{UploadSpeedEstimate, UploadSpeedSource};

/// Levels above this take much longer for hardly smaller archives.
const MAX_MATRIX_LEVEL: u8 = 5;
/// Highest thread count that a job accepts.
const MAX_THREADS: u8 = 16;
/// The smallest thread count with this share of the best speed is chosen, so that the database
/// server keeps the cores that would bring next to nothing.
const GOOD_ENOUGH_SPEED: f64 = 0.90;
/// The sweet spot is the smallest archive among the settings that take at most this much longer
/// than the fastest one.
pub const SWEET_SPOT_TIME_FACTOR: f64 = 1.10;
/// Shorter measurements are repeated, because chance has a large share in them.
const REPEAT_BELOW_MS: u64 = 4_000;
/// No new measurement starts after this time. Backups wait while a benchmark runs.
pub(crate) const MATRIX_BUDGET: Duration = Duration::from_secs(30 * 60);
/// The operating system updates its CPU counters too rarely for anything shorter.
const MIN_CPU_WINDOW: Duration = Duration::from_millis(500);

/// Programs whose speed grows differently with the thread count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackFamily {
    LzLab,
    /// 7-Zip writes `.7z` and `.zip`.
    SevenZip,
}

impl PackFamily {
    pub(crate) const ALL: [Self; 2] = [Self::LzLab, Self::SevenZip];

    pub(crate) const fn of(format: ArchiveFormat) -> Self {
        match format {
            ArchiveFormat::LzLab => Self::LzLab,
            _ => Self::SevenZip,
        }
    }

    /// A common setting that stands for the family while threads and start-up time are tested.
    pub(crate) const fn test_spec(self) -> BenchmarkProfileSpec {
        match self {
            Self::LzLab => lzlab_spec(LzLabProfile::Compact, LzLabCodec::Zstd, 2),
            Self::SevenZip => BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 1),
        }
    }
}

/// Speed of one program with one thread count.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThreadTest {
    pub family: PackFamily,
    pub threads: u8,
    pub mib_per_sec: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_percent: Option<f64>,
    /// The matrix was measured with this thread count.
    pub chosen: bool,
}

/// A combination without a result, and why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SkippedProfile {
    pub label: String,
    pub reason: String,
}

/// What a full benchmark adds to its record.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkMatrix {
    #[serde(default)]
    pub thread_tests: Vec<ThreadTest>,
    #[serde(default)]
    pub skipped: Vec<SkippedProfile>,
    /// For the database size and upload speed of the run.
    #[serde(default)]
    pub sweet_spot: Option<BenchmarkProfileSpec>,
}

const fn lzlab_spec(profile: LzLabProfile, codec: LzLabCodec, level: u8) -> BenchmarkProfileSpec {
    BenchmarkProfileSpec {
        format: ArchiveFormat::LzLab,
        level,
        lzlab_profile: Some(profile),
        lzlab_codec: Some(codec),
        parity_k: Some(LZLAB_DEFAULT_PARITY_K),
    }
}

/// Every combination of LZLab profile, codec and level up to 5 that `caps` supports.
#[must_use]
pub fn lzlab_specs(caps: &LzLabCapabilities) -> Vec<BenchmarkProfileSpec> {
    let mut specs = Vec::new();
    for (profile, supported) in [
        (LzLabProfile::Compact, true),
        (LzLabProfile::Lean, true),
        (LzLabProfile::Adaptive, caps.supports_adaptive()),
        (LzLabProfile::Hybrid, caps.supports_hybrid()),
        (LzLabProfile::Plain, caps.supports_plain()),
        (LzLabProfile::Utf16, caps.supports_utf16()),
        (LzLabProfile::Ratio, true),
    ] {
        if !supported {
            continue;
        }
        if profile == LzLabProfile::Hybrid {
            specs.push(lzlab_spec(
                profile,
                LzLabCodec::Zstd,
                LZLAB_DEFAULT_ZSTD_LEVEL,
            ));
            continue;
        }
        for (codec, supported) in [
            (LzLabCodec::Lz4, caps.supports_lz4()),
            (LzLabCodec::ZstdFast1, caps.supports_fast1()),
        ] {
            if supported && profile.codec_conflict(codec).is_none() {
                specs.push(lzlab_spec(profile, codec, LZLAB_DEFAULT_ZSTD_LEVEL));
            }
        }
        specs.extend(
            (1..=MAX_MATRIX_LEVEL).map(|level| lzlab_spec(profile, LzLabCodec::Zstd, level)),
        );
    }
    specs
}

/// 7-Zip and ZIP up to level 5. ZIP levels 2 and 4 are the same as 1 and 3.
#[must_use]
pub fn seven_zip_specs() -> Vec<BenchmarkProfileSpec> {
    (0..=MAX_MATRIX_LEVEL)
        .map(|level| BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, level))
        .chain([1, 3, 5].map(|level| BenchmarkProfileSpec::simple(ArchiveFormat::Zip, level)))
        .collect()
}

/// The settings of a short run with real data: fast ones that also save space.
#[must_use]
pub fn is_common(spec: &BenchmarkProfileSpec) -> bool {
    let codec = spec.lzlab_codec.unwrap_or_default();
    match (spec.format, spec.lzlab_profile) {
        (ArchiveFormat::SevenZip, _) => matches!(spec.level, 1 | 3),
        (ArchiveFormat::LzLab, Some(LzLabProfile::Utf16)) => {
            codec != LzLabCodec::Zstd || spec.level <= 3
        }
        (
            ArchiveFormat::LzLab,
            Some(LzLabProfile::Compact | LzLabProfile::Plain | LzLabProfile::Adaptive),
        ) => codec == LzLabCodec::Zstd && spec.level == LZLAB_DEFAULT_ZSTD_LEVEL,
        _ => false,
    }
}

/// Thread counts worth testing on a server with `cores` logical cores. A short run leaves out one
/// and two threads, which take longest and never win on a server with more cores.
fn thread_candidates(cores: usize, is_short: bool) -> Vec<u8> {
    let most = cores.clamp(1, usize::from(MAX_THREADS)) as u8;
    let mut counts: Vec<u8> = [1, 2, 4, 6, 8, 12]
        .into_iter()
        .filter(|n| *n < most && (!is_short || *n >= 4))
        .collect();
    counts.push(most);
    counts
}

/// Marks the smallest thread count that is nearly as fast as the best one, and returns it.
fn choose_threads(tests: &mut [ThreadTest]) -> Option<u8> {
    let best = tests.iter().map(|t| t.mib_per_sec).fold(0.0, f64::max);
    let chosen = tests
        .iter_mut()
        .filter(|t| t.mib_per_sec >= best * GOOD_ENOUGH_SPEED)
        .min_by_key(|t| t.threads)?;
    chosen.chosen = true;
    Some(chosen.threads)
}

/// Average load of the whole server between two calls.
struct CpuMeter {
    system: System,
    since: Instant,
}

impl CpuMeter {
    fn new() -> Self {
        Self {
            system: System::new_with_specifics(
                RefreshKind::nothing().with_cpu(CpuRefreshKind::nothing().with_cpu_usage()),
            ),
            since: Instant::now(),
        }
    }

    fn restart(&mut self) {
        self.system.refresh_cpu_usage();
        self.since = Instant::now();
    }

    fn read(&mut self) -> Option<f64> {
        let elapsed = self.since.elapsed();
        self.restart();
        (elapsed >= MIN_CPU_WINDOW)
            .then(|| f64::from(self.system.global_cpu_usage()).clamp(0.0, 100.0))
    }
}

async fn measure_steadily(
    bench: &PackBench,
    meter: &mut CpuMeter,
    spec: &BenchmarkProfileSpec,
    threads: u8,
    control: &BenchmarkControl<'_>,
) -> Result<BenchmarkProfileResult, String> {
    let mut best: Option<BenchmarkProfileResult> = None;
    for _ in 0..2 {
        meter.restart();
        let mut result = bench.measure(spec, threads, control).await?;
        result.cpu_percent = meter.read();
        result.threads = Some(threads);
        let is_long = result.duration_ms >= REPEAT_BELOW_MS;
        if best
            .as_ref()
            .is_none_or(|b| result.duration_ms < b.duration_ms)
        {
            best = Some(result);
        }
        if is_long {
            break;
        }
    }
    best.ok_or_else(|| "no measurement".to_string())
}

pub(crate) struct MatrixRun {
    pub(crate) results: Vec<BenchmarkProfileResult>,
    pub(crate) matrix: BenchmarkMatrix,
    /// Thread count of the first program that was measured.
    pub(crate) threads: u8,
}

/// Measures `specs`, first LZLab, then 7-Zip. A combination that fails or no longer fits into the
/// time budget is listed as skipped; the others still count.
pub(crate) async fn run_matrix(
    bench: &PackBench,
    specs: &[BenchmarkProfileSpec],
    fixed_threads: Option<u8>,
    is_short: bool,
    budget: Duration,
    control: &BenchmarkControl<'_>,
) -> Result<MatrixRun, String> {
    let started = Instant::now();
    let out_of_time = || started.elapsed() >= budget;
    let mut meter = CpuMeter::new();
    let cores = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let families: Vec<PackFamily> = PackFamily::ALL
        .into_iter()
        .filter(|family| specs.iter().any(|s| PackFamily::of(s.format) == *family))
        .collect();
    let candidates = if fixed_threads.is_some() {
        Vec::new()
    } else {
        thread_candidates(cores, is_short)
    };
    let total = families.len() * candidates.len() + specs.len();
    let mut done = 0;
    let mut matrix = BenchmarkMatrix::default();
    let mut results = Vec::with_capacity(specs.len());
    let mut first_threads = None;

    for family in families {
        let spec = family.test_spec();
        let mut tests = Vec::with_capacity(candidates.len());
        for &threads in &candidates {
            done += 1;
            if out_of_time() {
                continue;
            }
            let label = format!("{} · {threads} CPU", format_spec_label(&spec));
            control.report(format!("{done}/{total} · {label}"));
            let result = measure_steadily(bench, &mut meter, &spec, threads, control).await;
            if control.is_cancelled() {
                return Err("cancelled".to_string());
            }
            match result {
                Ok(result) => tests.push(ThreadTest {
                    family,
                    threads,
                    mib_per_sec: result.throughput_mib_per_sec,
                    cpu_percent: result.cpu_percent,
                    chosen: false,
                }),
                // For example more memory than `lzlab.max_memory_mib` allows; fewer threads may fit.
                Err(reason) => matrix.skipped.push(SkippedProfile { label, reason }),
            }
        }
        let threads = fixed_threads
            .or_else(|| choose_threads(&mut tests))
            .unwrap_or(1);
        first_threads.get_or_insert(threads);
        matrix.thread_tests.append(&mut tests);

        for spec in specs.iter().filter(|s| PackFamily::of(s.format) == family) {
            done += 1;
            let label = format_spec_label(spec);
            if out_of_time() {
                matrix.skipped.push(SkippedProfile {
                    label,
                    reason: format!("time limit of {} minutes reached", budget.as_secs() / 60),
                });
                continue;
            }
            control.report(format!("{done}/{total} · {label}"));
            let result = measure_steadily(bench, &mut meter, spec, threads, control).await;
            if control.is_cancelled() {
                return Err("cancelled".to_string());
            }
            match result {
                Ok(result) => results.push(result),
                Err(reason) => matrix.skipped.push(SkippedProfile { label, reason }),
            }
        }
    }
    if results.is_empty() {
        let reason = matrix.skipped.first().map(|s| s.reason.clone());
        return Err(reason.unwrap_or_else(|| "nothing was measured".to_string()));
    }
    Ok(MatrixRun {
        results,
        matrix,
        threads: first_threads.unwrap_or(1),
    })
}

/// One measured combination, projected to a database size and upload speed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatrixCell {
    /// Index in the `results` of the record.
    pub result: usize,
    pub label: String,
    pub threads: u8,
    pub archive_gb: f64,
    pub savings_percent: f64,
    pub pack_minutes: f64,
    pub upload_minutes: Option<f64>,
    /// Packing plus upload; only packing while no upload speed is known.
    pub total_minutes: f64,
    pub cpu_percent: Option<f64>,
    pub exceeds_timeout: bool,
    /// Never suggested: it would leave out the encryption that the run was measured with, or it
    /// would hit the time limit of the archiver.
    pub is_candidate: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatrixRow {
    pub label: String,
    /// One entry per column.
    pub cells: Vec<Option<MatrixCell>>,
}

/// Indexes in the `results` of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MatrixPicks {
    pub sweet_spot: usize,
    pub fastest: usize,
    pub smallest: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatrixView {
    pub projected_db_gb: u64,
    pub upload_mbit_s: Option<f64>,
    pub upload_source: Option<UploadSpeedSource>,
    pub columns: Vec<&'static str>,
    pub rows: Vec<MatrixRow>,
    pub picks: Option<MatrixPicks>,
}

fn project(
    results: &[BenchmarkProfileResult],
    db_gb: u64,
    speed: Option<&UploadSpeedEstimate>,
    encrypted: bool,
    run_threads: u8,
) -> Vec<MatrixCell> {
    results
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let archive_gb = db_gb as f64 * r.compression_ratio_percent / 100.0;
            let pack_minutes = db_gb as f64 * 1024.0 / r.throughput_mib_per_sec.max(0.01) / 60.0;
            let upload_minutes = speed.map(|s| s.minutes_for_gib(archive_gb));
            let exceeds_timeout = pack_minutes >= TIMEOUT_WARNING_MINUTES;
            let can_encrypt = r.can_encrypt || r.format != ArchiveFormat::LzLab;
            MatrixCell {
                result: index,
                label: r.label.clone(),
                threads: r.threads.unwrap_or(run_threads),
                archive_gb,
                // Rounded, so that an uncompressed archive does not show as "-0%".
                savings_percent: (r.space_savings_percent * 10.0).round() / 10.0 + 0.0,
                pack_minutes,
                upload_minutes,
                total_minutes: pack_minutes + upload_minutes.unwrap_or(0.0),
                cpu_percent: r.cpu_percent,
                exceeds_timeout,
                is_candidate: !exceeds_timeout && (can_encrypt || !encrypted),
            }
        })
        .collect()
}

/// The smallest archive among `cells`. Archives within 1% count as equally small; then time decides.
fn smallest<'a>(cells: impl Iterator<Item = &'a MatrixCell> + Clone) -> Option<&'a MatrixCell> {
    let least = cells
        .clone()
        .map(|c| c.archive_gb)
        .fold(f64::INFINITY, f64::min);
    cells
        .filter(|c| c.archive_gb <= least * EQUALLY_SMALL_FACTOR)
        .min_by(|a, b| a.total_minutes.total_cmp(&b.total_minutes))
}

fn pick(cells: &[MatrixCell], is_speed_known: bool) -> Option<MatrixPicks> {
    let candidates = cells.iter().filter(|c| c.is_candidate);
    let smallest_cell = smallest(candidates.clone())?;
    // Without an upload speed, large archives look fast although their upload takes long.
    let max_gb = if is_speed_known {
        f64::INFINITY
    } else {
        smallest_cell.archive_gb * MAX_SIZE_FACTOR_WITHOUT_SPEED
    };
    let timed = candidates.filter(|c| c.archive_gb <= max_gb);
    let fastest = timed
        .clone()
        .min_by(|a, b| a.total_minutes.total_cmp(&b.total_minutes))?;
    let limit = fastest.total_minutes * SWEET_SPOT_TIME_FACTOR;
    let sweet_spot = smallest(timed.filter(|c| c.total_minutes <= limit))?;
    Some(MatrixPicks {
        sweet_spot: sweet_spot.result,
        fastest: fastest.result,
        smallest: smallest_cell.result,
    })
}

/// The setting to suggest for a database of `db_gb` GiB.
#[must_use]
pub fn find_sweet_spot(
    results: &[BenchmarkProfileResult],
    db_gb: u64,
    speed: Option<&UploadSpeedEstimate>,
    encrypted: bool,
) -> Option<BenchmarkProfileSpec> {
    let cells = project(results, db_gb, speed, encrypted, 1);
    let picks = pick(&cells, speed.is_some())?;
    results
        .get(picks.sweet_spot)
        .map(BenchmarkProfileResult::spec)
}

const COLUMNS: [&str; 8] = ["store", "lz4", "fast1", "l1", "l2", "l3", "l4", "l5"];

fn column_of(result: &BenchmarkProfileResult) -> Option<&'static str> {
    match (result.format, result.lzlab_codec.unwrap_or_default()) {
        (ArchiveFormat::LzLab, LzLabCodec::Lz4) => Some("lz4"),
        (ArchiveFormat::LzLab, LzLabCodec::ZstdFast1) => Some("fast1"),
        _ => match result.level {
            0 => Some("store"),
            level @ 1..=MAX_MATRIX_LEVEL => COLUMNS.get(usize::from(level) + 2).copied(),
            _ => None,
        },
    }
}

fn row_label(result: &BenchmarkProfileResult) -> String {
    match result.format {
        ArchiveFormat::LzLab => format!(
            "LZLab {}",
            result.lzlab_profile.unwrap_or_default().as_str()
        ),
        ArchiveFormat::Zip => "ZIP".to_string(),
        _ if result.parity_k.is_some() => "7-Zip + .lzf".to_string(),
        _ => "7-Zip".to_string(),
    }
}

/// Method × level for a database of `db_gb` GiB and an upload with `speed`.
#[must_use]
pub fn build_matrix_view(
    record: &CompressionBenchmarkRecord,
    db_gb: u64,
    speed: Option<&UploadSpeedEstimate>,
) -> MatrixView {
    let cells = project(
        &record.results,
        db_gb,
        speed,
        record.encrypted,
        record.threads,
    );
    let picks = pick(&cells, speed.is_some());
    let used = |column: &str| record.results.iter().any(|r| column_of(r) == Some(column));
    let columns: Vec<&'static str> = COLUMNS.into_iter().filter(|c| used(c)).collect();
    let mut rows: Vec<MatrixRow> = Vec::new();
    for (result, cell) in record.results.iter().zip(cells) {
        let Some(column) =
            column_of(result).and_then(|name| columns.iter().position(|c| *c == name))
        else {
            continue;
        };
        let label = row_label(result);
        let row = match rows.iter().position(|r| r.label == label) {
            Some(row) => row,
            None => {
                rows.push(MatrixRow {
                    label,
                    cells: vec![None; columns.len()],
                });
                rows.len() - 1
            }
        };
        rows[row].cells[column] = Some(cell);
    }
    MatrixView {
        projected_db_gb: db_gb,
        upload_mbit_s: speed.map(|s| s.mb_per_sec * 8.0),
        upload_source: speed.map(|s| s.source),
        columns,
        rows,
        picks,
    }
}

/// Matrix, threads and suggestions of a full benchmark for the terminal; `None` for other runs.
#[must_use]
pub fn sweet_spot_text(record: &CompressionBenchmarkRecord, locale: Locale) -> Option<String> {
    use std::fmt::Write as _;
    let matrix = record.matrix.as_ref()?;
    let is_de = locale == Locale::De;
    let view = build_matrix_view(record, record.projected_db_gb, record.upload_speed.as_ref());
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        match (view.upload_mbit_s, is_de) {
            (Some(mbit), true) =>
                format!("Gesamtzeit in Minuten (Packen + Upload mit {mbit:.0} Mbit/s) / Ersparnis"),
            (Some(mbit), false) =>
                format!("Total minutes (packing + upload at {mbit:.0} Mbit/s) / savings"),
            (None, true) =>
                "Packzeit in Minuten / Ersparnis (Upload unbekannt: --upload-mbit angeben)"
                    .to_string(),
            (None, false) =>
                "Packing minutes / savings (upload speed unknown: use --upload-mbit)".to_string(),
        }
    );
    let _ = write!(out, "{:<15}", "");
    for column in &view.columns {
        let _ = write!(out, " | {:>11}", column.to_uppercase());
    }
    out.push('\n');
    for row in &view.rows {
        let _ = write!(out, "{:<15}", row.label);
        for cell in &row.cells {
            let text = cell.as_ref().map_or_else(String::new, |c| {
                format!("{:.0} / {:.1}%", c.total_minutes, c.savings_percent)
            });
            let _ = write!(out, " | {text:>11}");
        }
        out.push('\n');
    }
    out.push('\n');
    for test in &matrix.thread_tests {
        let _ = writeln!(
            out,
            "{:<6} Threads {:>2}: {:>7.0} MiB/s{}",
            match test.family {
                PackFamily::LzLab => "LZLab",
                PackFamily::SevenZip => "7-Zip",
            },
            test.threads,
            test.mib_per_sec,
            if test.chosen { "  <==" } else { "" }
        );
    }
    for skipped in &matrix.skipped {
        let _ = writeln!(
            out,
            "{}: {} ({})",
            if is_de { "Ausgelassen" } else { "Skipped" },
            skipped.label,
            skipped.reason
        );
    }
    out.push('\n');
    if let Some(picks) = view.picks {
        let cells: Vec<&MatrixCell> = view.rows.iter().flat_map(|r| &r.cells).flatten().collect();
        for (title, index) in [
            ("Sweet Spot", picks.sweet_spot),
            (
                if is_de { "Am schnellsten" } else { "Fastest" },
                picks.fastest,
            ),
            (
                if is_de { "Am kleinsten" } else { "Smallest" },
                picks.smallest,
            ),
        ] {
            if let Some(cell) = cells.iter().find(|c| c.result == index) {
                let _ = writeln!(
                    out,
                    "{title:<15} {} · {} Threads · {:.0} min · {:.1} GiB",
                    cell.label, cell.threads, cell.total_minutes, cell.archive_gb
                );
            }
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use db2worm_core::OperationId;

    use super::*;
    use crate::benchmark::{
        BenchmarkSampleSource, compute_profile_metrics, manual_upload_speed, select_recommendation,
    };
    use crate::jobs::CompressionPriority;

    const SAMPLE: u64 = 256 * 1024 * 1024;

    /// A row that keeps `size` percent of the data and packs `mib_s`.
    fn row(spec: BenchmarkProfileSpec, size: u64, mib_s: u64) -> BenchmarkProfileResult {
        let mut r = compute_profile_metrics(
            spec.format,
            spec.level,
            SAMPLE,
            SAMPLE * size / 100,
            256_000 / mib_s,
            100,
        );
        r.label = format_spec_label(&spec);
        r.lzlab_profile = spec.lzlab_profile;
        r.lzlab_codec = spec.lzlab_codec;
        r.parity_k = spec.parity_k;
        r.can_encrypt = true;
        r
    }

    fn rows() -> Vec<BenchmarkProfileResult> {
        let compact = |codec, level| lzlab_spec(LzLabProfile::Compact, codec, level);
        vec![
            row(compact(LzLabCodec::Lz4, 2), 60, 1000),
            row(compact(LzLabCodec::Zstd, 2), 45, 500),
            row(compact(LzLabCodec::Zstd, 5), 42, 200),
            row(
                BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 0),
                100,
                800,
            ),
            row(
                BenchmarkProfileSpec::simple(ArchiveFormat::SevenZip, 5),
                35,
                10,
            ),
        ]
    }

    fn record(results: Vec<BenchmarkProfileResult>, encrypted: bool) -> CompressionBenchmarkRecord {
        CompressionBenchmarkRecord {
            id: OperationId::new(),
            created_at_utc: Utc::now(),
            server_name: "NUC".to_string(),
            os: "linux".to_string(),
            cpu_count: 8,
            job_id: None,
            job_name: None,
            seven_zip_version: "26.06".to_string(),
            seven_zip_sha256_prefix: String::new(),
            sample_source: BenchmarkSampleSource::SyntheticDbPages,
            sample_size_bytes: SAMPLE,
            projected_db_gb: 100,
            threads: 4,
            priority: CompressionPriority::BelowNormal,
            encrypted,
            recommendation: select_recommendation(&results, 100),
            results,
            fastest: None,
            upload_speed: None,
            chosen: None,
            lzlab_version: None,
            lzlab_sha256_prefix: None,
            lzlab_simd_path: None,
            matrix: Some(BenchmarkMatrix::default()),
            real_backup: None,
        }
    }

    fn labels(results: &[BenchmarkProfileResult], db_gb: u64, mbit: Option<f64>) -> [String; 3] {
        let speed = mbit.map(|m| manual_upload_speed(m).unwrap());
        let cells = project(results, db_gb, speed.as_ref(), true, 1);
        let p = pick(&cells, speed.is_some()).unwrap();
        [p.sweet_spot, p.fastest, p.smallest].map(|i| results[i].label.clone())
    }

    #[test]
    fn total_time_is_packing_plus_upload_for_the_given_size() {
        let speed = manual_upload_speed(300.0).unwrap();
        let cells = project(&rows(), 200, Some(&speed), true, 4);
        let l2 = &cells[1];
        assert!((l2.archive_gb - 90.0).abs() < 0.1);
        // 200 GiB at 500 MiB/s, then 90 GiB at 37.5 MB/s.
        assert!((l2.pack_minutes - 6.83).abs() < 0.05, "{l2:?}");
        assert!((l2.upload_minutes.unwrap() - 42.95).abs() < 0.1, "{l2:?}");
        assert!((l2.total_minutes - 49.78).abs() < 0.1, "{l2:?}");
        assert_eq!(l2.threads, 4);
    }

    #[test]
    fn upload_speed_moves_the_sweet_spot() {
        let rows = rows();
        // A slow line favors small archives, a fast one quick packing.
        let [slow, _, smallest] = labels(&rows, 100, Some(50.0));
        assert_eq!(slow, "LZLab compact Zstd L5 +K32");
        assert_eq!(smallest, "7z L5");
        let [fast, fastest, _] = labels(&rows, 100, Some(10_000.0));
        assert_eq!(fast, "LZLab compact LZ4 +K32");
        assert_eq!(fastest, fast);
        // The sweet spot may take a little longer than the fastest setting if it saves space.
        let [sweet, fastest, _] = labels(&rows, 100, Some(300.0));
        assert_eq!(fastest, "LZLab compact Zstd L2 +K32");
        assert_eq!(sweet, fastest);
    }

    #[test]
    fn settings_beyond_the_time_limit_are_never_suggested() {
        // 7z L5 would pack 500 GiB for 14 hours.
        let [_, _, smallest] = labels(&rows(), 500, Some(50.0));
        assert_eq!(smallest, "LZLab compact Zstd L5 +K32");
    }

    #[test]
    fn without_upload_speed_large_archives_do_not_count_as_fast() {
        let [sweet, fastest, _] = labels(&rows(), 100, None);
        assert_eq!(fastest, "LZLab compact Zstd L5 +K32");
        assert_eq!(sweet, fastest);
    }

    #[test]
    fn unencrypted_settings_are_only_suggested_for_unencrypted_runs() {
        let mut rows = rows();
        for r in rows.iter_mut().filter(|r| r.format == ArchiveFormat::LzLab) {
            r.can_encrypt = false;
        }
        let speed = manual_upload_speed(300.0).unwrap();
        let sweet = |encrypted| {
            find_sweet_spot(&rows, 100, Some(&speed), encrypted)
                .unwrap()
                .format
        };
        assert_eq!(sweet(true), ArchiveFormat::SevenZip);
        assert_eq!(sweet(false), ArchiveFormat::LzLab);
        assert_eq!(find_sweet_spot(&[], 100, None, true), None);
    }

    #[test]
    fn matrix_view_has_one_row_per_method_and_one_column_per_level() {
        let view = build_matrix_view(&record(rows(), true), 100, None);
        assert_eq!(view.columns, ["store", "lz4", "l2", "l5"]);
        let labels: Vec<&str> = view.rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, ["LZLab compact", "7-Zip"]);
        let filled = |row: usize| -> Vec<bool> {
            view.rows[row].cells.iter().map(Option::is_some).collect()
        };
        assert_eq!(filled(0), [false, true, true, true]);
        assert_eq!(filled(1), [true, false, false, true]);
        assert_eq!(view.upload_mbit_s, None);
    }

    #[test]
    fn thread_choice_prefers_fewer_threads_when_more_bring_little() {
        assert_eq!(thread_candidates(1, false), [1]);
        assert_eq!(thread_candidates(4, false), [1, 2, 4]);
        assert_eq!(thread_candidates(10, false), [1, 2, 4, 6, 8, 10]);
        assert_eq!(thread_candidates(64, false), [1, 2, 4, 6, 8, 12, 16]);
        assert_eq!(thread_candidates(32, true), [4, 6, 8, 12, 16]);
        assert_eq!(thread_candidates(2, true), [2]);
        let mut tests: Vec<ThreadTest> = [(1, 100.0), (2, 190.0), (4, 300.0), (8, 320.0)]
            .map(|(threads, mib_per_sec)| ThreadTest {
                family: PackFamily::LzLab,
                threads,
                mib_per_sec,
                cpu_percent: None,
                chosen: false,
            })
            .into();
        assert_eq!(choose_threads(&mut tests), Some(4));
        assert_eq!(tests.iter().filter(|t| t.chosen).count(), 1);
        assert_eq!(choose_threads(&mut []), None);
    }

    #[test]
    fn terminal_text_names_the_suggestions_and_what_was_left_out() {
        let mut rec = record(rows(), true);
        rec.upload_speed = Some(manual_upload_speed(300.0).unwrap());
        rec.matrix = Some(BenchmarkMatrix {
            thread_tests: vec![ThreadTest {
                family: PackFamily::LzLab,
                threads: 4,
                mib_per_sec: 500.0,
                cpu_percent: Some(90.0),
                chosen: true,
            }],
            skipped: vec![SkippedProfile {
                label: "7z L4".to_string(),
                reason: "timeout".to_string(),
            }],
            sweet_spot: None,
        });
        let de = sweet_spot_text(&rec, Locale::De).unwrap();
        assert!(de.contains("Upload mit 300 Mbit/s"), "{de}");
        assert!(
            de.contains("Sweet Spot      LZLab compact Zstd L2 +K32"),
            "{de}"
        );
        assert!(de.contains("Ausgelassen: 7z L4 (timeout)"), "{de}");
        assert!(de.contains("Threads  4:     500 MiB/s  <=="), "{de}");
        let en = sweet_spot_text(&rec, Locale::En).unwrap();
        assert!(en.contains("Smallest        7z L5"), "{en}");
        rec.matrix = None;
        assert_eq!(sweet_spot_text(&rec, Locale::En), None);
    }
}
