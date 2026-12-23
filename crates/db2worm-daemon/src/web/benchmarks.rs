use super::*;
use crate::benchmark::{
    BenchmarkControl, MAX_PROJECTED_DB_GB, MIN_PROJECTED_DB_GB, manual_upload_speed,
    run_compression_benchmark_with_control,
};
use crate::benchmark_matrix::build_matrix_view;
use crate::real_benchmark::{
    DEFAULT_REAL_SAMPLE_MIB, RealBenchmarkRequest, RealSample, compare_with_backups, spec_of_job,
};
use crate::run_profile::PHASE_BENCHMARK;

/// Deduplication key: only one compression benchmark runs at a time.
const BENCHMARK_TASK: &str = "benchmark:compression";

pub(super) fn archive_format_slug(fmt: ArchiveFormat) -> &'static str {
    match fmt {
        ArchiveFormat::SevenZip => "seven_zip",
        ArchiveFormat::Zip => "zip",
        ArchiveFormat::None => "none",
        ArchiveFormat::LzLab => "lz_lab",
    }
}

pub(super) fn build_benchmark_record_views(
    clock: &DisplayClock,
    records: &[CompressionBenchmarkRecord],
    locale: Locale,
) -> Vec<BenchmarkRecordView> {
    let is_de = locale == Locale::De;
    records
        .iter()
        .map(|rec| {
            let sample_label = match &rec.sample_source {
                BenchmarkSampleSource::SyntheticDbPages => {
                    if is_de {
                        "Synthetische DB-Pages".to_string()
                    } else {
                        "Synthetic DB pages".to_string()
                    }
                }
                BenchmarkSampleSource::ExistingFile { file_name } => match &rec.real_backup {
                    Some(backup) if is_de => format!("Echtes Backup von {}", backup.database),
                    Some(backup) => format!("Real backup of {}", backup.database),
                    None => file_name.clone(),
                },
            };
            let chosen_label = rec
                .chosen
                .as_ref()
                .map(|c| {
                    let lbl = format_spec_label(&BenchmarkProfileSpec {
                        format: c.format,
                        level: c.level,
                        lzlab_profile: c.lzlab_profile,
                        lzlab_codec: c.lzlab_codec,
                        parity_k: c.parity_k,
                    });
                    match c.job_name.as_deref() {
                        Some(jn) if !jn.is_empty() => format!("{lbl} ({jn})"),
                        _ => lbl,
                    }
                })
                .unwrap_or_default();
            let results = rec
                .results
                .iter()
                .map(|r| {
                    let is_chosen = rec.chosen.as_ref().is_some_and(|c| {
                        c.format == r.format
                            && c.level == r.level
                            && c.lzlab_profile == r.lzlab_profile
                            && c.lzlab_codec == r.lzlab_codec
                            && c.parity_k == r.parity_k
                    });
                    BenchmarkResultRowView {
                        format_value: archive_format_slug(r.format).to_string(),
                        level: r.level,
                        lzlab_profile: r
                            .lzlab_profile
                            .map(|p| p.as_str().to_string())
                            .unwrap_or_default(),
                        lzlab_codec: r
                            .lzlab_codec
                            .map(|c| c.as_str().to_string())
                            .unwrap_or_default(),
                        parity_k: r.parity_k.map(|k| k.to_string()).unwrap_or_default(),
                        sidecar_mib: if r.sidecar_size_bytes > 0 {
                            format!("{:.2} MiB", r.sidecar_size_bytes as f64 / (1024.0 * 1024.0))
                        } else {
                            String::new()
                        },
                        label: r.label.clone(),
                        ratio_pct: format!("{:.1}%", r.compression_ratio_percent),
                        savings_pct: format!("{:.1}%", r.space_savings_percent),
                        throughput: format!("{:.1} MiB/s", r.throughput_mib_per_sec),
                        projected_archive_gb: format!("{:.1} GiB", r.projected_archive_gb),
                        projected_minutes: format!("{:.1} min", r.projected_duration_minutes),
                        is_recommended: rec.suggested_row() == Some(r),
                        threads: r.threads.unwrap_or(rec.threads),
                        is_fastest: rec
                            .fastest
                            .as_ref()
                            .is_some_and(|f| r.matches_spec(&f.spec)),
                        exceeds_timeout: r.exceeds_timeout_budget,
                        is_chosen,
                    }
                })
                .collect();
            BenchmarkRecordView {
                id: rec.id.to_string(),
                created_utc: clock.minute(rec.created_at_utc),
                server_name: rec.server_name.clone(),
                seven_zip_version: rec.seven_zip_version.clone(),
                seven_zip_sha256_prefix: rec.seven_zip_sha256_prefix.clone(),
                lzlab_version: rec.lzlab_version.clone().unwrap_or_default(),
                lzlab_sha256_prefix: rec.lzlab_sha256_prefix.clone().unwrap_or_default(),
                lzlab_simd_path: rec.lzlab_simd_path.clone().unwrap_or_default(),
                sample_label,
                sample_mib: format!("{:.1}", rec.sample_size_bytes as f64 / (1024.0 * 1024.0)),
                projected_db_gb: rec.projected_db_gb,
                threads: rec.threads,
                encrypted: rec.encrypted,
                is_matrix: rec.matrix.is_some(),
                recommended_label: rec.suggested_label(),
                recommended_reason: if rec.matrix.is_some() {
                    String::new()
                } else if is_de {
                    rec.recommendation.reason_de.clone()
                } else {
                    rec.recommendation.reason_en.clone()
                },
                fastest_label: rec
                    .fastest
                    .as_ref()
                    .filter(|_| rec.matrix.is_none())
                    .map(|f| f.label.clone())
                    .unwrap_or_default(),
                fastest_can_encrypt: rec.fastest.as_ref().is_some_and(|f| f.can_encrypt),
                fastest_reason: rec
                    .fastest
                    .as_ref()
                    .map(|f| if is_de { &f.reason_de } else { &f.reason_en }.clone())
                    .unwrap_or_default(),
                chosen_label,
                results,
            }
        })
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BenchmarkRunRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) sample_mib: Option<u64>,
    pub(super) projected_db_gb: Option<u64>,
    pub(super) threads: Option<u8>,
    pub(super) priority: Option<String>,
    pub(super) encrypted: Option<bool>,
    pub(super) include_lzlab: Option<bool>,
    /// Measures every method and level and finds the thread count itself unless `threads` is set.
    pub(super) full: Option<bool>,
    pub(super) upload_mbit_s: Option<f64>,
    pub(super) job_id: Option<String>,
    /// Waits for the next full backup of `job_id` and measures blocks of it.
    pub(super) real_data: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RealBenchmarkCancelRequest {
    pub(super) csrf_token: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BenchmarkChooseRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) benchmark_id: String,
    pub(super) format: String,
    pub(super) level: u8,
    pub(super) lzlab_profile: Option<String>,
    pub(super) lzlab_codec: Option<String>,
    pub(super) parity_k: Option<u8>,
    pub(super) job_id: Option<String>,
}

pub(super) async fn benchmark_history_handler(State(state): State<Arc<AppState>>) -> Response {
    let data_dir = state.config_snapshot().data_dir.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        CompressionBenchmarkStore::load(&data_dir)
            .map(|records| (records, RealBenchmarkRequest::load(&data_dir)))
    });
    match loaded.await {
        Ok(Ok((records, waiting))) => {
            Json(serde_json::json!({ "ok": true, "records": records, "waiting": waiting }))
                .into_response()
        }
        Ok(Err(err)) => Json(serde_json::json!({ "ok": false, "error": err })).into_response(),
        Err(err) => {
            Json(serde_json::json!({ "ok": false, "error": format!("history load failed: {err}") }))
                .into_response()
        }
    }
}

/// Logs a rejected or failed benchmark request and says what to do next.
fn benchmark_error(op_id: OperationId, code: &str, problem: &str, next_step: &str) -> Response {
    let problem = problem.trim_end_matches('.');
    tracing::warn!(operation_id = %op_id, code, error = problem, "Benchmark request failed");
    Json(serde_json::json!({
        "ok": false,
        "operation_id": op_id,
        "error": format!("[{code}] {problem}. Next step: {next_step} (operation_id={op_id})")
    }))
    .into_response()
}

pub(super) async fn benchmark_run_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BenchmarkRunRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let full = req.full.unwrap_or(false);
    let real_data = req.real_data.unwrap_or(false);
    let sample_mib = req.sample_mib.unwrap_or(if real_data {
        DEFAULT_REAL_SAMPLE_MIB
    } else if full {
        crate::benchmark::DEFAULT_FULL_SAMPLE_MIB
    } else {
        crate::benchmark::DEFAULT_SAMPLE_MIB
    });
    let projected_db_gb = req.projected_db_gb.unwrap_or(DEFAULT_PROJECTED_DB_GB);
    let threads = req.threads.unwrap_or(2);
    if threads > MAX_WEB_BENCHMARK_THREADS {
        return benchmark_error(
            op_id,
            "E_BENCHMARK_INPUT",
            &format!("threads ({threads}) exceeds Web UI limit (1..={MAX_WEB_BENCHMARK_THREADS})"),
            "Choose a smaller number of threads.",
        );
    }
    let priority = match req
        .priority
        .as_deref()
        .unwrap_or("below_normal")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "low" => CompressionPriority::Low,
        "below_normal" => CompressionPriority::BelowNormal,
        "normal" => CompressionPriority::Normal,
        "high" => CompressionPriority::High,
        other => {
            return benchmark_error(
                op_id,
                "E_BENCHMARK_INPUT",
                &format!("invalid priority '{other}'"),
                "Use low, below_normal, normal or high.",
            );
        }
    };
    let job_id = clean_opt(req.job_id);
    let job = job_id
        .as_deref()
        .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)));
    let job_name = job.map(|j| j.name.clone());
    // With real data, the job decides.
    let encrypted = req.encrypted.unwrap_or_else(|| {
        job.filter(|_| real_data)
            .is_none_or(|j| j.compression.encrypt)
    });
    let want_lzlab = req.include_lzlab.unwrap_or(full || real_data);
    let lzlab_archiver = if want_lzlab {
        match resolve_lzlab_archiver(
            &cfg,
            Some(threads),
            matches!(
                priority,
                CompressionPriority::Low | CompressionPriority::BelowNormal
            ),
        ) {
            Ok(Some(lz)) => Some(lz),
            Ok(None) => {
                return benchmark_error(
                    op_id,
                    "E_BENCHMARK_LZLAB",
                    LZLAB_MISSING,
                    "Set the path to LZLab in the settings, or measure without LZLab.",
                );
            }
            Err(err) => {
                return benchmark_error(
                    op_id,
                    "E_BENCHMARK_LZLAB",
                    &err,
                    "Check the LZLab settings, or measure without LZLab.",
                );
            }
        }
    } else {
        None
    };
    let bench_req = CompressionBenchmarkRequest {
        sample_mib,
        projected_db_gb,
        threads,
        priority,
        encrypted,
        job_id,
        job_name,
        server_name: cfg.server.server_name.clone(),
        sample_file: None,
        profiles: default_benchmark_profiles(),
        lzlab: lzlab_archiver,
        include_lzlab: want_lzlab,
        full,
        auto_threads: req.threads.is_none(),
        upload_mbit_s: req.upload_mbit_s,
        ..CompressionBenchmarkRequest::default()
    };
    if let Err(err) = validate_benchmark_request(&bench_req, crate::benchmark::MAX_SAMPLE_MIB) {
        return benchmark_error(
            op_id,
            "E_BENCHMARK_INPUT",
            &err,
            "Correct the value in the form and start the benchmark again.",
        );
    }
    if real_data {
        let (Some(job_id), Some(job_name)) = (bench_req.job_id, bench_req.job_name) else {
            return benchmark_error(
                op_id,
                "E_BENCHMARK_INPUT",
                "A measurement with real data needs a backup job",
                "Choose the backup job whose next full backup is measured.",
            );
        };
        let waiting = RealBenchmarkRequest {
            id: op_id,
            job_id,
            job_name,
            requested_at_utc: Utc::now(),
            full,
            sample_mib,
            threads: req.threads,
            priority,
            encrypted: bench_req.encrypted,
            include_lzlab: want_lzlab,
            upload_mbit_s: req.upload_mbit_s,
            problem: None,
        };
        if let Err(err) = waiting.save(&cfg.data_dir) {
            return benchmark_error(
                op_id,
                "E_BENCHMARK_REAL",
                &err,
                "Check that DB2WORM can write to its data folder, then try again.",
            );
        }
        return Json(serde_json::json!({
            "ok": true,
            "operation_id": op_id,
            "waiting": waiting,
        }))
        .into_response();
    }
    let job_op_id = spawn_benchmark(&state, &cfg, bench_req, None);
    Json(serde_json::json!({
        "ok": true,
        "job_id": job_op_id.to_string(),
        "operation_id": job_op_id.to_string(),
        "summary": format!("Compression benchmark started in background (job {job_op_id}).")
    }))
    .into_response()
}

/// Stops waiting for a full backup (`POST /api/benchmark/compression/real/cancel`).
pub(super) async fn real_benchmark_cancel_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RealBenchmarkCancelRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    match RealBenchmarkRequest::remove(&state.config_snapshot().data_dir) {
        Ok(removed) => {
            Json(serde_json::json!({ "ok": true, "operation_id": op_id, "removed": removed }))
                .into_response()
        }
        Err(err) => benchmark_error(
            op_id,
            "E_BENCHMARK_REAL",
            &err,
            "Check that DB2WORM can write to its data folder, then try again.",
        ),
    }
}

/// Measures `sample`, once the backup it comes from is done. The sample is deleted afterwards, also
/// when the measurement is cancelled or does not start.
pub(crate) fn spawn_real_benchmark(
    state: &Arc<AppState>,
    request: &RealBenchmarkRequest,
    sample: RealSample,
) {
    let cfg = state.config_snapshot();
    let threads = request.threads.unwrap_or(2);
    let is_low_priority = matches!(
        request.priority,
        CompressionPriority::Low | CompressionPriority::BelowNormal
    );
    let lzlab = request
        .include_lzlab
        .then(|| resolve_lzlab_archiver(&cfg, Some(threads), is_low_priority))
        .transpose()
        .unwrap_or_else(|err| {
            tracing::warn!(error = %err, "Measuring without LZLab");
            None
        })
        .flatten();
    let current = cfg
        .jobs
        .iter()
        .find(|j| j.id.eq_ignore_ascii_case(&request.job_id))
        .and_then(|j| spec_of_job(&j.compression))
        .filter(|spec| spec.format != ArchiveFormat::LzLab || lzlab.is_some());
    let bench_req = CompressionBenchmarkRequest {
        sample_mib: request.sample_mib,
        projected_db_gb: sample
            .backup
            .size_bytes
            .div_ceil(db2worm_core::GIB)
            .clamp(MIN_PROJECTED_DB_GB, MAX_PROJECTED_DB_GB),
        threads,
        priority: request.priority,
        encrypted: request.encrypted,
        job_id: Some(request.job_id.clone()),
        job_name: Some(request.job_name.clone()),
        server_name: cfg.server.server_name.clone(),
        sample_file: Some(sample.path.clone()),
        profiles: Vec::new(),
        include_lzlab: lzlab.is_some(),
        lzlab,
        full: true,
        common_only: !request.full,
        current,
        real_backup: Some(sample.backup.clone()),
        auto_threads: request.threads.is_none(),
        upload_mbit_s: request.upload_mbit_s,
    };
    spawn_benchmark(state, &cfg, bench_req, Some(sample));
}

/// Starts the measurement in the background; it waits until no backup runs.
fn spawn_benchmark(
    state: &Arc<AppState>,
    cfg: &DaemonConfig,
    bench_req: CompressionBenchmarkRequest,
    sample: Option<RealSample>,
) -> OperationId {
    let bench_cfg = cfg.clone();
    // A second click joins the queued run. A measurement with real data always gets its own: joining
    // would lose the sample.
    let task = if sample.is_some() {
        format!("{BENCHMARK_TASK}:{}", OperationId::new())
    } else {
        BENCHMARK_TASK.to_string()
    };
    state.coordinator.spawn_progress_task(
        Arc::clone(state),
        ScheduledAction::RestoreTest,
        task,
        "Compression benchmark".to_string(),
        true,
        move |st, op_id, progress| async move {
            progress.set_phase(PHASE_BENCHMARK, None);
            let report = |detail| progress.set_phase(PHASE_BENCHMARK, Some(detail));
            let control = BenchmarkControl {
                cancel: Some(progress.cancel_handle()),
                on_progress: Some(&report),
            };
            let run =
                run_compression_benchmark_with_control(&bench_cfg, &bench_req, &control).await;
            drop(sample);
            match run {
                Ok(rec) => {
                    let msg = format!(
                        "Compression benchmark completed (7-Zip v{}, {} profiles, suggested: {})",
                        rec.seven_zip_version,
                        rec.results.len(),
                        rec.suggested_label()
                    );
                    if let Ok(cat) = st.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            op_id,
                            "benchmark.compression",
                            &msg,
                        ));
                    }
                    ActionRunSummary {
                        operation_id: op_id,
                        action: ScheduledAction::RestoreTest,
                        succeeded_dbs: vec![BENCHMARK_TASK.to_string()],
                        failed_dbs: Vec::new(),
                        preflight_warnings: Vec::new(),
                        alert_decision: "none".to_string(),
                        dead_man_pinged: false,
                    }
                }
                Err(_) if progress.is_cancelled() => ActionRunSummary {
                    operation_id: op_id,
                    action: ScheduledAction::RestoreTest,
                    succeeded_dbs: Vec::new(),
                    failed_dbs: Vec::new(),
                    preflight_warnings: Vec::new(),
                    alert_decision: "cancelled".to_string(),
                    dead_man_pinged: false,
                },
                Err(err) => {
                    if let Ok(cat) = st.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            op_id,
                            "benchmark.compression",
                            "E_BENCHMARK",
                            &err,
                        ));
                    }
                    ActionRunSummary {
                        operation_id: op_id,
                        action: ScheduledAction::RestoreTest,
                        succeeded_dbs: Vec::new(),
                        failed_dbs: vec![(BENCHMARK_TASK.to_string(), err)],
                        preflight_warnings: Vec::new(),
                        alert_decision: "none".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct BenchmarkMatrixParams {
    pub(super) id: String,
    pub(super) db_gb: Option<u64>,
    pub(super) upload_mbit_s: Option<f64>,
}

/// Projects a stored run to another database size or upload speed
/// (`GET /api/benchmark/compression/matrix`).
pub(super) async fn benchmark_matrix_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<BenchmarkMatrixParams>,
) -> Response {
    let op_id = OperationId::new();
    let data_dir = state.config_snapshot().data_dir.clone();
    let shared = Arc::clone(&state);
    let view = tokio::task::spawn_blocking(move || {
        let records = CompressionBenchmarkStore::load(&data_dir).map_err(|err| {
            (
                "E_BENCHMARK_HISTORY",
                format!("The benchmark history could not be read: {err}"),
                "Check that DB2WORM can read compression_benchmarks.json in its data folder, then \
                 reload the page.",
            )
        })?;
        let record = records
            .iter()
            .find(|r| r.id.to_string() == params.id)
            .ok_or_else(|| {
                (
                    "E_BENCHMARK_NOT_FOUND",
                    "This benchmark is no longer in the history".to_string(),
                    "Reload the page and open another result, or run the full benchmark again.",
                )
            })?;
        let db_gb = params.db_gb.unwrap_or(record.projected_db_gb);
        if !(MIN_PROJECTED_DB_GB..=MAX_PROJECTED_DB_GB).contains(&db_gb) {
            return Err((
                "E_BENCHMARK_INPUT",
                format!("The database size ({db_gb} GiB) is out of range"),
                "Enter a size from 1 to 100000 GiB.",
            ));
        }
        let speed = match params.upload_mbit_s {
            Some(mbit) => Some(manual_upload_speed(mbit).map_err(|err| {
                (
                    "E_BENCHMARK_INPUT",
                    err,
                    "Correct the upload speed, for example 300 for 300 Mbit/s.",
                )
            })?),
            None => record.upload_speed.clone(),
        };
        // Only a help for the reader, so the matrix is shown without it if the catalog fails.
        let backups = match shared.catalog.lock() {
            Ok(catalog) => compare_with_backups(record, &catalog).unwrap_or_else(|err| {
                tracing::warn!(error = %err, "Cannot compare the benchmark with earlier backups");
                Vec::new()
            }),
            Err(_) => Vec::new(),
        };
        Ok((build_matrix_view(record, db_gb, speed.as_ref()), backups))
    })
    .await
    .unwrap_or_else(|err| {
        Err((
            "E_BENCHMARK_MATRIX",
            format!("The calculation stopped: {err}"),
            "Reload the page. If it happens again, create a support bundle in the settings.",
        ))
    });
    match view {
        Ok((view, backups)) => Json(serde_json::json!({
            "ok": true,
            "operation_id": op_id,
            "view": view,
            "backups": backups,
        }))
        .into_response(),
        Err((code, problem, next_step)) => benchmark_error(op_id, code, &problem, next_step),
    }
}

pub(super) async fn benchmark_choose_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BenchmarkChooseRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let bench_id = req.benchmark_id.trim().to_string();
    if bench_id.len() != 26 || !bench_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Json(serde_json::json!({ "ok": false, "error": "Invalid benchmark_id" }))
            .into_response();
    }
    let format = match req.format.trim().to_ascii_lowercase().as_str() {
        "seven_zip" | "7z" => ArchiveFormat::SevenZip,
        "zip" => ArchiveFormat::Zip,
        "none" => ArchiveFormat::None,
        "lz_lab" | "lzlab" => ArchiveFormat::LzLab,
        other => {
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("Unsupported format '{other}'")
            }))
            .into_response();
        }
    };
    let lzlab_codec = match req.lzlab_codec.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match LzLabCodec::parse(raw) {
            Some(c) => Some(c),
            None => {
                return Json(serde_json::json!({
                    "ok": false,
                    "error": format!("Unsupported LZLab codec '{raw}' (expected zstd, zstd_fast1, or lz4)")
                }))
                .into_response();
            }
        },
    };
    let eff_lzlab_codec = lzlab_codec.unwrap_or_default();
    if format == ArchiveFormat::LzLab {
        if eff_lzlab_codec == LzLabCodec::Zstd
            && !(LZLAB_MIN_ZSTD_LEVEL..=LZLAB_MAX_ZSTD_LEVEL).contains(&req.level)
        {
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("LZLab Zstandard level {} out of range ({LZLAB_MIN_ZSTD_LEVEL}..={LZLAB_MAX_ZSTD_LEVEL})", req.level)
            }))
            .into_response();
        }
    } else if req.level > 9 {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!("Compression level {} out of range (0..=9)", req.level)
        }))
        .into_response();
    }
    let lzlab_profile = match req.lzlab_profile.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => match LzLabProfile::parse(raw) {
            Some(p) => Some(p),
            None => {
                return Json(serde_json::json!({
                    "ok": false,
                    "error": format!("Unsupported LZLab profile '{raw}' (expected compact, lean, ratio, adaptive, hybrid, plain, or utf16)")
                }))
                .into_response();
            }
        },
    };
    if format == ArchiveFormat::LzLab
        && let Some(conflict) =
            lzlab_profile.and_then(|profile| profile.codec_conflict(eff_lzlab_codec))
    {
        return Json(serde_json::json!({
            "ok": false,
            "error": conflict
        }))
        .into_response();
    }
    if format == ArchiveFormat::LzLab
        && lzlab_profile == Some(LzLabProfile::Hybrid)
        && (eff_lzlab_codec != LzLabCodec::Zstd
            || req.level != db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL)
    {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!(
                "LZLab 0.7.5 'hybrid' profile requires Zstandard level {} (default)",
                db2worm_core::LZLAB_DEFAULT_ZSTD_LEVEL
            )
        }))
        .into_response();
    }
    let parity_k = match req.parity_k {
        None | Some(0) => None,
        Some(k) if is_valid_lzlab_parity_k(k) => Some(k),
        Some(k) => {
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("LZLab parity K must be 8, 16, 32, or 64 (got {k})")
            }))
            .into_response();
        }
    };
    let cfg = state.config_snapshot();
    let job_id = clean_opt(req.job_id);
    let job_name = job_id
        .as_deref()
        .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)))
        .map(|j| j.name.clone());
    let data_dir = cfg.data_dir.clone();
    let lvl = req.level;
    let bench_id_audit = bench_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        CompressionBenchmarkStore::mark_chosen_by_id_with_options(
            &data_dir,
            &bench_id,
            format,
            lvl,
            lzlab_profile,
            lzlab_codec,
            parity_k,
            job_id,
            job_name,
        )
    })
    .await;
    match res {
        Ok(Ok(record)) => {
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "benchmark.choose",
                    format!(
                        "Selected {} L{lvl} from benchmark {bench_id_audit}",
                        archive_format_slug(format)
                    ),
                ));
            }
            Json(serde_json::json!({ "ok": true, "record": record })).into_response()
        }
        Ok(Err(err)) => benchmark_error(
            op_id,
            "E_BENCHMARK_CHOICE",
            &err,
            "Reload the page and choose from a benchmark that is still in the history.",
        ),
        Err(err) => benchmark_error(
            op_id,
            "E_BENCHMARK_CHOICE",
            &format!("choose task failed: {err}"),
            "Try again. If it happens again, create a support bundle in the settings.",
        ),
    }
}
