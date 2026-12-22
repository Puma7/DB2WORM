use super::*;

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
                BenchmarkSampleSource::ExistingFile { file_name } => file_name.clone(),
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
                        is_recommended: !r.is_beta
                            && r.format == rec.recommendation.format
                            && r.level == rec.recommendation.level,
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
                recommended_label: crate::benchmark::format_profile_label(
                    rec.recommendation.format,
                    rec.recommendation.level,
                ),
                recommended_reason: if is_de {
                    rec.recommendation.reason_de.clone()
                } else {
                    rec.recommendation.reason_en.clone()
                },
                fastest_label: rec
                    .fastest
                    .as_ref()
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
    pub(super) job_id: Option<String>,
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
    match tokio::task::spawn_blocking(move || CompressionBenchmarkStore::load(&data_dir)).await {
        Ok(Ok(records)) => {
            Json(serde_json::json!({ "ok": true, "records": records })).into_response()
        }
        Ok(Err(err)) => Json(serde_json::json!({ "ok": false, "error": err })).into_response(),
        Err(err) => {
            Json(serde_json::json!({ "ok": false, "error": format!("history load failed: {err}") }))
                .into_response()
        }
    }
}

pub(super) async fn benchmark_run_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BenchmarkRunRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let sample_mib = req
        .sample_mib
        .unwrap_or(crate::benchmark::DEFAULT_SAMPLE_MIB);
    let projected_db_gb = req.projected_db_gb.unwrap_or(DEFAULT_PROJECTED_DB_GB);
    let threads = req.threads.unwrap_or(2);
    if threads > MAX_WEB_BENCHMARK_THREADS {
        return Json(serde_json::json!({
            "ok": false,
            "error": format!("threads ({threads}) exceeds Web UI limit (1..={MAX_WEB_BENCHMARK_THREADS})")
        }))
        .into_response();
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
            return Json(serde_json::json!({
                "ok": false,
                "error": format!("invalid priority '{other}'")
            }))
            .into_response();
        }
    };
    let job_id = clean_opt(req.job_id);
    let job_name = job_id
        .as_deref()
        .and_then(|jid| cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(jid)))
        .map(|j| j.name.clone());
    let want_lzlab = req.include_lzlab.unwrap_or(false);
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
                return Json(serde_json::json!({
                    "ok": false,
                    "error": LZLAB_MISSING
                }))
                .into_response();
            }
            Err(err) => {
                return Json(serde_json::json!({ "ok": false, "error": err })).into_response();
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
        encrypted: req.encrypted.unwrap_or(true),
        job_id,
        job_name,
        server_name: cfg.server.server_name.clone(),
        sample_file: None,
        profiles: default_benchmark_profiles(),
        lzlab: lzlab_archiver,
        include_lzlab: want_lzlab,
    };
    if let Err(err) = validate_benchmark_request(&bench_req, MAX_WEB_SAMPLE_MIB) {
        return Json(serde_json::json!({ "ok": false, "error": err })).into_response();
    }
    let data_dir = cfg.data_dir.clone();
    let storage = cfg.storage.clone();
    let job_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        "benchmark:compression".to_string(),
        move |st, op_id| async move {
            match run_compression_benchmark(&data_dir, &storage, &bench_req).await {
                Ok(rec) => {
                    let msg = format!(
                        "Compression benchmark completed (7-Zip v{}, {} profiles, rec={} L{})",
                        rec.seven_zip_version,
                        rec.results.len(),
                        archive_format_slug(rec.recommendation.format),
                        rec.recommendation.level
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
                        succeeded_dbs: vec!["benchmark:compression".to_string()],
                        failed_dbs: Vec::new(),
                        preflight_warnings: Vec::new(),
                        alert_decision: "none".to_string(),
                        dead_man_pinged: false,
                    }
                }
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
                        failed_dbs: vec![("benchmark:compression".to_string(), err)],
                        preflight_warnings: Vec::new(),
                        alert_decision: "none".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    );
    Json(serde_json::json!({
        "ok": true,
        "job_id": job_op_id.to_string(),
        "operation_id": job_op_id.to_string(),
        "summary": format!("Compression benchmark started in background (job {job_op_id}).")
    }))
    .into_response()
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
                    "error": format!("Unsupported LZLab profile '{raw}' (expected compact, lean, ratio, adaptive, or hybrid)")
                }))
                .into_response();
            }
        },
    };
    if format == ArchiveFormat::LzLab
        && lzlab_profile == Some(LzLabProfile::Ratio)
        && eff_lzlab_codec != LzLabCodec::Zstd
    {
        return Json(serde_json::json!({
            "ok": false,
            "error": "LZLab 'ratio' profile accepts only numeric Zstandard levels (1..=19)"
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
        Ok(Err(err)) => Json(serde_json::json!({ "ok": false, "error": err })).into_response(),
        Err(err) => {
            Json(serde_json::json!({ "ok": false, "error": format!("choose task failed: {err}") }))
                .into_response()
        }
    }
}
