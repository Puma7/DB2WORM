use super::*;

pub(super) async fn health_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let now = Utc::now();
    let last_tick = state.coordinator.last_tick_utc();
    let last_tick_age_secs = last_tick.map(|t| now.signed_duration_since(t).num_seconds().max(0));
    let body = serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "running_jobs": state.coordinator.running_jobs_count(),
        "last_scheduler_tick_utc": last_tick.map(|t| t.to_rfc3339()),
        "last_scheduler_tick_age_secs": last_tick_age_secs,
    })
    .to_string();
    ([(header::CONTENT_TYPE, "application/json")], body)
}

pub(super) async fn job_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let st_bg = Arc::clone(&state);
    let id_bg = id.clone();
    let status =
        tokio::task::spawn_blocking(move || st_bg.coordinator.job_status_with_live_stats(&id_bg))
            .await
            .ok()
            .flatten();
    match status {
        Some(status) => {
            let body = serde_json::to_string_pretty(&status).unwrap_or_else(|_| "{}".to_string());
            ([(header::CONTENT_TYPE, "application/json")], body).into_response()
        }
        None => (StatusCode::NOT_FOUND, format!("Unknown job id '{id}'")).into_response(),
    }
}

pub(super) async fn list_jobs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let st_bg = Arc::clone(&state);
    let snap = tokio::task::spawn_blocking(move || st_bg.coordinator.list_jobs_snapshot(30))
        .await
        .unwrap_or(crate::LiveJobsSnapshot {
            jobs: Vec::new(),
            running_count: 0,
            queued_count: 0,
        });
    let body = serde_json::json!({
        "ok": true,
        "running_count": snap.running_count,
        "queued_count": snap.queued_count,
        "server_now_utc": Utc::now().to_rfc3339(),
        "jobs": snap.jobs,
    })
    .to_string();
    ([(header::CONTENT_TYPE, "application/json")], body).into_response()
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct CancelJobRequest {
    pub(super) csrf_token: Option<String>,
}

pub(super) async fn cancel_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<CancelJobRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    match state.coordinator.cancel_job(&id, &state.catalog) {
        CancelJobOutcome::CancelledImmediately => Json(serde_json::json!({
            "ok": true,
            "state": "cancelled",
            "operation_id": op_id.to_string(),
            "message": format!("Queued job '{id}' cancelled immediately. (operation_id={op_id})")
        }))
        .into_response(),
        CancelJobOutcome::CancellationRequested => Json(serde_json::json!({
            "ok": true,
            "state": "cancelling",
            "operation_id": op_id.to_string(),
            "message": format!("Cancellation requested for '{id}'. Active process will stop and temporary FULL/DIFF staging files will be cleaned up automatically. (operation_id={op_id})")
        }))
        .into_response(),
        CancelJobOutcome::ProtectedActiveLog => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_ACTIVE_LOG",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_PROTECTED_LOG] Cannot abort job '{id}' while an irreplaceable Transaction Log backup is committing to SQL Server. Next step: Wait a few seconds for the log upload to complete so the LSN chain remains intact, then inspect /history. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::ProtectedRegularFull => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_REGULAR_FULL",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_PROTECTED_FULL] Cannot abort job '{id}' because the committed regular SQL Server FULL backup already updated the differential base and must finish publishing to WORM storage. Next step: Wait for publication to complete so subsequent DIFF backups stay restorable, or use COPY_ONLY for cancellable ad-hoc backups. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::ProtectedUploading => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_UPLOADING",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_PROTECTED_UPLOAD] Cannot abort job '{id}' while finalizing atomic WORM upload or cleanup. Next step: Wait for the transfer to finish so no partial WORM file is stranded, then inspect /history?q={id}. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::ProtectedRestoreCommitting => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "PROTECTED_RESTORE_COMMITTING",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_POINT_OF_NO_RETURN] Cannot abort restore job '{id}' because it has crossed the Point of No Return (disconnecting target sessions or executing SQL RESTORE / pg_restore / CHECKDB). Next step: Wait for the active database step to complete cleanly so the target database does not stay in RESTORING state, then inspect /history?q={id}. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::AlreadyFinished(st) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "ALREADY_FINISHED",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_ALREADY_FINISHED] Job '{id}' already finished with state '{st}'. Next step: Refresh Live Activity or inspect /history?q={id} for the final outcome. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::NotCancellable => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "code": "NOT_CANCELLABLE",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_NOT_SUPPORTED] Operation '{id}' is an atomic control operation (such as cutover or failover promote) and cannot be cancelled mid-flight. Next step: Wait for the operation to finish and inspect /history?q={id}. (operation_id={op_id})")
            })),
        )
            .into_response(),
        CancelJobOutcome::NotFound => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "code": "NOT_FOUND",
                "operation_id": op_id.to_string(),
                "error": format!("[E_CANCEL_NOT_FOUND] Unknown background job '{id}'. Next step: Refresh Live Activity to view active operations or search /history for completed runs. (operation_id={op_id})")
            })),
        )
            .into_response(),
    }
}

/// Single Source of Truth live WORM locked-space estimator shared by the Backup Job Editor
/// and Setup Wizard so browser previews always match backend confirmation enforcement 1:1.
/// What the job in the editor needs on the drives of this server.
fn server_space_notes(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    catalog: Option<&CatalogStore>,
    largest_db_bytes: Option<u64>,
    locale: Locale,
) -> Vec<ServerSpaceNote> {
    let mut notes = Vec::new();
    if let Some(need) = staging_need(cfg, job, catalog, largest_db_bytes) {
        let (required, free) = (need.required_gb(), need.available_gb());
        let dir = need.dir.display();
        notes.push(ServerSpaceNote {
            text: if need.is_short() {
                say!(
                    locale,
                    "Zu wenig Platz auf diesem Server: Eine Vollsicherung braucht vorübergehend {required} GB, frei sind {free} GB ({dir}). So würde sie abgebrochen.",
                    "Not enough space on this server: a full backup needs {required} GB for a while, {free} GB are free ({dir}). It would be refused."
                )
            } else {
                say!(
                    locale,
                    "Eine Vollsicherung braucht vorübergehend {required} GB auf diesem Server, frei sind {free} GB ({dir}).",
                    "A full backup needs {required} GB on this server for a while, {free} GB are free ({dir})."
                )
            },
            is_warning: need.is_short(),
        });
    }
    let benchmarks = CompressionBenchmarkStore::load(&cfg.data_dir).unwrap_or_default();
    if let Some(need) = copy_folder_need(cfg, job, catalog, &benchmarks) {
        let (days, required) = (need.days, need.required_bytes.div_ceil(GIB));
        let is_short = need
            .available_bytes
            .is_some_and(|free| free < need.required_bytes);
        let mut text = say!(
            locale,
            "Die zusätzliche Kopie belegt für {days} Tage etwa {required} GB",
            "The extra copy takes about {required} GB for {days} days"
        );
        if let Some(free) = need.available_bytes.map(|bytes| bytes / GIB) {
            text.push_str(&say!(
                locale,
                ", frei sind {free} GB",
                ", {free} GB are free"
            ));
        }
        text.push('.');
        if let Some(max_gb) = need.exceeded_max_gb {
            text.push_str(&say!(
                locale,
                " Das ist mehr als die erlaubten {max_gb} GB. Alte Kopien werden deshalb früher gelöscht.",
                " That is more than the {max_gb} GB you allow, so old copies are deleted earlier."
            ));
        }
        notes.push(ServerSpaceNote {
            text,
            is_warning: is_short || need.exceeded_max_gb.is_some(),
        });
    }
    if let Some(service) = unencrypted_cloud_copy(job) {
        notes.push(ServerSpaceNote {
            text: say!(
                locale,
                "Der Kopie-Ordner gehört zu {service}, aber dieser Job verschlüsselt nicht. Damit liegen die Datenbanken lesbar in der Cloud. Schalte die Verschlüsselung ein oder wähle einen anderen Ordner.",
                "The copy folder belongs to {service}, but this job does not encrypt. The databases would be readable in the cloud. Switch on encryption or choose another folder."
            ),
            is_warning: true,
        });
    }
    notes
}

/// Longest wait for a copy folder on a network drive that does not answer.
const COPY_FOLDER_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// Tests the copy folder of the job form and tells what the next cleanup would delete.
pub(super) async fn check_copy_folder_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CopyFolderCheckRequest>,
) -> Response {
    let op_id = req.operation_id.unwrap_or_default();
    if let Err((status, problem)) =
        verify_mutating_request(&state, &headers, req.csrf_token.as_deref())
    {
        tracing::warn!(operation_id = %op_id, %status, error = %problem, "Copy folder check refused");
        return (status, format!("{problem} (op={op_id})")).into_response();
    }
    tracing::info!(operation_id = %op_id, folder = %req.local_backup_copy_dir, "Checking a copy folder");
    let cfg = state.config_snapshot();
    let locale = req
        .lang
        .as_deref()
        .map(Locale::parse_or_default)
        .unwrap_or_else(|| resolve_ui_prefs(&cfg, &headers, None).0);
    let as_folder = |raw: &str| Some(PathBuf::from(raw.trim())).filter(|p| p != "");
    let mut job = BackupJobConfig {
        connection_id: req.connection_id.unwrap_or_default().trim().to_string(),
        selection_mode: match req.selection_mode.as_deref() {
            Some("all_non_system") => DatabaseSelectionMode::AllNonSystem,
            _ => DatabaseSelectionMode::Selected,
        },
        selected_databases: req.selected_databases,
        ..Default::default()
    };
    job.options.subfolder_per_database = req.subfolder_per_database;
    job.options.temp_staging_dir = req.temp_staging_dir.as_deref().and_then(as_folder);
    job.options.local_backup_copy_dir = as_folder(&req.local_backup_copy_dir);
    req.local_copy.apply_to(&mut job.options);

    let st = Arc::clone(&state);
    let check =
        tokio::task::spawn_blocking(move || copy_folder_notes(&st, &cfg, &job, locale, op_id));
    let notes = match tokio::time::timeout(COPY_FOLDER_CHECK_TIMEOUT, check).await {
        Ok(Ok(notes)) => notes,
        _ => vec![ServerSpaceNote {
            text: say!(
                locale,
                "Der Ordner antwortet nicht. Bitte Laufwerk oder Netzwerkverbindung prüfen (op={op_id}).",
                "The folder does not answer. Check the drive or the network connection (op={op_id})."
            ),
            is_warning: true,
        }],
    };
    Json(serde_json::json!({ "ok": !notes.iter().any(|n| n.is_warning), "notes": notes }))
        .into_response()
}

#[allow(clippy::cast_precision_loss)]
fn copy_folder_notes(
    state: &AppState,
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    locale: Locale,
    op_id: OperationId,
) -> Vec<ServerSpaceNote> {
    let note = |text: String, is_warning: bool| ServerSpaceNote { text, is_warning };
    let Some(target) = job.local_copy_target() else {
        let text = say!(
            locale,
            "Bitte zuerst einen Ordner eintragen (op={op_id}).",
            "Enter a folder first (op={op_id})."
        );
        return vec![note(text, true)];
    };
    let root = target.root.display();
    if !target.root.is_absolute() {
        let text = say!(
            locale,
            "Bitte den vollständigen Pfad eintragen, zum Beispiel D:\\Backup (op={op_id}).",
            "Enter the full path, for example D:\\Backup (op={op_id})."
        );
        return vec![note(text, true)];
    }
    if let Some(reason) =
        local_copy_folder_conflict(cfg, job.options.temp_staging_dir.as_deref(), &target.root)
    {
        let text = say!(
            locale,
            "Dieser Ordner geht nicht: Er liegt im Backup-Speicher selbst oder im temporären Arbeitsordner. Bitte einen Ordner auf einem anderen Laufwerk wählen (op={op_id}).",
            "This folder cannot be used: {reason} (op={op_id})."
        );
        return vec![note(text, true)];
    }
    if let Err(err) = check_copy_folder_writable(&target.root) {
        let text = say!(
            locale,
            "DB2WORM kann in {root} nicht schreiben: {err}. Bitte Laufwerk und Rechte des Dienstes prüfen (op={op_id}).",
            "DB2WORM cannot write to {root}: {err}. Check the drive and the permissions of the service (op={op_id})."
        );
        return vec![note(text, true)];
    }
    let mut notes = vec![note(
        say!(
            locale,
            "DB2WORM kann in {root} schreiben.",
            "DB2WORM can write to {root}."
        ),
        false,
    )];
    let databases = copied_databases(cfg, job);
    let stored = if target.only_on_failure {
        let catalog = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        stored_backups(cfg, &catalog, &databases)
    } else {
        Vec::new()
    };
    let plan = preview_copy_cleanup(&target, &databases, &stored);
    let size = |bytes: u64| format!("{:.1} GB", bytes as f64 / GIB as f64);
    let (kept, removed) = (plan.kept, plan.removed);
    if kept + removed == 0 {
        let text = say!(
            locale,
            "Von den Datenbanken dieses Jobs liegen dort noch keine Kopien.",
            "It holds no copies of the databases of this job yet."
        );
        notes.push(note(text, false));
        return notes;
    }
    let (total, total_size) = (kept + removed, size(plan.kept_bytes + plan.removed_bytes));
    let removed_size = size(plan.removed_bytes);
    let mut text = say!(
        locale,
        "Dort liegen {total} Kopien dieses Jobs ({total_size}). ",
        "It holds {total} copies of this job ({total_size}). "
    );
    text.push_str(&if removed == 0 {
        say!(
            locale,
            "Mit diesen Einstellungen würde jetzt nichts gelöscht.",
            "With these settings nothing would be deleted now."
        )
    } else {
        say!(
            locale,
            "Mit diesen Einstellungen würde die nächste Voll- oder DIFF-Sicherung {removed} davon löschen ({removed_size}).",
            "With these settings the next full or DIFF backup would delete {removed} of them ({removed_size})."
        )
    });
    if let Some(oldest) = plan.oldest_kept_utc {
        let oldest = cfg.display_clock(locale).minute(oldest);
        text.push_str(&say!(
            locale,
            " Die älteste verbleibende ist vom {oldest}.",
            " The oldest one left is from {oldest}."
        ));
    }
    notes.push(note(text, false));
    if plan.is_over_limit {
        let kept_size = size(plan.kept_bytes);
        let text = say!(
            locale,
            "Das Größenlimit reicht nicht: Mindestens {kept_size} müssen bleiben, damit sich die Datenbanken wiederherstellen lassen. Bitte das Limit erhöhen oder weniger Sicherungen kopieren (op={op_id}).",
            "The size limit is too small: at least {kept_size} must stay so that the databases can be restored. Raise the limit or copy fewer backups (op={op_id})."
        );
        notes.push(note(text, true));
    }
    notes
}

pub(super) async fn worm_estimate_api_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WormEstimateRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let current = state.config_snapshot();
    let locale = req
        .lang
        .as_deref()
        .map(Locale::parse_or_default)
        .unwrap_or_else(|| resolve_ui_prefs(&current, &headers, None).0);
    let mut candidate = current.clone();
    if let Some(q) = req.quota_gb.filter(|&v| v > 0) {
        candidate.storage.quota_gb = q;
    }
    if let Some(d) = req.worm_lock_days {
        candidate.storage.worm_lock_days = d;
    }
    candidate.storage.align_profile_with_kind();
    if let Some(sub) = req.subdir {
        candidate.storage.subdir = sub.trim().to_string();
    }
    if let Some(mode_raw) = req.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        candidate.mode = if mode_raw.eq_ignore_ascii_case("production") {
            OperatingMode::Production
        } else {
            OperatingMode::Test
        };
    }

    let selected_dbs: Vec<String> = req
        .selected_databases
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let sel_mode = match req.selection_mode.as_deref() {
        Some("all_non_system") => DatabaseSelectionMode::AllNonSystem,
        _ => DatabaseSelectionMode::Selected,
    };

    let largest_db_bytes = req
        .largest_db_mb
        .filter(|mb| *mb > 0)
        .map(|mb| mb.saturating_mul(1024 * 1024));
    let mut edited_job: Option<BackupJobConfig> = None;
    if req
        .source
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("wizard"))
    {
        let engine = if req
            .engine
            .as_deref()
            .is_some_and(|e| e.eq_ignore_ascii_case("postgresql"))
        {
            DatabaseEngine::PostgreSql
        } else {
            DatabaseEngine::MsSql
        };
        let port = req
            .port
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| s.parse::<u16>().ok());
        let host = req
            .host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1")
            .to_string();
        let instance_name = if engine == DatabaseEngine::MsSql {
            req.instance_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        } else {
            None
        };
        // Preview against the saved connection for the same endpoint so only its own wizard job is
        // replaced and jobs of other servers stay in the storage projection.
        let conn_id = candidate
            .connections
            .iter()
            .find(|c| {
                c.engine == engine
                    && c.host.eq_ignore_ascii_case(&host)
                    && c.port == port
                    && c.instance_name
                        .as_deref()
                        .unwrap_or("")
                        .eq_ignore_ascii_case(instance_name.as_deref().unwrap_or(""))
            })
            .map_or_else(|| "wizard-preview-connection".to_string(), |c| c.id.clone());
        let wiz_conn = DbmsConnectionConfig {
            id: conn_id.clone(),
            name: "Wizard Preview".to_string(),
            engine,
            host,
            port,
            instance_name,
            windows_auth: false,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: false,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        };
        candidate
            .connections
            .retain(|c| !c.id.eq_ignore_ascii_case(&conn_id));
        candidate.connections.push(wiz_conn);

        let job_sched = apply_wizard_schedule_preset(
            &mut candidate.schedule,
            engine,
            req.schedule_preset.as_deref().unwrap_or("standard"),
        );
        let wiz_job_id = wizard_backup_job_id(&candidate, &conn_id);
        let wiz_job = BackupJobConfig {
            id: wiz_job_id.clone(),
            name: "Wizard Preview".to_string(),
            enabled: true,
            connection_id: conn_id,
            selection_mode: sel_mode,
            selected_databases: selected_dbs,
            estimated_db_size_gb: req.estimated_db_size_gb.filter(|&v| v > 0),
            schedule: job_sched,
            ..Default::default()
        };
        candidate
            .jobs
            .retain(|j| !j.id.eq_ignore_ascii_case(&wiz_job_id));
        candidate.jobs.push(wiz_job);
    } else {
        let edit_id = req
            .editing_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(ex) = edit_id {
            candidate.jobs.retain(|j| !j.id.eq_ignore_ascii_case(ex));
        }
        if req.enabled.unwrap_or(true) {
            let mut job = edit_id
                .and_then(|ex| current.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(ex)))
                .cloned()
                .unwrap_or_default();
            job.enabled = true;
            if let Some(cid) = req.connection_id {
                job.connection_id = cid.trim().to_string();
            }
            job.selection_mode = sel_mode;
            job.selected_databases = selected_dbs;
            job.estimated_db_size_gb = req.estimated_db_size_gb.filter(|&v| v > 0);
            if let Some(v) = req.full_interval_hours {
                job.schedule.full_interval_hours = v.max(1);
            }
            if let Some(v) = req.full_hour_utc {
                job.schedule.full_hour_utc = v;
            }
            if let Some(v) = req.full_minute_utc {
                job.schedule.full_minute_utc = v;
            }
            if let Some(raw) = req.first_full_start_iso {
                let trimmed = raw.trim();
                job.schedule.first_full_start_utc = if trimmed.is_empty() {
                    None
                } else {
                    candidate.display_clock(Locale::En).parse(trimmed).ok()
                };
            }
            if let Some(v) = req.diff_enabled {
                job.schedule.diff_enabled = v;
            }
            if let Some(v) = req.diff_interval_hours {
                job.schedule.diff_interval_hours = v;
            }
            if let Some(v) = req.diff_start_hour_utc {
                job.schedule.diff_start_hour_utc = v;
            }
            if let Some(v) = req.diff_end_hour_utc {
                job.schedule.diff_end_hour_utc = v;
            }
            if let Some(v) = req.diff_minute_utc {
                job.schedule.diff_minute_utc = v;
            }
            if let Some(v) = req.log_enabled {
                job.schedule.log_enabled = v;
            }
            if let Some(v) = req.log_interval_minutes {
                job.schedule.log_interval_minutes = v;
            }
            if let Some(v) = req.log_offset_minute {
                job.schedule.log_offset_minute = v;
            }
            if let Some(wds) = req.run_weekdays {
                job.schedule.run_weekdays = wds;
            }
            if let Some(dom) = req.days_of_month {
                job.schedule.days_of_month = dom;
            }
            if let Some(fmt) = req.archive_format.as_deref() {
                job.compression.format = match fmt {
                    "zip" => ArchiveFormat::Zip,
                    "none" => ArchiveFormat::None,
                    "lz_lab" | "lzlab" => ArchiveFormat::LzLab,
                    _ => ArchiveFormat::SevenZip,
                };
            }
            if let Some(lvl) = req.compression_level {
                job.compression.level = lvl;
            }
            if let Some(codec_raw) = req.lzlab_codec.as_deref()
                && let Some(codec) = LzLabCodec::parse(codec_raw)
            {
                job.compression.lzlab_codec = codec;
            }
            if let Some(zlvl) = req.lzlab_zstd_level {
                job.compression.lzlab_zstd_level = zlvl;
            }
            if let Some(k) = req.recovery_parity_k {
                job.compression.recovery_parity_k = if k == 0 { None } else { Some(k) };
            }
            if let Some(encrypt) = req.encrypt {
                job.compression.encrypt = encrypt;
            }
            let as_folder = |raw: String| Some(PathBuf::from(raw.trim())).filter(|p| p != "");
            if let Some(dir) = req.temp_staging_dir {
                job.options.temp_staging_dir = as_folder(dir);
            }
            if let Some(dir) = req.local_backup_copy_dir {
                job.options.local_backup_copy_dir = as_folder(dir);
                req.local_copy.apply_to(&mut job.options);
            }
            edited_job = Some(job.clone());
            candidate.jobs.push(job);
        }
    }

    let st_bg = Arc::clone(&state);
    let (proj, server_space) = tokio::task::spawn_blocking(move || {
        let cat = st_bg.catalog.lock().ok();
        let space = edited_job
            .map(|job| {
                server_space_notes(&candidate, &job, cat.as_deref(), largest_db_bytes, locale)
            })
            .unwrap_or_default();
        (
            compute_worm_projection_sync(&candidate, None, cat.as_deref()),
            space,
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            compute_worm_projection_sync(&current, None, None),
            Vec::new(),
        )
    });

    let e = &proj.estimate;
    Json(WormEstimateResponse {
        ok: true,
        summary: format_worm_locked_space_summary(&proj, locale),
        pct_of_free_quota: e.pct_of_free_quota,
        exceeds_warn_threshold: e.exceeds_warn_threshold,
        exceeds_free_quota: e.exceeds_free_quota,
        estimated_locked_gb: e.estimated_locked_bytes.div_ceil(GIB),
        free_quota_gb: e.free_quota_bytes / GIB,
        quota_gb: e.quota_bytes / GIB,
        server_space,
    })
    .into_response()
}

/// The schedule of a job in plain words, e.g. `Vollsicherung täglich um 01:05 Uhr · Änderungen alle
/// 4 Stunden · Protokoll alle 10 Minuten`.
pub(super) fn describe_job_schedule(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    locale: Locale,
) -> String {
    let schedule = &job.schedule;
    let is_de = locale == Locale::De;
    let time = format!(
        "{:02}:{:02}",
        schedule.full_hour_utc, schedule.full_minute_utc
    );
    // Times without a zone are local, as the page footer says.
    let time = match (cfg.server.schedule_time_basis, is_de) {
        (ScheduleTimeBasis::Utc, _) => format!("{time} UTC"),
        (ScheduleTimeBasis::Local, true) => format!("{time} Uhr"),
        (ScheduleTimeBasis::Local, false) => time,
    };
    let every_day = (1..=7).all(|d| schedule.run_weekdays.contains(&d));
    let limited_days =
        !schedule.days_of_month.is_empty() || !(schedule.run_weekdays.is_empty() || every_day);
    let mut parts = vec![match (schedule.full_interval_hours, limited_days, is_de) {
        (24, false, true) => format!("Vollsicherung täglich um {time}"),
        (24, false, false) => format!("Full backup daily at {time}"),
        (24, true, true) => format!("Vollsicherung an ausgewählten Tagen um {time}"),
        (24, true, false) => format!("Full backup on selected days at {time}"),
        (h, _, true) => format!("Vollsicherung alle {h} Stunden ab {time}"),
        (h, _, false) => format!("Full backup every {h} hours from {time}"),
    }];
    if cfg.mode == OperatingMode::Test || !job.takes_diff_and_log(cfg) {
        return parts.remove(0);
    }
    if schedule.diff_enabled {
        let h = schedule.diff_interval_hours;
        parts.push(if is_de {
            format!("Änderungen (DIFF) alle {h} Std.")
        } else {
            format!("changes (DIFF) every {h} h")
        });
    }
    if schedule.log_enabled {
        let m = schedule.log_interval_minutes;
        parts.push(if is_de {
            format!("Protokoll (LOG) alle {m} Min.")
        } else {
            format!("log every {m} min")
        });
    }
    parts.join(" · ")
}

pub(super) fn build_job_summary_views(
    state: &AppState,
    cfg: &DaemonConfig,
    chrome: &UiChrome,
    locale: Locale,
) -> Vec<BackupJobSummaryView> {
    let now = Utc::now();
    let clock = cfg.display_clock(locale);
    let full_act = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    cfg.jobs
        .iter()
        .map(|j| {
            let conn_name = cfg
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&j.connection_id))
                .map(|c| c.name.clone())
                .unwrap_or_else(|| {
                    if j.connection_id.is_empty() {
                        "—".to_string()
                    } else {
                        j.connection_id.clone()
                    }
                });
            let databases_label = match j.selection_mode {
                DatabaseSelectionMode::AllNonSystem => match locale {
                    Locale::De => "Alle Datenbanken".to_string(),
                    Locale::En => "All databases".to_string(),
                },
                DatabaseSelectionMode::Selected => {
                    if j.selected_databases.is_empty() {
                        "—".to_string()
                    } else if j.selected_databases.len() <= 3 {
                        j.selected_databases.join(", ")
                    } else {
                        format!(
                            "{} (+{})",
                            j.selected_databases[..2].join(", "),
                            j.selected_databases.len() - 2
                        )
                    }
                }
            };
            let mut dest = j.destination_label.clone();
            if let Some(ref local_cp) = j.options.local_backup_copy_dir {
                let when = match (j.options.local_copy_only_on_failure, locale) {
                    (false, _) => "",
                    (true, Locale::De) => " (nur im Notfall)",
                    (true, Locale::En) => " (emergency only)",
                };
                dest.push_str(&format!(" + {}{when}", local_cp.display()));
            }
            let schedule_label = describe_job_schedule(cfg, j, locale);
            let next_of = |act| j.next_run(cfg, act, now);
            let next_full = next_of(full_act);
            let next_run_label = next_full.map_or_else(|| "—".to_string(), |t| clock.minute(t));
            let next_any_label = [
                ("FULL", next_full),
                ("DIFF", next_of(ScheduledAction::Diff)),
                ("LOG", next_of(ScheduledAction::Log)),
            ]
            .into_iter()
            .filter_map(|(kind, at)| Some((kind, at?)))
            .min_by_key(|(_, at)| *at)
            .filter(|(kind, _)| j.enabled && *kind != "FULL")
            .map(|(kind, at)| format!("{kind}, {}", clock.minute(at)))
            .unwrap_or_default();
            let thread_tag = match j.compression.threads {
                Some(t) => format!("{t}T"),
                None => "Auto".to_string(),
            };
            let fmt_str = match j.compression.format {
                ArchiveFormat::SevenZip => format!("7-Zip L{} ({thread_tag})", j.compression.level),
                ArchiveFormat::Zip => format!("ZIP L{} ({thread_tag})", j.compression.level),
                ArchiveFormat::None => "None".to_string(),
                ArchiveFormat::LzLab => {
                    let k = j
                        .compression
                        .recovery_parity_k
                        .unwrap_or(db2worm_core::LZLAB_DEFAULT_PARITY_K);
                    let codec_tag = match j.compression.lzlab_codec {
                        LzLabCodec::Zstd => format!("Zstd L{}", j.compression.lzlab_zstd_level),
                        LzLabCodec::ZstdFast1 => "Fast1".to_string(),
                        LzLabCodec::Lz4 => "LZ4".to_string(),
                    };
                    format!(
                        "LZLab {} {codec_tag} + .lzr K{k} ({thread_tag})",
                        j.compression.lzlab_profile.as_str(),
                    )
                }
            };
            let mut compression_label =
                if j.compression.encrypt && j.compression.format != ArchiveFormat::None {
                    format!("{fmt_str} + AES-256")
                } else {
                    fmt_str
                };
            if j.compression.format != ArchiveFormat::LzLab
                && let Some(k) = j.compression.recovery_parity_k
            {
                compression_label.push_str(&format!(" + .lzf K{k}"));
            }
            let mut flags = Vec::new();
            if j.options.one_db_at_a_time {
                flags.push("1-by-1");
            }
            if j.options.sql_compression == SqlServerCompressionMode::Compress {
                flags.push("SQL COMPRESS");
            }
            if j.options.checksum {
                flags.push("CHECKSUM");
            }
            if j.options.verify_after_backup {
                flags.push("VERIFY");
            }
            if j.options.copy_only {
                flags.push("COPY_ONLY");
            }
            if j.options.pg_backup_mode == crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal {
                flags.push("PG PITR (Base+WAL)");
            }
            let last_run =
                runs::last_run_of_job(state, &j.id, Some(&j.name), chrome, &clock, locale);
            BackupJobSummaryView {
                id_url: percent_encode_query_value(&j.id),
                id: j.id.clone(),
                name: j.name.clone(),
                enabled: j.enabled,
                connection_name: conn_name,
                databases_label,
                destination_label: dest,
                schedule_label,
                next_run_label,
                next_any_label,
                last_run,
                compression_label,
                options_label: flags.join(" · "),
            }
        })
        .collect()
}

/// Days that the form suggests for a new copy folder.
const SUGGESTED_COPY_RETENTION_DAYS: u32 = 14;

pub(super) fn build_job_editor_view(job: &BackupJobConfig, clock: &DisplayClock) -> JobEditorView {
    let has_wd =
        |d: u32| job.schedule.run_weekdays.is_empty() || job.schedule.run_weekdays.contains(&d);
    let optional = |value: Option<u32>| value.map(|v| v.to_string()).unwrap_or_default();
    JobEditorView {
        id: job.id.clone(),
        name: job.name.clone(),
        enabled: job.enabled,
        connection_id: job.connection_id.clone(),
        selection_mode: match job.selection_mode {
            DatabaseSelectionMode::AllNonSystem => "all_non_system",
            DatabaseSelectionMode::Selected => "selected",
        }
        .to_string(),
        selected_databases_csv: job.selected_databases.join(", "),
        show_system_databases: job.show_system_databases,
        destination_label: job.destination_label.clone(),
        estimated_db_size_gb: job
            .estimated_db_size_gb
            .map(|v| v.to_string())
            .unwrap_or_default(),
        local_backup_copy_dir: job
            .options
            .local_backup_copy_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        // Without a folder there is nothing to delete yet, so the form can suggest a limit. An
        // existing folder keeps what the operator chose.
        local_copy_retention_days: match job.options.local_copy_retention_days {
            Some(days) => days.to_string(),
            None if job.options.local_backup_copy_dir.is_none() => {
                SUGGESTED_COPY_RETENTION_DAYS.to_string()
            }
            None => String::new(),
        },
        local_copy_diff_log_retention_days: optional(
            job.options.local_copy_diff_log_retention_days,
        ),
        local_copy_max_gb: optional(job.options.local_copy_max_gb),
        local_copy_content: job.options.local_copy_content.as_str(),
        local_copy_only_on_failure: job.options.local_copy_only_on_failure,
        // Suggested for a new folder; an existing one keeps what the operator chose.
        local_copy_verify: job.options.local_copy_verify
            || job.options.local_backup_copy_dir.is_none(),
        has_local_copy_rules: job.options.local_copy_diff_log_retention_days.is_some()
            || job.options.local_copy_max_gb.is_some()
            || job.options.local_copy_content != LocalCopyContent::All
            || job.options.local_copy_only_on_failure,
        full_interval_hours: job.schedule.full_interval_hours,
        full_hour_utc: job.schedule.full_hour_utc,
        full_minute_utc: job.schedule.full_minute_utc,
        diff_enabled: job.schedule.diff_enabled,
        diff_interval_hours: job.schedule.diff_interval_hours,
        diff_start_hour_utc: job.schedule.diff_start_hour_utc,
        diff_end_hour_utc: job.schedule.diff_end_hour_utc,
        diff_minute_utc: job.schedule.diff_minute_utc,
        log_enabled: job.schedule.log_enabled,
        log_interval_minutes: job.schedule.log_interval_minutes,
        log_offset_minute: job.schedule.log_offset_minute,
        wd_1: has_wd(1),
        wd_2: has_wd(2),
        wd_3: has_wd(3),
        wd_4: has_wd(4),
        wd_5: has_wd(5),
        wd_6: has_wd(6),
        wd_7: has_wd(7),
        days_of_month_csv: job
            .schedule
            .days_of_month
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        first_full_start_iso: job
            .schedule
            .first_full_start_utc
            .map(|t| clock.input_value(t))
            .unwrap_or_default(),
        run_missed_backups: job.schedule.run_missed_backups,
        restore_test_enabled: job.schedule.restore_test_enabled,
        restore_tested_elsewhere: job.schedule.restore_tested_elsewhere,
        allow_restore_test_on_source_server: job.schedule.allow_restore_test_on_source_server,
        restore_test_weekday: job.schedule.restore_test_weekday,
        restore_test_hour_utc: job.schedule.restore_test_hour_utc,
        restore_test_minute_utc: job.schedule.restore_test_minute_utc,
        notify_on_failure: job.notifications.notify_on_failure,
        notify_on_success: job.notifications.notify_on_success,
        send_email_confirmation: job.notifications.send_email_confirmation,
        dead_man_switch_url: job
            .notifications
            .dead_man_switch_url
            .clone()
            .unwrap_or_default(),
        archive_format: match job.compression.format {
            ArchiveFormat::SevenZip => "seven_zip",
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::None => "none",
            ArchiveFormat::LzLab => "lz_lab",
        }
        .to_string(),
        compression_level: job.compression.level,
        lzlab_profile: job.compression.lzlab_profile.as_str().to_string(),
        lzlab_codec: job.compression.lzlab_codec.as_str().to_string(),
        lzlab_zstd_level: job.compression.lzlab_zstd_level,
        recovery_parity_k: job
            .compression
            .recovery_parity_k
            .map(|k| k.to_string())
            .unwrap_or_default(),
        compression_threads: job
            .compression
            .threads
            .map(|t| t.to_string())
            .unwrap_or_default(),
        compression_priority: match job.compression.priority {
            CompressionPriority::Low => "low",
            CompressionPriority::BelowNormal => "below_normal",
            CompressionPriority::Normal => "normal",
            CompressionPriority::High => "high",
        }
        .to_string(),
        filename_template: job.compression.filename_template.clone(),
        custom_7z_switches: job.compression.custom_7z_switches.join(" "),
        encrypt: job.compression.encrypt,
        password_env: job.compression.password_env.clone(),
        scripts_enabled: job.scripts.enabled,
        before_backup_sql: job.scripts.before_backup_sql.clone().unwrap_or_default(),
        after_backup_sql: job.scripts.after_backup_sql.clone().unwrap_or_default(),
        before_backup_script: job.scripts.before_backup_script.clone().unwrap_or_default(),
        after_backup_script: job.scripts.after_backup_script.clone().unwrap_or_default(),
        script_timeout_secs: job.scripts.timeout_secs,
        temp_staging_dir: job
            .options
            .temp_staging_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        subfolder_per_database: job.options.subfolder_per_database,
        one_db_at_a_time: job.options.one_db_at_a_time,
        checksum: job.options.checksum,
        verify_after_backup: job.options.verify_after_backup,
        copy_only: job.options.copy_only,
        ignore_offline_databases: job.options.ignore_offline_databases,
        sql_compression: match job.options.sql_compression {
            SqlServerCompressionMode::DoNotCompress => "do_not_compress",
            SqlServerCompressionMode::Compress => "compress",
            SqlServerCompressionMode::ServerDefault => "server_default",
        }
        .to_string(),
        broken_chain_behavior: match job.options.broken_chain_behavior {
            BrokenChainBehavior::GenerateWarning => "generate_warning",
            BrokenChainBehavior::GenerateError => "generate_error",
            BrokenChainBehavior::MakeFullBackup => "make_full_backup",
        }
        .to_string(),
        pg_backup_mode: match job.options.pg_backup_mode {
            crate::config::PostgreSqlBackupMode::LogicalDump => "logical_dump",
            crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal => "physical_base_and_wal",
        }
        .to_string(),
    }
}

pub(super) fn suggested_projected_db_gb(catalog: &Mutex<CatalogStore>) -> u64 {
    let max_bytes = catalog
        .lock()
        .ok()
        .and_then(|cat| cat.list_backups(None, 200).ok())
        .into_iter()
        .flatten()
        .map(|row| row.manifest.original_size_bytes)
        .max()
        .unwrap_or(0);
    if max_bytes == 0 {
        return DEFAULT_PROJECTED_DB_GB;
    }
    let gib = max_bytes.div_ceil(1024 * 1024 * 1024);
    gib.max(1)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_backup_jobs_page(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    render_backup_jobs_page_with_draft_and_db_gb(
        cfg,
        state,
        locale,
        theme,
        edit_id,
        force_new,
        None,
        None,
        DEFAULT_PROJECTED_DB_GB,
        status_message,
        status_is_error,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_backup_jobs_page_with_draft(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    draft_job: Option<BackupJobConfig>,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    render_backup_jobs_page_with_draft_and_db_gb(
        cfg,
        state,
        locale,
        theme,
        edit_id,
        force_new,
        draft_job,
        None,
        DEFAULT_PROJECTED_DB_GB,
        status_message,
        status_is_error,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_backup_jobs_page_with_draft_and_db_gb(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    edit_id: Option<&str>,
    force_new: bool,
    draft_job: Option<BackupJobConfig>,
    run_choice: Option<run_choice::RunChoiceView>,
    default_projected_db_gb: u64,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let chrome = UiChrome::build(cfg, locale, theme);
    let clock = cfg.display_clock(locale);
    let mut default_job = BackupJobConfig::default();
    if let Some(first_conn) = cfg.connections.first() {
        default_job.connection_id = first_conn.id.clone();
    }
    let (editing_job, show_editor) = if let Some(draft) = draft_job {
        (draft, true)
    } else if let Some(id) = edit_id {
        if let Some(found) = cfg.jobs.iter().find(|j| j.id.eq_ignore_ascii_case(id)) {
            (found.clone(), true)
        } else {
            (default_job, true)
        }
    } else if force_new {
        default_job.id = String::new();
        (default_job, true)
    } else {
        (default_job, false)
    };
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();
    let archive_pw_set = vault_snap
        .source_for(&editing_job.compression.password_env)
        .is_configured();
    let bench_records = CompressionBenchmarkStore::load(&cfg.data_dir).unwrap_or_default();
    let cat_opt = open_catalog_if_exists(&cfg.data_dir);
    let mut preview_cfg = cfg.clone();
    if show_editor && editing_job.enabled {
        preview_cfg
            .jobs
            .retain(|j| !j.id.eq_ignore_ascii_case(&editing_job.id));
        preview_cfg.jobs.push(editing_job.clone());
    }
    let worm_proj =
        estimate_daemon_worm_locked_space(&preview_cfg, None, cat_opt.as_ref(), &bench_records);
    let cfg_free_quota_gb = worm_proj.estimate.free_quota_bytes / GIB;
    let worm_lock_summary = format_worm_locked_space_summary(&worm_proj, locale);
    let worm_lock_warn = worm_proj.estimate.exceeds_warn_threshold;
    let worm_lock_over_quota = worm_proj.estimate.exceeds_free_quota;

    let jobs = build_job_summary_views(state, cfg, &chrome, locale);

    render_template(BackupJobsTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        time_zone: chrome.time_zone,
        schedule_clock: chrome.schedule_clock,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_standby: chrome.nav_standby,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/backup-jobs".to_string(),
        page_title: if locale == Locale::De {
            "Backup-Jobs"
        } else {
            "Backup Jobs"
        }
        .to_string(),
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
        status_message,
        status_is_error,
        jobs,
        run_choice,
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        editing: build_job_editor_view(&editing_job, &clock),
        show_editor,
        smtp_configured: cfg.notify.smtp.is_some(),
        archive_pw_set,
        benchmark_history: build_benchmark_record_views(&clock, &bench_records, locale),
        default_projected_db_gb,
        measured_upload_mbit: crate::pipeline::latest_upload_speed(cfg)
            .map(|s| format!("{:.0}", s.mb_per_sec * 8.0))
            .unwrap_or_default(),
        auto_threads: db2worm_archiver::recommended_auto_threads(),
        cfg_mode: match cfg.mode {
            OperatingMode::Test => "test",
            OperatingMode::Production => "production",
        }
        .to_string(),
        cfg_quota_gb: cfg.storage.quota_gb,
        cfg_free_quota_gb,
        cfg_worm_lock_days: cfg.storage.worm_lock_days,
        worm_lock_summary,
        worm_lock_warn,
        worm_lock_over_quota,
        worm_confirm_required: worm_lock_warn,
        pg_archive_config_path: resolve_absolute_config_path_display(&state.config_path),
    })
}

pub(super) async fn backup_jobs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let (flash_msg, flash_err) = state.take_flash(params.flash_id.as_deref());
    let db_gb = suggested_projected_db_gb(&state.catalog);
    let choice = params
        .run
        .as_deref()
        .and_then(|id| run_choice::build_run_choice(&state, &cfg, id, locale));
    render_backup_jobs_page_with_draft_and_db_gb(
        &cfg,
        &state,
        locale,
        theme,
        params.edit.as_deref(),
        params.new.is_some(),
        None,
        choice,
        db_gb,
        flash_msg,
        flash_err,
    )
}

pub(super) async fn save_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let clock = current.display_clock(ui_locale);
    let get_s = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let get_b = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let mut numeric_err: Option<String> = None;
    let parse_u32_field = |k: &str, default: u32, err_slot: &mut Option<String>| -> u32 {
        match get_s(k) {
            None => default,
            Some(raw) => match raw.parse::<u32>() {
                Ok(v) => v,
                Err(_) => {
                    if err_slot.is_none() {
                        *err_slot = Some(say!(
                            ui_locale,
                            "Nicht gespeichert: '{raw}' ist für '{k}' keine gültige ganze Zahl (op={op_id})",
                            "Invalid integer for '{k}': '{raw}' (op={op_id})"
                        ));
                    }
                    default
                }
            },
        }
    };
    // The rules of the copy folder mean nothing without a folder. Empty and 0 stand for no limit.
    let has_copy_folder = get_s("local_backup_copy_dir").is_some();
    let copy_limit = |k: &str, err_slot: &mut Option<String>| {
        Some(parse_u32_field(k, 0, err_slot)).filter(|limit| has_copy_folder && *limit > 0)
    };
    let parse_u64_field = |k: &str, default: u64, err_slot: &mut Option<String>| -> u64 {
        match get_s(k) {
            None => default,
            Some(raw) => match raw.parse::<u64>() {
                Ok(v) => v,
                Err(_) => {
                    if err_slot.is_none() {
                        *err_slot =
                            Some(format!("Invalid integer for '{k}': '{raw}' (op={op_id})"));
                    }
                    default
                }
            },
        }
    };

    let name = get_s("name").unwrap_or_else(|| "Backup Job".to_string());
    let editing_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = editing_id.is_none();
    let id = editing_id.unwrap_or_else(|| slugify_id(&name));
    let connection_id = get_s("connection_id").unwrap_or_default();

    // PostgreSQL names are case-sensitive (`App` and `app` are different databases).
    let case_sensitive_names = state.config_arc().connections.iter().any(|c| {
        c.id.eq_ignore_ascii_case(&connection_id) && c.engine == DatabaseEngine::PostgreSql
    });
    let dedup_key = |name: &str| {
        if case_sensitive_names {
            name.to_string()
        } else {
            name.to_ascii_lowercase()
        }
    };
    // Collect selected databases from BOTH checkboxes (`selected_db`) and comma/newline text box (`selected_databases_csv`)
    let mut selected_set = BTreeSet::new();
    let mut selected_databases = Vec::new();
    for db in extract_all_urlencoded_fields(&body, "selected_db") {
        let trimmed = db.trim().to_string();
        if !trimmed.is_empty() && selected_set.insert(dedup_key(&trimmed)) {
            selected_databases.push(trimmed);
        }
    }
    if let Some(csv) = get_s("selected_databases_csv") {
        for part in csv.split([',', '\n', ';']) {
            let trimmed = part.trim().to_string();
            if !trimmed.is_empty() && selected_set.insert(dedup_key(&trimmed)) {
                selected_databases.push(trimmed);
            }
        }
    }

    let mut run_weekdays = Vec::new();
    for raw in extract_all_urlencoded_fields(&body, "run_weekdays") {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<u32>() {
            Ok(w) => run_weekdays.push(w),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(say!(
                        ui_locale,
                        "Nicht gespeichert: Der Wochentag '{trimmed}' ist ungültig, erlaubt sind 1 bis 7 (op={op_id})",
                        "Invalid weekday value '{trimmed}' (expected 1..=7, op={op_id})"
                    ));
                }
            }
        }
    }
    let mut days_of_month = Vec::new();
    if let Some(raw) = get_s("days_of_month_csv") {
        for part in raw.split([',', ' ', ';']) {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            match trimmed.parse::<u32>() {
                Ok(d) => days_of_month.push(d),
                Err(_) => {
                    if numeric_err.is_none() {
                        numeric_err = Some(say!(
                            ui_locale,
                            "Nicht gespeichert: Der Monatstag '{trimmed}' ist ungültig, erlaubt sind 1 bis 31 (op={op_id})",
                            "Invalid day-of-month value '{trimmed}' (expected 1..=31, op={op_id})"
                        ));
                    }
                }
            }
        }
    }

    let (first_full_start_utc, first_full_err) = match get_s("first_full_start_iso") {
        Some(raw) => match clock.parse(&raw) {
            Ok(first) => (Some(first), None),
            Err(err) => (None, Some(clock.explain(&raw, err))),
        },
        None => (None, None),
    };

    let (custom_7z_switches, switches_err) = match get_s("custom_7z_switches") {
        Some(raw) => match parse_and_validate_7z_switches(&raw) {
            Ok(v) => (v, None),
            Err(e) => (
                Vec::new(),
                Some(say!(
                    ui_locale,
                    "Die 7-Zip-Parameter sind nicht erlaubt: {e}",
                    "Rejected 7-Zip switches: {e}"
                )),
            ),
        },
        None => (Vec::new(), None),
    };

    let split_volume_mb = match get_s("split_volume_mb") {
        None => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => Some(v),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(say!(
                        ui_locale,
                        "Nicht gespeichert: Die Teilgröße '{raw}' ist keine ganze Zahl (op={op_id})",
                        "Invalid integer for 'split_volume_mb': '{raw}' (op={op_id})"
                    ));
                }
                None
            }
        },
    };

    let estimated_db_size_gb = match get_s("estimated_db_size_gb") {
        None => None,
        Some(raw) => match raw.parse::<u64>() {
            Ok(0) => None,
            Ok(v) => Some(v),
            Err(_) => {
                if numeric_err.is_none() {
                    numeric_err = Some(say!(
                        ui_locale,
                        "Nicht gespeichert: Die geschätzte Größe '{raw}' ist keine ganze Zahl (op={op_id})",
                        "Invalid integer for 'estimated_db_size_gb': '{raw}' (op={op_id})"
                    ));
                }
                None
            }
        },
    };

    let job = BackupJobConfig {
        id: id.clone(),
        name: name.clone(),
        enabled: get_b("enabled"),
        connection_id,
        selection_mode: match get_s("selection_mode").as_deref() {
            Some("all_non_system") => DatabaseSelectionMode::AllNonSystem,
            _ => DatabaseSelectionMode::Selected,
        },
        selected_databases,
        show_system_databases: get_b("show_system_databases"),
        destination_label: get_s("destination_label").unwrap_or_else(|| "primary-nas".to_string()),
        estimated_db_size_gb,
        schedule: JobScheduleConfig {
            full_interval_hours: parse_u32_field("full_interval_hours", 24, &mut numeric_err),
            full_hour_utc: parse_u32_field("full_hour_utc", 1, &mut numeric_err),
            full_minute_utc: parse_u32_field("full_minute_utc", 5, &mut numeric_err),
            diff_enabled: get_b("diff_enabled"),
            diff_interval_hours: parse_u32_field("diff_interval_hours", 4, &mut numeric_err),
            diff_start_hour_utc: parse_u32_field("diff_start_hour_utc", 5, &mut numeric_err),
            diff_end_hour_utc: parse_u32_field("diff_end_hour_utc", 21, &mut numeric_err),
            diff_minute_utc: parse_u32_field("diff_minute_utc", 5, &mut numeric_err),
            log_enabled: get_b("log_enabled"),
            log_interval_minutes: parse_u32_field("log_interval_minutes", 10, &mut numeric_err),
            log_offset_minute: parse_u32_field("log_offset_minute", 5, &mut numeric_err),
            run_weekdays,
            days_of_month,
            first_full_start_utc,
            run_missed_backups: get_b("run_missed_backups"),
            restore_test_enabled: get_b("restore_test_enabled"),
            allow_restore_test_on_source_server: get_b("allow_restore_test_on_source_server"),
            restore_tested_elsewhere: get_b("restore_tested_elsewhere"),
            restore_test_weekday: parse_u32_field("restore_test_weekday", 7, &mut numeric_err),
            restore_test_hour_utc: parse_u32_field("restore_test_hour_utc", 6, &mut numeric_err),
            restore_test_minute_utc: parse_u32_field(
                "restore_test_minute_utc",
                5,
                &mut numeric_err,
            ),
        },
        compression: CompressionOptions {
            format: match get_s("archive_format").as_deref() {
                Some("zip") => ArchiveFormat::Zip,
                Some("none") => ArchiveFormat::None,
                Some("lz_lab") | Some("lzlab") => ArchiveFormat::LzLab,
                _ => ArchiveFormat::SevenZip,
            },
            level: parse_u32_field("compression_level", 1, &mut numeric_err).min(255) as u8,
            lzlab_profile: get_s("lzlab_profile")
                .as_deref()
                .and_then(LzLabProfile::parse)
                .unwrap_or(LzLabProfile::Compact),
            lzlab_codec: get_s("lzlab_codec")
                .as_deref()
                .and_then(LzLabCodec::parse)
                .unwrap_or(LzLabCodec::Zstd),
            lzlab_zstd_level: parse_u32_field(
                "lzlab_zstd_level",
                u32::from(LZLAB_DEFAULT_ZSTD_LEVEL),
                &mut numeric_err,
            )
            .min(255) as u8,
            recovery_parity_k: match get_s("recovery_parity_k") {
                None => None,
                Some(raw)
                    if raw.eq_ignore_ascii_case("off")
                        || raw.eq_ignore_ascii_case("none")
                        || raw == "0" =>
                {
                    None
                }
                Some(raw) => match raw.parse::<u8>() {
                    Ok(k) => Some(k),
                    Err(_) => {
                        if numeric_err.is_none() {
                            numeric_err =
                                Some(format!("invalid integer for 'recovery_parity_k': '{raw}'"));
                        }
                        None
                    }
                },
            },
            threads: match get_s("compression_threads") {
                None => None,
                Some(raw) if raw.eq_ignore_ascii_case("auto") => None,
                Some(raw) => match raw.parse::<u8>() {
                    Ok(t) => Some(t),
                    Err(_) => {
                        if numeric_err.is_none() {
                            numeric_err = Some(format!(
                                "invalid integer for 'compression_threads': '{raw}'"
                            ));
                        }
                        None
                    }
                },
            },
            priority: match get_s("compression_priority").as_deref() {
                Some("low") => CompressionPriority::Low,
                Some("normal") => CompressionPriority::Normal,
                Some("high") => CompressionPriority::High,
                _ => CompressionPriority::BelowNormal,
            },
            split_volume_mb,
            filename_template: get_s("filename_template")
                .unwrap_or_else(|| "{db}_{kind}_{timestamp}".to_string()),
            custom_7z_switches,
            encrypt: get_b("encrypt"),
            password_env: get_s("password_env")
                .unwrap_or_else(|| "DB2WORM_7Z_PASSWORD".to_string()),
        },
        scripts: CustomScriptsConfig {
            enabled: get_b("scripts_enabled"),
            before_backup_sql: get_s("before_backup_sql"),
            after_backup_sql: get_s("after_backup_sql"),
            before_backup_script: get_s("before_backup_script"),
            after_backup_script: get_s("after_backup_script"),
            timeout_secs: parse_u64_field("script_timeout_secs", 300, &mut numeric_err),
        },
        options: JobOptionsConfig {
            temp_staging_dir: get_s("temp_staging_dir").map(PathBuf::from),
            subfolder_per_database: get_b("subfolder_per_database"),
            one_db_at_a_time: get_b("one_db_at_a_time"),
            checksum: get_b("checksum"),
            verify_after_backup: get_b("verify_after_backup"),
            copy_only: get_b("copy_only"),
            ignore_offline_databases: get_b("ignore_offline_databases"),
            sql_compression: match get_s("sql_compression").as_deref() {
                Some("compress") => SqlServerCompressionMode::Compress,
                Some("server_default") => SqlServerCompressionMode::ServerDefault,
                _ => SqlServerCompressionMode::DoNotCompress,
            },
            broken_chain_behavior: match get_s("broken_chain_behavior").as_deref() {
                Some("generate_warning") => BrokenChainBehavior::GenerateWarning,
                Some("make_full_backup") => BrokenChainBehavior::MakeFullBackup,
                _ => BrokenChainBehavior::GenerateError,
            },
            local_copy_retention_days: copy_limit("local_copy_retention_days", &mut numeric_err),
            local_copy_diff_log_retention_days: copy_limit(
                "local_copy_diff_log_retention_days",
                &mut numeric_err,
            ),
            local_copy_max_gb: copy_limit("local_copy_max_gb", &mut numeric_err),
            local_copy_content: LocalCopyContent::parse_or_default(
                get_s("local_copy_content").as_deref(),
            ),
            local_copy_only_on_failure: has_copy_folder && get_b("local_copy_only_on_failure"),
            local_copy_verify: has_copy_folder && get_b("local_copy_verify"),
            local_backup_copy_dir: get_s("local_backup_copy_dir").map(PathBuf::from),
            pg_backup_mode: match get_s("pg_backup_mode").as_deref() {
                Some("physical_base_and_wal") => {
                    crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal
                }
                Some("logical_dump") => crate::config::PostgreSqlBackupMode::LogicalDump,
                _ => current
                    .jobs
                    .iter()
                    .find(|j| j.id.eq_ignore_ascii_case(&id))
                    .map_or(crate::config::PostgreSqlBackupMode::LogicalDump, |j| {
                        j.options.pg_backup_mode
                    }),
            },
        },
        notifications: JobNotificationConfig {
            notify_on_failure: get_b("notify_on_failure"),
            notify_on_success: get_b("notify_on_success"),
            send_email_confirmation: get_b("send_email_confirmation"),
            dead_man_switch_url: get_s("dead_man_switch_url"),
        },
    };

    let draft_for_retry = |mut j: BackupJobConfig| {
        if is_creating {
            j.id = String::new();
        }
        j
    };

    if is_creating
        && current
            .jobs
            .iter()
            .any(|existing| existing.id.eq_ignore_ascii_case(&id))
    {
        return render_backup_jobs_page_with_draft(
            &current,
            &state,
            ui_locale,
            ui_theme,
            None,
            true,
            Some(draft_for_retry(job)),
            say!(ui_locale, "Backup-Job nicht gespeichert: '{id}' gibt es schon. Bearbeite den vorhandenen Job oder wähle einen anderen Namen (op={op_id}).", "Rejected backup job: a job with id '{id}' already exists. Edit the existing job or choose a distinct name (op={op_id})."
            ),
            true,
        )
        .into_response();
    }

    if let Some(err) = numeric_err.or(first_full_err).or(switches_err) {
        return render_backup_jobs_page_with_draft(
            &current,
            &state,
            ui_locale,
            ui_theme,
            Some(&id),
            false,
            Some(draft_for_retry(job)),
            err,
            true,
        )
        .into_response();
    }

    // Enforce daemon-level DB2WORM_SCRIPTS_DIR confinement before enabling OS scripts via Web UI (#93).
    if job.scripts.enabled {
        let os_scripts = [
            job.scripts.before_backup_script.as_deref(),
            job.scripts.after_backup_script.as_deref(),
        ];
        if os_scripts
            .iter()
            .any(|s| s.is_some_and(|p| !p.trim().is_empty()))
        {
            let script_err = match configured_scripts_dir() {
                None => Some(format!(
                    "OS custom scripts cannot be enabled via Web UI unless {SCRIPTS_DIR_ENV} is configured in the daemon service environment (#93)."
                )),
                Some(root) => os_scripts
                    .iter()
                    .flatten()
                    .filter(|p| !p.trim().is_empty())
                    .find_map(|p| validate_script_path_in_root(p, &root).err()),
            };
            if let Some(reason) = script_err {
                return render_backup_jobs_page_with_draft(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    Some(&id),
                    false,
                    Some(draft_for_retry(job)),
                    say!(ui_locale, "Backup-Job nicht gespeichert, das Skript ist nicht erlaubt: {reason} (op={op_id})", "Rejected custom OS script: {reason} (op={op_id})"),
                    true,
                )
                .into_response();
            }
        }
    }

    if let Some(target) = job.local_copy_target()
        && let Some(reason) = local_copy_folder_conflict(
            &current,
            job.options.temp_staging_dir.as_deref(),
            &target.root,
        )
    {
        return render_backup_jobs_page_with_draft(
            &current,
            &state,
            ui_locale,
            ui_theme,
            Some(&id),
            false,
            Some(draft_for_retry(job)),
            say!(
                ui_locale,
                "Backup-Job nicht gespeichert: Der Ordner für die zusätzliche Kopie liegt im Backup-Speicher selbst oder im temporären Arbeitsordner. Bitte einen Ordner auf einem anderen Laufwerk wählen (op={op_id})",
                "Backup job not saved, extra copy: {reason} (op={op_id})"
            ),
            true,
        )
        .into_response();
    }

    let mut candidate = current.clone();
    candidate.jobs.retain(|j| !j.id.eq_ignore_ascii_case(&id));
    candidate.jobs.push(job.clone());
    if job.enabled {
        for task in candidate.restore_tasks.iter().filter(|t| t.enabled) {
            if let Some(target_conn) = candidate
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id) && c.enabled)
                && let Some(reason) = hotspare_collides_with_backup_source(
                    &candidate,
                    target_conn,
                    &task.source_database,
                    task.target_database_name.as_deref(),
                )
            {
                return render_backup_jobs_page_with_draft(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    Some(&id),
                    false,
                    Some(draft_for_retry(job)),
                    say!(
                        ui_locale,
                        "Backup-Job nicht gespeichert: {reason} (op={op_id})",
                        "Rejected backup job: {reason} (op={op_id})"
                    ),
                    true,
                )
                .into_response();
            }
        }
        if !get_b("confirm_worm_locked_space") {
            let proj = {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                compute_worm_projection_sync(&candidate, None, Some(&cat))
            };
            if proj.estimate.exceeds_warn_threshold {
                let msg = format_worm_confirm_required_error(&proj, ui_locale, op_id);
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "jobs.worm_confirm_required",
                        "E_WORM_SPACE_CONFIRM",
                        msg.clone(),
                    ));
                }
                return render_backup_jobs_page_with_draft(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    Some(&id),
                    false,
                    Some(draft_for_retry(job)),
                    msg,
                    true,
                )
                .into_response();
            }
        }
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "jobs.save",
                    format!("Saved backup job '{name}' (id={id})"),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!("Backup-Job '{name}' gespeichert (op={op_id})."),
                Locale::En => format!("Saved backup job '{name}' (op={op_id})."),
            };
            let flash_id = state.push_flash(msg, false);
            build_prg_redirect("/backup-jobs", ui_locale, ui_theme, &flash_id, None)
        }
        Err(err) => render_backup_jobs_page_with_draft(
            &current,
            &state,
            ui_locale,
            ui_theme,
            Some(&id),
            false,
            Some(draft_for_retry(job)),
            say!(
                ui_locale,
                "Backup-Job nicht gespeichert: {err} (op={op_id})",
                "Rejected backup job: {err} (op={op_id})"
            ),
            true,
        )
        .into_response(),
    }
}

pub(super) async fn delete_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let mut candidate = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&candidate, &headers, Some(&params));
    candidate
        .jobs
        .retain(|j| !j.id.eq_ignore_ascii_case(id.trim()));
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "jobs.delete",
                    format!("Deleted backup job '{id}'"),
                ));
            }
            let msg = say!(
                ui_locale,
                "Backup-Job '{id}' gelöscht (op={op_id}).",
                "Deleted backup job '{id}' (op={op_id})."
            );
            let flash_id = state.push_flash(msg, false);
            build_prg_redirect("/backup-jobs", ui_locale, ui_theme, &flash_id, None)
        }
        Err(err) => render_backup_jobs_page(
            &state.config_snapshot(),
            &state,
            ui_locale,
            ui_theme,
            None,
            false,
            say!(
                ui_locale,
                "Der Backup-Job wurde nicht gelöscht: {err}",
                "Failed to delete backup job: {err}"
            ),
            true,
        )
        .into_response(),
    }
}

pub(super) async fn run_backup_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    if !cfg
        .jobs
        .iter()
        .any(|j| j.id.eq_ignore_ascii_case(id.trim()))
    {
        let msg = match ui_locale {
            Locale::De => format!("Backup-Job '{id}' existiert nicht in der Konfiguration."),
            Locale::En => format!("Backup job '{id}' does not exist in configuration."),
        };
        return render_backup_jobs_page(&cfg, &state, ui_locale, ui_theme, None, false, msg, true)
            .into_response();
    }
    let full = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    // Only the form behind "Choose…" sends a kind; the plain button runs the whole job.
    if let Some(raw_kind) = extract_urlencoded_field(&body, "kind")
        && let Some(choice) = run_choice::build_run_choice(&state, &cfg, &id, ui_locale)
    {
        let databases = extract_all_urlencoded_fields(&body, "database");
        let kind = run_choice::parse_kind(&raw_kind);
        let checked = kind
            .ok_or_else(|| {
                say!(
                    ui_locale,
                    "Bitte FULL, DIFF oder LOG auswählen.",
                    "Please choose FULL, DIFF or LOG."
                )
            })
            .and_then(|kind| choice.check(kind, &databases, ui_locale).map(|()| kind));
        let kind = match checked {
            Ok(kind) => kind,
            Err(problem) => {
                let op_id = OperationId::new();
                tracing::warn!(%op_id, job_id = %id, %problem, "partial backup run rejected");
                return render_backup_jobs_page_with_draft_and_db_gb(
                    &cfg,
                    &state,
                    ui_locale,
                    ui_theme,
                    None,
                    false,
                    None,
                    Some(choice.with_input(kind, &databases)),
                    suggested_projected_db_gb(&state.catalog),
                    say!(
                        ui_locale,
                        "Es wurde nichts gestartet. {problem} (op={op_id})",
                        "Nothing was started. {problem} (op={op_id})"
                    ),
                    true,
                )
                .into_response();
            }
        };
        let action = match kind {
            BackupKind::Full => full,
            BackupKind::Diff => ScheduledAction::Diff,
            BackupKind::Log => ScheduledAction::Log,
        };
        let names = databases.join(", ");
        let op_id = state.coordinator.spawn_partial_job(
            Arc::clone(&state),
            id.trim().to_string(),
            action,
            databases,
        );
        let msg = say!(
            ui_locale,
            "{}-Sicherung gestartet für: {names} (op={op_id}). Den Fortschritt siehst du unter „Laufende & Letzte Jobs“.",
            "{} backup started for: {names} (op={op_id}). Follow it under 'Live Activity & Recent Runs'.",
            kind.as_str()
        );
        let flash_id = state.push_flash(msg, false);
        return build_prg_redirect(
            "/backup-jobs",
            ui_locale,
            ui_theme,
            &flash_id,
            Some("live-activity"),
        );
    }
    let action = full;
    // Route through JobCoordinator so lanes, /jobs/{id}, /health running_jobs,
    // graceful shutdown drain, and OperationId stay unified (#88).
    let op_id =
        state
            .coordinator
            .spawn_named_job(Arc::clone(&state), id.trim().to_string(), action);
    let msg = match ui_locale {
        Locale::De => format!(
            "Backup-Job '{id}' wurde im Hintergrund gestartet ({action:?}, op={op_id}). Live-Fortschritt und Abbruch findest du direkt unten unter „Laufende & Letzte Jobs“."
        ),
        Locale::En => format!(
            "Backup job '{id}' started in the background ({action:?}, op={op_id}). Track live progress and cancellation directly below under 'Live Activity & Recent Runs'."
        ),
    };
    let flash_id = state.push_flash(msg, false);
    build_prg_redirect(
        "/backup-jobs",
        ui_locale,
        ui_theme,
        &flash_id,
        Some("live-activity"),
    )
}
