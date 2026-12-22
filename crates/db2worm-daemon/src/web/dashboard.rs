use super::*;

pub(super) async fn dashboard_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(&cfg, locale, theme);
    let clock = cfg.display_clock(locale);

    let now_utc = Utc::now();
    let since_epoch = (now_utc - chrono::Duration::days(FORECAST_WINDOW_DAYS)).timestamp();
    let st_bg = Arc::clone(&state);
    let cfg_bg = Arc::clone(&cfg);
    // Offload blocking SQLite reads, cached summaries, StandbyStateStore, Vault, & sysinfo off Tokio workers (#104).
    let (
        summaries,
        forecast_samples,
        (_, used_bytes),
        last_test,
        worm_proj,
        host,
        sb_state,
        connections,
        watcher_snap,
        ts_link_state,
        observed_worm_level,
    ) = tokio::task::spawn_blocking(move || {
        let benchmarks = CompressionBenchmarkStore::load(&cfg_bg.data_dir).unwrap_or_default();
        let target_scope = (!cfg_bg.storage.target_id.trim().is_empty())
            .then_some(cfg_bg.storage.target_id.trim());
        let (summaries, samples, totals, last_test, worm_proj) =
            if let Ok(cat) = st_bg.catalog.lock() {
                (
                    st_bg.cached_database_summaries(&cat),
                    cat.list_forecast_samples_since(since_epoch)
                        .unwrap_or_default(),
                    cat.active_storage_totals_for_target(target_scope)
                        .unwrap_or((0, 0)),
                    cat.list_restore_tests(1)
                        .unwrap_or_default()
                        .into_iter()
                        .next(),
                    estimate_daemon_worm_locked_space(&cfg_bg, None, Some(&cat), &benchmarks),
                )
            } else {
                (
                    Vec::new(),
                    Vec::new(),
                    (0, 0),
                    None,
                    estimate_daemon_worm_locked_space(&cfg_bg, None, None, &benchmarks),
                )
            };
        let host = st_bg.cached_host_health_snapshot(&cfg_bg);
        let sb_state = StandbyStateStore::load(&cfg_bg.data_dir);
        let connections = build_connection_views(&cfg_bg);
        let watcher_snap = load_watcher_status_snapshot(&cfg_bg);
        let ts_link_state = load_observed_tailscale_link_state_for_config(&cfg_bg);
        let observed_worm_level =
            load_observed_worm_level(&cfg_bg.data_dir, &cfg_bg.storage.target_id);
        (
            summaries,
            samples,
            totals,
            last_test,
            worm_proj,
            host,
            sb_state,
            connections,
            watcher_snap,
            ts_link_state,
            observed_worm_level,
        )
    })
    .await
    .unwrap_or_else(|_| {
        (
            Vec::new(),
            Vec::new(),
            (0, 0),
            None,
            estimate_daemon_worm_locked_space(&cfg, None, None, &[]),
            state.cached_host_health_snapshot(&cfg),
            StandbyStateStore::default(),
            Vec::new(),
            None,
            None,
            WormProtectionLevel::Standard,
        )
    });

    let quota_bytes = cfg.storage.quota_gb.saturating_mul(GIB);
    let forecast = compute_storage_forecast_from_samples(
        &forecast_samples,
        used_bytes,
        quota_bytes,
        cfg.storage.retention_days,
        now_utc,
    );

    // Include enabled configured databases that have zero backups yet so dashboard never hides uncovered sources (#9, #65, #103).
    let mut name_counts: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for s in &summaries {
        let eng_key = format!("{:?}", s.engine);
        let db_key = db2worm_core::db_name_key(s.engine, &s.database_name);
        *name_counts.entry((eng_key, db_key)).or_insert(0) += 1;
    }
    let mut summary_by_key: std::collections::BTreeMap<
        (String, String, String),
        db2worm_catalog::DatabaseSummary,
    > = summaries
        .into_iter()
        .map(|s| {
            let key = (
                format!("{:?}", s.engine),
                db2worm_core::db_name_key(s.engine, &s.database_name),
                db2worm_core::source_id_key(s.engine, s.source_id.as_deref().unwrap_or_default()),
            );
            (key, s)
        })
        .collect();
    for configured in cfg.databases.iter().filter(|d| d.enabled) {
        let eng_key = format!("{:?}", configured.engine);
        let db_key = db2worm_core::db_name_key(configured.engine, &configured.name);
        if !summary_by_key
            .keys()
            .any(|(e, n, _)| e == &eng_key && n == &db_key)
        {
            summary_by_key.insert(
                (eng_key, db_key, String::new()),
                db2worm_catalog::DatabaseSummary {
                    database_name: configured.name.clone(),
                    engine: configured.engine,
                    source_id: None,
                    latest_full_utc: None,
                    latest_diff_utc: None,
                    latest_log_utc: None,
                    latest_uploaded_utc: None,
                    recoverable_until_utc: None,
                    backup_count: 0,
                    total_archive_bytes: 0,
                    worm_level: WormProtectionLevel::Standard,
                    worm_lock_until_utc: None,
                    pg_physical_pitr: false,
                },
            );
        }
    }
    // Also surface explicitly selected databases from enabled `[[jobs]]` so uncovered job DBs
    // are never hidden from `latest_recoverable` (#40).
    for job in cfg.jobs.iter().filter(|j| j.enabled) {
        if job.selection_mode != DatabaseSelectionMode::Selected {
            continue;
        }
        let Some(conn) = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id) && c.enabled)
        else {
            continue;
        };
        let eng_key = format!("{:?}", conn.engine);
        for db_name in &job.selected_databases {
            let trimmed = db_name.trim();
            if trimmed.is_empty() {
                continue;
            }
            let db_key = db2worm_core::db_name_key(conn.engine, trimmed);
            if !summary_by_key
                .keys()
                .any(|(e, n, _)| e == &eng_key && n == &db_key)
            {
                summary_by_key.insert(
                    (eng_key.clone(), db_key, String::new()),
                    db2worm_catalog::DatabaseSummary {
                        database_name: trimmed.to_string(),
                        engine: conn.engine,
                        source_id: None,
                        latest_full_utc: None,
                        latest_diff_utc: None,
                        latest_log_utc: None,
                        latest_uploaded_utc: None,
                        recoverable_until_utc: None,
                        backup_count: 0,
                        total_archive_bytes: 0,
                        worm_level: WormProtectionLevel::Standard,
                        worm_lock_until_utc: None,
                        pg_physical_pitr: false,
                    },
                );
            }
        }
    }
    let all_summaries: Vec<_> = summary_by_key.into_values().collect();

    // Report conservative minimum recoverable timestamp across all tracked DBs (never hide an uncovered DB behind max, #9)!
    let latest_recoverable = if all_summaries.is_empty()
        || all_summaries
            .iter()
            .any(|s| s.recoverable_until_utc.is_none())
    {
        "—".to_string()
    } else {
        all_summaries
            .iter()
            .filter_map(|s| s.recoverable_until_utc)
            .min()
            .map_or_else(|| "—".to_string(), |t| clock.minute(t))
    };

    let days_remaining = match (forecast.estimated_days_remaining, locale) {
        (Some(d), Locale::En) => format!("~{d} days left"),
        (Some(d), Locale::De) => format!("~{d} Tage frei"),
        (None, Locale::En) => "calculating".to_string(),
        (None, Locale::De) => "wird berechnet".to_string(),
    };

    let last_restore_test = match last_test {
        Some(t) if t.passed && t.checkdb_passed => format!("OK ({}s)", t.duration_secs),
        Some(t) if t.is_archive_only() => t.result_label().to_string(),
        Some(_) => "FAILED".to_string(),
        None => "—".to_string(),
    };

    let databases: Vec<DbRowView> = all_summaries
        .into_iter()
        .map(|s| {
            let worm_badge_class = match s.worm_level {
                WormProtectionLevel::Verified | WormProtectionLevel::Configured => "badge-ok",
                WormProtectionLevel::SnapshotProtected => "badge-warn",
                WormProtectionLevel::Standard => "badge-err",
            }
            .to_string();
            let eng_str = format!("{:?}", s.engine);
            let display_name = if name_counts
                .get(&(
                    eng_str.clone(),
                    db2worm_core::db_name_key(s.engine, &s.database_name),
                ))
                .copied()
                .unwrap_or(0)
                > 1
                && let Some(ref sid) = s.source_id
            {
                format!("{} ({sid})", s.database_name)
            } else {
                s.database_name.clone()
            };
            DbRowView {
                name_url: percent_encode_query_value(&s.database_name),
                engine_url: eng_str,
                name: display_name,
                latest_full: fmt_opt_time(&clock, s.latest_full_utc),
                latest_diff: fmt_opt_time(&clock, s.latest_diff_utc),
                latest_log: fmt_opt_time(&clock, s.latest_log_utc),
                recoverable_until: fmt_opt_time(&clock, s.recoverable_until_utc),
                worm_label: s.worm_level.label(locale).to_string(),
                worm_badge_class,
            }
        })
        .collect();

    let nas_assessment = cfg.storage.vendor_profile.assess(locale);
    let is_hotspare = cfg.server.role == ServerRole::Hotspare;
    let is_first_run =
        cfg.databases.is_empty() && cfg.jobs.is_empty() && cfg.restore_tasks.is_empty();
    let enabled_restore_tasks = cfg.restore_tasks.iter().filter(|t| t.enabled).count();
    let enabled_task_ids: HashSet<String> = cfg
        .restore_tasks
        .iter()
        .filter(|t| t.enabled)
        .map(|t| t.id.trim().to_ascii_lowercase())
        .collect();
    let hotspare_synced_count = sb_state
        .entries
        .values()
        .filter(|e| {
            enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase())
                && e.last_sync_utc.is_some()
                && e.last_error.is_none()
                && e.last_checkdb_passed != Some(false)
        })
        .count();
    let hotspare_last_sync = fmt_opt_time(
        &clock,
        sb_state
            .entries
            .values()
            .filter(|e| enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase()))
            .filter_map(|e| e.last_sync_utc)
            .max(),
    );
    let latest_checkdb_entry = sb_state
        .entries
        .values()
        .filter(|e| {
            enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase())
                && e.last_checkdb_passed == Some(false)
        })
        .max_by_key(|e| e.last_checkdb_utc)
        .or_else(|| {
            sb_state
                .entries
                .values()
                .filter(|e| {
                    enabled_task_ids.contains(&e.task_id.trim().to_ascii_lowercase())
                        && e.last_checkdb_utc.is_some()
                })
                .max_by_key(|e| e.last_checkdb_utc)
        });
    let (hotspare_last_checkdb, hotspare_checkdb_state) = match latest_checkdb_entry {
        Some(e) if e.last_checkdb_passed == Some(true) => (
            format!("OK ({})", fmt_opt_time(&clock, e.last_checkdb_utc)),
            "ok".to_string(),
        ),
        Some(e) if e.last_checkdb_passed == Some(false) => (
            format!("FAILED ({})", fmt_opt_time(&clock, e.last_checkdb_utc)),
            "failed".to_string(),
        ),
        _ => ("—".to_string(), "unknown".to_string()),
    };

    let zero_db_warning = if is_hotspare {
        if enabled_restore_tasks == 0 {
            match locale {
                Locale::En => "Hotspare Server role active, but 0 enabled Warm-Standby tasks are configured yet. Launch the Hotspare Wizard under Setup Wizards.".to_string(),
                Locale::De => "Hotspare-Server-Rolle aktiv, aber noch kein aktiver Warm-Standby-Task konfiguriert. Starte den Hotspare-Assistenten unter Assistenten.".to_string(),
            }
        } else {
            String::new()
        }
    } else if !cfg.databases.iter().any(|d| d.enabled) && !cfg.jobs.iter().any(|j| j.enabled) {
        match locale {
            Locale::En => "WARNING: Zero enabled databases configured (and no enabled backup jobs) — no scheduled backups are running. Add a target under Setup Wizards, Settings, or Backup Jobs.".to_string(),
            Locale::De => "WARNUNG: Keine aktivierten Datenbanken konfiguriert (und keine aktiven Backup-Jobs) — es laufen keine geplanten Backups. Starte den Backup-Assistenten oder füge ein Ziel unter Einstellungen / Backup-Jobs hinzu.".to_string(),
        }
    } else {
        String::new()
    };
    let now_utc = Utc::now();
    let next_runs_summary = format_next_runs_summary(&cfg, now_utc, locale);
    let next_restore_test_summary = if cfg.server.role == ServerRole::Hotspare {
        String::new()
    } else if cfg.jobs.iter().any(|j| j.enabled) {
        let mut earliest: Option<(chrono::DateTime<Utc>, String, RestoreTestTargetKind)> = None;
        for job in cfg.jobs.iter().filter(|j| j.enabled) {
            if let Some(ts) = next_job_run(
                &job.schedule,
                cfg.mode,
                ScheduledAction::RestoreTest,
                cfg.schedule_clock(),
                now_utc,
            ) {
                let target_kind = describe_restore_test_target(&cfg, Some(job));
                if earliest.as_ref().is_none_or(|(prev, _, _)| ts < *prev) {
                    earliest = Some((ts, job.name.clone(), target_kind));
                }
            }
        }
        match earliest {
            Some((ts, job_name, kind)) => format!(
                "{} ({job_name}) → {}",
                clock.minute(ts),
                format_restore_test_target_label(&kind, locale),
            ),
            None => format_restore_test_target_label(&RestoreTestTargetKind::Disabled, locale),
        }
    } else {
        let target_kind = describe_restore_test_target(&cfg, None);
        match next_run(
            &cfg.schedule,
            cfg.mode,
            ScheduledAction::RestoreTest,
            cfg.schedule_clock(),
            now_utc,
        ) {
            Some(ts) => format!(
                "{} → {}",
                clock.minute(ts),
                format_restore_test_target_label(&target_kind, locale),
            ),
            None => format_restore_test_target_label(&target_kind, locale),
        }
    };

    let (
        kpi_recoverable,
        kpi_databases,
        kpi_storage,
        kpi_restore_test,
        heading_databases,
        empty_databases,
        heading_nas_guidance,
    ) = match locale {
        Locale::En => (
            "Recoverable Until",
            "Protected Databases",
            "NAS Quota Usage",
            "Last Restore Test",
            "Protected Databases",
            "No backups recorded yet. Run your first backup or reconstruct from NAS.",
            "Storage & WORM Guidance",
        ),
        Locale::De => (
            "Wiederherstellbar bis",
            "Geschützte Datenbanken",
            "NAS-Belegung",
            "Letzter Restore-Test",
            "Geschützte Datenbanken",
            "Noch keine Sicherungen erfasst. Erste Sicherung starten oder vom NAS rekonstruieren.",
            "Speicher- & WORM-Hinweis",
        ),
    };

    let (
        watcher_present,
        watcher_healthy,
        watcher_checked_at,
        watcher_manifests_total,
        watcher_problems_count,
        watcher_degraded_sidecars,
        watcher_summary_detail,
    ) = match watcher_snap {
        Some(ws) => {
            let detail = ws.problems.first().cloned().unwrap_or_else(|| {
                if locale == Locale::De {
                    format!(
                        "{} Manifeste geprüft ({} schreibgeschützt / {} immutable)",
                        ws.manifests_total, ws.worm_readonly_archives, ws.worm_immutable_archives
                    )
                } else {
                    format!(
                        "{} manifests audited ({} read-only / {} immutable)",
                        ws.manifests_total, ws.worm_readonly_archives, ws.worm_immutable_archives
                    )
                }
            });
            (
                true,
                ws.healthy,
                clock.minute(ws.checked_at_utc),
                ws.manifests_total,
                ws.problems.len(),
                ws.degraded_sidecars,
                detail,
            )
        }
        None => (false, true, String::new(), 0, 0, 0, String::new()),
    };

    let tailscale_derp_active = cfg.network_profile == NetworkProfile::TailscaleStrict
        && ts_link_state.as_ref().is_some_and(|s| s.is_relayed);
    let tailscale_derp_region = ts_link_state
        .as_ref()
        .and_then(|s| s.derp_region.clone())
        .unwrap_or_default();
    let tailscale_link_label = ts_link_state
        .as_ref()
        .map(|s| s.link_mode_label.clone())
        .unwrap_or_default();
    let worm_probe_unconfirmed = matches!(
        cfg.storage.vendor_profile,
        NasVendorProfile::SynologyWriteOnce | NasVendorProfile::UbiquitiUniFiEnas
    ) && observed_worm_level == WormProtectionLevel::Standard;
    let worm_vendor_label = match cfg.storage.vendor_profile {
        NasVendorProfile::SynologyWriteOnce => "Synology WriteOnce",
        NasVendorProfile::UbiquitiUniFiEnas => "UniFi ENAS WORM",
        _ => "",
    }
    .to_string();

    let tmpl = DashboardTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        time_zone: chrome.time_zone,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/".to_string(),
        page_title: if locale == Locale::De {
            "Übersicht"
        } else {
            "Overview"
        }
        .to_string(),
        kpi_recoverable: kpi_recoverable.to_string(),
        kpi_databases: kpi_databases.to_string(),
        kpi_storage: kpi_storage.to_string(),
        kpi_restore_test: kpi_restore_test.to_string(),
        latest_recoverable,
        storage_usage_pct: forecast.usage_percent,
        days_remaining,
        worm_lock_summary: format_worm_locked_space_summary(&worm_proj, locale),
        worm_lock_warn: worm_proj.estimate.exceeds_warn_threshold,
        worm_lock_over_quota: worm_proj.estimate.exceeds_free_quota,
        last_restore_test,
        heading_databases: heading_databases.to_string(),
        empty_databases: empty_databases.to_string(),
        heading_nas_guidance: heading_nas_guidance.to_string(),
        nas_guidance: nas_assessment.guidance,
        zero_db_warning,
        next_runs_summary,
        next_restore_test_summary,
        databases,
        host,
        connections,
        jobs: build_job_summary_views(&cfg, locale),
        server_role: cfg.server.role.as_str().to_string(),
        is_hotspare,
        is_first_run,
        hotspare_task_count: enabled_restore_tasks,
        hotspare_synced_count,
        hotspare_last_sync,
        hotspare_last_checkdb,
        hotspare_checkdb_state,
        watcher_present,
        watcher_healthy,
        watcher_checked_at,
        watcher_manifests_total,
        watcher_problems_count,
        watcher_degraded_sidecars,
        watcher_summary_detail,
        tailscale_derp_active,
        tailscale_derp_region,
        tailscale_link_label,
        tailscale_require_direct: cfg.tailscale_require_direct,
        worm_probe_unconfirmed,
        worm_vendor_label,
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
    };

    render_template(tmpl)
}

pub(super) fn build_history_url(
    base_path: &str,
    lang: Option<&str>,
    theme: Option<&str>,
    search_query: &str,
    outcome_filter: &str,
    sort_by: AuditSortField,
    sort_dir: SortDirection,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(l) = lang {
        parts.push(format!("lang={}", percent_encode_query_value(l)));
    }
    if let Some(t) = theme {
        parts.push(format!("theme={}", percent_encode_query_value(t)));
    }
    let trimmed_q = search_query.trim();
    if !trimmed_q.is_empty() {
        parts.push(format!("q={}", percent_encode_query_value(trimmed_q)));
    }
    if !outcome_filter.is_empty() {
        parts.push(format!(
            "outcome={}",
            percent_encode_query_value(outcome_filter)
        ));
    }
    if sort_by != AuditSortField::Time || sort_dir != SortDirection::Desc {
        parts.push(format!("sort={}", sort_by.as_str()));
        parts.push(format!("dir={}", sort_dir.as_str()));
    }
    if parts.is_empty() {
        base_path.to_string()
    } else {
        format!("{base_path}?{}", parts.join("&"))
    }
}

pub(super) fn history_column_sort_url(
    lang: &str,
    theme: &str,
    search_query: &str,
    outcome_filter: &str,
    target_field: AuditSortField,
    active_field: AuditSortField,
    active_dir: SortDirection,
) -> String {
    let next_dir = if target_field == active_field {
        match active_dir {
            SortDirection::Desc => SortDirection::Asc,
            SortDirection::Asc => SortDirection::Desc,
        }
    } else if target_field == AuditSortField::Time {
        SortDirection::Desc
    } else {
        SortDirection::Asc
    };
    build_history_url(
        "/history",
        Some(lang),
        Some(theme),
        search_query,
        outcome_filter,
        target_field,
        next_dir,
    )
}

pub(super) fn sort_indicator(
    field: AuditSortField,
    active_field: AuditSortField,
    active_dir: SortDirection,
) -> &'static str {
    if field != active_field {
        return "";
    }
    match active_dir {
        SortDirection::Desc => " ↓",
        SortDirection::Asc => " ↑",
    }
}

pub(super) async fn history_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let chrome = UiChrome::build(&cfg, locale, theme);
    let clock = cfg.display_clock(locale);
    let search_query = params.q.clone().unwrap_or_default().trim().to_string();
    let parsed_outcome = parse_audit_outcome_filter(params.outcome.as_deref());
    let outcome_filter = parsed_outcome
        .map(audit_outcome_as_str)
        .unwrap_or("")
        .to_string();
    let sort_by = AuditSortField::parse_or_default(params.sort.as_deref());
    let sort_dir = SortDirection::parse_or_default(params.dir.as_deref());
    let has_active_filters = !search_query.is_empty()
        || parsed_outcome.is_some()
        || sort_by != AuditSortField::Time
        || sort_dir != SortDirection::Desc;

    let st_bg = Arc::clone(&state);
    let q_bg = (!search_query.is_empty()).then(|| search_query.clone());
    let raw_events = tokio::task::spawn_blocking(move || {
        st_bg
            .catalog
            .lock()
            .map(|c| {
                c.query_audit_events(&AuditEventQuery {
                    search_query: q_bg.as_deref(),
                    outcome: parsed_outcome,
                    sort_by,
                    sort_dir,
                    limit: MAX_HISTORY_VIEW_EVENTS,
                })
                .unwrap_or_default()
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    let events: Vec<EventRowView> = raw_events
        .into_iter()
        .map(|ev| {
            let (outcome, outcome_badge_class) = match ev.outcome {
                db2worm_core::AuditOutcome::Success => (
                    if locale == Locale::De {
                        "Erfolg"
                    } else {
                        "Success"
                    },
                    "badge-ok",
                ),
                db2worm_core::AuditOutcome::Warning => (
                    if locale == Locale::De {
                        "Warnung"
                    } else {
                        "Warning"
                    },
                    "badge-warn",
                ),
                db2worm_core::AuditOutcome::Failure => (
                    if locale == Locale::De {
                        "Fehler"
                    } else {
                        "Failure"
                    },
                    "badge-err",
                ),
            };
            EventRowView {
                time_utc: clock.format(ev.timestamp_utc, "%Y-%m-%d %H:%M:%S"),
                operation_id: ev.operation_id.to_string(),
                action: ev.action,
                outcome: outcome.to_string(),
                outcome_badge_class: outcome_badge_class.to_string(),
                detail: ev.detail,
            }
        })
        .collect();
    let event_count = events.len();

    let (heading_history, btn_search, empty_events) = match locale {
        Locale::En => (
            "Audit & Backup History",
            "Filter",
            if has_active_filters {
                "No audit events match the active filter."
            } else {
                "No audit events recorded yet."
            },
        ),
        Locale::De => (
            "Verlauf & Ereignisse",
            "Filtern",
            if has_active_filters {
                "Keine Ereignisse entsprechen dem aktiven Filter."
            } else {
                "Noch keine Ereignisse protokolliert."
            },
        ),
    };

    let export_events_csv_url = build_history_url(
        "/export/events.csv",
        None,
        None,
        &search_query,
        &outcome_filter,
        sort_by,
        sort_dir,
    );
    let sort_url_time = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::Time,
        sort_by,
        sort_dir,
    );
    let sort_url_op_id = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::OperationId,
        sort_by,
        sort_dir,
    );
    let sort_url_action = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::Action,
        sort_by,
        sort_dir,
    );
    let sort_url_outcome = history_column_sort_url(
        &chrome.lang,
        &chrome.theme,
        &search_query,
        &outcome_filter,
        AuditSortField::Outcome,
        sort_by,
        sort_dir,
    );

    render_template(HistoryTemplate {
        is_de: locale == Locale::De,
        lang: chrome.lang,
        theme: chrome.theme,
        alt_theme: chrome.alt_theme,
        theme_toggle_label: chrome.theme_toggle_label,
        mode_label: chrome.mode_label,
        time_zone: chrome.time_zone,
        nav_overview: chrome.nav_overview,
        nav_jobs: chrome.nav_jobs,
        nav_restore: chrome.nav_restore,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/history".to_string(),
        page_title: if locale == Locale::De {
            "Verlauf"
        } else {
            "History"
        }
        .to_string(),
        heading_history: heading_history.to_string(),
        btn_search: btn_search.to_string(),
        search_query,
        outcome_filter,
        sort_field: sort_by.as_str().to_string(),
        sort_dir: sort_dir.as_str().to_string(),
        has_active_filters,
        export_events_csv_url,
        sort_url_time,
        sort_url_op_id,
        sort_url_action,
        sort_url_outcome,
        sort_indicator_time: sort_indicator(AuditSortField::Time, sort_by, sort_dir),
        sort_indicator_op_id: sort_indicator(AuditSortField::OperationId, sort_by, sort_dir),
        sort_indicator_action: sort_indicator(AuditSortField::Action, sort_by, sort_dir),
        sort_indicator_outcome: sort_indicator(AuditSortField::Outcome, sort_by, sort_dir),
        event_count,
        max_history_view_events: MAX_HISTORY_VIEW_EVENTS,
        empty_events: empty_events.to_string(),
        events,
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
    })
}

pub(super) async fn export_backups_csv(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    // Offload full-catalog CSV serialization to Tokio's blocking pool using scalar SQL columns
    // (avoids deserializing multi-KB `manifest_json` blobs for every row, #33, #104).
    let st = Arc::clone(&state);
    let csv_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::fmt::Write as _;
        let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let rows = cat
            .list_backup_csv_rows()
            .map_err(|err| format!("Failed to export backup inventory: {err}"))?;
        let mut csv = String::with_capacity(80 + rows.len().saturating_mul(160));
        csv.push_str("backup_id,database,kind,created_utc,size_bytes,sha256,worm_level,rel_path\n");
        for row in rows {
            let ts = DateTime::<Utc>::from_timestamp(row.created_at_epoch, 0)
                .map_or_else(String::new, |d| d.to_rfc3339());
            let worm = format!("{:?}", row.verified_worm_level);
            let _ = writeln!(
                csv,
                "{},{},{},{},{},{},{},{}",
                csv_escape_field(&row.backup_id),
                csv_escape_field(&row.database_name),
                csv_escape_field(&row.backup_kind),
                csv_escape_field(&ts),
                row.archive_size_bytes,
                csv_escape_field(&row.archive_sha256),
                csv_escape_field(&worm),
                csv_escape_field(&row.rel_path),
            );
        }
        Ok(csv)
    })
    .await
    .map_err(|e| format!("Failed to export backup inventory: {e}"))
    .and_then(|r| r);

    let csv = match csv_res {
        Ok(c) => c,
        Err(msg) => return (StatusCode::INTERNAL_SERVER_ERROR, msg).into_response(),
    };

    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-backups.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

pub(super) fn format_export_events_error(op_id: OperationId, detail: &str) -> String {
    ActionableError::new(
        op_id,
        "E_EXPORT_EVENTS",
        format!("Failed to export audit events: {detail}"),
        "Retry the export, inspect daemon logs with this operation_id, and run `db2wormd doctor` to verify catalog database health.",
    )
    .to_string()
}

pub(super) async fn export_events_csv(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let search_query = params.q.unwrap_or_default().trim().to_string();
    let outcome = parse_audit_outcome_filter(params.outcome.as_deref());
    let sort_by = AuditSortField::parse_or_default(params.sort.as_deref());
    let sort_dir = SortDirection::parse_or_default(params.dir.as_deref());

    let st = Arc::clone(&state);
    let q_bg = (!search_query.is_empty()).then_some(search_query);
    let csv_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::fmt::Write as _;
        let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let rows = cat
            .query_audit_events(&AuditEventQuery {
                search_query: q_bg.as_deref(),
                outcome,
                sort_by,
                sort_dir,
                limit: MAX_EXPORT_AUDIT_EVENTS,
            })
            .map_err(|err| err.to_string())?;
        let mut csv = String::with_capacity(80 + rows.len().saturating_mul(160));
        csv.push_str("timestamp_utc,operation_id,action,outcome,error_code,detail\n");
        for ev in rows {
            let ts = ev.timestamp_utc.to_rfc3339();
            let op = ev.operation_id.to_string();
            let outcome_str = audit_outcome_as_str(ev.outcome);
            let err_code = ev.error_code.as_deref().unwrap_or("");
            let _ = writeln!(
                csv,
                "{},{},{},{},{},{}",
                csv_escape_field(&ts),
                csv_escape_field(&op),
                csv_escape_field(&ev.action),
                csv_escape_field(outcome_str),
                csv_escape_field(err_code),
                csv_escape_field(&ev.detail),
            );
        }
        Ok(csv)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);

    let csv = match csv_res {
        Ok(c) => c,
        Err(msg) => {
            tracing::error!(
                operation_id = %op_id,
                error = %msg,
                "Audit events CSV export failed"
            );
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format_export_events_error(op_id, &msg),
            )
                .into_response();
        }
    };

    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-events.csv\"",
            ),
        ],
        csv,
    )
        .into_response()
}

pub(super) async fn export_config_toml(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let cfg = state.config_arc();
    // Always redact webhook URLs, Dead-Man's-Switch tokens, and URL userinfo on export (#119).
    let body = redact_config_for_preview(&cfg);
    (
        [
            (header::CONTENT_TYPE, "application/toml; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm.toml\"",
            ),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn export_restore_tests_json(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let st = Arc::clone(&state);
    let body = tokio::task::spawn_blocking(move || {
        let tests = {
            let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
            cat.list_restore_tests(1_000).unwrap_or_default()
        };
        serde_json::to_string_pretty(&tests).unwrap_or_else(|_| "[]".to_string())
    })
    .await
    .unwrap_or_else(|_| "[]".to_string());
    (
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"db2worm-restore-tests.json\"",
            ),
        ],
        body,
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct SupportBundleQuery {
    pub(super) days: Option<u16>,
    pub(super) include_doctor: Option<String>,
    pub(super) include_doctor_present: Option<String>,
}

pub(super) async fn export_support_bundle_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<SupportBundleQuery>,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let include_doctor = match query
        .include_doctor
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" => false,
        Some(_) => true,
        None => query.include_doctor_present.as_deref() != Some("1"),
    };
    let opts = crate::support::SupportBundleOptions {
        window_days: query
            .days
            .unwrap_or(crate::support::DEFAULT_SUPPORT_WINDOW_DAYS),
        include_doctor,
        ..Default::default()
    };
    let cfg = state.config_arc();
    let live_jobs = state.coordinator.list_jobs_snapshot(50);
    let mut bundle =
        crate::support::generate_support_bundle(&cfg, &state.config_path, Some(live_jobs), &opts)
            .await;
    let filename = crate::support::default_support_bundle_filename(bundle.generated_at_utc);
    let body = match bundle.to_bounded_pretty_json(crate::support::MAX_SUPPORT_BUNDLE_JSON_BYTES) {
        Ok(json) => json,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed serializing support bundle: {err}"),
            )
                .into_response();
        }
    };
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::success(
            OperationId::new(),
            "diagnostics.support_bundle_exported",
            format!(
                "Exported sanitized support bundle (window={}d, include_doctor={}, bytes={}, redacted_secrets={}, redacted_ips={})",
                bundle.window_days,
                include_doctor,
                body.len(),
                bundle.redaction_summary.secrets_redacted,
                bundle.redaction_summary.ips_redacted
                    + bundle.redaction_summary.tailscale_ips_redacted
            ),
        ));
    }
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
    }
    resp
}

pub(super) async fn export_recovery_sheet_md_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> Response {
    export_recovery_sheet_inner(state, headers, params, RecoverySheetFormat::Markdown).await
}

pub(super) async fn export_recovery_sheet_html_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> Response {
    export_recovery_sheet_inner(state, headers, params, RecoverySheetFormat::Html).await
}

async fn export_recovery_sheet_inner(
    state: Arc<AppState>,
    headers: HeaderMap,
    params: UiParams,
    format: RecoverySheetFormat,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_arc();
    let (locale, _) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let now = Utc::now();
    let st = Arc::clone(&state);
    let rendered_res = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let doc = generate_recovery_sheet(&cfg, &st.config_path, Some(&cat), now, locale);
        if let Some(err) = doc.catalog_error {
            return Err(format!(
                "Refusing to export incomplete recovery sheet: {err}"
            ));
        }
        let body = match format {
            RecoverySheetFormat::Markdown => render_recovery_sheet_markdown(&doc, locale),
            RecoverySheetFormat::Html => render_recovery_sheet_html(&doc, locale),
        };
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "diagnostics.recovery_sheet_exported",
            format!(
                "Exported offline disaster recovery sheet (format={}, lang={}, databases={}, bytes={})",
                format.as_str(),
                locale.code(),
                doc.databases.len(),
                body.len()
            ),
        ));
        Ok(body)
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);

    let body = match rendered_res {
        Ok(text) => text,
        Err(err) => {
            tracing::error!(
                operation_id = %op_id,
                error = %err,
                "Offline disaster recovery sheet export failed"
            );
            let actionable = ActionableError::new(
                op_id,
                "E_RECOVERY_SHEET",
                format!("Failed generating offline disaster recovery sheet: {err}"),
                "Retry the export, inspect daemon logs with this operation_id, or run `db2wormd recovery-sheet --config <path>` via CLI.",
            );
            return (StatusCode::INTERNAL_SERVER_ERROR, actionable.to_string()).into_response();
        }
    };
    let filename = default_recovery_sheet_filename(now, format);
    let content_type = match format {
        RecoverySheetFormat::Markdown => "text/markdown; charset=utf-8",
        RecoverySheetFormat::Html => "text/html; charset=utf-8",
    };
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
    }
    resp
}

pub(super) async fn metrics_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = verify_admin_token(&state, &headers) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_arc();
    let live = state.coordinator.list_jobs_snapshot(1);
    let now = Utc::now();
    let st = Arc::clone(&state);
    let rendered = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut report = {
            let cat = st.catalog.lock().unwrap_or_else(|p| p.into_inner());
            collect_daemon_status_from_store(&cfg, Some(&cat), now, Locale::En, |k| {
                std::env::var(k).ok()
            })
            .map_err(|e| e.to_string())?
        };
        let standby = if report.standby_state_error.is_some() {
            None
        } else {
            match StandbyStateStore::load_checked(&cfg.data_dir) {
                Ok(store) => Some(store),
                Err(err) => {
                    report.standby_state_error = Some(err.to_string());
                    None
                }
            }
        };
        Ok(render_prometheus_metrics(
            &report,
            standby.as_ref(),
            live.running_count,
            live.queued_count,
            now,
        ))
    })
    .await
    .map_err(|e| e.to_string())
    .and_then(|r| r);

    match rendered {
        Ok(body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body,
        )
            .into_response(),
        Err(err) => {
            tracing::error!(
                operation_id = %op_id,
                error = %err,
                "Prometheus /metrics collection failed"
            );
            let actionable = ActionableError::new(
                op_id,
                "E_METRICS",
                format!("Failed rendering Prometheus metrics: {err}"),
                "Inspect daemon logs with this operation_id and run `db2wormd doctor` to verify catalog and config health.",
            );
            (StatusCode::INTERNAL_SERVER_ERROR, actionable.to_string()).into_response()
        }
    }
}
