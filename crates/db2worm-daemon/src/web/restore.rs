use super::restore_points::{
    RestoreProblemView, explain_plan_error, restorable_range, restore_chains,
};
use super::*;

pub(super) async fn restore_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let st = Arc::clone(&state);
    tokio::task::spawn_blocking(move || render_restore_page(&st, &cfg, &params, locale, theme))
        .await
        .unwrap_or_else(|e| Html(format!("Restore render error: {e}")))
}

pub(super) fn render_restore_page(
    state: &AppState,
    cfg: &DaemonConfig,
    params: &UiParams,
    locale: Locale,
    theme: Theme,
) -> Html<String> {
    let chrome = UiChrome::build(cfg, locale, theme);
    let clock = cfg.display_clock(locale);

    // Gather all real databases from cached catalog summaries + configured targets.
    let summaries = state
        .catalog
        .lock()
        .map(|c| state.cached_database_summaries(&c, None))
        .unwrap_or_default();

    // Servers can have databases of the same name, and their backups must never mix.
    let mut db_map: std::collections::BTreeMap<(String, String, String), RestoreDbOption> =
        std::collections::BTreeMap::new();
    for s in summaries {
        let eng = format!("{:?}", s.engine);
        let source_id = s.source_id.unwrap_or_default().trim().to_string();
        db_map.insert(
            (
                eng.clone(),
                db2worm_core::db_name_key(s.engine, &s.database_name),
                db2worm_core::source_id_key(s.engine, &source_id),
            ),
            RestoreDbOption {
                label: s.database_name.clone(),
                name: s.database_name,
                engine: eng,
                source_id,
                latest_full: s.latest_full_utc,
                backup_count: s.backup_count,
                recoverable_until: fmt_opt_time(&clock, s.recoverable_until_utc),
                selected: false,
            },
        );
    }
    for d in &cfg.databases {
        let eng = format!("{:?}", d.engine);
        let id_key = db2worm_core::db_name_key(d.engine, &d.name);
        if db_map.keys().any(|(e, n, _)| *e == eng && *n == id_key) {
            continue;
        }
        db_map.insert(
            (eng.clone(), id_key, String::new()),
            RestoreDbOption {
                name: d.name.clone(),
                label: d.name.clone(),
                engine: eng,
                source_id: String::new(),
                latest_full: None,
                backup_count: 0,
                recoverable_until: "—".to_string(),
                selected: false,
            },
        );
    }
    let mut servers: HashMap<(String, String), usize> = HashMap::new();
    for (eng, name, source) in db_map.keys() {
        if !source.is_empty() {
            *servers.entry((eng.clone(), name.clone())).or_default() += 1;
        }
    }
    // Old backups have no source. They stay with every server of that name.
    db_map.retain(|(eng, name, source), opt| {
        let known = servers
            .get(&(eng.clone(), name.clone()))
            .copied()
            .unwrap_or(0);
        if known > 1 {
            opt.label = format!("{} ({})", opt.name, opt.source_id);
        }
        !source.is_empty() || known == 0
    });

    let mut selected_db = params.db.clone().unwrap_or_default().trim().to_string();
    let requested_engine = params
        .engine
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // Auto-select the first database with real backups when visiting /restore without ?db=...
    let mut selected_engine = requested_engine.map(str::to_string);
    if selected_db.is_empty() {
        if let Some(first_with_backups) = db_map.values().find(|d| d.backup_count > 0) {
            selected_db = first_with_backups.name.clone();
            if selected_engine.is_none() {
                selected_engine = Some(first_with_backups.engine.clone());
            }
        } else if let Some(first_any) = db_map.values().next() {
            selected_db = first_any.name.clone();
            if selected_engine.is_none() {
                selected_engine = Some(first_any.engine.clone());
            }
        }
    }
    let opt_matches_db = |engine_str: &str, opt_name: &str, target_name: &str| {
        if engine_str.eq_ignore_ascii_case("PostgreSql") {
            db2worm_core::db_names_match(DatabaseEngine::PostgreSql, opt_name, target_name)
        } else {
            db2worm_core::db_names_match(DatabaseEngine::MsSql, opt_name, target_name)
        }
    };
    if selected_engine.is_none() {
        // When `?db=` omits engine, prefer a colliding entry that actually has backups over an empty one.
        selected_engine = db_map
            .values()
            .find(|d| opt_matches_db(&d.engine, &d.name, &selected_db) && d.backup_count > 0)
            .or_else(|| {
                db_map
                    .values()
                    .find(|d| opt_matches_db(&d.engine, &d.name, &selected_db))
            })
            .map(|d| d.engine.clone());
    }
    let mut available_databases: Vec<RestoreDbOption> = db_map.into_values().collect();
    let requested_source = params.source.as_deref().unwrap_or_default().trim();
    let chosen = available_databases
        .iter()
        .enumerate()
        .filter(|(_, opt)| {
            opt_matches_db(&opt.engine, &opt.name, &selected_db)
                && selected_engine
                    .as_deref()
                    .is_none_or(|e| e.eq_ignore_ascii_case(&opt.engine))
        })
        // Without a known server, the one with the newest backup.
        .max_by_key(|(_, opt)| {
            (
                !requested_source.is_empty() && opt.source_id == requested_source,
                opt.latest_full,
            )
        })
        .map(|(index, _)| index);
    let mut selected_source = String::new();
    if let Some(opt) = chosen.and_then(|index| available_databases.get_mut(index)) {
        opt.selected = true;
        selected_source.clone_from(&opt.source_id);
    }

    let stop_at = params.stop_at.clone().unwrap_or_default();
    let typed_stop = clock.parse(&stop_at).ok();

    let mut plan_problem: Option<RestoreProblemView> = None;
    let mut plan_steps = Vec::new();
    let mut covered_until = String::new();
    let mut sql_preview = String::new();
    let mut restore_chain_views = (Vec::new(), Vec::new());
    let mut earliest_utc = String::new();
    let mut latest_utc = String::new();
    let mut is_postgres = false;
    let mut has_pg_pitr = false;
    let mut has_backups = false;
    let mut has_logs = false;
    let mut is_older_state = false;
    let mut chain_generations = Vec::new();

    if !selected_db.is_empty() {
        let mut rows = state
            .catalog
            .lock()
            .map(|c| {
                c.list_all_active_for_database(&selected_db)
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        if let Some(ref eng) = selected_engine {
            rows.retain(|r| format!("{:?}", r.manifest.engine).eq_ignore_ascii_case(eng));
        }
        rows.retain(|r| {
            let source = r.manifest.source_id.as_deref().unwrap_or_default().trim();
            let key = |source| db2worm_core::source_id_key(r.manifest.engine, source);
            source.is_empty() || key(source) == key(&selected_source)
        });
        has_backups = !rows.is_empty();
        is_postgres = rows
            .first()
            .is_some_and(|r| r.manifest.engine == DatabaseEngine::PostgreSql);

        // Sort in-place (avoiding 2x extra Vec<CatalogBackupRow> + Vec<BackupManifest> clones in RAM).
        rows.sort_by_key(|r| r.manifest.created_at_utc);
        if let Some((first, last)) = restorable_range(&rows) {
            earliest_utc = clock.minute(first);
            latest_utc = clock.minute(last);
        }
        let now_utc = Utc::now();
        let generations = build_database_chain_overview(&rows, cfg.storage.worm_lock_days, now_utc);
        has_logs = generations.iter().any(|g| g.log_count > 0);
        chain_generations = generations
            .iter()
            .take(24)
            .cloned()
            .map(|mut g| {
                g.worm_level = cfg.storage.shown_worm_level(g.worm_level);
                let (worm_lock_badge_class, worm_lock_label) = match g.worm_level {
                    WormProtectionLevel::Standard => (
                        "badge-info",
                        if locale == Locale::De {
                            "Änderbar (Standard)".to_string()
                        } else {
                            "Mutable (Standard)".to_string()
                        },
                    ),
                    WormProtectionLevel::SnapshotProtected => (
                        "badge-info",
                        if locale == Locale::De {
                            "Snapshot-Schutz (kein WORM-Lock)".to_string()
                        } else {
                            "Snapshot-protected (no file WORM)".to_string()
                        },
                    ),
                    WormProtectionLevel::Configured | WormProtectionLevel::Verified
                        if g.is_worm_locked =>
                    {
                        (
                            "badge-ok",
                            if g.worm_lock_is_estimated {
                                if locale == Locale::De {
                                    format!(
                                        "🔒 Ca. ~{}d (Richtlinie)",
                                        g.worm_locked_remaining_days
                                    )
                                } else {
                                    format!("🔒 Est. ~{}d (policy)", g.worm_locked_remaining_days)
                                }
                            } else if locale == Locale::De {
                                format!("🔒 Gesperrt ({}d)", g.worm_locked_remaining_days)
                            } else {
                                format!("🔒 Locked ({}d)", g.worm_locked_remaining_days)
                            },
                        )
                    }
                    WormProtectionLevel::Configured | WormProtectionLevel::Verified
                        if g.is_partially_worm_locked =>
                    {
                        (
                            "badge-warn",
                            if g.worm_lock_is_estimated {
                                if locale == Locale::De {
                                    "⚠ Ca. teilweise (Teil abgelaufen)".to_string()
                                } else {
                                    "⚠ Est. partial (member expired)".to_string()
                                }
                            } else if locale == Locale::De {
                                "⚠ Teilweise (Teil abgelaufen)".to_string()
                            } else {
                                "⚠ Partial (member expired)".to_string()
                            },
                        )
                    }
                    WormProtectionLevel::Configured | WormProtectionLevel::Verified => (
                        "badge-info",
                        if g.worm_lock_is_estimated {
                            if locale == Locale::De {
                                "Ca. abgelaufen (Richtlinie)".to_string()
                            } else {
                                "Est. expired (policy)".to_string()
                            }
                        } else if locale == Locale::De {
                            "Entsperrt (abgelaufen)".to_string()
                        } else {
                            "Unlocked (expired)".to_string()
                        },
                    ),
                };
                let (status_badge_class, status_label) = if g.has_lsn_gap {
                    let lbl = if locale == Locale::De {
                        "⚠ LSN-Lücke".to_string()
                    } else {
                        "⚠ LSN Gap".to_string()
                    };
                    ("badge-warn", lbl)
                } else {
                    let lbl = if locale == Locale::De {
                        "✓ Intakt".to_string()
                    } else {
                        "✓ Intact".to_string()
                    };
                    ("badge-ok", lbl)
                };
                let (full_started, full_finished) = rows
                    .iter()
                    .find(|r| r.manifest.backup_id.to_string() == g.full_backup_id)
                    .map_or((None, g.full_created_utc), |r| backup_times(&r.manifest));
                ChainGenerationView {
                    full_started: fmt_opt_time(&clock, full_started),
                    full_finished: TimeCell::new(&clock, Some(full_finished), now_utc, locale),
                    source_id: g.source_id.unwrap_or_default(),
                    is_copy_only: g.is_copy_only,
                    diff_count: g.diff_count,
                    log_count: g.log_count,
                    covered_until: TimeCell::new(
                        &clock,
                        Some(g.covered_until_utc),
                        now_utc,
                        locale,
                    ),
                    size_label: format_bytes_human(g.total_archive_bytes),
                    storage_share_pct: g.storage_share_pct,
                    worm_lock_expires_utc: if matches!(
                        g.worm_level,
                        WormProtectionLevel::Configured | WormProtectionLevel::Verified
                    ) {
                        let date_str = clock.day(g.worm_lock_expires_utc);
                        if g.worm_lock_is_estimated {
                            format!("~{date_str}")
                        } else {
                            date_str
                        }
                    } else {
                        "—".to_string()
                    },
                    worm_lock_badge_class,
                    worm_lock_label,
                    status_badge_class,
                    status_label,
                    codec_summary: g.codec_summary,
                }
            })
            .collect();

        let parsed_stop: Result<Option<DateTime<Utc>>, String> = if stop_at.trim().is_empty() {
            Ok(None)
        } else {
            clock
                .parse(&stop_at)
                .map(Some)
                .map_err(|e| clock.explain(stop_at.trim(), e))
        };

        let manifests: Vec<_> = rows.into_iter().map(|r| r.manifest).collect();
        let started = |m: Option<&db2worm_core::BackupManifest>| {
            m.and_then(|m| backup_times(m).0).map_or_else(
                || "—".to_string(),
                |at| clock.format(at, "%Y-%m-%d %H:%M:%S"),
            )
        };
        let finished = |at: DateTime<Utc>| TimeCell {
            at: clock.format(at, "%Y-%m-%d %H:%M:%S"),
            age: age_label(at, now_utc, locale),
        };
        has_pg_pitr = is_postgres && has_postgres_pitr_manifests(&manifests);
        match parsed_stop {
            Err(err) => {
                plan_problem = Some(RestoreProblemView {
                    title: err,
                    help: String::new(),
                    instead: None,
                    details: String::new(),
                });
            }
            Ok(target_utc) => {
                let explain = |err: &db2worm_restore::RestoreError| {
                    explain_plan_error(err, &manifests, is_postgres, target_utc, &clock, locale)
                };
                if is_postgres {
                    match select_postgres_restore_strategy(&manifests, target_utc) {
                        Ok(PgRestoreStrategy::PhysicalPitr(plan)) => {
                            covered_until = clock.second(plan.covered_until_utc);
                            let base_matched = manifests
                                .iter()
                                .find(|m| m.archive_file_name == plan.base_backup.path);
                            plan_steps.push(PlanStepView {
                                kind: "FULL (pg_basebackup)".to_string(),
                                started: started(base_matched),
                                finished: finished(plan.base_backup.finished_at_utc),
                                archive: plan.base_backup.path.clone(),
                                codec_badge: format_manifest_codec_badge(base_matched),
                            });
                            let mut uses_lzlab = base_matched.is_some_and(|m| {
                                m.archive_codec == Some(db2worm_core::ArchiveCodec::LzLabV1)
                                    || m.recovery_sidecar.is_some()
                            });
                            for seg in &plan.wal_segments {
                                let matched =
                                    manifests.iter().find(|m| m.archive_file_name == seg.path);
                                if matched.is_some_and(|m| {
                                    m.archive_codec == Some(db2worm_core::ArchiveCodec::LzLabV1)
                                        || m.recovery_sidecar.is_some()
                                }) {
                                    uses_lzlab = true;
                                }
                                let seg_ts = seg.last_commit_utc.unwrap_or(seg.archived_at_utc);
                                plan_steps.push(PlanStepView {
                                    kind: "WAL".to_string(),
                                    started: started(matched),
                                    finished: finished(seg_ts),
                                    archive: seg.path.clone(),
                                    codec_badge: format_manifest_codec_badge(matched),
                                });
                            }
                            for (_, hm) in select_pg_timeline_history_manifests(
                                &manifests,
                                plan.base_backup.system_identifier,
                            ) {
                                if hm.archive_codec == Some(db2worm_core::ArchiveCodec::LzLabV1)
                                    || hm.recovery_sidecar.is_some()
                                {
                                    uses_lzlab = true;
                                }
                                plan_steps.push(PlanStepView {
                                    kind: "HISTORY".to_string(),
                                    started: started(Some(hm)),
                                    finished: finished(hm.created_at_utc),
                                    archive: hm.archive_file_name.clone(),
                                    codec_badge: format_manifest_codec_badge(Some(hm)),
                                });
                            }
                            let db_for_cli = base_matched
                                .map(|m| m.database_name.as_str())
                                .unwrap_or(&selected_db);
                            let test_db = format!("{db_for_cli}_RestoreTest");
                            let prep_cmd = build_restore_prepare_cli_command(
                                cfg,
                                &cfg.storage.subdir,
                                db_for_cli,
                                true,
                                base_matched.and_then(|m| m.source_id.as_deref()),
                                &test_db,
                                false,
                                plan.target_utc,
                                "./restore-kit",
                                uses_lzlab,
                            );
                            sql_preview = render_pg_pitr_prepare_runbook(
                                db_for_cli,
                                &prep_cmd,
                                plan.base_backup.timeline_id,
                                plan.wal_segments.len(),
                                plan.covered_until_utc,
                                plan.target_utc,
                                "./restore-kit",
                                cfg!(windows),
                            );
                        }
                        Ok(PgRestoreStrategy::LogicalDump(manifest)) => {
                            covered_until = clock.second(manifest.created_at_utc);
                            is_older_state =
                                target_utc.is_some_and(|t| t > manifest.created_at_utc);
                            plan_steps.push(PlanStepView {
                                kind: manifest.backup_kind.as_str().to_string(),
                                started: started(Some(manifest)),
                                finished: finished(manifest.created_at_utc),
                                archive: manifest.archive_file_name.clone(),
                                codec_badge: format_manifest_codec_badge(Some(manifest)),
                            });
                            let test_db = format!("{}_RestoreTest", manifest.database_name);
                            let safe_db = sanitize_identifier(&manifest.database_name);
                            let dump_rel = format!(
                                "./restore-kit/pg_{}/{}",
                                manifest.backup_id, manifest.original_file_name
                            );
                            let globals = format!(
                                "./restore-kit/pg_{}/{safe_db}_globals.sql",
                                manifest.backup_id
                            );
                            let has_globals = matches!(
                                manifest.pg_globals_status,
                                Some(
                                    PgGlobalsStatus::Included
                                        | PgGlobalsStatus::IncludedNoRolePasswords
                                )
                            );
                            let uses_lzlab = manifest.archive_codec
                                == Some(db2worm_core::ArchiveCodec::LzLabV1)
                                || manifest.recovery_sidecar.is_some();
                            let prep_cmd = build_restore_prepare_cli_command(
                                cfg,
                                &cfg.storage.subdir,
                                &manifest.database_name,
                                true,
                                manifest.source_id.as_deref(),
                                &test_db,
                                false,
                                target_utc,
                                "./restore-kit",
                                uses_lzlab,
                            );
                            let rendered = generate_postgres_restore_script(
                                &test_db,
                                false,
                                &dump_rel,
                                has_globals.then_some(globals.as_str()),
                            )
                            .unwrap_or_else(|e| format!("# error: {e}"));
                            let fallback_note =
                                postgres_logical_fallback_warning(&manifests, target_utc, manifest)
                                    .map(|w| format!("# WARNING: {w}\n\n"))
                                    .unwrap_or_default();
                            sql_preview = format!(
                                "{fallback_note}# Step 1: Extract & verify native dump from WORM storage:\n#   {prep_cmd}\n\n{rendered}"
                            );
                        }
                        Err(err) => plan_problem = Some(explain(&err)),
                    }
                } else {
                    // Use the single shared MS SQL chain planner & script renderer (native extracted paths,
                    // local-TZ STOPAT, WITH MOVE, and db2worm-restore prepare instructions — never `.7z` paths, #21)!
                    match build_mssql_plan_from_manifests(&manifests, target_utc) {
                        Ok(plan) => {
                            covered_until = clock.second(plan.covered_until_utc);
                            let test_db = format!("{}_RestoreTest", plan.database_name);
                            let mut native_steps = Vec::with_capacity(plan.steps.len());
                            let mut chain_uses_lzlab = false;
                            let mut chain_source_id: Option<&str> = None;
                            for (idx, step) in plan.steps.iter().enumerate() {
                                let matched = manifests
                                    .iter()
                                    .find(|m| m.archive_file_name == step.file_path);
                                if let Some(m) = matched {
                                    if m.archive_codec == Some(db2worm_core::ArchiveCodec::LzLabV1)
                                        || m.recovery_sidecar.is_some()
                                    {
                                        chain_uses_lzlab = true;
                                    }
                                    if chain_source_id.is_none() {
                                        chain_source_id = m.source_id.as_deref();
                                    }
                                }
                                plan_steps.push(PlanStepView {
                                    kind: step.backup_kind.as_str().to_string(),
                                    started: started(matched),
                                    finished: finished(step.backup_finish_utc),
                                    archive: step.file_path.clone(),
                                    codec_badge: format_manifest_codec_badge(matched),
                                });
                                let native_path = if let Some(m) = matched {
                                    format!(
                                        r"C:\DB2WORM-Restore\step_{idx:03}_{}\{}",
                                        m.backup_id, m.original_file_name
                                    )
                                } else {
                                    format!(r"C:\DB2WORM-Restore\step_{idx:03}\{}", step.file_path)
                                };
                                native_steps.push((step.backup_kind, native_path));
                            }
                            let first_full = plan.steps.first();
                            let per_step_logical_files: Vec<Vec<_>> =
                                plan.steps.iter().map(|s| s.logical_files.clone()).collect();
                            let use_checksum = plan
                                .steps
                                .iter()
                                .all(|s| s.has_backup_checksums.unwrap_or(true));
                            let offset_windows: Vec<_> = plan
                                .steps
                                .iter()
                                .map(|s| {
                                    (
                                        s.backup_start_utc,
                                        s.backup_finish_utc,
                                        s.server_utc_offset_minutes,
                                    )
                                })
                                .collect();
                            let (stopat_offset, dst_ambiguous) =
                                db2worm_core::select_stopat_offset_minutes(
                                    &offset_windows,
                                    target_utc,
                                    None,
                                );
                            let rendered = generate_mssql_restore_script_with_options(
                                &test_db,
                                &native_steps,
                                &MsSqlRestoreScriptOptions {
                                    allow_overwrite: false,
                                    stop_at_utc: target_utc,
                                    server_utc_offset_minutes: stopat_offset,
                                    logical_files: first_full
                                        .map(|s| s.logical_files.as_slice())
                                        .unwrap_or(&[]),
                                    per_step_logical_files: &per_step_logical_files,
                                    relocate_data_dir: None,
                                    use_checksum,
                                    ..Default::default()
                                },
                            )
                            .unwrap_or_else(|e| format!("-- error: {e}"));
                            let dst_warn = if dst_ambiguous {
                                "-- WARNING: target timestamp falls between backup steps spanning a DST transition; verify local STOPAT or re-run db2worm-restore with --server-tz-offset.\n"
                            } else {
                                ""
                            };
                            let prep_cmd = build_restore_prepare_cli_command(
                                cfg,
                                &cfg.storage.subdir,
                                &plan.database_name,
                                false,
                                chain_source_id,
                                &test_db,
                                false,
                                target_utc,
                                r"C:\DB2WORM-Restore",
                                chain_uses_lzlab,
                            );
                            sql_preview = format!(
                                "{dst_warn}-- Step 1: Extract & verify native files using:\n--   {prep_cmd}\n\n{rendered}"
                            );
                        }
                        Err(err) => plan_problem = Some(explain(&err)),
                    }
                }
            }
        }
        restore_chain_views = restore_chains(
            &generations,
            &manifests,
            typed_stop,
            plan_steps.first().map(|step| step.archive.as_str()),
            &clock,
            now_utc,
            locale,
        );
    }
    let (chains, older_chains) = restore_chain_views;
    let plan_contents = plan_contents(&plan_steps, locale);

    render_template(RestoreTemplate {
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
        nav_standby: chrome.nav_standby,
        nav_history: chrome.nav_history,
        nav_settings: chrome.nav_settings,
        css_version: chrome.css_version,
        current_path: "/restore".to_string(),
        page_title: if locale == Locale::De {
            "Wiederherstellung"
        } else {
            "Restore"
        }
        .to_string(),
        selected_db_url: percent_encode_query_value(&selected_db),
        selected_db,
        selected_engine: selected_engine.unwrap_or_default(),
        selected_source_url: percent_encode_query_value(&selected_source),
        selected_source,
        stop_at_input: typed_stop
            .map(|t| clock.picker_value(t))
            .unwrap_or_default(),
        stop_at_label: typed_stop.map_or_else(|| stop_at.clone(), |t| clock.second(t)),
        stop_at,
        is_older_state,
        covered_until,
        plan_problem,
        plan_contents,
        plan_steps,
        sql_preview,
        available_databases,
        chains,
        older_chains,
        has_logs,
        earliest_utc,
        latest_utc,
        is_postgres,
        has_pg_pitr,
        has_backups,
        worm_lock_days: cfg.storage.worm_lock_days,
        chain_generations,
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
    })
}

/// Names what a restore puts together, e.g. `Vollsicherung + 1 DIFF + 7 LOG`.
fn plan_contents(steps: &[PlanStepView], locale: Locale) -> String {
    let mut parts: Vec<(String, usize)> = Vec::new();
    for step in steps {
        let kind = if step.kind.starts_with("FULL") {
            say!(locale, "Vollsicherung", "full backup")
        } else {
            step.kind.clone()
        };
        match parts.iter_mut().find(|(known, _)| *known == kind) {
            Some((_, count)) => *count += 1,
            None => parts.push((kind, 1)),
        }
    }
    let parts: Vec<String> = parts
        .into_iter()
        .enumerate()
        // A restore starts with exactly one full backup.
        .map(|(index, (kind, count))| {
            if index == 0 {
                kind
            } else {
                format!("{count} {kind}")
            }
        })
        .collect();
    parts.join(" + ")
}

pub(super) async fn standby_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let (message, is_error) = state.take_flash(params.flash_id.as_deref());
    render_standby_page(state, cfg, locale, theme, message, is_error).await
}

/// What the setup on the second server asks for, as configured on this one. Contains no secrets.
fn second_server_facts(cfg: &DaemonConfig, locale: Locale) -> Vec<(&'static str, String)> {
    let is_de = locale == Locale::De;
    let pick = |de: &'static str, en: &'static str| if is_de { de } else { en };
    let storage = &cfg.storage;
    let mut facts = Vec::new();
    let sftp_server = (storage.kind() == StorageKind::Sftp).then(|| storage.sftp_address());
    let addresses = [
        (pick("NAS-Freigabe", "NAS share"), &storage.smb_unc),
        ("S3 Endpoint", &storage.s3_endpoint),
        ("S3 Bucket", &storage.s3_bucket),
        (pick("SFTP-Server", "SFTP server"), &sftp_server),
        (
            pick("SFTP-Serverschlüssel", "SFTP server key"),
            &storage.sftp_host_key,
        ),
    ];
    for (label, value) in addresses {
        if let Some(value) = value.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
            facts.push((label, value.to_string()));
        }
    }
    facts.push((
        pick("Ordner", "Folder"),
        if storage.subdir.trim().is_empty() {
            pick("(leer lassen)", "(leave blank)").to_string()
        } else {
            storage.subdir.clone()
        },
    ));
    let encrypted = if cfg.jobs.is_empty() {
        cfg.encrypt_archives
    } else {
        cfg.jobs.iter().any(|j| j.compression.encrypt)
    };
    facts.push((
        pick("Archiv-Passwort", "Archive password"),
        if encrypted {
            pick("nötig, dasselbe wie hier", "needed, the same as here")
        } else {
            pick(
                "nicht nötig, die Archive sind unverschlüsselt",
                "not needed, the archives are not encrypted",
            )
        }
        .to_string(),
    ));
    facts
}

/// Page of the mirrored databases on this server, with an optional result message.
pub(super) async fn render_standby_page(
    state: Arc<AppState>,
    cfg: DaemonConfig,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    tokio::task::spawn_blocking(move || {
        let chrome = UiChrome::build(&cfg, locale, theme);
        let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();
        render_template(StandbyTemplate {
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
            page_title: chrome.nav_standby.clone(),
            nav_standby: chrome.nav_standby,
            nav_history: chrome.nav_history,
            nav_settings: chrome.nav_settings,
            css_version: chrome.css_version,
            current_path: "/standby".to_string(),
            default_worm_subdir: cfg.storage.subdir.clone(),
            setup_facts: if cfg.server.role == ServerRole::Backup
                && cfg.restore_tasks.is_empty()
                && !cfg.has_no_databases()
            {
                second_server_facts(&cfg, locale)
            } else {
                Vec::new()
            },
            restore_tasks: build_restore_task_views(&cfg, locale),
            connections: build_connection_views_with_vault(&cfg, &vault_snap),
            jobs: cfg
                .jobs
                .iter()
                .map(|j| JobOptionView {
                    id: j.id.clone(),
                    name: j.name.clone(),
                })
                .collect(),
            csrf_token: state.csrf_token.clone(),
            auth_active: state.admin_token.is_some(),
            status_message,
            status_is_error,
        })
    })
    .await
    .unwrap_or_else(|e| Html(format!("Standby render error: {e}")))
}

pub(super) async fn restore_test_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let enabled_dbs = cfg.databases.iter().any(|d| d.enabled);
    let enabled_jobs: Vec<String> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled)
        .map(|j| j.id.clone())
        .collect();
    let mut op_ids = Vec::new();
    for job_id in &enabled_jobs {
        op_ids.push(
            state
                .coordinator
                .spawn_named_job(
                    Arc::clone(&state),
                    job_id.clone(),
                    ScheduledAction::RestoreTest,
                )
                .to_string(),
        );
    }
    if enabled_dbs || enabled_jobs.is_empty() {
        op_ids.push(
            state
                .coordinator
                .spawn_action(Arc::clone(&state), ScheduledAction::RestoreTest)
                .to_string(),
        );
    }
    let has_targets = enabled_dbs || !enabled_jobs.is_empty();
    let first_op = op_ids.first().cloned().unwrap_or_default();
    let msg = if has_targets {
        if op_ids.len() == 1 {
            say!(
                ui_locale,
                "Der Restore-Test läuft im Hintergrund. Den Fortschritt siehst du unter Backup-Jobs (op={first_op}).",
                "Restore test started in background (op={first_op}). Track live progress at /jobs/{first_op}."
            )
        } else {
            let (count, ops) = (op_ids.len(), op_ids.join(", "));
            say!(
                ui_locale,
                "{count} Restore-Tests laufen im Hintergrund. Den Fortschritt siehst du unter Backup-Jobs (ops={ops}).",
                "{count} restore tests started in background (ops={ops}). Track live progress at /jobs/{first_op}."
            )
        }
    } else {
        say!(
            ui_locale,
            "Es gibt nichts zu testen: Keine Datenbank und kein Backup-Job ist aktiv. Richte zuerst einen Backup-Job ein (op={first_op}).",
            "Restore test dispatched in background (op={first_op}, status: /jobs/{first_op}) — Warning: No enabled databases or backup jobs configured."
        )
    };
    let flash_id = state.push_flash(msg, !has_targets);
    build_prg_redirect("/settings", ui_locale, ui_theme, &flash_id, None)
}

/// Describes manifests that the catalog reconstruction could not import, or `None` when it
/// imported everything it found.
pub(super) fn describe_skipped_manifests(
    diagnostics: &[db2worm_restore::ManifestDiagnostic],
) -> Option<String> {
    const SHOWN: usize = 5;
    if diagnostics.is_empty() {
        return None;
    }
    let shown: Vec<String> = diagnostics
        .iter()
        .take(SHOWN)
        .map(|d| format!("{} ({})", d.rel_path, d.reason))
        .collect();
    let more = diagnostics.len().saturating_sub(SHOWN);
    let tail = if more > 0 {
        format!("; and {more} more")
    } else {
        String::new()
    };
    let next_step = if diagnostics.iter().any(|d| d.is_storage_error) {
        "Part of the storage could not be read: check the connection and permissions, then run the reconstruction again."
    } else {
        "Check these files on the storage; the backups they describe are missing from the catalog."
    };
    Some(format!(
        "{} item(s) were not imported: {}{tail}. {next_step}",
        diagnostics.len(),
        shown.join("; ")
    ))
}

/// Rebuilds the catalog from the manifests on the storage target in the background.
pub(crate) fn spawn_catalog_reconstruction(state: &Arc<AppState>) -> OperationId {
    // Run catalog reconstruction on the daemon-owned JobCoordinator so browser disconnects never
    // abort NAS scans and errors are redacted before logging (#119, #126).
    state.coordinator.spawn_serialized_task(
        Arc::clone(state),
        ScheduledAction::RestoreTest,
        "catalog:reconstruct".to_string(),
        move |bg_state, bg_op_id| async move {
            let bg_cfg = bg_state.config_snapshot();
            let smb_pw = resolve_secret(&bg_cfg.data_dir, "DB2WORM_SMB_PASSWORD");
            let result: Result<(usize, Option<String>), String> = async {
                check_network_gate(&bg_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let backend = open_configured_storage(&bg_cfg, smb_pw.as_ref())
                    .await
                    .map_err(|e| e.to_string())?;
                let diag_res = reconstruct_all_timelines_with_diagnostics(
                    backend.as_ref(),
                    &bg_cfg.storage.subdir,
                )
                .await
                .map_err(|e| e.to_string());
                let _ = backend.close().await;
                let diag = diag_res?;
                let root = normalize_rel_path(&bg_cfg.storage.subdir).map_err(|e| e.to_string())?;
                let target_id = bg_cfg.storage.target_id.clone();
                let st_bg = Arc::clone(&bg_state);
                let incomplete = describe_skipped_manifests(&diag.diagnostics);
                let incomplete_audit = incomplete.clone();
                let imported = tokio::task::spawn_blocking(move || -> Result<usize, String> {
                    let mut items = Vec::new();
                    for tl in &diag.timelines {
                        let fallback_db_dir =
                            join_rel(&root, &sanitize_identifier(&tl.database_name));
                        for m in &tl.manifests {
                            let rel = if let Some(dir) = tl.manifest_dirs.get(&m.backup_id) {
                                join_rel(dir, &m.archive_file_name)
                            } else {
                                let tier_dir = join_rel(&fallback_db_dir, m.backup_kind.as_str());
                                join_rel(&tier_dir, &m.archive_file_name)
                            };
                            items.push((rel, m));
                        }
                    }
                    let batch: Vec<(&str, &str, &db2worm_core::BackupManifest)> = items
                        .iter()
                        .map(|(rel, m)| (target_id.as_str(), rel.as_str(), *m))
                        .collect();
                    let cat = st_bg.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let count = cat
                        .record_backups_batch(&batch)
                        .map_err(|e| e.to_string())?;
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        bg_op_id,
                        "catalog.reconstruct",
                        format!("Reconstructed {count} backup manifest(s) from NAS"),
                    ));
                    if let Some(detail) = incomplete_audit {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            bg_op_id,
                            "catalog.reconstruct",
                            "E_CATALOG_RECONSTRUCT_INCOMPLETE",
                            detail,
                        ));
                    }
                    Ok(count)
                })
                .await
                .map_err(|e| e.to_string())??;
                Ok((imported, incomplete))
            }
            .await;

            match result {
                Ok((count, incomplete)) => ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::RestoreTest,
                    succeeded_dbs: vec![format!("reconstructed:{count}")],
                    alert_decision: if incomplete.is_some() {
                        "catalog_reconstruct_incomplete".to_string()
                    } else {
                        "catalog_reconstructed".to_string()
                    },
                    failed_dbs: incomplete
                        .map(|detail| ("catalog".to_string(), detail))
                        .into_iter()
                        .collect(),
                    preflight_warnings: Vec::new(),
                    dead_man_pinged: false,
                },
                Err(raw_err) => {
                    let safe_err = redact_secret(&raw_err, smb_pw.as_ref());
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            bg_op_id,
                            "catalog.reconstruct",
                            "E_CATALOG_RECONSTRUCT",
                            safe_err.clone(),
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::RestoreTest,
                        succeeded_dbs: Vec::new(),
                        failed_dbs: vec![("catalog".to_string(), safe_err)],
                        preflight_warnings: Vec::new(),
                        alert_decision: "catalog_reconstruct_failed".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    )
}

pub(super) async fn reconstruct_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));

    let recon_op_id = spawn_catalog_reconstruction(&state);
    let msg = match ui_locale {
        Locale::De => format!(
            "Katalog-Rekonstruktion vom NAS im Hintergrund gestartet (op={recon_op_id}). Status unter /jobs/{recon_op_id} oder Verlauf."
        ),
        Locale::En => format!(
            "Catalog reconstruction from NAS started in background (op={recon_op_id}). Track progress at /jobs/{recon_op_id} or History."
        ),
    };
    let flash_id = state.push_flash(msg, false);
    build_prg_redirect("/settings", ui_locale, ui_theme, &flash_id, None)
}

pub(super) fn build_restore_task_views(cfg: &DaemonConfig, locale: Locale) -> Vec<RestoreTaskView> {
    let clock = cfg.display_clock(locale);
    let sb_state = StandbyStateStore::load(&cfg.data_dir);
    cfg.restore_tasks
        .iter()
        .map(|t| {
            let conn = cfg
                .connections
                .iter()
                .find(|c| c.id.eq_ignore_ascii_case(&t.target_connection_id));
            let conn_name = conn
                .map(|c| c.name.clone())
                .unwrap_or_else(|| t.target_connection_id.clone());
            let mode = match t.restore_mode {
                RestoreMirrorMode::Recovery => "recovery",
                RestoreMirrorMode::NoRecovery => "no_recovery",
                RestoreMirrorMode::Standby => "standby",
            }
            .to_string();
            let checkdb_hour_label = if !t.verify_checkdb {
                match locale {
                    Locale::De => "Aus".to_string(),
                    Locale::En => "Off".to_string(),
                }
            } else if let Some(h) = t.checkdb_hour_utc {
                format!("{h:02}:00 {}", schedule_clock_label(cfg, locale))
            } else {
                match locale {
                    Locale::De => "Nach jedem FULL".to_string(),
                    Locale::En => "After every FULL".to_string(),
                }
            };
            let entries = sb_state.entries_for_task(&t.id);
            let last_sync_label =
                fmt_opt_time(&clock, entries.iter().filter_map(|e| e.last_sync_utc).max());
            let covered_until_label = fmt_opt_time(
                &clock,
                entries.iter().filter_map(|e| e.covered_until_utc).min(),
            );
            let total_entries = entries.len();
            let passed_count = entries
                .iter()
                .filter(|e| e.last_checkdb_passed == Some(true))
                .count();
            let any_checkdb_failed = entries.iter().any(|e| e.last_checkdb_passed == Some(false));
            let all_checkdb_passed = total_entries > 0 && passed_count == total_entries;
            let last_checkdb_time = if any_checkdb_failed {
                entries
                    .iter()
                    .filter(|e| e.last_checkdb_passed == Some(false))
                    .filter_map(|e| e.last_checkdb_utc)
                    .max()
            } else {
                entries.iter().filter_map(|e| e.last_checkdb_utc).min()
            };
            let only_incomplete = entries
                .iter()
                .all(|e| e.last_checkdb_passed != Some(false) || e.check_incomplete());
            let (last_checkdb_badge_class, last_checkdb_label) = if any_checkdb_failed
                && only_incomplete
            {
                let when = fmt_opt_time(&clock, last_checkdb_time);
                (
                    "badge-warn".to_string(),
                    say!(
                        locale,
                        "CHECKDB nicht beendet ({when})",
                        "CHECKDB did not finish ({when})"
                    ),
                )
            } else if any_checkdb_failed {
                (
                    "badge-err".to_string(),
                    match locale {
                        Locale::De => {
                            format!(
                                "CHECKDB FEHLER ({})",
                                fmt_opt_time(&clock, last_checkdb_time)
                            )
                        }
                        Locale::En => {
                            format!(
                                "CHECKDB FAILED ({})",
                                fmt_opt_time(&clock, last_checkdb_time)
                            )
                        }
                    },
                )
            } else if all_checkdb_passed {
                (
                    "badge-ok".to_string(),
                    format!("CHECKDB OK ({})", fmt_opt_time(&clock, last_checkdb_time)),
                )
            } else if passed_count > 0 {
                (
                    "badge-warn".to_string(),
                    match locale {
                        Locale::De => format!("CHECKDB TEILWEISE ({passed_count}/{total_entries})"),
                        Locale::En => format!("CHECKDB PARTIAL ({passed_count}/{total_entries})"),
                    },
                )
            } else {
                (
                    "badge-info".to_string(),
                    match locale {
                        Locale::De => "Noch nicht geprüft".to_string(),
                        Locale::En => "Not verified yet".to_string(),
                    },
                )
            };
            let last_error = entries
                .iter()
                .filter_map(|e| {
                    e.last_error
                        .as_deref()
                        .map(|err| format!("[{}] {err}", e.target_database))
                })
                .take(3)
                .collect::<Vec<_>>()
                .join(" | ");

            RestoreTaskView {
                id: t.id.clone(),
                name: t.name.clone(),
                enabled: t.enabled,
                source_job_id: t.source_job_id.clone().unwrap_or_default(),
                source_database: t.source_database.clone(),
                source_worm_subdir: t.source_worm_subdir.clone(),
                target_connection_id: t.target_connection_id.clone(),
                target_connection_name: conn_name,
                target_database_name: t.target_database_name.clone().unwrap_or_default(),
                restore_mode: mode,
                relocate_data_dir: t
                    .relocate_data_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                overwrite_existing: t.overwrite_existing,
                run_after_backup: t.run_after_backup,
                poll_interval_minutes: t.poll_interval_minutes,
                verify_checkdb: t.verify_checkdb,
                pause_on_corruption: t.pause_on_corruption,
                checkdb_hour_input: t
                    .checkdb_hour_utc
                    .map(|h| h.to_string())
                    .unwrap_or_default(),
                checkdb_hour_label,
                last_sync_label,
                covered_until_label,
                last_checkdb_badge_class,
                last_checkdb_label,
                last_error,
                promoted_databases: entries
                    .iter()
                    .filter(|e| e.promoted_at_utc.is_some())
                    .map(|e| e.target_database.clone())
                    .collect::<std::collections::BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                can_take_over: conn.is_some(),
            }
        })
        .collect()
}

/// Mode for a form without `restore_mode`: the saved one, else a mirror that follows single LOGs.
/// `Recovery` on MS SQL restores the complete chain for every LOG, so nobody should get it by accident.
fn default_restore_mode(
    cfg: &DaemonConfig,
    task_id: &str,
    connection_id: &str,
) -> RestoreMirrorMode {
    if let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(task_id))
    {
        return task.restore_mode;
    }
    let is_postgres = cfg.connections.iter().any(|c| {
        c.id.eq_ignore_ascii_case(connection_id) && c.engine == DatabaseEngine::PostgreSql
    });
    if is_postgres {
        RestoreMirrorMode::Recovery
    } else {
        RestoreMirrorMode::Standby
    }
}

pub(super) async fn save_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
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
    let name = get_s("name").unwrap_or_else(|| "Standby Mirror Task".to_string());
    let explicit_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = explicit_id.is_none();
    let id = explicit_id.unwrap_or_else(|| slugify_id(&name));
    if is_creating
        && current
            .restore_tasks
            .iter()
            .any(|t| t.id.eq_ignore_ascii_case(&id))
    {
        return render_standby_page(
            Arc::clone(&state),
            current,
            ui_locale,
            ui_theme,
            say!(ui_locale, "Nicht gespeichert: '{id}' gibt es schon. Bearbeite den vorhandenen Eintrag oder wähle einen anderen Namen (op={op_id}).", "Rejected restore task: a task with id '{id}' already exists. Edit it or choose a distinct name (op={op_id})."
            ),
            true,
        )
        .await
        .into_response();
    }
    let checkdb_hour_utc = match get_s("checkdb_hour_utc") {
        None => None,
        Some(raw) => match raw.parse::<u32>() {
            Ok(h) => Some(h),
            Err(_) => {
                return render_standby_page(
                    Arc::clone(&state),
                    current,
                    ui_locale,
                    ui_theme,
                    say!(ui_locale, "Nicht gespeichert: Die Stunde der nächtlichen Prüfung muss zwischen 0 und 23 liegen oder leer sein (op={op_id}).", "Rejected restore task: checkdb_hour_utc must be an integer 0..23 or blank (op={op_id})."
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let poll_interval_minutes = match get_s("poll_interval_minutes") {
        None => 0,
        Some(raw) => match raw.parse::<u32>() {
            Ok(m) => m,
            Err(_) => {
                return render_standby_page(
                    Arc::clone(&state),
                    current,
                    ui_locale,
                    ui_theme,
                    say!(ui_locale, "Nicht gespeichert: Das Abgleich-Intervall muss eine ganze Zahl ab 0 sein (op={op_id}).", "Rejected restore task: poll_interval_minutes must be a non-negative integer (op={op_id})."
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let target_connection_id = get_s("target_connection_id").unwrap_or_default();
    let task = RestoreMirrorTaskConfig {
        id: id.clone(),
        name: name.clone(),
        enabled: get_b("enabled"),
        source_job_id: get_s("source_job_id"),
        source_database: get_s("source_database").unwrap_or_else(|| "*".to_string()),
        source_worm_subdir: extract_urlencoded_field(&body, "source_worm_subdir")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| current.storage.subdir.clone()),
        target_database_name: get_s("target_database_name"),
        restore_mode: RestoreMirrorMode::parse_or_default(
            get_s("restore_mode").as_deref(),
            default_restore_mode(&current, &id, &target_connection_id),
        ),
        target_connection_id,
        relocate_data_dir: get_s("relocate_data_dir").map(PathBuf::from),
        overwrite_existing: get_b("overwrite_existing"),
        run_after_backup: get_b("run_after_backup"),
        poll_interval_minutes,
        verify_checkdb: get_b("verify_checkdb"),
        checkdb_hour_utc,
        pause_on_corruption: get_b("pause_on_corruption"),
    };
    if task.enabled
        && let Some(target_conn) = current
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id) && c.enabled)
        && let Some(reason) = hotspare_collides_with_backup_source(
            &current,
            target_conn,
            &task.source_database,
            task.target_database_name.as_deref(),
        )
    {
        return render_standby_page(
            Arc::clone(&state),
            current,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Nicht gespeichert: {reason} (op={op_id})",
                "Rejected restore task: {reason} (op={op_id})"
            ),
            true,
        )
        .await
        .into_response();
    }
    let mut candidate = current.clone();
    candidate
        .restore_tasks
        .retain(|t| !t.id.eq_ignore_ascii_case(&id));
    candidate.restore_tasks.push(task);

    let redirect_loc = format!(
        "/standby?lang={}&theme={}",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.save",
                    format!("Saved standby restore task '{name}' (id={id})"),
                ));
            }
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_standby_page(
            Arc::clone(&state),
            current,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Nicht gespeichert: {err} (op={op_id})",
                "Rejected restore task: {err} (op={op_id})"
            ),
            true,
        )
        .await
        .into_response(),
    }
}

pub(super) async fn toggle_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let Some(task) = candidate
        .restore_tasks
        .iter_mut()
        .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
    else {
        return render_standby_page(
            Arc::clone(&state),
            current,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Den Eintrag '{id}' gibt es nicht mehr (op={op_id}).",
                "Standby restore task '{id}' not found (op={op_id})."
            ),
            true,
        )
        .await
        .into_response();
    };
    task.enabled = !task.enabled;
    let new_enabled = task.enabled;
    let redirect_loc = format!(
        "/standby?lang={}&theme={}",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate);
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.toggle",
                    format!("Toggled standby restore task '{id}' enabled={new_enabled}"),
                ));
            }
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_standby_page(
            Arc::clone(&state),
            current,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "'{id}' wurde nicht geändert: {err} (op={op_id})",
                "Failed to update restore task '{id}': {err} (op={op_id})"
            ),
            true,
        )
        .await
        .into_response(),
    }
}

pub(super) async fn delete_restore_task_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<UiParams>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate
        .restore_tasks
        .retain(|t| !t.id.eq_ignore_ascii_case(id.trim()));
    let redirect_loc = format!(
        "/standby?lang={}&theme={}",
        ui_locale.code(),
        ui_theme.as_str()
    );
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate);
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "restore_tasks.delete",
                format!("Deleted standby restore task '{id}'"),
            ));
            (StatusCode::SEE_OTHER, [(header::LOCATION, redirect_loc)]).into_response()
        }
        Err(err) => render_standby_page(
            Arc::clone(&state),
            current,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "'{id}' wurde nicht gelöscht: {err} (op={op_id})",
                "Failed to delete restore task '{id}': {err} (op={op_id})"
            ),
            true,
        )
        .await
        .into_response(),
    }
}

pub(super) async fn run_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    dispatch_restore_task_action(state, headers, params, body, false).await
}

pub(super) async fn verify_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    dispatch_restore_task_action(state, headers, params, body, true).await
}

pub(super) async fn dispatch_restore_task_action(
    state: Arc<AppState>,
    headers: HeaderMap,
    params: UiParams,
    body: String,
    force_verify: bool,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
        .cloned()
    else {
        return render_standby_page(
            Arc::clone(&state),
            cfg,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Den Eintrag '{id}' gibt es nicht mehr.",
                "Standby restore task '{id}' not found."
            ),
            true,
        )
        .await
        .into_response();
    };
    if let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        && let Some(reason) = hotspare_collides_with_backup_source(
            &cfg,
            target_conn,
            &task.source_database,
            task.target_database_name.as_deref(),
        )
    {
        return render_standby_page(
            Arc::clone(&state),
            cfg,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "'{}' kann nicht gestartet werden: {reason}",
                "Refused running restore task '{}': {reason}",
                task.name
            ),
            true,
        )
        .await
        .into_response();
    }
    StandbyStateStore::request_seed_retry(&cfg.data_dir, &task.id);
    let op_id =
        state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), task.id.clone(), force_verify);
    let msg = match (ui_locale, force_verify) {
        (Locale::De, false) => format!(
            "Warm-Standby-Sync für '{}' im Hintergrund gestartet (op={op_id}). Status unter /jobs/{op_id} oder Verlauf.",
            task.name
        ),
        (Locale::En, false) => format!(
            "Warm-Standby sync for '{}' started in background (op={op_id}). Track progress under /jobs/{op_id} or History.",
            task.name
        ),
        (Locale::De, true) => format!(
            "Isolierter Restore- & DBCC-CHECKDB-Lauf für '{}' im Hintergrund gestartet (op={op_id}). Prüfe das Ergebnis im Verlauf oder auf dem Dashboard.",
            task.name
        ),
        (Locale::En, true) => format!(
            "Isolated Restore + DBCC CHECKDB run for '{}' started in background (op={op_id}). Check results in History or Dashboard.",
            task.name
        ),
    };
    let flash_id = state.push_flash(msg, false);
    build_prg_redirect("/standby", ui_locale, ui_theme, &flash_id, None)
}

/// Applies the newest backups first. The operator can cancel until this server takes over.
async fn catch_up_and_fail_over(
    state: Arc<AppState>,
    task_id: String,
    target_db: Option<String>,
    op_id: OperationId,
    progress: crate::JobProgressHandle,
) -> ActionRunSummary {
    let caught_up = crate::executor::catch_up_before_failover(
        &state.config_snapshot(),
        &state.catalog,
        &task_id,
        target_db.as_deref(),
        op_id,
        Some(progress.clone()),
    )
    .await;
    let ended = |failed_dbs, decision: &str| ActionRunSummary {
        operation_id: op_id,
        action: ScheduledAction::RestoreTest,
        succeeded_dbs: Vec::new(),
        failed_dbs,
        preflight_warnings: Vec::new(),
        alert_decision: decision.to_string(),
        dead_man_pinged: false,
    };
    if progress.is_cancelled() {
        return ended(Vec::new(), "cancelled");
    }
    if let Err(err) = caught_up {
        let db = target_db.unwrap_or(task_id);
        return ended(vec![(db, err)], "standby_promote_failed");
    }
    if !progress.try_enter_protected_phase(crate::ProtectedCancelPhase::RestoreCommitting) {
        return ended(Vec::new(), "cancelled");
    }
    run_failover(&state, &task_id, target_db.as_deref(), op_id).await
}

/// `true` when every database that took over is marked as such, so no sync overwrites it.
fn remembers_all(store: &StandbyStateStore, task_id: &str, promoted: &[String]) -> bool {
    let entries = store.entries_for_task(task_id);
    promoted.iter().all(|db| {
        entries.iter().any(|e| {
            e.promoted_at_utc.is_some()
                && db2worm_core::db_names_match(e.engine, &e.target_database, db)
        })
    })
}

/// Makes this server the main server and stops the mirror once all its databases took over.
async fn run_failover(
    state: &AppState,
    task_id: &str,
    target_db: Option<&str>,
    op_id: OperationId,
) -> ActionRunSummary {
    let snap = state.config_snapshot();
    state.coordinator.uncancellable_progress(op_id).set_phase(
        crate::run_profile::PHASE_PROMOTING,
        target_db.map(str::to_string),
    );
    let summary =
        promote_standby_mirror_task(&snap, &state.catalog, task_id, target_db, op_id).await;

    // Auto-disable task.enabled = false under config_write_lock when all databases in the
    // task have been promoted so scheduled standby syncs cannot resume against production (#113).
    if !summary.promoted_dbs.is_empty() {
        let should_disable = match StandbyStateStore::load_checked(&snap.data_dir) {
            // A database is online, but not remembered as such. Only a mirror that is switched off
            // cannot overwrite it.
            Ok(sb_state) if !remembers_all(&sb_state, task_id, &summary.promoted_dbs) => true,
            Ok(_) if !summary.failed_dbs.is_empty() => false,
            Ok(sb_state) => {
                let task_entries = sb_state.entries_for_task(task_id);
                let is_wildcard = snap
                    .restore_tasks
                    .iter()
                    .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
                    .is_some_and(|t| t.source_database.trim() == "*");
                target_db.is_none()
                    || (!is_wildcard
                        && !task_entries.is_empty()
                        && task_entries.iter().all(|e| e.promoted_at_utc.is_some()))
            }
            Err(err) => {
                tracing::warn!(task_id = %task_id, error = %err, "Failed loading standby_state.json for auto-disable check (#14)");
                true
            }
        };
        if should_disable {
            let _cfg_guard = state.config_write_lock.lock().await;
            let mut fresh = state.config_snapshot();
            if let Some(t) = fresh
                .restore_tasks
                .iter_mut()
                .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
                && t.enabled
            {
                t.enabled = false;
                if save_config_async(fresh.clone(), state.config_path.clone())
                    .await
                    .is_ok()
                {
                    state.replace_config(fresh);
                    if let Ok(cat) = state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            op_id,
                            "restore_tasks.promoted_disabled",
                            format!(
                                "Automatically disabled standby task '{}' after failover promotion",
                                task_id
                            ),
                        ));
                    }
                }
            }
        }
    }

    let failed_empty = summary.failed_dbs.is_empty();
    ActionRunSummary {
        operation_id: op_id,
        action: ScheduledAction::RestoreTest,
        succeeded_dbs: summary.promoted_dbs,
        failed_dbs: summary.failed_dbs,
        preflight_warnings: Vec::new(),
        alert_decision: if failed_empty {
            "standby_promoted".to_string()
        } else {
            "standby_promote_failed".to_string()
        },
        dead_man_pinged: false,
    }
}

pub(super) async fn promote_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let confirm = extract_urlencoded_field(&body, "confirm_promote")
        .as_deref()
        .is_some_and(|v| v == "true" || v == "on" || v == "1");
    let target_db = extract_urlencoded_field(&body, "target_db")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));

    if !confirm {
        let msg = match ui_locale {
            Locale::De => format!(
                "Notfall-Failover abgebrochen: Bitte bestätige die Sicherheits-Checkbox, bevor die Warm-Standby-Datenbank ONLINE geschaltet wird (op={op_id})."
            ),
            Locale::En => format!(
                "Emergency Failover cancelled: check the confirmation box before promoting the warm-standby database ONLINE (op={op_id})."
            ),
        };
        return render_standby_page(Arc::clone(&state), cfg, ui_locale, ui_theme, msg, true)
            .await
            .into_response();
    }

    if !cfg
        .restore_tasks
        .iter()
        .any(|t| t.id.eq_ignore_ascii_case(id.trim()))
    {
        return render_standby_page(
            Arc::clone(&state),
            cfg,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Den Eintrag '{id}' gibt es nicht mehr (op={op_id}).",
                "Standby restore task '{id}' not found (op={op_id})."
            ),
            true,
        )
        .await
        .into_response();
    }

    // Dispatch Emergency Failover promote onto JobCoordinator so tab close never interrupts
    // WITH RECOVERY. It must not wait for running backups: `STANDBY_LOCK` alone prevents races with
    // sync polls. task.enabled is automatically disabled upon successful promotion (#113, #126).
    let task_id_bg = id.clone();
    let target_db_bg = target_db.clone();
    let catches_up = extract_urlencoded_field(&body, "catch_up").as_deref() == Some("true");
    let promo_op_id = if catches_up {
        state.coordinator.spawn_catch_up_failover(
            Arc::clone(&state),
            &id,
            move |bg_state, bg_op_id, progress| {
                catch_up_and_fail_over(bg_state, task_id_bg, target_db_bg, bg_op_id, progress)
            },
        )
    } else {
        // Whoever gives up on the newest backups must not wait until they are downloaded.
        state.coordinator.cancel_catch_up(&id, &state.catalog);
        state.coordinator.spawn_urgent_task(
            Arc::clone(&state),
            ScheduledAction::RestoreTest,
            format!("promote:{}", id.trim().to_ascii_lowercase()),
            move |bg_state, bg_op_id| async move {
                run_failover(&bg_state, &task_id_bg, target_db_bg.as_deref(), bg_op_id).await
            },
        )
    };

    redirect_to_takeover(&id, Some(promo_op_id), None, ui_locale, ui_theme)
}

/// Lifts the failover fence, so that this server follows the main server again. The next sync builds
/// a new mirror, but only when the promoted database no longer exists on the target server.
pub(super) async fn mirror_again_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let id = extract_urlencoded_field(&body, "id").unwrap_or_default();
    let target_db = extract_urlencoded_field(&body, "target_db")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let is_confirmed = extract_urlencoded_field(&body, "confirm_mirror_again")
        .is_some_and(|v| v == "true" || v == "on" || v == "1");
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));

    let outcome = async {
        if !is_confirmed {
            return Err(say!(
                ui_locale,
                "Nichts geändert: Bitte bestätige zuerst das Kästchen (op={op_id}).",
                "Nothing changed: check the confirmation box first (op={op_id})."
            ));
        }
        let _cfg_guard = state.config_write_lock.lock().await;
        let mut candidate = state.config_snapshot();
        let Some(task) = candidate
            .restore_tasks
            .iter_mut()
            .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
        else {
            return Err(say!(
                ui_locale,
                "Den Eintrag '{id}' gibt es nicht mehr (op={op_id}).",
                "Standby restore task '{id}' not found (op={op_id})."
            ));
        };
        let was_enabled = std::mem::replace(&mut task.enabled, true);
        let name = task.name.clone();
        let task_id = task.id.clone();
        // A running sync writes its own copy of the state at the end and would undo the change.
        let Ok(_standby_guard) = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            crate::standby::STANDBY_LOCK.lock(),
        )
        .await
        else {
            return Err(say!(
                ui_locale,
                "Gerade läuft eine Übertragung oder Übernahme. Versuche es danach noch einmal (op={op_id}).",
                "A sync or failover is running. Try again when it has finished (op={op_id})."
            ));
        };
        let released =
            StandbyStateStore::mirror_again(&candidate.data_dir, &task_id, target_db.as_deref())
                .map_err(|err| {
                    say!(
                        ui_locale,
                        "Der Stand der Spiegelung konnte nicht geändert werden: {err} (op={op_id})",
                        "Could not change the state of the mirror: {err} (op={op_id})"
                    )
                })?;
        if released.is_empty() {
            return Err(say!(
                ui_locale,
                "Für '{name}' gibt es keine übernommene Datenbank (op={op_id}).",
                "'{name}' has no promoted database (op={op_id})."
            ));
        }
        let databases = released.join(", ");
        if let Ok(cat) = state.catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "restore_tasks.mirror_again",
                format!("Lifted the failover fence of standby task '{task_id}' for: {databases}"),
            ));
        }
        if !was_enabled {
            save_config_async(candidate.clone(), state.config_path.clone())
                .await
                .map_err(|err| {
                    say!(
                        ui_locale,
                        "{databases} wird wieder gespiegelt, sobald du '{name}' aktivierst. Das automatische Aktivieren ist fehlgeschlagen: {err} (op={op_id})",
                        "{databases} is mirrored again once you resume '{name}'. Resuming it automatically failed: {err} (op={op_id})"
                    )
                })?;
            state.replace_config(candidate);
        }
        Ok(say!(
            ui_locale,
            "{databases} wird wieder gespiegelt (op={op_id}). Sichere die bisherige Datenbank auf dem Zielserver, falls du sie noch brauchst, und lösche sie dort. DB2WORM überschreibt sie nicht. Danach baut die nächste Übertragung eine neue Kopie auf.",
            "{databases} is mirrored again (op={op_id}). Back up the previous database on the target server if you still need it, then drop it there. DB2WORM does not overwrite it. After that, the next sync builds a new copy."
        ))
    }
    .await;
    match outcome {
        Ok(msg) => {
            let flash_id = state.push_flash(msg, false);
            build_prg_redirect("/standby", ui_locale, ui_theme, &flash_id, None)
        }
        Err(msg) => {
            let cfg = state.config_snapshot();
            render_standby_page(Arc::clone(&state), cfg, ui_locale, ui_theme, msg, true)
                .await
                .into_response()
        }
    }
}

pub(super) async fn preview_restore_task_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<PreviewRestoreTaskRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let Some(task) = cfg
        .restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(req.task_id.trim()))
        .cloned()
    else {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(say!(
                ui_locale,
                "Den Eintrag '{}' gibt es nicht mehr.",
                "Restore task '{}' not found.",
                req.task_id
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    };
    let Some(target_conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id))
        .cloned()
    else {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(say!(
                ui_locale,
                "Die Verbindung '{}' gibt es nicht.",
                "Target DBMS connection '{}' not found.",
                task.target_connection_id
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    };

    // Prefer live WORM manifest scan so dedicated Warm-Standby Server B (empty SQLite) works
    // identically to Server A; fall back to local catalog (offloaded via spawn_blocking) if needed (#126).
    // Preserve explicit empty `source_worm_subdir` (`""` = share root, matching live sync & #72).
    let subdir = task.source_worm_subdir.trim().to_string();
    let dd_smb = cfg.data_dir.clone();
    let smb_pw =
        tokio::task::spawn_blocking(move || resolve_secret(&dd_smb, "DB2WORM_SMB_PASSWORD"))
            .await
            .ok()
            .flatten();
    let mut manifests: Vec<db2worm_core::BackupManifest> = Vec::new();
    let mut worm_err: Option<String> = None;
    match check_network_gate(&cfg).await {
        Ok(_) => match open_configured_storage_interactive(&cfg, smb_pw.as_ref(), None).await {
            Ok(backend) => {
                match reconstruct_all_timelines(backend.as_ref(), &subdir).await {
                    Ok(timelines) => {
                        for tl in timelines {
                            manifests.extend(tl.manifests);
                        }
                    }
                    Err(err) => {
                        worm_err = Some(redact_secret(&err.to_string(), smb_pw.as_ref()));
                    }
                }
                let _ = backend.close().await;
            }
            Err(err) => {
                worm_err = Some(redact_secret(&err.to_string(), smb_pw.as_ref()));
            }
        },
        Err(err) => {
            worm_err = Some(err.to_string());
        }
    }
    if manifests.is_empty() {
        let st_bg = Arc::clone(&state);
        let target_id_filter = cfg.storage.target_id.clone();
        let subdir_filter = subdir.clone();
        manifests = tokio::task::spawn_blocking(move || {
            st_bg
                .catalog
                .lock()
                .map(|c| {
                    c.list_backups(None, usize::MAX)
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|r| {
                            r.target_id.eq_ignore_ascii_case(&target_id_filter)
                                && rel_path_within_subdir(&r.rel_path, &subdir_filter)
                        })
                        .map(|r| r.manifest)
                        .collect()
                })
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default();
    }
    if manifests.is_empty()
        && let Some(err_msg) = worm_err
    {
        return Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(say!(
                ui_locale,
                "Die Suche nach Sicherungen ist fehlgeschlagen: {err_msg}",
                "WORM scan failed: {err_msg}"
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    match build_standby_restore_plan(&task, &target_conn, &manifests) {
        Ok(plan) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.preview",
                    format!(
                        "Computed standby mirror plan for '{}' -> {} ({:?})",
                        plan.source_database, plan.target_database, plan.restore_mode
                    ),
                ));
            }
            Json(PreviewRestoreTaskResponse {
                ok: true,
                plan: Some(plan),
                error: None,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(err) => Json(PreviewRestoreTaskResponse {
            ok: false,
            plan: None,
            error: Some(err),
            operation_id: op_id.to_string(),
        })
        .into_response(),
    }
}

// ============================================================================
// Guided 3-Wizard Setup Hub (/setup & /api/wizard/...)
// ============================================================================
