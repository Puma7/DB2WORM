use super::*;
use db2worm_core::AuditOutcome;
use tempfile::tempdir;

pub(super) async fn spawn_test_web(
    admin_token: Option<&str>,
) -> (
    String,
    Arc<AppState>,
    tokio::task::JoinHandle<()>,
    tempfile::TempDir,
) {
    let dir = tempdir().unwrap();
    let cfg = DaemonConfig {
        data_dir: dir.path().join("data"),
        ..Default::default()
    };
    let cat = CatalogStore::open_in_memory().unwrap();
    let state = Arc::new(AppState::new_with_token(
        cfg,
        cat,
        dir.path().join("db2worm.toml"),
        admin_token.map(ToString::to_string),
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(Arc::clone(&state));
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (format!("http://{addr}"), state, handle, dir)
}

#[tokio::test]
async fn history_filter_sort_and_filtered_csv_export_stay_in_sync_and_safe() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    {
        let cat = state.catalog.lock().unwrap();
        let now = Utc::now();
        cat.record_audit_events_batch(&[
            AuditEvent {
                timestamp_utc: now - chrono::Duration::minutes(3),
                operation_id: OperationId::new(),
                action: "zeta.probe".to_string(),
                outcome: AuditOutcome::Warning,
                error_code: None,
                detail: "Auto-lock window pending".to_string(),
            },
            AuditEvent {
                timestamp_utc: now - chrono::Duration::minutes(2),
                operation_id: OperationId::new(),
                action: "alpha.backup".to_string(),
                outcome: AuditOutcome::Failure,
                error_code: Some("E_DISK".to_string()),
                detail: "=HYPERLINK(\"http://evil.invalid\",\"click\")".to_string(),
            },
            AuditEvent {
                timestamp_utc: now - chrono::Duration::minutes(1),
                operation_id: OperationId::new(),
                action: "beta.backup".to_string(),
                outcome: AuditOutcome::Failure,
                error_code: Some("E_DISK".to_string()),
                detail: "Disk free space below threshold".to_string(),
            },
            AuditEvent {
                timestamp_utc: now,
                operation_id: OperationId::new(),
                action: "gamma.backup".to_string(),
                outcome: AuditOutcome::Success,
                error_code: None,
                detail: "Uploaded cleanly".to_string(),
            },
        ])
        .unwrap();
    }

    let client = reqwest::Client::new();

    // 1. Filtered + sorted HTML view renders matching export link & sorted rows
    let html = client
        .get(format!(
            "{base}/history?q=E_DISK&outcome=failure&sort=action&dir=asc"
        ))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        html.contains(
            "/export/events.csv?q=E_DISK&#38;outcome=failure&#38;sort=action&#38;dir=asc"
        ) || html.contains(
            "/export/events.csv?q=E_DISK&amp;outcome=failure&amp;sort=action&amp;dir=asc"
        ),
        "export button must carry exact active filter & sort params"
    );
    let pos_alpha = html.find("alpha.backup").unwrap();
    let pos_beta = html.find("beta.backup").unwrap();
    assert!(
        pos_alpha < pos_beta,
        "sort=action&dir=asc must place alpha before beta"
    );
    assert!(!html.contains("gamma.backup"));
    assert!(!html.contains("zeta.probe"));

    // 2. Unrecognized sort/outcome/dir params fall back cleanly without errors
    let fallback_resp = client
        .get(format!(
            "{base}/history?outcome=bogus&sort=action;DROP+TABLE&dir=sideways&lang=de"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(fallback_resp.status(), StatusCode::OK);
    let fallback_html = fallback_resp.text().await.unwrap();
    assert!(
        fallback_html.contains("Verlauf &#38; Ereignisse")
            || fallback_html.contains("Verlauf &amp; Ereignisse"),
        "German history heading missing"
    );
    assert!(fallback_html.contains("gamma.backup"));

    // 3. Filtered + sorted CSV export matches the exact active view & neutralizes formulas
    let csv_resp = client
        .get(format!(
            "{base}/export/events.csv?q=E_DISK&outcome=failure&sort=action&dir=asc"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(csv_resp.status(), StatusCode::OK);
    let disp = csv_resp
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(disp.contains("db2worm-events.csv"));
    let csv = csv_resp.text().await.unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "header + 2 matching failure rows expected, got:\n{csv}"
    );
    assert_eq!(
        lines[0],
        "timestamp_utc,operation_id,action,outcome,error_code,detail"
    );
    assert!(lines[1].contains(",alpha.backup,failure,E_DISK,"));
    assert!(
        lines[1].contains("\"'=HYPERLINK("),
        "spreadsheet formula injection must be neutralized in events CSV: {}",
        lines[1]
    );
    assert!(lines[2].contains(",beta.backup,failure,E_DISK,"));

    handle.abort();
}

#[tokio::test]
async fn export_events_csv_enforces_admin_token_when_configured() {
    let (base, _state, handle, _dir) = spawn_test_web(Some("super-secret-admin-token-123")).await;
    let client = reqwest::Client::new();

    let unauth = client
        .get(format!("{base}/export/events.csv"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let authed = client
        .get(format!("{base}/export/events.csv"))
        .header(header::AUTHORIZATION, "Bearer super-secret-admin-token-123")
        .send()
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);
    let body = authed.text().await.unwrap();
    assert!(body.starts_with("timestamp_utc,operation_id,action,outcome,error_code,detail\n"));

    handle.abort();
}

#[test]
fn restore_duration_is_rounded_up_to_minutes() {
    assert_eq!(restore_duration_label(20, Locale::En), "took 1 min");
    assert_eq!(
        restore_duration_label(3_890, Locale::De),
        "dauerte 1 h 5 min"
    );
}

#[test]
fn export_events_error_includes_code_next_step_and_operation_id() {
    let op_id = OperationId::new();
    let rendered = format_export_events_error(op_id, "SQLite busy");
    assert!(rendered.contains("[E_EXPORT_EVENTS]"));
    assert!(rendered.contains("SQLite busy"));
    assert!(rendered.contains("Next step:"));
    assert!(rendered.contains("db2wormd doctor"));
    assert!(rendered.contains(&format!("operation_id={op_id}")));
}

#[tokio::test]
async fn live_jobs_api_cancel_no_overlap_and_compression_controls() {
    let (base, state, handle, dir) = spawn_test_web(None).await;
    let client = reqwest::Client::new();
    let csrf = state.csrf_token.clone();

    // 1. Inspect staging dir helper ignores marker file and reports live byte totals
    let stg_dir = dir.path().join("staging_probe");
    std::fs::create_dir_all(&stg_dir).unwrap();
    std::fs::write(stg_dir.join(crate::STAGING_MARKER_FILE), b"{}").unwrap();
    std::fs::write(stg_dir.join("eazy_FULL.bak"), vec![0u8; 2048]).unwrap();
    std::fs::write(stg_dir.join(".db2worm_tmp_1.7z"), vec![1u8; 512]).unwrap();
    let (bytes, count, last_mod) = crate::inspect_staging_dir_progress(&stg_dir).unwrap();
    assert_eq!(bytes, 2560);
    assert_eq!(count, 2);
    assert!(last_mod.is_some());

    // 2. Hold all lanes so queued jobs & no-overlap coalescing can be tested deterministically
    let lock_guard = state.coordinator.lanes().exclusive().await;
    let full_id_1 = state.coordinator.spawn_named_job(
        Arc::clone(&state),
        "erp-nightly".to_string(),
        ScheduledAction::FullCopyOnly,
    );
    // No-overlap coalescing: duplicate FULL (even FullRegular) for same job returns SAME OperationId!
    let full_id_dup = state.coordinator.spawn_named_job(
        Arc::clone(&state),
        "erp-nightly".to_string(),
        ScheduledAction::FullRegular,
    );
    assert_eq!(full_id_1, full_id_dup);

    // LOG for the same job MUST still queue independently behind FULL
    let log_id = state.coordinator.spawn_named_job(
        Arc::clone(&state),
        "erp-nightly".to_string(),
        ScheduledAction::Log,
    );
    assert_ne!(full_id_1, log_id);

    // 3. GET /api/jobs exposes both queued jobs without leaking server filesystem paths
    let list_resp = client.get(format!("{base}/api/jobs")).send().await.unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_text = list_resp.text().await.unwrap();
    assert!(!list_text.contains("active_staging_dir"));
    let list_json: serde_json::Value = serde_json::from_str(&list_text).unwrap();
    assert_eq!(list_json["ok"], true);
    assert_eq!(list_json["queued_count"], 2);
    assert_eq!(list_json["jobs"].as_array().unwrap().len(), 2);

    // 4. Cancel without CSRF fails closed (403); unknown id returns 404
    let no_csrf = client
        .post(format!("{base}/api/jobs/{full_id_1}/cancel"))
        .header(header::ORIGIN, &base)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let missing_cancel = client
        .post(format!(
            "{base}/api/jobs/01NONEXISTENT00000000000000/cancel"
        ))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_cancel.status(), StatusCode::NOT_FOUND);

    // 5. Valid cancel of queued job succeeds immediately and records `job.cancelled` audit event
    let cancel_ok = client
        .post(format!("{base}/api/jobs/{full_id_1}/cancel"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_ok.status(), StatusCode::OK);
    let cancel_json: serde_json::Value = cancel_ok.json().await.unwrap();
    assert_eq!(cancel_json["ok"], true);
    assert_eq!(cancel_json["state"], "cancelled");

    // Re-cancelling an already finished/cancelled job returns 409 ALREADY_FINISHED with Next step & operation_id
    let cancel_again = client
        .post(format!("{base}/api/jobs/{full_id_1}/cancel"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();
    assert_eq!(cancel_again.status(), StatusCode::CONFLICT);
    let again_json: serde_json::Value = cancel_again.json().await.unwrap();
    assert_eq!(again_json["code"], "ALREADY_FINISHED");
    assert!(again_json["error"].as_str().unwrap().contains("Next step:"));
    assert!(
        again_json["error"]
            .as_str()
            .unwrap()
            .contains("operation_id=")
    );

    // Cancel remaining queued log_id before releasing the lanes
    let _ = client
        .post(format!("{base}/api/jobs/{log_id}/cancel"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();

    // 5b. Queued Disaster Restore & Standby Sync jobs are cancellable before Point of No Return!
    let dr_id = state.coordinator.spawn_disaster_restore(
        Arc::clone(&state),
        "sql-main".to_string(),
        crate::DisasterRestoreRequest {
            source_worm_subdir: "DB2WORM".to_string(),
            source_database: "eazybusiness".to_string(),
            source_id: None,
            target_database: "eazybusiness_Recovered".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: true,
            relocate_data_dir: None,
        },
        None,
        None,
    );
    let sb_id =
        state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), "rt-hotspare".to_string(), false);
    let dr_cancel_resp = client
        .post(format!("{base}/api/jobs/{dr_id}/cancel"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();
    assert_eq!(dr_cancel_resp.status(), StatusCode::OK);
    let dr_cancel_json: serde_json::Value = dr_cancel_resp.json().await.unwrap();
    assert_eq!(dr_cancel_json["state"], "cancelled");

    let sb_cancel_resp = client
        .post(format!("{base}/api/jobs/{sb_id}/cancel"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();
    assert_eq!(sb_cancel_resp.status(), StatusCode::OK);
    let sb_cancel_json: serde_json::Value = sb_cancel_resp.json().await.unwrap();
    assert_eq!(sb_cancel_json["state"], "cancelled");

    // 5c. Once a restore crosses Point of No Return (`RestoreCommitting`), `/api/jobs` hides
    //     `cancellable` with `protected_reason = "restore_committing"` and `/cancel` returns 409!
    let ponr_id = state.coordinator.spawn_disaster_restore(
        Arc::clone(&state),
        "sql-main".to_string(),
        crate::DisasterRestoreRequest {
            source_worm_subdir: "DB2WORM".to_string(),
            source_database: "eazybusiness".to_string(),
            source_id: None,
            target_database: "eazybusiness_PONR".to_string(),
            stop_at_utc: None,
            allow_overwrite: false,
            run_checkdb: true,
            relocate_data_dir: None,
        },
        None,
        None,
    );
    assert!(
        state
            .coordinator
            .enter_test_protected_phase(ponr_id, crate::ProtectedCancelPhase::RestoreCommitting)
    );
    let ponr_status: serde_json::Value = client
        .get(format!("{base}/jobs/{ponr_id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ponr_status["cancellable"], false);
    assert_eq!(ponr_status["protected_reason"], "restore_committing");
    let ponr_cancel = client
        .post(format!("{base}/api/jobs/{ponr_id}/cancel"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();
    assert_eq!(ponr_cancel.status(), StatusCode::CONFLICT);
    let ponr_json: serde_json::Value = ponr_cancel.json().await.unwrap();
    assert_eq!(ponr_json["code"], "PROTECTED_RESTORE_COMMITTING");
    assert!(
        ponr_json["error"]
            .as_str()
            .unwrap()
            .contains("[E_CANCEL_POINT_OF_NO_RETURN]")
    );
    assert!(ponr_json["error"].as_str().unwrap().contains("Next step:"));
    // Clear protected phase & cancel cleanly before releasing the lanes
    state.coordinator.clear_test_protected_phase(ponr_id);
    let _ = client
        .post(format!("{base}/api/jobs/{ponr_id}/cancel"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf }))
        .send()
        .await
        .unwrap();
    drop(lock_guard);

    // 6. Save backup job with level=2 and threads=4, verify rendered HTML & persisted TOML
    {
        let mut cfg_guard = state.config.lock().unwrap();
        let cfg_mut = Arc::make_mut(&mut *cfg_guard);
        cfg_mut.connections.push(DbmsConnectionConfig {
            id: "sql-main".to_string(),
            name: "SQL Main".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "127.0.0.1".to_string(),
            port: Some(1433),
            instance_name: None,
            windows_auth: false,
            username: Some("db2worm_backup".to_string()),
            password_env: Some("DB2WORM_DB_PASSWORD".to_string()),
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
    }
    // Without any job the form stays closed until it is asked for, so "Close" works.
    for (path, open) in [("/backup-jobs", false), ("/backup-jobs?new=1", true)] {
        let page = client.get(format!("{base}{path}")).send().await.unwrap();
        let page = page.text().await.unwrap();
        assert_eq!(page.contains("id=\"job-editor-form\""), open, "{path}");
        assert!(page.contains("id=\"job-editor\""), "{path}");
    }
    let form = format!(
        "csrf_token={csrf}&id=&editing_id=&name=Fast+136G+Job&enabled=true&connection_id=sql-main&selection_mode=selected&selected_databases_csv=eazybusiness&destination_label=WORM&full_interval_hours=24&full_hour_utc=1&full_minute_utc=5&diff_interval_hours=4&diff_start_hour_utc=5&diff_end_hour_utc=21&diff_minute_utc=5&log_interval_minutes=10&log_offset_minute=5&run_weekdays=1&restore_test_weekday=7&restore_test_hour_utc=6&restore_test_minute_utc=5&archive_format=seven_zip&compression_level=2&compression_threads=4&compression_priority=below_normal&filename_template=%7Bdb%7D_%7Bkind%7D_%7Btimestamp%7D&password_env=DB2WORM_7Z_PASSWORD&script_timeout_secs=300&sql_compression=compress&broken_chain_behavior=generate_error&one_db_at_a_time=true&subfolder_per_database=true&checksum=true&notify_on_failure=true"
    );
    let save_resp = client
        .post(format!("{base}/backup-jobs/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .unwrap();
    assert_eq!(save_resp.status(), StatusCode::OK);
    let html = save_resp.text().await.unwrap();
    assert!(
        html.contains("7-Zip L2 (4T)"),
        "job summary must show level and threads"
    );
    assert!(
        html.contains("SQL COMPRESS"),
        "job summary must badge SQL COMPRESS"
    );
    assert!(
        html.contains("id=\"live-activity\""),
        "live activity monitor card must render"
    );
    assert!(
        html.contains("id=\"cancel-job-dialog\""),
        "cancel confirmation dialog must render"
    );
    let saved_cfg = state.config_snapshot();
    assert_eq!(saved_cfg.jobs.len(), 1);
    assert_eq!(saved_cfg.jobs[0].compression.level, 2);
    assert_eq!(saved_cfg.jobs[0].compression.threads, Some(4));

    // Invalid compression_threads (99) is rejected cleanly
    let bad_form = format!(
        "csrf_token={csrf}&id=fast-136g-job&editing_id=fast-136g-job&name=Fast+136G+Job&enabled=true&connection_id=sql-main&selection_mode=selected&selected_databases_csv=eazybusiness&destination_label=WORM&full_interval_hours=24&full_hour_utc=1&full_minute_utc=5&diff_interval_hours=4&diff_start_hour_utc=5&diff_end_hour_utc=21&diff_minute_utc=5&log_interval_minutes=10&log_offset_minute=5&run_weekdays=1&restore_test_weekday=7&restore_test_hour_utc=6&restore_test_minute_utc=5&archive_format=seven_zip&compression_level=1&compression_threads=99&compression_priority=below_normal&filename_template=%7Bdb%7D_%7Bkind%7D_%7Btimestamp%7D&password_env=DB2WORM_7Z_PASSWORD&script_timeout_secs=300&sql_compression=do_not_compress&broken_chain_behavior=generate_error&one_db_at_a_time=true&subfolder_per_database=true&checksum=true&notify_on_failure=true"
    );
    let bad_resp = client
        .post(format!("{base}/backup-jobs/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(bad_form)
        .send()
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::OK);
    assert_eq!(state.config_snapshot().jobs[0].compression.threads, Some(4));

    handle.abort();
}

#[tokio::test]
async fn export_support_bundle_endpoint_enforces_auth_and_redacts_secrets() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        ..Default::default()
    };
    cfg.server.server_name = "WEB-PROD-SQL01".to_string();
    cfg.storage.local_path = Some(dir.path().join("worm"));
    cfg.storage.smb_unc = None;
    cfg.notify.webhook_urls = vec!["https://hooks.secret-corp.invalid/tok-999".to_string()];
    cfg.save(&cfg_path).unwrap();

    let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
    catalog
        .record_audit_event(&AuditEvent::failure(
            OperationId::new(),
            "backup.failed",
            "E_TEST",
            "Failed host 10.99.88.77 on WEB-PROD-SQL01 password=TopSecretValue!",
        ))
        .unwrap();
    let state = Arc::new(AppState::new_with_token(
        cfg,
        catalog,
        cfg_path,
        Some("AdminTokenForSupportBundleTest123!".to_string()),
    ));
    let router = build_router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1) Unauthenticated request MUST be rejected with 401
    let unauth = client
        .get(format!(
            "{base}/api/diagnostics/support-bundle?days=7&include_doctor=false"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2) Authenticated request returns sanitized attachment JSON with Cache-Control: no-store
    let ok = client
        .get(format!(
            "{base}/api/diagnostics/support-bundle?days=7&include_doctor=false"
        ))
        .header(
            header::AUTHORIZATION,
            "Bearer AdminTokenForSupportBundleTest123!",
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(
        ok.headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let disp = ok
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(disp.contains("attachment; filename=\"db2worm-support-"));
    let body = ok.text().await.unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["window_days"], 7);
    assert!(parsed["doctor"].is_null());
    for forbidden in [
        "WEB-PROD-SQL01",
        "10.99.88.77",
        "TopSecretValue!",
        "hooks.secret-corp.invalid",
        "AdminTokenForSupportBundleTest123!",
    ] {
        assert!(
            !body.contains(forbidden),
            "HTTP support bundle leaked '{forbidden}'"
        );
    }

    // 3) Settings and History HTML expose the Support Bundle download controls
    let settings_html = client
        .get(format!("{base}/settings"))
        .header(
            header::AUTHORIZATION,
            "Bearer AdminTokenForSupportBundleTest123!",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(settings_html.contains("id=\"section-support\""));
    assert!(settings_html.contains("/api/diagnostics/support-bundle"));

    let history_html = client
        .get(format!("{base}/history"))
        .header(
            header::AUTHORIZATION,
            "Bearer AdminTokenForSupportBundleTest123!",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(history_html.contains("/api/diagnostics/support-bundle"));

    handle.abort();
}

#[tokio::test]
async fn settings_ui_saves_and_validates_smb_encryption_remote_verify_and_test_upload_speed() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let worm_dir = dir.path().join("worm");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&worm_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::TailscaleStrict,
        tailscale_target_ip: Some("100.64.10.20".to_string()),
        ..Default::default()
    };
    cfg.storage.smb_unc = Some(r"\\100.64.10.20\sqlbackup".to_string());
    cfg.storage.smb_username = Some("sqlbackup".to_string());
    cfg.save(&cfg_path).unwrap();

    let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
    let state = Arc::new(AppState::new(cfg, catalog, cfg_path));
    let csrf = state.csrf_token.clone();
    let router = build_router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    let encode_form = |pairs: &[(&str, &str)]| -> String {
        pairs
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    percent_encode_query_value(k),
                    percent_encode_query_value(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&")
    };

    // 1. Valid save under `tailscale_strict` + literal Tailscale IP persists both new options!
    let valid_form = encode_form(&[
        ("csrf_token", csrf.as_str()),
        ("locale", "en"),
        ("theme", "light"),
        ("mode", "test"),
        ("quota_gb", "4096"),
        ("retention_days", "35"),
        ("worm_lock_days", "30"),
        ("full_hour_utc", "1"),
        ("full_minute_utc", "5"),
        ("log_interval_minutes", "10"),
        ("network_profile", "tailscale_strict"),
        ("tailscale_target_ip", "100.64.10.20"),
        ("storage_type", "smb"),
        ("smb_unc", r"\\100.64.10.20\sqlbackup"),
        ("smb_username", "sqlbackup"),
        ("smb_transport_encryption", "auto_in_tailscale"),
        ("smb_adaptive_large_mtu_present", "1"),
        ("smb_parallel_streams", "4"),
        ("remote_verify_mode", "size_and_manifest_only"),
        ("upload_outage_tolerance_secs", "900"),
        ("override_stuck_part_breaker_present", "1"),
        ("override_stuck_part_breaker", "1"),
        ("subdir", "DB2WORM"),
    ]);
    let save_ok = client
        .post(format!("{base}/settings/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(valid_form)
        .send()
        .await
        .unwrap();
    assert_eq!(save_ok.status(), StatusCode::OK);
    let snap = state.config_snapshot();
    assert_eq!(
        snap.storage.smb_transport_encryption,
        SmbTransportEncryption::AutoInTailscale
    );
    assert!(!snap.storage.smb_adaptive_large_mtu);
    assert_eq!(snap.storage.smb_parallel_streams, 4);
    assert_eq!(
        snap.storage.remote_verify_mode,
        RemoteVerifyMode::SizeAndManifestOnly
    );
    assert_eq!(snap.storage.upload_outage_tolerance_secs, 900);
    assert!(snap.storage.override_stuck_part_breaker);

    let html = client
        .get(format!("{base}/settings"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains("value=\"auto_in_tailscale\" selected"));
    assert!(html.contains("value=\"size_and_manifest_only\" selected"));
    assert!(html.contains("value=\"4\" selected"));
    assert!(html.contains("name=\"upload_outage_tolerance_secs\""));
    assert!(html.contains("value=\"900\""));
    assert!(html.contains("id=\"override_stuck_part_breaker\""));
    assert!(html.contains("btn-ab-benchmark"));

    // 2. Submitting `auto_in_tailscale` under `offline_lan` MUST be rejected in BOTH
    //    `/settings/save` AND `/api/storage/test`!
    let invalid_form = encode_form(&[
        ("csrf_token", csrf.as_str()),
        ("locale", "en"),
        ("theme", "light"),
        ("mode", "test"),
        ("quota_gb", "4096"),
        ("retention_days", "35"),
        ("worm_lock_days", "30"),
        ("full_hour_utc", "1"),
        ("full_minute_utc", "5"),
        ("log_interval_minutes", "10"),
        ("network_profile", "offline_lan"),
        ("storage_type", "smb"),
        ("smb_unc", r"\\100.64.10.20\sqlbackup"),
        ("smb_username", "sqlbackup"),
        ("smb_transport_encryption", "auto_in_tailscale"),
        ("remote_verify_mode", "size_and_manifest_only"),
        ("subdir", "DB2WORM"),
    ]);
    let save_rej = client
        .post(format!("{base}/settings/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(invalid_form)
        .send()
        .await
        .unwrap();
    assert_eq!(save_rej.status(), StatusCode::OK);
    let save_rej_body = save_rej.text().await.unwrap();
    assert!(save_rej_body.contains("tailscale_strict"));
    assert_eq!(
        state.config_snapshot().network_profile,
        NetworkProfile::TailscaleStrict
    );

    let test_rej: serde_json::Value = client
        .post(format!("{base}/api/storage/test"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "storage_type": "smb",
            "network_profile": "offline_lan",
            "smb_unc": r"\\100.64.10.20\sqlbackup",
            "smb_username": "sqlbackup",
            "smb_transport_encryption": "auto_in_tailscale",
            "subdir": "DB2WORM"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(test_rej["ok"], false);
    assert!(
        test_rej["summary"]
            .as_str()
            .unwrap_or("")
            .contains("tailscale_strict")
    );

    // 3. Switch to local + offline_lan and verify `/actions/test-upload` surfaces MB/s (Mbit/s)!
    let local_form = encode_form(&[
        ("csrf_token", csrf.as_str()),
        ("locale", "en"),
        ("theme", "light"),
        ("mode", "test"),
        ("quota_gb", "4096"),
        ("retention_days", "35"),
        ("worm_lock_days", "30"),
        ("full_hour_utc", "1"),
        ("full_minute_utc", "5"),
        ("log_interval_minutes", "10"),
        ("network_profile", "offline_lan"),
        ("storage_type", "local"),
        ("local_path", worm_dir.to_str().unwrap()),
        ("smb_transport_encryption", "required"),
        ("remote_verify_mode", "full_sha256"),
        ("subdir", "DB2WORM"),
    ]);
    client
        .post(format!("{base}/settings/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(local_form)
        .send()
        .await
        .unwrap();

    let upload_body = client
        .post(format!("{base}/actions/test-upload"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("note", "throughput-check"),
        ]))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        upload_body.contains("MB/s") && upload_body.contains("Mbit/s"),
        "test-upload banner must display upload throughput"
    );

    // 3b. Live A/B Upload Speed Benchmark endpoint enforces CSRF and cleans up `.part` files
    let bench_no_csrf = client
        .post(format!("{base}/api/storage/benchmark-upload"))
        .header(header::ORIGIN, &base)
        .json(&serde_json::json!({ "payload_mib": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(bench_no_csrf.status(), StatusCode::FORBIDDEN);

    let bench_ok: serde_json::Value = client
        .post(format!("{base}/api/storage/benchmark-upload"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "payload_mib": 1,
            "profile_b_adaptive_large_mtu": true,
            "profile_b_parallel_streams": 2
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bench_ok["ok"], true, "bench response: {bench_ok}");
    assert_eq!(bench_ok["report"]["payload_mib"], 1);
    assert_eq!(bench_ok["report"]["profile_a"]["cleanup_ok"], true);
    assert_eq!(bench_ok["report"]["profile_b"]["cleanup_ok"], true);

    // Failed benchmark MUST retain redacted cause, concrete recovery step, and operation_id.
    let (err_summary, err_next) = format_storage_benchmark_error(
        &PipelineError::Storage(db2worm_storage::StorageError::AccessDenied {
            path: "_worm_probes/test.part".to_string(),
            detail: "STATUS_ACCESS_DENIED".to_string(),
        }),
        "Access denied at _worm_probes/test.part",
        Locale::En,
    );
    assert!(err_summary.contains("Access denied"));
    assert!(err_next.contains("Next step:"));
    let (_, tail_next) = format_storage_benchmark_error(
        &PipelineError::Storage(db2worm_storage::StorageError::Smb(
            "SMB3 resume tail verification mismatch at 0..65536".to_string(),
        )),
        "tail mismatch",
        Locale::De,
    );
    assert!(tail_next.contains("Nächster Schritt:"));

    // 4. Wizard fail-safe helper resets `AutoInTailscale` -> `Required` when switching to OfflineLan
    let mut wiz_cfg = DaemonConfig {
        network_profile: NetworkProfile::TailscaleStrict,
        ..Default::default()
    };
    wiz_cfg.storage.smb_unc = Some(r"\\100.64.10.20\sqlbackup".to_string());
    wiz_cfg.storage.smb_transport_encryption = SmbTransportEncryption::AutoInTailscale;
    apply_wizard_storage_and_notify(
        &mut wiz_cfg,
        WizardStorageNotifyInput {
            network_profile: Some("offline_lan".to_string()),
            tailscale_target_ip: None,
            vendor_profile: None,
            storage_type: Some("smb".to_string()),
            smb_unc: Some(r"\\192.168.1.10\sqlbackup".to_string()),
            smb_username: Some("sqlbackup".to_string()),
            s3_endpoint: None,
            s3_region: None,
            s3_bucket: None,
            s3_ca_cert_path: None,
            local_path: None,
            subdir: Some("DB2WORM".to_string()),
            telegram_chat_id: None,
            webhook_urls: None,
            sftp: Default::default(),
        },
    );
    assert_eq!(
        wiz_cfg.storage.smb_transport_encryption,
        SmbTransportEncryption::Required
    );
    assert!(wiz_cfg.validate().is_ok());

    handle.abort();
}

#[tokio::test]
async fn lzlab_web_api_settings_jobs_and_estimate_roundtrip() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let worm_dir = dir.path().join("worm");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&worm_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        encrypt_archives: false,
        ..Default::default()
    };
    cfg.storage.local_path = Some(worm_dir);
    cfg.storage.smb_unc = None;
    cfg.storage.smb_username = None;
    cfg.storage.quota_gb = 4096;
    cfg.storage.worm_lock_days = 7;
    cfg.storage.retention_days = 14;
    cfg.connections.push(DbmsConnectionConfig {
        id: "local-sql".to_string(),
        name: "Local SQL".to_string(),
        engine: DatabaseEngine::MsSql,
        host: "127.0.0.1".to_string(),
        port: Some(1433),
        instance_name: None,
        windows_auth: true,
        username: None,
        password_env: None,
        encrypt_connection: true,
        trust_server_certificate: true,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        enabled: true,
    });
    cfg.save(&cfg_path).unwrap();

    let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
    let state = Arc::new(AppState::new(cfg, catalog, cfg_path));
    let csrf = state.csrf_token.clone();
    let router = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let encode_form = |pairs: &[(&str, &str)]| -> String {
        pairs
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    percent_encode_query_value(k),
                    percent_encode_query_value(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&")
    };

    // 1. `/api/lzlab/test` blocks unrelated binaries before spawning
    let bad_bin: serde_json::Value = client
        .post(format!("{base}/api/lzlab/test"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "binary_path": "/bin/sh"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_bin["ok"], false);
    assert!(bad_bin["error"].as_str().unwrap().contains("lzlab"));

    // 2. `/api/lzlab/test` succeeds with mock LZLab 0.5.0 binary and writes selftest cache
    let mock_bin = db2worm_archiver::mock_lzlab::build_mock_lzlab_binary();
    let mock_bin_str = mock_bin.display().to_string();
    // The web interface refuses new paths outside the trusted folders; one from the file is fine.
    let refused: serde_json::Value = client
        .post(format!("{base}/api/lzlab/test"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({ "csrf_token": csrf, "binary_path": mock_bin_str }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refused["ok"], false, "{refused}");
    let mut from_file = state.config_snapshot();
    from_file.lzlab.binary_path = Some(mock_bin.clone());
    state.replace_config(from_file);
    let ok_test: serde_json::Value = client
        .post(format!("{base}/api/lzlab/test"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "binary_path": mock_bin_str,
            "expected_sha256": ""
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_test["ok"], true, "unexpected error: {ok_test}");
    assert_eq!(ok_test["version"], "0.7.2");
    assert_eq!(ok_test["cli"], 3);
    assert_eq!(ok_test["supports_lz4"], true);
    assert_eq!(ok_test["supports_fast1"], true);
    assert_eq!(ok_test["encryption"], false);
    let pin = ok_test["binary_sha256"].as_str().unwrap().to_string();
    assert_eq!(pin.len(), 64);

    // 3. `/settings/save` persists the LZLab path and SHA-256 pin
    let save_settings = client
        .post(format!("{base}/settings/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("quota_gb", "4096"),
            ("retention_days", "14"),
            ("worm_lock_days", "7"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("lzlab_binary_path", mock_bin_str.as_str()),
            ("lzlab_expected_sha256", pin.as_str()),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(save_settings.status(), StatusCode::OK);
    let snap = state.config_snapshot();
    assert_eq!(snap.lzlab.binary_path.as_deref(), Some(mock_bin.as_path()));
    assert_eq!(snap.lzlab.expected_sha256.as_deref(), Some(pin.as_str()));

    // 4. `/backup-jobs/save` accepts encrypted 7-Zip + `.lzf` K32 and `.lzl` + `.lzr` K32,
    //    encrypted or not
    let path1_resp = client
        .post(format!("{base}/backup-jobs/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("name", "Encrypted 7z Plus Parity"),
            ("enabled", "true"),
            ("connection_id", "local-sql"),
            ("selection_mode", "selected"),
            ("selected_databases_csv", "OrdersDB"),
            ("archive_format", "seven_zip"),
            ("compression_level", "1"),
            ("recovery_parity_k", "32"),
            ("encrypt", "true"),
            ("password_env", "DB2WORM_7Z_PASSWORD"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(path1_resp.status(), StatusCode::OK);
    let jobs = state.config_snapshot().jobs;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].compression.format, ArchiveFormat::SevenZip);
    assert_eq!(jobs[0].compression.recovery_parity_k, Some(32));
    assert!(jobs[0].compression.encrypt);

    let encrypted_lzl = client
        .post(format!("{base}/backup-jobs/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("name", "Encrypted Lzl"),
            ("enabled", "true"),
            ("connection_id", "local-sql"),
            ("selection_mode", "selected"),
            ("selected_databases_csv", "OrdersDB"),
            ("archive_format", "lz_lab"),
            ("lzlab_profile", "lean"),
            ("lzlab_zstd_level", "2"),
            ("recovery_parity_k", "32"),
            ("encrypt", "true"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(encrypted_lzl.status(), StatusCode::OK);
    let jobs = state.config_snapshot().jobs;
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[1].compression.format, ArchiveFormat::LzLab);
    assert!(jobs[1].compression.encrypt);
    assert_eq!(jobs[1].compression.password_env, "DB2WORM_7Z_PASSWORD");

    let path2_resp = client
        .post(format!("{base}/backup-jobs/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("name", "Beta Zstd Job"),
            ("enabled", "true"),
            ("connection_id", "local-sql"),
            ("selection_mode", "selected"),
            ("selected_databases_csv", "OrdersDB"),
            ("archive_format", "lz_lab"),
            ("lzlab_profile", "lean"),
            ("lzlab_codec", "zstd_fast1"),
            ("lzlab_zstd_level", "2"),
            ("recovery_parity_k", "32"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(path2_resp.status(), StatusCode::OK);
    let jobs2 = state.config_snapshot().jobs;
    assert_eq!(jobs2.len(), 3);
    let lzl_job = &jobs2[2];
    assert_eq!(lzl_job.compression.format, ArchiveFormat::LzLab);
    assert_eq!(lzl_job.compression.lzlab_profile, LzLabProfile::Lean);
    assert_eq!(lzl_job.compression.lzlab_codec, LzLabCodec::ZstdFast1);
    assert_eq!(lzl_job.compression.lzlab_zstd_level, 2);
    assert_eq!(lzl_job.compression.recovery_parity_k, Some(32));
    assert!(!lzl_job.compression.encrypt);

    // 5. `/api/worm/estimate` reflects parity overhead when `recovery_parity_k` is set
    let est_plain: serde_json::Value = client
        .post(format!("{base}/api/worm/estimate"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "source": "job",
            "enabled": true,
            "connection_id": "local-sql",
            "selection_mode": "selected",
            "selected_databases": ["OrdersDB"],
            "estimated_db_size_gb": 1000,
            "archive_format": "seven_zip",
            "compression_level": 1,
            "recovery_parity_k": 0
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let est_parity: serde_json::Value = client
        .post(format!("{base}/api/worm/estimate"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "source": "job",
            "enabled": true,
            "connection_id": "local-sql",
            "selection_mode": "selected",
            "selected_databases": ["OrdersDB"],
            "estimated_db_size_gb": 1000,
            "archive_format": "seven_zip",
            "compression_level": 1,
            "recovery_parity_k": 8
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        est_parity["estimated_locked_gb"].as_u64().unwrap()
            > est_plain["estimated_locked_gb"].as_u64().unwrap(),
        "K=8 parity must increase WORM locked-space projection: plain={est_plain}, parity={est_parity}"
    );

    handle.abort();
}

#[tokio::test]
async fn lzlab_075_web_settings_hybrid_job_and_recommend_api() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");
    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        ..Default::default()
    };
    cfg.storage.local_path = Some(dir.path().join("nas"));
    cfg.storage.smb_unc = None;
    cfg.storage.quota_gb = 4096;
    cfg.storage.worm_lock_days = 7;
    cfg.storage.retention_days = 14;
    cfg.connections.push(DbmsConnectionConfig {
        id: "local-sql".to_string(),
        name: "Local SQL".to_string(),
        engine: DatabaseEngine::MsSql,
        host: "127.0.0.1".to_string(),
        port: Some(1433),
        instance_name: None,
        windows_auth: true,
        username: None,
        password_env: None,
        encrypt_connection: true,
        trust_server_certificate: true,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        enabled: true,
    });
    cfg.save(&cfg_path).unwrap();

    let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
    let state = Arc::new(AppState::new(cfg, catalog, cfg_path));
    let csrf = state.csrf_token.clone();
    let router = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let encode_form = |pairs: &[(&str, &str)]| -> String {
        pairs
            .iter()
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    percent_encode_query_value(k),
                    percent_encode_query_value(v)
                )
            })
            .collect::<Vec<_>>()
            .join("&")
    };
    let mock_075 = db2worm_archiver::mock_lzlab::build_mock_lzlab_075_binary();
    let mock_075_str = mock_075.display().to_string();
    let mut from_file = state.config_snapshot();
    from_file.lzlab.binary_path = Some(mock_075.clone());
    state.replace_config(from_file);

    // 1. `/api/lzlab/test` surfaces full 0.7.5 capabilities
    let test_resp: serde_json::Value = client
        .post(format!("{base}/api/lzlab/test"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "binary_path": mock_075_str,
            "expected_sha256": ""
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(test_resp["ok"], true, "unexpected error: {test_resp}");
    assert_eq!(test_resp["version"], "0.7.5");
    assert_eq!(test_resp["exit_codes"], 2);
    assert_eq!(test_resp["supports_adaptive"], true);
    assert_eq!(test_resp["supports_hybrid"], true);
    assert_eq!(test_resp["supports_pack_stream"], true);
    assert_eq!(test_resp["supports_recommend"], true);
    assert_eq!(test_resp["supports_tune_resources"], true);
    assert_eq!(test_resp["max_audit_threads"], 6);
    assert_eq!(test_resp["max_decode_threads"], 8);
    let pin = test_resp["binary_sha256"].as_str().unwrap().to_string();

    // 2. `/settings/save` persists audit_threads=5 & decode_threads=7 and Settings HTML preserves them
    let save_resp = client
        .post(format!("{base}/settings/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("quota_gb", "4096"),
            ("retention_days", "14"),
            ("worm_lock_days", "7"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("lzlab_binary_path", mock_075_str.as_str()),
            ("lzlab_expected_sha256", pin.as_str()),
            ("lzlab_audit_threads", "5"),
            ("lzlab_decode_threads", "7"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(save_resp.status(), StatusCode::OK);
    let saved_cfg = state.config_snapshot();
    assert_eq!(saved_cfg.lzlab.audit_threads, Some(5));
    assert_eq!(saved_cfg.lzlab.decode_threads, Some(7));
    let settings_html = client
        .get(format!("{base}/settings"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(settings_html.contains(r#"<option value="5" selected>5 Threads</option>"#));
    assert!(settings_html.contains(r#"<option value="7" selected>7 Threads</option>"#));

    // 3. `/backup-jobs/save` accepts Hybrid (Zstd 2) and rejects Hybrid (Zstd 3)
    let bad_hyb = client
        .post(format!("{base}/backup-jobs/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("name", "Bad Hybrid Job"),
            ("enabled", "true"),
            ("connection_id", "local-sql"),
            ("selection_mode", "selected"),
            ("selected_databases_csv", "OrdersDB"),
            ("archive_format", "lz_lab"),
            ("lzlab_profile", "hybrid"),
            ("lzlab_codec", "zstd"),
            ("lzlab_zstd_level", "3"),
            ("recovery_parity_k", "32"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_hyb.status(), StatusCode::OK);
    assert!(state.config_snapshot().jobs.is_empty());

    let ok_hyb = client
        .post(format!("{base}/backup-jobs/save"))
        .header(header::ORIGIN, &base)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(encode_form(&[
            ("csrf_token", csrf.as_str()),
            ("name", "Hybrid 075 Job"),
            ("enabled", "true"),
            ("connection_id", "local-sql"),
            ("selection_mode", "selected"),
            ("selected_databases_csv", "OrdersDB"),
            ("archive_format", "lz_lab"),
            ("lzlab_profile", "hybrid"),
            ("lzlab_codec", "zstd"),
            ("lzlab_zstd_level", "2"),
            ("recovery_parity_k", "32"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_hyb.status(), StatusCode::OK);
    let jobs = state.config_snapshot().jobs;
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].compression.lzlab_profile, LzLabProfile::Hybrid);
    assert_eq!(jobs[0].compression.lzlab_codec, LzLabCodec::Zstd);
    assert_eq!(jobs[0].compression.lzlab_zstd_level, 2);

    // 4. `/api/lzlab/recommend` enforces CSRF, needs all lanes (409 when busy),
    //    and returns schema-2 recommendation for 0.7.5 once idle
    let no_csrf = client
        .post(format!("{base}/api/lzlab/recommend"))
        .json(&serde_json::json!({ "sample_mib": 8 }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

    let busy_guard = state.coordinator.lanes().exclusive().await;
    let busy_resp = client
        .post(format!("{base}/api/lzlab/recommend"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "sample_mib": 8,
            "threads": 2,
            "parity_k": 32,
            "sample_blocks": 4
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(busy_resp.status(), StatusCode::CONFLICT);
    let busy_body: serde_json::Value = busy_resp.json().await.unwrap();
    assert_eq!(busy_body["ok"], false);
    drop(busy_guard);

    let rec_resp: serde_json::Value = client
        .post(format!("{base}/api/lzlab/recommend"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "sample_mib": 8,
            "threads": 2,
            "parity_k": 32,
            "upload_mbps": 100,
            "sample_blocks": 4
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        rec_resp["ok"], true,
        "unexpected recommend error: {rec_resp}"
    );
    assert_eq!(rec_resp["version"], "0.7.5");
    assert_eq!(rec_resp["report"]["schema"], 2);
    assert_eq!(rec_resp["report"]["recommendation"]["mode"], "hybrid");
    assert_eq!(rec_resp["report"]["recommendation"]["audit_threads"], 5);

    handle.abort();
}

#[test]
fn sanitize_login_next_path_blocks_open_redirects_and_preserves_ui_routes() {
    assert_eq!(sanitize_login_next_path(None), "/");
    assert_eq!(sanitize_login_next_path(Some("")), "/");
    assert_eq!(sanitize_login_next_path(Some("//evil.example/steal")), "/");
    assert_eq!(sanitize_login_next_path(Some("https://evil.example/")), "/");
    assert_eq!(sanitize_login_next_path(Some("/\\evil.example")), "/");
    assert_eq!(
        sanitize_login_next_path(Some("/restore\r\nX-Injected: 1")),
        "/"
    );
    assert_eq!(sanitize_login_next_path(Some("/login?next=/")), "/");
    assert_eq!(sanitize_login_next_path(Some("/logout")), "/");
    assert_eq!(sanitize_login_next_path(Some("/api/jobs")), "/");
    assert_eq!(sanitize_login_next_path(Some("/export/config.toml")), "/");
    assert_eq!(sanitize_login_next_path(Some("/jobs/01ABC")), "/");
    assert_eq!(
        sanitize_login_next_path(Some("/restore?db=erp&lang=de")),
        "/restore?db=erp&lang=de"
    );
    assert_eq!(
        sanitize_login_next_path(Some("/backup-jobs?edit=nightly")),
        "/backup-jobs?edit=nightly"
    );
}

#[test]
fn format_next_runs_summary_respects_hotspare_and_modern_jobs() {
    let now = Utc::now();
    let mut hotspare = DaemonConfig::default();
    hotspare.server.role = ServerRole::Hotspare;
    let hs_en = format_next_runs_summary(&hotspare, now, Locale::En);
    let hs_de = format_next_runs_summary(&hotspare, now, Locale::De);
    assert!(hs_en.contains("Hotspare") && hs_en.contains("paused"));
    assert!(hs_de.contains("Hotspare") && hs_de.contains("pausiert"));

    let mut modern = DaemonConfig::default();
    modern.jobs.push(BackupJobConfig {
        id: "nightly".to_string(),
        name: "Nightly".to_string(),
        enabled: true,
        ..Default::default()
    });
    let modern_en = format_next_runs_summary(&modern, now, Locale::En);
    assert!(
        modern_en.contains("Nightly") && !modern_en.contains("job:"),
        "modern jobs summary should name scheduled jobs: {modern_en}"
    );

    let legacy = DaemonConfig::default();
    let legacy_en = format_next_runs_summary(&legacy, now, Locale::En);
    assert!(legacy_en.contains("FULL"), "legacy summary: {legacy_en}");
}

#[tokio::test]
async fn prg_redirects_login_deeplink_signout_and_upload_benchmark_history_work() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let worm_dir = dir.path().join("worm");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&worm_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        ..Default::default()
    };
    cfg.storage.local_path = Some(worm_dir);
    cfg.storage.smb_unc = None;
    cfg.save(&cfg_path).unwrap();

    let catalog = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
    let state = Arc::new(AppState::new_with_token(
        cfg.clone(),
        catalog,
        cfg_path.clone(),
        Some("super-secret-token".to_string()),
    ));
    let csrf = state.csrf_token.clone();
    let router = build_router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let base = format!("http://{addr}");
    let no_redir = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Unauthenticated deep-link GET /settings?lang=en returns 401 with hidden `next`.
    let unauth = no_redir
        .get(format!("{base}/settings?lang=en"))
        .header(header::ACCEPT, "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    let unauth_html = unauth.text().await.unwrap();
    assert!(
        unauth_html.contains(r#"name="next" value="/settings?lang=en""#),
        "login page must preserve deep-link next target: {unauth_html}"
    );

    // 2. Submitting POST /login redirects to the preserved deep-link and sets session cookie.
    let login_resp = no_redir
        .post(format!("{base}/login"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(format!(
            "token=super-secret-token&next={}",
            percent_encode_query_value("/settings?lang=en")
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        login_resp
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok()),
        Some("/settings?lang=en")
    );
    let cookie_hdr = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // 3. Authenticated page renders Sign Out form (`action="/logout"`).
    let settings_html = no_redir
        .get(format!("{base}/settings?lang=en"))
        .header(header::COOKIE, &cookie_hdr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        settings_html.contains(r#"action="/logout""#),
        "authenticated pages must render Sign Out button"
    );

    // 4. POST /actions/backup-now returns 303 See Other (PRG) with one-time flash_id.
    let prg_resp = no_redir
        .post(format!("{base}/actions/backup-now?lang=en"))
        .header(header::ORIGIN, &base)
        .header(header::COOKIE, &cookie_hdr)
        .header("x-db2worm-csrf", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(prg_resp.status(), StatusCode::SEE_OTHER);
    let loc = prg_resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .expect("Location header")
        .to_string();
    assert!(
        loc.starts_with("/settings?") && loc.contains("flash_id="),
        "unexpected PRG location: {loc}"
    );
    let first_get = no_redir
        .get(format!("{base}{loc}"))
        .header(header::COOKIE, &cookie_hdr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        first_get.contains("/jobs/"),
        "first GET after PRG must display flash message"
    );
    let second_get = no_redir
        .get(format!("{base}{loc}"))
        .header(header::COOKIE, &cookie_hdr)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !second_get.contains("Backup dispatched in background"),
        "one-time flash must be consumed so reload does not replay"
    );

    // 5. Upload benchmark policy rejection + history endpoint (`GET /api/storage/benchmark-upload/history`).
    let rej: serde_json::Value = no_redir
        .post(format!("{base}/api/storage/benchmark-upload"))
        .header(header::ORIGIN, &base)
        .header(header::COOKIE, &cookie_hdr)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "payload_mib": 1,
            "profile_b_smb_transport_encryption": "auto_in_tailscale"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rej["ok"], false, "OfflineLan must reject auto_in_tailscale");

    let ok_bench: serde_json::Value = no_redir
        .post(format!("{base}/api/storage/benchmark-upload"))
        .header(header::ORIGIN, &base)
        .header(header::COOKIE, &cookie_hdr)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "payload_mib": 1
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_bench["ok"], true, "local benchmark should succeed");

    let hist: serde_json::Value = no_redir
        .get(format!("{base}/api/storage/benchmark-upload/history"))
        .header(header::COOKIE, &cookie_hdr)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hist["ok"], true);
    assert_eq!(hist["history"].as_array().map(Vec::len), Some(1));

    handle.abort();

    // 6. Unauthenticated loopback router hides Sign Out form.
    let cat2 = CatalogStore::open(&data_dir.join("catalog2.db")).unwrap();
    let open_state = Arc::new(AppState::new(cfg, cat2, cfg_path));
    let open_router = build_router(open_state);
    let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_addr = open_listener.local_addr().unwrap();
    let open_handle = tokio::spawn(async move {
        let _ = axum::serve(open_listener, open_router).await;
    });
    let open_html = no_redir
        .get(format!("http://{open_addr}/"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        !open_html.contains(r#"action="/logout""#),
        "unauthenticated loopback mode must not show Sign Out button"
    );
    open_handle.abort();
}

#[tokio::test]
async fn an_upload_benchmark_is_recorded_after_the_page_was_closed() {
    let (_base, state, handle, dir) = spawn_test_web(None).await;
    let storage = dir.path().join("storage");
    std::fs::create_dir_all(&storage).unwrap();
    let mut cfg = state.config_snapshot();
    cfg.network_profile = NetworkProfile::OfflineLan;
    cfg.storage.local_path = Some(storage);
    cfg.storage.smb_unc = None;
    *state.config.lock().unwrap() = Arc::new(cfg);

    let request: StorageBenchmarkRequest = serde_json::from_value(serde_json::json!({
        "csrf_token": state.csrf_token,
        "payload_mib": 1,
        "smb_password_once": "unused"
    }))
    .unwrap();
    let answer = benchmark_storage_upload_handler(
        State(Arc::clone(&state)),
        HeaderMap::new(),
        Json(request),
    );
    // The server drops the handler when the browser goes away.
    assert!(
        tokio::time::timeout(Duration::ZERO, answer).await.is_err(),
        "the benchmark must still run"
    );
    let event = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let events = state
                .catalog
                .lock()
                .unwrap()
                .list_audit_events(None, 10)
                .unwrap();
            if let Some(event) = events
                .into_iter()
                .find(|e| e.action == "storage.ab_benchmark")
            {
                return event;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the result is in the history");
    let id = event.operation_id.to_string();
    assert!(state.catalog.lock().unwrap().has_run_profile(&id).unwrap());
    handle.abort();
}

#[tokio::test]
async fn checks_from_the_settings_record_time_and_load() {
    let (base, state, handle, dir) = spawn_test_web(None).await;
    let storage = dir.path().join("storage");
    std::fs::create_dir_all(&storage).unwrap();
    let mut cfg = state.config_snapshot();
    cfg.network_profile = NetworkProfile::OfflineLan;
    cfg.storage.local_path = Some(storage);
    cfg.storage.smb_unc = None;
    let mut broken = cfg.clone();
    broken.storage.local_path = Some(dir.path().join("missing").join("storage"));
    for (path, action) in [
        ("actions/worm-probe", "storage.worm_probe"),
        ("actions/test-upload", "storage.test_upload"),
    ] {
        for config in [&cfg, &broken] {
            *state.config.lock().unwrap() = Arc::new(config.clone());
            post_form(&state, format!("{base}/{path}?lang=en"), "").await;
        }
        let cat = state.catalog.lock().unwrap();
        let events: Vec<_> = cat
            .list_audit_events(None, 20)
            .unwrap()
            .into_iter()
            .filter(|e| e.action == action)
            .collect();
        assert_eq!(events.len(), 2, "{action}");
        for event in events {
            let id = event.operation_id.to_string();
            assert!(cat.has_run_profile(&id).unwrap(), "{action}: {event:?}");
        }
    }
    let page = reqwest::get(format!("{base}/history?lang=de&runs=all"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(page.contains("Löschschutz prüfen") && page.contains("Testdatei hochladen"));
    handle.abort();
}

#[tokio::test]
async fn login_blocks_cross_origin_before_rate_limit_and_cli_helper_includes_lzlab_pins() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");
    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        ..Default::default()
    };
    cfg.storage.local_path = Some(dir.path().join("nas"));
    cfg.storage.smb_unc = None;
    cfg.lzlab.binary_path = Some(PathBuf::from("/opt/lzlab/lzlab"));
    cfg.lzlab.expected_sha256 = Some("a".repeat(64));

    // 1. Shared CLI builder includes storage flags, engine, subdir, and LZLab pin flags.
    let cmd = build_restore_prepare_cli_command(
        &cfg,
        "DB2WORM",
        "ERP",
        false,
        Some("mssql:srv:1433::ERP"),
        "ERP_Recovered",
        true,
        None,
        "./restore-kit",
        true,
    );
    assert!(cmd.contains("db2worm-restore --local-dir"));
    assert!(cmd.contains("--engine mssql"));
    assert!(cmd.contains("--lzlab-bin '/opt/lzlab/lzlab'"));
    assert!(cmd.contains(&format!("--lzlab-sha256 '{}'", "a".repeat(64))));
    assert!(cmd.contains("--allow-overwrite"));

    // Codec badge formatting for 7z + .lzf and LZLab + .lzr
    let mut manifest = db2worm_core::BackupManifest {
        schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
        backup_id: db2worm_core::BackupId::new(),
        engine: DatabaseEngine::MsSql,
        database_name: "ERP".to_string(),
        backup_kind: db2worm_core::BackupKind::Full,
        is_copy_only: false,
        created_at_utc: Utc::now(),
        created_at_epoch: Utc::now().timestamp(),
        archive_file_name: "ERP_FULL.7z".to_string(),
        archive_size_bytes: 1024,
        archive_sha256: "b".repeat(64),
        original_file_name: "ERP.bak".to_string(),
        original_size_bytes: 2048,
        encrypted: true,
        header_encrypted: true,
        compression_level: 1,
        server_free_bytes: 10_000,
        worm_level_at_upload: db2worm_core::WormProtectionLevel::Verified,
        mssql_lsn: None,
        tool_version: "1.0.0".to_string(),
        source_id: None,
        pg_globals_status: None,
        archive_codec: Some(db2worm_core::ArchiveCodec::SevenZip),
        original_sha256: None,
        recovery_sidecar: Some(db2worm_core::RecoverySidecarMetadata {
            file_name: "ERP_FULL.7z.lzf".to_string(),
            size_bytes: 256,
            sha256: "c".repeat(64),
            format: db2worm_core::RecoverySidecarFormat::Lzrf01,
            parity_k: 32,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: db2worm_core::RecoveryProtectionStatus::Verified,
        }),
        lzlab_variant: None,
        worm_lock_until_utc: None,
        pg_pitr: None,
    };
    assert_eq!(
        format_manifest_codec_badge(Some(&manifest)),
        "7z + .lzf K32"
    );
    manifest.archive_codec = Some(db2worm_core::ArchiveCodec::LzLabV1);
    manifest.recovery_sidecar.as_mut().unwrap().format =
        db2worm_core::RecoverySidecarFormat::Lzlr01;
    manifest.recovery_sidecar.as_mut().unwrap().parity_k = 16;
    assert_eq!(
        format_manifest_codec_badge(Some(&manifest)),
        "LZLab (.lzl) + .lzr K16"
    );

    // 2. Cross-origin POST /login returns 403 BEFORE incrementing brute-force rate limit!
    let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
    let state = Arc::new(AppState::new_with_token(
        cfg,
        cat,
        cfg_path,
        Some("super-secret-admin-token-12345".to_string()),
    ));
    let router = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for _ in 0..12 {
        let resp = client
            .post(format!("{base}/login"))
            .header(header::ORIGIN, "https://evil.example")
            .header("sec-fetch-site", "cross-site")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("token=wrong&next=%2F")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "cross-site POST /login must be blocked with 403"
        );
    }
    // Legitimate same-origin login must NOT be rate-limited despite 12 cross-site attempts!
    let ok_login = client
        .post(format!("{base}/login"))
        .header(header::ORIGIN, &base)
        .header("sec-fetch-site", "same-origin")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body("token=super-secret-admin-token-12345&next=%2F")
        .send()
        .await
        .unwrap();
    assert_eq!(
        ok_login.status(),
        StatusCode::SEE_OTHER,
        "legitimate login must succeed without lockout from cross-origin attempts"
    );
    handle.abort();
}

#[tokio::test]
async fn wizard_disaster_plan_and_execute_carry_selected_storage_with_92_guard() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::TailscaleStrict,
        tailscale_target_ip: Some("100.64.0.10".to_string()),
        ..Default::default()
    };
    cfg.storage.smb_unc = Some(r"\\100.64.0.10\saved_share".to_string());
    cfg.storage.smb_username = Some("saved_ro".to_string());
    cfg.storage.local_path = None;
    cfg.storage.subdir = "DB2WORM".to_string();
    cfg.connections.push(DbmsConnectionConfig {
        id: "local-sql".to_string(),
        name: "Local SQL".to_string(),
        engine: DatabaseEngine::MsSql,
        host: "127.0.0.1".to_string(),
        port: Some(1433),
        instance_name: None,
        windows_auth: true,
        username: None,
        password_env: None,
        encrypt_connection: true,
        trust_server_certificate: true,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        enabled: true,
    });
    cfg.save(&cfg_path).unwrap();

    let cat = CatalogStore::open(&data_dir.join("catalog.db")).unwrap();
    let now = Utc::now();
    let manifest = db2worm_core::BackupManifest {
        schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
        backup_id: db2worm_core::BackupId::new(),
        engine: DatabaseEngine::PostgreSql,
        database_name: "DrAppDb".to_string(),
        backup_kind: db2worm_core::BackupKind::Full,
        is_copy_only: false,
        created_at_utc: now,
        created_at_epoch: now.timestamp(),
        archive_file_name: "DrAppDb_FULL.7z".to_string(),
        archive_size_bytes: 1024,
        archive_sha256: "b".repeat(64),
        original_file_name: "DrAppDb.dump".to_string(),
        original_size_bytes: 2048,
        encrypted: false,
        header_encrypted: false,
        compression_level: 1,
        server_free_bytes: 100_000,
        worm_level_at_upload: db2worm_core::WormProtectionLevel::Verified,
        mssql_lsn: None,
        tool_version: "1.0.0".to_string(),
        source_id: Some("postgres:127.0.0.1:5432:-:DrAppDb".to_string()),
        pg_globals_status: None,
        archive_codec: Some(db2worm_core::ArchiveCodec::SevenZip),
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: None,
        pg_pitr: None,
    };
    cat.record_backup(
        &cfg.storage.target_id,
        "DB2WORM/DrAppDb/FULL/DrAppDb_FULL.7z",
        &manifest,
    )
    .unwrap();

    let state = Arc::new(AppState::new(cfg, cat, cfg_path));
    let csrf = state.csrf_token.clone();
    let router = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let client = reqwest::Client::new();

    // 1. /api/wizard/disaster/plan reflects Wizard 3's overridden S3 storage in cli_command!
    let plan_resp: serde_json::Value = client
        .post(format!("{base}/api/wizard/disaster/plan"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "database": "DrAppDb",
            "engine": "postgresql",
            "source_id": "postgres:127.0.0.1:5432:-:DrAppDb",
            "source_worm_subdir": "DB2WORM",
            "target_database": "DrAppDb_Recovered",
            "storage_type": "s3",
            "s3_endpoint": "https://dr-minio.example.internal:9000",
            "s3_region": "eu-central-1",
            "s3_bucket": "dr-worm-bucket"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(plan_resp["ok"], true, "plan response: {plan_resp}");
    let cli_cmd = plan_resp["cli_command"].as_str().unwrap_or("");
    assert!(
        cli_cmd.contains("--s3-endpoint 'https://dr-minio.example.internal:9000'")
            && cli_cmd.contains("--s3-region 'eu-central-1'")
            && cli_cmd.contains("--s3-bucket 'dr-worm-bucket'"),
        "CLI command must use Wizard 3 selected S3 storage, got: {cli_cmd}"
    );
    assert!(
        !cli_cmd.contains("saved_share"),
        "CLI command must not leak old saved SMB share: {cli_cmd}"
    );

    // 2. /api/wizard/disaster/execute rejects unsaved SMB target without one-time password (#92).
    let smb_blocked: serde_json::Value = client
        .post(format!("{base}/api/wizard/disaster/execute"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "target_connection_id": "local-sql",
            "source_database": "DrAppDb",
            "target_database": "DrAppDb_Recovered",
            "storage_type": "smb",
            "network_profile": "offline_lan",
            "smb_unc": r"\\10.99.0.5\other_share",
            "smb_username": "dr_ro"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(smb_blocked["ok"], false);
    assert!(
        smb_blocked["summary"]
            .as_str()
            .unwrap_or("")
            .contains("#92"),
        "expected #92 SMB guard rejection, got: {smb_blocked}"
    );

    // 3. /api/wizard/disaster/execute rejects unsaved S3 target without one-time keys (#92).
    let s3_blocked: serde_json::Value = client
        .post(format!("{base}/api/wizard/disaster/execute"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "target_connection_id": "local-sql",
            "source_database": "DrAppDb",
            "target_database": "DrAppDb_Recovered",
            "storage_type": "s3",
            "network_profile": "offline_lan",
            "s3_endpoint": "https://dr-minio.example.internal:9000",
            "s3_bucket": "dr-worm-bucket"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(s3_blocked["ok"], false);
    assert!(
        s3_blocked["summary"].as_str().unwrap_or("").contains("#92"),
        "expected #92 S3 guard rejection, got: {s3_blocked}"
    );

    // 4. /api/wizard/disaster/execute rejects half-supplied S3 one-time credentials.
    let s3_half: serde_json::Value = client
        .post(format!("{base}/api/wizard/disaster/execute"))
        .header(header::ORIGIN, &base)
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "target_connection_id": "local-sql",
            "source_database": "DrAppDb",
            "target_database": "DrAppDb_Recovered",
            "storage_type": "s3",
            "network_profile": "offline_lan",
            "s3_endpoint": "https://dr-minio.example.internal:9000",
            "s3_bucket": "dr-worm-bucket",
            "s3_access_key_once": "ONLY_ACCESS_KEY"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(s3_half["ok"], false);
    assert!(
        s3_half["summary"]
            .as_str()
            .unwrap_or("")
            .contains("Access Key and Secret Key"),
        "expected paired S3 credentials error, got: {s3_half}"
    );

    handle.abort();
}

#[tokio::test]
async fn metrics_recovery_sheet_and_restore_chains_enforce_auth_and_redact_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    save_secret(&data_dir, "DB2WORM_SMB_PASSWORD", "VaultSmbTopSecret!99").unwrap();
    save_secret(&data_dir, "DB2WORM_7Z_PASSWORD", "Vault7zTopSecret!88").unwrap();

    let mut cfg = DaemonConfig {
        data_dir,
        ..Default::default()
    };
    cfg.server.server_name = "DR-<Prod>&01".to_string();
    cfg.storage.target_id = "nas".to_string();
    cfg.storage.smb_unc = Some(r"\\100.64.0.10\worm".to_string());
    cfg.storage.smb_username = Some("db2worm".to_string());
    cfg.storage.worm_lock_days = 30;
    let cfg_path = dir.path().join("db2worm.toml");
    cfg.save(&cfg_path).unwrap();

    let catalog = CatalogStore::open_in_memory().unwrap();
    let now = Utc::now();
    let manifest = db2worm_core::BackupManifest {
        schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
        backup_id: db2worm_core::BackupId::new(),
        engine: DatabaseEngine::MsSql,
        database_name: "erp_live".to_string(),
        backup_kind: BackupKind::Full,
        is_copy_only: false,
        created_at_utc: now - chrono::Duration::hours(2),
        created_at_epoch: (now - chrono::Duration::hours(2)).timestamp(),
        archive_file_name: "erp_live.7z".to_string(),
        archive_size_bytes: GIB,
        archive_sha256: "d".repeat(64),
        original_file_name: "erp_live.bak".to_string(),
        original_size_bytes: 2 * GIB,
        encrypted: true,
        header_encrypted: true,
        compression_level: 3,
        server_free_bytes: 100 * GIB,
        worm_level_at_upload: WormProtectionLevel::Verified,
        mssql_lsn: None,
        tool_version: "1.0.0-rc.22".to_string(),
        source_id: Some("mssql:sql01:1433:-:erp_live".to_string()),
        pg_globals_status: None,
        archive_codec: None,
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: None,
        pg_pitr: None,
    };
    catalog
        .record_backup("nas", "DB2WORM/erp_live/FULL/erp_live.7z", &manifest)
        .unwrap();

    let token = "metrics-admin-token-0123456789abcdef";
    let state = Arc::new(AppState::new_with_token(
        cfg,
        catalog,
        cfg_path,
        Some(token.to_string()),
    ));
    let router = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. /metrics rejects unauthenticated requests with plain 401 (even if Accept: text/html).
    let unauth_metrics = client
        .get(format!("{base}/metrics"))
        .header(header::ACCEPT, "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);

    // 2. /metrics succeeds with Bearer token and returns valid Prometheus metrics.
    let auth_metrics = client
        .get(format!("{base}/metrics"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(auth_metrics.status(), StatusCode::OK);
    assert!(
        auth_metrics
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("text/plain"))
    );
    let metrics_body = auth_metrics.text().await.unwrap();
    assert!(metrics_body.contains("db2worm_up 1"));
    assert!(metrics_body.contains("db2worm_backups_active_total 1"));
    assert!(metrics_body.contains("database=\"erp_live\""));
    assert!(!metrics_body.contains("VaultSmbTopSecret!99"));
    assert!(!metrics_body.contains("Vault7zTopSecret!88"));

    // 3. /export/recovery-sheet.md & .html require auth, redact secrets, include fingerprints & escape HTML.
    let unauth_sheet = client
        .get(format!("{base}/export/recovery-sheet.md"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_sheet.status(), StatusCode::UNAUTHORIZED);

    let md_resp = client
        .get(format!("{base}/export/recovery-sheet.md?lang=de"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(md_resp.status(), StatusCode::OK);
    let md_body = md_resp.text().await.unwrap();
    assert!(md_body.contains("Offline Disaster-Recovery-Notfallblatt"));
    assert!(md_body.contains("db2worm-restore"));
    assert!(md_body.contains("DB2WORM_7Z_PASSWORD"));
    assert!(!md_body.contains("VaultSmbTopSecret!99"));
    assert!(!md_body.contains("Vault7zTopSecret!88"));

    let html_resp = client
        .get(format!("{base}/export/recovery-sheet.html?lang=en"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html_body = html_resp.text().await.unwrap();
    assert!(html_body.contains("Offline Disaster Recovery Sheet"));
    assert!(html_body.contains("DR-&lt;Prod&gt;&amp;01"));
    assert!(!html_body.contains("VaultSmbTopSecret!99"));
    assert!(!html_body.contains("Vault7zTopSecret!88"));

    // 4. /restore renders the Backup Chains & WORM Lock Expiry overview card.
    let restore_resp = client
        .get(format!("{base}/restore?db=erp_live&lang=en"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(restore_resp.status(), StatusCode::OK);
    let restore_html = restore_resp.text().await.unwrap();
    assert!(restore_html.contains("section-chains"));
    assert!(restore_html.contains("All Backups and Their Deletion Lock"));
    assert!(restore_html.contains("/export/recovery-sheet.html"));

    handle.abort();
}

#[tokio::test]
async fn s3_ca_cert_key_verifier_and_config_rollback_web_roundtrip() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let ca_file = dir.path().join("custom-s3-ca.crt");
    std::fs::write(
        &ca_file,
        "-----BEGIN CERTIFICATE-----\nDUMMY\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::OfflineLan,
        tailscale_target_ip: None,
        ..Default::default()
    };
    cfg.server.server_name = "InitialServerName".to_string();
    cfg.storage.local_path = None;
    cfg.storage.smb_unc = None;
    cfg.storage.s3_endpoint = Some("https://s3.internal.test:9000".to_string());
    cfg.storage.s3_region = Some("eu-central-1".to_string());
    cfg.storage.s3_bucket = Some("worm-bucket".to_string());
    cfg.storage.s3_ca_cert_path = None;
    cfg.notify.webhook_urls =
        vec!["https://hooks.example.test/services/TOPSECRETTOKEN".to_string()];

    let cfg_path = dir.path().join("db2worm.toml");
    cfg.save(&cfg_path).unwrap();

    let catalog = CatalogStore::open_in_memory().unwrap();
    let token = "test-admin-token-config-rollback-012345";
    let state = Arc::new(AppState::new_with_token(
        cfg,
        catalog,
        cfg_path.clone(),
        Some(token.to_string()),
    ));
    let csrf = state.csrf_token.clone();
    let app = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();

    // 1. Save Settings with `s3_ca_cert_path` -> persists to db2worm.toml AND auto-captures snapshot of prior config!
    let save_resp = client
        .post(format!("{base}/settings/save"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("quota_gb", "2048"),
            ("retention_days", "35"),
            ("worm_lock_days", "30"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("network_profile", "offline_lan"),
            ("storage_type", "s3"),
            ("s3_endpoint", "https://s3.internal.test:9000"),
            ("s3_region", "eu-central-1"),
            ("s3_bucket", "worm-bucket"),
            ("s3_ca_cert_path", ca_file.to_str().unwrap()),
            ("subdir", "DB2WORM"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(save_resp.status(), StatusCode::OK);
    let saved_html = save_resp.text().await.unwrap();
    assert!(saved_html.contains("s3_ca_cert_path"));
    assert!(saved_html.contains("custom-s3-ca.crt"));
    assert!(saved_html.contains("id=\"section-config-history\""));
    assert!(saved_html.contains("id=\"active-archive-key-fp-wrap\""));
    assert_eq!(
        state.config_snapshot().storage.s3_ca_cert_path.as_deref(),
        Some(ca_file.as_path())
    );
    let snaps = crate::config_history::list_config_snapshots(&data_dir).unwrap();
    assert_eq!(
        snaps.len(),
        1,
        "saving modified settings must auto-capture a db2worm.toml snapshot"
    );

    // 1b. `/standby?lang=en` must not leak German placeholder wording.
    let restore_en = client
        .get(format!("{base}/standby?lang=en"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(restore_en.contains("placeholder=\"eazybusiness or *\""));
    assert!(!restore_en.contains("placeholder=\"eazybusiness oder *\""));

    // 2. `/setup` renders `s3_ca_cert_path` inputs, help tooltips, and Recovery-Key-Check verifier modal!
    let setup_html = client
        .get(format!("{base}/setup?lang=en"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(setup_html.contains("w1_s3_ca_cert_path"));
    assert!(setup_html.contains("w2_s3_ca_cert_path"));
    assert!(setup_html.contains("w3_s3_ca_cert_path"));
    assert!(setup_html.contains("id=\"w1-active-key-fp-wrap\""));
    assert!(setup_html.contains("custom-s3-ca.crt"));
    assert!(setup_html.contains("wiz-verify-key-dialog"));

    // 3. Anti-exfiltration guard (#92): swapping `s3_ca_cert_path` without one-time S3 keys is rejected!
    let other_ca = dir.path().join("attacker-ca.crt");
    let test_exfil: serde_json::Value = client
        .post(format!("{base}/api/storage/test"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "storage_type": "s3",
            "network_profile": "offline_lan",
            "s3_endpoint": "https://s3.internal.test:9000",
            "s3_region": "eu-central-1",
            "s3_bucket": "worm-bucket",
            "s3_ca_cert_path": other_ca.to_str().unwrap(),
            "subdir": "DB2WORM"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(test_exfil["ok"], serde_json::Value::Bool(false));
    assert!(
        test_exfil["summary"]
            .as_str()
            .unwrap_or("")
            .contains("differs from saved configuration")
    );

    // 4. Interactive in-memory Recovery-Key-Check Verifier (`/api/secrets/save` returns live fingerprint + `/api/secrets/verify-fingerprint`)
    let secret_pw = "SuperSecret-ArchiveKey!2026#XYZ";
    let save_secret_resp: serde_json::Value = client
        .post(format!("{base}/api/secrets/save"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "key": "DB2WORM_7Z_PASSWORD",
            "value": secret_pw
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(save_secret_resp["ok"], serde_json::Value::Bool(true));
    let expected_fp = compute_key_check_fingerprint(&SecretString::new(secret_pw.to_string()));
    assert_eq!(
        save_secret_resp["fingerprint"].as_str(),
        Some(expected_fp.as_str()),
        "saving DB2WORM_7Z_PASSWORD must return its 12-hex key-check fingerprint for live UI refresh"
    );
    assert!(
        !serde_json::to_string(&save_secret_resp)
            .unwrap()
            .contains(secret_pw)
    );

    // 4b. German config rollback error is localized cleanly.
    let bad_rb_de: serde_json::Value = client
        .post(format!("{base}/api/config/rollback"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::COOKIE, "db2worm_lang=de")
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "id": "does-not-exist-snap"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_rb_de["ok"], serde_json::Value::Bool(false));
    assert!(
        bad_rb_de["summary"]
            .as_str()
            .unwrap_or("")
            .starts_with("Rollback abgelehnt:")
    );

    // Other secrets and variables of the service cannot be guessed here.
    for key in ["DB2WORM_ADMIN_TOKEN", "DB2WORM_SMB_PASSWORD", "PATH"] {
        let refused = client
            .post(format!("{base}/api/secrets/verify-fingerprint"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-db2worm-csrf", &csrf)
            .json(&serde_json::json!({
                "csrf_token": csrf,
                "key_name": key,
                "candidate_secret": "guess"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{key}");
        let body: serde_json::Value = refused.json().await.unwrap();
        assert!(body["expected_fingerprint"].is_null(), "{body}");
    }

    let mismatch_resp: serde_json::Value = client
        .post(format!("{base}/api/secrets/verify-fingerprint"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "key_name": "DB2WORM_7Z_PASSWORD",
            "candidate_secret": "WrongPassphrase!123"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mismatch_resp["ok"], serde_json::Value::Bool(true));
    assert_eq!(mismatch_resp["configured"], serde_json::Value::Bool(true));
    assert_eq!(mismatch_resp["matched"], serde_json::Value::Bool(false));
    assert_ne!(
        mismatch_resp["expected_fingerprint"],
        mismatch_resp["candidate_fingerprint"]
    );
    let mismatch_str = serde_json::to_string(&mismatch_resp).unwrap();
    assert!(!mismatch_str.contains("WrongPassphrase!123"));
    assert!(!mismatch_str.contains(secret_pw));

    let match_resp: serde_json::Value = client
        .post(format!("{base}/api/secrets/verify-fingerprint"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "key_name": "DB2WORM_7Z_PASSWORD",
            "candidate_secret": secret_pw
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(match_resp["ok"], serde_json::Value::Bool(true));
    assert_eq!(match_resp["matched"], serde_json::Value::Bool(true));
    assert_eq!(
        match_resp["expected_fingerprint"],
        match_resp["candidate_fingerprint"]
    );
    assert!(
        !serde_json::to_string(&match_resp)
            .unwrap()
            .contains(secret_pw)
    );

    // 5. Config History redacted diff preview + 1-click Rollback restores prior config & updates live AppState!
    let diff_resp: serde_json::Value = client
        .get(format!("{base}/api/config/history/{}/diff", snaps[0].id))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(diff_resp["ok"], serde_json::Value::Bool(true));
    assert_eq!(diff_resp["has_changes"], serde_json::Value::Bool(true));
    let diff_json_str = serde_json::to_string(&diff_resp).unwrap();
    assert!(!diff_json_str.contains("TOPSECRETTOKEN"));

    let rb_resp: serde_json::Value = client
        .post(format!("{base}/api/config/rollback"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "id": snaps[0].id
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rb_resp["ok"], serde_json::Value::Bool(true));
    assert_eq!(state.config_snapshot().storage.s3_ca_cert_path, None);
    assert_eq!(state.config_snapshot().storage.quota_gb, 4096);
    assert_eq!(
        DaemonConfig::load(&cfg_path)
            .unwrap()
            .storage
            .s3_ca_cert_path,
        None
    );
    let snaps_after = crate::config_history::list_config_snapshots(&data_dir).unwrap();
    assert_eq!(snaps_after.len(), 2);
    assert_eq!(snaps_after[0].reason, "pre-rollback");

    handle.abort();
}

#[test]
fn resolve_absolute_config_path_display_resolves_relative_and_strips_win_verbatim() {
    let rel = resolve_absolute_config_path_display(std::path::Path::new("db2worm.toml"));
    assert!(
        std::path::Path::new(&rel).is_absolute(),
        "relative config path must resolve to absolute path for PostgreSQL archive_command, got '{rel}'"
    );
    assert!(rel.ends_with("db2worm.toml"));
    assert!(!rel.starts_with(r"\\?\"));

    let dir = tempfile::tempdir().unwrap();
    let real_cfg = dir.path().join("db2worm.toml");
    std::fs::write(&real_cfg, "").unwrap();
    let canon = resolve_absolute_config_path_display(&real_cfg);
    assert!(std::path::Path::new(&canon).is_absolute());
    assert!(canon.ends_with("db2worm.toml"));
    assert!(!canon.starts_with(r"\\?\"));
}

#[tokio::test]
async fn tailscale_direct_guard_banners_diagnose_and_one_click_upload_apply_work() {
    let dir = tempfile::tempdir().unwrap();
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let cfg_path = dir.path().join("db2worm.toml");
    let mut cfg = DaemonConfig {
        data_dir: data_dir.clone(),
        network_profile: NetworkProfile::TailscaleStrict,
        tailscale_target_ip: Some("100.64.0.10".to_string()),
        ..Default::default()
    };
    cfg.storage.vendor_profile = NasVendorProfile::SynologyWriteOnce;
    cfg.storage.smb_unc = Some(r"\\100.64.0.10\sqlbackup".to_string());
    cfg.storage.smb_username = Some("sqlbackup".to_string());
    cfg.storage.smb_parallel_streams = 4;
    cfg.storage.smb_adaptive_large_mtu = true;
    cfg.storage.smb_transport_encryption = SmbTransportEncryption::Required;
    cfg.jobs.push(BackupJobConfig {
        enabled: false,
        ..Default::default()
    });
    cfg.save(&cfg_path).unwrap();

    // Persist an observed DERP relay snapshot so Dashboard and Settings render the DERP warning banners!
    crate::pipeline::save_observed_tailscale_link_state(
        &data_dir,
        &crate::pipeline::ObservedTailscaleLinkState {
            checked_at_utc: Utc::now(),
            target_ip: "100.64.0.10".to_string(),
            target_peer_hostname: Some("backup-nas".to_string()),
            link_mode_label: "DERP Relay (fra)".to_string(),
            is_direct: false,
            is_relayed: true,
            derp_region: Some("fra".to_string()),
            direct_endpoint: None,
            require_direct_link: false,
        },
    );

    let token = "direct-guard-test-token-123456";
    let state = Arc::new(AppState::new_with_token(
        cfg,
        CatalogStore::open(&data_dir.join("catalog.db")).unwrap(),
        cfg_path.clone(),
        Some(token.to_string()),
    ));
    let csrf = state.csrf_token.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = build_router(Arc::clone(&state));
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{addr}");

    // 1. Dashboard renders BOTH the DERP Relay warning banner AND proactive WORM Probe notice!
    let dash_de = client
        .get(format!("{base}/?lang=de"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_de.contains("Umweg (DERP-Relay)"));
    assert!(dash_de.contains("#tailscale-direct-panel"));
    assert!(dash_de.contains("run-worm-test"));
    assert!(dash_de.contains("/actions/worm-probe"));

    // 2. Settings renders Direct-UDP guard panel, observed DERP badge, and WORM Probe notice!
    let settings_en = client
        .get(format!("{base}/settings?lang=en"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(settings_en.contains("id=\"tailscale-direct-panel\""));
    assert!(settings_en.contains("id=\"tailscale_require_direct\""));
    assert!(settings_en.contains("DERP Relay (fra)"));
    assert!(settings_en.contains("id=\"settings-worm-probe-notice\""));

    // 3. `/api/network/tailscale-diagnose` enforces CSRF and handles OfflineLan cleanly.
    let diag_no_csrf = client
        .post(format!("{base}/api/network/tailscale-diagnose"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .json(&serde_json::json!({ "network_profile": "offline_lan" }))
        .send()
        .await
        .unwrap();
    assert_eq!(diag_no_csrf.status(), StatusCode::FORBIDDEN);

    let diag_off: serde_json::Value = client
        .post(format!("{base}/api/network/tailscale-diagnose"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "network_profile": "offline_lan",
            "lang": "de"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(diag_off["ok"], serde_json::Value::Bool(true));
    assert_eq!(
        diag_off["diagnostics"]["status"].as_str(),
        Some("offline_lan")
    );

    // 4. `/api/storage/benchmark-upload/apply` validates inputs (with correlated operation_id + next_step),
    // saves atomically & snapshots config!
    let apply_bad = client
        .post(format!("{base}/api/storage/benchmark-upload/apply"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "smb_parallel_streams": 99
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(apply_bad.status(), StatusCode::BAD_REQUEST);
    let apply_bad_json: serde_json::Value = apply_bad.json().await.unwrap();
    assert_eq!(apply_bad_json["ok"], serde_json::Value::Bool(false));
    assert!(
        apply_bad_json["operation_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "error response must include correlated operation_id"
    );
    assert!(
        apply_bad_json["next_step"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "error response must include actionable next_step"
    );

    let apply_ok: serde_json::Value = client
        .post(format!("{base}/api/storage/benchmark-upload/apply"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .json(&serde_json::json!({
            "csrf_token": csrf,
            "smb_parallel_streams": 1,
            "smb_adaptive_large_mtu": false,
            "smb_transport_encryption": "auto_in_tailscale",
            "lang": "de"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(apply_ok["ok"], serde_json::Value::Bool(true));
    assert_eq!(apply_ok["smb_parallel_streams"].as_u64(), Some(1));
    assert_eq!(apply_ok["smb_adaptive_large_mtu"].as_bool(), Some(false));
    assert_eq!(
        apply_ok["smb_transport_encryption"].as_str(),
        Some("auto_in_tailscale")
    );
    let saved = DaemonConfig::load(&cfg_path).unwrap();
    assert_eq!(saved.storage.smb_parallel_streams, 1);
    assert!(!saved.storage.smb_adaptive_large_mtu);
    assert_eq!(
        saved.storage.smb_transport_encryption,
        SmbTransportEncryption::AutoInTailscale
    );

    // 5. Saving `tailscale_require_direct = true` via `/settings/save` persists to TOML!
    let save_resp = client
        .post(format!("{base}/settings/save"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-db2worm-csrf", &csrf)
        .form(&[
            ("csrf_token", csrf.as_str()),
            ("locale", "de"),
            ("theme", "light"),
            ("mode", "test"),
            ("quota_gb", "4096"),
            ("retention_days", "35"),
            ("worm_lock_days", "30"),
            ("full_hour_utc", "1"),
            ("full_minute_utc", "5"),
            ("log_interval_minutes", "10"),
            ("network_profile", "tailscale_strict"),
            ("tailscale_target_ip", "100.64.0.10"),
            ("tailscale_require_direct_present", "1"),
            ("tailscale_require_direct", "true"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(save_resp.status(), StatusCode::OK);
    let save_html = save_resp.text().await.unwrap();
    assert!(
        save_html.contains("Einstellungen gespeichert")
            || save_html.contains("Settings saved successfully"),
        "expected settings save confirmation, got snippet: {}",
        save_html.chars().take(300).collect::<String>()
    );
    assert!(
        DaemonConfig::load(&cfg_path)
            .unwrap()
            .tailscale_require_direct
    );

    // 6. Confirming WORM probe & restoring Direct Tailscale link clears BOTH banners from Dashboard!
    crate::executor::save_observed_worm_level(
        &data_dir,
        &saved.storage.target_id,
        WormProtectionLevel::Verified,
    );
    crate::pipeline::save_observed_tailscale_link_state(
        &data_dir,
        &crate::pipeline::ObservedTailscaleLinkState {
            checked_at_utc: Utc::now(),
            target_ip: "100.64.0.10".to_string(),
            target_peer_hostname: Some("backup-nas".to_string()),
            link_mode_label: "Direct (203.0.113.25:41641)".to_string(),
            is_direct: true,
            is_relayed: false,
            derp_region: None,
            direct_endpoint: Some("203.0.113.25:41641".to_string()),
            require_direct_link: true,
        },
    );
    let dash_after = client
        .get(format!("{base}/?lang=en"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!dash_after.contains("#section-worm-test"));
    assert!(!dash_after.contains("run-worm-test"));
    assert!(!dash_after.contains("detour (DERP relay)"));

    handle.abort();
}

#[test]
fn only_ip_literals_and_localhost_are_rebinding_safe_authorities() {
    for ok in [
        "localhost",
        "LocalHost:8742",
        "localhost.:8742",
        "127.0.0.1",
        "127.0.0.1:8742",
        "100.64.0.7:8742",
        "[::1]",
        "[::1]:8742",
        " localhost ",
    ] {
        assert!(is_rebinding_safe_authority(ok), "expected allowed: {ok}");
    }
    for bad in [
        "",
        "evil.example",
        "evil.example:8742",
        "localhost.evil.example",
        "127.0.0.1.evil.example",
        "xlocalhost",
        "[::1",
        "[::1]evil.example",
        "[evil.example]",
        "user@localhost",
    ] {
        assert!(!is_rebinding_safe_authority(bad), "expected blocked: {bad}");
    }
}

#[tokio::test]
async fn dns_rebinding_hosts_are_blocked_without_admin_token() {
    let client = reqwest::Client::new();
    let (base, _state, handle, _dir) = spawn_test_web(None).await;
    for path in ["/", "/settings", "/health", "/login", "/assets/app.js"] {
        let resp = client
            .get(format!("{base}{path}"))
            .header("host", "evil.example:8742")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::MISDIRECTED_REQUEST, "{path}");
        let body = resp.text().await.unwrap();
        assert!(body.contains("auth set --generate") && body.contains("op="));
        assert!(!body.contains("evil.example"));
    }
    let ok = client
        .get(format!("{base}/settings"))
        .header("host", "localhost:8742")
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    handle.abort();

    // With an admin token, proxies and Tailnet names keep working behind the login.
    let (base, _state, handle, _dir) = spawn_test_web(Some("host-guard-token-0123456789")).await;
    let named = |auth: bool| {
        let mut req = client
            .get(format!("{base}/settings"))
            .header("host", "backup.tailnet.ts.net");
        if auth {
            req = req.header("authorization", "Bearer host-guard-token-0123456789");
        }
        req.send()
    };
    assert_eq!(named(true).await.unwrap().status(), StatusCode::OK);
    assert_eq!(
        named(false).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    handle.abort();
}

#[tokio::test]
async fn wizards_keep_one_entry_per_server_and_preserve_customizations() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let client = reqwest::Client::new();
    let apply = |path: &'static str, host: &'static str| {
        client
            .post(format!("{base}/api/wizard/{path}/apply"))
            .json(&serde_json::json!({
                "csrf_token": state.csrf_token,
                "engine": "mssql",
                "host": host,
                "username": "backup",
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": "/tmp/db2worm-wizard-test",
                "encrypt_archives": false,
                "selection_mode": "all_non_system",
                "confirm_worm_locked_space": true,
                "source_database": "shop",
            }))
            .send()
    };
    for host in ["sql-a", "sql-b", "sql-c"] {
        let body: serde_json::Value = apply("backup", host).await.unwrap().json().await.unwrap();
        assert_eq!(body["ok"], true, "{body}");
    }
    let cfg = state.config_snapshot();
    let mut ids: Vec<_> = cfg
        .jobs
        .iter()
        .map(|j| (j.id.clone(), j.connection_id.clone()))
        .collect();
    ids.sort();
    assert_eq!(ids.len(), 3, "every server keeps its own job: {ids:?}");
    assert_eq!(ids[0].0, "wizard-backup-job");
    assert!(
        ids.iter()
            .all(|(id, _)| id.starts_with("wizard-backup-job"))
    );
    let names: std::collections::BTreeSet<_> = cfg.jobs.iter().map(|j| j.name.clone()).collect();
    assert_eq!(names.len(), 3);

    // Re-running for sql-b updates its own job and keeps customized options.
    let mut custom = cfg.clone();
    let b_conn = custom
        .connections
        .iter()
        .find(|c| c.host == "sql-b")
        .unwrap()
        .id
        .clone();
    for job in custom.jobs.iter_mut().filter(|j| j.connection_id == b_conn) {
        job.name = "Shop nightly".to_string();
        job.compression.level = 7;
        job.options.ignore_offline_databases = !job.options.ignore_offline_databases;
    }
    let before = custom
        .jobs
        .iter()
        .find(|j| j.connection_id == b_conn)
        .unwrap()
        .clone();
    state.replace_config(custom);
    let body: serde_json::Value = apply("backup", "sql-b")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["ok"], true, "{body}");
    let after = state.config_snapshot();
    assert_eq!(after.jobs.len(), 3);
    let job_b = after
        .jobs
        .iter()
        .find(|j| j.connection_id == b_conn)
        .unwrap();
    assert_eq!(job_b.id, before.id);
    assert_eq!(job_b.name, "Shop nightly");
    assert_eq!(job_b.compression.level, 7);
    assert_eq!(
        job_b.options.ignore_offline_databases,
        before.options.ignore_offline_databases
    );

    // The next server gets its own password key; saved servers expose theirs to the wizard form.
    assert_eq!(
        next_free_db_password_key(&after, DEFAULT_DB_PASSWORD_KEY),
        "DB2WORM_DB_PASSWORD_2"
    );
    let mut with_hotspare = after.clone();
    with_hotspare.connections[0].windows_auth = false;
    with_hotspare.connections[0].password_env = Some(DEFAULT_HOTSPARE_PASSWORD_KEY.to_string());
    assert_eq!(
        next_free_db_password_key(&with_hotspare, DEFAULT_HOTSPARE_PASSWORD_KEY),
        "DB2WORM_HOTSPARE_DB_PASSWORD_2"
    );
    let html = client
        .get(format!("{base}/setup"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.contains(r#"data-next-db-pw-key="DB2WORM_DB_PASSWORD_2""#));
    assert!(html.contains(r#"data-host="sql-b""#));

    for host in ["spare-a", "spare-b", "spare-a"] {
        let body: serde_json::Value = apply("hotspare", host).await.unwrap().json().await.unwrap();
        assert_eq!(body["ok"], true, "{body}");
    }
    let tasks = state.config_snapshot().restore_tasks;
    assert_eq!(tasks.len(), 2);
    assert_ne!(tasks[0].target_connection_id, tasks[1].target_connection_id);
    handle.abort();
}

#[test]
fn wizard_ids_never_collide_with_unrelated_entries() {
    let mut cfg = DaemonConfig::default();
    assert_eq!(wizard_backup_job_id(&cfg, "a"), "wizard-backup-job");
    let job = |id: &str, conn: &str| BackupJobConfig {
        id: id.to_string(),
        connection_id: conn.to_string(),
        ..Default::default()
    };
    // A hand-made job for the same connection is not a wizard job and stays untouched.
    cfg.jobs = vec![
        job("nightly", "a"),
        job("wizard-backup-jobs", "a"),
        job("Wizard-Backup-Job", "b"),
        job("wizard-backup-job-a", "c"),
    ];
    assert_eq!(wizard_backup_job_id(&cfg, "a"), "wizard-backup-job-a-2");
    assert_eq!(wizard_backup_job_id(&cfg, "B"), "Wizard-Backup-Job");
    assert_eq!(wizard_backup_job_id(&cfg, "c"), "wizard-backup-job-a");
}

#[tokio::test]
async fn postgres_names_stay_case_sensitive_and_connection_paths_can_be_cleared() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let client = reqwest::Client::new();
    let post = |path: &'static str, body: String| {
        client
            .post(format!("{base}{path}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
    };
    let csrf = state.csrf_token.clone();
    let conn = |extra: &str| {
        format!(
            "csrf_token={csrf}&editing_id=pg-main&name=PG&engine=postgresql&host=127.0.0.1&username=postgres{extra}"
        )
    };
    post(
        "/settings/connections/save",
        conn("&ca_cert_path=%2Fetc%2Fssl%2Fpg.pem"),
    )
    .await
    .unwrap();
    let ca = || state.config_snapshot().connections[0].ca_cert_path.clone();
    assert_eq!(ca(), Some(PathBuf::from("/etc/ssl/pg.pem")));
    post("/settings/connections/save", conn("")).await.unwrap();
    assert!(ca().is_some(), "a missing field keeps the saved path");
    post("/settings/connections/save", conn("&ca_cert_path="))
        .await
        .unwrap();
    assert_eq!(ca(), None, "a submitted empty field clears the path");

    post(
        "/backup-jobs/save",
        format!(
            "csrf_token={csrf}&name=PG+Job&enabled=true&connection_id=pg-main&selection_mode=selected&selected_databases_csv=App%2Capp%2Capp&confirm_worm_locked_space=true"
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        state.config_snapshot().jobs[0].selected_databases,
        vec!["App".to_string(), "app".to_string()]
    );
    handle.abort();
}

#[tokio::test]
async fn failover_promotion_does_not_wait_for_running_backups() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = DaemonConfig {
        data_dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    let catalog = CatalogStore::open(&dir.path().join("catalog.db")).unwrap();
    let state = Arc::new(AppState::new(cfg, catalog, dir.path().join("db2worm.toml")));
    let _running_backup = state.coordinator.lanes().exclusive().await;

    let (urgent_tx, urgent_rx) = tokio::sync::oneshot::channel();
    let (queued_tx, mut queued_rx) = tokio::sync::oneshot::channel();
    let summary = |op_id| ActionRunSummary {
        operation_id: op_id,
        action: ScheduledAction::RestoreTest,
        succeeded_dbs: Vec::new(),
        failed_dbs: Vec::new(),
        preflight_warnings: Vec::new(),
        alert_decision: "none".to_string(),
        dead_man_pinged: false,
    };
    state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        "catalog:t".to_string(),
        move |_, op_id| async move {
            let _ = queued_tx.send(());
            summary(op_id)
        },
    );
    state.coordinator.spawn_urgent_task(
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        "promote:t".to_string(),
        move |_, op_id| async move {
            let _ = urgent_tx.send(());
            summary(op_id)
        },
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), urgent_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(queued_rx.try_recv().is_err());
}

/// Production daemon with one MS SQL job whose server does not answer.
fn state_with_mssql_job(dir: &std::path::Path) -> Arc<AppState> {
    let mut job = crate::jobs::BackupJobConfig {
        id: "erp".to_string(),
        name: "ERP".to_string(),
        connection_id: "sql".to_string(),
        selected_databases: vec!["shop".to_string()],
        ..Default::default()
    };
    job.selection_mode = crate::jobs::DatabaseSelectionMode::Selected;
    job.compression.format = crate::jobs::ArchiveFormat::None;
    job.compression.encrypt = false;
    let worm = dir.join("worm");
    std::fs::create_dir_all(&worm).unwrap();
    let mut cfg = DaemonConfig {
        data_dir: dir.to_path_buf(),
        mode: OperatingMode::Production,
        network_profile: db2worm_core::NetworkProfile::OfflineLan,
        encrypt_archives: false,
        connections: vec![
            toml::from_str(
                "id = \"sql\"\nname = \"SQL\"\nengine = \"mssql\"\nhost = \"127.0.0.1\"\nport = 1\nusername = \"sa\"",
            )
            .unwrap(),
        ],
        jobs: vec![job],
        ..Default::default()
    };
    cfg.storage.local_path = Some(worm);
    let catalog = CatalogStore::open(&dir.join("catalog.db")).unwrap();
    Arc::new(AppState::new(cfg, catalog, dir.join("db2worm.toml")))
}

async fn wait_for_jobs(state: &AppState, finished: usize) -> Vec<crate::BackgroundJobStatus> {
    // A file backup on Windows first waits for a snapshot of the drive.
    for _ in 0..1200 {
        let jobs = state.coordinator.list_jobs_snapshot(20).jobs;
        if jobs.iter().filter(|j| j.finished_at_utc.is_some()).count() >= finished {
            return jobs;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!(
        "jobs did not finish: {:?}",
        state.coordinator.list_jobs_snapshot(20).jobs
    );
}

#[tokio::test]
async fn log_backup_runs_beside_a_full_and_is_repeated_for_busy_databases() {
    let dir = tempfile::tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let running_full = state.coordinator.lanes().enter(crate::Lane::Heavy).await;

    // The first FULL of this database may still be running: no error, no alert, a repetition.
    let log = state.coordinator.spawn_named_job(
        Arc::clone(&state),
        "erp".to_string(),
        ScheduledAction::Log,
    );
    wait_for_jobs(&state, 1).await;
    let summary = state.coordinator.job_status(log).unwrap().summary.unwrap();
    assert_eq!(summary.alert_decision, "postponed", "{summary:?}");
    assert!(summary.failed_dbs.is_empty());
    assert!(
        summary
            .preflight_warnings
            .iter()
            .any(|w| w.contains("shop"))
    );
    assert!(!dir.path().join("daemon_alert_state.json").exists());

    // The repetition starts by itself, and without a running FULL the real error shows up.
    drop(running_full);
    let jobs = wait_for_jobs(&state, 2).await;
    let repeated = jobs.iter().find(|j| j.operation_id != log).unwrap();
    assert_eq!(repeated.action, ScheduledAction::Log);
    assert_eq!(repeated.state, "failed");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(state.coordinator.list_jobs_snapshot(20).jobs.len(), 2);

    // A run of some databases is repeated for these only, even if the job is paused.
    let mut cfg = state.config_snapshot();
    cfg.jobs[0].enabled = false;
    state.replace_config(cfg);
    let running_full = state.coordinator.lanes().enter(crate::Lane::Heavy).await;
    state.coordinator.spawn_partial_job(
        Arc::clone(&state),
        "erp".to_string(),
        ScheduledAction::Log,
        vec!["shop".to_string()],
    );
    wait_for_jobs(&state, 3).await;
    drop(running_full);
    let jobs = wait_for_jobs(&state, 4).await;
    let partial = |j: &&crate::BackgroundJobStatus| j.job_name.as_deref() == Some("ERP (shop)");
    assert_eq!(jobs.iter().filter(partial).count(), 2, "{jobs:?}");
}

#[tokio::test]
async fn a_partial_run_leaves_the_other_databases_and_their_alerts_alone() {
    use db2worm_notify::{AlertState, ProblemKey, plan_scoped_alert_transition};
    let dir = tempfile::tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let mut cfg = state.config_snapshot();
    cfg.jobs[0].selected_databases = vec!["shop".to_string(), "Unicorn".to_string()];
    state.replace_config(cfg);
    let alerts = dir.path().join("daemon_alert_state.json");
    let scope = "job:erp:FullRegular";
    let shop_failed = [ProblemKey::new("shop", scope, "E_PRODUCER")];
    let now = Utc::now();
    let (_, open) =
        plan_scoped_alert_transition(&AlertState::default(), scope, &shop_failed, 6, now);
    open.save(&alerts).unwrap();

    // Neither replaces the other while both wait.
    let busy = state.coordinator.lanes().enter(crate::Lane::Heavy).await;
    let spawn = |db: &str| {
        state.coordinator.spawn_partial_job(
            Arc::clone(&state),
            "erp".to_string(),
            ScheduledAction::FullRegular,
            vec![db.to_string()],
        )
    };
    let partial = spawn("unicorn");
    assert_eq!(partial, spawn("unicorn"));
    let gone = spawn("dropped");
    let whole = state.coordinator.spawn_named_job(
        Arc::clone(&state),
        "erp".to_string(),
        ScheduledAction::FullRegular,
    );
    assert!(partial != whole && partial != gone);
    let _ = state
        .coordinator
        .cancel_job(&whole.to_string(), &state.catalog);
    drop(busy);
    wait_for_jobs(&state, 3).await;

    let job = state.coordinator.job_status(partial).unwrap();
    assert_eq!(job.job_name.as_deref(), Some("ERP (unicorn)"));
    let failed = job.summary.unwrap().failed_dbs;
    assert_eq!(failed.len(), 1, "{failed:?}");
    assert_eq!(failed[0].0, "Unicorn");
    let failed = state.coordinator.job_status(gone).unwrap().summary.unwrap();
    assert!(failed.failed_dbs[0].1.contains("named: dropped"));
    let sources: Vec<String> = AlertState::load(&alerts).unwrap().scoped[scope]
        .problems
        .iter()
        .map(|p| p.source.clone())
        .collect();
    assert_eq!(sources, ["shop", "Unicorn", "dropped"]);
}

#[tokio::test]
async fn the_choice_of_a_job_offers_only_backups_that_help() {
    let dir = tempfile::tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let router = build_router(Arc::clone(&state));
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    let page = async || {
        let url = format!("{base}/backup-jobs?run=erp&lang=en");
        reqwest::get(url).await.unwrap().text().await.unwrap()
    };
    let choose = async |fields: &str| {
        let url = format!("{base}/backup-jobs/run?lang=en");
        post_form(&state, url, &format!("id=erp&{fields}")).await
    };

    let first = page().await;
    assert!(
        first.contains("value=\"shop\" checked data-blocked-diff=\"Needs a full backup first.\"")
    );
    assert!(first.contains("No full backup yet"));
    for (fields, reason) in [
        (
            "kind=DIFF&database=shop",
            "shop: Needs a full backup first. Please choose FULL",
        ),
        ("kind=LOG&database=shop", "shop: Needs a full backup first."),
        ("kind=FULL", "at least one database"),
        ("kind=FULL&database=other", "not part of this backup job"),
        ("kind=NONE&database=shop", "choose FULL, DIFF or LOG"),
    ] {
        let answer = choose(fields).await;
        assert!(answer.contains("Nothing was started"), "{fields}");
        assert!(answer.contains("(op="), "{fields}");
        assert!(answer.contains(reason), "{fields}");
    }
    assert!(state.coordinator.list_jobs_snapshot(20).jobs.is_empty());

    // For "all databases" the page takes the daily list, without system databases.
    let mut cfg = state.config_snapshot();
    cfg.jobs[0].selection_mode = crate::jobs::DatabaseSelectionMode::AllNonSystem;
    state.replace_config(cfg.clone());
    assert!(page().await.contains("does not know the databases"));
    let mut known = crate::coverage::KnownDatabases::default();
    known.servers.insert(
        crate::coverage::server_key(&cfg.connections[0]),
        crate::coverage::KnownServer {
            checked_at_utc: Utc::now(),
            databases: vec!["master".to_string(), "crm".to_string()],
        },
    );
    known.save(dir.path()).unwrap();
    let listed = page().await;
    assert!(listed.contains("value=\"crm\"") && !listed.contains("value=\"master\""));

    // The whole job says why it has no DIFF or LOG.
    cfg.jobs[0].selection_mode = crate::jobs::DatabaseSelectionMode::Selected;
    cfg.jobs[0].schedule.log_enabled = false;
    cfg.jobs[0].options.copy_only = true;
    state.replace_config(cfg.clone());
    let copies = page().await;
    assert!(copies.contains("A DIFF cannot build on them"));
    assert!(copies.contains("switched off in this job"));
    let rejected = choose("kind=LOG&database=shop").await;
    assert!(rejected.contains("switched off in this job. Please choose FULL instead."));
    cfg.mode = OperatingMode::Test;
    state.replace_config(cfg.clone());
    assert!(page().await.contains("In test mode only full backups run"));
    cfg.jobs[0].selected_databases = vec!["master".to_string()];
    state.replace_config(cfg);
    assert!(page().await.contains("only have full backups"));

    assert!(
        choose("kind=FULL&database=master")
            .await
            .contains("FULL backup started for: master")
    );
    wait_for_jobs(&state, 1).await;
    handle.abort();
}

#[tokio::test]
async fn log_backup_of_a_job_with_os_scripts_keeps_waiting_for_the_full() {
    let dir = tempfile::tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let mut cfg = state.config_snapshot();
    cfg.jobs[0].scripts.enabled = true;
    cfg.jobs[0].scripts.before_backup_script = Some("/opt/mount.sh".to_string());
    state.replace_config(cfg);
    let running_full = state.coordinator.lanes().enter(crate::Lane::Heavy).await;
    let log = state.coordinator.spawn_named_job(
        Arc::clone(&state),
        "erp".to_string(),
        ScheduledAction::Log,
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(state.coordinator.job_status(log).unwrap().state, "queued");
    drop(running_full);
    wait_for_jobs(&state, 1).await;
}

#[test]
fn reconstruction_reports_manifests_it_could_not_import() {
    let diag = |path: &str, is_storage_error| db2worm_restore::ManifestDiagnostic {
        rel_path: path.to_string(),
        reason: "bad json".to_string(),
        is_storage_error,
    };
    assert_eq!(super::restore::describe_skipped_manifests(&[]), None);

    let one = super::restore::describe_skipped_manifests(&[diag("root/a.json", false)]).unwrap();
    assert!(one.starts_with("1 item(s) were not imported: root/a.json (bad json). Check"));

    let many: Vec<_> = (0..7)
        .map(|i| diag(&format!("root/{i}.json"), i == 6))
        .collect();
    let text = super::restore::describe_skipped_manifests(&many).unwrap();
    assert!(text.contains("root/4.json") && !text.contains("root/5.json"));
    assert!(text.contains("and 2 more") && text.contains("run the reconstruction again"));
}

async fn body_text(resp: Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn csrf_headers(state: &AppState) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("x-db2worm-csrf", state.csrf_token.parse().unwrap());
    headers
}

fn german() -> Query<UiParams> {
    Query(UiParams {
        lang: Some("de".to_string()),
        ..Default::default()
    })
}

#[tokio::test]
async fn utc_schedules_switch_to_local_time_on_request() {
    let dir = tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let mut cfg = state.config_snapshot();
    cfg.server.timezone = "Asia/Tokyo".to_string();
    state.replace_config(cfg);

    let jobs_page = |state: &Arc<AppState>| {
        backup_jobs_handler(State(Arc::clone(state)), HeaderMap::new(), german())
    };
    let before = body_text(jobs_page(&state).await.into_response()).await;
    assert!(before.contains("Auf Ortszeit umstellen"));
    assert!(before.contains("Alle Uhrzeiten: Asia/Tokyo"));

    let form = format!("csrf_token={}", state.csrf_token);
    let resp = switch_to_local_time_handler(
        State(Arc::clone(&state)),
        csrf_headers(&state),
        german(),
        form,
    )
    .await;
    assert!(
        body_text(resp)
            .await
            .contains("laufen jetzt in Ortszeit (Asia/Tokyo)")
    );
    // 01:05 UTC is 10:05 in Tokyo.
    let saved = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
    assert_eq!(saved.jobs[0].schedule.full_hour_utc, 10);
    assert_eq!(saved.schedule_zone_name(), "Asia/Tokyo");
    let after = body_text(jobs_page(&state).await.into_response()).await;
    assert!(!after.contains("Auf Ortszeit umstellen"));
    assert!(after.contains("täglich um 10:05 Uhr"));
}

#[test]
fn a_chosen_time_zone_is_checked_and_starts_new_servers_in_local_time() {
    let mut cfg = DaemonConfig::default();
    assert!(
        apply_time_zone(&mut cfg, "Mars/Base", Locale::En)
            .unwrap_err()
            .contains("Europe/Berlin")
    );
    apply_time_zone(&mut cfg, "europe/berlin", Locale::En).unwrap();
    assert_eq!(cfg.server.timezone, "Europe/Berlin");
    assert_eq!(schedule_clock_label(&cfg, Locale::De), "Ortszeit");

    // Existing backups keep running when they did until their owner switches them.
    let mut in_use = DaemonConfig {
        jobs: vec![crate::jobs::BackupJobConfig::default()],
        ..Default::default()
    };
    apply_time_zone(&mut in_use, "Europe/Berlin", Locale::En).unwrap();
    assert_eq!(schedule_clock_label(&in_use, Locale::De), "UTC");

    cfg.server.timezone = "Pacific/Auckland".to_string();
    assert_eq!(time_zone_options(&cfg)[0], "Pacific/Auckland");
}

#[test]
fn a_page_from_before_the_cutover_does_not_end_production() {
    use ModeChoice::*;
    const T: OperatingMode = OperatingMode::Test;
    const P: OperatingMode = OperatingMode::Production;
    for (current, shown, sent, confirmed, expected) in [
        (P, Some("test"), "test", false, Keep),
        (P, Some("test"), "test", true, Keep),
        (P, None, "test", true, Keep),
        (P, Some("production"), "production", false, Keep),
        (P, Some("production"), "test", false, UnconfirmedLeave),
        (P, Some("production"), "test", true, LeaveProduction),
        (T, Some("test"), "test", false, Keep),
        (T, Some("production"), "production", false, Keep),
        (T, Some("test"), "production", false, EnterProduction),
        (T, None, "production", false, EnterProduction),
    ] {
        assert_eq!(
            choose_mode(current, shown, sent, confirmed),
            expected,
            "{current:?} {shown:?} {sent} {confirmed}"
        );
    }
}

#[tokio::test]
async fn saving_the_settings_leaves_production_only_when_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let save = |shown: Option<&'static str>, confirm: bool| {
        let state = Arc::clone(&state);
        async move {
            let mut form = serde_json::json!({
                "csrf_token": state.csrf_token, "locale": "en", "theme": "light",
                "mode": "test", "quota_gb": "4096", "retention_days": "35",
                "worm_lock_days": "30", "full_hour_utc": "1", "full_minute_utc": "5",
                "log_interval_minutes": "10", "subdir": "DB2WORM",
                "local_path": state.config_snapshot().storage.local_path,
                "storage_type": "local", "mode_shown": shown,
            });
            if confirm {
                form["confirm_leave_production"] = "true".into();
            }
            let resp = save_settings_handler(
                State(Arc::clone(&state)),
                csrf_headers(&state),
                Query(UiParams::default()),
                Form(serde_json::from_value(form).unwrap()),
            )
            .await;
            let body = body_text(resp).await;
            (state.config_snapshot().mode, body)
        }
    };
    let (mode, body) = save(Some("test"), false).await;
    assert_eq!(mode, OperatingMode::Production);
    assert!(!body.contains("Not saved"), "the other settings are saved");
    let (mode, body) = save(Some("production"), false).await;
    assert_eq!(mode, OperatingMode::Production);
    assert!(body.contains("In test mode DB2WORM no longer makes DIFF and LOG backups"));
    assert_eq!(save(Some("production"), true).await.0, OperatingMode::Test);
}

#[tokio::test]
async fn a_database_can_stay_without_a_backup_on_purpose() {
    let dir = tempfile::tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let known = crate::coverage::KnownDatabases {
        servers: [(
            crate::coverage::server_key(&state.config_snapshot().connections[0]),
            crate::coverage::KnownServer {
                checked_at_utc: Utc::now(),
                databases: vec!["shop".to_string(), "old & <dusty>".to_string()],
            },
        )]
        .into(),
    };
    known.save(dir.path()).unwrap();
    let page = |state: Arc<AppState>| async move {
        let cfg = state.config_snapshot();
        render_settings_page_async(cfg, state, Locale::En, Theme::Light, String::new(), false)
            .await
            .0
    };
    let html = page(Arc::clone(&state)).await;
    assert!(html.contains("id=\"section-unsaved-databases\""));
    assert!(!html.contains("<dusty>"));

    let form = format!(
        "csrf_token={}&shown=sql%2Fold+%26+%3Cdusty%3E&ignored=sql%2Fold+%26+%3Cdusty%3E",
        state.csrf_token
    );
    let resp = save_ignored_databases_handler(
        State(Arc::clone(&state)),
        csrf_headers(&state),
        Query(UiParams::default()),
        form,
    )
    .await;
    assert!(resp.status().is_redirection());
    let saved = DaemonConfig::load(&dir.path().join("db2worm.toml")).unwrap();
    assert_eq!(saved.ignored_databases, ["sql/old & <dusty>"]);
    // The card stays, so that the decision can be taken back.
    let html = page(Arc::clone(&state)).await;
    assert!(html.contains("id=\"section-unsaved-databases\""));

    let refused = save_ignored_databases_handler(
        State(Arc::clone(&state)),
        HeaderMap::new(),
        Query(UiParams::default()),
        "shown=sql%2Fshop".to_string(),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_old_watcher_report_is_not_shown_as_ok() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let data_dir = state.config_snapshot().data_dir;
    std::fs::create_dir_all(&data_dir).unwrap();
    // Reports of an older watcher do not say when the contents were checked.
    for (days_ago, badge, contents_age, skipped, shown_age) in [
        (0, "OK", None, false, None),
        (0, "OK", Some(30), false, Some("oldest check 30 h ago")),
        (0, "OK", Some(80), false, Some("oldest check 3 days ago")),
        (0, "OK", None, true, Some("Contents are not checked")),
        (4, "Old report", None, false, None),
    ] {
        let checked_at = Utc::now() - chrono::Duration::days(days_ago);
        let mut report = serde_json::json!({ "checked_at_utc": checked_at, "healthy": true });
        if let Some(hours) = contents_age {
            let oldest = checked_at - chrono::Duration::hours(hours);
            report["oldest_check_at_utc"] = serde_json::json!(oldest);
        }
        if skipped {
            report["contents_not_checked"] = true.into();
        }
        std::fs::write(data_dir.join("watcher_status.json"), report.to_string()).unwrap();
        let page = reqwest::get(format!("{base}/?lang=en"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let details = page.split("id=\"watcher-details\"").nth(1).unwrap();
        let shown = details.split("class=\"badge").nth(1).unwrap();
        assert!(shown.split("</span>").next().unwrap().contains(badge));
        let details = details.split("DBMS CONNECTIONS").next().unwrap();
        match shown_age {
            Some(text) => assert!(details.contains(text), "{details}"),
            None => assert!(!details.contains("ontents")),
        }
    }
    handle.abort();
}

pub(super) fn stored_backup_manifest() -> db2worm_core::BackupManifest {
    let now = Utc::now();
    db2worm_core::BackupManifest {
        schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION_V2,
        backup_id: db2worm_core::BackupId::new(),
        engine: DatabaseEngine::PostgreSql,
        database_name: "shop".to_string(),
        backup_kind: db2worm_core::BackupKind::Full,
        is_copy_only: false,
        created_at_utc: now,
        created_at_epoch: now.timestamp(),
        archive_file_name: "shop_FULL.7z".to_string(),
        archive_size_bytes: 1024,
        archive_sha256: "b".repeat(64),
        original_file_name: "shop.dump".to_string(),
        original_size_bytes: 2048,
        encrypted: false,
        header_encrypted: false,
        compression_level: 1,
        server_free_bytes: 100_000,
        worm_level_at_upload: db2worm_core::WormProtectionLevel::Verified,
        mssql_lsn: None,
        tool_version: "1.0.0".to_string(),
        source_id: None,
        pg_globals_status: None,
        archive_codec: Some(db2worm_core::ArchiveCodec::SevenZip),
        original_sha256: None,
        recovery_sidecar: None,
        lzlab_variant: None,
        worm_lock_until_utc: None,
        pg_pitr: None,
    }
}

/// Accepts webhook calls and hands over each complete request.
async fn spawn_webhook_receiver() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/alert", listener.local_addr().unwrap());
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            while !raw.ends_with(b"}") {
                match sock.read(&mut chunk).await {
                    Ok(n) if n > 0 => raw.extend_from_slice(&chunk[..n]),
                    _ => break,
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = tx.send(String::from_utf8_lossy(&raw).into_owned());
        }
    });
    (url, rx)
}

async fn next_alert(rx: &mut tokio::sync::mpsc::UnboundedReceiver<String>) -> String {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("alert within 10 s")
        .unwrap()
}

#[tokio::test]
async fn the_wizards_only_count_channels_that_they_cannot_clear() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let has_email_alerts = || async {
        let page = reqwest::get(format!("{base}/setup")).await.unwrap();
        let html = page.text().await.unwrap();
        assert!(html.contains("const HAS_EMAIL_ALERTS = "));
        html.contains("const HAS_EMAIL_ALERTS = true;")
    };
    let mut cfg = state.config_snapshot();
    cfg.notify.webhook_urls = vec!["https://hooks.example.com/a".to_string()];
    cfg.notify.telegram = Some(TelegramConfig {
        chat_id: "1".to_string(),
        bot_token_env: DEFAULT_TELEGRAM_BOT_TOKEN_ENV.to_string(),
        bot_token: None,
        api_base_url: None,
    });
    state.replace_config(cfg.clone());
    assert!(!has_email_alerts().await);
    cfg.notify.smtp = Some(db2worm_notify::SmtpConfig {
        host: "mail.example.com".to_string(),
        port: 587,
        username: String::new(),
        password: None,
        from: "db2worm@example.com".to_string(),
        to: vec!["admin@example.com".to_string()],
        tls_mode: Default::default(),
    });
    state.replace_config(cfg);
    assert!(has_email_alerts().await);
    handle.abort();
}

#[tokio::test]
async fn weaker_worm_lock_needs_confirmation_and_alerts_on_the_previous_channels() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let (webhook_url, mut alerts) = spawn_webhook_receiver().await;
    let mut cfg = state.config_snapshot();
    cfg.storage.worm_lock_days = 30;
    cfg.notify.allow_insecure_local_urls = true;
    cfg.notify.webhook_urls = vec![webhook_url.clone()];
    cfg.save(&state.config_path).unwrap();
    state.replace_config(cfg);

    let client = reqwest::Client::new();
    let save = |days: &'static str, extra: Vec<(&'static str, &'static str)>| {
        let mut form = vec![
            ("csrf_token", state.csrf_token.as_str()),
            ("locale", "en"),
            ("theme", "light"),
            ("mode", "test"),
            ("full_minute_utc", "5"),
            ("quota_gb", "4096"),
            ("retention_days", "35"),
            ("worm_lock_days", days),
            ("full_hour_utc", "1"),
            ("log_interval_minutes", "10"),
        ];
        form.extend(extra);
        let req = client.post(format!("{base}/settings/save")).form(&form);
        async move {
            let resp = req.send().await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            resp.text().await.unwrap()
        }
    };
    let lock_days = || state.config_snapshot().storage.worm_lock_days;
    let weakened_events = || {
        let cat = state.catalog.lock().unwrap();
        cat.list_audit_events(None, 200)
            .unwrap()
            .iter()
            .filter(|e| e.action == "settings.worm_lock_weakened")
            .count()
    };

    // Before the first backup, any lock period can be chosen freely.
    save("20", vec![]).await;
    assert_eq!(lock_days(), 20);
    assert_eq!(weakened_events(), 0);

    {
        let target = state.config_snapshot().storage.target_id;
        let cat = state.catalog.lock().unwrap();
        cat.record_backup(
            &target,
            "DB2WORM/shop/FULL/shop_FULL.7z",
            &stored_backup_manifest(),
        )
        .unwrap();
    }

    // With backups, lowering it is refused until it is confirmed.
    let html = save("1", vec![]).await;
    assert!(html.contains("WORM lock lowered from 20 to 1 days"));
    assert_eq!(lock_days(), 20);
    assert_eq!(weakened_events(), 0);

    // The alert goes out although the same save removes the webhook.
    save(
        "1",
        vec![("confirm_worm_lock_weakened", "true"), ("webhook_urls", "")],
    )
    .await;
    assert_eq!(lock_days(), 1);
    assert!(state.config_snapshot().notify.webhook_urls.is_empty());
    assert_eq!(weakened_events(), 1);
    let alert = next_alert(&mut alerts).await;
    assert!(alert.contains("CRITICAL"), "{alert}");
    assert!(
        alert.contains("WORM lock lowered from 20 to 1 days"),
        "{alert}"
    );

    // Raising it needs no confirmation of this kind and sends nothing.
    save("30", vec![("confirm_worm_locked_space", "true")]).await;
    assert_eq!(lock_days(), 30);
    assert_eq!(weakened_events(), 1);

    // The setup wizard asks as well.
    let wizard = |confirmed: bool| {
        client
            .post(format!("{base}/api/wizard/backup/apply"))
            .json(&serde_json::json!({
                "csrf_token": state.csrf_token,
                "engine": "mssql",
                "host": "sql-a",
                "username": "backup",
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": "/tmp/db2worm-wizard-test",
                "encrypt_archives": false,
                "selection_mode": "all_non_system",
                "confirm_worm_locked_space": true,
                "worm_lock_days": 7,
                "confirm_worm_lock_weakened": confirmed,
                "webhook_urls": webhook_url,
            }))
            .send()
    };
    let refused: serde_json::Value = wizard(false).await.unwrap().json().await.unwrap();
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["worm_lock_confirm_required"], true, "{refused}");
    assert_eq!(lock_days(), 30);
    let accepted: serde_json::Value = wizard(true).await.unwrap().json().await.unwrap();
    assert_eq!(accepted["ok"], true, "{accepted}");
    assert_eq!(lock_days(), 7);
    // No channel existed before this change, so the new one is used.
    let alert = next_alert(&mut alerts).await;
    assert!(alert.contains("from 30 to 7 days"), "{alert}");

    // Restoring an older configuration with a shorter lock is reported too.
    save("30", vec![("confirm_worm_locked_space", "true")]).await;
    let rollback = |confirmed: bool| {
        client
            .post(format!("{base}/api/config/rollback"))
            .json(&serde_json::json!({
                "csrf_token": state.csrf_token,
                "confirm_worm_lock_weakened": confirmed,
            }))
            .send()
    };
    let refused: serde_json::Value = rollback(false).await.unwrap().json().await.unwrap();
    assert_eq!(refused["worm_lock_confirm_required"], true, "{refused}");
    assert_eq!(lock_days(), 30);
    let rolled_back: serde_json::Value = rollback(true).await.unwrap().json().await.unwrap();
    assert_eq!(rolled_back["ok"], true, "{rolled_back}");
    assert_eq!(lock_days(), 7);
    let alert = next_alert(&mut alerts).await;
    assert!(alert.contains("from 30 to 7 days"), "{alert}");
    handle.abort();
}

#[test]
fn worm_lock_weakening_covers_a_target_without_file_lock() {
    use db2worm_storage::NasVendorProfile::{
        GenericSmb, SynologyWriteOnce, TrueNas, UbiquitiUniFiEnas,
    };
    let with_profile = |profile| {
        let mut cfg = DaemonConfig::default();
        cfg.storage.vendor_profile = profile;
        cfg
    };
    let weaker = |before, after| {
        WormLockWeakening::between(&with_profile(before), &with_profile(after)).is_some()
    };
    assert!(weaker(SynologyWriteOnce, GenericSmb));
    assert!(weaker(UbiquitiUniFiEnas, TrueNas));
    assert!(!weaker(SynologyWriteOnce, UbiquitiUniFiEnas));
    assert!(!weaker(GenericSmb, TrueNas));
    let mut sftp = with_profile(SynologyWriteOnce);
    sftp.storage.sftp_host = Some("backup.example.test".to_string());
    assert!(WormLockWeakening::between(&with_profile(SynologyWriteOnce), &sftp).is_some());
}

#[test]
fn worm_lock_weakening_covers_the_s3_mode() {
    use db2worm_storage::S3ObjectLockMode::{Compliance, Governance};
    let with_mode = |mode, s3: bool| {
        let mut cfg = DaemonConfig::default();
        cfg.storage.s3_endpoint = s3.then(|| "https://s3.example.test".to_string());
        cfg.storage.s3_object_lock_mode = mode;
        cfg
    };
    let weaker = |before, after, s3| {
        WormLockWeakening::between(&with_mode(before, s3), &with_mode(after, s3))
            .map(|w| (w.describe(Locale::En), w.describe(Locale::De)))
    };
    for before in [None, Some(Compliance)] {
        let (en, de) = weaker(before, Some(Governance), true).unwrap();
        assert!(en.contains("Governance") && de.contains("Governance"));
        assert_eq!(weaker(before, Some(Governance), false), None);
    }
    assert_eq!(weaker(Some(Governance), Some(Governance), true), None);
    assert_eq!(weaker(Some(Governance), Some(Compliance), true), None);
    assert_eq!(weaker(None, Some(Compliance), true), None);
}

#[tokio::test]
async fn history_lists_runs_and_shows_the_steps_of_one() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let full_id = db2worm_core::OperationId::new();
    let log_id = db2worm_core::OperationId::new();
    let summary = |name: &str| {
        serde_json::json!({
            "action": "full_regular",
            "job_name": name,
            "started_at_utc": "2026-12-23T07:00:00Z",
            "duration_ms": 90_000,
            "state": "completed",
            "encrypted": true,
            "memory_total": 1000,
            "load": {"measured_ms": 90_000, "cpu_ms": 4_500_000.0, "cpu_max": 97.0, "mem_max": 600,
                     "disk_read_bytes": 0, "disk_write_bytes": 0, "net_in_bytes": 0, "net_out_bytes": 0},
            "steps": [
                {"phase": "sql_backup", "database": "shop", "start_ms": 0, "end_ms": 30_000, "bytes": 3_000_000_000u64},
                {"phase": "compressing", "database": "shop", "start_ms": 30_000, "end_ms": 90_000}
            ]
        })
        .to_string()
    };
    {
        let cat = state.catalog.lock().unwrap();
        for (id, is_log, name) in [(full_id, false, "Nightly <b>"), (log_id, true, "LogJob")] {
            cat.record_run_profile(&db2worm_catalog::RunProfileRow {
                operation_id: id.to_string(),
                started_at_utc: Utc::now(),
                is_log,
                is_backup: true,
                summary_json: summary(name),
                samples_json: "[]".to_string(),
            })
            .unwrap();
            cat.record_audit_event(&AuditEvent::success(id, "job.started", "started"))
                .unwrap();
        }
    }
    let client = reqwest::Client::new();
    let get = async |path: String| {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    };
    let (_, history) = get("/history?lang=de".to_string()).await;
    assert!(history.contains("Letzte Backups") && !history.contains("other-runs"));
    assert!(!history.contains("Nightly <b>") && history.contains("Nightly"));
    assert!(!history.contains("LogJob"));
    assert!(history.contains("30,0 s") && history.contains("1 min 00 s"));
    // Start and end, on this server in UTC.
    assert!(history.contains("2026-12-23 07:00</a>") && history.contains("2026-12-23 07:01</td>"));
    // The events of the run lead to it too.
    assert!(history.matches(&format!("/history/run/{full_id}")).count() >= 2);
    let (_, with_logs) = get("/history?lang=de&runs=all".to_string()).await;
    assert!(with_logs.contains("LogJob"));

    // A server with nothing but short syncs says that it hides them, and the link keeps the filter.
    let sync_id = db2worm_core::OperationId::new();
    let sync = serde_json::json!({
        "action": "restore_test",
        "kind": "standby",
        "job_name": "Hotspare Sync: erp",
        "started_at_utc": "2026-12-23T08:00:00Z",
        "duration_ms": 900,
        "state": "completed",
        "encrypted": false,
        "memory_total": 1000,
        "load": {"measured_ms": 0, "cpu_ms": 0.0, "cpu_max": 0.0, "mem_max": 0,
                 "disk_read_bytes": 0, "disk_write_bytes": 0, "net_in_bytes": 0, "net_out_bytes": 0},
        "steps": [{"phase": "reconstructing", "start_ms": 0, "end_ms": 900}]
    });
    state
        .catalog
        .lock()
        .unwrap()
        .record_run_profile(&db2worm_catalog::RunProfileRow {
            operation_id: sync_id.to_string(),
            started_at_utc: Utc::now(),
            is_log: true,
            is_backup: false,
            summary_json: sync.to_string(),
            samples_json: "[]".to_string(),
        })
        .unwrap();
    let sync_link = format!("/history/run/{sync_id}");
    let (_, hidden) = get("/history?lang=de&q=erp&outcome=failure".to_string()).await;
    let (_, others) = hidden.split_once("id=\"other-runs\"").unwrap();
    assert!(!others.contains(&sync_link));
    let toggle = others
        .split("href=\"")
        .skip(1)
        .find_map(|rest| {
            let url = rest.split('"').next().unwrap();
            url.contains("runs=all").then(|| url.replace("&#38;", "&"))
        })
        .expect("a link that shows the hidden runs");
    let toggle = toggle.split('#').next().unwrap().replace("&amp;", "&");
    assert!(toggle.contains("q=erp") && toggle.contains("outcome=failure"));
    let (_, shown) = get(toggle).await;
    assert!(shown.contains(&sync_link));
    // Filtering again keeps the runs that are shown.
    assert!(shown.contains("name=\"runs\" value=\"all\""));

    let restore_id = db2worm_core::OperationId::new();
    let restore = serde_json::json!({
        "action": "restore_test",
        "kind": "restore",
        "job_name": "Disaster Restore (shop)",
        "started_at_utc": "2026-12-23T08:00:00Z",
        "duration_ms": 90_000,
        "state": "completed",
        "encrypted": false,
        "memory_total": 1000,
        "load": {"measured_ms": 0, "cpu_ms": 0.0, "cpu_max": 0.0, "mem_max": 0,
                 "disk_read_bytes": 0, "disk_write_bytes": 0, "net_in_bytes": 0, "net_out_bytes": 0},
        "steps": [
            {"phase": "downloading", "database": "shop", "start_ms": 0, "end_ms": 20_000, "bytes": 5},
            {"phase": "restore_full", "database": "shop", "start_ms": 20_000, "end_ms": 90_000}
        ]
    });
    state
        .catalog
        .lock()
        .unwrap()
        .record_run_profile(&db2worm_catalog::RunProfileRow {
            operation_id: restore_id.to_string(),
            started_at_utc: Utc::now(),
            is_log: false,
            is_backup: false,
            summary_json: restore.to_string(),
            samples_json: "[]".to_string(),
        })
        .unwrap();
    let (_, history) = get("/history?lang=de".to_string()).await;
    let (backups, others) = history.split_once("id=\"other-runs\"").unwrap();
    let link = format!("/history/run/{restore_id}");
    assert!(!backups.contains(&link) && others.contains(&link));
    assert!(others.contains("Wiederherstellung <span class=\"muted\">shop</span>"));
    let (_, page) = get(format!("{link}?lang=de")).await;
    assert!(page.contains("Wiederherstellung · shop"));
    assert!(page.contains("Start: 2026-12-23 08:00 · Ende: 2026-12-23 08:01"));
    // Every step has its own start and end.
    assert!(page.contains("2026-12-23 08:00:20") && page.contains("2026-12-23 08:01:30"));
    assert!(page.contains("Vollsicherung einspielen") && page.contains("1 min 10 s"));
    assert!(page.contains("Suchen und herunterladen") && !page.contains("<span>Hochladen</span>"));

    let (status, page) = get(format!("/history/run/{full_id}?lang=de")).await;
    assert_eq!(status, 200);
    assert!(page.contains("Packen und verschlüsseln"));
    assert!(page.contains("100,0 MB/s"));
    assert!(page.contains("data-live=\"false\""));
    let (status, page) = get("/history/run/unknown?lang=en".to_string()).await;
    assert_eq!(status, 404);
    assert!(page.contains("No measurements"));
    handle.abort();
}

/// Standby server with a mirror of `erp` whose SQL Server does not answer. The storage holds a FULL
/// and two LOGs, starting at the returned time.
async fn standby_server() -> (
    String,
    Arc<AppState>,
    tokio::task::JoinHandle<()>,
    tempfile::TempDir,
    DateTime<Utc>,
) {
    let (base, state, handle, dir) = spawn_test_web(None).await;
    let worm = dir.path().join("worm");
    let mut cfg = state.config_snapshot();
    cfg.network_profile = db2worm_core::NetworkProfile::OfflineLan;
    cfg.server.role = ServerRole::Hotspare;
    cfg.server.timezone = "UTC".to_string();
    cfg.storage.local_path = Some(worm.clone());
    cfg.connections = vec![
        toml::from_str(
            "id = \"sql\"\nname = \"SQL\"\nengine = \"mssql\"\nhost = \"127.0.0.1\"\nport = 1\nusername = \"sa\"",
        )
        .unwrap(),
    ];
    cfg.restore_tasks = vec![RestoreMirrorTaskConfig {
        id: "mirror".to_string(),
        name: "ERP copy".to_string(),
        enabled: true,
        source_database: "erp".to_string(),
        source_worm_subdir: "DB2WORM".to_string(),
        target_connection_id: "sql".to_string(),
        restore_mode: RestoreMirrorMode::NoRecovery,
        ..Default::default()
    }];
    state.replace_config(cfg);

    let start: DateTime<Utc> = "2026-12-20T11:00:00Z".parse().unwrap();
    let backend = db2worm_storage::LocalStorageBackend::new(worm).unwrap();
    for (kind, name, hours, first, last) in [
        ("FULL", "erp_full.7z", 0, "100", "200"),
        ("LOG", "erp_log1.7z", 2, "200", "300"),
        ("LOG", "erp_log2.7z", 4, "300", "400"),
    ] {
        let archive = dir.path().join(name);
        std::fs::write(&archive, name).unwrap();
        let at = start + chrono::Duration::hours(hours);
        let (sha256, size) = db2worm_core::sha256_file(&archive).unwrap();
        let manifest: db2worm_core::BackupManifest = serde_json::from_value(serde_json::json!({
            "schema_version": db2worm_core::MANIFEST_SCHEMA_VERSION,
            "backup_id": db2worm_core::BackupId::new(),
            "engine": "mssql",
            "database_name": "erp",
            "backup_kind": kind,
            "is_copy_only": false,
            "created_at_utc": at,
            "created_at_epoch": at.timestamp(),
            "archive_file_name": name,
            "archive_size_bytes": size,
            "archive_sha256": sha256,
            "original_file_name": "erp.bak",
            "original_size_bytes": 1,
            "encrypted": true,
            "header_encrypted": true,
            "compression_level": 5,
            "server_free_bytes": 1,
            "worm_level_at_upload": "verified",
            "mssql_lsn": db2worm_core::MsSqlLsnMetadata {
                first_lsn: first.to_string(),
                last_lsn: last.to_string(),
                checkpoint_lsn: first.to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: name.to_string(),
                recovery_fork_id: "fork".to_string(),
                backup_start_utc: Some(at),
                // Writing a log takes a while. Only its start can be restored for sure.
                backup_finish_utc: Some(
                    at + chrono::Duration::minutes(if kind == "LOG" { 5 } else { 0 }),
                ),
                ..Default::default()
            },
            "tool_version": "1.0.0",
        }))
        .unwrap();
        db2worm_storage::upload_backup_atomic(&backend, "DB2WORM", &archive, &manifest)
            .await
            .unwrap();
    }
    let mut store = StandbyStateStore::default();
    store.upsert(crate::standby::StandbyDbState::empty(
        "mirror",
        "erp",
        "erp",
        "erp",
        DatabaseEngine::MsSql,
    ));
    store.save(&state.config_snapshot().data_dir).unwrap();
    (base, state, handle, dir, start)
}

async fn post_form(state: &AppState, url: String, fields: &str) -> String {
    reqwest::Client::new()
        .post(url)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("csrf_token={}&{fields}", state.csrf_token))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap()
}

#[tokio::test]
async fn emergency_page_stops_and_resumes_a_mirror_and_guides_after_the_takeover() {
    let (base, state, handle, _dir, _) = standby_server().await;
    let is_running = || state.config_snapshot().restore_tasks[0].enabled;
    let get = |path: &str| {
        let url = format!("{base}{path}");
        async move { reqwest::get(url).await.unwrap().text().await.unwrap() }
    };
    assert!(
        get("/standby?lang=en")
            .await
            .contains("Emergency: stop now")
    );
    // Without a mirror id the page shows the first one, an unknown id leads back.
    assert!(
        get("/standby/takeover?lang=de")
            .await
            .contains("Sofort anhalten")
    );
    assert!(
        get("/standby/takeover?task=nope&lang=en")
            .await
            .contains("section-standby")
    );

    // An online copy cannot take over as it is, but can go back to a point in time.
    let set_mode = |mode| {
        let mut cfg = state.config_snapshot();
        cfg.restore_tasks[0].restore_mode = mode;
        state.replace_config(cfg);
    };
    assert!(
        get("/standby/takeover?lang=en")
            .await
            .contains("takeover-newest")
    );
    set_mode(RestoreMirrorMode::Recovery);
    let online = get("/standby/takeover?lang=en").await;
    assert!(!online.contains("takeover-newest"));
    assert!(online.contains("id=\"takeover-form\"") && online.contains("choose \"Newest state\""));
    assert!(
        get("/standby?lang=en")
            .await
            .contains("Emergency: stop now")
    );
    set_mode(RestoreMirrorMode::NoRecovery);

    // A sync that has started or waits for its turn ends, too.
    let busy = state.coordinator.lanes().exclusive().await;
    post_form(&state, format!("{base}/restore/tasks/run"), "id=mirror").await;
    assert_eq!(
        state.coordinator.list_jobs_snapshot(5).running_count
            + state.coordinator.list_jobs_snapshot(5).queued_count,
        1
    );
    let stopped = post_form(
        &state,
        format!("{base}/standby/takeover/stop?lang=en"),
        "id=MIRROR",
    )
    .await;
    let job = wait_for_jobs(&state, 1).await.remove(0);
    assert_eq!(job.state, "cancelled");
    drop(busy);
    assert!(stopped.contains("No more backups are applied"));
    assert!(stopped.contains("Resume the mirror"));
    assert!(!is_running());
    assert!(get("/?lang=en").await.contains("The mirror is stopped."));
    post_form(
        &state,
        format!("{base}/standby/takeover/resume?lang=en"),
        "id=mirror",
    )
    .await;
    assert!(is_running());
    let gone = post_form(
        &state,
        format!("{base}/standby/takeover/stop?lang=en"),
        "id=nope",
    )
    .await;
    assert!(gone.contains("not found"));

    // Only a mirror with this option stops by itself.
    let op = OperationId::new();
    pause_mirror_after_corruption(&state, "mirror", op).await;
    assert!(is_running());
    let mut cfg = state.config_snapshot();
    cfg.restore_tasks[0].pause_on_corruption = true;
    state.replace_config(cfg);
    // The check that found the errors ends normally, a sync behind it does not start.
    let busy = state.coordinator.lanes().exclusive().await;
    let check =
        state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), "mirror".to_string(), true);
    let waiting =
        state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), "mirror".to_string(), false);
    pause_mirror_after_corruption(&state, "mirror", check).await;
    assert!(!is_running());
    let job_state = |op: OperationId| {
        let job = state.coordinator.job_status_by_str(&op.to_string());
        job.unwrap().state
    };
    assert_eq!(job_state(waiting), "cancelled");
    assert_eq!(job_state(check), "queued");
    drop(busy);

    let data_dir = state.config_snapshot().data_dir;
    let mut store = StandbyStateStore::load(&data_dir);
    let mut db = store.get("mirror", "erp").unwrap().clone();
    db.promoted_at_utc = Some(Utc::now());
    store.upsert(db);
    store.save(&data_dir).unwrap();
    let after = get("/standby/takeover?task=mirror&lang=en").await;
    assert!(after.contains("127.0.0.1,1") && after.contains("USE [erp];"));
    assert!(after.contains("Allow backups"));
    assert!(!after.contains("takeover-newest"));
    let allowed = post_form(
        &state,
        format!("{base}/standby/takeover/enable-backups?lang=en"),
        "id=mirror",
    )
    .await;
    assert!(allowed.contains("Create the backup job next"));
    assert_eq!(state.config_snapshot().server.role, ServerRole::Combined);
    handle.abort();
}

#[tokio::test]
async fn catching_up_before_a_takeover_can_be_given_up() {
    let (base, state, handle, _dir, _) = standby_server().await;
    let promote = |fields: &'static str| {
        post_form(
            &state,
            format!("{base}/restore/tasks/promote?lang=en"),
            fields,
        )
    };
    let count = |wanted: &str| {
        let jobs = state.coordinator.list_jobs_snapshot(20).jobs;
        jobs.iter().filter(|j| j.state == wanted).count()
    };
    let with_backups = "id=mirror&confirm_promote=true&catch_up=true";

    // Another job of the mirror takes long.
    let busy = crate::standby::STANDBY_LOCK.lock().await;
    let page = promote(with_backups).await;
    assert!(page.contains("id=\"takeover-cancel\""));
    assert!(
        crate::lanes::RETENTION_GATE.try_write().is_err(),
        "the archives must stay until they are applied"
    );
    // Whoever opens the page later sees the job, too.
    let reopened = reqwest::get(format!("{base}/standby/takeover?task=mirror&lang=en"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(reopened.contains("id=\"takeover-cancel\""));

    post_form(
        &state,
        format!("{base}/standby/takeover/stop?lang=en"),
        "id=mirror",
    )
    .await;
    wait_for_jobs(&state, 1).await;
    assert_eq!(count("cancelled"), 1);

    // Taking over without the newest backups does not wait for the download.
    promote(with_backups).await;
    let direct = promote("id=mirror&confirm_promote=true").await;
    assert!(!direct.contains("id=\"takeover-cancel\""));
    wait_for_jobs(&state, 2).await;
    assert_eq!((count("cancelled"), count("running")), (2, 1));
    drop(busy);
    wait_for_jobs(&state, 3).await;
    // There is no SQL Server behind this test.
    assert_eq!(count("failed"), 1);
    handle.abort();
}

#[tokio::test]
async fn timeline_shows_checked_states_and_plans_any_minute() {
    let (base, state, handle, _dir, start) = standby_server().await;
    let record = |hours: i64, passed: bool, summary: &str| db2worm_catalog::RestoreTestRecord {
        operation_id: OperationId::new(),
        database_name: "erp".to_string(),
        tested_at_utc: Utc::now(),
        target_point_in_time_utc: start + chrono::Duration::hours(hours),
        duration_secs: 1,
        files_restored: 1,
        checkdb_passed: passed,
        passed,
        summary: summary.to_string(),
        source_id: None,
    };
    {
        let cat = state.catalog.lock().unwrap();
        for test in [
            record(0, true, "passed"),
            record(2, false, "DBCC CHECKDB CORRUPTION DETECTED on 'erp'"),
            record(
                4,
                false,
                "Isolated restore / DBCC CHECKDB failed: disk full",
            ),
        ] {
            cat.record_restore_test(&test).unwrap();
        }
        // A check of a time that only a later log reaches says nothing about the start of this log.
        let mut at_the_end = record(4, true, "passed");
        at_the_end.target_point_in_time_utc += chrono::Duration::minutes(5);
        cat.record_restore_test(&at_the_end).unwrap();
        // The same name on another server.
        let mut elsewhere = record(4, true, "passed");
        elsewhere.source_id = Some("mssql:other:1433:-:erp".to_string());
        cat.record_restore_test(&elsewhere).unwrap();
    }
    let ask = |db: &str, stop_at: Option<&str>| {
        let request = reqwest::Client::new()
            .post(format!("{base}/api/standby/takeover/points"))
            .header("accept-language", "en")
            .json(&serde_json::json!({
                "csrf_token": state.csrf_token,
                "task_id": "mirror",
                "target_database": db,
                "stop_at": stop_at,
            }));
        async move {
            request
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }
    };
    let list = ask("ERP", None).await;
    assert_eq!(list["ok"], true, "{list}");
    let day = &list["days"][0];
    assert_eq!(day["day"], "2026-12-20");
    assert_eq!(day["log_count"], 2);
    assert_eq!(
        (&day["log_from"], &day["log_to"]),
        (&"13:00".into(), &"15:00".into())
    );
    let points: Vec<_> = day["points"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| format!("{} {} {}", p["time"], p["kind"], p["check"]).replace('"', ""))
        .collect();
    // The last check could not run, which says nothing about the database.
    assert_eq!(points, ["11:00 FULL ok", "13:00 LOG failed"]);
    assert_eq!(list["last_good"], "2026-12-20 11:00:00");

    let noon = ask("erp", Some("2026-12-20 12:00")).await;
    assert_eq!(noon["plan"]["reaches"], "2026-12-20 12:00:00 UTC");
    assert_eq!(noon["plan"]["files"], 2);
    let latest = ask("erp", Some("latest")).await;
    assert_eq!(latest["plan"]["files"], 3);
    for (db, stop_at) in [
        ("erp", Some("2026-12-20 10:00")),
        ("erp", Some("2026-12-24 10:00")),
        ("erp", Some("noon")),
        ("erp", Some(" ")),
        ("other", None),
    ] {
        let refused = ask(db, stop_at).await;
        assert_eq!(refused["ok"], false, "{db} {stop_at:?}: {refused}");
        assert!(refused["error"].as_str().unwrap().contains("(op="));
    }
    handle.abort();
}

#[tokio::test]
async fn going_back_needs_a_time_and_a_confirmation_and_stops_the_mirror_first() {
    let (base, state, handle, _dir, _) = standby_server().await;
    let url = format!("{base}/standby/takeover/point?lang=en");
    for (fields, expected) in [
        ("id=mirror&target_db=erp&stop_at=latest", "confirmation box"),
        (
            "id=mirror&target_db=erp&stop_at=&confirm_takeover=true",
            "choose a point in time",
        ),
        (
            "id=mirror&target_db=&stop_at=latest&confirm_takeover=true",
            "no longer exists here",
        ),
    ] {
        let page = post_form(&state, url.clone(), fields).await;
        assert!(page.contains(expected), "{expected}");
    }
    assert!(state.config_snapshot().restore_tasks[0].enabled);
    assert!(state.coordinator.list_jobs_snapshot(5).jobs.is_empty());

    post_form(
        &state,
        url,
        "id=mirror&target_db=erp&stop_at=2026-12-20+12%3A00&confirm_takeover=true",
    )
    .await;
    assert!(!state.config_snapshot().restore_tasks[0].enabled);
    let job = wait_for_jobs(&state, 1).await.remove(0);
    let (db, err) = job.summary.unwrap().failed_dbs.remove(0);
    assert_eq!(db, "erp");
    assert!(err.contains("nothing was changed"), "{err}");
    let page = reqwest::get(format!(
        "{base}/standby/takeover?task=mirror&op={}&lang=en",
        job.operation_id
    ))
    .await
    .unwrap()
    .text()
    .await
    .unwrap();
    assert!(page.contains("Not taken over"));

    // A backup source is never overwritten, not even through a stopped mirror.
    let mut cfg = state.config_snapshot();
    cfg.jobs = vec![crate::jobs::BackupJobConfig {
        id: "live".to_string(),
        enabled: true,
        connection_id: "sql".to_string(),
        selection_mode: crate::jobs::DatabaseSelectionMode::Selected,
        selected_databases: vec!["ERP".to_string()],
        ..Default::default()
    }];
    let refused = crate::executor::take_over_from_point(
        &cfg,
        &state.catalog,
        "mirror",
        &crate::standby::TakeoverRequest {
            target_database: "erp".to_string(),
            stop_at_utc: None,
        },
        OperationId::new(),
        None,
    )
    .await;
    assert!(!refused.target_touched);
    assert!(refused.error.unwrap().contains("is not overwritten"));

    // Without the newest backups there is no takeover, unless the operator clears the box.
    post_form(
        &state,
        format!("{base}/restore/tasks/promote?lang=en"),
        "id=mirror&confirm_promote=true&catch_up=true",
    )
    .await;
    let jobs = wait_for_jobs(&state, 2).await;
    assert!(
        jobs.iter()
            .all(|j| !j.summary.as_ref().unwrap().failed_dbs.is_empty())
    );
    let store = StandbyStateStore::load(&state.config_snapshot().data_dir);
    assert_eq!(store.get("mirror", "erp").unwrap().promoted_at_utc, None);
    handle.abort();
}

#[tokio::test]
async fn the_overview_shows_how_reliable_the_lzl_archives_are() {
    let (base, state, server, _dir) = spawn_test_web(None).await;
    let overview = || async {
        let page = reqwest::get(format!("{base}/?lang=en")).await.unwrap();
        page.text().await.unwrap()
    };
    // Without any .lzl archive there is nothing to say.
    assert!(!overview().await.contains("lzl-tile"));

    let mut cfg = state.config_snapshot();
    let mut job = crate::jobs::BackupJobConfig {
        enabled: true,
        ..Default::default()
    };
    job.compression.format = crate::jobs::ArchiveFormat::LzLab;
    cfg.jobs = vec![job];
    let data_dir = cfg.data_dir.clone();
    state.replace_config(cfg);
    assert!(overview().await.contains("Not checked yet"));

    std::fs::create_dir_all(&data_dir).unwrap();
    let store = |json: &str| {
        std::fs::write(data_dir.join(crate::lzl_health::LZL_HEALTH_FILE), json).unwrap();
    };
    store(
        r#"{"packed":{"count":12,"last_utc":null},"unpacked":{"count":3,"last_utc":null},"last_passed_utc":"2026-12-23T10:00:00Z"}"#,
    );
    let page = overview().await;
    assert!(page.contains("In order"));
    assert!(page.contains("12 packed and checked, 3 fully unpacked"));
    assert!(page.contains("Daily check passed: 2026-12-23"));

    let now = Utc::now().to_rfc3339();
    store(&format!(
        r#"{{"damages":[{{"file_name":"shop_FULL.lzl","kind":"repaired","seen_at_utc":"{now}","detail":"","is_reported":true}}]}}"#
    ));
    let page = overview().await;
    assert!(page.contains("Errors found"));
    assert!(page.contains("The archive shop_FULL.lzl was damaged on"));
    server.abort();
}

#[tokio::test]
async fn servers_page_shows_what_each_server_can_know() {
    let (base, state, handle, _dir, _) = standby_server().await;
    let get = |lang: &str| {
        let url = format!("{base}/servers?lang={lang}");
        async move { reqwest::get(url).await.unwrap().text().await.unwrap() }
    };
    let data_dir = state.config_snapshot().data_dir;
    let set_due = |hours: i64| {
        let mut store = StandbyStateStore::load(&data_dir);
        let mut db = store.get("mirror", "erp").unwrap().clone();
        let now = Utc::now();
        db.last_sync_utc = Some(now);
        db.covered_until_utc = Some(now - chrono::Duration::hours(1));
        db.newer_backup_expected_by_utc = Some(now + chrono::Duration::hours(hours));
        store.upsert(db);
        store.save(&data_dir).unwrap();
    };

    let fresh = get("en").await;
    assert!(fresh.contains(">Beta</span>") && fresh.contains("No backup yet"));
    assert!(fresh.contains("If this server itself fails, nobody notices."));
    assert!(fresh.contains("An alert reaches nobody right now"));
    assert!(fresh.contains("watcher_status_path"));
    assert!(!fresh.contains("Not visible from here"));

    set_due(5);
    let fine = get("de").await;
    assert!(fine.contains("Neue Sicherungen kommen an.") && fine.contains("Alarm, wenn bis"));
    set_due(-1);
    assert!(get("en").await.contains(">Silent</span>"));

    let report = |at: DateTime<Utc>, problems: &[&str]| {
        let json = serde_json::json!({
            "checked_at_utc": at,
            "healthy": problems.is_empty(),
            "problems": problems,
        });
        std::fs::write(data_dir.join("watcher_status.json"), json.to_string()).unwrap();
    };
    set_due(5);
    report(Utc::now(), &[]);
    assert!(get("en").await.contains("The stored backups are fine."));
    std::fs::write(
        data_dir.join("watcher_status.json"),
        serde_json::json!({
            "checked_at_utc": Utc::now(),
            "healthy": true,
            "contents_not_checked": true,
        })
        .to_string(),
    )
    .unwrap();
    let unchecked = get("en").await;
    assert!(unchecked.contains("does not check the contents"));
    assert!(!unchecked.contains("The stored backups are fine."));
    report(Utc::now(), &["broken archive"]);
    assert!(get("en").await.contains("It reports 1 problem(s)"));
    report(Utc::now() - chrono::Duration::days(4), &[]);
    assert!(get("en").await.contains(">Silent</span>"));
    let mut cfg = state.config_snapshot();
    cfg.watcher_status_path = Some(data_dir.join("missing.json"));
    cfg.notify.dead_man_switch_url = Some("https://hc-ping.com/x".to_string());
    state.replace_config(cfg);
    let unread = get("en").await;
    assert!(unread.contains("The report cannot be read right now."));
    assert!(unread.contains("the configured ping service notices"));
    assert!(!unread.contains("hc-ping.com"));

    // A server that only makes backups cannot see its standby server, and says why.
    let mut cfg = state.config_snapshot();
    cfg.server.role = ServerRole::Backup;
    cfg.restore_tasks.clear();
    state.replace_config(cfg);
    let main = get("en").await;
    assert!(main.contains("Not visible from here") && main.contains("Main server (this one)"));

    let mut cfg = state.config_snapshot();
    cfg.server.role = ServerRole::Hotspare;
    state.replace_config(cfg);
    assert!(get("en").await.contains("does not fetch the backups"));
    handle.abort();
}

#[tokio::test]
async fn a_standby_server_is_not_asked_to_switch_to_production() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let get = |path: &str| {
        let url = format!("{base}{path}");
        async move { reqwest::get(url).await.unwrap().text().await.unwrap() }
    };
    assert!(
        get("/settings?lang=en")
            .await
            .contains("Activate Production Directly")
    );
    assert!(get("/setup?lang=en").await.contains("id=\"hub-cutover\""));

    let mut cfg = state.config_snapshot();
    cfg.server.role = ServerRole::Hotspare;
    state.replace_config(cfg);
    let settings = get("/settings?lang=en").await;
    assert!(settings.contains("id=\"cutover-not-needed\""));
    assert!(!settings.contains("Activate Production Directly"));
    assert!(!settings.contains("Click to switch to production"));
    assert!(!get("/setup?lang=en").await.contains("id=\"hub-cutover\""));

    // A page opened earlier may still send the old form.
    for (lang, expected) in [
        ("en", "Nothing to switch here"),
        ("de", "nichts umzuschalten"),
    ] {
        let refused = post_form(
            &state,
            format!("{base}/actions/cutover?lang={lang}"),
            "direct_fresh_server=true&fresh_server_confirmed=true",
        )
        .await;
        assert!(refused.contains(expected));
    }
    assert_eq!(state.config_snapshot().mode, OperatingMode::Test);
    handle.abort();
}

#[tokio::test]
async fn files_page_saves_runs_restores_and_deletes_a_job() {
    let (base, state, handle, dir) = spawn_test_web(None).await;
    let source = dir.path().join("images");
    let storage = dir.path().join("nas");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::create_dir_all(&storage).unwrap();
    std::fs::write(source.join("a.jpg"), "picture").unwrap();
    let mut cfg = state.config_snapshot();
    cfg.network_profile = NetworkProfile::OfflineLan;
    cfg.storage.local_path = Some(storage);
    cfg.server.min_free_disk_gb = 0;
    state.replace_config(cfg);
    let get = |path: &str| {
        let url = format!("{base}{path}");
        async move { reqwest::get(url).await.unwrap().text().await.unwrap() }
    };
    let post = |action: &str, fields: String| {
        let url = format!("{base}/files/{action}?lang=en");
        let state = Arc::clone(&state);
        async move { post_form(&state, url, &fields).await }
    };

    let empty = get("/files?lang=de").await;
    assert!(empty.contains(">Beta</span>") && empty.contains("id=\"file-job-form\""));
    assert!(get("/backup-jobs?lang=en").await.contains("href=\"/files?"));
    assert!(get("/restore?lang=en").await.contains("href=\"/files?"));

    let form = |folder: &str, time: &str| {
        format!(
            "name={}&folders={}&exclude=*.tmp&start_time={}&weekdays=1&weekdays=5&full_every_days=14&format=seven_zip&enabled=true",
            percent_encode_query_value("Bilder & Belege"),
            percent_encode_query_value(folder),
            percent_encode_query_value(time),
        )
    };
    // A refused form keeps what was typed.
    let refused = post("save", form("images", "21:30")).await;
    assert!(refused.contains("Not saved") && refused.contains(">images</textarea>"));
    let refused = post("save", form("/srv/images", "")).await;
    assert!(refused.contains("the start time is invalid"));
    assert!(state.config_snapshot().file_jobs.is_empty());

    let missing = dir.path().join("missing");
    let warned = post("save", form(&missing.display().to_string(), "21:30")).await;
    assert!(warned.contains("cannot read this right now"), "{warned}");
    let folder = source.display().to_string();
    let edit = format!("id=bilder-belege&{}", form(&folder, "21:30"));
    assert!(post("save", edit).await.contains("is saved."));
    let jobs = state.config_snapshot().file_jobs;
    assert_eq!(jobs.len(), 1);
    assert_eq!((jobs[0].start_hour, jobs[0].start_minute), (21, 30));
    assert_eq!(jobs[0].weekdays, [1, 5]);
    assert_eq!(jobs[0].folders, std::slice::from_ref(&source));
    assert!(!jobs[0].encrypt);
    post("save", form(&folder, "21:30")).await;
    assert_eq!(state.config_snapshot().file_jobs[1].id, "bilder-belege-2");
    assert!(
        post("delete", "id=bilder-belege-2".to_string())
            .await
            .contains("is deleted")
    );
    let page = get("/files?lang=en&edit=bilder-belege").await;
    assert!(page.contains("Mon, Fri 21:30") && page.contains("no backup yet"));
    assert!(page.contains("value=\"21:30\""));

    post("run", "id=nope".to_string()).await;
    let started = post("run", "id=bilder-belege".to_string()).await;
    assert!(started.contains("has started"));
    let run = wait_for_jobs(&state, 1).await.remove(0);
    assert_eq!(run.state, "completed", "{run:?}");
    assert!(run.has_run_profile);
    let page = get("/files?lang=en").await;
    assert!(
        page.contains("backed up") && page.contains("full backup"),
        "{page}"
    );

    let id = open_file_catalog(&state)[0].manifest.backup_id;
    let target = dir.path().join("out");
    let refused = post("restore", "backup_id=nope".to_string()).await;
    assert!(refused.contains("choose a backup first"));
    let refused = post("restore", format!("backup_id={id}&target_dir=out")).await;
    assert!(refused.contains("with its full path") && refused.contains("(op="));
    assert!(refused.contains("not a complete path"));
    let target_field = percent_encode_query_value(&target.display().to_string());
    let running = post(
        "restore",
        format!("backup_id={id}&target_dir={target_field}"),
    )
    .await;
    assert!(running.contains("The restore is running"));
    let run = wait_for_jobs(&state, 2).await.remove(0);
    assert_eq!(run.state, "completed", "{run:?}");
    let inside = db2worm_core::file_index::archive_path(&folder).unwrap();
    assert!(target.join(inside).join("a.jpg").is_file());

    // The backups stay usable without the job, also after a new installation.
    post("delete", "id=bilder-belege".to_string()).await;
    let data_dir = state.config_snapshot().data_dir;
    std::fs::remove_file(data_dir.join("files-catalog.db")).unwrap();
    assert!(
        get("/files?lang=en")
            .await
            .contains("knows no file backup yet")
    );
    post("read-storage", String::new()).await;
    let run = wait_for_jobs(&state, 3).await.remove(0);
    assert_eq!(run.state, "completed", "{run:?}");
    assert!(get("/files?lang=en").await.contains(&id.to_string()));

    let mut cfg = state.config_snapshot();
    cfg.server.role = ServerRole::Hotspare;
    state.replace_config(cfg);
    assert!(
        get("/files?lang=en")
            .await
            .contains("standby server, so it makes no backups")
    );
    assert!(
        post("run", "id=x".to_string())
            .await
            .contains("a standby server makes no backups")
    );
    handle.abort();
}

fn open_file_catalog(state: &AppState) -> Vec<db2worm_catalog::CatalogBackupRow> {
    crate::file_backup::open_catalog(&state.config_snapshot().data_dir)
        .unwrap()
        .list_backups(None, 10)
        .unwrap()
}

#[tokio::test]
async fn the_restore_page_keeps_servers_with_the_same_database_name_apart() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let at = Utc::now() - chrono::Duration::hours(2);
    let manifest = |host: Option<&str>, age_hours: i64| -> db2worm_core::BackupManifest {
        let at = at - chrono::Duration::hours(age_hours);
        serde_json::from_value(serde_json::json!({
            "schema_version": db2worm_core::MANIFEST_SCHEMA_VERSION,
            "backup_id": db2worm_core::BackupId::new(),
            "engine": "mssql",
            "database_name": "shop",
            "backup_kind": "FULL",
            "is_copy_only": false,
            "created_at_utc": at,
            "created_at_epoch": at.timestamp(),
            "archive_file_name": format!("shop_{}.7z", host.unwrap_or("old")),
            "archive_size_bytes": 1,
            "archive_sha256": "0".repeat(64),
            "original_file_name": "shop.bak",
            "original_size_bytes": 1,
            "encrypted": true,
            "header_encrypted": true,
            "compression_level": 5,
            "server_free_bytes": 1,
            "worm_level_at_upload": "verified",
            "source_id": host.map(|h| format!("mssql:{h}:1433:-:shop")),
            "tool_version": "1.0.0",
        }))
        .unwrap()
    };
    let backups = [
        manifest(Some("sql-a"), 5),
        manifest(Some("sql-b"), 1),
        manifest(None, 9),
    ];
    {
        let batch: Vec<_> = backups
            .iter()
            .map(|m| ("nas", m.archive_file_name.as_str(), m))
            .collect();
        let cat = state.catalog.lock().unwrap();
        cat.record_backups_batch(&batch).unwrap();
    }
    let page = |query: &str| {
        let url = format!("{base}/restore?lang=en&db=shop{query}");
        async move { reqwest::get(url).await.unwrap().text().await.unwrap() }
    };
    let a = page("&source=mssql:sql-a:1433:-:shop").await;
    assert!(a.contains("shop (mssql:sql-a:1433:-:shop)"), "{a}");
    assert!(a.contains("shop (mssql:sql-b:1433:-:shop)"));
    // The list of backups offers its own server's and the old ones without a server.
    let rows = |html: &str| html.matches("<a class=\"restore-row\" ").count();
    let link = |index: usize| {
        let at = backups[index].created_at_utc.format("%Y-%m-%dT%H%%3A%M");
        format!("&stop_at={at}")
    };
    assert_eq!(rows(&a), 2, "{a}");
    assert!(a.contains(&link(2)) && !a.contains(&link(1)), "{a}");
    // Without a choice the server with the newest backup is shown.
    let newest = page("").await;
    assert_eq!(rows(&newest), 2);
    assert!(newest.contains(r#"name="source" value="mssql:sql-b:1433:-:shop""#));
    assert!(newest.contains(&link(2)) && !newest.contains(&link(0)));
    handle.abort();
}

#[tokio::test]
async fn running_the_standby_wizard_again_keeps_the_settings_of_the_mirror() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let apply = || async {
        let body: serde_json::Value = reqwest::Client::new()
            .post(format!("{base}/api/wizard/hotspare/apply"))
            .json(&serde_json::json!({
                "csrf_token": state.csrf_token,
                "engine": "mssql",
                "host": "spare",
                "username": "standby",
                "storage_type": "local",
                "network_profile": "offline_lan",
                "local_path": "/tmp/db2worm-wizard-test",
                "source_database": "shop",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(body["ok"], true, "{body}");
    };
    apply().await;
    let mut cfg = state.config_snapshot();
    let task = &mut cfg.restore_tasks[0];
    task.name = "Shop mirror".to_string();
    task.relocate_data_dir = Some("/data/mirror".into());
    task.pause_on_corruption = true;
    task.checkdb_hour_utc = Some(3);
    let before = task.clone();
    state.replace_config(cfg);
    apply().await;
    let tasks = state.config_snapshot().restore_tasks;
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].name, before.name);
    assert_eq!(tasks[0].relocate_data_dir, before.relocate_data_dir);
    assert!(tasks[0].pause_on_corruption);
    assert_eq!(tasks[0].checkdb_hour_utc, Some(3));
    handle.abort();
}

#[tokio::test]
async fn resuming_a_mirror_that_is_gone_is_an_error() {
    let (base, state, handle, _dir, _) = standby_server().await;
    let html = post_form(
        &state,
        format!("{base}/standby/takeover/resume?lang=en"),
        "id=nope",
    )
    .await;
    assert!(
        html.contains("&#39;nope&#39; not found")
            || html.contains("'nope' not found")
            || html.contains("&#x27;nope&#x27; not found"),
        "{html}"
    );
    handle.abort();
}

#[tokio::test]
async fn the_wizard_check_uses_typed_s3_keys_for_a_new_target() {
    let (base, state, handle, _dir) = spawn_test_web(None).await;
    let mut cfg = state.config_snapshot();
    cfg.network_profile = NetworkProfile::OfflineLan;
    state.replace_config(cfg);
    let check = |keys: bool| {
        let mut body = serde_json::json!({
            "csrf_token": state.csrf_token,
            "engine": "mssql",
            "host": "127.0.0.1",
            "port": "1",
            "username": "sa",
            "wizard_mode": "backup",
            "storage_type": "s3",
            "network_profile": "offline_lan",
            "s3_endpoint": "http://127.0.0.1:1",
            "s3_region": "us-east-1",
            "s3_bucket": "backups",
        });
        if keys {
            body["s3_access_key_once"] = "access".into();
            body["s3_secret_key_once"] = "secret-value".into();
        }
        let request = reqwest::Client::new()
            .post(format!("{base}/api/wizard/doctor"))
            .header("accept-language", "en")
            .json(&body);
        async move {
            let report: serde_json::Value = request.send().await.unwrap().json().await.unwrap();
            let checks = report["checks"].as_array().unwrap().clone();
            let storage = checks.iter().find(|c| c["name"] == "storage").unwrap();
            storage["detail"].as_str().unwrap().to_string()
        }
    };
    let without_keys = check(false).await;
    assert!(without_keys.contains("(#92)"), "{without_keys}");
    let with_keys = check(true).await;
    // The keys were accepted, so the check gets as far as the unencrypted address.
    assert!(with_keys.contains("http://127.0.0.1:1"), "{with_keys}");
    assert!(!with_keys.contains("secret-value"));
    handle.abort();
}

#[tokio::test]
async fn reloading_after_an_action_does_not_repeat_it_and_backup_now_includes_files() {
    let dir = tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let mut cfg = state.config_snapshot();
    let source = dir.path().join("docs");
    std::fs::create_dir_all(&source).unwrap();
    cfg.mode = OperatingMode::Test;
    cfg.file_jobs = vec![crate::file_jobs::FileJobConfig {
        id: "docs".to_string(),
        name: "Docs".to_string(),
        folders: vec![source],
        ..Default::default()
    }];
    state.replace_config(cfg);
    let resp = backup_now_action_handler(
        State(Arc::clone(&state)),
        csrf_headers(&state),
        german(),
        String::new(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    let location = resp.headers()[header::LOCATION].to_str().unwrap();
    let flash = location
        .split("flash_id=")
        .nth(1)
        .map(|rest| rest.split('#').next().unwrap());
    let (message, is_error) = state.take_flash(flash);
    assert!(message.starts_with("2 Sicherungen laufen"), "{message}");
    assert!(!is_error);

    for resp in [
        reconstruct_action_handler(
            State(Arc::clone(&state)),
            csrf_headers(&state),
            german(),
            String::new(),
        )
        .await,
        delete_backup_job_handler(
            State(Arc::clone(&state)),
            csrf_headers(&state),
            german(),
            "id=erp".to_string(),
        )
        .await,
    ] {
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
    }
    assert!(state.config_snapshot().jobs.is_empty());
}

#[tokio::test]
async fn a_second_copy_of_files_never_goes_into_the_backup_storage() {
    let dir = tempdir().unwrap();
    let state = state_with_mssql_job(dir.path());
    let mut cfg = state.config_snapshot();
    let nas = dir.path().join("nas");
    cfg.storage.local_path = Some(nas.clone());
    let inside = nas.join(&cfg.storage.subdir).join("x");
    state.replace_config(cfg);
    for (folder, status) in [
        (inside, StatusCode::OK),
        (dir.path().join("usb"), StatusCode::SEE_OTHER),
    ] {
        let form = |path: &std::path::Path| {
            path.display()
                .to_string()
                .replace('\\', "%5C")
                .replace(':', "%3A")
        };
        let body = format!(
            "name=Docs&folders={}&start_time=20%3A00&weekdays=1&full_every_days=30&local_copy_dir={}",
            form(dir.path()),
            form(&folder)
        );
        let resp = files::save_file_job_handler(
            State(Arc::clone(&state)),
            csrf_headers(&state),
            german(),
            body,
        )
        .await;
        assert_eq!(resp.status(), status);
    }
    assert_eq!(state.config_snapshot().file_jobs.len(), 1);
}
