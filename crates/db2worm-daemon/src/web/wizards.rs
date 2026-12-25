use super::*;
use crate::config::{SFTP_PASSWORD_KEY, SFTP_PRIVATE_KEY_KEY};

pub(super) fn clean_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// A typed password as it is: blanks at its ends belong to it.
fn password_once(typed: Option<String>) -> Option<SecretString> {
    typed
        .filter(|s| !s.trim().is_empty())
        .map(SecretString::new)
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct WizardRecoveryPoint {
    /// Local time for the restore-time field.
    pub(super) input_value: String,
    pub(super) timestamp_rfc3339: String,
    pub(super) short_label: String,
    pub(super) kind: String,
    pub(super) size_bytes: u64,
    pub(super) is_copy_only: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct WizardCatalogDb {
    pub(super) name: String,
    pub(super) engine: String,
    pub(super) source_id: String,
    pub(super) backup_count: usize,
    pub(super) latest_utc: String,
    pub(super) points: Vec<WizardRecoveryPoint>,
}

#[derive(Template)]
#[template(path = "setup.html")]
pub(super) struct SetupTemplate {
    pub(super) is_de: bool,
    pub(super) lang: String,
    pub(super) theme: String,
    pub(super) alt_theme: String,
    pub(super) theme_toggle_label: String,
    pub(super) mode_label: String,
    pub(super) time_zone: String,
    pub(super) schedule_clock: &'static str,
    pub(super) nav_overview: String,
    pub(super) nav_jobs: String,
    pub(super) nav_restore: String,
    pub(super) nav_standby: String,
    pub(super) nav_history: String,
    pub(super) nav_settings: String,
    pub(super) css_version: &'static str,
    pub(super) current_path: String,
    pub(super) page_title: String,
    pub(super) csrf_token: String,
    pub(super) auth_active: bool,
    pub(super) detected_os: String,
    pub(super) seven_zip_ok: bool,
    pub(super) cfg_server_name: String,
    pub(super) cfg_server_role: String,
    pub(super) time_zone_options: Vec<&'static str>,
    /// A new server still on UTC: preselect the zone of the browser.
    pub(super) suggest_browser_zone: bool,
    pub(super) cfg_mode: String,
    pub(super) active_storage_type: String,
    pub(super) cfg_network_profile: String,
    pub(super) cfg_tailscale_target_ip: String,
    pub(super) cfg_vendor_profile: String,
    pub(super) cfg_smb_unc: String,
    pub(super) cfg_smb_username: String,
    pub(super) cfg_s3_endpoint: String,
    pub(super) cfg_s3_region: String,
    pub(super) cfg_s3_bucket: String,
    pub(super) cfg_s3_ca_cert_path: String,
    pub(super) archive_key_fingerprint: String,
    pub(super) s3_access_key_env: String,
    pub(super) s3_secret_key_env: String,
    pub(super) cfg_local_path: String,
    pub(super) cfg_subdir: String,
    pub(super) cfg_quota_gb: u64,
    pub(super) cfg_worm_lock_days: u32,
    pub(super) cfg_encrypt_archives: bool,
    pub(super) cfg_recovery_key_confirmed: bool,
    pub(super) cfg_telegram_chat_id: String,
    pub(super) telegram_token_env: String,
    pub(super) cfg_webhook_urls: String,
    /// Alerts go out by email. The wizards cannot change that, unlike Telegram and webhooks.
    pub(super) has_email_alerts: bool,
    pub(super) sftp: sftp::SftpView,
    pub(super) smb_secret_ready: bool,
    pub(super) seven_zip_secret_ready: bool,
    pub(super) telegram_secret_ready: bool,
    pub(super) db_secret_ready: bool,
    pub(super) next_db_pw_key: String,
    pub(super) next_hotspare_pw_key: String,
    pub(super) standby_login_sql: String,
    pub(super) restore_login_sql: String,
    pub(super) connections: Vec<DbmsConnectionView>,
    pub(super) catalog_dbs_json: String,
    pub(super) pg_archive_config_path: String,
}

pub(super) fn manifest_recoverable_boundary_utc(m: &db2worm_core::BackupManifest) -> DateTime<Utc> {
    if m.engine == DatabaseEngine::MsSql
        && let Some(ref lsn) = m.mssql_lsn
    {
        return match m.backup_kind {
            BackupKind::Log => lsn
                .backup_start_utc
                .or(lsn.backup_finish_utc)
                .unwrap_or(m.created_at_utc),
            BackupKind::Full | BackupKind::Diff => {
                lsn.backup_finish_utc.unwrap_or(m.created_at_utc)
            }
        };
    }
    if m.engine == DatabaseEngine::PostgreSql
        && m.backup_kind == BackupKind::Log
        && let Some(commit_ts) = m.pg_pitr.as_ref().and_then(|p| p.last_commit_utc)
    {
        return commit_ts;
    }
    m.created_at_utc
}

pub(super) fn is_scanned_tier_dir(segment: &str) -> bool {
    matches!(segment, "FULL" | "DIFF" | "LOG")
}

/// Returns `true` only when `rel_path` matches one of the exact layouts scanned by
/// `reconstruct_all_timelines_with_diagnostics` under `clean_subdir` (`<root>/<TIER>/<file>` or
/// `<root>/<db>/<TIER>/<file>`, skipping internal storage dirs).
pub(super) fn rel_path_within_subdir(rel_path: &str, clean_subdir: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let rel_parts: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let clean_norm = clean_subdir.replace('\\', "/");
    let sub_parts: Vec<&str> = clean_norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if rel_parts.len() < sub_parts.len()
        || !rel_parts
            .iter()
            .zip(sub_parts.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return false;
    }
    match &rel_parts[sub_parts.len()..] {
        [tier, _file] => is_scanned_tier_dir(tier),
        [db_dir, tier, _file] => {
            !db2worm_core::is_internal_storage_dir(db_dir) && is_scanned_tier_dir(tier)
        }
        _ => false,
    }
}

pub(super) fn collect_wizard_catalog_dbs(
    clock: &DisplayClock,
    catalog: &Mutex<CatalogStore>,
    scope_target_id: Option<&str>,
    scope_subdir: Option<&str>,
) -> Vec<WizardCatalogDb> {
    let Ok(cat) = catalog.lock() else {
        return Vec::new();
    };
    let rows = cat
        .list_recent_per_timeline(scope_target_id, scope_subdir, 24)
        .unwrap_or_default();
    let mut grouped: std::collections::BTreeMap<
        (String, String, String),
        Vec<db2worm_catalog::CatalogBackupRow>,
    > = std::collections::BTreeMap::new();
    for row in rows {
        if let Some(tid) = scope_target_id
            && !tid.trim().is_empty()
            && !row.target_id.eq_ignore_ascii_case(tid.trim())
        {
            continue;
        }
        if let Some(sub) = scope_subdir
            && !rel_path_within_subdir(&row.rel_path, sub)
        {
            continue;
        }
        let sid = row.manifest.source_id.clone().unwrap_or_default();
        let key = (
            format!("{:?}", row.manifest.engine),
            db2worm_core::db_name_key(row.manifest.engine, &row.manifest.database_name),
            db2worm_core::source_id_key(row.manifest.engine, &sid),
        );
        grouped.entry(key).or_default().push(row);
    }
    let mut out = Vec::with_capacity(grouped.len());
    for (_key, mut group) in grouped {
        let backup_count = group.len();
        // Exclude PostgreSQL `.backup`/`.history` auxiliary archive manifests from clickable
        // recovery points while keeping `backup_count` accurate.
        let mut clickable: Vec<_> = group
            .iter()
            .filter(|r| {
                !r.manifest
                    .pg_pitr
                    .as_ref()
                    .is_some_and(|p| p.auxiliary_file_name.is_some())
            })
            .collect();
        if clickable.is_empty() {
            group.sort_by_key(|r| manifest_recoverable_boundary_utc(&r.manifest));
            clickable = group.iter().collect();
        } else {
            clickable.sort_by_key(|r| manifest_recoverable_boundary_utc(&r.manifest));
        }
        let Some(last) = clickable.last() else {
            continue;
        };
        let name = last.manifest.database_name.clone();
        let engine = match last.manifest.engine {
            DatabaseEngine::MsSql => "mssql",
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => "postgresql",
        }
        .to_string();
        let source_id = last.manifest.source_id.clone().unwrap_or_default();
        let latest_utc = manifest_recoverable_boundary_utc(&last.manifest)
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let start = clickable.len().saturating_sub(24);
        let points = clickable[start..]
            .iter()
            .map(|r| {
                let ts = manifest_recoverable_boundary_utc(&r.manifest);
                WizardRecoveryPoint {
                    timestamp_rfc3339: ts.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                    input_value: clock.text_value(ts),
                    short_label: clock.format(ts, "%m-%d %H:%M"),
                    kind: r.manifest.backup_kind.as_str().to_string(),
                    size_bytes: r.manifest.archive_size_bytes,
                    is_copy_only: r.manifest.is_copy_only,
                }
            })
            .collect();
        out.push(WizardCatalogDb {
            name,
            engine,
            source_id,
            backup_count,
            latest_utc,
            points,
        });
    }
    out
}

pub(super) async fn setup_wizards_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    // What the wizard saves on a new server, so its fields show the right clock.
    let mut planned = (*cfg).clone();
    planned.use_local_schedules_if_unused();
    let chrome = UiChrome::build(&planned, locale, theme);
    let clock = cfg.display_clock(locale);

    let data_dir = cfg.data_dir.clone();
    let cfg_for_bg = Arc::clone(&cfg);
    let st_bg = Arc::clone(&state);
    let sz_info = state.cached_seven_zip_status().await;
    let scope_tid = cfg.storage.target_id.clone();
    let scope_sub = normalize_rel_path(&cfg.storage.subdir).ok();
    let (vault_snap, catalog_dbs) = tokio::task::spawn_blocking(move || {
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let dbs = collect_wizard_catalog_dbs(
            &clock,
            &st_bg.catalog,
            Some(&scope_tid),
            scope_sub.as_deref(),
        );
        (vault, dbs)
    })
    .await
    .unwrap_or_else(|_| (SecretVault::default(), Vec::new()));

    let active_storage_type = sftp::storage_type_slug(&cfg_for_bg.storage).to_string();

    let tg_env = cfg_for_bg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.bot_token_env.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_TELEGRAM_BOT_TOKEN_ENV)
        .to_string();

    let detected_os = format!(
        "{} ({})",
        match std::env::consts::OS {
            "windows" => "Windows",
            "linux" => "Linux",
            other => other,
        },
        std::env::consts::ARCH
    );

    let (seven_zip_src, seven_zip_secret) =
        vault_snap.resolve_with_source("DB2WORM_7Z_PASSWORD", |k| std::env::var(k).ok());
    let archive_key_fingerprint = seven_zip_secret
        .as_ref()
        .map(compute_key_check_fingerprint)
        .unwrap_or_default();

    let catalog_dbs_json = serde_json::to_string(&catalog_dbs).unwrap_or_else(|_| "[]".to_string());
    let next_db_pw_key = next_free_db_password_key(&cfg_for_bg, DEFAULT_DB_PASSWORD_KEY);
    let next_hotspare_pw_key =
        next_free_db_password_key(&cfg_for_bg, DEFAULT_HOTSPARE_PASSWORD_KEY);
    let login_script =
        |login| db2worm_db_mssql::standby_login_script(login, None).unwrap_or_default();
    let standby_login_sql = login_script("db2worm_standby");
    let restore_login_sql = login_script("db2worm_restore");
    let tmpl = SetupTemplate {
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
        current_path: "/setup".to_string(),
        page_title: if locale == Locale::De {
            "Einrichtungs-Assistenten".to_string()
        } else {
            "Setup Wizards".to_string()
        },
        csrf_token: state.csrf_token.clone(),
        auth_active: state.admin_token.is_some(),
        detected_os,
        seven_zip_ok: sz_info.0,
        cfg_server_name: cfg_for_bg.server.server_name.clone(),
        cfg_server_role: cfg_for_bg.server.role.as_str().to_string(),
        time_zone_options: time_zone_options(&cfg_for_bg),
        suggest_browser_zone: cfg.is_unused() && cfg.time_zone() == chrono_tz::Tz::UTC,
        cfg_mode: match cfg_for_bg.mode {
            OperatingMode::Test => "test",
            OperatingMode::Production => "production",
        }
        .to_string(),
        active_storage_type,
        cfg_network_profile: match cfg_for_bg.network_profile {
            NetworkProfile::TailscaleStrict => "tailscale_strict",
            NetworkProfile::OfflineLan => "offline_lan",
        }
        .to_string(),
        cfg_tailscale_target_ip: cfg_for_bg.tailscale_target_ip.clone().unwrap_or_default(),
        cfg_vendor_profile: vendor_profile_slug(cfg_for_bg.storage.vendor_profile).to_string(),
        cfg_smb_unc: cfg_for_bg.storage.smb_unc.clone().unwrap_or_default(),
        cfg_smb_username: cfg_for_bg.storage.smb_username.clone().unwrap_or_default(),
        cfg_s3_endpoint: cfg_for_bg.storage.s3_endpoint.clone().unwrap_or_default(),
        cfg_s3_region: cfg_for_bg
            .storage
            .s3_region
            .clone()
            .unwrap_or_else(|| "us-east-1".to_string()),
        cfg_s3_bucket: cfg_for_bg.storage.s3_bucket.clone().unwrap_or_default(),
        cfg_s3_ca_cert_path: cfg_for_bg
            .storage
            .s3_ca_cert_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        archive_key_fingerprint,
        s3_access_key_env: cfg_for_bg
            .storage
            .s3_access_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_ACCESS_KEY")
            .to_string(),
        s3_secret_key_env: cfg_for_bg
            .storage
            .s3_secret_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_SECRET_KEY")
            .to_string(),
        cfg_local_path: cfg_for_bg
            .storage
            .local_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        cfg_subdir: cfg_for_bg.storage.subdir.clone(),
        cfg_quota_gb: cfg_for_bg.storage.quota_gb,
        cfg_worm_lock_days: cfg_for_bg.storage.worm_lock_days,
        cfg_encrypt_archives: cfg_for_bg.encrypt_archives,
        cfg_recovery_key_confirmed: cfg_for_bg.recovery_key_confirmed,
        cfg_telegram_chat_id: cfg_for_bg
            .notify
            .telegram
            .as_ref()
            .map(|t| t.chat_id.clone())
            .unwrap_or_default(),
        telegram_token_env: tg_env.clone(),
        cfg_webhook_urls: cfg_for_bg.notify.webhook_urls.join("\n"),
        has_email_alerts: db2worm_notify::Notifier::new(db2worm_notify::NotifyConfig {
            telegram: None,
            webhook_urls: Vec::new(),
            ..cfg_for_bg.notify.clone()
        })
        .is_ok_and(|notifier| notifier.has_alert_channels()),
        sftp: sftp::SftpView::new(&cfg_for_bg.storage, &vault_snap),
        smb_secret_ready: vault_snap
            .source_for("DB2WORM_SMB_PASSWORD")
            .is_configured(),
        seven_zip_secret_ready: seven_zip_src.is_configured(),
        telegram_secret_ready: vault_snap.source_for(&tg_env).is_configured(),
        db_secret_ready: vault_snap.source_for(&next_db_pw_key).is_configured(),
        next_db_pw_key,
        next_hotspare_pw_key,
        standby_login_sql,
        restore_login_sql,
        connections: build_connection_views_with_vault(&cfg_for_bg, &vault_snap),
        catalog_dbs_json,
        pg_archive_config_path: resolve_absolute_config_path_display(&state.config_path),
    };
    render_template(tmpl)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub(super) struct WizardDoctorRequest {
    pub(super) csrf_token: Option<String>,
    /// Optional wizard mode (`"backup"` or `"hotspare"`). When omitted (`{}`), audits the saved config.
    pub(super) wizard_mode: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) timezone: Option<String>,
    pub(super) engine: Option<String>,
    pub(super) host: Option<String>,
    pub(super) port: Option<String>,
    pub(super) instance_name: Option<String>,
    pub(super) windows_auth: Option<bool>,
    pub(super) username: Option<String>,
    pub(super) password_env: Option<String>,
    pub(super) db_password_once: Option<String>,
    pub(super) encrypt_connection: Option<bool>,
    pub(super) trust_server_certificate: Option<bool>,
    pub(super) selection_mode: Option<String>,
    pub(super) selected_databases: Option<Vec<String>>,
    pub(super) pg_backup_mode: Option<String>,
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) vendor_profile: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) smb_password_once: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    pub(super) s3_access_key_once: Option<String>,
    pub(super) s3_secret_key_once: Option<String>,
    #[serde(flatten)]
    pub(super) sftp: sftp::SftpInput,
    pub(super) local_path: Option<String>,
    pub(super) subdir: Option<String>,
    pub(super) quota_gb: Option<u64>,
    pub(super) worm_lock_days: Option<u32>,
    pub(super) encrypt_archives: Option<bool>,
    pub(super) recovery_key_confirmed: Option<bool>,
    pub(super) archive_password_once: Option<String>,
    pub(super) verify_after_backup: Option<bool>,
    pub(super) schedule_preset: Option<String>,
    pub(super) telegram_chat_id: Option<String>,
    pub(super) webhook_urls: Option<String>,
    pub(super) mode: Option<String>,
    pub(super) estimated_db_size_gb: Option<u64>,
    // Optional hotspare wizard fields
    pub(super) combined_mode: Option<bool>,
    pub(super) source_database: Option<String>,
    pub(super) target_database_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct WizardDoctorResponse {
    pub(super) ok: bool,
    pub(super) passed: bool,
    pub(super) operation_id: String,
    pub(super) checks: Vec<DoctorCheck>,
}

pub(super) struct EndpointKey<'a> {
    pub(super) engine: DatabaseEngine,
    pub(super) host: &'a str,
    pub(super) port: Option<u16>,
    pub(super) instance_name: Option<&'a str>,
}

pub(super) fn endpoints_match(a: EndpointKey<'_>, b: EndpointKey<'_>) -> bool {
    if a.engine != b.engine || !a.host.trim().eq_ignore_ascii_case(b.host.trim()) {
        return false;
    }
    let norm_inst = |i: Option<&str>| i.map(str::trim).unwrap_or("").to_ascii_lowercase();
    let ia = norm_inst(a.instance_name);
    let ib = norm_inst(b.instance_name);
    if ia != ib {
        return false;
    }
    let eff_port = |eng: DatabaseEngine, p: Option<u16>, inst: &str| match eng {
        DatabaseEngine::MsSql if inst.is_empty() => {
            Some(p.unwrap_or(db2worm_db_mssql::DEFAULT_MSSQL_PORT))
        }
        DatabaseEngine::MsSql => p,
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            Some(p.unwrap_or(DEFAULT_POSTGRES_PORT))
        }
    };
    eff_port(a.engine, a.port, &ia) == eff_port(b.engine, b.port, &ib)
}

pub(super) async fn wizard_doctor_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardDoctorRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let saved_cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&saved_cfg, &headers, None);

    let Some(wiz_mode) = clean_opt(req.wizard_mode).map(|m| m.to_ascii_lowercase()) else {
        let rep = run_doctor(&saved_cfg, ui_locale).await;
        return Json(WizardDoctorResponse {
            ok: true,
            passed: rep.passed,
            operation_id: rep.operation_id.to_string(),
            checks: rep.checks,
        })
        .into_response();
    };

    let op_id = OperationId::new();
    let mut draft = saved_cfg.clone();
    let mut opts = DoctorRunOptions::default();
    let sftp_once = req.sftp.login_once();

    if let Some(name) = clean_opt(req.server_name) {
        draft.server.server_name = name;
    }
    if let Some(tz) = clean_opt(req.timezone) {
        let _ = apply_time_zone(&mut draft, &tz, ui_locale);
    }
    apply_wizard_storage_and_notify(
        &mut draft,
        WizardStorageNotifyInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            vendor_profile: req.vendor_profile,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            s3_ca_cert_path: req.s3_ca_cert_path,
            sftp: req.sftp,
            local_path: req.local_path,
            subdir: req.subdir,
            telegram_chat_id: req.telegram_chat_id,
            webhook_urls: req.webhook_urls,
        },
    );
    if let Some(q) = req.quota_gb.filter(|&v| v > 0) {
        draft.storage.quota_gb = q;
    }
    if let Some(lock_d) = req.worm_lock_days {
        draft.storage.worm_lock_days = lock_d;
        if draft.storage.retention_days < lock_d {
            draft.storage.retention_days = lock_d;
        }
    }
    draft.storage.align_profile_with_kind();
    if let Some(enc) = req.encrypt_archives {
        draft.encrypt_archives = enc;
    }
    if let Some(conf) = req.recovery_key_confirmed {
        draft.recovery_key_confirmed = conf;
    }
    if let Some(mode_raw) = clean_opt(req.mode) {
        draft.mode = if mode_raw.eq_ignore_ascii_case("production") {
            OperatingMode::Production
        } else {
            OperatingMode::Test
        };
    }
    let draft_estimated_db_gb = req.estimated_db_size_gb.filter(|&v| v > 0);

    // Archive password never leaves localhost — accept optional in-form password (preserving whitespace).
    if let Some(enc_once) = req
        .archive_password_once
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        opts.secret_overrides.insert(
            "DB2WORM_7Z_PASSWORD".to_string(),
            SecretString::new(enc_once.to_string()),
        );
    }

    // Anti-exfiltration guard (#92) for unsaved storage endpoints (SMB / S3).
    let same_way = crate::pipeline::keeps_transport_protection(&draft, &saved_cfg);
    let same_smb = same_way
        && draft
            .storage
            .smb_unc
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.smb_unc.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let same_s3 = same_way
        && draft
            .storage
            .s3_endpoint
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.s3_endpoint.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && draft
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.s3_bucket.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a == b)
        && draft.storage.s3_ca_cert_path == saved_cfg.storage.s3_ca_cert_path;

    let smb_once = req
        .smb_password_once
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(|s| SecretString::new(s.to_string()));
    if draft.storage.local_path.is_none() {
        if draft
            .storage
            .s3_endpoint
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            let env_name = |configured: &Option<String>, default: &str| {
                configured
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(default)
                    .to_string()
            };
            let ak_env = env_name(&draft.storage.s3_access_key_env, "DB2WORM_S3_ACCESS_KEY");
            let sk_env = env_name(&draft.storage.s3_secret_key_env, "DB2WORM_S3_SECRET_KEY");
            let once = clean_opt(req.s3_access_key_once).zip(clean_opt(req.s3_secret_key_once));
            if !same_s3 {
                opts.blocked_stored_keys.insert(ak_env.clone());
                opts.blocked_stored_keys.insert(sk_env.clone());
                if once.is_none() {
                    opts.storage_exfil_block_reason = Some(say!(
                        ui_locale,
                        "Das S3-Ziel ist noch nicht gespeichert. Gib in Schritt 3 Access Key und Secret Key ein und prüfe dann erneut (#92).",
                        "S3 target differs from saved configuration — enter the access key and secret key in step 3, then check again (#92)."
                    ));
                }
            }
            if let Some((access_key, secret_key)) = once {
                opts.secret_overrides
                    .insert(ak_env, SecretString::new(access_key));
                opts.secret_overrides
                    .insert(sk_env, SecretString::new(secret_key));
            }
        } else if draft.storage.kind() == StorageKind::Sftp {
            if let Err(problem) =
                sftp::choose_login(&mut draft.storage, &saved_cfg.storage, sftp_once, ui_locale)
            {
                opts.storage_exfil_block_reason = Some(problem);
            }
            if let Some(login) = draft.storage.sftp_login_once.clone() {
                for (key, secret) in [
                    (SFTP_PASSWORD_KEY, login.password),
                    (SFTP_PRIVATE_KEY_KEY, login.private_key),
                ] {
                    opts.blocked_stored_keys.insert(key.to_string());
                    if let Some(secret) = secret {
                        opts.secret_overrides.insert(key.to_string(), secret);
                    }
                }
            }
        } else if draft.storage.smb_unc.is_some() {
            if !same_smb {
                opts.blocked_stored_keys
                    .insert("DB2WORM_SMB_PASSWORD".to_string());
                if let Some(pw) = smb_once {
                    opts.secret_overrides
                        .insert("DB2WORM_SMB_PASSWORD".to_string(), pw);
                } else {
                    opts.storage_exfil_block_reason = Some(say!(
                        ui_locale,
                        "Das NAS-Ziel ist noch nicht gespeichert. Gib in Schritt 3 das SMB-Passwort ein und prüfe dann erneut (#92).",
                        "SMB target differs from saved configuration — enter a one-time SMB password (or click Vault in Step 3) before running Doctor (#92)."
                    ));
                }
            } else if let Some(pw) = smb_once {
                opts.secret_overrides
                    .insert("DB2WORM_SMB_PASSWORD".to_string(), pw);
            }
        }
    }

    // Build in-memory draft connection & job/restore-task matching the active wizard.
    let engine = match clean_opt(req.engine)
        .unwrap_or_else(|| "mssql".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "postgresql" | "postgres" | "pg" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = clean_opt(req.host).unwrap_or_default();
    let port = match clean_opt(req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(WizardDoctorResponse {
                    ok: true,
                    passed: false,
                    operation_id: op_id.to_string(),
                    checks: vec![DoctorCheck {
                        name: "config".to_string(),
                        status: CheckStatus::Fail,
                        detail: say!(
                            ui_locale,
                            "Der Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535.",
                            "Invalid database port '{raw}' (must be 1..65535)."
                        ),
                    }],
                })
                .into_response();
            }
        },
        None => None,
    };
    let eff_instance = (engine == DatabaseEngine::MsSql)
        .then(|| clean_opt(req.instance_name))
        .flatten();
    let default_pw_key = if wiz_mode == "hotspare" {
        DEFAULT_HOTSPARE_PASSWORD_KEY
    } else {
        DEFAULT_DB_PASSWORD_KEY
    };
    let pw_env = clean_opt(req.password_env).or_else(|| Some(default_pw_key.to_string()));
    if let Some(ref env_name) = pw_env
        && let Err(err) = validate_db_password_env_name(env_name)
    {
        return Json(WizardDoctorResponse {
            ok: true,
            passed: false,
            operation_id: op_id.to_string(),
            checks: vec![DoctorCheck {
                name: "config".to_string(),
                status: CheckStatus::Fail,
                detail: err,
            }],
        })
        .into_response();
    }

    let windows_auth = engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false);
    let encrypt_connection = req.encrypt_connection.unwrap_or(true);
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && req.trust_server_certificate.unwrap_or(true);
    let draft_ep = EndpointKey {
        engine,
        host: &host,
        port,
        instance_name: eff_instance.as_deref(),
    };
    let matching_conns: Vec<_> = saved_cfg
        .connections
        .iter()
        .filter(|c| {
            endpoints_match(
                EndpointKey {
                    engine: c.engine,
                    host: &c.host,
                    port: c.port,
                    instance_name: c.instance_name.as_deref(),
                },
                EndpointKey {
                    engine: draft_ep.engine,
                    host: draft_ep.host,
                    port: draft_ep.port,
                    instance_name: draft_ep.instance_name,
                },
            )
        })
        .collect();
    let matching_dbs: Vec<_> = saved_cfg
        .databases
        .iter()
        .filter(|d| {
            endpoints_match(
                EndpointKey {
                    engine: d.engine,
                    host: &d.host,
                    port: d.port,
                    instance_name: d.instance_name.as_deref(),
                },
                EndpointKey {
                    engine: draft_ep.engine,
                    host: draft_ep.host,
                    port: draft_ep.port,
                    instance_name: draft_ep.instance_name,
                },
            )
        })
        .collect();
    let same_db_endpoint = !matching_conns.is_empty() || !matching_dbs.is_empty();

    if !windows_auth && let Some(ref key) = pw_env {
        let db_once = req
            .db_password_once
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|s| SecretString::new(s.to_string()));
        if let Some(pw) = db_once {
            opts.blocked_stored_keys.insert(key.clone());
            opts.secret_overrides.insert(key.clone(), pw);
        } else if !same_db_endpoint {
            opts.blocked_stored_keys.insert(key.clone());
            opts.db_exfil_block_reason = Some(say!(
                ui_locale,
                "Der Datenbankserver ist noch nicht gespeichert. Gib in Schritt 2 das Passwort ein und prüfe dann erneut (#92).",
                "Database target differs from saved configuration — enter the DB password in Step 2 (or save first) before running Doctor (#92)."
            ));
        } else {
            // Mirror `resolve_db_connection_request` (#20, #92): only allow reusing a stored DB secret
            // when a matching saved connection/DB owns that `password_env` (SQL login, not Windows Auth)
            // and neither TLS encryption nor certificate validation is downgraded.
            let allowed_conn = matching_conns.iter().any(|c| {
                let saved_env = c
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                let env_ok = saved_env.eq_ignore_ascii_case(key);
                let tls_ok = !(c.encrypt_connection && !encrypt_connection);
                let trust_ok = !(engine == DatabaseEngine::MsSql
                    && !c.trust_server_certificate
                    && trust_server_certificate);
                !c.windows_auth && env_ok && tls_ok && trust_ok
            });
            let allowed_db = matching_dbs.iter().any(|d| {
                let saved_env = d
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                let env_ok = saved_env.eq_ignore_ascii_case(key);
                let trust_ok = !(engine == DatabaseEngine::MsSql
                    && !d.trust_server_certificate
                    && trust_server_certificate);
                !d.windows_auth && env_ok && encrypt_connection && trust_ok
            });
            if !allowed_conn && !allowed_db {
                opts.blocked_stored_keys.insert(key.clone());
                opts.db_exfil_block_reason = Some(say!(
                    ui_locale,
                    "Das gespeicherte Passwort wird nicht verwendet: Anmeldung, Verschlüsselung und Zertifikatsprüfung müssen zur gespeicherten Verbindung passen (#20, #92).",
                    "Refused reusing stored database credentials: password_env, authentication mode, TLS encryption, or certificate trust must match the saved connection without downgrading security (#20, #92)."
                ));
            }
        }
    }

    let draft_conn_id = "wizard-draft-conn".to_string();
    let draft_conn = DbmsConnectionConfig {
        id: draft_conn_id.clone(),
        name: match engine {
            DatabaseEngine::MsSql => format!("MS SQL ({host})"),
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => format!("PostgreSQL ({host})"),
        },
        engine,
        host: host.clone(),
        port,
        instance_name: eff_instance,
        windows_auth,
        username: clean_opt(req.username),
        password_env: pw_env,
        encrypt_connection,
        trust_server_certificate,
        ca_cert_path: matching_conns
            .iter()
            .find_map(|c| c.ca_cert_path.clone())
            .or_else(|| matching_dbs.iter().find_map(|d| d.ca_cert_path.clone())),
        sql_server_staging_dir: if engine == DatabaseEngine::MsSql {
            matching_conns
                .iter()
                .find_map(|c| c.sql_server_staging_dir.clone())
                .or_else(|| {
                    matching_dbs
                        .iter()
                        .find_map(|d| d.sql_server_staging_dir.clone())
                })
        } else {
            None
        },
        enabled: true,
    };

    if wiz_mode == "hotspare" {
        draft.server.role = if req.combined_mode.unwrap_or(false) {
            ServerRole::Combined
        } else {
            ServerRole::Hotspare
        };
        draft.connections = vec![draft_conn];
        draft.databases.clear();
        draft.jobs.clear();
        draft.restore_tasks = vec![RestoreMirrorTaskConfig {
            id: "wizard-draft-standby".to_string(),
            name: "Hotspare Draft".to_string(),
            enabled: true,
            source_job_id: None,
            source_database: clean_opt(req.source_database).unwrap_or_else(|| "*".to_string()),
            source_worm_subdir: draft.storage.subdir.clone(),
            target_connection_id: draft_conn_id,
            target_database_name: clean_opt(req.target_database_name),
            ..RestoreMirrorTaskConfig::default()
        }];
    } else {
        draft.server.role = ServerRole::Backup;
        let preset = clean_opt(req.schedule_preset).unwrap_or_else(|| "standard".to_string());
        let job_sched = apply_wizard_schedule_preset(&mut draft.schedule, engine, preset.as_str());
        let selection_mode = match clean_opt(req.selection_mode).as_deref() {
            Some("selected") => DatabaseSelectionMode::Selected,
            _ => DatabaseSelectionMode::AllNonSystem,
        };
        let selected_dbs: Vec<String> = req
            .selected_databases
            .unwrap_or_default()
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let draft_job = BackupJobConfig {
            id: "wizard-draft-job".to_string(),
            name: format!("{} Backup", draft.server.server_name),
            enabled: true,
            connection_id: draft_conn_id,
            selection_mode,
            selected_databases: selected_dbs,
            destination_label: draft.storage.target_id.clone(),
            estimated_db_size_gb: draft_estimated_db_gb,
            show_system_databases: false,
            schedule: job_sched,
            notifications: JobNotificationConfig::default(),
            compression: CompressionOptions {
                encrypt: draft.encrypt_archives,
                ..CompressionOptions::default()
            },
            scripts: CustomScriptsConfig::default(),
            options: JobOptionsConfig {
                verify_after_backup: req.verify_after_backup.unwrap_or(false),
                pg_backup_mode: if engine == DatabaseEngine::PostgreSql
                    && clean_opt(req.pg_backup_mode).as_deref() == Some("physical_base_and_wal")
                {
                    crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal
                } else {
                    crate::config::PostgreSqlBackupMode::LogicalDump
                },
                ..JobOptionsConfig::default()
            },
        };
        draft.connections = vec![draft_conn];
        draft.jobs = vec![draft_job];
        draft.databases.clear();
        draft.restore_tasks.clear();
    }

    let rep = run_doctor_with_options(&draft, ui_locale, &opts).await;
    Json(WizardDoctorResponse {
        ok: true,
        passed: rep.passed,
        operation_id: rep.operation_id.to_string(),
        checks: rep.checks,
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct WizardReconstructRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) smb_password_once: Option<String>,
    pub(super) local_path: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    #[serde(flatten)]
    pub(super) sftp: sftp::SftpInput,
    pub(super) s3_access_key_once: Option<String>,
    pub(super) s3_secret_key_once: Option<String>,
    pub(super) subdir: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct WizardReconstructResponse {
    pub(super) ok: bool,
    pub(super) summary: String,
    pub(super) reconstructed_count: usize,
    pub(super) databases: Vec<WizardCatalogDb>,
    pub(super) operation_id: String,
}

#[derive(Debug, Default)]
pub(super) struct WizardStorageOverrideInput {
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) local_path: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    pub(super) sftp: sftp::SftpInput,
    pub(super) subdir: Option<String>,
}

/// Applies transient Wizard storage overrides onto a cloned `DaemonConfig` without mutating
/// saved `db2worm.toml`, keeping reconstruct, plan CLI generation, and live disaster execution
/// consistent across SMB3, S3, and Local targets.
pub(super) fn apply_wizard_storage_override(
    cfg: &mut DaemonConfig,
    input: WizardStorageOverrideInput,
) {
    if let Some(np) = clean_opt(input.network_profile) {
        cfg.network_profile = match np.as_str() {
            "offline_lan" => NetworkProfile::OfflineLan,
            _ => NetworkProfile::TailscaleStrict,
        };
    }
    if input.tailscale_target_ip.is_some() {
        cfg.tailscale_target_ip = clean_opt(input.tailscale_target_ip);
    }
    if input.smb_unc.is_some() {
        cfg.storage.smb_unc = clean_opt(input.smb_unc);
    }
    if input.smb_username.is_some() {
        cfg.storage.smb_username = clean_opt(input.smb_username);
    }
    if input.local_path.is_some() {
        cfg.storage.local_path = clean_opt(input.local_path).map(PathBuf::from);
    }
    if input.s3_endpoint.is_some() {
        cfg.storage.s3_endpoint = clean_opt(input.s3_endpoint);
    }
    if input.s3_region.is_some() {
        cfg.storage.s3_region = clean_opt(input.s3_region);
    }
    if input.s3_bucket.is_some() {
        cfg.storage.s3_bucket = clean_opt(input.s3_bucket);
    }
    if input.s3_ca_cert_path.is_some() {
        cfg.storage.s3_ca_cert_path = clean_opt(input.s3_ca_cert_path).map(PathBuf::from);
    }
    let storage_type = clean_opt(input.storage_type);
    if let Some(st) = storage_type.as_deref() {
        match st {
            "smb" => {
                cfg.storage.local_path = None;
                cfg.storage.s3_endpoint = None;
                cfg.storage.s3_region = None;
                cfg.storage.s3_bucket = None;
                cfg.storage.s3_ca_cert_path = None;
            }
            "s3" => {
                cfg.storage.local_path = None;
                cfg.storage.smb_unc = None;
                cfg.storage.smb_username = None;
            }
            "local" => {
                cfg.storage.smb_unc = None;
                cfg.storage.smb_username = None;
                cfg.storage.s3_endpoint = None;
                cfg.storage.s3_region = None;
                cfg.storage.s3_bucket = None;
                cfg.storage.s3_ca_cert_path = None;
            }
            _ => {}
        }
    }
    input.sftp.apply(&mut cfg.storage, storage_type.as_deref());
    if let Some(raw_sub) = input.subdir {
        cfg.storage.subdir = raw_sub.trim().to_string();
    }
    if cfg.network_profile == NetworkProfile::TailscaleStrict && cfg.tailscale_target_ip.is_none() {
        cfg.tailscale_target_ip = extract_tailscale_ip_from_storage(&cfg.storage);
    }
    // Fail-safe tighten SMB3 encryption if the override moved away from TailscaleStrict or a literal Tailscale IP.
    if cfg.storage.smb_transport_encryption == SmbTransportEncryption::AutoInTailscale
        && crate::pipeline::effective_smb_require_encryption(cfg)
    {
        cfg.storage.smb_transport_encryption = SmbTransportEncryption::Required;
    }
}

/// Returns `(same_smb, same_s3)` comparing an overridden candidate storage target against the
/// persisted `db2worm.toml` config for `#92` credential anti-exfiltration enforcement.
pub(super) fn wizard_storage_matches_saved(
    candidate: &DaemonConfig,
    saved: &DaemonConfig,
) -> (bool, bool) {
    let same_way = crate::pipeline::keeps_transport_protection(candidate, saved);
    let same_kind =
        |kind| same_way && saved.storage.kind() == kind && candidate.storage.kind() == kind;
    let same_smb = same_kind(StorageKind::Smb)
        && candidate
            .storage
            .smb_unc
            .as_deref()
            .map(str::trim)
            .zip(saved.storage.smb_unc.as_deref().map(str::trim))
            .is_some_and(|(a, b)| !a.is_empty() && a.eq_ignore_ascii_case(b));
    let same_s3 = same_kind(StorageKind::S3)
        && candidate
            .storage
            .s3_endpoint
            .as_deref()
            .map(str::trim)
            .zip(saved.storage.s3_endpoint.as_deref().map(str::trim))
            .is_some_and(|(a, b)| !a.is_empty() && a.eq_ignore_ascii_case(b))
        && candidate
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .zip(saved.storage.s3_bucket.as_deref().map(str::trim))
            .is_some_and(|(a, b)| !a.is_empty() && a == b)
        && candidate.storage.s3_ca_cert_path == saved.storage.s3_ca_cert_path;
    (same_smb, same_s3)
}

pub(super) async fn wizard_reconstruct_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardReconstructRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let saved_cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&saved_cfg, &headers, None);
    let clock = saved_cfg.display_clock(ui_locale);
    let mut scan_cfg = saved_cfg.clone();
    let sftp_once = req.sftp.login_once();

    apply_wizard_storage_override(
        &mut scan_cfg,
        WizardStorageOverrideInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            local_path: req.local_path,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            s3_ca_cert_path: req.s3_ca_cert_path,
            sftp: req.sftp,
            subdir: req.subdir,
        },
    );

    // Anti-exfiltration guard (#92): never send stored vault/env SMB or S3 credentials to an unsaved target!
    let (same_smb, same_s3) = wizard_storage_matches_saved(&scan_cfg, &saved_cfg);

    let pw_once = password_once(req.smb_password_once);
    let s3_ak_once = clean_opt(req.s3_access_key_once).map(SecretString::new);
    let s3_sk_once = clean_opt(req.s3_secret_key_once).map(SecretString::new);
    let s3_keys_once = match (s3_ak_once.as_ref(), s3_sk_once.as_ref()) {
        (Some(ak), Some(sk)) => Some((ak, sk)),
        (Some(_), None) | (None, Some(_)) => {
            return Json(WizardReconstructResponse {
                ok: false,
                summary: say!(ui_locale, "Für ein noch nicht gespeichertes S3-Ziel werden Access Key und Secret Key zusammen gebraucht.", "Provide both one-time S3 Access Key and Secret Key together before scanning an unsaved S3 endpoint."),
                reconstructed_count: 0,
                databases: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
        (None, None) => None,
    };

    if scan_cfg.storage.local_path.is_none()
        && scan_cfg.storage.s3_endpoint.is_some()
        && !same_s3
        && s3_keys_once.is_none()
    {
        return Json(WizardReconstructResponse {
            ok: false,
            summary: say!(ui_locale, "Das S3-Ziel ist noch nicht gespeichert. Gib Access Key und Secret Key einmalig ein oder speichere das Ziel zuerst (#92).", "S3 target differs from saved configuration — enter one-time S3 Access & Secret Keys or save storage settings first before scanning with stored S3 keys (#92)."),
            reconstructed_count: 0,
            databases: Vec::new(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    if let Err(problem) = sftp::choose_login(
        &mut scan_cfg.storage,
        &saved_cfg.storage,
        sftp_once.clone(),
        ui_locale,
    ) {
        return Json(WizardReconstructResponse {
            ok: false,
            summary: problem,
            reconstructed_count: 0,
            databases: Vec::new(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    if scan_cfg.storage.kind() == StorageKind::Smb
        && scan_cfg.storage.smb_unc.is_some()
        && !same_smb
        && pw_once.is_none()
    {
        return Json(WizardReconstructResponse {
            ok: false,
            summary: say!(ui_locale, "Das NAS-Ziel ist noch nicht gespeichert. Gib das SMB-Passwort einmalig ein oder speichere das Ziel zuerst (#92).", "SMB target differs from saved configuration — enter a one-time SMB password or save storage settings first (#92)."),
            reconstructed_count: 0,
            databases: Vec::new(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    if let Err(err) = check_network_gate(&scan_cfg).await {
        return Json(WizardReconstructResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Die Netzwerkprüfung hat die Suche verhindert: {err}",
                "Network gate blocked scan: {err}"
            ),
            reconstructed_count: 0,
            databases: Vec::new(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let smb_pw = if same_smb {
        pw_once
            .clone()
            .or_else(|| resolve_secret(&saved_cfg.data_dir, "DB2WORM_SMB_PASSWORD"))
    } else {
        pw_once.clone()
    };

    let backend =
        match open_configured_storage_interactive(&scan_cfg, smb_pw.as_ref(), s3_keys_once).await {
            Ok(b) => b,
            Err(err) => {
                let shown =
                    sftp::redact_login(&sftp::explain_error(&err, ui_locale), sftp_once.as_ref());
                let safe1 = redact_secret(&shown, smb_pw.as_ref());
                let safe2 = redact_secret(&safe1, s3_ak_once.as_ref());
                let safe = redact_secret(&safe2, s3_sk_once.as_ref());
                return Json(WizardReconstructResponse {
                    ok: false,
                    summary: say!(
                        ui_locale,
                        "Keine Verbindung zum Speicher: {safe}",
                        "Storage connection failed: {safe}"
                    ),
                    reconstructed_count: 0,
                    databases: Vec::new(),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        };

    let subdir = scan_cfg.storage.subdir.clone();
    let scan_res = reconstruct_all_timelines_with_diagnostics(backend.as_ref(), &subdir).await;
    let _ = backend.close().await;

    match scan_res {
        Ok(diag) => {
            let corrupted = diag.diagnostics.len();
            let root = normalize_rel_path(&subdir).unwrap_or_else(|_| subdir.clone());
            let target_id = scan_cfg.storage.target_id.clone();
            let st_bg = Arc::clone(&state);
            let persist_res: Result<(usize, Vec<WizardCatalogDb>), String> =
                tokio::task::spawn_blocking(move || {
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
                    let cat = st_bg
                        .catalog
                        .lock()
                        .map_err(|_| "catalog mutex poisoned".to_string())?;
                    let imported = match cat.record_backups_batch(&batch) {
                        Ok(c) => c,
                        Err(err) => {
                            let _ = cat.record_audit_event(&AuditEvent::failure(
                                op_id,
                                "wizard.reconstruct",
                                "E_CATALOG_WRITE",
                                format!("Failed persisting reconstructed manifests: {err}"),
                            ));
                            return Err(format!("Failed persisting reconstructed manifests: {err}"));
                        }
                    };
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "wizard.reconstruct",
                        format!(
                            "Scanned {imported} manifest(s) from WORM storage ({corrupted} unreadable)"
                        ),
                    ));
                    drop(cat);
                    Ok((
                        imported,
                        collect_wizard_catalog_dbs(&clock, &st_bg.catalog, Some(&target_id), Some(&root)),
                    ))
                })
                .await
                .unwrap_or_else(|e| Err(say!(ui_locale, "Der Katalog konnte nicht gespeichert werden: {e}", "Catalog persistence task failed: {e}")));

            let (count, dbs) = match persist_res {
                Ok(pair) => pair,
                Err(err_msg) => {
                    return Json(WizardReconstructResponse {
                        ok: false,
                        summary: err_msg,
                        reconstructed_count: 0,
                        databases: Vec::new(),
                        operation_id: op_id.to_string(),
                    })
                    .into_response();
                }
            };

            let summary = if corrupted > 0 {
                say!(
                    ui_locale,
                    "{count} Sicherung(en) von {} Datenbank(en) gefunden, {corrupted} unlesbare Beschreibung(en) übersprungen.",
                    "Scanned {count} backup manifest(s) across {} database(s) ({corrupted} unreadable manifest(s) skipped).",
                    dbs.len()
                )
            } else {
                say!(
                    ui_locale,
                    "{count} Sicherung(en) von {} Datenbank(en) auf dem Speicher gefunden.",
                    "Scanned {count} backup manifest(s) across {} database(s) directly from WORM storage.",
                    dbs.len()
                )
            };
            Json(WizardReconstructResponse {
                ok: true,
                summary,
                reconstructed_count: count,
                databases: dbs,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(err) => {
            let mut safe = sftp::redact_login(&err.to_string(), sftp_once.as_ref());
            for secret in [&smb_pw, &s3_ak_once, &s3_sk_once] {
                safe = redact_secret(&safe, secret.as_ref());
            }
            Json(WizardReconstructResponse {
                ok: false,
                summary: say!(
                    ui_locale,
                    "Die Suche nach Sicherungen ist fehlgeschlagen: {safe}",
                    "Failed scanning WORM manifests: {safe}"
                ),
                reconstructed_count: 0,
                databases: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct WizardBackupApplyRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) timezone: Option<String>,
    pub(super) server_role: Option<String>,
    pub(super) engine: String,
    pub(super) connection_id: Option<String>,
    pub(super) connection_name: Option<String>,
    pub(super) host: String,
    pub(super) port: Option<String>,
    pub(super) instance_name: Option<String>,
    pub(super) windows_auth: Option<bool>,
    pub(super) username: Option<String>,
    pub(super) password_env: Option<String>,
    pub(super) encrypt_connection: Option<bool>,
    pub(super) trust_server_certificate: Option<bool>,
    pub(super) selection_mode: Option<String>,
    pub(super) selected_databases: Option<Vec<String>>,
    pub(super) pg_backup_mode: Option<String>,
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) vendor_profile: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    #[serde(flatten)]
    pub(super) sftp: sftp::SftpInput,
    pub(super) local_path: Option<String>,
    pub(super) subdir: Option<String>,
    pub(super) encrypt_archives: Option<bool>,
    pub(super) recovery_key_confirmed: Option<bool>,
    pub(super) verify_after_backup: Option<bool>,
    pub(super) schedule_preset: Option<String>,
    pub(super) telegram_chat_id: Option<String>,
    pub(super) webhook_urls: Option<String>,
    pub(super) mode: Option<String>,
    pub(super) confirm_no_competing_backup_tool: Option<bool>,
    /// Mode that the page showed when it was loaded.
    pub(super) mode_shown: Option<String>,
    pub(super) confirm_leave_production: Option<bool>,
    pub(super) worm_lock_days: Option<u32>,
    pub(super) quota_gb: Option<u64>,
    pub(super) estimated_db_size_gb: Option<u64>,
    pub(super) confirm_worm_locked_space: Option<bool>,
    pub(super) confirm_worm_lock_weakened: Option<bool>,
    pub(super) start_first_backup: Option<bool>,
}

#[derive(Debug, Serialize)]
pub(super) struct WizardApplyResponse {
    pub(super) ok: bool,
    pub(super) summary: String,
    pub(super) operation_id: String,
    pub(super) job_ids: Vec<String>,
    pub(super) server_role: String,
    pub(super) mode: String,
}

pub(super) struct WizardStorageNotifyInput {
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) vendor_profile: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    pub(super) sftp: sftp::SftpInput,
    pub(super) local_path: Option<String>,
    pub(super) subdir: Option<String>,
    pub(super) telegram_chat_id: Option<String>,
    pub(super) webhook_urls: Option<String>,
}

pub(super) fn apply_wizard_storage_and_notify(
    candidate: &mut DaemonConfig,
    input: WizardStorageNotifyInput,
) {
    if let Some(np) = clean_opt(input.network_profile) {
        candidate.network_profile = match np.as_str() {
            "offline_lan" => NetworkProfile::OfflineLan,
            _ => NetworkProfile::TailscaleStrict,
        };
    }
    if input.tailscale_target_ip.is_some() {
        candidate.tailscale_target_ip = clean_opt(input.tailscale_target_ip);
    }
    if let Some(vp) = clean_opt(input.vendor_profile) {
        candidate.storage.vendor_profile = parse_vendor_profile(&vp);
    }
    if input.smb_unc.is_some() {
        candidate.storage.smb_unc = clean_opt(input.smb_unc);
    }
    if input.smb_username.is_some() {
        candidate.storage.smb_username = clean_opt(input.smb_username);
    }
    if input.s3_endpoint.is_some() {
        candidate.storage.s3_endpoint = clean_opt(input.s3_endpoint);
    }
    if input.s3_region.is_some() {
        candidate.storage.s3_region = clean_opt(input.s3_region);
    }
    if input.s3_bucket.is_some() {
        candidate.storage.s3_bucket = clean_opt(input.s3_bucket);
    }
    if input.s3_ca_cert_path.is_some() {
        candidate.storage.s3_ca_cert_path = clean_opt(input.s3_ca_cert_path).map(PathBuf::from);
    }
    if input.local_path.is_some() {
        candidate.storage.local_path = clean_opt(input.local_path).map(PathBuf::from);
    }
    let storage_type = clean_opt(input.storage_type);
    if let Some(st) = storage_type.as_deref() {
        match st {
            "smb" => {
                candidate.storage.local_path = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
                candidate.storage.s3_ca_cert_path = None;
            }
            "s3" => {
                candidate.storage.local_path = None;
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
            }
            "local" => {
                candidate.storage.smb_unc = None;
                candidate.storage.smb_username = None;
                candidate.storage.s3_endpoint = None;
                candidate.storage.s3_region = None;
                candidate.storage.s3_bucket = None;
                candidate.storage.s3_ca_cert_path = None;
            }
            _ => {}
        }
    }
    input
        .sftp
        .apply(&mut candidate.storage, storage_type.as_deref());
    if let Some(raw_sub) = input.subdir {
        candidate.storage.subdir = raw_sub.trim().to_string();
    }
    if candidate.network_profile == NetworkProfile::TailscaleStrict
        && candidate.tailscale_target_ip.is_none()
    {
        candidate.tailscale_target_ip = extract_tailscale_ip_from_storage(&candidate.storage);
    }
    // Fail-safe tighten SMB3 encryption if the wizard moved away from TailscaleStrict or a literal Tailscale IP.
    if candidate.storage.smb_transport_encryption == SmbTransportEncryption::AutoInTailscale
        && crate::pipeline::effective_smb_require_encryption(candidate)
    {
        candidate.storage.smb_transport_encryption = SmbTransportEncryption::Required;
    }
    if let Some(raw_hooks) = input.webhook_urls {
        candidate.notify.webhook_urls = raw_hooks
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    if input.telegram_chat_id.is_some() {
        if let Some(chat_id) = clean_opt(input.telegram_chat_id) {
            let existing = candidate.notify.telegram.as_ref();
            candidate.notify.telegram = Some(TelegramConfig {
                chat_id,
                bot_token_env: existing
                    .map(|t| t.bot_token_env.clone())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| DEFAULT_TELEGRAM_BOT_TOKEN_ENV.to_string()),
                bot_token: existing.and_then(|t| t.bot_token.clone()),
                api_base_url: existing.and_then(|t| t.api_base_url.clone()),
            });
        } else {
            candidate.notify.telegram = None;
        }
    }
}

pub(super) fn hotspare_collides_with_backup_source(
    cfg: &DaemonConfig,
    target_conn: &DbmsConnectionConfig,
    source_database: &str,
    target_database_name: Option<&str>,
) -> Option<String> {
    crate::jobs::check_hotspare_source_collision(
        &cfg.databases,
        &cfg.connections,
        &cfg.jobs,
        target_conn,
        source_database,
        target_database_name,
    )
}

pub(super) fn unique_wizard_connection_id(
    conns: &[DbmsConnectionConfig],
    base_slug: &str,
    engine: DatabaseEngine,
    host: &str,
    port: Option<u16>,
    instance_name: Option<&str>,
) -> String {
    let matches_endpoint = |c: &DbmsConnectionConfig| {
        c.engine == engine
            && c.host.eq_ignore_ascii_case(host)
            && c.port == port
            && c.instance_name
                .as_deref()
                .unwrap_or("")
                .eq_ignore_ascii_case(instance_name.unwrap_or(""))
    };
    if let Some(existing) = conns.iter().find(|c| c.id.eq_ignore_ascii_case(base_slug)) {
        if matches_endpoint(existing) {
            return existing.id.clone();
        }
        for n in 2..=10_000u32 {
            let cand = format!("{base_slug}-{n}");
            if let Some(found) = conns.iter().find(|c| c.id.eq_ignore_ascii_case(&cand)) {
                if matches_endpoint(found) {
                    return found.id.clone();
                }
            } else {
                return cand;
            }
        }
    }
    base_slug.to_string()
}

const WIZARD_BACKUP_JOB_ID: &str = "wizard-backup-job";
const WIZARD_HOTSPARE_TASK_ID: &str = "wizard-hotspare-task";

/// Picks the config id a wizard writes for `conn_id`, given existing `(id, connection_id)` pairs.
///
/// Re-running a wizard for the same connection updates its own entry; running it for another server
/// gets a new id, so the first server's job or task is never silently replaced (#140).
fn wizard_entry_id(base: &str, conn_id: &str, existing: &[(&str, &str)]) -> String {
    let is_wizard_id = |id: &str| {
        id.get(..base.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(base))
            && matches!(id.as_bytes().get(base.len()), None | Some(b'-'))
    };
    if let Some((id, _)) = existing
        .iter()
        .find(|(id, conn)| is_wizard_id(id) && conn.eq_ignore_ascii_case(conn_id))
    {
        return (*id).to_string();
    }
    let taken = |cand: &str| existing.iter().any(|(id, _)| id.eq_ignore_ascii_case(cand));
    if !taken(base) {
        return base.to_string();
    }
    let stem = format!("{base}-{}", slugify_id(conn_id));
    let mut candidate = stem.clone();
    let mut n = 2u32;
    while taken(&candidate) {
        candidate = format!("{stem}-{n}");
        n += 1;
    }
    candidate
}

pub(super) fn wizard_backup_job_id(cfg: &DaemonConfig, conn_id: &str) -> String {
    let existing: Vec<(&str, &str)> = cfg
        .jobs
        .iter()
        .map(|j| (j.id.as_str(), j.connection_id.as_str()))
        .collect();
    wizard_entry_id(WIZARD_BACKUP_JOB_ID, conn_id, &existing)
}

fn wizard_hotspare_task_id(cfg: &DaemonConfig, conn_id: &str) -> String {
    let existing: Vec<(&str, &str)> = cfg
        .restore_tasks
        .iter()
        .map(|t| (t.id.as_str(), t.target_connection_id.as_str()))
        .collect();
    wizard_entry_id(WIZARD_HOTSPARE_TASK_ID, conn_id, &existing)
}

pub(super) const DEFAULT_DB_PASSWORD_KEY: &str = "DB2WORM_DB_PASSWORD";
pub(super) const DEFAULT_HOTSPARE_PASSWORD_KEY: &str = "DB2WORM_HOTSPARE_DB_PASSWORD";

/// Returns `base_key`, or the next free `<base_key>_<n>` when saved connections already use it, so
/// onboarding a second server never overwrites the first server's password.
pub(super) fn next_free_db_password_key(cfg: &DaemonConfig, base_key: &str) -> String {
    let in_use = |key: &str| {
        let matches = |env: Option<&str>| {
            env.map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(DEFAULT_DB_PASSWORD_KEY)
                .eq_ignore_ascii_case(key)
        };
        cfg.connections
            .iter()
            .any(|c| !c.windows_auth && matches(c.password_env.as_deref()))
            || cfg
                .databases
                .iter()
                .any(|d| !d.windows_auth && matches(d.password_env.as_deref()))
    };
    let mut key = base_key.to_string();
    let mut n = 2u32;
    while in_use(&key) {
        key = format!("{base_key}_{n}");
        n += 1;
    }
    key
}

pub(super) async fn wizard_apply_backup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardBackupApplyRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&current, &headers, None);
    let mut candidate = current.clone();

    if let Some(name) = clean_opt(req.server_name) {
        candidate.server.server_name = name;
    }
    if let Some(tz) = clean_opt(req.timezone)
        && let Err(problem) = apply_time_zone(&mut candidate, &tz, ui_locale)
    {
        return Json(WizardApplyResponse {
            ok: false,
            summary: problem,
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    candidate.server.role = match clean_opt(req.server_role).as_deref() {
        Some(r) => ServerRole::parse_or_default(r),
        None if !candidate.restore_tasks.is_empty() => ServerRole::Combined,
        None => ServerRole::Backup,
    };

    let engine = match req.engine.trim().to_ascii_lowercase().as_str() {
        "postgresql" | "postgres" | "pg" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = req.host.trim().to_string();
    if host.is_empty() {
        return Json(WizardApplyResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Bitte den Datenbankserver (Host) angeben.",
                "Database server host must not be empty."
            ),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    let port = match clean_opt(req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: say!(
                        ui_locale,
                        "Der Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535.",
                        "Invalid database port '{raw}' (must be 1..65535)."
                    ),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: format!("{:?}", candidate.mode),
                })
                .into_response();
            }
        },
        None => None,
    };
    let pw_env = clean_opt(req.password_env).or_else(|| Some("DB2WORM_DB_PASSWORD".to_string()));
    if let Some(ref env_name) = pw_env
        && let Err(err) = validate_db_password_env_name(env_name)
    {
        return Json(WizardApplyResponse {
            ok: false,
            summary: err,
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    let conn_name = clean_opt(req.connection_name).unwrap_or_else(|| match engine {
        DatabaseEngine::MsSql => format!("MS SQL ({host})"),
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => format!("PostgreSQL ({host})"),
    });
    let eff_instance = (engine == DatabaseEngine::MsSql)
        .then(|| clean_opt(req.instance_name))
        .flatten();
    let conn_id = clean_opt(req.connection_id)
        .filter(|id| {
            candidate
                .connections
                .iter()
                .any(|c| c.id.eq_ignore_ascii_case(id))
        })
        .unwrap_or_else(|| {
            let slug = slugify_id(&conn_name);
            let base = if slug.is_empty() {
                "wizard-primary-db"
            } else {
                slug.as_str()
            };
            unique_wizard_connection_id(
                &candidate.connections,
                base,
                engine,
                &host,
                port,
                eff_instance.as_deref(),
            )
        });
    let existing_conn = candidate
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id));
    let preserved_ca_cert = existing_conn.and_then(|c| c.ca_cert_path.clone());
    let preserved_staging_dir = if engine == DatabaseEngine::MsSql {
        existing_conn.and_then(|c| c.sql_server_staging_dir.clone())
    } else {
        None
    };
    let new_conn = DbmsConnectionConfig {
        id: conn_id.clone(),
        name: conn_name.clone(),
        engine,
        host,
        port,
        instance_name: eff_instance,
        windows_auth: engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false),
        username: clean_opt(req.username),
        password_env: pw_env,
        encrypt_connection: req.encrypt_connection.unwrap_or(true),
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && req.trust_server_certificate.unwrap_or(true),
        ca_cert_path: preserved_ca_cert,
        sql_server_staging_dir: preserved_staging_dir,
        enabled: true,
    };
    if let Some(slot) = candidate
        .connections
        .iter_mut()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
    {
        *slot = new_conn;
    } else {
        candidate.connections.push(new_conn);
    }

    apply_wizard_storage_and_notify(
        &mut candidate,
        WizardStorageNotifyInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            vendor_profile: req.vendor_profile,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            s3_ca_cert_path: req.s3_ca_cert_path,
            sftp: req.sftp,
            local_path: req.local_path,
            subdir: req.subdir,
            telegram_chat_id: req.telegram_chat_id,
            webhook_urls: req.webhook_urls,
        },
    );

    if let Some(enc) = req.encrypt_archives {
        candidate.encrypt_archives = enc;
    }
    if let Some(conf) = req.recovery_key_confirmed {
        candidate.recovery_key_confirmed = conf;
    }
    if let Some(q) = req.quota_gb.filter(|&v| v > 0) {
        candidate.storage.quota_gb = q;
    }
    if let Some(lock_d) = req.worm_lock_days {
        candidate.storage.worm_lock_days = lock_d;
        if candidate.storage.retention_days < lock_d {
            candidate.storage.retention_days = lock_d;
        }
    }
    candidate.storage.align_profile_with_kind();
    if let Err(problem) = sftp::check_before_save(&candidate.storage, ui_locale) {
        return Json(WizardApplyResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Nicht gespeichert: {problem} (op={op_id})",
                "Not saved: {problem} (op={op_id})"
            ),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    let mut direct_fresh_cutover_approved = false;
    if let Some(mode_raw) = clean_opt(req.mode) {
        let choice = choose_mode(
            current.mode,
            req.mode_shown.as_deref(),
            &mode_raw,
            req.confirm_leave_production.unwrap_or(false),
        );
        if choice == ModeChoice::UnconfirmedLeave {
            return Json(WizardApplyResponse {
                ok: false,
                summary: leave_production_message(ui_locale, op_id),
                operation_id: op_id.to_string(),
                job_ids: Vec::new(),
                server_role: candidate.server.role.as_str().to_string(),
                mode: "production".to_string(),
            })
            .into_response();
        }
        if choice == ModeChoice::EnterProduction {
            let existing_targets = !current.databases.is_empty() || !current.jobs.is_empty();
            if existing_targets {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: say!(ui_locale, "Eine Installation im Testbetrieb wechselt nicht über den Assistenten in den Produktivbetrieb. Nutze Einstellungen, Datenbanken, „Vom Testbetrieb zum Produktivbetrieb“, damit ein anderes Backup-Programm (z. B. SqlBak) seine Kette nicht verliert.", "Cutover safeguard: an existing TEST installation cannot switch directly to PRODUCTION from the wizard. Use Settings, Databases, \"From Test to Production\" so competing backup tools (e.g. SqlBak) cannot lose their differential/log chain."),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: "test".to_string(),
                })
                .into_response();
            }
            if !req.confirm_no_competing_backup_tool.unwrap_or(false) {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: say!(ui_locale, "Bitte bestätige zuerst, dass auf diesem Server kein anderes Backup-Programm läuft (z. B. SqlBak, Veeam oder Sicherungen im SQL-Agent).", "Cutover safeguard: direct PRODUCTION activation on a fresh server requires explicit confirmation that no competing backup tool (e.g. SqlBak, Veeam, SQL Agent backup jobs) is active on this server."),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: "test".to_string(),
                })
                .into_response();
            }
            direct_fresh_cutover_approved = true;
        }
        candidate.mode = match choice {
            ModeChoice::Keep => current.mode,
            ModeChoice::EnterProduction => OperatingMode::Production,
            ModeChoice::LeaveProduction | ModeChoice::UnconfirmedLeave => OperatingMode::Test,
        };
    }

    let preset = clean_opt(req.schedule_preset).unwrap_or_else(|| "standard".to_string());
    let job_sched = apply_wizard_schedule_preset(&mut candidate.schedule, engine, preset.as_str());

    let selection_mode = match clean_opt(req.selection_mode).as_deref() {
        Some("selected") => DatabaseSelectionMode::Selected,
        _ => DatabaseSelectionMode::AllNonSystem,
    };
    let selected_dbs: Vec<String> = req
        .selected_databases
        .unwrap_or_default()
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if selection_mode == DatabaseSelectionMode::Selected && selected_dbs.is_empty() {
        return Json(WizardApplyResponse {
            ok: false,
            summary: say!(ui_locale, "Bitte mindestens eine Datenbank auswählen oder „Alle Benutzer-Datenbanken“ wählen.", "Select at least one database (or choose 'All Non-System Databases')."),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    let pg_backup_mode = if engine == DatabaseEngine::PostgreSql
        && clean_opt(req.pg_backup_mode).as_deref() == Some("physical_base_and_wal")
    {
        crate::config::PostgreSqlBackupMode::PhysicalBaseAndWal
    } else {
        crate::config::PostgreSqlBackupMode::LogicalDump
    };
    let job_id = wizard_backup_job_id(&candidate, &conn_id);
    // Re-running the wizard only updates what it asks for and keeps later customizations
    // (notifications, scripts, compression level, advanced options).
    let prev_job = candidate
        .jobs
        .iter()
        .find(|j| j.id.eq_ignore_ascii_case(&job_id))
        .cloned();
    let default_job_name = if job_id == WIZARD_BACKUP_JOB_ID {
        format!("{} Backup", candidate.server.server_name)
    } else {
        format!("{conn_name} Backup")
    };
    let prev = prev_job.unwrap_or_else(|| BackupJobConfig {
        name: default_job_name,
        ..BackupJobConfig::default()
    });
    let new_job = BackupJobConfig {
        id: job_id.clone(),
        name: prev.name,
        enabled: true,
        connection_id: conn_id,
        selection_mode,
        selected_databases: selected_dbs,
        destination_label: candidate.storage.target_id.clone(),
        estimated_db_size_gb: req.estimated_db_size_gb.filter(|&v| v > 0),
        show_system_databases: prev.show_system_databases,
        schedule: job_sched,
        notifications: prev.notifications,
        compression: CompressionOptions {
            encrypt: candidate.encrypt_archives,
            ..prev.compression
        },
        scripts: prev.scripts,
        options: JobOptionsConfig {
            verify_after_backup: req.verify_after_backup.unwrap_or(false),
            pg_backup_mode,
            ..prev.options
        },
    };
    if let Some(slot) = candidate
        .jobs
        .iter_mut()
        .find(|j| j.id.eq_ignore_ascii_case(&job_id))
    {
        *slot = new_job;
    } else {
        candidate.jobs.push(new_job);
    }
    for task in candidate.restore_tasks.iter().filter(|t| t.enabled) {
        if let Some(t_conn) = candidate
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id) && c.enabled)
            && let Some(msg) = hotspare_collides_with_backup_source(
                &candidate,
                t_conn,
                &task.source_database,
                task.target_database_name.as_deref(),
            )
        {
            return Json(WizardApplyResponse {
                ok: false,
                summary: msg,
                operation_id: op_id.to_string(),
                job_ids: Vec::new(),
                server_role: candidate.server.role.as_str().to_string(),
                mode: format!("{:?}", candidate.mode),
            })
            .into_response();
        }
    }

    if let Some(weakening) = WormLockWeakening::detect(&state, &current, &candidate)
        && !req.confirm_worm_lock_weakened.unwrap_or(false)
    {
        return Json(serde_json::json!({
            "ok": false,
            "summary": weakening.confirm_required_error(ui_locale, op_id),
            "operation_id": op_id.to_string(),
            "job_ids": [],
            "server_role": candidate.server.role.as_str(),
            "mode": format!("{:?}", candidate.mode),
            "worm_lock_confirm_required": true,
        }))
        .into_response();
    }

    if !req.confirm_worm_locked_space.unwrap_or(false) {
        let proj = {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            compute_worm_projection_sync(&candidate, None, Some(&cat))
        };
        if proj.estimate.exceeds_warn_threshold {
            let msg = format_worm_confirm_required_error(&proj, candidate.locale, op_id);
            return Json(serde_json::json!({
                "ok": false,
                "summary": msg,
                "operation_id": op_id.to_string(),
                "job_ids": [],
                "server_role": candidate.server.role.as_str(),
                "mode": format!("{:?}", candidate.mode),
                "worm_confirm_required": true,
            }))
            .into_response();
        }
    }

    if let Err(err) = save_config_async(candidate.clone(), state.config_path.clone()).await {
        return Json(WizardApplyResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Die Einstellungen passen noch nicht: {err}",
                "Configuration validation failed: {err}"
            ),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    state.replace_config(candidate.clone());
    announce_worm_lock_weakening(&state, &current, &candidate, op_id);
    let mut dispatched_jobs = Vec::new();
    if req.start_first_backup.unwrap_or(false) {
        let act = match candidate.mode {
            OperatingMode::Test => ScheduledAction::FullCopyOnly,
            OperatingMode::Production => ScheduledAction::FullRegular,
        };
        let jid = state
            .coordinator
            .spawn_named_job(Arc::clone(&state), job_id.clone(), act);
        dispatched_jobs.push(jid.to_string());
    }
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        if direct_fresh_cutover_approved {
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "cutover.direct_activated",
                "Production mode activated via Backup Server Wizard on fresh server (no competing backup tool confirmed)",
            ));
        }
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "wizard.backup.apply",
            format!(
                "Backup Server Wizard applied (role={}, mode={:?}, jobs_started={})",
                candidate.server.role.as_str(),
                candidate.mode,
                dispatched_jobs.len()
            ),
        ));
    }

    let mode_str = match candidate.mode {
        OperatingMode::Test => "test",
        OperatingMode::Production => "production",
    };
    Json(WizardApplyResponse {
        ok: true,
        summary: if dispatched_jobs.is_empty() {
            say!(ui_locale, "Gespeichert. Dieser Server sichert jetzt deine Datenbanken (Rolle {}, Modus {mode_str}).", "Backup Server configuration saved (role={}, mode={mode_str}).",
                candidate.server.role.as_str()
            )
        } else {
            say!(ui_locale, "Gespeichert (Rolle {}, Modus {mode_str}). Die erste Sicherung läuft im Hintergrund (Job {}).", "Backup Server saved (role={}, mode={mode_str}) and first backup started in background (job {}).",
                candidate.server.role.as_str(),
                dispatched_jobs[0]
            )
        },
        operation_id: op_id.to_string(),
        job_ids: dispatched_jobs,
        server_role: candidate.server.role.as_str().to_string(),
        mode: mode_str.to_string(),
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct WizardHotspareApplyRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) server_name: Option<String>,
    pub(super) combined_mode: Option<bool>,
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) vendor_profile: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    #[serde(flatten)]
    pub(super) sftp: sftp::SftpInput,
    pub(super) local_path: Option<String>,
    pub(super) subdir: Option<String>,
    pub(super) engine: String,
    pub(super) connection_id: Option<String>,
    pub(super) connection_name: Option<String>,
    pub(super) host: String,
    pub(super) port: Option<String>,
    pub(super) instance_name: Option<String>,
    pub(super) windows_auth: Option<bool>,
    pub(super) username: Option<String>,
    pub(super) password_env: Option<String>,
    pub(super) encrypt_connection: Option<bool>,
    pub(super) trust_server_certificate: Option<bool>,
    pub(super) source_database: Option<String>,
    pub(super) target_database_name: Option<String>,
    pub(super) standby_mode: Option<String>,
    pub(super) poll_interval_minutes: Option<u32>,
    pub(super) checkdb_hour_utc: Option<u32>,
    pub(super) encrypt_archives: Option<bool>,
    pub(super) telegram_chat_id: Option<String>,
    pub(super) webhook_urls: Option<String>,
    pub(super) start_initial_sync: Option<bool>,
}

pub(super) async fn wizard_apply_hotspare_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardHotspareApplyRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&current, &headers, None);
    let mut candidate = current.clone();

    if let Some(name) = clean_opt(req.server_name) {
        candidate.server.server_name = name;
    }
    // Preserve dedicated Hotspare role when `combined_mode` is omitted, even if paused backup
    // jobs or legacy DB targets remain configured (scheduler pauses them while role == Hotspare).
    let has_active_backups = current.server.role != ServerRole::Hotspare
        && (current.jobs.iter().any(|j| j.enabled) || current.databases.iter().any(|d| d.enabled));
    candidate.server.role = match req.combined_mode {
        Some(true) => ServerRole::Combined,
        Some(false) => ServerRole::Hotspare,
        None if has_active_backups => ServerRole::Combined,
        None => ServerRole::Hotspare,
    };

    let engine = match req.engine.trim().to_ascii_lowercase().as_str() {
        "postgresql" | "postgres" | "pg" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = req.host.trim().to_string();
    if host.is_empty() {
        return Json(WizardApplyResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Bitte den Datenbankserver (Host) des Ersatzservers angeben.",
                "Hotspare target database host must not be empty."
            ),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    let port = match clean_opt(req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(WizardApplyResponse {
                    ok: false,
                    summary: say!(
                        ui_locale,
                        "Der Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535.",
                        "Invalid target database port '{raw}' (must be 1..65535)."
                    ),
                    operation_id: op_id.to_string(),
                    job_ids: Vec::new(),
                    server_role: candidate.server.role.as_str().to_string(),
                    mode: format!("{:?}", candidate.mode),
                })
                .into_response();
            }
        },
        None => None,
    };
    let pw_env = clean_opt(req.password_env).or_else(|| Some("DB2WORM_DB_PASSWORD".to_string()));
    if let Some(ref env_name) = pw_env
        && let Err(err) = validate_db_password_env_name(env_name)
    {
        return Json(WizardApplyResponse {
            ok: false,
            summary: err,
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    let conn_name = clean_opt(req.connection_name).unwrap_or_else(|| match engine {
        DatabaseEngine::MsSql => format!("Hotspare MS SQL ({host})"),
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            format!("Hotspare PostgreSQL ({host})")
        }
    });
    let eff_instance = (engine == DatabaseEngine::MsSql)
        .then(|| clean_opt(req.instance_name))
        .flatten();
    let conn_id = clean_opt(req.connection_id)
        .filter(|id| {
            candidate
                .connections
                .iter()
                .any(|c| c.id.eq_ignore_ascii_case(id))
        })
        .unwrap_or_else(|| {
            let slug = slugify_id(&conn_name);
            let base = if slug.is_empty() {
                "wizard-hotspare-db"
            } else {
                slug.as_str()
            };
            unique_wizard_connection_id(
                &candidate.connections,
                base,
                engine,
                &host,
                port,
                eff_instance.as_deref(),
            )
        });
    let existing_conn = candidate
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id));
    let preserved_ca_cert = existing_conn.and_then(|c| c.ca_cert_path.clone());
    let preserved_staging_dir = if engine == DatabaseEngine::MsSql {
        existing_conn.and_then(|c| c.sql_server_staging_dir.clone())
    } else {
        None
    };
    let new_conn = DbmsConnectionConfig {
        id: conn_id.clone(),
        name: conn_name,
        engine,
        host,
        port,
        instance_name: eff_instance,
        windows_auth: engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false),
        username: clean_opt(req.username),
        password_env: pw_env,
        encrypt_connection: req.encrypt_connection.unwrap_or(true),
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && req.trust_server_certificate.unwrap_or(true),
        ca_cert_path: preserved_ca_cert,
        sql_server_staging_dir: preserved_staging_dir,
        enabled: true,
    };
    if let Some(slot) = candidate
        .connections
        .iter_mut()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
    {
        *slot = new_conn;
    } else {
        candidate.connections.push(new_conn);
    }

    apply_wizard_storage_and_notify(
        &mut candidate,
        WizardStorageNotifyInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            vendor_profile: req.vendor_profile,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            s3_ca_cert_path: req.s3_ca_cert_path,
            sftp: req.sftp,
            local_path: req.local_path,
            subdir: req.subdir,
            telegram_chat_id: req.telegram_chat_id,
            webhook_urls: req.webhook_urls,
        },
    );
    if let Some(enc) = req.encrypt_archives {
        candidate.encrypt_archives = enc;
    }
    if let Err(problem) = sftp::check_before_save(&candidate.storage, ui_locale) {
        return Json(WizardApplyResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Nicht gespeichert: {problem} (op={op_id})",
                "Not saved: {problem} (op={op_id})"
            ),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    let mode = RestoreMirrorMode::parse_or_default(
        clean_opt(req.standby_mode).as_deref(),
        RestoreMirrorMode::Standby,
    );
    let source_database = clean_opt(req.source_database).unwrap_or_else(|| "*".to_string());
    let target_database_name = clean_opt(req.target_database_name);
    if let Some(t_conn) = candidate
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
        && let Some(collision_msg) = hotspare_collides_with_backup_source(
            &candidate,
            t_conn,
            &source_database,
            target_database_name.as_deref(),
        )
    {
        return Json(WizardApplyResponse {
            ok: false,
            summary: collision_msg,
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }
    let poll_interval_minutes = req.poll_interval_minutes.unwrap_or(10).clamp(1, 1440);
    let checkdb_hour_utc = req.checkdb_hour_utc.map(|h| h.min(23));
    let task_id = wizard_hotspare_task_id(&candidate, &conn_id);
    let run_after_backup = candidate.server.role == ServerRole::Combined;
    let source_worm_subdir = candidate.storage.subdir.clone();
    let known = candidate
        .restore_tasks
        .iter()
        .position(|t| t.id.eq_ignore_ascii_case(&task_id));
    let index = known.unwrap_or_else(|| {
        candidate.restore_tasks.push(RestoreMirrorTaskConfig {
            id: task_id.clone(),
            name: format!("Hotspare Mirror ({})", candidate.server.server_name),
            overwrite_existing: true,
            verify_checkdb: true,
            ..Default::default()
        });
        candidate.restore_tasks.len() - 1
    });
    // Whatever the wizard does not ask for stays as the operator set it on the standby page.
    let task = &mut candidate.restore_tasks[index];
    task.enabled = true;
    task.source_worm_subdir = source_worm_subdir;
    task.source_database = source_database;
    task.target_connection_id = conn_id;
    task.target_database_name = target_database_name;
    task.restore_mode = mode;
    task.run_after_backup = run_after_backup;
    task.poll_interval_minutes = poll_interval_minutes;
    if checkdb_hour_utc.is_some() || known.is_none() {
        task.checkdb_hour_utc = checkdb_hour_utc;
    }

    if let Err(err) = save_config_async(candidate.clone(), state.config_path.clone()).await {
        return Json(WizardApplyResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Die Einstellungen passen noch nicht: {err}",
                "Hotspare configuration validation failed: {err}"
            ),
            operation_id: op_id.to_string(),
            job_ids: Vec::new(),
            server_role: candidate.server.role.as_str().to_string(),
            mode: format!("{:?}", candidate.mode),
        })
        .into_response();
    }

    state.replace_config(candidate.clone());
    let mut dispatched = Vec::new();
    if req.start_initial_sync.unwrap_or(false) {
        let jid = state
            .coordinator
            .spawn_standby_task(Arc::clone(&state), task_id.clone(), true);
        dispatched.push(jid.to_string());
    }
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "wizard.hotspare.apply",
            format!(
                "Hotspare Server Wizard applied (role={}, initial_sync_started={})",
                candidate.server.role.as_str(),
                !dispatched.is_empty()
            ),
        ));
    }

    let sched_note = if candidate.server.role == ServerRole::Combined {
        "backup schedules remain active"
    } else {
        "backup schedules paused"
    };
    let verify_label = if engine == DatabaseEngine::PostgreSql {
        "restore verification"
    } else {
        "DBCC CHECKDB"
    };
    Json(WizardApplyResponse {
        ok: true,
        summary: if dispatched.is_empty() {
            say!(ui_locale, "Ersatzserver gespeichert (Rolle {}): {sched_note}, laufender Abgleich und regelmäßige Prüfung ({verify_label}) sind aktiv.", "Hotspare Server saved (server_role={}) — {sched_note}, continuous sync & regular {verify_label} active.",
                candidate.server.role.as_str()
            )
        } else {
            say!(ui_locale, "Ersatzserver gestartet (Rolle {}): {sched_note}, erster Abgleich und Prüfung ({verify_label}) laufen (Job {}).", "Hotspare Server activated (server_role={}) — {sched_note}, initial Sync + {verify_label} started (job {}).",
                candidate.server.role.as_str(),
                dispatched[0]
            )
        },
        operation_id: op_id.to_string(),
        job_ids: dispatched,
        server_role: candidate.server.role.as_str().to_string(),
        mode: match candidate.mode {
            OperatingMode::Test => "test",
            OperatingMode::Production => "production",
        }
        .to_string(),
    })
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct WizardDisasterPlanRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) database: String,
    pub(super) engine: Option<String>,
    pub(super) source_id: Option<String>,
    pub(super) source_worm_subdir: Option<String>,
    pub(super) stop_at_utc: Option<String>,
    pub(super) target_database: Option<String>,
    pub(super) allow_overwrite: Option<bool>,
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) local_path: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    #[serde(flatten)]
    pub(super) sftp: sftp::SftpInput,
}

#[derive(Debug, Serialize)]
pub(super) struct WizardDisasterPlanStep {
    pub(super) kind: String,
    /// Missing when the database server did not report it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) started_utc: Option<String>,
    pub(super) finished_utc: String,
    pub(super) archive_file_name: String,
    pub(super) archive_size_bytes: u64,
    pub(super) codec_badge: String,
}

/// Formats a concise archive codec + optional LZLab parity sidecar badge for restore plans.
pub(super) fn format_manifest_codec_badge(
    manifest: Option<&db2worm_core::BackupManifest>,
) -> String {
    let Some(m) = manifest else {
        return "7z".to_string();
    };
    let base = match m.archive_codec {
        Some(db2worm_core::ArchiveCodec::LzLabV1) => "LZLab (.lzl)",
        Some(db2worm_core::ArchiveCodec::Zip) => "ZIP",
        Some(db2worm_core::ArchiveCodec::None) => "Raw",
        Some(db2worm_core::ArchiveCodec::SevenZip) => "7z",
        None => {
            let lower = m.archive_file_name.to_ascii_lowercase();
            if lower.ends_with(".lzl") {
                "LZLab (.lzl)"
            } else if lower.ends_with(".zip") {
                "ZIP"
            } else if lower.ends_with(".7z") {
                "7z"
            } else {
                "Raw"
            }
        }
    };
    match m.recovery_sidecar.as_ref() {
        Some(sc) => {
            let ext = match sc.format {
                db2worm_core::RecoverySidecarFormat::Lzrf01 => ".lzf",
                db2worm_core::RecoverySidecarFormat::Lzlr01
                | db2worm_core::RecoverySidecarFormat::Lzlr02 => ".lzr",
            };
            format!("{base} + {ext} K{}", sc.parity_k)
        }
        None => base.to_string(),
    }
}

/// Shared single-source-of-truth builder for `db2worm-restore prepare` CLI commands rendered on
/// both `/restore` and Setup Wizard 3 (Disaster Recovery), including storage flags and LZLab pins.
#[allow(clippy::too_many_arguments)]
#[derive(Debug, Serialize)]
pub(super) struct WizardDisasterPlanResponse {
    pub(super) ok: bool,
    pub(super) engine: String,
    pub(super) covered_until_utc: String,
    pub(super) steps: Vec<WizardDisasterPlanStep>,
    pub(super) total_archive_bytes: u64,
    pub(super) limitation: Option<String>,
    pub(super) restore_script: String,
    pub(super) cli_command: String,
    pub(super) error: Option<String>,
    pub(super) operation_id: String,
}

pub(super) async fn wizard_disaster_plan_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardDisasterPlanRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let clock = cfg.display_clock(ui_locale);
    let mut plan_cfg = cfg.clone();
    apply_wizard_storage_override(
        &mut plan_cfg,
        WizardStorageOverrideInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            local_path: req.local_path,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            s3_ca_cert_path: req.s3_ca_cert_path,
            sftp: req.sftp,
            subdir: None,
        },
    );
    let db_name = req.database.trim().to_string();
    if db_name.is_empty() {
        return Json(WizardDisasterPlanResponse {
            ok: false,
            engine: String::new(),
            covered_until_utc: String::new(),
            steps: Vec::new(),
            total_archive_bytes: 0,
            limitation: None,
            restore_script: String::new(),
            cli_command: String::new(),
            error: Some(say!(
                ui_locale,
                "Bitte zuerst eine Datenbank auswählen.",
                "Please select a database first."
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let target_utc: Option<DateTime<Utc>> = match clean_opt(req.stop_at_utc) {
        Some(raw) => match clock.parse(&raw) {
            Ok(dt) => Some(dt),
            Err(err) => {
                return Json(WizardDisasterPlanResponse {
                    ok: false,
                    engine: String::new(),
                    covered_until_utc: String::new(),
                    steps: Vec::new(),
                    total_archive_bytes: 0,
                    limitation: None,
                    restore_script: String::new(),
                    cli_command: String::new(),
                    error: Some(clock.explain(&raw, err)),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        },
        None => None,
    };

    // Preserve explicit `Some("")` to target the share root; fall back only when omitted (`None`).
    let raw_plan_subdir = match req.source_worm_subdir {
        Some(raw) => raw.trim().to_string(),
        None => cfg.storage.subdir.clone(),
    };
    let plan_subdir = match normalize_rel_path(&raw_plan_subdir) {
        Ok(clean) => clean,
        Err(err) => {
            return Json(WizardDisasterPlanResponse {
                ok: false,
                engine: String::new(),
                covered_until_utc: String::new(),
                steps: Vec::new(),
                total_archive_bytes: 0,
                limitation: None,
                restore_script: String::new(),
                cli_command: String::new(),
                error: Some(say!(
                    ui_locale,
                    "Der Unterordner '{raw_plan_subdir}' ist ungültig: {err}",
                    "Invalid WORM storage subdirectory '{raw_plan_subdir}': {err}"
                )),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };

    let requested_engine: Option<DatabaseEngine> = match clean_opt(req.engine) {
        Some(raw) => {
            if raw.eq_ignore_ascii_case("mssql") {
                Some(DatabaseEngine::MsSql)
            } else if raw.eq_ignore_ascii_case("postgres") || raw.eq_ignore_ascii_case("postgresql")
            {
                Some(DatabaseEngine::PostgreSql)
            } else {
                return Json(WizardDisasterPlanResponse {
                    ok: false,
                    engine: String::new(),
                    covered_until_utc: String::new(),
                    steps: Vec::new(),
                    total_archive_bytes: 0,
                    limitation: None,
                    restore_script: String::new(),
                    cli_command: String::new(),
                    error: Some(say!(ui_locale, "Der Datenbanktyp '{raw}' ist ungültig (möglich: 'mssql' oder 'postgresql').", "Invalid database engine '{raw}' (expected 'mssql' or 'postgresql')."
                    )),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        }
        None => None,
    };

    let st_bg = Arc::clone(&state);
    let db_for_q = db_name.clone();
    let scope_tid_q = cfg.storage.target_id.clone();
    let scope_sub_q = plan_subdir.clone();
    // Preserve explicit `Some("")` for legacy untagged manifests vs `None` (omitted -> require unique source/engine).
    let raw_source_id = req.source_id.map(|s| s.trim().to_string());
    let raw_source_id_for_cli = raw_source_id.clone();
    let (rows, ambiguity_err) = tokio::task::spawn_blocking(move || {
        let mut all = st_bg
            .catalog
            .lock()
            .map(|c| {
                c.list_all_active_for_database(&db_for_q)
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        // Scope strictly to active storage target, WORM subdirectory, requested engine, and
        // engine-specific DB name equality (#65).
        all.retain(|r| {
            (scope_tid_q.trim().is_empty() || r.target_id.eq_ignore_ascii_case(scope_tid_q.trim()))
                && rel_path_within_subdir(&r.rel_path, &scope_sub_q)
                && requested_engine.is_none_or(|eng| r.manifest.engine == eng)
                && db2worm_core::db_names_match(
                    r.manifest.engine,
                    &r.manifest.database_name,
                    &db_for_q,
                )
        });
        match raw_source_id.as_deref() {
            Some("") => {
                all.retain(|r| {
                    r.manifest
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .is_none_or(str::is_empty)
                });
                let engines: std::collections::BTreeSet<String> =
                    all.iter().map(|r| format!("{:?}", r.manifest.engine)).collect();
                if engines.len() > 1 {
                    let list: Vec<String> = engines.into_iter().collect();
                    return (
                        Vec::new(),
                        Some(format!(
                            "Ambiguous restore plan: '{db_for_q}' exists for multiple engines ({}). Pass 'engine' explicitly.",
                            list.join(", ")
                        )),
                    );
                }
                (all, None)
            }
            Some(sid) => {
                all.retain(|r| {
                    r.manifest
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| {
                            db2worm_core::source_id_key(r.manifest.engine, s)
                                == db2worm_core::source_id_key(r.manifest.engine, sid)
                        })
                });
                let engines: std::collections::BTreeSet<String> =
                    all.iter().map(|r| format!("{:?}", r.manifest.engine)).collect();
                if engines.len() > 1 {
                    let list: Vec<String> = engines.into_iter().collect();
                    return (
                        Vec::new(),
                        Some(format!(
                            "Ambiguous restore plan: '{db_for_q}' ({sid}) exists for multiple engines ({}). Pass 'engine' explicitly.",
                            list.join(", ")
                        )),
                    );
                }
                (all, None)
            }
            None => {
                let mut distinct_sources: std::collections::BTreeSet<String> =
                    std::collections::BTreeSet::new();
                for r in &all {
                    let eng = match r.manifest.engine {
                        DatabaseEngine::MsSql => "mssql",
                        DatabaseEngine::PostgreSql | DatabaseEngine::Files => "postgres",
                    };
                    let key = r
                        .manifest
                        .source_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!("{eng}:{}", db2worm_core::source_id_key(r.manifest.engine, s)))
                        .unwrap_or_else(|| format!("{eng}:[legacy/untagged]"));
                    distinct_sources.insert(key);
                }
                if distinct_sources.len() > 1 {
                    let list: Vec<String> = distinct_sources.into_iter().collect();
                    return (
                        Vec::new(),
                        Some(format!(
                            "Ambiguous restore plan: '{db_for_q}' exists across {} sources/engines ({}). Select a specific source_id and engine explicitly.",
                            list.len(),
                            list.join(", ")
                        )),
                    );
                }
                (all, None)
            }
        }
    })
    .await
    .unwrap_or_default();

    if let Some(amb_err) = ambiguity_err {
        return Json(WizardDisasterPlanResponse {
            ok: false,
            engine: String::new(),
            covered_until_utc: String::new(),
            steps: Vec::new(),
            total_archive_bytes: 0,
            limitation: None,
            restore_script: String::new(),
            cli_command: String::new(),
            error: Some(amb_err),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    if rows.is_empty() {
        return Json(WizardDisasterPlanResponse {
            ok: false,
            engine: String::new(),
            covered_until_utc: String::new(),
            steps: Vec::new(),
            total_archive_bytes: 0,
            limitation: None,
            restore_script: String::new(),
            cli_command: String::new(),
            error: Some(say!(ui_locale, "Für '{db_name}' sind keine Sicherungen bekannt. Klicke zuerst in Schritt 1 auf „Sicherungen suchen“.", "No backups indexed for '{db_name}'. Run 'Scan WORM Storage' in Step 1 first."
            )),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let manifests: Vec<_> = rows.iter().map(|r| r.manifest.clone()).collect();
    let is_pg = manifests[0].engine == DatabaseEngine::PostgreSql;
    let target_db =
        clean_opt(req.target_database).unwrap_or_else(|| format!("{db_name}_Recovered"));
    let allow_overwrite = req.allow_overwrite.unwrap_or(false);

    let chain_uses_lzlab = manifests.iter().any(|m| {
        m.archive_codec == Some(db2worm_core::ArchiveCodec::LzLabV1) || m.recovery_sidecar.is_some()
    });
    let cli_command = build_restore_prepare_cli_command(
        &plan_cfg,
        &plan_subdir,
        &db_name,
        is_pg,
        raw_source_id_for_cli.as_deref(),
        &target_db,
        allow_overwrite,
        target_utc,
        "./restore-kit",
        chain_uses_lzlab,
    );

    let is_system_target = matches!(
        target_db.to_ascii_lowercase().as_str(),
        "master" | "model" | "msdb" | "tempdb" | "postgres" | "template0" | "template1"
    );
    let renamed_safe_target =
        !db2worm_core::db_names_match(manifests[0].engine, &target_db, &db_name)
            && !is_system_target;

    let started = |m: Option<&db2worm_core::BackupManifest>| {
        m.and_then(|m| backup_times(m).0).map(|at| clock.second(at))
    };
    if is_pg {
        match select_postgres_restore_strategy(&manifests, target_utc) {
            Ok(PgRestoreStrategy::PhysicalPitr(plan)) => {
                let script = render_pg_pitr_prepare_runbook(
                    &db_name,
                    &cli_command,
                    plan.base_backup.timeline_id,
                    plan.wal_segments.len(),
                    plan.covered_until_utc,
                    plan.target_utc,
                    "./restore-kit",
                    cfg!(windows),
                );
                let mut steps = Vec::with_capacity(1 + plan.wal_segments.len());
                let mut total_archive_bytes = 0u64;
                let base_m = manifests
                    .iter()
                    .find(|m| m.archive_file_name == plan.base_backup.path);
                let base_bytes = base_m.map_or(0, |m| m.archive_size_bytes);
                total_archive_bytes = total_archive_bytes.saturating_add(base_bytes);
                steps.push(WizardDisasterPlanStep {
                    kind: "FULL (pg_basebackup)".to_string(),
                    started_utc: started(base_m),
                    finished_utc: clock.second(plan.base_backup.finished_at_utc),
                    archive_file_name: plan.base_backup.path.clone(),
                    archive_size_bytes: base_bytes,
                    codec_badge: format_manifest_codec_badge(base_m),
                });
                for seg in &plan.wal_segments {
                    let wm = manifests.iter().find(|m| m.archive_file_name == seg.path);
                    let seg_bytes = wm.map_or(0, |m| m.archive_size_bytes);
                    total_archive_bytes = total_archive_bytes.saturating_add(seg_bytes);
                    let seg_ts = seg.last_commit_utc.unwrap_or(seg.archived_at_utc);
                    steps.push(WizardDisasterPlanStep {
                        kind: "WAL".to_string(),
                        started_utc: started(wm),
                        finished_utc: clock.second(seg_ts),
                        archive_file_name: seg.path.clone(),
                        archive_size_bytes: seg_bytes,
                        codec_badge: format_manifest_codec_badge(wm),
                    });
                }
                for (_, hm) in select_pg_timeline_history_manifests(
                    &manifests,
                    plan.base_backup.system_identifier,
                ) {
                    total_archive_bytes = total_archive_bytes.saturating_add(hm.archive_size_bytes);
                    steps.push(WizardDisasterPlanStep {
                        kind: "HISTORY".to_string(),
                        started_utc: started(Some(hm)),
                        finished_utc: clock.second(hm.created_at_utc),
                        archive_file_name: hm.archive_file_name.clone(),
                        archive_size_bytes: hm.archive_size_bytes,
                        codec_badge: format_manifest_codec_badge(Some(hm)),
                    });
                }
                Json(WizardDisasterPlanResponse {
                    ok: true,
                    engine: "postgresql".to_string(),
                    covered_until_utc: plan
                        .covered_until_utc
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                    steps,
                    total_archive_bytes,
                    limitation: Some(
                        "PostgreSQL physical pg_basebackup + WAL PITR recovers an entire PGDATA cluster offline. Run Step 1 (`db2worm-restore prepare`) and execute the generated `restore-pitr.sh` / `restore-pitr.ps1` script from `./restore-kit` so canonical `wal_archive` paths and all user-defined tablespaces are preserved."
                            .to_string(),
                    ),
                    restore_script: script,
                    cli_command,
                    error: None,
                    operation_id: op_id.to_string(),
                })
                .into_response()
            }
            Ok(PgRestoreStrategy::LogicalDump(m)) => {
                let safe_db = sanitize_identifier(&m.database_name);
                let dump_rel = format!("./restore-kit/pg_{}/{}", m.backup_id, m.original_file_name);
                let globals = format!("./restore-kit/pg_{}/{safe_db}_globals.sql", m.backup_id);
                let has_globals = matches!(
                    m.pg_globals_status,
                    Some(PgGlobalsStatus::Included | PgGlobalsStatus::IncludedNoRolePasswords)
                );
                let script = match generate_postgres_restore_script_with_options(
                    &target_db,
                    allow_overwrite,
                    renamed_safe_target,
                    &dump_rel,
                    has_globals.then_some(globals.as_str()),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        return Json(WizardDisasterPlanResponse {
                            ok: false,
                            engine: "postgresql".to_string(),
                            covered_until_utc: m
                                .created_at_utc
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                            steps: Vec::new(),
                            total_archive_bytes: m.archive_size_bytes,
                            limitation: None,
                            restore_script: String::new(),
                            cli_command,
                            error: Some(say!(
                                ui_locale,
                                "Das Wiederherstellungs-Skript konnte nicht erzeugt werden: {e}",
                                "Restore script generation failed: {e}"
                            )),
                            operation_id: op_id.to_string(),
                        })
                        .into_response();
                    }
                };
                let steps = vec![WizardDisasterPlanStep {
                    kind: m.backup_kind.as_str().to_string(),
                    started_utc: started(Some(m)),
                    finished_utc: clock.second(m.created_at_utc),
                    archive_file_name: m.archive_file_name.clone(),
                    archive_size_bytes: m.archive_size_bytes,
                    codec_badge: format_manifest_codec_badge(Some(m)),
                }];
                Json(WizardDisasterPlanResponse {
                    ok: true,
                    engine: "postgresql".to_string(),
                    covered_until_utc: m
                        .created_at_utc
                        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
                    steps,
                    total_archive_bytes: m.archive_size_bytes,
                    limitation: postgres_logical_fallback_warning(&manifests, target_utc, m),
                    restore_script: script,
                    cli_command,
                    error: None,
                    operation_id: op_id.to_string(),
                })
                .into_response()
            }
            Err(err) => Json(WizardDisasterPlanResponse {
                ok: false,
                engine: "postgresql".to_string(),
                covered_until_utc: String::new(),
                steps: Vec::new(),
                total_archive_bytes: 0,
                limitation: None,
                restore_script: String::new(),
                cli_command,
                error: Some(err.to_string()),
                operation_id: op_id.to_string(),
            })
            .into_response(),
        }
    } else {
        match build_mssql_plan_from_manifests(&manifests, target_utc) {
            Ok(plan) => {
                let mut steps = Vec::with_capacity(plan.steps.len());
                let mut script_steps = Vec::with_capacity(plan.steps.len());
                let mut total_bytes = 0u64;
                for (idx, h) in plan.steps.iter().enumerate() {
                    let matched = manifests.iter().find(|m| {
                        m.mssql_lsn
                            .as_ref()
                            .is_some_and(|l| l.backup_set_guid == h.backup_set_guid)
                    });
                    let size = matched.map(|m| m.archive_size_bytes).unwrap_or(0);
                    total_bytes = total_bytes.saturating_add(size);
                    let arch = matched
                        .map(|m| m.archive_file_name.clone())
                        .unwrap_or_else(|| h.backup_set_guid.clone());
                    let native_name = matched
                        .map(|m| m.original_file_name.clone())
                        .unwrap_or_else(|| format!("{}.bak", h.backup_set_guid));
                    let step_id = matched
                        .map(|m| m.backup_id.to_string())
                        .unwrap_or_else(|| h.backup_set_guid.clone());
                    steps.push(WizardDisasterPlanStep {
                        kind: h.backup_kind.as_str().to_string(),
                        started_utc: started(matched),
                        finished_utc: clock.second(h.backup_finish_utc),
                        archive_file_name: arch,
                        archive_size_bytes: size,
                        codec_badge: format_manifest_codec_badge(matched),
                    });
                    // Match `stage_and_decrypt_chain_with_options`'s per-step folder layout so
                    // repeated `<db>_LOG.trn` native filenames never overwrite each other (#6).
                    script_steps.push((
                        h.backup_kind,
                        format!(r"C:\RestoreKit\step_{idx:03}_{step_id}\{native_name}"),
                    ));
                }
                let first = &plan.steps[0];
                let offset_windows: Vec<(
                    chrono::DateTime<chrono::Utc>,
                    chrono::DateTime<chrono::Utc>,
                    Option<i32>,
                )> = plan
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
                let (stopat_tz_offset, dst_ambiguous) =
                    db2worm_core::select_stopat_offset_minutes(&offset_windows, target_utc, None);
                let dst_limitation = dst_ambiguous.then(|| {
                    say!(ui_locale, "In diesem Zeitraum wurde die Uhr umgestellt. Prüfe vor der Wiederherstellung, ob der gewählte Zeitpunkt stimmt.", "Target timestamp falls between backup steps spanning a DST transition; verify local STOPAT offset before executing restore.")
                });
                // Preserve per-step logical file membership so post-FULL files emit MOVE on their
                // introducing DIFF/LOG step rather than failing on the FULL statement.
                let per_step_logical_files: Vec<Vec<_>> =
                    plan.steps.iter().map(|s| s.logical_files.clone()).collect();
                let use_checksum = plan
                    .steps
                    .iter()
                    .all(|s| s.has_backup_checksums.unwrap_or(true));
                let script = match generate_mssql_restore_script_with_options(
                    &target_db,
                    &script_steps,
                    &MsSqlRestoreScriptOptions {
                        allow_overwrite,
                        stop_at_utc: target_utc,
                        server_utc_offset_minutes: stopat_tz_offset,
                        logical_files: &first.logical_files,
                        per_step_logical_files: &per_step_logical_files,
                        use_checksum,
                        skip_restore_test_suffix_guard: renamed_safe_target,
                        ..Default::default()
                    },
                ) {
                    Ok(mut s) => {
                        if let Some(ref warn_text) = dst_limitation {
                            s = format!("-- WARNING: {warn_text}\n{s}");
                        }
                        s
                    }
                    Err(e) => {
                        return Json(WizardDisasterPlanResponse {
                            ok: false,
                            engine: "mssql".to_string(),
                            covered_until_utc: plan
                                .covered_until_utc
                                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                            steps,
                            total_archive_bytes: total_bytes,
                            limitation: dst_limitation,
                            restore_script: String::new(),
                            cli_command,
                            error: Some(say!(
                                ui_locale,
                                "Das Wiederherstellungs-Skript konnte nicht erzeugt werden: {e}",
                                "Restore script generation failed: {e}"
                            )),
                            operation_id: op_id.to_string(),
                        })
                        .into_response();
                    }
                };
                Json(WizardDisasterPlanResponse {
                    ok: true,
                    engine: "mssql".to_string(),
                    covered_until_utc: plan
                        .covered_until_utc
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                    steps,
                    total_archive_bytes: total_bytes,
                    limitation: dst_limitation,
                    restore_script: script,
                    cli_command,
                    error: None,
                    operation_id: op_id.to_string(),
                })
                .into_response()
            }
            Err(err) => {
                let best_hint =
                    build_mssql_best_reachable_from_manifests(&manifests, target_utc)
                        .ok()
                        .map(|best| {
                            say!(ui_locale, "Der letzte vollständig wiederherstellbare Zeitpunkt ist {} ({} Schritte). Wähle diesen Zeitpunkt oder nutze --latest-reachable.", "Best reachable intact recovery point: {} ({} step(s)). Use --latest-reachable or select that timestamp.",
                                best.plan
                                    .covered_until_utc
                                    .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                                best.plan.steps.len()
                            )
                        });
                Json(WizardDisasterPlanResponse {
                    ok: false,
                    engine: "mssql".to_string(),
                    covered_until_utc: String::new(),
                    steps: Vec::new(),
                    total_archive_bytes: 0,
                    limitation: best_hint,
                    restore_script: String::new(),
                    cli_command,
                    error: Some(err.to_string()),
                    operation_id: op_id.to_string(),
                })
                .into_response()
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct WizardDisasterExecuteRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) target_connection_id: String,
    pub(super) source_database: String,
    pub(super) source_id: Option<String>,
    pub(super) source_worm_subdir: Option<String>,
    pub(super) target_database: String,
    pub(super) stop_at_utc: Option<String>,
    pub(super) allow_overwrite: Option<bool>,
    pub(super) confirm_overwrite: Option<bool>,
    pub(super) run_checkdb: Option<bool>,
    pub(super) relocate_data_dir: Option<String>,
    pub(super) storage_type: Option<String>,
    pub(super) network_profile: Option<String>,
    pub(super) tailscale_target_ip: Option<String>,
    pub(super) smb_unc: Option<String>,
    pub(super) smb_username: Option<String>,
    pub(super) local_path: Option<String>,
    pub(super) s3_endpoint: Option<String>,
    pub(super) s3_region: Option<String>,
    pub(super) s3_bucket: Option<String>,
    pub(super) s3_ca_cert_path: Option<String>,
    #[serde(flatten)]
    pub(super) sftp: sftp::SftpInput,
    pub(super) smb_password_once: Option<String>,
    pub(super) s3_access_key_once: Option<String>,
    pub(super) s3_secret_key_once: Option<String>,
    pub(super) archive_password_once: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct WizardDisasterExecuteResponse {
    pub(super) ok: bool,
    pub(super) summary: String,
    pub(super) job_id: Option<String>,
    pub(super) operation_id: String,
}

pub(super) async fn wizard_disaster_execute_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WizardDisasterExecuteRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let clock = cfg.display_clock(ui_locale);
    let conn_id = req.target_connection_id.trim().to_string();
    let source_db = req.source_database.trim().to_string();
    let target_db = req.target_database.trim().to_string();
    if conn_id.is_empty() || source_db.is_empty() || target_db.is_empty() {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Bitte Zielserver, Datenbank und Name der Zieldatenbank angeben.",
                "Target DBMS connection, source database, and target database name are required."
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    // Anti-exfiltration guard (#92): live disaster restore ONLY runs against a saved DBMS connection.
    if !cfg
        .connections
        .iter()
        .any(|c| c.id.eq_ignore_ascii_case(&conn_id) && c.enabled)
    {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(ui_locale, "Die Verbindung '{conn_id}' muss gespeichert und aktiv sein, bevor die Wiederherstellung starten kann (#92).", "Target DBMS connection '{conn_id}' must be saved and enabled before starting a live disaster restore (#92)."
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    if matches!(
        target_db.to_ascii_lowercase().as_str(),
        "master" | "model" | "msdb" | "tempdb" | "postgres" | "template0" | "template1"
    ) {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(ui_locale, "Zum Schutz des Servers wird die Systemdatenbank '{target_db}' nicht überschrieben.", "Safety guard: refusing to restore over system database '{target_db}'."
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let allow_overwrite = req.allow_overwrite.unwrap_or(false);
    let confirm_overwrite = req.confirm_overwrite.unwrap_or(false);
    if (allow_overwrite || target_db.eq_ignore_ascii_case(&source_db)) && !confirm_overwrite {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(ui_locale, "Bitte bestätige zuerst ausdrücklich, dass '{target_db}' überschrieben werden darf.", "Safety guard: restoring into '{target_db}' with overwrite or matching source name requires explicit overwrite confirmation."
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let stop_at_utc = match clean_opt(req.stop_at_utc) {
        Some(raw) => match clock.parse(&raw) {
            Ok(dt) => Some(dt),
            Err(err) => {
                return Json(WizardDisasterExecuteResponse {
                    ok: false,
                    summary: clock.explain(&raw, err),
                    job_id: None,
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        },
        None => None,
    };

    // Preserve explicit `Some("")` to target the share root; fall back only when omitted (`None`).
    let raw_subdir = match req.source_worm_subdir {
        Some(raw) => raw.trim().to_string(),
        None => cfg.storage.subdir.clone(),
    };
    let subdir = match normalize_rel_path(&raw_subdir) {
        Ok(clean) => clean,
        Err(err) => {
            return Json(WizardDisasterExecuteResponse {
                ok: false,
                summary: say!(
                    ui_locale,
                    "Der Unterordner '{raw_subdir}' ist ungültig: {err}",
                    "Invalid WORM storage subdirectory '{raw_subdir}': {err}"
                ),
                job_id: None,
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };

    let has_storage_override = req.storage_type.is_some()
        || req.network_profile.is_some()
        || req.tailscale_target_ip.is_some()
        || req.smb_unc.is_some()
        || req.smb_username.is_some()
        || req.local_path.is_some()
        || req.s3_endpoint.is_some()
        || req.s3_region.is_some()
        || req.s3_bucket.is_some()
        || req.s3_ca_cert_path.is_some()
        || req.sftp.is_given();
    let sftp_once = req.sftp.login_once();

    let mut exec_cfg = cfg.clone();
    apply_wizard_storage_override(
        &mut exec_cfg,
        WizardStorageOverrideInput {
            storage_type: req.storage_type,
            network_profile: req.network_profile,
            tailscale_target_ip: req.tailscale_target_ip,
            smb_unc: req.smb_unc,
            smb_username: req.smb_username,
            local_path: req.local_path,
            s3_endpoint: req.s3_endpoint,
            s3_region: req.s3_region,
            s3_bucket: req.s3_bucket,
            s3_ca_cert_path: req.s3_ca_cert_path,
            sftp: req.sftp,
            subdir: Some(subdir.clone()),
        },
    );

    if exec_cfg.storage.kind() == StorageKind::Smb && exec_cfg.storage.smb_unc.is_none() {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(ui_locale, "Bitte zuerst in Schritt 1 angeben, wo die Sicherungen liegen.", "Select a WORM storage target (SMB UNC, S3 endpoint/bucket, or local path) in Step 1 before executing live disaster restore."),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    if let Err(err) = exec_cfg.validate_smb_transport_policy() {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Die Verbindung zum Speicher ist nicht sicher genug eingestellt: {err}",
                "Storage transport security policy blocked disaster restore: {err}"
            ),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let smb_once = password_once(req.smb_password_once);
    let s3_ak_once = clean_opt(req.s3_access_key_once).map(SecretString::new);
    let s3_sk_once = clean_opt(req.s3_secret_key_once).map(SecretString::new);
    let s3_keys_once = match (s3_ak_once, s3_sk_once) {
        (Some(ak), Some(sk)) => Some((ak, sk)),
        (Some(_), None) | (None, Some(_)) => {
            return Json(WizardDisasterExecuteResponse {
                ok: false,
                summary: say!(ui_locale, "Für die Wiederherstellung von S3 werden Access Key und Secret Key zusammen gebraucht.", "Provide both one-time S3 Access Key and Secret Key together before starting live disaster restore against an S3 endpoint."),
                job_id: None,
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
        (None, None) => None,
    };
    let arch_once = password_once(req.archive_password_once);

    // Anti-exfiltration guard (#92): never send stored vault/env SMB or S3 credentials to an unsaved target!
    let (same_smb, same_s3) = wizard_storage_matches_saved(&exec_cfg, &cfg);
    if exec_cfg.storage.local_path.is_none()
        && exec_cfg.storage.s3_endpoint.is_some()
        && !same_s3
        && s3_keys_once.is_none()
    {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(ui_locale, "Das S3-Ziel ist noch nicht gespeichert. Gib Access Key und Secret Key einmalig ein oder speichere das Ziel zuerst (#92).", "S3 target differs from saved configuration — enter one-time S3 Access & Secret Keys or save storage settings first before starting live disaster restore (#92)."),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    // The job runs in the background, so a missing server key is reported here and not later.
    let sftp_problem = sftp::check_before_save(&exec_cfg.storage, ui_locale).and_then(|()| {
        sftp::choose_login(
            &mut exec_cfg.storage,
            &cfg.storage,
            sftp_once.clone(),
            ui_locale,
        )
    });
    if let Err(problem) = sftp_problem {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: problem,
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    if exec_cfg.storage.kind() == StorageKind::Smb
        && exec_cfg.storage.smb_unc.is_some()
        && !same_smb
        && smb_once.is_none()
    {
        return Json(WizardDisasterExecuteResponse {
            ok: false,
            summary: say!(ui_locale, "Das NAS-Ziel ist noch nicht gespeichert. Gib das SMB-Passwort einmalig ein oder speichere das Ziel zuerst (#92).", "SMB target differs from saved configuration — enter a one-time SMB password or save storage settings first before starting live disaster restore (#92)."),
            job_id: None,
            operation_id: op_id.to_string(),
        })
        .into_response();
    }

    let storage_override = if has_storage_override || s3_keys_once.is_some() || sftp_once.is_some()
    {
        let allow_stored_storage_secrets = if exec_cfg.storage.local_path.is_some() {
            false
        } else if exec_cfg.storage.s3_endpoint.is_some() {
            same_s3 && s3_keys_once.is_none()
        } else if exec_cfg.storage.kind() == StorageKind::Sftp {
            exec_cfg.storage.sftp_login_once.is_none()
        } else {
            same_smb
        };
        Some(crate::DisasterStorageOverride {
            network_profile: exec_cfg.network_profile,
            tailscale_target_ip: exec_cfg.tailscale_target_ip,
            storage: exec_cfg.storage,
            allow_stored_storage_secrets,
            s3_keys_override: s3_keys_once,
        })
    } else {
        None
    };

    let dr_req = DisasterRestoreRequest {
        source_database: source_db.clone(),
        // Preserve `Some("")` for explicit legacy untagged timelines vs `None` (requires unique source).
        source_id: req.source_id.map(|s| s.trim().to_string()),
        source_worm_subdir: subdir,
        target_database: target_db.clone(),
        stop_at_utc,
        allow_overwrite,
        run_checkdb: req.run_checkdb.unwrap_or(true),
        relocate_data_dir: clean_opt(req.relocate_data_dir).map(PathBuf::from),
    };

    let job_id = state.coordinator.spawn_disaster_restore_with_storage(
        Arc::clone(&state),
        conn_id,
        dr_req,
        smb_once,
        arch_once,
        storage_override,
    );
    Json(WizardDisasterExecuteResponse {
        ok: true,
        summary: say!(ui_locale, "Die Wiederherstellung von '{source_db}' nach '{target_db}' läuft im Hintergrund (Job {job_id}).", "Live Disaster Recovery started in background for '{source_db}' -> '{target_db}' (job {job_id})."
        ),
        job_id: Some(job_id.to_string()),
        operation_id: job_id.to_string(),
    })
    .into_response()
}
