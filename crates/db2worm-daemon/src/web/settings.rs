use super::*;
use crate::run_profile::{
    PHASE_LZLAB_RECOMMEND, PHASE_LZLAB_SELF_TEST, PHASE_TEST_UPLOAD, PHASE_UPLOAD_BENCHMARK,
    PHASE_WORM_PROBE, RunKind,
};

pub(super) async fn render_settings_page_async(
    cfg: DaemonConfig,
    state: Arc<AppState>,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    tokio::task::spawn_blocking(move || {
        render_settings_page(&cfg, &state, locale, theme, status_message, status_is_error)
    })
    .await
    .unwrap_or_else(|e| Html(format!("Settings render error: {e}")))
}

pub(super) async fn settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> impl IntoResponse {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let (flash_msg, flash_err) = state.take_flash(params.flash_id.as_deref());
    render_settings_page_async(cfg, Arc::clone(&state), locale, theme, flash_msg, flash_err).await
}

/// What the mode field of a submitted page means for the current mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ModeChoice {
    Keep,
    EnterProduction,
    LeaveProduction,
    /// The page left out the confirmation that the DIFF and LOG backups stop.
    UnconfirmedLeave,
}

/// Compares the submitted mode with the one that the page showed when it was loaded. A page from
/// before the cutover still says "test", which must not silently end production.
pub(super) fn choose_mode(
    current: OperatingMode,
    shown: Option<&str>,
    sent: &str,
    is_confirmed: bool,
) -> ModeChoice {
    let parse = |raw: &str| {
        if raw.trim().eq_ignore_ascii_case("production") {
            OperatingMode::Production
        } else {
            OperatingMode::Test
        }
    };
    let shown = shown.map(str::trim).filter(|s| !s.is_empty()).map(parse);
    let sent = parse(sent);
    if sent == current || shown == Some(sent) {
        return ModeChoice::Keep;
    }
    match (current, shown) {
        (OperatingMode::Test, _) => ModeChoice::EnterProduction,
        // Without the mode of the page nobody knows whether this was a decision.
        (OperatingMode::Production, None) => ModeChoice::Keep,
        (OperatingMode::Production, Some(_)) if is_confirmed => ModeChoice::LeaveProduction,
        (OperatingMode::Production, Some(_)) => ModeChoice::UnconfirmedLeave,
    }
}

pub(super) fn leave_production_message(locale: Locale, op_id: OperationId) -> String {
    say!(
        locale,
        "Nicht gespeichert: Im Testbetrieb macht DB2WORM keine Zwischenstände und Protokolle mehr. Bitte bestätige den Wechsel mit dem Häkchen unter dem Betriebsmodus (op={op_id}).",
        "Not saved: In test mode DB2WORM no longer makes DIFF and LOG backups. Please confirm the switch with the checkbox below the operating mode (op={op_id})."
    )
}

/// Saves which databases deliberately have no backup.
pub(super) async fn save_ignored_databases_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let mut candidate = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&candidate, &headers, Some(&params));
    let shown = extract_all_urlencoded_fields(&body, "shown");
    let ignored = extract_all_urlencoded_fields(&body, "ignored");
    candidate.ignored_databases =
        crate::coverage::updated_ignore_list(&candidate, &shown, &ignored);
    let saved = save_config_async(candidate.clone(), state.config_path.clone()).await;
    let (event, msg) = match &saved {
        Ok(()) => {
            let list = candidate.ignored_databases.join(", ");
            state.replace_config(candidate);
            (
                AuditEvent::success(
                    op_id,
                    "settings.ignored_databases",
                    format!("Databases without backup on purpose: [{list}]"),
                ),
                say!(
                    locale,
                    "Gespeichert. Angehakte Datenbanken meldet DB2WORM nicht mehr (op={op_id}).",
                    "Saved. DB2WORM no longer points out the ticked databases (op={op_id})."
                ),
            )
        }
        Err(err) => (
            AuditEvent::failure(
                op_id,
                "settings.ignored_databases",
                "E_CONFIG_SAVE",
                err.to_string(),
            ),
            say!(
                locale,
                "Nicht gespeichert: {err} (op={op_id})",
                "Failed to save: {err} (op={op_id})"
            ),
        ),
    };
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&event);
    }
    let flash_id = state.push_flash(msg, saved.is_err());
    build_prg_redirect("/settings", locale, theme, &flash_id, None)
}

pub(super) async fn save_settings_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<SettingsForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate.locale = Locale::parse_or_default(&form.locale);
    candidate.theme = Theme::parse_or_default(&form.theme);
    if let Some(ch) = form.update_channel.as_deref() {
        candidate.updates.channel = UpdateChannel::parse_or_default(ch);
    }
    let mode_choice = choose_mode(
        current.mode,
        form.mode_shown.as_deref(),
        &form.mode,
        form.confirm_leave_production.is_some(),
    );
    if let ModeChoice::Keep = mode_choice {
        candidate.mode = current.mode;
    }
    if let ModeChoice::LeaveProduction = mode_choice {
        candidate.mode = OperatingMode::Test;
    }
    if let ModeChoice::UnconfirmedLeave = mode_choice {
        let msg = leave_production_message(ui_locale, op_id);
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    // Never allow bypassing the guided 3-step cutover from Test directly to Production (#7)!
    if let ModeChoice::EnterProduction = mode_choice {
        let msg = say!(
            ui_locale,
            "Nicht gespeichert: Der Wechsel vom Test- in den Produktivbetrieb läuft über „Vom Testbetrieb zum Produktivbetrieb“ unter Datenbanken. Dort prüft DB2WORM zuerst eine Vollsicherung und das erste Protokoll (op={op_id}).",
            "Rejected: Direct switch from Test to Production is blocked. Use “From Test to Production” under Databases, so that a verified regular FULL and first LOG succeed first (op={op_id})."
        );
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "settings.save",
            "E_CUTOVER_REQUIRED",
            msg.clone(),
        ));
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let parsed_numbers: Result<(), String> = (|| {
        candidate.storage.quota_gb = parse_required_u64(&form.quota_gb, "quota_gb")?;
        candidate.storage.retention_days =
            parse_required_u32(&form.retention_days, "retention_days")?;
        candidate.storage.worm_lock_days =
            parse_required_u32(&form.worm_lock_days, "worm_lock_days")?;
        if let Some(v) =
            parse_optional_u32(form.smb_parallel_streams.as_deref(), "smb_parallel_streams")?
        {
            candidate.storage.smb_parallel_streams = u8::try_from(v).unwrap_or(u8::MAX);
        }
        if let Some(v) = parse_optional_u32(
            form.upload_outage_tolerance_secs.as_deref(),
            "upload_outage_tolerance_secs",
        )? {
            candidate.storage.upload_outage_tolerance_secs = u64::from(v);
        }
        candidate.schedule.full_hour_utc =
            parse_required_u32(&form.full_hour_utc, "full_hour_utc")?;
        candidate.schedule.full_minute_utc =
            parse_required_u32(&form.full_minute_utc, "full_minute_utc")?;
        if let Some(v) =
            parse_optional_u32(form.diff_start_hour_utc.as_deref(), "diff_start_hour_utc")?
        {
            candidate.schedule.diff_start_hour_utc = v;
        }
        if let Some(v) = parse_optional_u32(form.diff_end_hour_utc.as_deref(), "diff_end_hour_utc")?
        {
            candidate.schedule.diff_end_hour_utc = v;
        }
        if let Some(v) =
            parse_optional_u32(form.diff_interval_hours.as_deref(), "diff_interval_hours")?
        {
            candidate.schedule.diff_interval_hours = v;
        }
        if let Some(v) = parse_optional_u32(form.diff_minute_utc.as_deref(), "diff_minute_utc")? {
            candidate.schedule.diff_minute_utc = v;
        }
        candidate.schedule.log_interval_minutes =
            parse_required_u32(&form.log_interval_minutes, "log_interval_minutes")?;
        if let Some(v) = parse_optional_u32(form.log_offset_minute.as_deref(), "log_offset_minute")?
        {
            candidate.schedule.log_offset_minute = v;
        }
        if let Some(v) =
            parse_optional_u32(form.restore_test_weekday.as_deref(), "restore_test_weekday")?
        {
            candidate.schedule.restore_test_weekday = v;
        }
        if let Some(v) = parse_optional_u32(
            form.restore_test_hour_utc.as_deref(),
            "restore_test_hour_utc",
        )? {
            candidate.schedule.restore_test_hour_utc = v;
        }
        if let Some(v) = parse_optional_u32(
            form.restore_test_minute_utc.as_deref(),
            "restore_test_minute_utc",
        )? {
            candidate.schedule.restore_test_minute_utc = v;
        }
        if let Some(raw_mem) = form.lzlab_max_memory_mib.as_deref() {
            let trimmed = raw_mem.trim();
            candidate.lzlab.max_memory_mib = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.parse::<u64>().map_err(|_| {
                    "lzlab_max_memory_mib must be a positive integer in MiB".to_string()
                })?)
            };
        }
        if let Some(raw_at) = form.lzlab_audit_threads.as_deref() {
            let trimmed = raw_at.trim();
            candidate.lzlab.audit_threads = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.parse::<u8>().map_err(|_| {
                    format!(
                        "lzlab_audit_threads must be within 1..={}",
                        db2worm_core::LZLAB_MAX_AUDIT_THREADS
                    )
                })?)
            };
        }
        if let Some(raw_dt) = form.lzlab_decode_threads.as_deref() {
            let trimmed = raw_dt.trim();
            candidate.lzlab.decode_threads = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.parse::<u8>().map_err(|_| {
                    format!(
                        "lzlab_decode_threads must be within 1..={}",
                        db2worm_core::LZLAB_MAX_DECODE_THREADS
                    )
                })?)
            };
        }
        Ok(())
    })();
    if let Err(err) = parsed_numbers {
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Nicht gespeichert: {err} (op={op_id})",
                "Rejected: {err} (op={op_id})"
            ),
            true,
        )
        .into_response();
    }
    if form.restore_test_enabled_present.as_deref() == Some("1") {
        candidate.schedule.restore_test_enabled = form
            .restore_test_enabled
            .as_deref()
            .is_some_and(|v| v == "true" || v == "1" || v == "on");
    }
    if form.allow_restore_test_on_source_server_present.as_deref() == Some("1") {
        candidate.schedule.allow_restore_test_on_source_server = form
            .allow_restore_test_on_source_server
            .as_deref()
            .is_some_and(|v| v == "true" || v == "1" || v == "on");
    }
    if form.encrypt_archives_present.as_deref() == Some("1") {
        candidate.encrypt_archives = form
            .encrypt_archives
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }
    if form.recovery_key_confirmed_present.as_deref() == Some("1")
        || form.recovery_key_confirmed.is_some()
    {
        candidate.recovery_key_confirmed = form
            .recovery_key_confirmed
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }

    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if form.lzlab_binary_path.is_some() {
        candidate.lzlab.binary_path = clean_opt(form.lzlab_binary_path).map(PathBuf::from);
        if let Some(path) = candidate.lzlab.configured_binary_path()
            && let Some(problem) = crate::config::untrusted_lzlab_path(path, &current, ui_locale)
        {
            let msg = format!("{problem} (op={op_id})");
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
    }
    if form.lzlab_expected_sha256.is_some() {
        candidate.lzlab.expected_sha256 =
            clean_opt(form.lzlab_expected_sha256).map(|s| s.to_ascii_lowercase());
    }
    if let Some(net) = form.network_profile.as_deref() {
        candidate.network_profile = if net.eq_ignore_ascii_case("offline_lan") {
            NetworkProfile::OfflineLan
        } else {
            NetworkProfile::TailscaleStrict
        };
    }
    if form.tailscale_target_ip.is_some() {
        candidate.tailscale_target_ip = clean_opt(form.tailscale_target_ip);
    }
    if form.tailscale_require_direct_present.as_deref() == Some("1") {
        candidate.tailscale_require_direct = form
            .tailscale_require_direct
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }
    if let Some(vp) = form.vendor_profile.as_deref() {
        candidate.storage.vendor_profile = parse_vendor_profile(vp);
    }
    if form.smb_unc.is_some() {
        candidate.storage.smb_unc = clean_opt(form.smb_unc);
    }
    if form.smb_username.is_some() {
        candidate.storage.smb_username = clean_opt(form.smb_username);
    }
    if let Some(enc) = form.smb_transport_encryption.as_deref() {
        candidate.storage.smb_transport_encryption = SmbTransportEncryption::parse_or_default(enc);
    }
    if form.smb_adaptive_large_mtu_present.as_deref() == Some("1") {
        candidate.storage.smb_adaptive_large_mtu = form
            .smb_adaptive_large_mtu
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }
    if let Some(verify) = form.remote_verify_mode.as_deref() {
        candidate.storage.remote_verify_mode = RemoteVerifyMode::parse_or_default(verify);
    }
    if form.override_stuck_part_breaker_present.as_deref() == Some("1") {
        candidate.storage.override_stuck_part_breaker = form
            .override_stuck_part_breaker
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    }
    if form.local_path.is_some() {
        candidate.storage.local_path = clean_opt(form.local_path).map(PathBuf::from);
    }
    if form.s3_endpoint.is_some() {
        candidate.storage.s3_endpoint = clean_opt(form.s3_endpoint);
    }
    if form.s3_region.is_some() {
        candidate.storage.s3_region = clean_opt(form.s3_region);
    }
    if form.s3_bucket.is_some() {
        candidate.storage.s3_bucket = clean_opt(form.s3_bucket);
    }
    if let Some(raw_lock) = form.s3_object_lock_mode.as_deref() {
        candidate.storage.s3_object_lock_mode = match raw_lock.trim().to_ascii_lowercase().as_str()
        {
            "governance" => Some(db2worm_storage::S3ObjectLockMode::Governance),
            "compliance" => Some(db2worm_storage::S3ObjectLockMode::Compliance),
            _ => None,
        };
    }
    if form.s3_ca_cert_path.is_some() {
        candidate.storage.s3_ca_cert_path = clean_opt(form.s3_ca_cert_path).map(PathBuf::from);
    }
    if let Some(st) = form.storage_type.as_deref().map(str::trim) {
        match st.to_ascii_lowercase().as_str() {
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
    form.sftp
        .apply(&mut candidate.storage, form.storage_type.as_deref());
    if let Some(raw_sub) = form.subdir {
        candidate.storage.subdir = raw_sub.trim().to_string();
    }
    if let Err(problem) = sftp::check_before_save(&candidate.storage, ui_locale) {
        let msg = say!(
            ui_locale,
            "Nicht gespeichert: {problem} (op={op_id})",
            "Rejected: {problem} (op={op_id})"
        );
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "settings.save",
                "E_SETTINGS_VALIDATION",
                msg.clone(),
            ));
        }
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }
    // Auto-derive Tailscale Target IP from SMB UNC / S3 Endpoint when left blank under Tailscale Strict.
    if candidate.network_profile == NetworkProfile::TailscaleStrict
        && candidate.tailscale_target_ip.is_none()
    {
        candidate.tailscale_target_ip = extract_tailscale_ip_from_storage(&candidate.storage);
    }
    // Preserve multi-webhook configurations (#32): full multiline list overrides explicitly,
    // while legacy single `webhook_url` updates only index 0 without truncating entries 2..N.
    if let Some(raw_list) = form.webhook_urls {
        candidate.notify.webhook_urls = raw_list
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    } else if form.webhook_url.is_some() {
        let mut updated = Vec::new();
        if let Some(first) = clean_opt(form.webhook_url) {
            updated.push(first);
        }
        if candidate.notify.webhook_urls.len() > 1 {
            updated.extend(candidate.notify.webhook_urls.iter().skip(1).cloned());
        }
        candidate.notify.webhook_urls = updated;
    }
    if form.telegram_chat_id.is_some() {
        if let Some(chat_id) = clean_opt(form.telegram_chat_id) {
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
    if form.dead_man_switch_url.is_some() {
        candidate.notify.dead_man_switch_url = clean_opt(form.dead_man_switch_url);
    }

    if let Some(weakening) = WormLockWeakening::detect(&state, &current, &candidate)
        && form.confirm_worm_lock_weakened.as_deref() != Some("true")
    {
        let msg = weakening.confirm_required_error(ui_locale, op_id);
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "settings.worm_lock_confirm_required",
                "E_WORM_LOCK_CONFIRM",
                weakening.describe(Locale::En),
            ));
        }
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let worm_tightened = candidate.storage.worm_lock_days > current.storage.worm_lock_days
        || candidate.storage.quota_gb < current.storage.quota_gb;
    let confirm_worm = form
        .confirm_worm_locked_space
        .as_deref()
        .is_some_and(|v| v == "true" || v == "on" || v == "1");
    if worm_tightened && !confirm_worm {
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
                    "settings.worm_confirm_required",
                    "E_WORM_SPACE_CONFIRM",
                    msg.clone(),
                ));
            }
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            announce_worm_lock_weakening(&state, &current, &candidate, op_id);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "settings.save",
                    format!(
                        "Updated settings (mode={:?}, lang={}, theme={})",
                        candidate.mode,
                        candidate.locale.code(),
                        candidate.theme.as_str()
                    ),
                ));
            }
            let msg = match candidate.locale {
                Locale::En => format!("Settings saved successfully (op={op_id})."),
                Locale::De => format!("Einstellungen gespeichert (op={op_id})."),
            };
            let mut resp = render_settings_page(
                &candidate,
                &state,
                candidate.locale,
                candidate.theme,
                msg,
                false,
            )
            .into_response();
            append_ui_pref_cookies(&mut resp, Some(candidate.locale), Some(candidate.theme));
            resp
        }
        Err(err) => {
            let current = state.config_snapshot();
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "settings.save",
                    "E_SETTINGS_VALIDATION",
                    err.to_string(),
                ));
            }
            let msg = say!(
                ui_locale,
                "Nicht gespeichert: {err} (op={op_id})",
                "Rejected: {err} (op={op_id})"
            );
            render_settings_page(&current, &state, ui_locale, ui_theme, msg, true).into_response()
        }
    }
}

pub(super) async fn save_update_settings_handler(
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
    let mut candidate = current.clone();
    if let Some(ch) = extract_urlencoded_field(&body, "update_channel") {
        candidate.updates.channel = UpdateChannel::parse_or_default(&ch);
    }
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.channel_saved",
                    format!(
                        "Updated release channel to '{}'",
                        candidate.updates.channel.as_str()
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!(
                    "Update-Kanal gespeichert: {} (op={op_id}).",
                    if candidate.updates.channel == UpdateChannel::Prerelease {
                        "Release Candidate"
                    } else {
                        "Stable"
                    }
                ),
                Locale::En => format!(
                    "Update channel saved: {} (op={op_id}).",
                    if candidate.updates.channel == UpdateChannel::Prerelease {
                        "Release Candidate"
                    } else {
                        "Stable"
                    }
                ),
            };
            render_settings_page(&candidate, &state, ui_locale, ui_theme, msg, false)
                .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Der Update-Kanal wurde nicht gespeichert: {err} (op={op_id})",
                "Failed to save update channel: {err} (op={op_id})"
            ),
            true,
        )
        .into_response(),
    }
}

pub(super) async fn save_secret_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SecretSaveRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let data_dir = cfg.data_dir.clone();
    let req_key = req.key.clone();
    let req_val = req.value;
    let is_archive_password = cfg.is_archive_password_key(&req_key);
    let res = tokio::task::spawn_blocking(move || {
        let save_res = if is_archive_password {
            replace_archive_password(&data_dir, &req_key, &req_val)
        } else {
            save_secret(&data_dir, &req_key, &req_val).map(|key| (key, None))
        };
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let keys = vault.keys();
        match save_res {
            Ok((clean_key, kept_as)) => {
                let (src, resolved_opt) =
                    vault.resolve_with_source(&clean_key, |k| std::env::var(k).ok());
                let fingerprint = if clean_key == "DB2WORM_7Z_PASSWORD" {
                    resolved_opt.as_ref().map(compute_key_check_fingerprint)
                } else {
                    None
                };
                Ok((clean_key, kept_as, src, keys, fingerprint))
            }
            Err(err) => Err((err.to_string(), keys)),
        }
    })
    .await;

    match res {
        Ok(Ok((clean_key, kept_as, src, keys, fingerprint))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let kept = kept_as
                    .as_ref()
                    .map(|k| format!("; replaced archive password kept as '{k}'"))
                    .unwrap_or_default();
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "secrets.save",
                    format!("Encrypted secret '{clean_key}' saved in local vault{kept}"),
                ));
            }
            let mut summary = match ui_locale {
                Locale::De => format!(
                    "Passwort '{clean_key}' sicher AES-256-GCM verschlüsselt im Tresor gespeichert."
                ),
                Locale::En => format!(
                    "Secret '{clean_key}' encrypted (AES-256-GCM) and saved in local vault."
                ),
            };
            if let Some(kept) = kept_as {
                summary.push_str(&match ui_locale {
                    Locale::De => format!(
                        " Vorhandene Backups brauchen weiterhin das bisherige Archivpasswort. Es bleibt als '{kept}' im Tresor. Bewahren Sie beide Passwörter auch außerhalb dieses Servers auf."
                    ),
                    Locale::En => format!(
                        " Existing backups still need the previous archive password. It stays in the vault as '{kept}'. Keep both passwords outside this server as well."
                    ),
                });
            }
            Json(SecretActionResponse {
                ok: true,
                key: clean_key,
                source: src.as_str().to_string(),
                vault_keys: keys,
                summary,
                operation_id: op_id.to_string(),
                fingerprint,
            })
            .into_response()
        }
        Ok(Err((err_msg, keys))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "secrets.save",
                    "E_VAULT_SAVE",
                    err_msg.clone(),
                ));
            }
            Json(SecretActionResponse {
                ok: false,
                key: req.key,
                source: "missing".to_string(),
                vault_keys: keys,
                summary: err_msg,
                operation_id: op_id.to_string(),
                fingerprint: None,
            })
            .into_response()
        }
        Err(join_err) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: Vec::new(),
            summary: say!(
                ui_locale,
                "Der Tresor konnte nicht bearbeitet werden: {join_err}",
                "Vault task failed: {join_err}"
            ),
            operation_id: op_id.to_string(),
            fingerprint: None,
        })
        .into_response(),
    }
}

pub(super) async fn delete_secret_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SecretDeleteRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let data_dir = cfg.data_dir.clone();
    let req_key = req.key.clone();
    let res = tokio::task::spawn_blocking(move || {
        let canonical = validate_secret_key(&req_key);
        let del_res = delete_secret(&data_dir, &req_key);
        let vault = SecretVault::load(&data_dir).unwrap_or_default();
        let keys = vault.keys();
        match (canonical, del_res) {
            (Ok(clean_key), Ok(removed)) => {
                let (src, resolved_opt) =
                    vault.resolve_with_source(&clean_key, |k| std::env::var(k).ok());
                let fingerprint = if clean_key == "DB2WORM_7Z_PASSWORD" {
                    resolved_opt.as_ref().map(compute_key_check_fingerprint)
                } else {
                    None
                };
                Ok((clean_key, removed, src, keys, fingerprint))
            }
            (_, Err(err)) | (Err(err), _) => Err((err.to_string(), keys)),
        }
    })
    .await;

    match res {
        Ok(Ok((clean_key, removed, src, keys, fingerprint))) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "secrets.delete",
                    format!("Removed secret '{clean_key}' from local vault (existed={removed})"),
                ));
            }
            let summary = match (ui_locale, removed) {
                (Locale::De, true) => {
                    format!("Geheimnis '{clean_key}' aus dem lokalen Tresor entfernt.")
                }
                (Locale::De, false) => {
                    format!("Geheimnis '{clean_key}' war im Tresor nicht vorhanden.")
                }
                (Locale::En, true) => format!("Removed secret '{clean_key}' from local vault."),
                (Locale::En, false) => format!("Secret '{clean_key}' was not present in vault."),
            };
            Json(SecretActionResponse {
                ok: true,
                key: clean_key,
                source: src.as_str().to_string(),
                vault_keys: keys,
                summary,
                operation_id: op_id.to_string(),
                fingerprint,
            })
            .into_response()
        }
        Ok(Err((err_msg, keys))) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: keys,
            summary: err_msg,
            operation_id: op_id.to_string(),
            fingerprint: None,
        })
        .into_response(),
        Err(join_err) => Json(SecretActionResponse {
            ok: false,
            key: req.key,
            source: "missing".to_string(),
            vault_keys: Vec::new(),
            summary: say!(
                ui_locale,
                "Der Tresor konnte nicht bearbeitet werden: {join_err}",
                "Vault task failed: {join_err}"
            ),
            operation_id: op_id.to_string(),
            fingerprint: None,
        })
        .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct SecretVerifyFingerprintRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) key_name: Option<String>,
    pub(super) candidate_secret: String,
}

#[derive(Debug, Serialize)]
pub(super) struct SecretVerifyFingerprintResponse {
    pub(super) ok: bool,
    pub(super) configured: bool,
    pub(super) matched: bool,
    pub(super) key_name: String,
    pub(super) source: String,
    pub(super) expected_fingerprint: Option<String>,
    pub(super) candidate_fingerprint: Option<String>,
    pub(super) summary: String,
    pub(super) operation_id: String,
}

pub(super) async fn verify_secret_fingerprint_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SecretVerifyFingerprintRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);

    if state.is_key_verify_rate_limited() {
        let summary = match ui_locale {
            Locale::De => {
                "Zu viele Fehlversuche bei der Schlüsselprüfung — bitte in wenigen Minuten erneut versuchen."
                    .to_string()
            }
            Locale::En => {
                "Too many failed key verification attempts — please wait a few minutes before retrying."
                    .to_string()
            }
        };
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(SecretVerifyFingerprintResponse {
                ok: false,
                configured: true,
                matched: false,
                key_name: "DB2WORM_7Z_PASSWORD".to_string(),
                source: "rate_limited".to_string(),
                expected_fingerprint: None,
                candidate_fingerprint: None,
                summary,
                operation_id: op_id.to_string(),
            }),
        )
            .into_response();
    }

    let raw_key = req
        .key_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("DB2WORM_7Z_PASSWORD")
        .to_string();
    let clean_key = match validate_secret_key(&raw_key) {
        Ok(k) => k,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(SecretVerifyFingerprintResponse {
                    ok: false,
                    configured: false,
                    matched: false,
                    key_name: raw_key,
                    source: "invalid".to_string(),
                    expected_fingerprint: None,
                    candidate_fingerprint: None,
                    summary: err.to_string(),
                    operation_id: op_id.to_string(),
                }),
            )
                .into_response();
        }
    };

    // Wrap immediately in `SecretString` (zeroized on drop); never logged or persisted.
    let candidate = SecretString::new(req.candidate_secret);
    if candidate.expose().is_empty() {
        let summary = match ui_locale {
            Locale::De => {
                "Bitte gib dein extern gespeichertes Passwort zur Prüfung ein.".to_string()
            }
            Locale::En => "Please enter your off-server backup password to verify.".to_string(),
        };
        return (
            StatusCode::BAD_REQUEST,
            Json(SecretVerifyFingerprintResponse {
                ok: false,
                configured: false,
                matched: false,
                key_name: clean_key,
                source: "missing".to_string(),
                expected_fingerprint: None,
                candidate_fingerprint: None,
                summary,
                operation_id: op_id.to_string(),
            }),
        )
            .into_response();
    }

    // Only archive passwords can be checked. Any other name would turn this into a way to test
    // guesses for every secret and environment variable of the service.
    let vault_dir = cfg.data_dir.clone();
    let vault =
        tokio::task::spawn_blocking(move || SecretVault::load(&vault_dir).unwrap_or_default())
            .await
            .unwrap_or_default();
    let is_archive_password = clean_key == "DB2WORM_7Z_PASSWORD"
        || cfg
            .jobs
            .iter()
            .any(|job| job.compression.password_env.trim() == clean_key)
        || crate::secrets::previous_archive_password_keys(&vault).contains(&clean_key);
    if !is_archive_password {
        return (
            StatusCode::BAD_REQUEST,
            Json(SecretVerifyFingerprintResponse {
                ok: false,
                configured: false,
                matched: false,
                key_name: clean_key,
                source: "invalid".to_string(),
                expected_fingerprint: None,
                candidate_fingerprint: None,
                summary: say!(
                    ui_locale,
                    "Hier lassen sich nur Archiv-Passwörter prüfen (op={op_id}).",
                    "Only archive passwords can be checked here (op={op_id})."
                ),
                operation_id: op_id.to_string(),
            }),
        )
            .into_response();
    }

    let key_for_bg = clean_key.clone();
    let verify_res = tokio::task::spawn_blocking(move || {
        let (src, stored_opt) = vault.resolve_with_source(&key_for_bg, |k| std::env::var(k).ok());
        let cand_fp = compute_key_check_fingerprint(&candidate);
        match stored_opt {
            Some(stored) => {
                let exp_fp = compute_key_check_fingerprint(&stored);
                let matched =
                    constant_time_eq(stored.expose().as_bytes(), candidate.expose().as_bytes());
                (src, true, matched, Some(exp_fp), Some(cand_fp))
            }
            None => (src, false, false, None, Some(cand_fp)),
        }
    })
    .await;

    let Ok((src, configured, matched, expected_fp, candidate_fp)) = verify_res else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(SecretVerifyFingerprintResponse {
                ok: false,
                configured: false,
                matched: false,
                key_name: clean_key,
                source: "error".to_string(),
                expected_fingerprint: None,
                candidate_fingerprint: None,
                summary: say!(
                    ui_locale,
                    "Die Schlüsselprüfung ist fehlgeschlagen. Bitte erneut versuchen.",
                    "Key verification task failed."
                ),
                operation_id: op_id.to_string(),
            }),
        )
            .into_response();
    };

    if configured && !matched {
        state.record_key_verify_failure();
    } else if matched {
        state.clear_key_verify_failures();
    }

    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let evt = if matched {
            AuditEvent::success(
                op_id,
                "secrets.verify_fingerprint",
                format!(
                    "Verified off-server copy of '{clean_key}' against active {} secret (fingerprint={})",
                    src.as_str(),
                    expected_fp.as_deref().unwrap_or("-")
                ),
            )
        } else {
            AuditEvent::failure(
                op_id,
                "secrets.verify_fingerprint",
                if configured {
                    "E_KEY_MISMATCH"
                } else {
                    "E_KEY_NOT_CONFIGURED"
                },
                format!(
                    "Off-server key verification for '{clean_key}' did not match (configured={configured})"
                ),
            )
        };
        let _ = cat.record_audit_event(&evt);
    }

    let summary = match (ui_locale, configured, matched) {
        (Locale::De, true, true) => format!(
            "Übereinstimmung bestätigt! Dein eingegebenes Passwort stimmt exakt mit dem aktiven Schlüssel '{}' überein (Prüfsumme {}).",
            clean_key,
            expected_fp.as_deref().unwrap_or("-")
        ),
        (Locale::En, true, true) => format!(
            "Exact match verified! Your entered passphrase matches active secret '{}' (fingerprint {}).",
            clean_key,
            expected_fp.as_deref().unwrap_or("-")
        ),
        (Locale::De, true, false) => format!(
            "Keine Übereinstimmung! Eingegebene Prüfsumme {} ≠ aktive Prüfsumme {}. Bitte Passwortmanager-Eintrag prüfen, bevor du in Produktion gehst!",
            candidate_fp.as_deref().unwrap_or("-"),
            expected_fp.as_deref().unwrap_or("-")
        ),
        (Locale::En, true, false) => format!(
            "Mismatch! Entered fingerprint {} ≠ active fingerprint {}. Check your password manager entry before enabling Production!",
            candidate_fp.as_deref().unwrap_or("-"),
            expected_fp.as_deref().unwrap_or("-")
        ),
        (Locale::De, false, _) => format!(
            "Schlüssel '{clean_key}' ist derzeit weder im Tresor noch als Umgebungsvariable hinterlegt."
        ),
        (Locale::En, false, _) => {
            format!("Secret '{clean_key}' is not configured in Vault or environment yet.")
        }
    };

    Json(SecretVerifyFingerprintResponse {
        ok: true,
        configured,
        matched,
        key_name: clean_key,
        source: src.as_str().to_string(),
        expected_fingerprint: expected_fp,
        candidate_fingerprint: candidate_fp,
        summary,
        operation_id: op_id.to_string(),
    })
    .into_response()
}

#[derive(Debug, Serialize)]
pub(super) struct ConfigHistoryDiffResponse {
    pub(super) ok: bool,
    pub(super) id: String,
    pub(super) created_at_utc: String,
    pub(super) reason: String,
    pub(super) sha256_prefix: String,
    pub(super) has_changes: bool,
    pub(super) lines: Vec<ConfigDiffLine>,
    pub(super) error: Option<String>,
    pub(super) operation_id: String,
}

pub(super) async fn config_history_diff_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    AxumPath(snapshot_id): AxumPath<String>,
) -> Response {
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let clock = cfg.display_clock(ui_locale);
    let data_dir = cfg.data_dir.clone();
    let id_for_bg = snapshot_id.clone();
    let res = tokio::task::spawn_blocking(move || {
        build_redacted_rollback_diff(&data_dir, &cfg, &id_for_bg)
    })
    .await;

    match res {
        Ok(Ok((meta, lines, has_changes))) => Json(ConfigHistoryDiffResponse {
            ok: true,
            id: meta.id,
            created_at_utc: clock.second(meta.created_at_utc),
            reason: meta.reason,
            sha256_prefix: meta.sha256_prefix,
            has_changes,
            lines,
            error: None,
            operation_id: op_id.to_string(),
        })
        .into_response(),
        Ok(Err(err)) => {
            let status = match err {
                crate::config_history::ConfigHistoryError::InvalidId(_) => StatusCode::BAD_REQUEST,
                crate::config_history::ConfigHistoryError::NotFound(_) => StatusCode::NOT_FOUND,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (
                status,
                Json(ConfigHistoryDiffResponse {
                    ok: false,
                    id: snapshot_id,
                    created_at_utc: String::new(),
                    reason: String::new(),
                    sha256_prefix: String::new(),
                    has_changes: false,
                    lines: Vec::new(),
                    error: Some(err.to_string()),
                    operation_id: op_id.to_string(),
                }),
            )
                .into_response()
        }
        Err(join_err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ConfigHistoryDiffResponse {
                ok: false,
                id: snapshot_id,
                created_at_utc: String::new(),
                reason: String::new(),
                sha256_prefix: String::new(),
                has_changes: false,
                lines: Vec::new(),
                error: Some(say!(
                    ui_locale,
                    "Der Vergleich ist fehlgeschlagen: {join_err}",
                    "Diff task failed: {join_err}"
                )),
                operation_id: op_id.to_string(),
            }),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct ConfigRollbackRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) id: Option<String>,
    #[serde(default)]
    pub(super) confirm_worm_lock_weakened: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct ConfigRollbackResponse {
    pub(super) ok: bool,
    pub(super) rolled_back_to_id: Option<String>,
    /// The snapshot has a weaker WORM lock; nothing was changed until that is confirmed.
    pub(super) worm_lock_confirm_required: bool,
    pub(super) summary: String,
    pub(super) operation_id: String,
}

pub(super) async fn config_rollback_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfigRollbackRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&current, &headers, None);
    let clock = current.display_clock(ui_locale);
    let data_dir = current.data_dir.clone();
    let cfg_path = state.config_path.clone();
    let requested_id = req.id.clone();

    if !req.confirm_worm_lock_weakened {
        let (dir, id) = (data_dir.clone(), requested_id.clone());
        let target = tokio::task::spawn_blocking(move || {
            crate::config_history::load_rollback_target(&dir, id.as_deref())
        })
        .await;
        // A snapshot that cannot be read is reported by the rollback itself.
        if let Ok(Ok(target)) = target
            && let Some(weakening) = WormLockWeakening::detect(&state, &current, &target)
        {
            let what = weakening.describe(ui_locale);
            return Json(ConfigRollbackResponse {
                ok: false,
                rolled_back_to_id: None,
                worm_lock_confirm_required: true,
                summary: say!(
                    ui_locale,
                    "Nicht zurückgesetzt: {what}. Neue Backups wären dadurch schlechter geschützt. Bestätige das, um fortzufahren (op={op_id}).",
                    "Not rolled back: {what}. New backups would be less protected. Confirm this to continue (op={op_id})."
                ),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    }

    let res = tokio::task::spawn_blocking(move || {
        let mut outcome =
            rollback_config_to_snapshot(&data_dir, &cfg_path, requested_id.as_deref())?;
        crate::anchor_relative_data_dir(&mut outcome.restored_config, &cfg_path);
        Ok::<_, crate::config_history::ConfigHistoryError>(outcome)
    })
    .await;

    match res {
        Ok(Ok(outcome)) => {
            let meta = outcome.snapshot;
            let mode_note = match (outcome.mode_preserved, ui_locale) {
                (None, _) => "",
                (Some(_), Locale::De) => {
                    " Der Snapshot hatte einen anderen Betriebsmodus; der aktuelle Modus wurde beibehalten."
                }
                (Some(_), Locale::En) => {
                    " The snapshot used a different operating mode; the current mode was kept."
                }
            };
            announce_worm_lock_weakening(&state, &current, &outcome.restored_config, op_id);
            state.replace_config(outcome.restored_config);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "config.rollback",
                    format!(
                        "Rolled back db2worm.toml to snapshot '{}' (created={}, reason={}, pre_rollback_saved={})",
                        meta.id,
                        meta.created_at_utc.format("%Y-%m-%d %H:%M:%S UTC"),
                        meta.reason,
                        outcome.pre_rollback_snapshot_saved
                    ),
                ));
            }
            let mut summary = match (ui_locale, outcome.pre_rollback_snapshot_saved) {
                (Locale::De, true) => format!(
                    "Konfiguration auf Snapshot '{}' ({}) zurückgesetzt. Der vorherige Stand wurde als 'pre-rollback'-Snapshot gesichert (op={op_id}).",
                    meta.id,
                    clock.minute(meta.created_at_utc)
                ),
                (Locale::De, false) => format!(
                    "Konfiguration auf Snapshot '{}' ({}) zurückgesetzt (op={op_id}).",
                    meta.id,
                    clock.minute(meta.created_at_utc)
                ),
                (Locale::En, true) => format!(
                    "Configuration rolled back to snapshot '{}' ({}). Your previous config was saved as a 'pre-rollback' snapshot (op={op_id}).",
                    meta.id,
                    clock.minute(meta.created_at_utc)
                ),
                (Locale::En, false) => format!(
                    "Configuration rolled back to snapshot '{}' ({}) (op={op_id}).",
                    meta.id,
                    clock.minute(meta.created_at_utc)
                ),
            };
            summary.push_str(mode_note);
            Json(ConfigRollbackResponse {
                ok: true,
                rolled_back_to_id: Some(meta.id),
                worm_lock_confirm_required: false,
                summary,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Ok(Err(err)) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "config.rollback",
                    "E_CONFIG_ROLLBACK",
                    err.to_string(),
                ));
            }
            let status = match err {
                crate::config_history::ConfigHistoryError::InvalidId(_)
                | crate::config_history::ConfigHistoryError::EmptyHistory
                | crate::config_history::ConfigHistoryError::Config(_)
                | crate::config_history::ConfigHistoryError::TomlParse(_) => {
                    StatusCode::BAD_REQUEST
                }
                crate::config_history::ConfigHistoryError::NotFound(_) => StatusCode::NOT_FOUND,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            let summary = match ui_locale {
                Locale::De => format!("Rollback abgelehnt: {err} (op={op_id})"),
                Locale::En => format!("Rollback rejected: {err} (op={op_id})"),
            };
            (
                status,
                Json(ConfigRollbackResponse {
                    ok: false,
                    rolled_back_to_id: None,
                    worm_lock_confirm_required: false,
                    summary,
                    operation_id: op_id.to_string(),
                }),
            )
                .into_response()
        }
        Err(join_err) => {
            let summary = match ui_locale {
                Locale::De => format!("Rollback-Aufgabe fehlgeschlagen: {join_err} (op={op_id})"),
                Locale::En => format!("Rollback task failed: {join_err} (op={op_id})"),
            };
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ConfigRollbackResponse {
                    ok: false,
                    rolled_back_to_id: None,
                    worm_lock_confirm_required: false,
                    summary,
                    operation_id: op_id.to_string(),
                }),
            )
                .into_response()
        }
    }
}

pub(super) async fn check_updates_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateCheckRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let ch_override = req.channel.as_deref().map(UpdateChannel::parse_or_default);
    let platform = detect_platform_install_mode(&state.config_path);
    match check_for_updates(
        &cfg.updates,
        env!("CARGO_PKG_VERSION"),
        ch_override,
        platform,
    )
    .await
    {
        Ok(res) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.check",
                    format!("Checked {} channel: {}", res.channel.as_str(), res.summary),
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "result": res,
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "updates.check",
                    "E_UPDATE_CHECK",
                    err.to_string(),
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
    }
}

pub(super) async fn apply_update_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateApplyRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let (locale, _) = resolve_ui_prefs(&state.config_snapshot(), &headers, None);
    let busy = |running: usize| {
        say!(
            locale,
            "Kein Update möglich, solange noch {running} Sicherung(en) oder Wiederherstellung(en) laufen. Warte, bis sie fertig sind.",
            "Cannot update while {running} backup or restore job(s) are running. Wait until they have finished."
        )
    };
    // Serialize manual updates against both concurrent apply requests and active backup jobs
    // (eliminates TOCTOU race where a scheduled backup starts mid-update, #117, #126).
    let Ok(_update_guard) = state.update_lock.try_lock() else {
        return Json(serde_json::json!({
            "ok": false,
            "error": say!(
                locale,
                "Ein anderes Update läuft bereits. Warte, bis es fertig ist.",
                "Another update is already running. Wait until it has finished."
            ),
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    };
    let Some(_exec_guard) = state.coordinator.lanes().try_exclusive() else {
        return Json(serde_json::json!({
            "ok": false,
            "error": busy(state.coordinator.running_jobs_count().max(1)),
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    };
    let running = state.coordinator.running_jobs_count();
    if running > 0 {
        return Json(serde_json::json!({
            "ok": false,
            "error": busy(running),
            "operation_id": op_id.to_string(),
        }))
        .into_response();
    }
    let cfg = state.config_snapshot();
    let ch_override = req.channel.as_deref().map(UpdateChannel::parse_or_default);
    match apply_verified_update(
        &cfg,
        &state.config_path,
        ch_override,
        req.expected_tag.as_deref(),
        running,
    )
    .await
    {
        Ok(res) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "updates.apply",
                    format!(
                        "Verified update {} ({}, sha256={}..., launched={})",
                        res.tag,
                        res.asset_name,
                        &res.sha256[..12.min(res.sha256.len())],
                        res.installer_launched
                    ),
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "result": res,
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "updates.apply",
                    "E_UPDATE_APPLY",
                    err.to_string(),
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "operation_id": op_id.to_string(),
            }))
            .into_response()
        }
    }
}

pub(super) async fn add_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<AddDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let engine = if form.engine.eq_ignore_ascii_case("postgresql")
        || form.engine.eq_ignore_ascii_case("postgres")
    {
        DatabaseEngine::PostgreSql
    } else {
        DatabaseEngine::MsSql
    };
    let port = match form
        .port
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return render_settings_page_async(
                    current,
                    Arc::clone(&state),
                    ui_locale,
                    ui_theme,
                    say!(ui_locale, "Datenbank nicht gespeichert: Der Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535 (op={op_id})", "Rejected database target: invalid port '{raw}' (1..=65535, op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let name_trimmed = form.name.trim().to_string();
    let host_trimmed = form.host.trim().to_string();
    let inst_clean = clean_opt(form.instance_name);
    // Align lookup/replacement by unique database name matching DaemonConfig::validate() (#126).
    let prev = current
        .databases
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(&name_trimmed));
    let mut password_env = clean_opt(form.password_env);
    let vault_pw_raw = form.vault_password.filter(|s| !s.trim().is_empty());
    let windows_auth = engine == DatabaseEngine::MsSql
        && form
            .windows_auth
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1");
    if !windows_auth && vault_pw_raw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&name_trimmed));
    }
    let target = DatabaseTargetConfig {
        name: name_trimmed,
        engine,
        host: host_trimmed,
        port,
        instance_name: inst_clean,
        username: clean_opt(form.username),
        password_env: password_env.clone(),
        windows_auth,
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && form
                .trust_server_certificate
                .as_deref()
                .is_some_and(|v| v == "true" || v == "on" || v == "1"),
        ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
        sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
        msdb_cleanup_retention_days: prev.and_then(|p| p.msdb_cleanup_retention_days),
        require_pg_globals: prev.is_some_and(|p| p.require_pg_globals),
        pg_backup_mode: prev.map_or_else(Default::default, |p| p.pg_backup_mode),
        sql_compress: prev.is_some_and(|p| p.sql_compress),
        enabled: prev.is_none_or(|p| p.enabled),
    };

    let mut candidate = current.clone();
    candidate
        .databases
        .retain(|d| !d.name.eq_ignore_ascii_case(&target.name));
    candidate.databases.push(target.clone());

    if let Err(err) = candidate.validate() {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "databases.add",
                "E_DB_CONFIG",
                err.to_string(),
            ));
        }
        return render_settings_page_async(
            current,
            Arc::clone(&state),
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Datenbank nicht gespeichert: {err} (op={op_id})",
                "Rejected database target: {err} (op={op_id})"
            ),
            true,
        )
        .await
        .into_response();
    }
    // Validate & store the Vault secret BEFORE persisting config changes so broken targets
    // never get committed when the secret key is rejected or Vault storage fails (#73).
    if !windows_auth && let (Some(key), Some(raw_pw)) = (password_env.clone(), vault_pw_raw.clone())
    {
        if let Err(err) = validate_secret_key(&key) {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.add",
                    "E_SECRET_KEY",
                    err.to_string(),
                ));
            }
            return render_settings_page_async(
                current,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                say!(ui_locale, "Datenbank nicht gespeichert, der Name des Passworts ist ungültig: {err} (op={op_id})", "Rejected database target secret key: {err} (op={op_id})"),
                true,
            )
            .await
            .into_response();
        }
        let dd = candidate.data_dir.clone();
        let vault_res = tokio::task::spawn_blocking(move || save_secret(&dd, &key, &raw_pw)).await;
        let vault_err = match vault_res {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(e) => Some(e.to_string()),
        };
        if let Some(ve) = vault_err {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.add",
                    "E_VAULT_SAVE",
                    ve.clone(),
                ));
            }
            return render_settings_page_async(
                current,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                say!(ui_locale, "Datenbank '{}' nicht gespeichert, das Passwort ließ sich nicht im Tresor ablegen: {ve} (op={op_id})", "Rejected database target '{}': storing password in Secret Vault failed: {ve} (op={op_id})",
                    target.name
                ),
                true,
            )
            .await
            .into_response();
        }
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.add",
                    format!("Configured {:?} database '{}'", target.engine, target.name),
                ));
            }
            let msg = say!(
                ui_locale,
                "Datenbank '{}' gespeichert (op={op_id}).",
                "Saved database target '{}' (op={op_id}).",
                target.name
            );
            render_settings_page_async(
                candidate,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                msg,
                false,
            )
            .await
            .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.add",
                    "E_DB_CONFIG",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Datenbank nicht gespeichert: {err} (op={op_id})",
                    "Rejected database target: {err} (op={op_id})"
                ),
                true,
            )
            .into_response()
        }
    }
}

pub(super) async fn bulk_add_databases_handler(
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
    let raw_names = extract_all_urlencoded_fields(&body, "names");
    let mut seen = BTreeSet::new();
    let names: Vec<String> = raw_names
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.to_ascii_lowercase()))
        .collect();

    if names.is_empty() {
        let msg = match ui_locale {
            Locale::En => format!("No databases selected (op={op_id})."),
            Locale::De => format!("Keine Datenbanken ausgewählt (op={op_id})."),
        };
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let engine_raw = extract_urlencoded_field(&body, "engine").unwrap_or_default();
    let engine = if engine_raw.eq_ignore_ascii_case("postgresql")
        || engine_raw.eq_ignore_ascii_case("postgres")
    {
        DatabaseEngine::PostgreSql
    } else {
        DatabaseEngine::MsSql
    };
    let host = extract_urlencoded_field(&body, "host")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = match extract_urlencoded_field(&body, "port")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                let msg = match ui_locale {
                    Locale::En => {
                        format!(
                            "Invalid TCP port '{raw}': expected integer 1..=65535 (op={op_id})."
                        )
                    }
                    Locale::De => {
                        format!(
                            "Ungültiger TCP-Port '{raw}': Ganzzahl 1..=65535 erwartet (op={op_id})."
                        )
                    }
                };
                return (StatusCode::BAD_REQUEST, msg).into_response();
            }
        },
    };
    let clean = |k: &str| {
        extract_urlencoded_field(&body, k)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let instance_name = clean("instance_name");
    let username = clean("username");
    let password_env = clean("password_env");
    let flag = |k: &str| {
        extract_urlencoded_field(&body, k)
            .as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };
    let windows_auth = engine == DatabaseEngine::MsSql && flag("windows_auth");
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && flag("trust_server_certificate");

    let mut candidate = current.clone();
    for db_name in &names {
        let prev = current
            .databases
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(db_name));
        let target = DatabaseTargetConfig {
            name: db_name.clone(),
            engine,
            host: host.clone(),
            port,
            instance_name: instance_name.clone(),
            username: username.clone(),
            password_env: password_env.clone(),
            windows_auth,
            trust_server_certificate,
            ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
            sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
            msdb_cleanup_retention_days: prev.and_then(|p| p.msdb_cleanup_retention_days),
            require_pg_globals: prev.is_some_and(|p| p.require_pg_globals),
            pg_backup_mode: prev.map_or_else(Default::default, |p| p.pg_backup_mode),
            sql_compress: prev.is_some_and(|p| p.sql_compress),
            enabled: prev.is_none_or(|p| p.enabled),
        };
        candidate
            .databases
            .retain(|d| !d.name.eq_ignore_ascii_case(&target.name));
        candidate.databases.push(target);
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.bulk_add",
                    format!(
                        "Configured {} {:?} database(s): {}",
                        names.len(),
                        engine,
                        names.join(", ")
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::En => format!(
                    "Saved {} database target(s): {} (op={op_id}).",
                    names.len(),
                    names.join(", ")
                ),
                Locale::De => format!(
                    "{} Datenbankziel(e) gespeichert: {} (op={op_id}).",
                    names.len(),
                    names.join(", ")
                ),
            };
            render_settings_page(&candidate, &state, ui_locale, ui_theme, msg, false)
                .into_response()
        }
        Err(err) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.bulk_add",
                    "E_DB_CONFIG",
                    err.to_string(),
                ));
            }
            render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Auswahl nicht gespeichert: {err} (op={op_id})",
                    "Rejected database selection: {err} (op={op_id})"
                ),
                true,
            )
            .into_response()
        }
    }
}

pub(super) fn derive_db_secret_key(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = false;
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_end_matches('_');
    if trimmed.is_empty() {
        "DB2WORM_DB_PASSWORD".to_string()
    } else {
        format!("DB2WORM_DB_{trimmed}_PASSWORD")
    }
}

pub(super) fn redact_secret(text: &str, secret: Option<&SecretString>) -> String {
    match secret {
        Some(s) if !s.is_empty() => text.replace(s.expose(), "[REDACTED]"),
        _ => text.to_string(),
    }
}

pub(super) async fn test_storage_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StorageTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let started = Instant::now();
    let saved_cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&saved_cfg, &headers, None);
    let mut test_cfg = saved_cfg.clone();
    let clean_opt =
        |opt: Option<String>| opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    if let Some(net) = req.network_profile.as_deref() {
        test_cfg.network_profile = if net.eq_ignore_ascii_case("offline_lan") {
            NetworkProfile::OfflineLan
        } else {
            NetworkProfile::TailscaleStrict
        };
    }
    if req.tailscale_target_ip.is_some() {
        test_cfg.tailscale_target_ip = clean_opt(req.tailscale_target_ip);
    }
    if let Some(req_direct) = req.tailscale_require_direct {
        test_cfg.tailscale_require_direct = req_direct;
    }
    if let Some(vp) = req.vendor_profile.as_deref() {
        test_cfg.storage.vendor_profile = parse_vendor_profile(vp);
    }
    if req.smb_unc.is_some() {
        test_cfg.storage.smb_unc = clean_opt(req.smb_unc);
    }
    if req.smb_username.is_some() {
        test_cfg.storage.smb_username = clean_opt(req.smb_username);
    }
    if let Some(enc) = req.smb_transport_encryption.as_deref() {
        test_cfg.storage.smb_transport_encryption = SmbTransportEncryption::parse_or_default(enc);
    }
    if req.local_path.is_some() {
        test_cfg.storage.local_path = clean_opt(req.local_path).map(PathBuf::from);
    }
    if req.s3_endpoint.is_some() {
        test_cfg.storage.s3_endpoint = clean_opt(req.s3_endpoint);
    }
    if req.s3_region.is_some() {
        test_cfg.storage.s3_region = clean_opt(req.s3_region);
    }
    if req.s3_bucket.is_some() {
        test_cfg.storage.s3_bucket = clean_opt(req.s3_bucket);
    }
    if req.s3_ca_cert_path.is_some() {
        test_cfg.storage.s3_ca_cert_path = clean_opt(req.s3_ca_cert_path).map(PathBuf::from);
    }
    if let Some(raw_sub) = req.subdir {
        test_cfg.storage.subdir = raw_sub.trim().to_string();
    }
    if let Some(st) = req.storage_type.as_deref().map(str::trim) {
        match st.to_ascii_lowercase().as_str() {
            "smb" => {
                test_cfg.storage.local_path = None;
                test_cfg.storage.s3_endpoint = None;
                test_cfg.storage.s3_ca_cert_path = None;
            }
            "s3" => {
                test_cfg.storage.local_path = None;
                test_cfg.storage.smb_unc = None;
            }
            "local" => {
                test_cfg.storage.smb_unc = None;
                test_cfg.storage.s3_endpoint = None;
                test_cfg.storage.s3_ca_cert_path = None;
            }
            _ => {}
        }
    }
    let sftp_once = req.sftp.login_once();
    req.sftp
        .apply(&mut test_cfg.storage, req.storage_type.as_deref());
    if test_cfg.network_profile == NetworkProfile::TailscaleStrict
        && test_cfg.tailscale_target_ip.is_none()
    {
        test_cfg.tailscale_target_ip = extract_tailscale_ip_from_storage(&test_cfg.storage);
    }

    let same_way = crate::pipeline::keeps_transport_protection(&test_cfg, &saved_cfg);
    let same_smb_target = same_way
        && test_cfg
            .storage
            .smb_unc
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.smb_unc.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
    let same_s3_target = same_way
        && test_cfg
            .storage
            .s3_endpoint
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.s3_endpoint.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && test_cfg
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .zip(saved_cfg.storage.s3_bucket.as_deref().map(str::trim))
            .is_some_and(|(a, b)| a == b)
        && test_cfg.storage.s3_ca_cert_path == saved_cfg.storage.s3_ca_cert_path;

    let smb_pw_once = req
        .smb_password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    let s3_ak_once = clean_opt(req.s3_access_key_once).map(SecretString::new);
    let s3_sk_once = clean_opt(req.s3_secret_key_once).map(SecretString::new);
    let smb_pw = if let Some(pw) = smb_pw_once.clone() {
        Some(pw)
    } else if same_smb_target {
        let dd = saved_cfg.data_dir.clone();
        tokio::task::spawn_blocking(move || resolve_secret(&dd, "DB2WORM_SMB_PASSWORD"))
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    let mut presented_host_key = None;
    let outcome: Result<(String, Vec<String>), String> = async {
        sftp::choose_login(
            &mut test_cfg.storage,
            &saved_cfg.storage,
            sftp_once.clone(),
            ui_locale,
        )?;
        test_cfg.validate_smb_transport_policy()?;
        // Prevent sending stored daemon env credentials to arbitrary unsaved hosts (#92).
        let s3_keys_once = match (s3_ak_once.as_ref(), s3_sk_once.as_ref()) {
            (Some(ak), Some(sk)) => Some((ak, sk)),
            (Some(_), None) | (None, Some(_)) => {
                return Err(
                    say!(ui_locale, "Zum Testen eines noch nicht gespeicherten S3-Ziels werden Access Key und Secret Key zusammen gebraucht.", "Provide both one-time S3 Access Key and S3 Secret Key together to test an unsaved S3 endpoint."),
                );
            }
            (None, None) => None,
        };
        if test_cfg.storage.local_path.is_none()
            && test_cfg.storage.s3_endpoint.is_some()
            && !same_s3_target
            && s3_keys_once.is_none()
        {
            return Err(
                say!(ui_locale, "Das S3-Ziel ist noch nicht gespeichert. Gib Access Key und Secret Key einmalig ein oder speichere zuerst, denn gespeicherte Schlüssel gehen nie an ein ungespeichertes Ziel (#92).", "S3 endpoint/bucket differs from saved configuration; enter one-time S3 Access & Secret Keys or save settings first so stored daemon S3 keys are never sent to an unsaved host (#92)."),
            );
        }
        if test_cfg.storage.kind() == StorageKind::Smb
            && test_cfg.storage.smb_unc.is_some()
            && !same_smb_target
            && smb_pw_once.is_none()
        {
            return Err(
                say!(ui_locale, "Das NAS-Ziel ist noch nicht gespeichert. Gib das SMB-Passwort einmalig ein oder speichere zuerst, denn das gespeicherte Passwort geht nie an ein ungespeichertes Ziel (#92).", "SMB target differs from saved configuration; enter a one-time SMB password or save settings first so DB2WORM_SMB_PASSWORD is never sent to an unsaved host (#92)."),
            );
        }

        let preflight = check_network_gate(&test_cfg)
            .await
            .map_err(|e| e.to_string())?;
        let clean_base =
            normalize_rel_path(&test_cfg.storage.subdir).map_err(|e| e.to_string())?;

        // Read-only local path check (never create arbitrary directories on unsaved paths, #92).
        let entry_count = if let Some(local_root) = &test_cfg.storage.local_path {
            let root_meta = tokio::fs::metadata(local_root).await.map_err(|e| {
                say!(ui_locale, "Der Ordner '{}' ist nicht erreichbar: {e}", "Local storage path '{}' is not accessible: {e}",
                    local_root.display()
                )
            })?;
            if !root_meta.is_dir() {
                return Err(say!(ui_locale, "'{}' ist kein Ordner.", "Local storage path '{}' is not a directory.",
                    local_root.display()
                ));
            }
            let sub_path = if clean_base.is_empty() {
                local_root.clone()
            } else {
                local_root.join(&clean_base)
            };
            let mut count = 0usize;
            match tokio::fs::read_dir(&sub_path).await {
                Ok(mut rd) => {
                    while rd
                        .next_entry()
                        .await
                        .map_err(|e| {
                            say!(ui_locale, "Der Unterordner '{}' ist nicht lesbar: {e}", "Local storage subdirectory '{}' is not readable: {e}",
                                sub_path.display()
                            )
                        })?
                        .is_some()
                    {
                        count += 1;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "Local storage subdirectory '{}' is not readable: {e}",
                        sub_path.display()
                    ));
                }
            }
            count
        } else {
            let is_s3 = test_cfg.storage.s3_endpoint.is_some();
            let backend = open_configured_storage_interactive(
                &test_cfg,
                smb_pw.as_ref(),
                s3_keys_once,
            )
            .await
            .map_err(|e| {
                presented_host_key = sftp::unconfirmed_host_key(&e);
                sftp::explain_error(&e, ui_locale)
            })?;
            let list_res = match backend.list_dir(&clean_base).await {
                Ok(entries) => Ok(entries.len()),
                Err(db2worm_storage::StorageError::NotFound(_))
                    if !is_s3 && !clean_base.is_empty() =>
                {
                    backend
                        .ensure_dir(&clean_base)
                        .await
                        .map(|()| 0)
                        .map_err(|e| e.to_string())
                }
                Err(e) => Err(e.to_string()),
            };
            let _ = backend.close().await;
            list_res?
        };
        let target_label = if let Some(p) = &test_cfg.storage.local_path {
            p.display().to_string()
        } else if let Some(ep) = &test_cfg.storage.s3_endpoint {
            format!(
                "{ep}/{}",
                test_cfg.storage.s3_bucket.as_deref().unwrap_or("")
            )
        } else if test_cfg.storage.kind() == StorageKind::Sftp {
            test_cfg.storage.sftp_address()
        } else {
            test_cfg
                .storage
                .smb_unc
                .clone()
                .unwrap_or_else(|| "storage".to_string())
        };
        let summary = match ui_locale {
            Locale::En => format!(
                "Connection verified: {target_label} / {} ({entry_count} item(s) visible, network gate OK).",
                clean_base
            ),
            Locale::De => format!(
                "Verbindung erfolgreich: {target_label} / {} ({entry_count} Einträge sichtbar, Netzwerk-Gate OK).",
                clean_base
            ),
        };
        Ok((summary, preflight.warnings))
    }
    .await;

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let redact_all = |raw: &str| {
        let s1 = redact_secret(raw, smb_pw.as_ref());
        let s2 = redact_secret(&s1, s3_ak_once.as_ref());
        let s3 = redact_secret(&s2, s3_sk_once.as_ref());
        sftp::redact_login(&s3, sftp_once.as_ref())
    };
    match outcome {
        Ok((summary, warnings)) => {
            let safe_summary = redact_all(&summary);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "storage.connection_test",
                    safe_summary.clone(),
                ));
            }
            Json(StorageTestResponse {
                ok: true,
                summary: safe_summary,
                warnings,
                elapsed_ms,
                operation_id: op_id.to_string(),
                sftp_host_key: None,
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_all(&raw_err);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.connection_test",
                    "E_STORAGE_CONN",
                    safe_err.clone(),
                ));
            }
            Json(StorageTestResponse {
                ok: false,
                summary: safe_err,
                warnings: Vec::new(),
                elapsed_ms,
                operation_id: op_id.to_string(),
                sftp_host_key: presented_host_key,
            })
            .into_response()
        }
    }
}

/// Runs a live A/B storage upload speed benchmark (`POST /api/storage/benchmark-upload`) strictly
/// against the **saved** storage target (#92 anti-exfiltration: never sends stored Vault/env secrets
/// to arbitrary unsaved hosts), comparing Baseline (`64 KiB × 1 stream`) vs Paket A+B
/// (`Adaptive Large-MTU × 1..=4 streams`) with immediate `.part` cleanup before WORM Auto-Lock.
pub(super) async fn benchmark_storage_upload_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<StorageBenchmarkRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let saved_cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&saved_cfg, &headers, None);
    let mut bench_cfg = saved_cfg.clone();
    if let Some(adaptive) = req.profile_b_adaptive_large_mtu {
        bench_cfg.storage.smb_adaptive_large_mtu = adaptive;
    }
    if let Some(streams) = req.profile_b_parallel_streams {
        bench_cfg.storage.smb_parallel_streams =
            streams.clamp(1, db2worm_storage::SMB_MAX_PARALLEL_STREAMS);
    }
    let mut profile_b_enc_override = None;
    if let Some(raw_enc) = req
        .profile_b_smb_transport_encryption
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mode = match parse_smb_transport_encryption_strict(raw_enc) {
            Ok(m) => m,
            Err(err) => {
                let op_id = OperationId::new();
                return Json(StorageBenchmarkResponse {
                    ok: false,
                    summary: err,
                    next_step: Some(match ui_locale {
                        Locale::De => {
                            "Erlaubte Werte: 'required' oder 'auto_in_tailscale'.".to_string()
                        }
                        Locale::En => {
                            "Allowed values: 'required' or 'auto_in_tailscale'.".to_string()
                        }
                    }),
                    operation_id: op_id.to_string(),
                    report: None,
                })
                .into_response();
            }
        };
        let mut policy_check_cfg = bench_cfg.clone();
        policy_check_cfg.storage.smb_transport_encryption = mode;
        if let Err(err) = policy_check_cfg.validate_smb_transport_policy() {
            let op_id = OperationId::new();
            let next_step = match ui_locale {
                Locale::De => {
                    "auto_in_tailscale erfordert network_profile = 'tailscale_strict' und eine literale Tailscale-IPv4 (100.64.0.0/10) im gespeicherten SMB UNC-Pfad."
                        .to_string()
                }
                Locale::En => {
                    "auto_in_tailscale requires network_profile = 'tailscale_strict' and a literal Tailscale IPv4 (100.64.0.0/10) in the saved SMB UNC share."
                        .to_string()
                }
            };
            return Json(StorageBenchmarkResponse {
                ok: false,
                summary: err.to_string(),
                next_step: Some(next_step),
                operation_id: op_id.to_string(),
                report: None,
            })
            .into_response();
        }
        profile_b_enc_override = Some(mode);
    }
    let payload_mib = req.payload_mib.unwrap_or(UPLOAD_AB_BENCHMARK_AUTO_MIB);

    let smb_pw = if let Some(pw) = req.smb_password_once.filter(|s| !s.is_empty()) {
        Some(SecretString::new(pw))
    } else {
        let dd = saved_cfg.data_dir.clone();
        tokio::task::spawn_blocking(move || resolve_secret(&dd, "DB2WORM_SMB_PASSWORD"))
            .await
            .ok()
            .flatten()
    };

    // On its own task, so closing the page loses neither the measurement nor its records and
    // leaves no test file on the storage.
    tokio::spawn(run_and_record_upload_benchmark(
        state,
        bench_cfg,
        smb_pw,
        payload_mib,
        profile_b_enc_override,
        ui_locale,
    ))
    .await
    .unwrap_or_else(|err| {
        tracing::error!(error = %err, "The upload benchmark ended unexpectedly");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    })
}

async fn run_and_record_upload_benchmark(
    state: Arc<AppState>,
    bench_cfg: DaemonConfig,
    smb_pw: Option<SecretString>,
    payload_mib: u32,
    profile_b_enc_override: Option<SmbTransportEncryption>,
    ui_locale: Locale,
) -> Response {
    let backups_before = state.coordinator.running_jobs_count();
    let run = start_check(
        OperationId::new(),
        RunKind::Benchmark,
        PHASE_UPLOAD_BENCHMARK,
    );
    let outcome = run_storage_ab_upload_benchmark_with_options(
        &bench_cfg,
        smb_pw.as_ref(),
        payload_mib,
        profile_b_enc_override,
    )
    .await;
    match outcome {
        Ok(mut report) => {
            if backups_before + state.coordinator.running_jobs_count() > 0 {
                report.preflight_warnings.push(say!(
                    ui_locale,
                    "Während der Messung lief ein anderer Auftrag. Wiederhole den Test, wenn nichts läuft.",
                    "Another job ran during the test. Repeat it when nothing is running."
                ));
            }
            run.renamed(report.operation_id)
                .finish(&state.catalog, true);
            let summary = match ui_locale {
                Locale::De => format!(
                    "A/B-Benchmark ({} MiB): Basis {:.1} MB/s ({:.1} Mbit/s) → Optimiert {:.1} MB/s ({:.1} Mbit/s) · Faktor {:.2}×",
                    report.payload_mib,
                    report.profile_a.mb_per_sec,
                    report.profile_a.mbit_per_sec,
                    report.profile_b.mb_per_sec,
                    report.profile_b.mbit_per_sec,
                    report.speedup_factor
                ),
                Locale::En => format!(
                    "A/B Benchmark ({} MiB): Baseline {:.1} MB/s ({:.1} Mbit/s) → Optimized {:.1} MB/s ({:.1} Mbit/s) · {:.2}×",
                    report.payload_mib,
                    report.profile_a.mb_per_sec,
                    report.profile_a.mbit_per_sec,
                    report.profile_b.mb_per_sec,
                    report.profile_b.mbit_per_sec,
                    report.speedup_factor
                ),
            };
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    report.operation_id,
                    "storage.ab_benchmark",
                    format!(
                        "{} ({}, chunk_b={} B, streams_b={}, smb_enc={}, diagnosis={})",
                        summary,
                        report.backend_kind,
                        report.profile_b.effective_chunk_bytes,
                        report.profile_b.active_streams,
                        report.smb_encryption_enforced.map_or("n/a", |v| if v {
                            "true"
                        } else {
                            "false"
                        }),
                        report
                            .diagnosis
                            .as_ref()
                            .map_or("none", |d| d.code.as_str())
                    ),
                ));
            }
            let op_id = report.operation_id.to_string();
            Json(StorageBenchmarkResponse {
                ok: true,
                summary,
                next_step: None,
                operation_id: op_id,
                report: Some(report),
            })
            .into_response()
        }
        Err(err) => {
            let op_id = OperationId::new();
            run.renamed(op_id).finish(&state.catalog, false);
            let safe_err = redact_secret(&err.to_string(), smb_pw.as_ref());
            let (summary, next_step) = format_storage_benchmark_error(&err, &safe_err, ui_locale);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.ab_benchmark",
                    "E_STORAGE_BENCHMARK",
                    safe_err,
                ));
            }
            Json(StorageBenchmarkResponse {
                ok: false,
                summary,
                next_step: Some(next_step),
                operation_id: op_id.to_string(),
                report: None,
            })
            .into_response()
        }
    }
}

/// Returns persisted A/B storage upload benchmark history (`GET /api/storage/benchmark-upload/history`),
/// ordered newest-first, loaded from `data_dir/upload_benchmarks.json`.
pub(super) async fn benchmark_storage_upload_history_handler(
    State(state): State<Arc<AppState>>,
) -> Response {
    let data_dir = state.config_arc().data_dir.clone();
    let history_newest_first: Vec<UploadAbBenchmarkReport> =
        tokio::task::spawn_blocking(move || {
            UploadBenchmarkStore::load_newest_first(&data_dir).unwrap_or_default()
        })
        .await
        .unwrap_or_default();
    Json(serde_json::json!({
        "ok": true,
        "history": history_newest_first,
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(super) struct TailscaleDiagnoseRequest {
    pub csrf_token: Option<String>,
    pub target_ip: Option<String>,
    pub network_profile: Option<String>,
    pub require_direct_link: Option<bool>,
    pub lang: Option<String>,
}

/// Runs an active Tailscale Direct-UDP diagnostic (`status --json` + `ping --until-direct` + `netcheck`)
/// and returns beginner-friendly firewall remediation steps (`POST /api/network/tailscale-diagnose`).
pub(super) async fn diagnose_tailscale_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TailscaleDiagnoseRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let ui_locale = req
        .lang
        .as_deref()
        .map(Locale::parse_or_default)
        .unwrap_or(cfg.locale);
    let profile_override = req.network_profile.as_deref().map(|net| {
        if net.eq_ignore_ascii_case("offline_lan") {
            NetworkProfile::OfflineLan
        } else {
            NetworkProfile::TailscaleStrict
        }
    });

    let op_id = OperationId::new();
    match diagnose_configured_tailscale(
        &cfg,
        req.target_ip.as_deref(),
        profile_override,
        req.require_direct_link,
        ui_locale,
    )
    .await
    {
        Ok(diag) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "network.tailscale_diagnose",
                    format!(
                        "status={}, path={}, direct={}, relayed={}",
                        diag.status, diag.link_mode_label, diag.is_direct, diag.is_relayed
                    ),
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "operation_id": op_id.to_string(),
                "diagnostics": diag,
            }))
            .into_response()
        }
        Err(err) => {
            let err_text = err.to_string();
            let next_step = if ui_locale == Locale::De {
                "Nächster Schritt: Prüfe, ob Tailscale installiert & gestartet ist und ob eine gültige Tailscale Ziel-IP (100.x.y.z) eingetragen wurde, oder wechsle das Netzwerkprofil auf ‚Air-Gapped Offline LAN‘."
            } else {
                "Next step: Verify Tailscale is installed and running with a valid Tailscale target IP (100.x.y.z), or switch Network Profile to 'Air-Gapped Offline LAN'."
            };
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "network.tailscale_diagnose",
                    "E_TAILSCALE_DIAGNOSE",
                    err_text.clone(),
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err_text,
                "next_step": next_step,
            }))
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct ApplyUploadBenchmarkRequest {
    pub csrf_token: Option<String>,
    pub smb_parallel_streams: Option<u8>,
    pub smb_adaptive_large_mtu: Option<bool>,
    pub smb_transport_encryption: Option<String>,
    pub lang: Option<String>,
}

/// Applies recommended SMB3 upload tuning settings from the A/B Upload Benchmark in one click
/// with full policy validation, serialized config locking, automatic config history snapshot,
/// correlated error reporting, and atomic TOML persistence (`POST /api/storage/benchmark-upload/apply`).
pub(super) async fn apply_upload_benchmark_recommendation_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ApplyUploadBenchmarkRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let ui_locale = req
        .lang
        .as_deref()
        .map(Locale::parse_or_default)
        .unwrap_or(current.locale);
    let validation_next_step = if ui_locale == Locale::De {
        "Nächster Schritt: Prüfe SMB3-Streams (1–4), Netzwerkprofil (Tailscale Strict + 100.x.y.z für ‚Auto im Tailscale-Tunnel‘) und wiederhole den A/B-Benchmark."
    } else {
        "Next step: Check SMB3 streams (1–4) and Network Profile (Tailscale Strict + literal 100.x.y.z for 'Auto inside Tailscale'), then retry the A/B benchmark."
    };
    let save_next_step = if ui_locale == Locale::De {
        "Nächster Schritt: Prüfe Schreibrechte und freien Speicherplatz für db2worm.toml (unter Windows Dienstkonto/Administrator, unter Linux db2worm-Benutzer) und prüfe den Verlauf mit der Operation-ID."
    } else {
        "Next step: Verify write permissions and free disk space for db2worm.toml (Windows service/Administrator account or Linux db2worm user) and inspect History with the operation ID."
    };

    if req.smb_parallel_streams.is_none()
        && req.smb_adaptive_large_mtu.is_none()
        && req.smb_transport_encryption.is_none()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": if ui_locale == Locale::De {
                    "Keine Upload-Einstellung zum Übernehmen angegeben."
                } else {
                    "No upload setting specified to apply."
                },
                "next_step": validation_next_step,
            })),
        )
            .into_response();
    }

    let mut candidate = current.clone();
    if let Some(streams) = req.smb_parallel_streams {
        if streams == 0 || streams > db2worm_storage::SMB_MAX_PARALLEL_STREAMS {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": format!(
                        "smb_parallel_streams must be 1..={} (got {streams})",
                        db2worm_storage::SMB_MAX_PARALLEL_STREAMS
                    ),
                    "next_step": validation_next_step,
                })),
            )
                .into_response();
        }
        candidate.storage.smb_parallel_streams = streams;
    }
    if let Some(large_mtu) = req.smb_adaptive_large_mtu {
        candidate.storage.smb_adaptive_large_mtu = large_mtu;
    }
    if let Some(raw_enc) = req.smb_transport_encryption.as_deref() {
        match parse_smb_transport_encryption_strict(raw_enc) {
            Ok(enc) => candidate.storage.smb_transport_encryption = enc,
            Err(err) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "ok": false,
                        "operation_id": op_id.to_string(),
                        "error": err,
                        "next_step": validation_next_step,
                    })),
                )
                    .into_response();
            }
        }
    }

    if let Err(err) = candidate.validate() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err.to_string(),
                "next_step": validation_next_step,
            })),
        )
            .into_response();
    }

    let next_toml = match candidate.to_pretty_toml() {
        Ok(toml) => toml,
        Err(err) => {
            let err_msg = say!(
                ui_locale,
                "db2worm.toml konnte nicht erzeugt werden: {err}",
                "Failed to serialize db2worm.toml: {err}"
            );
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.ab_benchmark.apply",
                    "E_CONFIG_SERIALIZE",
                    err_msg.clone(),
                ));
            }
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": err_msg,
                    "next_step": save_next_step,
                })),
            )
                .into_response();
        }
    };

    let cfg_path = state.config_path.clone();
    let data_dir = candidate.data_dir.clone();
    let to_save = candidate.clone();
    let save_res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let _ = capture_config_snapshot_if_changed(
            &data_dir,
            &cfg_path,
            &next_toml,
            "upload-benchmark-apply",
        );
        to_save.save(&cfg_path).map_err(|e| e.to_string())
    })
    .await;

    match save_res {
        Ok(Ok(())) => {
            let streams = candidate.storage.smb_parallel_streams;
            let large_mtu = candidate.storage.smb_adaptive_large_mtu;
            let enc = candidate
                .storage
                .smb_transport_encryption
                .as_str()
                .to_string();
            state.replace_config(candidate);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "storage.ab_benchmark.apply",
                    format!("Applied recommended SMB3 settings: streams={streams}, large_mtu={large_mtu}, enc={enc}"),
                ));
            }
            let summary = if ui_locale == Locale::De {
                format!(
                    "Empfohlene SMB3-Upload-Einstellungen gespeichert (Streams={streams}, Large-MTU={}, Verschlüsselung={enc}).",
                    if large_mtu { "an" } else { "aus" }
                )
            } else {
                format!(
                    "Saved recommended SMB3 upload settings (streams={streams}, large_mtu={large_mtu}, encryption={enc})."
                )
            };
            Json(serde_json::json!({
                "ok": true,
                "operation_id": op_id.to_string(),
                "summary": summary,
                "smb_parallel_streams": streams,
                "smb_adaptive_large_mtu": large_mtu,
                "smb_transport_encryption": enc,
            }))
            .into_response()
        }
        Ok(Err(err)) => {
            let err_msg = say!(
                ui_locale,
                "db2worm.toml konnte nicht gespeichert werden: {err}",
                "Failed to save db2worm.toml: {err}"
            );
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.ab_benchmark.apply",
                    "E_CONFIG_SAVE",
                    err_msg.clone(),
                ));
            }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": err_msg,
                    "next_step": save_next_step,
                })),
            )
                .into_response()
        }
        Err(err) => {
            let err_msg = say!(
                ui_locale,
                "Das Speichern ist fehlgeschlagen: {err}",
                "Save task failed: {err}"
            );
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.ab_benchmark.apply",
                    "E_CONFIG_SAVE",
                    err_msg.clone(),
                ));
            }
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": err_msg,
                    "next_step": save_next_step,
                })),
            )
                .into_response()
        }
    }
}

pub(super) fn format_storage_benchmark_error(
    err: &PipelineError,
    safe_cause: &str,
    locale: Locale,
) -> (String, String) {
    use db2worm_storage::StorageError;

    let next_step = match err {
        PipelineError::PreflightBlocked(_) => match locale {
            Locale::De => {
                "Nächster Schritt: Prüfe, ob Tailscale läuft und die Tailscale Ziel-IP zum NAS passt, oder wechsle das Netzwerkprofil auf ‚Air-Gapped Offline LAN‘."
            }
            Locale::En => {
                "Next step: Verify Tailscale is running and tailscale_target_ip matches your NAS, or switch Network Profile to 'Air-Gapped Offline LAN' if not using Tailscale."
            }
        },
        PipelineError::InvalidStorageConfig(_) => match locale {
            Locale::De => {
                "Nächster Schritt: Speichere zuerst die Zielspeicher-Einstellungen und hinterlege das SMB-/S3-Passwort im Tresor (oder gib oben ein Einmal-Passwort ein)."
            }
            Locale::En => {
                "Next step: Save your storage target settings first and store SMB/S3 credentials in the Secret Vault (or enter a one-time SMB password above)."
            }
        },
        PipelineError::Storage(StorageError::AccessDenied { .. }) => match locale {
            Locale::De => {
                "Nächster Schritt: Prüfe Schreib-/Löschrechte des NAS-Kontos für ‚_worm_probes/‘ (vor WORM-Auto-Lock) sowie SMB-Zugangsdaten bzw. S3-Bucket-Policy."
            }
            Locale::En => {
                "Next step: Verify NAS share write/delete permissions for '_worm_probes/' (before WORM auto-lock) and check SMB credentials or S3 bucket permissions."
            }
        },
        PipelineError::Storage(StorageError::Smb(msg))
            if msg
                .to_ascii_lowercase()
                .contains("tail verification mismatch") =>
        {
            match locale {
                Locale::De => {
                    "Nächster Schritt: Beim automatischen Resume wurde eine Abweichung am Dateiende erkannt. Prüfe NAS-Speicher/Cache und wiederhole den Benchmark mit 1 Stream oder ohne Large-MTU."
                }
                Locale::En => {
                    "Next step: Automatic resume detected a remote tail mismatch. Check NAS storage/cache health and retry with 1 stream or Adaptive Large-MTU disabled."
                }
            }
        }
        PipelineError::Storage(
            StorageError::Io(_)
            | StorageError::Smb(_)
            | StorageError::S3(_)
            | StorageError::Sftp(_),
        ) => match locale {
            Locale::De => {
                "Nächster Schritt: Prüfe Netzwerkstabilität und Tailscale-Pfad (Direct vs. DERP), führe ‚Speicherverbindung testen‘ aus oder reduziere testweise auf 1 Stream bzw. ohne Large-MTU."
            }
            Locale::En => {
                "Next step: Check network stability and Tailscale path (Direct vs. DERP), run 'Test Storage Connection', or retry with 1 stream / Adaptive Large-MTU disabled."
            }
        },
        _ => match locale {
            Locale::De => {
                "Nächster Schritt: Führe ‚Speicherverbindung testen‘ aus und prüfe Verlauf oder Support-Paket anhand der Operation-ID."
            }
            Locale::En => {
                "Next step: Run 'Test Storage Connection' and inspect the History or Support Bundle using the operation ID."
            }
        },
    };

    let prefix = match locale {
        Locale::De => "A/B-Benchmark fehlgeschlagen",
        Locale::En => "A/B benchmark failed",
    };
    (format!("{prefix}: {safe_cause}"), next_step.to_string())
}

pub(super) async fn test_smtp_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SmtpTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let clean = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let host = match clean(&req.host) {
        Some(h) => h,
        None => {
            return Json(SmtpTestResponse {
                ok: false,
                summary: say!(
                    ui_locale,
                    "Bitte den SMTP-Server angeben.",
                    "SMTP host is required."
                ),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let port = match clean(&req.port) {
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => p,
            _ => {
                return Json(SmtpTestResponse {
                    ok: false,
                    summary: say!(
                        ui_locale,
                        "Der SMTP-Port '{raw}' ist ungültig.",
                        "Invalid SMTP port '{raw}'."
                    ),
                    operation_id: op_id.to_string(),
                })
                .into_response();
            }
        },
        None => 587,
    };
    let from = clean(&req.from).unwrap_or_default();
    let to: Vec<String> = clean(&req.to)
        .map(|raw| {
            raw.split([',', ';', '\n'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if from.is_empty() || to.is_empty() {
        return Json(SmtpTestResponse {
            ok: false,
            summary: say!(
                ui_locale,
                "Bitte einen Absender und mindestens einen Empfänger angeben.",
                "SMTP 'From' and at least one recipient ('To') are required."
            ),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let username = clean(&req.username).unwrap_or_default();
    let tls_mode = match clean(&req.tls_mode).as_deref() {
        Some("start_tls") => SmtpTlsMode::StartTls,
        Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
        Some("none") => SmtpTlsMode::None,
        _ => SmtpTlsMode::Auto,
    };
    let same_saved_host = cfg
        .notify
        .smtp
        .as_ref()
        .is_some_and(|s| s.host.eq_ignore_ascii_case(&host) && s.port == port);
    let pw_once = req
        .password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    if !username.is_empty() && pw_once.is_none() && !same_saved_host {
        return Json(SmtpTestResponse {
            ok: false,
            summary: say!(ui_locale, "Der SMTP-Server ist noch nicht gespeichert. Speichere zuerst die E-Mail-Einstellungen, denn das gespeicherte Passwort geht nie an einen ungespeicherten Server (#92).", "SMTP host/port differs from saved configuration; save Server & SMTP settings first so DB2WORM_SMTP_PASSWORD is never sent to an unsaved host (#92)."),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let smtp_pw = pw_once.or_else(|| {
        if same_saved_host {
            resolve_secret(&cfg.data_dir, "DB2WORM_SMTP_PASSWORD")
        } else {
            None
        }
    });
    let notify_cfg = NotifyConfig {
        smtp: Some(SmtpConfig {
            host: host.clone(),
            port,
            username,
            password: smtp_pw.clone(),
            from,
            to: to.clone(),
            tls_mode,
        }),
        telegram: None,
        webhook_urls: Vec::new(),
        dead_man_switch_url: None,
        reminder_hours: cfg.notify.reminder_hours,
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
    };
    let send_res: Result<String, String> = async {
        let notifier = Notifier::new(notify_cfg).map_err(|e| e.to_string())?;
        let report = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "INFO".to_string(),
                title: format!("DB2WORM SMTP Test ({})", cfg.server.server_name),
                body: format!(
                    "This is a test email from DB2WORM on '{}' confirming SMTP delivery to {} (op={op_id}).",
                    cfg.server.server_name,
                    to.join(", ")
                ),
            })
            .await;
        if report.all_succeeded() {
            Ok(match ui_locale {
                Locale::De => format!(
                    "SMTP-Test-E-Mail erfolgreich über {host}:{port} an {} gesendet.",
                    to.join(", ")
                ),
                Locale::En => format!(
                    "SMTP test email delivered via {host}:{port} to {}.",
                    to.join(", ")
                ),
            })
        } else {
            Err(report
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "))
        }
    }
    .await;

    match send_res {
        Ok(summary) => {
            let safe = redact_secret(&summary, smtp_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "notify.smtp_test",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: true,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe = redact_secret(&raw_err, smtp_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "notify.smtp_test",
                    "E_SMTP_TEST",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: false,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct TelegramTestRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) chat_id: Option<String>,
    pub(super) bot_token_once: Option<String>,
}

pub(super) async fn test_telegram_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TelegramTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let raw_chat = req.chat_id.as_deref().unwrap_or("").trim().to_string();
    let chat_id = match validate_telegram_chat_id(&raw_chat) {
        Ok(id) => id,
        Err(err) => {
            return Json(SmtpTestResponse {
                ok: false,
                summary: err,
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let bot_token_env = cfg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.bot_token_env.clone())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_TELEGRAM_BOT_TOKEN_ENV.to_string());
    let tok_once = req
        .bot_token_once
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(SecretString::new);
    let bot_token = tok_once.or_else(|| resolve_secret(&cfg.data_dir, &bot_token_env));
    let Some(token_secret) = bot_token else {
        let msg = match ui_locale {
            Locale::De => format!(
                "Telegram-Bot-Token fehlt: Bitte zuerst '{bot_token_env}' sicher im Tresor speichern oder einmalig im Feld eingeben."
            ),
            Locale::En => format!(
                "Telegram bot token missing: save '{bot_token_env}' to the Secret Vault or enter it once in the field."
            ),
        };
        return Json(SmtpTestResponse {
            ok: false,
            summary: msg,
            operation_id: op_id.to_string(),
        })
        .into_response();
    };
    let notify_cfg = NotifyConfig {
        telegram: Some(TelegramConfig {
            chat_id: chat_id.clone(),
            bot_token_env,
            bot_token: Some(token_secret.clone()),
            api_base_url: cfg
                .notify
                .telegram
                .as_ref()
                .and_then(|t| t.api_base_url.clone()),
        }),
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
        ..Default::default()
    };
    let send_res: Result<String, String> = async {
        let notifier = Notifier::new(notify_cfg).map_err(|e| e.to_string())?;
        let report = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "INFO".to_string(),
                title: format!("DB2WORM Telegram Test ({})", cfg.server.server_name),
                body: format!(
                    "Push notification test from DB2WORM on '{}' succeeded.",
                    cfg.server.server_name
                ),
            })
            .await;
        if report.all_succeeded() {
            Ok(match ui_locale {
                Locale::De => {
                    format!("Telegram-Testnachricht erfolgreich an Chat '{chat_id}' gesendet.")
                }
                Locale::En => format!("Telegram test message delivered to chat '{chat_id}'."),
            })
        } else {
            Err(report
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; "))
        }
    }
    .await;

    match send_res {
        Ok(summary) => {
            let safe = redact_secret(&summary, Some(&token_secret));
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "notify.telegram_test",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: true,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe = redact_secret(&raw_err, Some(&token_secret));
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "notify.telegram_test",
                    "E_TELEGRAM_TEST",
                    safe.clone(),
                ));
            }
            Json(SmtpTestResponse {
                ok: false,
                summary: safe,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct WebhooksTestRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) webhook_urls: Option<String>,
}

/// Names the chat services that were recognized. A Teams workflow only confirms that it received the
/// message, not that it posted it.
fn webhook_test_summary(locale: Locale, urls: &[String]) -> String {
    let targets: Vec<WebhookTarget> = urls
        .iter()
        .filter_map(|raw| reqwest::Url::parse(raw).ok())
        .map(|url| WebhookTarget::of(&url))
        .collect();
    let mut names: Vec<&str> = targets
        .iter()
        .map(|t| t.service_name().unwrap_or("Webhook"))
        .collect();
    names.sort_unstable();
    names.dedup();
    let names = names.join(", ");
    let mut summary = say!(
        locale,
        "Testnachricht gesendet ({names}).",
        "Test message sent ({names}).",
    );
    if targets.contains(&WebhookTarget::Teams) {
        summary.push_str(&say!(
            locale,
            " Sieh im Teams-Kanal nach, ob sie angekommen ist: Teams bestätigt nur den Empfang.",
            " Check the Teams channel to see whether it arrived: Teams only confirms that it received the message.",
        ));
    }
    summary
}

fn webhook_error_text(locale: Locale, err: &NotifyError) -> String {
    match err {
        NotifyError::ChatRejected { service, status } => say!(
            locale,
            "{service} hat die Nachricht abgelehnt (HTTP {status}). Prüfe den Link oder erstelle in {service} einen neuen.",
            "{service} rejected the message (HTTP {status}). Check the link or create a new one in {service}.",
        ),
        NotifyError::RetiredTeamsConnector => say!(
            locale,
            "Microsoft hat diese Art von Teams-Links (webhook.office.com) im Mai 2026 abgeschaltet. Erstelle in Teams unter „Workflows“ einen neuen Link.",
            "Microsoft switched off this type of Teams link (webhook.office.com) in May 2026. Create a new link in Teams under \"Workflows\".",
        ),
        other => other.to_string(),
    }
}

pub(super) async fn test_webhooks_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<WebhooksTestRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let urls: Vec<String> = req
        .webhook_urls
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if urls.is_empty() {
        let msg = match ui_locale {
            Locale::De => "Bitte mindestens eine Webhook-URL (eine pro Zeile) eingeben.",
            Locale::En => "Please enter at least one webhook URL (one per line).",
        };
        return Json(SmtpTestResponse {
            ok: false,
            summary: msg.to_string(),
            operation_id: op_id.to_string(),
        })
        .into_response();
    }
    let notify_cfg = NotifyConfig {
        webhook_urls: urls.clone(),
        allow_insecure_local_urls: cfg.notify.allow_insecure_local_urls,
        ..Default::default()
    };
    let notifier = match Notifier::new(notify_cfg) {
        Ok(n) => n,
        Err(err) => {
            return Json(SmtpTestResponse {
                ok: false,
                summary: err.to_string(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let report = notifier
        .dispatch_report(&NotificationMessage {
            operation_id: op_id,
            severity: "INFO".to_string(),
            title: format!("DB2WORM Webhook Test ({})", cfg.server.server_name),
            body: format!(
                "Webhook push test from DB2WORM on '{}' succeeded.",
                cfg.server.server_name
            ),
        })
        .await;
    if report.all_succeeded() {
        let summary = webhook_test_summary(ui_locale, &urls);
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::success(
                op_id,
                "notify.webhooks_test",
                summary.clone(),
            ));
        }
        Json(SmtpTestResponse {
            ok: true,
            summary,
            operation_id: op_id.to_string(),
        })
        .into_response()
    } else {
        let detail = report
            .errors
            .iter()
            .map(|err| webhook_error_text(ui_locale, err))
            .collect::<Vec<_>>()
            .join("; ");
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "notify.webhooks_test",
                "E_WEBHOOK_TEST",
                detail.clone(),
            ));
        }
        Json(SmtpTestResponse {
            ok: false,
            summary: detail,
            operation_id: op_id.to_string(),
        })
        .into_response()
    }
}

pub(super) struct ResolvedDbConn {
    pub(super) engine: DatabaseEngine,
    pub(super) host: String,
    pub(super) port: Option<u16>,
    pub(super) instance_name: Option<String>,
    pub(super) username: Option<String>,
    pub(super) password_env: Option<String>,
    pub(super) password: Option<SecretString>,
    pub(super) windows_auth: bool,
    pub(super) encrypt_connection: bool,
    pub(super) trust_server_certificate: bool,
    pub(super) ca_cert_path: Option<PathBuf>,
    pub(super) database_name: Option<String>,
}

pub(super) fn resolve_db_env_password(
    data_dir: &std::path::Path,
    password_env: Option<&str>,
) -> Option<SecretString> {
    let env_key = password_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("DB2WORM_DB_PASSWORD");
    resolve_secret(data_dir, env_key)
}

pub(super) fn resolve_db_connection_request(
    cfg: &DaemonConfig,
    req: &DbConnectionRequest,
    ui_locale: Locale,
) -> Result<ResolvedDbConn, String> {
    let clean_opt = |opt: &Option<String>| {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let once_pw = req
        .password_once
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    if let Some(conn_id) = clean_opt(&req.connection_id) {
        let conn = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&conn_id))
            .ok_or_else(|| {
                say!(
                    ui_locale,
                    "Die Verbindung '{conn_id}' gibt es nicht.",
                    "DBMS connection '{conn_id}' not found."
                )
            })?;
        let pw = once_pw
            .or_else(|| resolve_db_env_password(&cfg.data_dir, conn.password_env.as_deref()));
        return Ok(ResolvedDbConn {
            engine: conn.engine,
            host: conn.host.clone(),
            port: conn.port,
            instance_name: conn.instance_name.clone(),
            username: conn.username.clone(),
            password_env: conn.password_env.clone(),
            password: pw,
            windows_auth: conn.windows_auth,
            encrypt_connection: conn.encrypt_connection,
            trust_server_certificate: conn.trust_server_certificate,
            ca_cert_path: conn.ca_cert_path.clone(),
            database_name: clean_opt(&req.database_name),
        });
    }

    if let Some(conf_name) = clean_opt(&req.configured_name) {
        let target = cfg
            .databases
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(&conf_name))
            .ok_or_else(|| {
                say!(
                    ui_locale,
                    "Die Datenbank '{conf_name}' ist nicht eingerichtet.",
                    "Configured database '{conf_name}' not found."
                )
            })?;
        let pw = once_pw
            .or_else(|| resolve_db_env_password(&cfg.data_dir, target.password_env.as_deref()));
        return Ok(ResolvedDbConn {
            engine: target.engine,
            host: target.host.clone(),
            port: target.port,
            instance_name: target.instance_name.clone(),
            username: target.username.clone(),
            password_env: target.password_env.clone(),
            password: pw,
            windows_auth: target.windows_auth,
            encrypt_connection: true,
            trust_server_certificate: target.trust_server_certificate,
            ca_cert_path: target.ca_cert_path.clone(),
            database_name: Some(target.name.clone()),
        });
    }

    let engine = match req
        .engine
        .as_deref()
        .unwrap_or("mssql")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "postgresql" | "postgres" => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let host = clean_opt(&req.host).ok_or_else(|| {
        say!(
            ui_locale,
            "Bitte den Datenbankserver (Host) angeben.",
            "Database host is required."
        )
    })?;
    let port = match clean_opt(&req.port) {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Err(say!(
                    ui_locale,
                    "Der Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535.",
                    "Invalid TCP port '{raw}': expected integer 1..=65535."
                ));
            }
        },
    };
    let instance_name = clean_opt(&req.instance_name);
    let username = clean_opt(&req.username);
    let password_env = clean_opt(&req.password_env);
    if let Some(ref env_name) = password_env {
        validate_db_password_env_name(env_name)?;
    }
    let windows_auth = engine == DatabaseEngine::MsSql && req.windows_auth.unwrap_or(false);
    let encrypt_connection = req.encrypt_connection.unwrap_or(true);
    let trust_server_certificate =
        engine == DatabaseEngine::MsSql && req.trust_server_certificate.unwrap_or(false);
    // Only allow reusing a saved secret when endpoint, password_env ownership, AND TLS security
    // level strictly match (no cross-secret lookup or TLS downgrade, #20, #92).
    let matching_conns: Vec<_> = cfg
        .connections
        .iter()
        .filter(|c| {
            c.engine == engine
                && c.host.eq_ignore_ascii_case(&host)
                && c.port == port
                && c.instance_name.as_deref().map(str::to_ascii_lowercase)
                    == instance_name.as_deref().map(str::to_ascii_lowercase)
        })
        .collect();
    let matching_dbs: Vec<_> = cfg
        .databases
        .iter()
        .filter(|d| {
            d.engine == engine
                && d.host.eq_ignore_ascii_case(&host)
                && d.port == port
                && d.instance_name.as_deref().map(str::to_ascii_lowercase)
                    == instance_name.as_deref().map(str::to_ascii_lowercase)
        })
        .collect();
    let matches_saved_endpoint = !matching_conns.is_empty() || !matching_dbs.is_empty();
    let reusing_saved_secret = !windows_auth && once_pw.is_none();
    if reusing_saved_secret && password_env.is_some() && !matches_saved_endpoint {
        return Err(say!(
            ui_locale,
            "Dieser Server ist noch nicht gespeichert. Gib das Passwort einmalig ein oder speichere die Verbindung zuerst, denn gespeicherte Passwörter gehen nie an fremde Server (#92).",
            "Testing an unsaved database host requires a one-time password (or save the connection first) so daemon env secrets are never sent to arbitrary hosts (#92)."
        ));
    }
    if reusing_saved_secret && matches_saved_endpoint {
        let req_env = password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD");
        let allowed_conn = matching_conns.iter().any(|c| {
            let saved_env = c
                .password_env
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("DB2WORM_DB_PASSWORD");
            let env_ok = saved_env.eq_ignore_ascii_case(req_env);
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
            let env_ok = saved_env.eq_ignore_ascii_case(req_env);
            let trust_ok = !(engine == DatabaseEngine::MsSql
                && !d.trust_server_certificate
                && trust_server_certificate);
            // Legacy `[[databases]]` entries enforce TLS by default.
            !d.windows_auth && env_ok && encrypt_connection && trust_ok
        });
        if !allowed_conn && !allowed_db {
            return Err(say!(
                ui_locale,
                "Das gespeicherte Passwort wird nicht verwendet: Passwort-Name, Verschlüsselung und Zertifikatsprüfung müssen zur gespeicherten Verbindung passen (#20).",
                "Refused reusing stored credentials: password_env, TLS encryption, or certificate trust must match the saved connection without downgrading security (#20)."
            ));
        }
    }
    let pw = once_pw.or_else(|| {
        if matches_saved_endpoint {
            resolve_db_env_password(&cfg.data_dir, password_env.as_deref())
        } else {
            None
        }
    });
    let ca_cert_path = matching_conns
        .iter()
        .find_map(|c| c.ca_cert_path.clone())
        .or_else(|| matching_dbs.iter().find_map(|d| d.ca_cert_path.clone()));
    Ok(ResolvedDbConn {
        engine,
        host,
        port,
        instance_name,
        username,
        password_env,
        password: pw,
        windows_auth,
        encrypt_connection,
        trust_server_certificate,
        ca_cert_path,
        database_name: clean_opt(&req.database_name),
    })
}

pub(super) fn build_mssql_ui_config(
    conn: &ResolvedDbConn,
    ui_locale: Locale,
) -> Result<MsSqlConfig, String> {
    let auth = if conn.windows_auth {
        MsSqlAuth::WindowsIntegrated
    } else {
        let user = conn.username.clone().ok_or_else(|| {
            say!(
                ui_locale,
                "Ohne Windows-Anmeldung wird ein SQL-Benutzername gebraucht.",
                "SQL username is required when Windows Integrated Auth is unchecked."
            )
        })?;
        let pass = conn.password.clone().ok_or_else(|| {
            let env_hint = conn
                .password_env
                .as_deref()
                .unwrap_or("DB2WORM_DB_PASSWORD");
            say!(ui_locale, "Das Datenbank-Passwort fehlt: Speichere '{env_hint}' im Tresor oder gib das Passwort einmalig ein.", "Database password missing: set env var '{env_hint}' or enter a one-time test password."
            )
        })?;
        MsSqlAuth::SqlLogin {
            username: user,
            password: pass,
        }
    };
    Ok(MsSqlConfig {
        host: conn.host.clone(),
        port: conn.port,
        instance_name: conn.instance_name.clone(),
        auth,
        encrypt_connection: conn.encrypt_connection,
        trust_server_certificate: conn.trust_server_certificate,
        ca_cert_path: conn.ca_cert_path.clone(),
        hostname_in_certificate: None,
        connect_timeout_secs: 5,
        metadata_timeout_secs: 10,
        backup_timeout_secs: 30,
    })
}

pub(super) async fn test_database_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let conn = match resolve_db_connection_request(&cfg, &req, ui_locale) {
        Ok(c) => c,
        Err(err) => {
            return Json(DbTestResponse {
                ok: false,
                summary: err,
                details: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };

    let result: Result<(String, Vec<String>), String> = match conn.engine {
        DatabaseEngine::MsSql => async {
            let ms_cfg = build_mssql_ui_config(&conn, ui_locale)?;
            let mut client = MsSqlClient::connect(&ms_cfg)
                .await
                .map_err(|e| e.to_string())?;
            let (ver, login, is_sysadmin) = client
                .server_banner()
                .await
                .map_err(|e| e.to_string())?;
            let first_line = ver.lines().next().unwrap_or(&ver).trim().to_string();
            let dbs = client
                .discover_databases()
                .await
                .map_err(|e| e.to_string())?;
            let mut details = vec![
                format!("Server: {first_line}"),
                say!(ui_locale, "Angemeldet als: {login} (sysadmin={})", "Login: {login} (sysadmin={})",
                    if is_sysadmin { "yes" } else { "no" }
                ),
                say!(ui_locale, "Sichtbare Datenbanken: {}", "Visible databases: {}", dbs.len()),
            ];
            if req.for_restore == Some(true)
                && let Some(sql) = client
                    .missing_restore_grant()
                    .await
                    .map_err(|e| e.to_string())?
            {
                return Err(say!(
                    ui_locale,
                    "Die Verbindung klappt, aber dem Benutzer '{login}' fehlen Rechte: Er kann Datenbanken nicht einspielen und danach prüfen. Klicke auf „Zugang automatisch einrichten“ oder führe auf diesem SQL Server als Administrator aus: {sql}",
                    "The connection works, but the login '{login}' lacks rights: it cannot restore databases and check them afterwards. Click \"Set up access automatically\" or run as administrator on this SQL Server: {sql}"
                ));
            }
            if let Some(db_name) = &conn.database_name {
                let info = dbs
                    .iter()
                    .find(|d| d.name.eq_ignore_ascii_case(db_name))
                    .ok_or_else(|| {
                        say!(ui_locale, "Die Datenbank '{db_name}' gibt es auf dem SQL Server '{}' nicht.", "Database '{db_name}' not found on SQL Server '{}'.", conn.host)
                    })?;
                let planned = if cfg.mode == OperatingMode::Production
                    && !db2worm_core::is_system_database(conn.engine, db_name)
                {
                    BackupKind::Log
                } else {
                    BackupKind::Full
                };
                evaluate_database_readiness(info, planned).map_err(|e| e.to_string())?;
                let can_backup = client
                    .check_backup_privileges(db_name)
                    .await
                    .map_err(|e| e.to_string())?;
                if !can_backup {
                    return Err(say!(ui_locale, "Der Benutzer '{login}' darf '{db_name}' nicht sichern (Recht BACKUP DATABASE fehlt).", "Login '{login}' lacks BACKUP DATABASE permission on '{db_name}'."
                    ));
                }
                details.push(say!(ui_locale, "Datenbank '{db_name}': {} | Wiederherstellungsmodell {} | {} MiB | Recht zum Sichern vorhanden", "Database '{db_name}': {} | recovery={} | {} MiB | BACKUP privilege OK",
                    info.state,
                    info.recovery_model,
                    info.data_size_bytes / (1024 * 1024)
                ));
            }
            let summary = match ui_locale {
                Locale::En => format!(
                    "MS SQL connection verified ({}, {} database(s) visible).",
                    conn.host,
                    dbs.len()
                ),
                Locale::De => format!(
                    "MS SQL-Verbindung erfolgreich ({}, {} Datenbank(en) sichtbar).",
                    conn.host,
                    dbs.len()
                ),
            };
            Ok((summary, details))
        }
        .await,
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => async {
            let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
            let pg_cfg = PgConfig::new(
                conn.host.clone(),
                port,
                conn.username
                    .clone()
                    .unwrap_or_else(|| "postgres".to_string()),
                conn.password.clone(),
            )
            .with_command_timeout_secs(10)
            .with_tls(conn.encrypt_connection, conn.ca_cert_path.clone());
            let mut details = Vec::new();
            match check_pg_tool_version(&pg_cfg, "pg_dump").await {
                Ok(v) => details.push(format!("Client: {v}")),
                Err(e) => {
                    return Err(say!(ui_locale, "Das Programm `pg_dump` fehlt oder startet nicht: {e}", "PostgreSQL client `pg_dump` not found or failed: {e}"
                    ));
                }
            }
            match discover_postgres_databases(&pg_cfg).await {
                Ok(dbs) => {
                    details.push(say!(ui_locale, "Anmeldung über psql erfolgreich ({} Datenbank(en) sichtbar)", "Authenticated via psql ({} database(s) visible)", dbs.len()));
                    if let Some(db_name) = &conn.database_name {
                        let found = dbs
                            .iter()
                            .find(|d| {
                                db2worm_core::db_names_match(
                                    DatabaseEngine::PostgreSql,
                                    &d.name,
                                    db_name,
                                )
                            })
                            .ok_or_else(|| {
                                say!(ui_locale, "Die Datenbank '{db_name}' gibt es auf dem PostgreSQL-Server '{}:{port}' nicht.", "Database '{db_name}' not found on PostgreSQL server '{}:{port}'.",
                                    conn.host
                                )
                            })?;
                        details.push(format!(
                            "Database '{}': {} MiB",
                            found.name,
                            found.size_bytes / (1024 * 1024)
                        ));
                    }
                    let summary = match ui_locale {
                        Locale::En => format!(
                            "PostgreSQL connection verified ({}:{port}, {} database(s) visible).",
                            conn.host,
                            dbs.len()
                        ),
                        Locale::De => format!(
                            "PostgreSQL-Verbindung erfolgreich ({}:{port}, {} Datenbank(en) sichtbar).",
                            conn.host,
                            dbs.len()
                        ),
                    };
                    Ok((summary, details))
                }
                Err(db2worm_db_postgres::PgError::ToolNotFound(_)) => {
                    let clean_host = conn
                        .host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(&conn.host);
                    let addr = if clean_host.contains(':') {
                        format!("[{clean_host}]:{port}")
                    } else {
                        format!("{clean_host}:{port}")
                    };
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        tokio::net::TcpStream::connect((clean_host, port)),
                    )
                    .await
                    .map_err(|_| say!(ui_locale, "{addr} antwortet nicht (Zeitüberschreitung)", "TCP timeout connecting to {addr}"))?
                    .map_err(|e| say!(ui_locale, "Keine Verbindung zu {addr}: {e}", "TCP connect failed to {addr}: {e}"))?;
                    details.push(
                        say!(ui_locale, "Erreichbar (für Anmeldung und Datenbankliste muss `psql` installiert sein).", "TCP reachable (`psql` not installed for full auth & DB listing)."),
                    );
                    Ok((
                        say!(ui_locale, "PostgreSQL ist unter {addr} erreichbar (für den Anmeldetest `psql` installieren).", "PostgreSQL TCP reachable at {addr} (install `psql` for full auth test)."),
                        details,
                    ))
                }
                Err(err) => Err(err.to_string()),
            }
        }
        .await,
    };

    match result {
        Ok((summary, details)) => {
            let safe_summary = redact_secret(&summary, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.test",
                    safe_summary.clone(),
                ));
            }
            Json(DbTestResponse {
                ok: true,
                summary: safe_summary,
                details,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_secret(&raw_err, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.test",
                    "E_DB_CONN",
                    safe_err.clone(),
                ));
            }
            Json(DbTestResponse {
                ok: false,
                summary: safe_err,
                details: Vec::new(),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

/// Creates the login of a standby server with an administrator login that is used once and not stored.
pub(super) async fn create_standby_login_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateStandbyLoginRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.admin.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let login = req.new_login.trim();
    let result = create_standby_login(&cfg, &req, login, ui_locale).await;
    let redact = |text: &str| {
        let text = redact_secret(text, Some(&SecretString::new(req.new_password.clone())));
        let admin_password = req.admin.password_once.clone().map(SecretString::new);
        redact_secret(&text, admin_password.as_ref())
    };
    let (event, ok, summary) = match result {
        Ok(()) => {
            let summary = say!(
                ui_locale,
                "Der Benutzer '{login}' ist eingerichtet und hat alle nötigen Rechte.",
                "The login '{login}' is set up and has all rights it needs."
            );
            let event = AuditEvent::success(op_id, "databases.create_login", summary.clone());
            (event, true, summary)
        }
        Err(err) => {
            let summary = redact(&err);
            let event = AuditEvent::failure(
                op_id,
                "databases.create_login",
                "E_DB_CREATE_LOGIN",
                summary.clone(),
            );
            (event, false, summary)
        }
    };
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&event);
    }
    Json(DbTestResponse {
        ok,
        summary,
        details: Vec::new(),
        operation_id: op_id.to_string(),
    })
    .into_response()
}

async fn create_standby_login(
    cfg: &DaemonConfig,
    req: &CreateStandbyLoginRequest,
    login: &str,
    ui_locale: Locale,
) -> Result<(), String> {
    if req.new_password.is_empty() || req.new_password.chars().any(char::is_control) {
        return Err(say!(
            ui_locale,
            "Das neue Passwort ist leer oder enthält Steuerzeichen wie einen Zeilenumbruch. Bitte ein anderes eingeben.",
            "The new password is empty or contains control characters such as a line break. Enter another one."
        ));
    }
    let script = db2worm_db_mssql::standby_login_script(login, Some(&req.new_password))
        .map_err(|_| {
            say!(
                ui_locale,
                "Der Name '{login}' geht nicht: Er muss mit db2worm beginnen und darf nur Buchstaben, Ziffern, _ und - enthalten.",
                "The name '{login}' is not allowed: it must start with db2worm and contain only letters, digits, _ and -."
            )
        })?;
    let mut conn = resolve_db_connection_request(cfg, &req.admin, ui_locale)?;
    if conn.engine != DatabaseEngine::MsSql || conn.password.is_none() {
        return Err(say!(
            ui_locale,
            "Bitte Benutzer und Passwort eines Administrators des SQL Servers angeben.",
            "Enter the user name and password of an administrator of the SQL Server."
        ));
    }
    let mut admin = MsSqlClient::connect(&build_mssql_ui_config(&conn, ui_locale)?)
        .await
        .map_err(|e| match e.to_string() {
            // SQL Server error 18456: login failed.
            err if err.contains("18456") => say!(
                ui_locale,
                "Die Anmeldung als Administrator wurde abgelehnt: Das Passwort ist falsch, oder der Benutzer ist auf diesem SQL Server deaktiviert.",
                "The administrator sign-in was rejected: the password is wrong, or the login is disabled on this SQL Server."
            ),
            err => err,
        })?;
    let (_, admin_login, is_admin) = admin.server_banner().await.map_err(|e| e.to_string())?;
    if !is_admin {
        return Err(say!(
            ui_locale,
            "'{admin_login}' ist kein Administrator dieses SQL Servers (Serverrolle sysadmin). Nimm zum Beispiel den Benutzer sa.",
            "'{admin_login}' is not an administrator of this SQL Server (server role sysadmin). Use the login sa, for example."
        ));
    }
    admin
        .execute_sql_batch(&script)
        .await
        .map_err(|e| e.to_string())?;

    conn.username = Some(login.to_string());
    conn.password = Some(SecretString::new(req.new_password.clone()));
    let mut created = MsSqlClient::connect(&build_mssql_ui_config(&conn, ui_locale)?)
        .await
        .map_err(|e| e.to_string())?;
    match created.missing_restore_grant().await {
        Ok(None) => Ok(()),
        Ok(Some(sql)) => Err(say!(
            ui_locale,
            "Dem Benutzer '{login}' fehlen noch Rechte: {sql}",
            "The login '{login}' still lacks rights: {sql}"
        )),
        Err(err) => Err(err.to_string()),
    }
}

pub(super) async fn discover_databases_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DbConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let conn = match resolve_db_connection_request(&cfg, &req, ui_locale) {
        Ok(c) => c,
        Err(err) => {
            return Json(DbDiscoverResponse {
                ok: false,
                server_banner: String::new(),
                databases: Vec::new(),
                error: Some(err),
                operation_id: op_id.to_string(),
            })
            .into_response();
        }
    };
    let server = DatabaseTargetConfig {
        name: String::new(),
        engine: conn.engine,
        host: conn.host.clone(),
        port: conn.port,
        instance_name: conn.instance_name.clone(),
        username: None,
        password_env: None,
        windows_auth: conn.windows_auth,
        trust_server_certificate: conn.trust_server_certificate,
        ca_cert_path: None,
        sql_server_staging_dir: None,
        msdb_cleanup_retention_days: None,
        require_pg_globals: false,
        pg_backup_mode: Default::default(),
        sql_compress: true,
        enabled: true,
    };
    let is_backed_up = |name: &str| crate::coverage::is_backed_up(&cfg, &server, name);

    let result: Result<(String, Vec<DiscoveredDbItem>), String> = match conn.engine {
        DatabaseEngine::MsSql => {
            async {
                let ms_cfg = build_mssql_ui_config(&conn, ui_locale)?;
                let mut client = MsSqlClient::connect(&ms_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let (ver, _, _) = client.server_banner().await.map_err(|e| e.to_string())?;
                let banner = ver.lines().next().unwrap_or(&ver).trim().to_string();
                let dbs = client
                    .discover_databases()
                    .await
                    .map_err(|e| e.to_string())?;
                let items = dbs
                    .into_iter()
                    .map(|d| {
                        let lower = d.name.to_ascii_lowercase();
                        let is_system =
                            matches!(lower.as_str(), "master" | "model" | "msdb" | "tempdb");
                        DiscoveredDbItem {
                            already_configured: is_backed_up(&d.name),
                            name: d.name,
                            engine: "mssql".to_string(),
                            recovery_model: d.recovery_model,
                            state: d.state,
                            size_mib: d.data_size_bytes / (1024 * 1024),
                            is_system,
                        }
                    })
                    .collect();
                Ok((banner, items))
            }
            .await
        }
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
            async {
                let port = conn.port.unwrap_or(DEFAULT_POSTGRES_PORT);
                let pg_cfg = PgConfig::new(
                    conn.host.clone(),
                    port,
                    conn.username
                        .clone()
                        .unwrap_or_else(|| "postgres".to_string()),
                    conn.password.clone(),
                )
                .with_command_timeout_secs(10)
                .with_tls(conn.encrypt_connection, conn.ca_cert_path.clone());
                let ver = check_pg_tool_version(&pg_cfg, "psql")
                    .await
                    .unwrap_or_else(|_| format!("PostgreSQL {}:{port}", conn.host));
                let dbs = discover_postgres_databases(&pg_cfg)
                    .await
                    .map_err(|e| e.to_string())?;
                let items = dbs
                    .into_iter()
                    .map(|d| DiscoveredDbItem {
                        already_configured: is_backed_up(&d.name),
                        is_system: d.name == "postgres",
                        name: d.name,
                        engine: "postgresql".to_string(),
                        recovery_model: "DUMP/WAL".to_string(),
                        state: if d.accepts_connections {
                            "ONLINE"
                        } else {
                            "NO CONNECTIONS"
                        }
                        .to_string(),
                        size_mib: d.size_bytes / (1024 * 1024),
                    })
                    .collect();
                Ok((ver, items))
            }
            .await
        }
    };

    match result {
        Ok((banner, databases)) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.discover",
                    format!(
                        "Discovered {} {:?} database(s) on {}",
                        databases.len(),
                        conn.engine,
                        conn.host
                    ),
                ));
            }
            Json(DbDiscoverResponse {
                ok: true,
                server_banner: banner,
                databases,
                error: None,
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
        Err(raw_err) => {
            let safe_err = redact_secret(&raw_err, conn.password.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "databases.discover",
                    "E_DB_DISCOVER",
                    safe_err.clone(),
                ));
            }
            Json(DbDiscoverResponse {
                ok: false,
                server_banner: String::new(),
                databases: Vec::new(),
                error: Some(safe_err),
                operation_id: op_id.to_string(),
            })
            .into_response()
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct LocalServersQuery {
    pub(super) refresh: Option<String>,
}

pub(super) const LOCAL_DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(15);

/// Non-destructive loopback-only (`127.0.0.1`) auto-discovery of local database servers
/// (SQL Server, PostgreSQL, and informational detection for MySQL/MariaDB, Oracle, MongoDB).
pub(super) async fn local_db_servers_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LocalServersQuery>,
) -> Json<LocalDiscoveryReport> {
    if let Some(ref sim) = state.simulated_local_servers {
        return Json(LocalDiscoveryReport {
            scanned_at_utc: Utc::now(),
            host_os: format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
            servers: sim.clone(),
        });
    }
    let force_refresh = q
        .refresh
        .as_deref()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    const LOCAL_DISCOVERY_MIN_REFRESH: Duration = Duration::from_secs(2);
    if let Ok(guard) = state.local_discovery_cache.lock()
        && let Some((captured_at, cached)) = guard.as_ref()
        && captured_at.elapsed()
            < if force_refresh {
                LOCAL_DISCOVERY_MIN_REFRESH
            } else {
                LOCAL_DISCOVERY_CACHE_TTL
            }
    {
        return Json(cached.clone());
    }
    let report = discover_local_db_servers().await;
    if let Ok(mut guard) = state.local_discovery_cache.lock() {
        *guard = Some((Instant::now(), report.clone()));
    }
    Json(report)
}

pub(super) const fn default_req_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub(super) struct QuickSaveConnectionRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) name: Option<String>,
    pub(super) engine: String,
    pub(super) host: String,
    pub(super) port: Option<String>,
    pub(super) instance_name: Option<String>,
    pub(super) username: Option<String>,
    pub(super) password_env: Option<String>,
    pub(super) password_once: Option<String>,
    #[serde(default)]
    pub(super) windows_auth: bool,
    #[serde(default = "default_req_true")]
    pub(super) encrypt_connection: bool,
    #[serde(default)]
    pub(super) trust_server_certificate: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct QuickSaveConnectionResponse {
    pub(super) ok: bool,
    pub(super) operation_id: String,
    pub(super) connection_id: String,
    pub(super) connection_name: String,
    pub(super) engine: String,
    pub(super) endpoint: String,
    pub(super) summary: String,
}

/// Saves or updates a DBMS target connection atomically from inline recovery/setup wizards
/// (optionally storing its password encrypted in the local Secret Vault without logging secrets).
pub(super) async fn quick_save_connection_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<QuickSaveConnectionRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, _) = resolve_ui_prefs(&current, &headers, None);
    let engine = match req.engine.trim().to_ascii_lowercase().as_str() {
        "postgresql" | "postgres" => DatabaseEngine::PostgreSql,
        "mssql" | "sqlserver" | "ms_sql" => DatabaseEngine::MsSql,
        other => {
            return Json(QuickSaveConnectionResponse {
                ok: false,
                operation_id: op_id.to_string(),
                connection_id: String::new(),
                connection_name: String::new(),
                engine: String::new(),
                endpoint: String::new(),
                summary: say!(ui_locale, "Der Datenbanktyp '{other}' wird nicht unterstützt (möglich: mssql, postgresql)", "Unsupported database engine '{other}' (supported: mssql, postgresql)"
                ),
            })
            .into_response();
        }
    };
    let host = req.host.trim().to_string();
    if host.is_empty() {
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: say!(
                ui_locale,
                "Bitte den Server (Host) angeben.",
                "Host must not be empty."
            ),
        })
        .into_response();
    }
    let port = match req.port.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return Json(QuickSaveConnectionResponse {
                    ok: false,
                    operation_id: op_id.to_string(),
                    connection_id: String::new(),
                    connection_name: String::new(),
                    engine: String::new(),
                    endpoint: String::new(),
                    summary: say!(
                        ui_locale,
                        "Der Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535.",
                        "Invalid port '{raw}' (expected 1..=65535)."
                    ),
                })
                .into_response();
            }
        },
    };
    let instance_name = if engine == DatabaseEngine::MsSql {
        req.instance_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    } else {
        None
    };
    let windows_auth = engine == DatabaseEngine::MsSql && req.windows_auth;
    let username = req
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let endpoint = match (&instance_name, port) {
        (Some(inst), Some(p)) => format!(r"{host}\{inst}:{p}"),
        (Some(inst), None) => format!(r"{host}\{inst}"),
        (None, Some(p)) => format!("{host}:{p}"),
        (None, None) => host.clone(),
    };
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("Recovery {:?} ({endpoint})", engine));
    let id = slugify_id(&name);
    let prev = current
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&id));
    if let Some(existing) = prev {
        let same_host = existing.host.eq_ignore_ascii_case(&host);
        let same_port = existing.port == port;
        let same_instance = existing
            .instance_name
            .as_deref()
            .unwrap_or("")
            .eq_ignore_ascii_case(instance_name.as_deref().unwrap_or(""));
        if existing.engine != engine || !same_host || !same_port || !same_instance {
            return Json(QuickSaveConnectionResponse {
                ok: false,
                operation_id: op_id.to_string(),
                connection_id: String::new(),
                connection_name: String::new(),
                engine: String::new(),
                endpoint: String::new(),
                summary: say!(ui_locale, "Der Name '{id}' gehört schon zu einem anderen Server. Bitte einen anderen Namen wählen.", "A saved connection with ID '{id}' already exists for a different endpoint (engine/host/port/instance). Choose a distinct name."
                ),
            })
            .into_response();
        }
    }
    let mut password_env = req
        .password_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| prev.and_then(|p| p.password_env.clone()));
    let raw_pw = req
        .password_once
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);
    if !windows_auth && raw_pw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&id));
    }
    if let Some(ref key) = password_env
        && let Err(e) = validate_db_password_env_name(key)
    {
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: say!(
                ui_locale,
                "Der Name des Passworts ist ungültig: {e}",
                "Rejected secret key name: {e}"
            ),
        })
        .into_response();
    }

    let conn = DbmsConnectionConfig {
        id: id.clone(),
        name: name.clone(),
        engine,
        host,
        port,
        instance_name,
        windows_auth,
        username,
        password_env: password_env.clone(),
        encrypt_connection: req.encrypt_connection,
        trust_server_certificate: engine == DatabaseEngine::MsSql && req.trust_server_certificate,
        ca_cert_path: prev.and_then(|p| p.ca_cert_path.clone()),
        sql_server_staging_dir: prev.and_then(|p| p.sql_server_staging_dir.clone()),
        enabled: prev.is_none_or(|p| p.enabled),
    };

    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(&id));
    candidate.connections.push(conn);

    if let Err(err) = candidate.validate() {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "connections.quick_save",
            "E_DB_CONFIG",
            err.to_string(),
        ));
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: say!(
                ui_locale,
                "Verbindung nicht gespeichert: {err}",
                "Rejected DBMS connection: {err}"
            ),
        })
        .into_response();
    }

    // Validate & persist the Vault secret BEFORE saving config so failed secret writes never
    // leave a broken connection persisted (#73).
    let mut vault_note = String::new();
    if !windows_auth && let (Some(key), Some(pw)) = (password_env, raw_pw) {
        if let Err(err) = validate_secret_key(&key) {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "connections.quick_save",
                "E_SECRET_KEY",
                err.to_string(),
            ));
            return Json(QuickSaveConnectionResponse {
                ok: false,
                operation_id: op_id.to_string(),
                connection_id: String::new(),
                connection_name: String::new(),
                engine: String::new(),
                endpoint: String::new(),
                summary: say!(
                    ui_locale,
                    "Der Name des Passworts ist ungültig: {err}",
                    "Rejected secret key name: {err}"
                ),
            })
            .into_response();
        }
        let dd = candidate.data_dir.clone();
        match tokio::task::spawn_blocking(move || save_secret(&dd, &key, &pw)).await {
            Ok(Ok(saved_key)) => {
                vault_note = format!(" (password encrypted in Vault under {saved_key})");
            }
            Ok(Err(err)) => {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "connections.quick_save",
                    "E_VAULT_SAVE",
                    err.to_string(),
                ));
                return Json(QuickSaveConnectionResponse {
                    ok: false,
                    operation_id: op_id.to_string(),
                    connection_id: String::new(),
                    connection_name: String::new(),
                    engine: String::new(),
                    endpoint: String::new(),
                    summary: say!(ui_locale, "Das Passwort ließ sich nicht im Tresor ablegen, es wurde nichts geändert: {err}", "Storing password in Vault failed (config unchanged): {err}"),
                })
                .into_response();
            }
            Err(join_err) => {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "connections.quick_save",
                    "E_VAULT_SAVE",
                    join_err.to_string(),
                ));
                return Json(QuickSaveConnectionResponse {
                    ok: false,
                    operation_id: op_id.to_string(),
                    connection_id: String::new(),
                    connection_name: String::new(),
                    engine: String::new(),
                    endpoint: String::new(),
                    summary: say!(ui_locale, "Der Tresor konnte nicht bearbeitet werden, es wurde nichts geändert: {join_err}", "Vault worker failed (config unchanged): {join_err}"),
                })
                .into_response();
            }
        }
    }

    if let Err(err) = save_config_async(candidate.clone(), state.config_path.clone()).await {
        return Json(QuickSaveConnectionResponse {
            ok: false,
            operation_id: op_id.to_string(),
            connection_id: String::new(),
            connection_name: String::new(),
            engine: String::new(),
            endpoint: String::new(),
            summary: say!(
                ui_locale,
                "Verbindung nicht gespeichert: {err}",
                "Failed to save DBMS connection: {err}"
            ),
        })
        .into_response();
    }

    state.replace_config(candidate.clone());
    {
        let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
        let _ = cat.record_audit_event(&AuditEvent::success(
            op_id,
            "connections.quick_save",
            format!("Saved DBMS connection '{id}' ({engine:?} @ {endpoint})"),
        ));
    }

    Json(QuickSaveConnectionResponse {
        ok: true,
        operation_id: op_id.to_string(),
        connection_id: id,
        connection_name: name.clone(),
        engine: format!("{engine:?}"),
        endpoint,
        summary: say!(
            ui_locale,
            "Verbindung '{name}' gespeichert{vault_note}.",
            "Saved target connection '{name}'{vault_note}."
        ),
    })
    .into_response()
}

pub(super) async fn remove_database_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<RemoveDatabaseForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let _cfg_guard = state.config_write_lock.lock().await;
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    let name = form.name.trim().to_string();
    let before = candidate.databases.len();
    candidate.databases.retain(|d| match d.engine {
        DatabaseEngine::MsSql => !d.name.eq_ignore_ascii_case(&name),
        // PostgreSQL names are case-sensitive: `App` and `app` are different databases.
        DatabaseEngine::PostgreSql | DatabaseEngine::Files => d.name != name,
    });
    let removed = before.saturating_sub(candidate.databases.len());

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "databases.remove",
                    format!("Removed {removed} database target(s) matching '{name}'"),
                ));
            }
            render_settings_page(
                &candidate,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Datenbank '{name}' entfernt (op={op_id}).",
                    "Removed database target '{name}' (op={op_id})."
                ),
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Nicht gespeichert: {err} (op={op_id})",
                "Failed to update config: {err} (op={op_id})"
            ),
            true,
        )
        .into_response(),
    }
}

pub(super) async fn backup_now_action_handler(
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
    let action = match cfg.mode {
        OperatingMode::Test => ScheduledAction::FullCopyOnly,
        OperatingMode::Production => ScheduledAction::FullRegular,
    };
    let enabled_dbs = cfg.databases.iter().any(|d| d.enabled);
    let enabled_jobs: Vec<String> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled)
        .map(|j| j.id.clone())
        .collect();
    // Dispatch enabled [[jobs]] AND/OR legacy [[databases]] via JobCoordinator so Section 6 works
    // for modern multi-server jobs and closing the browser tab never aborts an active run (#61, #126).
    let mut op_ids = Vec::new();
    for job_id in &enabled_jobs {
        op_ids.push(
            state
                .coordinator
                .spawn_named_job(Arc::clone(&state), job_id.clone(), action)
                .to_string(),
        );
    }
    if cfg.runs_file_jobs() {
        for job in cfg.file_jobs.iter().filter(|j| j.enabled) {
            op_ids.push(crate::file_backup::spawn_file_backup(&state, &job.id).to_string());
        }
    }
    if enabled_dbs || op_ids.is_empty() {
        op_ids.push(
            state
                .coordinator
                .spawn_action(Arc::clone(&state), action)
                .to_string(),
        );
    }
    let has_targets = enabled_dbs || !enabled_jobs.is_empty() || cfg.runs_file_jobs();
    let first_op = op_ids.first().cloned().unwrap_or_default();
    let msg = if has_targets {
        if op_ids.len() == 1 {
            say!(
                ui_locale,
                "Die Sicherung läuft im Hintergrund. Den Fortschritt siehst du unter Backup-Jobs (op={first_op}).",
                "Backup started in background (op={first_op}). Track live progress at /jobs/{first_op}."
            )
        } else {
            let (count, ops) = (op_ids.len(), op_ids.join(", "));
            say!(
                ui_locale,
                "{count} Sicherungen laufen im Hintergrund. Den Fortschritt siehst du unter Backup-Jobs (ops={ops}).",
                "{count} backups started in background (ops={ops}). Track live progress at /jobs/{first_op}."
            )
        }
    } else {
        say!(
            ui_locale,
            "Es gibt nichts zu sichern: Keine Datenbank und kein Backup-Job ist aktiv. Richte zuerst einen Backup-Job ein (op={first_op}).",
            "Backup dispatched in background (op={first_op}, status: /jobs/{first_op}) — Warning: No enabled databases or backup jobs configured."
        )
    };
    let flash_id = state.push_flash(msg, !has_targets);
    build_prg_redirect("/settings", ui_locale, ui_theme, &flash_id, None)
}

pub(super) async fn cutover_action_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<CutoverForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let is_flag = |opt: &Option<String>| {
        opt.as_deref()
            .is_some_and(|v| v == "true" || v == "on" || v == "1")
    };

    // Optional safe return to TEST mode (for maintenance or re-testing).
    if is_flag(&form.switch_to_test) {
        let _cfg_guard = state.config_write_lock.lock().await;
        let mut fresh = state.config_snapshot();
        fresh.mode = OperatingMode::Test;
        return match save_config_async(fresh.clone(), state.config_path.clone()).await {
            Ok(()) => {
                state.replace_config(fresh.clone());
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "cutover.returned_to_test",
                        "Switched operating mode back to TEST (COPY_ONLY FULL only)",
                    ));
                }
                let msg = match ui_locale {
                    Locale::De => format!(
                        "Betriebsmodus auf TEST zurückgestellt (nur noch COPY_ONLY FULL, op={op_id})."
                    ),
                    Locale::En => format!(
                        "Operating mode switched back to TEST (COPY_ONLY FULL only, op={op_id})."
                    ),
                };
                render_settings_page(&fresh, &state, ui_locale, ui_theme, msg, false)
                    .into_response()
            }
            Err(err) => render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Der Betriebsmodus wurde nicht gewechselt: {err} (op={op_id})",
                    "Failed to switch mode: {err} (op={op_id})"
                ),
                true,
            )
            .into_response(),
        };
    }

    if current.server.role == ServerRole::Hotspare {
        let msg = say!(
            ui_locale,
            "Hier gibt es nichts umzuschalten: Dieser Server ist ein Ersatzserver und macht selbst keine Backups. Er spielt die Sicherungen des Hauptservers unabhängig vom Testbetrieb ein. Soll er nach einer Übernahme selbst sichern, erlaube das zuerst unter Ersatzserver > Notfall (op={op_id}).",
            "Nothing to switch here: this server is a standby server and makes no backups itself. It applies the backups of the main server in test mode too. If it should make backups after a takeover, allow that first under Standby Server > Emergency (op={op_id})."
        );
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let enabled_dbs: Vec<_> = current.databases.iter().filter(|d| d.enabled).collect();
    let enabled_jobs: Vec<_> = current.jobs.iter().filter(|j| j.enabled).collect();

    // Option B: Direct activation on a new server without any competing backup tool (still enforces
    // recovery_key_confirmed when encrypt_archives = true, valid config, and >=1 enabled DB or Job).
    if is_flag(&form.direct_fresh_server) {
        if !is_flag(&form.fresh_server_confirmed) {
            let msg = match ui_locale {
                Locale::De => format!(
                    "Umstellung blockiert: Bitte bestätige, dass kein konkurrierendes Backup-Tool (z. B. SqlBak) aktiv ist (op={op_id})."
                ),
                Locale::En => format!(
                    "Activation blocked: please confirm that no competing backup tool (e.g., SqlBak) is running on this server (op={op_id})."
                ),
            };
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
        if enabled_dbs.is_empty() && enabled_jobs.is_empty() {
            let msg = match ui_locale {
                Locale::De => format!(
                    "Umstellung blockiert: Mindestens eine aktivierte Datenbank oder ein Backup-Job ist erforderlich (op={op_id})."
                ),
                Locale::En => format!(
                    "Activation blocked: at least one enabled database target or backup job is required (op={op_id})."
                ),
            };
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
        let _cfg_guard = state.config_write_lock.lock().await;
        let mut fresh = state.config_snapshot();
        fresh.mode = OperatingMode::Production;
        if let Err(err) = fresh.validate() {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "cutover.blocked",
                    "E_CUTOVER_CONFIG",
                    err.to_string(),
                ));
            }
            return render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Umstellung nicht möglich: {err} (op={op_id})",
                    "Activation blocked: {err} (op={op_id})"
                ),
                true,
            )
            .into_response();
        }
        if !is_flag(&form.confirm_worm_locked_space) {
            let proj = {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                compute_worm_projection_sync(&fresh, Some(OperatingMode::Production), Some(&cat))
            };
            if proj.estimate.exceeds_warn_threshold {
                let msg = format_worm_confirm_required_error(&proj, ui_locale, op_id);
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        op_id,
                        "cutover.blocked",
                        "E_CUTOVER_WORM_SPACE",
                        msg.clone(),
                    ));
                }
                return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                    .into_response();
            }
        }
        return match save_config_async(fresh.clone(), state.config_path.clone()).await {
            Ok(()) => {
                state.replace_config(fresh.clone());
                {
                    let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "cutover.direct_activated",
                        "Production mode activated directly for fresh server (no competing backup tool confirmed)",
                    ));
                }
                let msg = match ui_locale {
                    Locale::De => format!(
                        "Produktionsbetrieb aktiviert! Geplante FULL-, DIFF- und LOG-Sicherungen laufen nun automatisch (op={op_id})."
                    ),
                    Locale::En => format!(
                        "Production mode activated! Scheduled FULL, DIFF, and LOG backups are now active (op={op_id})."
                    ),
                };
                render_settings_page(&fresh, &state, ui_locale, ui_theme, msg, false)
                    .into_response()
            }
            Err(err) => render_settings_page(
                &current,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Umstellung nicht möglich: {err} (op={op_id})",
                    "Cutover blocked: {err} (op={op_id})"
                ),
                true,
            )
            .into_response(),
        };
    }

    let minutes_since_foreign = match form
        .minutes_since_foreign
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<i64>() {
            Ok(v) => Some(v),
            Err(_) => {
                return render_settings_page(
                    &current,
                    &state,
                    ui_locale,
                    ui_theme,
                    say!(ui_locale, "Umstellung nicht möglich: Die Minutenangabe '{raw}' ist ungültig (op={op_id})", "Cutover blocked: invalid minutes_since_foreign '{raw}' (op={op_id})"),
                    true,
                )
                .into_response();
            }
        },
        None => None,
    };
    let pre = CutoverPreconditions {
        nas_restore_verified: is_flag(&form.nas_restore_verified),
        foreign_tool_disabled_confirmed: is_flag(&form.foreign_tool_disabled),
        minutes_since_last_foreign_backup: minutes_since_foreign,
    };

    let mut sm = CutoverStateMachine::default();
    if let Err(err) = sm.begin(pre) {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER",
                err.to_string(),
            ));
        }
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            format!("{err} (op={op_id})"),
            true,
        )
        .into_response();
    }

    if enabled_dbs.is_empty() && enabled_jobs.is_empty() {
        let msg = say!(
            ui_locale,
            "Umstellung nicht möglich: Zuerst muss mindestens eine Datenbank aktiv sein (op={op_id}).",
            "Cutover blocked: at least one enabled database target is required before activating Production mode (op={op_id})."
        );
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER_NO_DBS",
                msg.clone(),
            ));
        }
        return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
            .into_response();
    }

    let mut candidate = current.clone();
    candidate.mode = OperatingMode::Production;
    if let Err(err) = candidate.validate() {
        {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "cutover.blocked",
                "E_CUTOVER_CONFIG",
                err.to_string(),
            ));
        }
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Umstellung nicht möglich: {err} (op={op_id})",
                "Cutover blocked: {err} (op={op_id})"
            ),
            true,
        )
        .into_response();
    }
    if !is_flag(&form.confirm_worm_locked_space) {
        let proj = {
            let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
            compute_worm_projection_sync(&candidate, Some(OperatingMode::Production), Some(&cat))
        };
        if proj.estimate.exceeds_warn_threshold {
            let msg = format_worm_confirm_required_error(&proj, ui_locale, op_id);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "cutover.blocked",
                    "E_CUTOVER_WORM_SPACE",
                    msg.clone(),
                ));
            }
            return render_settings_page(&current, &state, ui_locale, ui_theme, msg, true)
                .into_response();
        }
    }

    // Dispatch Guided 3-Step Cutover (Option B) onto the daemon-owned JobCoordinator so:
    // - Closing the browser tab never aborts a multi-GB FULL/LOG cutover,
    // - `running_count` and the exclusive lanes protect against shutdown & concurrent updates,
    // - Named `[[jobs]]` run with `allow_cutover_override = true` in Test mode (#126).
    let cutover_op_id = state.coordinator.spawn_serialized_task(
        Arc::clone(&state),
        ScheduledAction::FullRegular,
        "cutover:option_b".to_string(),
        move |bg_state, bg_op_id| async move {
            let snap = bg_state.config_snapshot();
            let bg_enabled_dbs: Vec<_> = snap.databases.iter().filter(|d| d.enabled).collect();
            let bg_enabled_jobs: Vec<_> = snap.jobs.iter().filter(|j| j.enabled).collect();
            let mut full_succeeded = Vec::new();
            let mut full_failed = Vec::new();
            let progress = bg_state.coordinator.uncancellable_progress(bg_op_id);
            let opts = JobExecutionOptions {
                operation_id: Some(bg_op_id),
                progress: Some(progress.clone()),
                ..JobExecutionOptions::default()
            };

            if !bg_enabled_dbs.is_empty() {
                let s = execute_scheduled_action_with_job_options(
                    &snap,
                    &bg_state.catalog,
                    ScheduledAction::FullRegular,
                    true,
                    &opts,
                )
                .await;
                full_succeeded.extend(s.succeeded_dbs);
                full_failed.extend(s.failed_dbs);
            }
            for job in &bg_enabled_jobs {
                let s = execute_named_backup_job_with_progress(
                    &snap,
                    &bg_state.catalog,
                    &job.id,
                    ScheduledAction::FullRegular,
                    bg_op_id,
                    true,
                    Some(progress.clone()),
                )
                .await;
                full_succeeded.extend(s.succeeded_dbs);
                full_failed.extend(s.failed_dbs);
            }
            let full_ok = full_failed.is_empty() && !full_succeeded.is_empty();
            if let Err(err) = sm.on_regular_full_result(full_ok) {
                let detail = full_failed
                    .iter()
                    .map(|(db, e)| format!("{db}: {e}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = format!("{err} ({detail}, op={bg_op_id})");
                if let Ok(cat) = bg_state.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        bg_op_id,
                        "cutover.rollback",
                        "E_CUTOVER_FULL_FAILED",
                        msg,
                    ));
                }
                return ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::FullRegular,
                    succeeded_dbs: full_succeeded,
                    failed_dbs: if full_failed.is_empty() {
                        vec![("cutover".to_string(), err.to_string())]
                    } else {
                        full_failed
                    },
                    preflight_warnings: Vec::new(),
                    alert_decision: "cutover_full_rollback".to_string(),
                    dead_man_pinged: false,
                };
            }

            let has_legacy_mssql = bg_enabled_dbs
                .iter()
                .any(|d| {
                    d.engine == DatabaseEngine::MsSql
                        && !db2worm_core::is_system_database(d.engine, &d.name)
                });
            let mssql_jobs: Vec<_> = bg_enabled_jobs
                .iter()
                .filter(|j| {
                    j.schedule.log_enabled
                        && j.takes_diff_and_log(&snap)
                        && snap
                            .connections
                            .iter()
                            .find(|c| c.id.eq_ignore_ascii_case(&j.connection_id))
                            .is_some_and(|c| c.engine == DatabaseEngine::MsSql)
                })
                .collect();
            let mut log_failed = Vec::new();
            let log_ok = if has_legacy_mssql || !mssql_jobs.is_empty() {
                let mut log_succeeded = Vec::new();
                if has_legacy_mssql {
                    let s = execute_scheduled_action_with_job_options(
                        &snap,
                        &bg_state.catalog,
                        ScheduledAction::Log,
                        true,
                        &opts,
                    )
                    .await;
                    log_succeeded.extend(s.succeeded_dbs);
                    log_failed.extend(s.failed_dbs);
                }
                for job in &mssql_jobs {
                    let s = execute_named_backup_job_with_progress(
                        &snap,
                        &bg_state.catalog,
                        &job.id,
                        ScheduledAction::Log,
                        bg_op_id,
                        true,
                        Some(progress.clone()),
                    )
                    .await;
                    log_succeeded.extend(s.succeeded_dbs);
                    log_failed.extend(s.failed_dbs);
                }
                log_failed.is_empty() && !log_succeeded.is_empty()
            } else {
                true
            };
            if let Err(err) = sm.on_first_log_result(log_ok) {
                let detail = log_failed
                    .iter()
                    .map(|(db, e)| format!("{db}: {e}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = format!("{err} ({detail}, op={bg_op_id})");
                if let Ok(cat) = bg_state.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::failure(
                        bg_op_id,
                        "cutover.rollback",
                        "E_CUTOVER_LOG_FAILED",
                        msg,
                    ));
                }
                return ActionRunSummary {
                    operation_id: bg_op_id,
                    action: ScheduledAction::Log,
                    succeeded_dbs: full_succeeded,
                    failed_dbs: if log_failed.is_empty() {
                        vec![("cutover".to_string(), err.to_string())]
                    } else {
                        log_failed
                    },
                    preflight_warnings: Vec::new(),
                    alert_decision: "cutover_log_rollback".to_string(),
                    dead_man_pinged: false,
                };
            }

            let _cfg_guard = bg_state.config_write_lock.lock().await;
            let mut fresh_candidate = bg_state.config_snapshot();
            fresh_candidate.mode = sm.operating_mode();
            match save_config_async(fresh_candidate.clone(), bg_state.config_path.clone()).await {
                Ok(()) => {
                    bg_state.replace_config(fresh_candidate);
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::success(
                            bg_op_id,
                            "cutover.activated",
                            "Production mode activated after verified regular FULL and first LOG cutover",
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::FullRegular,
                        succeeded_dbs: full_succeeded,
                        failed_dbs: Vec::new(),
                        preflight_warnings: Vec::new(),
                        alert_decision: "cutover_activated".to_string(),
                        dead_man_pinged: false,
                    }
                }
                Err(err) => {
                    if let Ok(cat) = bg_state.catalog.lock() {
                        let _ = cat.record_audit_event(&AuditEvent::failure(
                            bg_op_id,
                            "cutover.blocked",
                            "E_CUTOVER_CONFIG",
                            err.to_string(),
                        ));
                    }
                    ActionRunSummary {
                        operation_id: bg_op_id,
                        action: ScheduledAction::FullRegular,
                        succeeded_dbs: full_succeeded,
                        failed_dbs: vec![("config".to_string(), err.to_string())],
                        preflight_warnings: Vec::new(),
                        alert_decision: "cutover_config_failed".to_string(),
                        dead_man_pinged: false,
                    }
                }
            }
        },
    );

    let msg = match ui_locale {
        Locale::De => format!(
            "Geführte 3-Schritt-Umstellung (reguläres FULL + erstes LOG) im Hintergrund gestartet (op={cutover_op_id}). Status unter /jobs/{cutover_op_id} oder Verlauf."
        ),
        Locale::En => format!(
            "Guided 3-step cutover (regular FULL + first LOG) started in background (op={cutover_op_id}). Track live progress at /jobs/{cutover_op_id} or History."
        ),
    };
    let flash_id = state.push_flash(msg, false);
    build_prg_redirect("/settings", ui_locale, ui_theme, &flash_id, None)
}

/// Records the time and server load of a check or test that ran for one request.
fn start_check(op_id: OperationId, kind: RunKind, phase: &str) -> crate::CommandRun {
    let run = crate::CommandRun::start(op_id, ScheduledAction::RestoreTest, kind, None);
    run.progress().set_phase(phase, None);
    run
}

/// Finishes a request even if the browser leaves the page, so that no test file and no open
/// connection stays behind.
async fn run_to_end(work: impl Future<Output = Response> + Send + 'static) -> Response {
    tokio::spawn(work).await.unwrap_or_else(|err| {
        tracing::error!(error = %err, "A request ended unexpectedly");
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    })
}

pub(super) async fn worm_probe_action_handler(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    params: Query<UiParams>,
    body: String,
) -> Response {
    run_to_end(worm_probe_action(state, headers, params, body)).await
}

async fn worm_probe_action(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_mutating_request(&state, &headers, form_csrf.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    // Accept optional one-time in-memory SMB password from Quick-Test form; fallback to env or encrypted Secret Vault.
    let smb_pw = extract_urlencoded_field(&body, "smb_password_once")
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD"));

    let run = start_check(op_id, RunKind::Check, PHASE_WORM_PROBE);
    let result: Result<(WormProtectionLevel, Option<u64>, Vec<String>), String> = async {
        let preflight = check_network_gate(&cfg).await.map_err(|e| e.to_string())?;
        let backend = open_configured_storage_interactive(&cfg, smb_pw.as_ref(), None)
            .await
            .map_err(|e| e.to_string())?;
        let probe_res = run_worm_probe(
            backend.as_ref(),
            &cfg.storage.subdir,
            Duration::from_secs(0),
        )
        .await
        .map_err(|e| e.to_string());
        let _ = backend.close().await;
        let probe = probe_res?;
        let clamped = cfg.storage.vendor_profile.clamp_level(probe.detected_level);
        // If the vendor profile has a delayed auto-lock grace period (e.g. Synology 600s) and immediate
        // probe has not locked yet, schedule an asynchronous follow-up probe honoring the grace period (#29).
        let grace_secs = cfg
            .storage
            .vendor_profile
            .assess(cfg.locale)
            .recommended_autolock_secs
            .unwrap_or(0);
        // Persist observed WORM level for this target so subsequent backups reflect real probe state (#29).
        let may_lock_later = grace_secs > 0 && clamped == WormProtectionLevel::Standard;
        if may_lock_later {
            let recheck_at_utc = cfg.storage.local_path.is_none().then(|| {
                Utc::now() + chrono::Duration::seconds(i64::try_from(grace_secs).unwrap_or(0))
            });
            save_early_worm_probe(&cfg.data_dir, &cfg.storage.target_id, recheck_at_utc);
        } else {
            save_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id, clamped);
        }
        let probe_key = format!(
            "{}::{}",
            cfg.storage.target_id.trim().to_ascii_lowercase(),
            cfg.storage.subdir.trim().to_ascii_lowercase()
        );
        let pending_grace = if may_lock_later && cfg.storage.local_path.is_none() {
            let inserted = state
                .active_worm_probes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(probe_key.clone());
            if inserted {
                let bg_cfg = cfg.clone();
                let bg_state = Arc::clone(&state);
                let bg_pw = smb_pw.clone();
                let probes_arc = Arc::clone(&state.active_worm_probes);
                tokio::spawn(async move {
                    struct ProbeKeyGuard(Arc<Mutex<HashSet<String>>>, String);
                    impl Drop for ProbeKeyGuard {
                        fn drop(&mut self) {
                            self.0
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&self.1);
                        }
                    }
                    let _probe_guard = ProbeKeyGuard(probes_arc, probe_key);
                    if let Ok(bg_backend) = open_configured_storage(&bg_cfg, bg_pw.as_ref()).await {
                        let delayed_res = run_worm_probe(
                            bg_backend.as_ref(),
                            &bg_cfg.storage.subdir,
                            Duration::from_secs(grace_secs),
                        )
                        .await;
                        let _ = bg_backend.close().await;
                        if let Ok(delayed) = delayed_res {
                            let delayed_level = bg_cfg
                                .storage
                                .vendor_profile
                                .clamp_level(delayed.detected_level);
                            save_observed_worm_level(
                                &bg_cfg.data_dir,
                                &bg_cfg.storage.target_id,
                                delayed_level,
                            );
                            let cat = bg_state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                            let _ = cat.record_audit_event(&AuditEvent::success(
                                OperationId::new(),
                                "storage.worm_probe_delayed",
                                format!(
                                    "Delayed WORM probe ({grace_secs}s grace) observed: {delayed_level:?}"
                                ),
                            ));
                        }
                    }
                });
            }
            Some(grace_secs)
        } else {
            None
        };
        Ok((clamped, pending_grace, preflight.warnings))
    }
    .await;
    run.finish(&state.catalog, result.is_ok());

    match result {
        Ok((level, pending_grace, warnings)) => {
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "storage.worm_probe",
                    format!("Active WORM probe completed: {level:?}"),
                ));
            }
            let result_text = match pending_grace {
                Some(secs) => {
                    let minutes = secs.div_ceil(60);
                    say!(
                        ui_locale,
                        "Löschschutz-Prüfung gestartet: Das NAS sperrt Dateien erst nach etwa {minutes} Minuten. DB2WORM prüft dann von selbst noch einmal und zeigt das Ergebnis in der Übersicht",
                        "Deletion protection check started: the NAS locks files only after about {minutes} minutes. DB2WORM then checks again on its own and shows the result on the overview"
                    )
                }
                None => say!(
                    ui_locale,
                    "Ergebnis der Löschschutz-Prüfung: {}",
                    "WORM Probe Result: {}",
                    level.label(ui_locale)
                ),
            };
            let warn_suffix = if warnings.is_empty() {
                String::new()
            } else {
                format!(" | Warnings: {}", warnings.join("; "))
            };
            render_settings_page(
                &cfg,
                &state,
                ui_locale,
                ui_theme,
                format!("{result_text}{warn_suffix} (op={op_id})."),
                false,
            )
            .into_response()
        }
        Err(err) => {
            let safe_err = redact_secret(&err, smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.worm_probe",
                    "E_WORM_PROBE",
                    safe_err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Die Löschschutz-Prüfung ist fehlgeschlagen: {safe_err} (op={op_id})",
                    "WORM probe failed: {safe_err} (op={op_id})"
                ),
                true,
            )
            .into_response()
        }
    }
}

pub(super) async fn test_upload_action_handler(
    state: State<Arc<AppState>>,
    headers: HeaderMap,
    params: Query<UiParams>,
    form: Form<TestUploadForm>,
) -> Response {
    run_to_end(test_upload_action(state, headers, params, form)).await
}

async fn test_upload_action(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
    Form(form): Form<TestUploadForm>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, form.csrf_token.as_deref()) {
        return err.into_response();
    }
    let cfg = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    // Prefer one-time RAM password from form if provided; otherwise fall back to env or encrypted Secret Vault.
    let smb_pw = form
        .smb_password_once
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .or_else(|| resolve_secret(&cfg.data_dir, "DB2WORM_SMB_PASSWORD"));

    let run = start_check(OperationId::new(), RunKind::Check, PHASE_TEST_UPLOAD);
    match upload_worm_test_file(&cfg, smb_pw.as_ref(), None, form.note.as_deref()).await {
        Ok(report) => {
            run.renamed(report.operation_id)
                .finish(&state.catalog, true);
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    report.operation_id,
                    "storage.test_upload",
                    format!(
                        "Uploaded & SHA-256 verified WORM test file '{}' ({} B in {} ms, {})",
                        report.remote_rel_path,
                        report.size_bytes,
                        report.upload_elapsed_ms,
                        report.throughput_summary
                    ),
                ));
            }
            let warn_suffix = if report.preflight_warnings.is_empty() {
                String::new()
            } else {
                format!(" | Warnings: {}", report.preflight_warnings.join("; "))
            };
            let msg = match ui_locale {
                Locale::En => format!(
                    "WORM test file uploaded & SHA-256 verified: {} ({} B in {} ms, {}, sha256={}..., op={}){warn_suffix}. Verify on your NAS that deletion is blocked once auto-lock expires.",
                    report.remote_rel_path,
                    report.size_bytes,
                    report.upload_elapsed_ms,
                    report.throughput_summary,
                    &report.sha256[..12],
                    report.operation_id
                ),
                Locale::De => format!(
                    "WORM-Testdatei hochgeladen & SHA-256 verifiziert: {} ({} B in {} ms, {}, sha256={}..., op={}){warn_suffix}. Prüfe auf dem NAS, dass Löschen nach Ablauf der Auto-Lock-Frist blockiert ist.",
                    report.remote_rel_path,
                    report.size_bytes,
                    report.upload_elapsed_ms,
                    report.throughput_summary,
                    &report.sha256[..12],
                    report.operation_id
                ),
            };
            render_settings_page(&cfg, &state, ui_locale, ui_theme, msg, false).into_response()
        }
        Err(err) => {
            let op_id = OperationId::new();
            run.renamed(op_id).finish(&state.catalog, false);
            let safe_err = redact_secret(&err.to_string(), smb_pw.as_ref());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "storage.test_upload",
                    "E_TEST_UPLOAD",
                    safe_err.clone(),
                ));
            }
            render_settings_page(
                &cfg,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Die Testdatei konnte nicht hochgeladen werden: {safe_err} (op={op_id})",
                    "WORM test file upload failed: {safe_err} (op={op_id})"
                ),
                true,
            )
            .into_response()
        }
    }
}

pub(super) fn redact_config_for_preview(cfg: &DaemonConfig) -> String {
    redact_config_for_display(cfg)
}

pub(super) fn render_settings_page(
    cfg: &DaemonConfig,
    state: &AppState,
    locale: Locale,
    theme: Theme,
    status_message: String,
    status_is_error: bool,
) -> Html<String> {
    let config_path = state.config_path.as_path();
    let csrf_token = state.csrf_token.as_str();
    let auth_active = state.admin_token.is_some();
    let chrome = UiChrome::build(cfg, locale, theme);
    let clock = cfg.display_clock(locale);
    let config_toml = redact_config_for_preview(cfg);
    let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/db2wormd"));
    let systemd_unit = render_systemd_unit(
        &bin,
        config_path,
        &cfg.data_dir,
        &cfg.external_write_paths(),
    );
    let windows_cmds = render_windows_service_commands(&bin, config_path);

    let (
        heading_settings,
        heading_databases,
        heading_actions,
        heading_test_upload,
        hint_test_upload,
        heading_cutover,
        btn_save,
        btn_add_db,
        btn_remove,
        btn_backup_now,
        btn_restore_test,
        btn_reconstruct,
        btn_worm_probe,
        btn_test_upload,
        btn_cutover,
    ) = match locale {
        Locale::En => (
            "Settings",
            "Configured Database Targets",
            "Maintenance & Manual Actions",
            "Check Deletion Protection",
            "\"Test Storage Connection\" only shows that the storage is reachable. This check stores a small test file and tries to delete and overwrite it. If that fails, your backups are protected. Your backups are not touched.",
            "From Test to Production",
            "Save Settings",
            "Add / Update Database",
            "Remove",
            "Run Backup Now",
            "Run Restore Test",
            "Reconstruct Catalog from NAS",
            "Check Protection Now",
            "Only Upload a Test File",
            "Activate Production Mode",
        ),
        Locale::De => (
            "Einstellungen",
            "Konfigurierte Datenbankziele",
            "Wartung & Manuelle Aktionen",
            "Löschschutz prüfen",
            "Der Verbindungstest zeigt nur, dass der Speicher erreichbar ist. Diese Prüfung legt eine kleine Testdatei ab und versucht, sie zu löschen und zu überschreiben. Klappt das nicht, sind deine Sicherungen geschützt. Vorhandene Sicherungen bleiben unberührt.",
            "Vom Testbetrieb zum Produktivbetrieb",
            "Einstellungen speichern",
            "Datenbank hinzufügen / aktualisieren",
            "Entfernen",
            "Backup jetzt starten",
            "Restore-Test starten",
            "Katalog vom NAS rekonstruieren",
            "Schutz jetzt prüfen",
            "Nur Testdatei hochladen",
            "Produktionsbetrieb aktivieren",
        ),
    };

    // Single-load SecretVault snapshot per settings render (eliminates ~21x redundant AES-GCM disk decrypts, #126).
    let vault_snap = SecretVault::load(&cfg.data_dir).unwrap_or_default();

    let configured_databases: Vec<ConfiguredDbView> = cfg
        .databases
        .iter()
        .map(|d| {
            let endpoint = match (&d.instance_name, d.port) {
                (Some(inst), _) => format!("{}\\{inst}", d.host),
                (None, Some(p)) => format!("{}:{p}", d.host),
                (None, None) => d.host.clone(),
            };
            let secret_ready = if d.windows_auth {
                true
            } else {
                let env_name = d
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                vault_snap.source_for(env_name).is_configured()
            };
            let auth = if d.windows_auth {
                "Windows Integrated (SSPI)".to_string()
            } else {
                format!(
                    "{} (env: {})",
                    d.username.as_deref().unwrap_or("—"),
                    d.password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD")
                )
            };
            ConfiguredDbView {
                name: d.name.clone(),
                engine: format!("{:?}", d.engine),
                endpoint,
                auth,
                secret_ready,
                enabled: d.enabled,
            }
        })
        .collect();

    let active_storage_type = sftp::storage_type_slug(&cfg.storage).to_string();
    let sftp = sftp::SftpView::new(&cfg.storage, &vault_snap);

    let smb_src = vault_snap.source_for("DB2WORM_SMB_PASSWORD");
    let smb_password_env_set = smb_src.is_configured();
    let s3_ak_env = cfg
        .storage
        .s3_access_key_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_S3_ACCESS_KEY");
    let s3_sk_env = cfg
        .storage
        .s3_secret_key_env
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("DB2WORM_S3_SECRET_KEY");
    let s3_ak_src = vault_snap.source_for(s3_ak_env);
    let s3_sk_src = vault_snap.source_for(s3_sk_env);
    let s3_keys_env_set = s3_ak_src.is_configured() && s3_sk_src.is_configured();
    let (seven_zip_src, seven_zip_secret) =
        vault_snap.resolve_with_source("DB2WORM_7Z_PASSWORD", |k| std::env::var(k).ok());
    let seven_zip_password_env_set = seven_zip_src.is_configured();
    let archive_key_fingerprint = seven_zip_secret
        .as_ref()
        .map(compute_key_check_fingerprint)
        .unwrap_or_default();
    let config_snapshots: Vec<ConfigSnapshotView> = list_config_snapshots(&cfg.data_dir)
        .unwrap_or_default()
        .into_iter()
        .map(|s| ConfigSnapshotView {
            id: s.id,
            created_utc: clock.second(s.created_at_utc),
            reason: s.reason,
            size_bytes: s.size_bytes,
            sha256_prefix: s.sha256_prefix,
        })
        .collect();
    let vault_keys = vault_snap.keys();
    let vault_file_display = vault_file_path(&cfg.data_dir).display().to_string();
    let has_enabled_targets =
        cfg.databases.iter().any(|d| d.enabled) || cfg.jobs.iter().any(|j| j.enabled);
    let enabled_enc_jobs: Vec<_> = cfg
        .jobs
        .iter()
        .filter(|j| j.enabled && j.compression.encrypt)
        .collect();
    // Match DaemonConfig::validate() (`config.rs:364-365`) so checklist readiness never disagrees with Cutover.
    let cutover_encryption_enabled = cfg.encrypt_archives || !enabled_enc_jobs.is_empty();
    let cutover_archive_passwords_ready = (!cfg.encrypt_archives || seven_zip_password_env_set)
        && enabled_enc_jobs.iter().all(|j| {
            let key = j.compression.password_env.trim();
            !key.is_empty() && vault_snap.source_for(key).is_configured()
        });
    let storage_secret_ready = match active_storage_type.as_str() {
        "local" => true,
        "s3" => s3_keys_env_set,
        "sftp" => sftp.password_stored || sftp.private_key_stored,
        _ => smb_password_env_set,
    };
    let install_mode_label = match detect_platform_install_mode(config_path) {
        crate::updater::TargetPlatform::WindowsMsi => "Windows MSI Service",
        crate::updater::TargetPlatform::WindowsPortable => "Windows Portable ZIP",
        crate::updater::TargetPlatform::LinuxTarGz => "Linux Service / Binary",
    }
    .to_string();

    let now_utc = Utc::now();
    let next_runs_summary = format_next_runs_summary(cfg, now_utc, locale);

    let cfg_mode = match cfg.mode {
        OperatingMode::Test => "test",
        OperatingMode::Production => "production",
    };

    let smtp_src = vault_snap.source_for("DB2WORM_SMTP_PASSWORD");
    let smtp_password_env_set = smtp_src.is_configured();
    let smtp = cfg.notify.smtp.as_ref();
    let tg_env_name = cfg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.bot_token_env.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(DEFAULT_TELEGRAM_BOT_TOKEN_ENV);
    let tg_src = vault_snap.source_for(tg_env_name);
    let telegram_token_env_set = tg_src.is_configured();
    let cfg_telegram_chat_id = cfg
        .notify
        .telegram
        .as_ref()
        .map(|t| t.chat_id.clone())
        .unwrap_or_default();
    let backup_now_tier_label = match cfg.mode {
        OperatingMode::Test => "COPY_ONLY FULL",
        OperatingMode::Production => "FULL",
    }
    .to_string();
    let cfg_smtp_tls_mode = match smtp.map(|s| s.tls_mode).unwrap_or_default() {
        SmtpTlsMode::Auto => "auto",
        SmtpTlsMode::StartTls => "start_tls",
        SmtpTlsMode::ImplicitTls => "implicit_tls",
        SmtpTlsMode::None => "none",
    }
    .to_string();

    let cat_opt = open_catalog_if_exists(&cfg.data_dir);
    let worm_proj_current = compute_worm_projection_sync(cfg, None, cat_opt.as_ref());
    let worm_proj_prod =
        compute_worm_projection_sync(cfg, Some(OperatingMode::Production), cat_opt.as_ref());
    let worm_lock_summary_current = format_worm_locked_space_summary(&worm_proj_current, locale);
    let worm_lock_warn_current = worm_proj_current.estimate.exceeds_warn_threshold;
    let worm_lock_summary_prod = format_worm_locked_space_summary(&worm_proj_prod, locale);
    let worm_lock_warn_prod = worm_proj_prod.estimate.exceeds_warn_threshold;
    let worm_lock_over_quota_prod = worm_proj_prod.estimate.exceeds_free_quota;

    let (lzlab_selftest_ok, lzlab_selftest_summary) = {
        let cache_path = cfg.data_dir.join(LZLAB_SELFTEST_CACHE_FILE);
        let pin = cfg
            .lzlab
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if cache_path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&cache_path)
            && let Ok(rep) = serde_json::from_str::<db2worm_archiver::LzLabSelfTestReport>(&raw)
            && rep.capabilities.validate_contract().is_ok()
            && !crate::config::is_receipt_of_other_lzlab(&raw, &cfg.lzlab)
            && pin.is_none_or(|p| rep.binary_sha256.eq_ignore_ascii_case(p))
        {
            let short_sha: String = rep.binary_sha256.chars().take(12).collect();
            let simd = rep.capabilities.simd_summary();
            let features = rep.capabilities.features_summary();
            (
                true,
                if locale == Locale::De {
                    format!(
                        "LZLab v{} verifiziert (SHA-256 {}…, Features: {}, SIMD: {}, self-test {} ms)",
                        rep.capabilities.version, short_sha, features, simd, rep.duration_ms
                    )
                } else {
                    format!(
                        "LZLab v{} verified (SHA-256 {}…, features: {}, SIMD: {}, self-test {} ms)",
                        rep.capabilities.version, short_sha, features, simd, rep.duration_ms
                    )
                },
            )
        } else {
            (false, String::new())
        }
    };

    let ts_observed = load_observed_tailscale_link_state_for_config(cfg);
    let tailscale_observed_label = ts_observed
        .as_ref()
        .map(|s| s.link_mode_label.clone())
        .unwrap_or_default();
    let tailscale_observed_relayed = ts_observed.as_ref().is_some_and(|s| s.is_relayed);
    let tailscale_observed_direct = ts_observed.as_ref().is_some_and(|s| s.is_direct);
    let observed_worm = load_observed_worm_level(&cfg.data_dir, &cfg.storage.target_id);
    let worm_probe_unconfirmed = matches!(
        cfg.storage.vendor_profile,
        NasVendorProfile::SynologyWriteOnce | NasVendorProfile::UbiquitiUniFiEnas
    ) && observed_worm == WormProtectionLevel::Standard;

    let unsaved_databases = crate::coverage::unsaved_databases(
        cfg,
        &crate::coverage::KnownDatabases::load(&cfg.data_dir),
        &StandbyStateStore::load(&cfg.data_dir),
    );

    render_template(SettingsTemplate {
        unsaved_databases,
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
        current_path: "/settings".to_string(),
        page_title: if locale == Locale::De {
            "Einstellungen"
        } else {
            "Settings"
        }
        .to_string(),
        heading_settings: heading_settings.to_string(),
        heading_databases: heading_databases.to_string(),
        heading_actions: heading_actions.to_string(),
        heading_test_upload: heading_test_upload.to_string(),
        hint_test_upload: hint_test_upload.to_string(),
        heading_cutover: heading_cutover.to_string(),
        btn_save: btn_save.to_string(),
        btn_add_db: btn_add_db.to_string(),
        btn_remove: btn_remove.to_string(),
        btn_backup_now: btn_backup_now.to_string(),
        btn_restore_test: btn_restore_test.to_string(),
        btn_reconstruct: btn_reconstruct.to_string(),
        btn_worm_probe: btn_worm_probe.to_string(),
        btn_test_upload: btn_test_upload.to_string(),
        btn_cutover: btn_cutover.to_string(),
        configured_databases,
        connections: build_connection_views_with_vault(cfg, &vault_snap),
        status_message,
        status_is_error,
        active_storage_type,
        smb_password_env_set,
        smb_secret_source: smb_src.as_str().to_string(),
        s3_keys_env_set,
        s3_ak_env: s3_ak_env.to_string(),
        s3_sk_env: s3_sk_env.to_string(),
        s3_ak_source: s3_ak_src.as_str().to_string(),
        s3_sk_source: s3_sk_src.as_str().to_string(),
        seven_zip_password_env_set,
        seven_zip_secret_source: seven_zip_src.as_str().to_string(),
        smtp_password_env_set,
        smtp_secret_source: smtp_src.as_str().to_string(),
        telegram_token_env: tg_env_name.to_string(),
        telegram_token_env_set,
        telegram_secret_source: tg_src.as_str().to_string(),
        vault_keys,
        vault_file_display,
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        cfg_update_channel: cfg.updates.channel.as_str().to_string(),
        cfg_update_repo: cfg.updates.repo.clone(),
        install_mode_label,
        cfg_encrypt_archives: cfg.encrypt_archives,
        cutover_encryption_enabled,
        cutover_archive_passwords_ready,
        has_enabled_targets,
        storage_secret_ready,
        next_runs_summary,
        cfg_server_name: cfg.server.server_name.clone(),
        cfg_server_role: cfg.server.role.as_str().to_string(),
        time_zone_options: time_zone_options(cfg),
        backup_now_tier_label,
        cfg_health_check_enabled: cfg.server.health_check_enabled,
        cfg_min_free_disk_gb: cfg.server.min_free_disk_gb,
        cfg_alert_on_server_down: cfg.server.alert_on_server_down,
        cfg_alert_on_db_health_error: cfg.server.alert_on_db_health_error,
        cfg_smtp_host: smtp.map(|s| s.host.clone()).unwrap_or_default(),
        cfg_smtp_port: smtp.map(|s| s.port).unwrap_or(587),
        cfg_smtp_username: smtp.map(|s| s.username.clone()).unwrap_or_default(),
        cfg_smtp_from: smtp.map(|s| s.from.clone()).unwrap_or_default(),
        cfg_smtp_to: smtp.map(|s| s.to.join(", ")).unwrap_or_default(),
        cfg_smtp_tls_mode,
        cfg_mode: cfg_mode.to_string(),
        cfg_quota_gb: cfg.storage.quota_gb,
        cfg_retention_days: cfg.storage.retention_days,
        cfg_worm_lock_days: cfg.storage.worm_lock_days,
        worm_lock_summary_current,
        worm_lock_warn_current,
        worm_lock_summary_prod,
        worm_lock_warn_prod,
        worm_lock_over_quota_prod,
        cfg_full_hour_utc: cfg.schedule.full_hour_utc,
        cfg_full_minute_utc: cfg.schedule.full_minute_utc,
        cfg_diff_start_hour_utc: cfg.schedule.diff_start_hour_utc,
        cfg_diff_end_hour_utc: cfg.schedule.diff_end_hour_utc,
        cfg_diff_interval_hours: cfg.schedule.diff_interval_hours,
        cfg_diff_minute_utc: cfg.schedule.diff_minute_utc,
        cfg_log_interval_minutes: cfg.schedule.log_interval_minutes,
        cfg_log_offset_minute: cfg.schedule.log_offset_minute,
        cfg_restore_test_enabled: cfg.schedule.restore_test_enabled,
        cfg_allow_restore_test_on_source_server: cfg.schedule.allow_restore_test_on_source_server,
        cfg_restore_test_weekday: cfg.schedule.restore_test_weekday,
        cfg_restore_test_hour_utc: cfg.schedule.restore_test_hour_utc,
        cfg_restore_test_minute_utc: cfg.schedule.restore_test_minute_utc,
        cfg_recovery_key_confirmed: cfg.recovery_key_confirmed,
        cfg_lzlab_binary_path: cfg
            .lzlab
            .binary_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        cfg_lzlab_expected_sha256: cfg.lzlab.expected_sha256.clone().unwrap_or_default(),
        cfg_lzlab_max_memory_mib: cfg
            .lzlab
            .max_memory_mib
            .map(|m| m.to_string())
            .unwrap_or_default(),
        cfg_lzlab_audit_threads: cfg
            .lzlab
            .audit_threads
            .map(|t| t.to_string())
            .unwrap_or_default(),
        lzlab_auto_threads: db2worm_archiver::recommended_auto_threads(),
        cfg_lzlab_decode_threads: cfg
            .lzlab
            .decode_threads
            .map(|t| t.to_string())
            .unwrap_or_default(),
        lzlab_selftest_ok,
        lzlab_selftest_summary,
        cfg_network_profile: match cfg.network_profile {
            NetworkProfile::TailscaleStrict => "tailscale_strict",
            NetworkProfile::OfflineLan => "offline_lan",
        }
        .to_string(),
        cfg_tailscale_target_ip: cfg.tailscale_target_ip.clone().unwrap_or_default(),
        cfg_tailscale_require_direct: cfg.tailscale_require_direct,
        tailscale_observed_label,
        tailscale_observed_relayed,
        tailscale_observed_direct,
        worm_probe_unconfirmed,
        sftp,
        cfg_vendor_profile: vendor_profile_slug(cfg.storage.vendor_profile).to_string(),
        cfg_smb_unc: cfg.storage.smb_unc.clone().unwrap_or_default(),
        cfg_smb_username: cfg.storage.smb_username.clone().unwrap_or_default(),
        cfg_smb_transport_encryption: cfg.storage.smb_transport_encryption.as_str().to_string(),
        cfg_smb_adaptive_large_mtu: cfg.storage.smb_adaptive_large_mtu,
        cfg_smb_parallel_streams: cfg.storage.smb_parallel_streams,
        cfg_remote_verify_mode: cfg.storage.remote_verify_mode.as_str().to_string(),
        cfg_upload_outage_tolerance_secs: cfg.storage.upload_outage_tolerance_secs,
        cfg_override_stuck_part_breaker: cfg.storage.override_stuck_part_breaker,
        cfg_local_path: cfg
            .storage
            .local_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        cfg_s3_endpoint: cfg.storage.s3_endpoint.clone().unwrap_or_default(),
        cfg_s3_region: cfg.storage.s3_region.clone().unwrap_or_default(),
        cfg_s3_bucket: cfg.storage.s3_bucket.clone().unwrap_or_default(),
        cfg_s3_object_lock_mode: match cfg.storage.s3_object_lock_mode {
            Some(db2worm_storage::S3ObjectLockMode::Governance) => "governance",
            Some(db2worm_storage::S3ObjectLockMode::Compliance) => "compliance",
            None => "",
        }
        .to_string(),
        cfg_s3_ca_cert_path: cfg
            .storage
            .s3_ca_cert_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default(),
        is_windows: cfg!(windows),
        archive_key_fingerprint,
        config_snapshots,
        cfg_subdir: cfg.storage.subdir.clone(),
        cfg_webhook_urls: cfg.notify.webhook_urls.join("\n"),
        cfg_telegram_chat_id,
        cfg_dead_man_switch_url: cfg.notify.dead_man_switch_url.clone().unwrap_or_default(),
        csrf_token: csrf_token.to_string(),
        auth_active,
        config_toml,
        systemd_unit,
        windows_cmds,
    })
}

pub(super) fn build_connection_views(cfg: &DaemonConfig) -> Vec<DbmsConnectionView> {
    let vault = SecretVault::load(&cfg.data_dir).unwrap_or_default();
    build_connection_views_with_vault(cfg, &vault)
}

pub(super) fn build_connection_views_with_vault(
    cfg: &DaemonConfig,
    vault: &SecretVault,
) -> Vec<DbmsConnectionView> {
    cfg.connections
        .iter()
        .map(|c| {
            let endpoint = match (&c.instance_name, c.port) {
                (Some(inst), _) => format!("{}\\{inst}", c.host),
                (None, Some(p)) => format!("{}:{p}", c.host),
                (None, None) => c.host.clone(),
            };
            let secret_ready = if c.windows_auth {
                true
            } else {
                let env_name = c
                    .password_env
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("DB2WORM_DB_PASSWORD");
                vault.source_for(env_name).is_configured()
            };
            let auth = if c.windows_auth {
                "Windows SSPI".to_string()
            } else {
                format!(
                    "{} (env: {})",
                    c.username.as_deref().unwrap_or("—"),
                    c.password_env.as_deref().unwrap_or("DB2WORM_DB_PASSWORD")
                )
            };
            let engine_slug = match c.engine {
                DatabaseEngine::MsSql => "mssql",
                DatabaseEngine::PostgreSql | DatabaseEngine::Files => "postgresql",
            }
            .to_string();
            DbmsConnectionView {
                id: c.id.clone(),
                name: c.name.clone(),
                engine: format!("{:?}", c.engine),
                engine_slug,
                host: c.host.clone(),
                port_input: c.port.map(|p| p.to_string()).unwrap_or_default(),
                instance_name: c.instance_name.clone().unwrap_or_default(),
                username: c.username.clone().unwrap_or_default(),
                password_env: c.password_env.clone().unwrap_or_default(),
                windows_auth: c.windows_auth,
                endpoint,
                encrypt_connection: c.encrypt_connection,
                trust_server_certificate: c.trust_server_certificate,
                auth,
                secret_ready,
            }
        })
        .collect()
}

pub(super) async fn save_server_and_smtp_handler(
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
    let mut candidate = current.clone();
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
    // The page saves server and email in two forms; without `form_part` the request holds both.
    let form_part = get_s("form_part");
    let saves_server = form_part.as_deref() != Some("smtp");

    if let Some(name) = get_s("server_name") {
        candidate.server.server_name = name;
    }
    if let Some(role_raw) = get_s("server_role") {
        candidate.server.role = ServerRole::parse_or_default(&role_raw);
    }
    if let Some(tz) = get_s("timezone")
        && let Err(problem) = apply_time_zone(&mut candidate, &tz, ui_locale)
    {
        return render_settings_page_async(
            current,
            Arc::clone(&state),
            ui_locale,
            ui_theme,
            format!("{problem} (op={op_id})"),
            true,
        )
        .await
        .into_response();
    }
    if saves_server {
        candidate.server.health_check_enabled = get_b("health_check_enabled");
        candidate.server.alert_on_server_down = get_b("alert_on_server_down");
        candidate.server.alert_on_db_health_error = get_b("alert_on_db_health_error");
    }
    if let Some(raw_min) = get_s("min_free_disk_gb") {
        match raw_min.parse::<u64>() {
            Ok(min_gb) => candidate.server.min_free_disk_gb = min_gb,
            Err(_) => {
                return render_settings_page_async(
                    current,
                    Arc::clone(&state),
                    ui_locale,
                    ui_theme,
                    say!(ui_locale, "Nicht gespeichert: Der freie Speicher '{raw_min}' ist keine ganze Zahl (op={op_id})", "Rejected server/SMTP settings: invalid min_free_disk_gb '{raw_min}' (op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        }
    }

    if let Some(smtp_host) = get_s("smtp_host") {
        let port = match get_s("smtp_port") {
            None => 587,
            Some(raw) => match raw.parse::<u16>() {
                Ok(p) if p > 0 => p,
                _ => {
                    return render_settings_page_async(
                        current,
                        Arc::clone(&state),
                        ui_locale,
                        ui_theme,
                        say!(ui_locale, "Nicht gespeichert: Der SMTP-Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535 (op={op_id})", "Rejected server/SMTP settings: invalid smtp_port '{raw}' (1..=65535, op={op_id})"
                        ),
                        true,
                    )
                    .await
                    .into_response();
                }
            },
        };
        let to: Vec<String> = get_s("smtp_to")
            .map(|raw| {
                raw.split([',', ';', '\n'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let tls_mode = match get_s("smtp_tls_mode").as_deref() {
            Some("start_tls") => SmtpTlsMode::StartTls,
            Some("implicit_tls") => SmtpTlsMode::ImplicitTls,
            Some("none") => SmtpTlsMode::None,
            _ => SmtpTlsMode::Auto,
        };
        candidate.notify.smtp = Some(SmtpConfig {
            host: smtp_host,
            port,
            username: get_s("smtp_username").unwrap_or_default(),
            password: candidate
                .notify
                .smtp
                .as_ref()
                .and_then(|s| s.password.clone()),
            from: get_s("smtp_from").unwrap_or_default(),
            to,
            tls_mode,
        });
    } else if extract_urlencoded_field(&body, "smtp_host").is_some() {
        candidate.notify.smtp = None;
    }

    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "settings.server_smtp",
                    format!(
                        "Updated server '{}' health checks & SMTP settings",
                        candidate.server.server_name
                    ),
                ));
            }
            let msg = match ui_locale {
                Locale::De => format!("Server- & E-Mail-Einstellungen gespeichert (op={op_id})."),
                Locale::En => format!("Server & SMTP settings saved (op={op_id})."),
            };
            render_settings_page(&candidate, &state, ui_locale, ui_theme, msg, false)
                .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Nicht gespeichert: {err} (op={op_id})",
                "Rejected server/SMTP settings: {err} (op={op_id})"
            ),
            true,
        )
        .into_response(),
    }
}

/// Moves schedules that still run on the UTC clock to the server's local time.
pub(super) async fn switch_to_local_time_handler(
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
    let mut candidate = current.clone();
    let switched = switch_schedules_to_local_time(&mut candidate, Utc::now());
    if let Err(job) = &switched {
        let msg = say!(
            ui_locale,
            "Nicht umgestellt: Der Job „{job}“ läuft an festen Tagen. In Ortszeit fielen Vollsicherungen auf den Nachbartag, und die Tage ließen sich nicht genau beibehalten. Wähle bei diesem Job eine andere Startzeit oder andere Tage und stelle dann erneut um (op={op_id}).",
            "Not switched: the job '{job}' runs on fixed days. In local time some full backups would fall on the neighbouring day, and the days could not be kept exactly. Choose another start time or other days for this job, then switch again (op={op_id})."
        );
        return render_settings_page_async(
            current,
            Arc::clone(&state),
            ui_locale,
            ui_theme,
            msg,
            true,
        )
        .await
        .into_response();
    }
    let zone = candidate.schedule_zone_name();
    let (shown, msg, failed) = match save_config_async(candidate.clone(), state.config_path.clone())
        .await
    {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "settings.schedules_local_time",
                    format!("Schedules now follow local time ({zone})"),
                ));
            }
            let earlier_checks = switched.unwrap_or_default().join(", ");
            let note = if earlier_checks.is_empty() {
                String::new()
            } else {
                say!(
                    ui_locale,
                    " Ausnahme: Die Integritätsprüfung von {earlier_checks} beginnt bis zu einer Stunde früher, weil sie nur volle Stunden kennt. Du kannst die Stunde unter „Ersatzserver“ ändern.",
                    " One exception: the integrity check of {earlier_checks} starts up to an hour earlier, because it only knows full hours. You can change the hour under 'Standby server'."
                )
            };
            let msg = match ui_locale {
                Locale::De => format!(
                    "Alle Zeitpläne laufen jetzt in Ortszeit ({zone}). Die nächsten Läufe bleiben gleich, künftige Zeitumstellungen gehen automatisch mit (op={op_id}).{note}"
                ),
                Locale::En => format!(
                    "All schedules now follow local time ({zone}). The next runs stay the same, and future clock changes are followed automatically (op={op_id}).{note}"
                ),
            };
            (candidate, msg, false)
        }
        Err(err) => {
            let msg = match ui_locale {
                Locale::De => format!(
                    "Die Umstellung auf Ortszeit wurde nicht gespeichert: {err}. Bitte die genannte Einstellung korrigieren und erneut umstellen (op={op_id})."
                ),
                Locale::En => format!(
                    "The switch to local time was not saved: {err}. Fix the named setting and switch again (op={op_id})."
                ),
            };
            (current, msg, true)
        }
    };
    render_settings_page_async(shown, Arc::clone(&state), ui_locale, ui_theme, msg, failed)
        .await
        .into_response()
}

/// Resolves an optional path form field: a missing field keeps the saved value (older forms do not
/// send it), while a submitted empty field clears it.
fn submitted_path_or_previous(
    body: &str,
    field: &str,
    previous: Option<&PathBuf>,
) -> Option<PathBuf> {
    match extract_urlencoded_field(body, field) {
        None => previous.cloned(),
        Some(raw) => {
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
        }
    }
}

pub(super) async fn save_connection_handler(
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
    let engine = match get_s("engine").as_deref() {
        Some("postgresql") | Some("postgres") => DatabaseEngine::PostgreSql,
        _ => DatabaseEngine::MsSql,
    };
    let name = get_s("name").unwrap_or_else(|| "DBMS Server".to_string());
    let explicit_id = get_s("editing_id").or_else(|| get_s("id"));
    let is_creating = explicit_id.is_none();
    let id = explicit_id.unwrap_or_else(|| slugify_id(&name));
    if is_creating
        && current
            .connections
            .iter()
            .any(|c| c.id.eq_ignore_ascii_case(&id))
    {
        return render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(ui_locale, "Verbindung nicht gespeichert: '{id}' gibt es schon. Wähle einen anderen Namen oder entferne zuerst die vorhandene Verbindung (op={op_id}).", "Rejected DBMS connection: a connection with id '{id}' already exists. Choose a distinct name or remove the existing connection first (op={op_id})."
            ),
            true,
        )
        .into_response();
    }
    let prev = current
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&id));
    let windows_auth = engine == DatabaseEngine::MsSql && get_b("windows_auth");
    let vault_pw_raw =
        extract_urlencoded_field(&body, "vault_password").filter(|s| !s.trim().is_empty());
    let mut password_env = get_s("password_env");
    if !windows_auth && vault_pw_raw.is_some() && password_env.is_none() {
        password_env = Some(derive_db_secret_key(&id));
    }
    let port = match get_s("port") {
        None => None,
        Some(raw) => match raw.parse::<u16>() {
            Ok(p) if p > 0 => Some(p),
            _ => {
                return render_settings_page_async(
                    current,
                    Arc::clone(&state),
                    ui_locale,
                    ui_theme,
                    say!(ui_locale, "Verbindung nicht gespeichert: Der Port '{raw}' ist ungültig, erlaubt sind 1 bis 65535 (op={op_id})", "Rejected DBMS connection: invalid port '{raw}' (1..=65535, op={op_id})"
                    ),
                    true,
                )
                .await
                .into_response();
            }
        },
    };
    let conn = DbmsConnectionConfig {
        id: id.clone(),
        name: name.clone(),
        engine,
        host: get_s("host").unwrap_or_else(|| "127.0.0.1".to_string()),
        port,
        instance_name: if engine == DatabaseEngine::MsSql {
            get_s("instance_name")
        } else {
            None
        },
        windows_auth,
        username: get_s("username"),
        password_env: password_env.clone(),
        encrypt_connection: get_b("encrypt_connection"),
        trust_server_certificate: engine == DatabaseEngine::MsSql
            && get_b("trust_server_certificate"),
        ca_cert_path: submitted_path_or_previous(
            &body,
            "ca_cert_path",
            prev.and_then(|p| p.ca_cert_path.as_ref()),
        ),
        sql_server_staging_dir: submitted_path_or_previous(
            &body,
            "sql_server_staging_dir",
            prev.and_then(|p| p.sql_server_staging_dir.as_ref()),
        ),
        enabled: prev.is_none_or(|p| p.enabled),
    };
    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(&id));
    candidate.connections.push(conn);

    // The password goes first, so that no saved connection points to a password that is missing.
    // Checked before, because a rejected connection must not replace a stored password.
    let mut problem = candidate.validate().err().map(|e| e.to_string());
    if problem.is_none()
        && !windows_auth
        && let (Some(key), Some(raw_pw)) = (password_env.clone(), vault_pw_raw.clone())
    {
        let dd = candidate.data_dir.clone();
        let stored = tokio::task::spawn_blocking(move || save_secret(&dd, &key, &raw_pw)).await;
        problem = match stored {
            Ok(Ok(_)) => None,
            Ok(Err(e)) => Some(e.to_string()),
            Err(e) => Some(e.to_string()),
        }
        .map(|e| {
            say!(
                ui_locale,
                "Das Passwort konnte nicht im Tresor gespeichert werden: {e}",
                "The password could not be stored in the vault: {e}"
            )
        });
    }
    let saved = match problem {
        Some(problem) => Err(problem),
        None => save_config_async(candidate.clone(), state.config_path.clone())
            .await
            .map_err(|e| e.to_string()),
    };
    match saved {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "connections.save",
                    format!("Saved DBMS connection '{name}' (id={id})"),
                ));
            }
            render_settings_page_async(
                candidate,
                Arc::clone(&state),
                ui_locale,
                ui_theme,
                match ui_locale {
                    Locale::De => format!("DBMS-Verbindung '{name}' gespeichert (op={op_id})."),
                    Locale::En => format!("Saved DBMS connection '{name}' (op={op_id})."),
                },
                false,
            )
            .await
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Verbindung nicht gespeichert: {err} (op={op_id})",
                "Rejected DBMS connection: {err} (op={op_id})"
            ),
            true,
        )
        .into_response(),
    }
}

pub(super) async fn remove_connection_handler(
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
    let current = state.config_snapshot();
    let (ui_locale, ui_theme) = resolve_ui_prefs(&current, &headers, Some(&params));
    let mut candidate = current.clone();
    candidate
        .connections
        .retain(|c| !c.id.eq_ignore_ascii_case(id.trim()));
    match save_config_async(candidate.clone(), state.config_path.clone()).await {
        Ok(()) => {
            state.replace_config(candidate.clone());
            {
                let cat = state.catalog.lock().unwrap_or_else(|p| p.into_inner());
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "connections.remove",
                    format!("Removed DBMS connection '{id}'"),
                ));
            }
            render_settings_page(
                &candidate,
                &state,
                ui_locale,
                ui_theme,
                say!(
                    ui_locale,
                    "Verbindung '{id}' entfernt (op={op_id}).",
                    "Removed DBMS connection '{id}' (op={op_id})."
                ),
                false,
            )
            .into_response()
        }
        Err(err) => render_settings_page(
            &current,
            &state,
            ui_locale,
            ui_theme,
            say!(
                ui_locale,
                "Verbindung '{id}' kann nicht entfernt werden: {err} (op={op_id})",
                "Cannot remove DBMS connection '{id}': {err} (op={op_id})"
            ),
            true,
        )
        .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TestLzLabRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) binary_path: Option<String>,
    pub(super) expected_sha256: Option<String>,
}

/// Live LZLab verification endpoint (`--capabilities` + `self-test` + SHA-256 pin check).
pub(super) async fn test_lzlab_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TestLzLabRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let raw_draft_path = req.binary_path.as_deref().map(str::trim);
    let candidate_path = match raw_draft_path {
        Some(p) if !p.is_empty() => {
            let path = PathBuf::from(p);
            let (ui_locale, _) = resolve_ui_prefs(&cfg, &headers, None);
            if let Some(problem) = crate::config::untrusted_lzlab_path(&path, &cfg, ui_locale) {
                return Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": problem
                }))
                .into_response();
            }
            path
        }
        _ => match cfg
            .lzlab
            .configured_binary_path()
            .map(PathBuf::from)
            .or_else(|| {
                db2worm_archiver::find_pinned_lzlab_binary(
                    req.expected_sha256
                        .as_deref()
                        .or(cfg.lzlab.expected_sha256.as_deref()),
                )
            }) {
            Some(p) => p,
            None => {
                return Json(serde_json::json!({
                    "ok": false,
                    "operation_id": op_id.to_string(),
                    "error": LZLAB_MISSING
                }))
                .into_response();
            }
        },
    };

    let expected_sha = match req.expected_sha256.as_deref().map(str::trim) {
        Some("") => None,
        Some(pin) => Some(pin.to_ascii_lowercase()),
        None => cfg
            .lzlab
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase),
    };
    if let Some(ref pin) = expected_sha
        && !is_valid_sha256_hex(pin)
    {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": "expected_sha256 must be a 64-character hexadecimal SHA-256 digest."
        }))
        .into_response();
    }

    let mut lcfg = db2worm_archiver::LzLabConfig::new(candidate_path);
    lcfg.command_timeout = Duration::from_secs(30);
    if let Some(pin) = expected_sha {
        lcfg = lcfg.with_expected_sha256(pin);
    }
    let archiver = match db2worm_archiver::LzLabArchiver::new(lcfg) {
        Ok(a) => a,
        Err(err) => {
            return Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err.to_string()
            }))
            .into_response();
        }
    };

    let run = start_check(op_id, RunKind::Check, PHASE_LZLAB_SELF_TEST);
    let outcome = archiver.run_self_test().await;
    run.finish(&state.catalog, outcome.is_ok());
    match outcome {
        Ok(report) => {
            let data_dir = cfg.data_dir.clone();
            let rep_for_cache = report.clone();
            let program = archiver.config().binary_path.clone();
            let _ = tokio::task::spawn_blocking(move || {
                crate::config::save_lzlab_receipt(&data_dir, &program, &rep_for_cache);
            })
            .await;
            let simd = report.capabilities.simd_summary();
            let codecs_str = report.capabilities.codecs_summary();
            let features_str = report.capabilities.features_summary();
            let short_sha: String = report.binary_sha256.chars().take(12).collect();
            let summary = format!(
                "LZLab v{} (CLI {}) OK (codecs: {codecs_str}, features: {features_str}, formats: {}/{}/{}, SIMD: {}, self-test {} ms, SHA-256 {}…)",
                report.capabilities.version,
                report.capabilities.cli,
                report.capabilities.archive,
                report.capabilities.recovery.join("+"),
                report.capabilities.file_recovery,
                simd,
                report.duration_ms,
                short_sha
            );
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "lzlab.self_test",
                    &summary,
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "operation_id": op_id.to_string(),
                "version": report.capabilities.version,
                "cli": report.capabilities.cli,
                "exit_codes": report.capabilities.exit_codes,
                "codecs": report.capabilities.codecs,
                "supports_lz4": report.capabilities.supports_lz4(),
                "supports_fast1": report.capabilities.supports_fast1(),
                "supports_adaptive": report.capabilities.supports_adaptive(),
                "supports_hybrid": report.capabilities.supports_hybrid(),
                "supports_pack_stream": report.capabilities.supports_pack_stream(),
                "supports_recommend": report.capabilities.supports_recommend(),
                "supports_tune_resources": report.capabilities.supports_tune_resources(),
                "max_audit_threads": report.capabilities.effective_max_audit_threads(),
                "max_decode_threads": report.capabilities.effective_max_decode_threads(),
                "features_summary": features_str,
                "fallback": report.capabilities.fallback,
                "binary_sha256": report.binary_sha256,
                "simd_path": simd,
                "duration_ms": report.duration_ms,
                "archive_format": report.capabilities.archive,
                "recovery_format": report.capabilities.recovery,
                "file_recovery_format": report.capabilities.file_recovery,
                "encryption": report.capabilities.encryption,
                "summary": summary
            }))
            .into_response()
        }
        Err(err) => {
            let err_msg = err.to_string();
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "lzlab.self_test",
                    "E_LZLAB_SELFTEST",
                    &err_msg,
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err_msg
            }))
            .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RecommendLzLabRequest {
    pub(super) csrf_token: Option<String>,
    pub(super) sample_mib: Option<u64>,
    pub(super) threads: Option<u8>,
    pub(super) parity_k: Option<u8>,
    pub(super) upload_mbps: Option<u64>,
    pub(super) sample_blocks: Option<u8>,
    pub(super) include_lz4: Option<bool>,
    pub(super) tune_resources: Option<bool>,
}

/// Runs opt-in `lzlab recommend` (`0.7.3+`, `--tune-resources` on `0.7.5+`) against a bounded
/// synthetic DB sample (never accepting arbitrary host file paths over HTTP).
pub(super) async fn recommend_lzlab_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RecommendLzLabRequest>,
) -> Response {
    let op_id = OperationId::new();
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let sample_mib = req.sample_mib.unwrap_or(16);
    if !(8..=64).contains(&sample_mib) {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": format!("sample_mib ({sample_mib}) must be within 8..=64 MiB for Web UI calibration")
        }))
        .into_response();
    }
    let threads = req.threads.unwrap_or(2);
    if !(1..=MAX_WEB_BENCHMARK_THREADS).contains(&threads) {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": format!("threads ({threads}) must be within 1..={MAX_WEB_BENCHMARK_THREADS}")
        }))
        .into_response();
    }
    let parity_k = req.parity_k.unwrap_or(db2worm_core::LZLAB_DEFAULT_PARITY_K);
    if !is_valid_lzlab_parity_k(parity_k) {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": format!("parity_k ({parity_k}) must be 8, 16, 32, or 64")
        }))
        .into_response();
    }
    let sample_blocks = req.sample_blocks.unwrap_or(8);
    if !(db2worm_core::LZLAB_MIN_RECOMMEND_BLOCKS..=32).contains(&sample_blocks) {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": format!("sample_blocks ({sample_blocks}) must be within 2..=32")
        }))
        .into_response();
    }
    let upload_mbps = req.upload_mbps.unwrap_or(0);

    // Serialize LZLab calibration against active backups, restores, compression benchmarks,
    // software updates, and concurrent browser tabs by taking all coordinator lanes.
    if state.coordinator.is_shutting_down() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": "Daemon is shutting down; cannot start LZLab calibration."
            })),
        )
            .into_response();
    }
    let Some(_exec_guard) = state.coordinator.lanes().try_exclusive() else {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": format!(
                    "Cannot run LZLab calibration while {} backup, restore, or benchmark job(s) are running — retry once idle.",
                    state.coordinator.running_jobs_count().max(1)
                )
            })),
        )
            .into_response();
    };
    let running = state.coordinator.running_jobs_count();
    if running > 0 {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": format!(
                    "Cannot run LZLab calibration while {running} backup, restore, or benchmark job(s) are running — retry once idle."
                )
            })),
        )
            .into_response();
    }

    let cfg = state.config_snapshot();
    let lzlab = match resolve_lzlab_archiver(&cfg, Some(threads), true) {
        Ok(Some(lz)) => lz,
        Ok(None) => {
            return Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": LZLAB_MISSING
            }))
            .into_response();
        }
        Err(err) => {
            return Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err
            }))
            .into_response();
        }
    };
    let st = match crate::config::ensure_lzlab_self_tested(&cfg.data_dir, &lzlab).await {
        Ok(rep) => rep,
        Err(err) => {
            return Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err
            }))
            .into_response();
        }
    };
    if !st.capabilities.supports_recommend() {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": format!(
                "LZLab v{} does not support `recommend` calibration (use the bundled version).",
                st.capabilities.version
            )
        }))
        .into_response();
    }
    let tune_resources = req
        .tune_resources
        .unwrap_or_else(|| st.capabilities.supports_tune_resources());
    let include_lz4 = req
        .include_lz4
        .unwrap_or_else(|| st.capabilities.supports_lz4());

    let run = start_check(op_id, RunKind::Benchmark, PHASE_LZLAB_RECOMMEND);
    let scratch_root = cfg.data_dir.join("lzlab_recommend_tmp");
    if let Err(err) = std::fs::create_dir_all(&scratch_root) {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": format!("create calibration scratch dir: {err}")
        }))
        .into_response();
    }
    struct TempSampleCleanupGuard(PathBuf);
    impl Drop for TempSampleCleanupGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let sample_path = scratch_root.join(format!("web_sample_{op_id}.bak"));
    let _sample_cleanup = TempSampleCleanupGuard(sample_path.clone());
    let sample_clone = sample_path.clone();
    let sample_bytes = sample_mib.saturating_mul(1024 * 1024);
    let gen_res = tokio::task::spawn_blocking(move || {
        crate::benchmark::generate_realistic_db_sample(&sample_clone, sample_bytes)
    })
    .await;
    if let Err(err) = gen_res.map_err(|e| e.to_string()).and_then(|r| r) {
        return Json(serde_json::json!({
            "ok": false,
            "operation_id": op_id.to_string(),
            "error": format!("generate synthetic calibration sample: {err}")
        }))
        .into_response();
    }

    let opts = db2worm_archiver::LzLabRecommendOptions {
        threads: Some(threads),
        parity_k,
        upload_mbps,
        sample_blocks,
        include_lz4,
        tune_resources,
    };
    let floor_bytes = cfg
        .server
        .min_free_disk_gb
        .saturating_mul(db2worm_core::GIB);
    let hooks = db2worm_archiver::ArchiveProgressHooks {
        disk_floor: (floor_bytes > 0).then_some((scratch_root.as_path(), floor_bytes)),
        ..Default::default()
    };
    let rec_res = lzlab
        .recommend(&sample_path, &scratch_root, &opts, &hooks)
        .await;
    drop(_sample_cleanup);
    run.finish(&state.catalog, rec_res.is_ok());

    match rec_res {
        Ok(report) => {
            let rec = &report.recommendation;
            let summary = format!(
                "LZLab v{} recommend (schema {}): mode={}, codec={}, est. {} MiB RAM, {:.2}s total ({} candidates)",
                st.capabilities.version,
                report.schema,
                rec.mode,
                rec.codec,
                rec.estimated_mib,
                rec.estimated_total_seconds,
                report.candidates.len()
            );
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "lzlab.recommend",
                    &summary,
                ));
            }
            Json(serde_json::json!({
                "ok": true,
                "operation_id": op_id.to_string(),
                "version": st.capabilities.version,
                "summary": summary,
                "report": report
            }))
            .into_response()
        }
        Err(err) => {
            let err_msg = err.to_string();
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    op_id,
                    "lzlab.recommend",
                    "E_LZLAB_RECOMMEND",
                    &err_msg,
                ));
            }
            Json(serde_json::json!({
                "ok": false,
                "operation_id": op_id.to_string(),
                "error": err_msg
            }))
            .into_response()
        }
    }
}

#[cfg(test)]
mod webhook_text_tests {
    use super::*;

    #[test]
    fn webhook_test_names_the_services_and_the_limit_of_teams() {
        let slack = "https://hooks.slack.com/services/T/B/x".to_string();
        let teams = "https://a.environment.api.powerplatform.com/x".to_string();
        let other = "https://ntfy.sh/topic".to_string();
        assert_eq!(
            webhook_test_summary(Locale::En, &[slack.clone(), slack, other]),
            "Test message sent (Slack, Webhook)."
        );
        let german = webhook_test_summary(Locale::De, &[teams]);
        assert!(
            german.starts_with("Testnachricht gesendet (Microsoft Teams). Sieh im Teams-Kanal")
        );
    }

    #[test]
    fn webhook_errors_name_the_next_step_in_the_language_of_the_page() {
        let rejected = NotifyError::ChatRejected {
            service: "Discord",
            status: 404,
        };
        assert!(webhook_error_text(Locale::De, &rejected).contains("in Discord einen neuen"));
        assert!(webhook_error_text(Locale::En, &rejected).contains("new one in Discord"));
        let retired = webhook_error_text(Locale::De, &NotifyError::RetiredTeamsConnector);
        assert!(retired.contains("Workflows"));
        let other = NotifyError::InvalidUrl("unparseable URL".to_string());
        assert_eq!(webhook_error_text(Locale::De, &other), other.to_string());
    }
}
