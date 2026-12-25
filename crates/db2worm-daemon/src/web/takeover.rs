use super::*;

use db2worm_core::BackupManifest;

use crate::standby::{NEEDS_REBUILD, StandbyDbState, TakeoverRequest, check_found_errors};

/// Name of the background job that goes back to an earlier point, followed by the mirror id.
const TAKEOVER_JOB_PREFIX: &str = "Takeover: ";

#[derive(Debug, Default, Deserialize)]
pub(super) struct TakeoverParams {
    task: Option<String>,
    op: Option<String>,
    lang: Option<String>,
    theme: Option<String>,
    flash_id: Option<String>,
}

impl TakeoverParams {
    fn ui(&self) -> UiParams {
        UiParams {
            lang: self.lang.clone(),
            theme: self.theme.clone(),
            ..UiParams::default()
        }
    }
}

struct TakeoverDbView {
    target: String,
    covered_until: String,
    check_class: &'static str,
    check_label: String,
    last_error: String,
    is_promoted: bool,
}

/// What is left to do once this server is the main server.
struct AfterTakeoverView {
    server_address: String,
    /// Finds database users without a login, for SQL Server only.
    login_sql: String,
    role_allows_backups: bool,
    has_backup_job: bool,
    is_production: bool,
}

struct TakeoverJobView {
    id: String,
    is_active: bool,
    is_cancellable: bool,
    is_ok: bool,
    /// Set after the end; the page adds the link of a running job itself.
    has_run_profile: bool,
    message: String,
}

#[derive(Template)]
#[template(path = "takeover.html")]
struct TakeoverTemplate {
    is_de: bool,
    lang: String,
    theme: String,
    alt_theme: String,
    theme_toggle_label: String,
    mode_label: String,
    time_zone: String,
    nav_overview: String,
    nav_jobs: String,
    nav_restore: String,
    nav_standby: String,
    nav_history: String,
    nav_settings: String,
    css_version: &'static str,
    current_path: String,
    page_title: String,
    csrf_token: String,
    auth_active: bool,
    status_message: String,
    status_is_error: bool,
    task_id: String,
    task_name: String,
    is_mirroring: bool,
    is_mssql: bool,
    /// The copy can take over as it is. An online copy can only be rebuilt from the storage.
    can_promote: bool,
    can_go_back: bool,
    databases: Vec<TakeoverDbView>,
    /// Mirrored databases that did not take over yet.
    open_databases: Vec<String>,
    has_failed_check: bool,
    after: Option<AfterTakeoverView>,
    job: Option<TakeoverJobView>,
}

fn find_task<'a>(cfg: &'a DaemonConfig, id: &str) -> Option<&'a RestoreMirrorTaskConfig> {
    cfg.restore_tasks
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(id.trim()))
}

fn unknown_mirror(id: &str, op_id: OperationId, locale: Locale) -> String {
    say!(
        locale,
        "Den Eintrag '{id}' gibt es nicht mehr (op={op_id}).",
        "Standby restore task '{id}' not found (op={op_id})."
    )
}

/// Going back to a point in time needs log backups, which only SQL Server has here.
fn has_points_in_time(cfg: &DaemonConfig, task: &RestoreMirrorTaskConfig) -> bool {
    cfg.connections.iter().any(|c| {
        c.id.eq_ignore_ascii_case(task.target_connection_id.trim())
            && c.engine == DatabaseEngine::MsSql
    })
}

fn needs_restore_page(locale: Locale) -> String {
    say!(
        locale,
        "Einen früheren Zeitpunkt gibt es hier nur für SQL Server. Nächster Schritt: PostgreSQL über die Seite Wiederherstellen zurückholen.",
        "An earlier point in time is only available for SQL Server here. Next step: bring PostgreSQL back on the restore page."
    )
}

/// Turns one mirror on or off. Returns whether that changed anything.
async fn set_mirror_enabled(
    state: &AppState,
    task_id: &str,
    enabled: bool,
) -> Result<bool, crate::config::ConfigError> {
    let _cfg_guard = state.config_write_lock.lock().await;
    let mut fresh = state.config_snapshot();
    let Some(task) = fresh
        .restore_tasks
        .iter_mut()
        .find(|t| t.id.eq_ignore_ascii_case(task_id.trim()))
    else {
        return Ok(false);
    };
    if task.enabled == enabled {
        return Ok(false);
    }
    task.enabled = enabled;
    save_config_async(fresh.clone(), state.config_path.clone()).await?;
    state.replace_config(fresh);
    Ok(true)
}

/// Pauses a mirror whose check found errors, if the operator chose that for this mirror.
pub(crate) async fn pause_mirror_after_corruption(
    state: &AppState,
    task_id: &str,
    op_id: OperationId,
) {
    if !find_task(&state.config_arc(), task_id).is_some_and(|t| t.pause_on_corruption) {
        return;
    }
    let paused = set_mirror_enabled(state, task_id, false).await;
    if !matches!(paused, Ok(false)) {
        // A sync that already waits would still apply newer backups.
        state
            .coordinator
            .cancel_syncs_behind(op_id, task_id, &state.catalog);
    }
    let event = match paused {
        Ok(false) => return,
        Ok(true) => AuditEvent::warning(
            op_id,
            "restore_tasks.paused_after_corruption",
            "PAUSED",
            format!("Paused the mirror '{task_id}' because its check found errors in the database"),
        ),
        Err(err) => {
            tracing::error!(operation_id = %op_id, task_id, error = %err, "Could not pause the mirror after a failed check. Next step: pause it on the Standby Server page");
            AuditEvent::failure(
                op_id,
                "restore_tasks.paused_after_corruption",
                "E_CONFIG_SAVE",
                format!("Could not pause the mirror '{task_id}' after a failed check: {err}"),
            )
        }
    };
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&event);
    }
}

/// Pauses the mirror and stops its running jobs. Returns whether a step in SQL Server still ends.
async fn stop_mirror(state: &AppState, task_id: &str) -> Result<bool, crate::config::ConfigError> {
    set_mirror_enabled(state, task_id, false).await?;
    Ok(state
        .coordinator
        .cancel_standby_task_jobs(task_id, &state.catalog))
}

fn takeover_url(task_id: &str, op: Option<OperationId>, flash: Option<&str>) -> String {
    let mut url = format!(
        "/standby/takeover?task={}",
        percent_encode_query_value(task_id.trim())
    );
    if let Some(op) = op {
        url.push_str(&format!("&op={op}"));
    }
    if let Some(flash) = flash {
        url.push_str(&format!("&flash_id={}", percent_encode_query_value(flash)));
    }
    url
}

/// Redirects to the emergency page of a mirror. Language and theme come from the cookies.
pub(super) fn redirect_to_takeover(
    task_id: &str,
    op: Option<OperationId>,
    flash: Option<&str>,
    locale: Locale,
    theme: Theme,
) -> Response {
    let url = format!(
        "{}&lang={}&theme={}",
        takeover_url(task_id, op, flash),
        locale.code(),
        theme.as_str()
    );
    Redirect::to(&url).into_response()
}

fn check_view(db: &StandbyDbState, clock: &DisplayClock, locale: Locale) -> (&'static str, String) {
    let when = fmt_opt_time(clock, db.last_checkdb_utc);
    match db.last_checkdb_passed {
        Some(true) => (
            "badge-ok",
            say!(
                locale,
                "geprüft, ohne Fehler ({when})",
                "checked, no errors ({when})"
            ),
        ),
        Some(false) if db.check_incomplete() => (
            "badge-warn",
            say!(
                locale,
                "Prüfung nicht beendet ({when})",
                "check did not finish ({when})"
            ),
        ),
        Some(false) => (
            "badge-err",
            say!(
                locale,
                "Prüfung fehlgeschlagen ({when})",
                "check failed ({when})"
            ),
        ),
        None => (
            "badge-info",
            say!(locale, "noch nicht geprüft", "not checked yet"),
        ),
    }
}

fn job_view(
    state: &AppState,
    op: Option<&str>,
    task_id: &str,
    locale: Locale,
) -> Option<TakeoverJobView> {
    let status = match op {
        Some(op) => state.coordinator.job_status_by_str(op)?,
        // Someone else may have opened the page while the restore is running.
        None => state
            .coordinator
            .list_jobs_snapshot(100)
            .jobs
            .into_iter()
            .find(|j| {
                j.is_active()
                    && j.job_name
                        .as_deref()
                        .and_then(|name| {
                            [TAKEOVER_JOB_PREFIX, crate::CATCH_UP_JOB_PREFIX]
                                .iter()
                                .find_map(|prefix| name.strip_prefix(prefix))
                        })
                        .is_some_and(|id| id.eq_ignore_ascii_case(task_id))
            })?,
    };
    let is_active = status.is_active();
    let failure = status
        .summary
        .as_ref()
        .and_then(|s| s.failed_dbs.first())
        .map(|(_, err)| err.clone());
    let was_cancelled = status.state == "cancelled"
        || status
            .summary
            .as_ref()
            .is_some_and(|s| s.alert_decision == "cancelled");
    let is_ok = !is_active && failure.is_none() && !was_cancelled;
    let message = match failure {
        _ if is_active => say!(locale, "Die Übernahme läuft.", "The takeover is running."),
        Some(err) if err.contains(NEEDS_REBUILD) => say!(
            locale,
            "Nicht übernommen: Im Speicher liegt eine neuere Vollsicherung, die sich nicht auf die Kopie aufspielen lässt. Wähle unten „Auf einen Zeitpunkt zurückgehen“ und dort den neuesten Stand. Oder übernimm ohne die neuesten Sicherungen, indem du das Häkchen entfernst.",
            "Not taken over: the storage holds a newer full backup that cannot be applied to the copy. Choose \"Go back to a point in time\" below and pick the newest state. Or take over without the newest backups by clearing the checkbox."
        ),
        Some(err) => say!(locale, "Nicht übernommen: {err}", "Not taken over: {err}"),
        None if was_cancelled => say!(
            locale,
            "Abgebrochen. Dieser Server hat nicht übernommen.",
            "Cancelled. This server did not take over."
        ),
        None => say!(
            locale,
            "Übernommen. Dieser Server hat jetzt die Hauptdatenbank.",
            "Taken over. This server now has the main database."
        ),
    };
    Some(TakeoverJobView {
        id: status.operation_id.to_string(),
        is_active,
        is_cancellable: is_active && status.cancellable,
        is_ok,
        has_run_profile: !is_active && status.has_run_profile,
        message,
    })
}

fn after_view(
    cfg: &DaemonConfig,
    conn: &DbmsConnectionConfig,
    promoted: &[String],
) -> AfterTakeoverView {
    let server_address = match (&conn.instance_name, conn.port) {
        (Some(instance), _) if !instance.trim().is_empty() => {
            format!("{}\\{}", conn.host, instance.trim())
        }
        (_, Some(port)) if conn.engine == DatabaseEngine::MsSql => format!("{},{port}", conn.host),
        (_, Some(port)) => format!("{}:{port}", conn.host),
        _ => conn.host.clone(),
    };
    let login_sql = if conn.engine == DatabaseEngine::MsSql {
        promoted
            .iter()
            .filter_map(|db| db2worm_db_mssql::quote_ident(db).ok())
            .map(|db| {
                format!(
                    "USE {db};\nSELECT dp.name AS login_missing\nFROM sys.database_principals dp\nLEFT JOIN sys.server_principals sp ON sp.sid = dp.sid\nWHERE dp.type = 'S' AND dp.authentication_type = 1 AND sp.sid IS NULL;"
                )
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    } else {
        String::new()
    };
    AfterTakeoverView {
        server_address,
        login_sql,
        role_allows_backups: cfg.server.role != ServerRole::Hotspare,
        has_backup_job: cfg
            .jobs
            .iter()
            .any(|j| j.enabled && j.connection_id.eq_ignore_ascii_case(&conn.id)),
        is_production: cfg.mode == OperatingMode::Production,
    }
}

pub(super) async fn takeover_page_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<TakeoverParams>,
) -> Response {
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params.ui()));
    let (status_message, status_is_error) = state.take_flash(params.flash_id.as_deref());
    let wanted = params.task.unwrap_or_default();
    let task = if wanted.trim().is_empty() {
        cfg.restore_tasks.first()
    } else {
        find_task(&cfg, &wanted)
    };
    let Some(task) = task.cloned() else {
        return build_prg_redirect("/standby", locale, theme, "", None);
    };
    let op = params.op;
    let page = tokio::task::spawn_blocking(move || {
        let chrome = UiChrome::build(&cfg, locale, theme);
        let clock = cfg.display_clock(locale);
        let store = StandbyStateStore::load(&cfg.data_dir);
        let entries = store.entries_for_task(&task.id);
        let conn = cfg
            .connections
            .iter()
            .find(|c| c.id.eq_ignore_ascii_case(&task.target_connection_id));
        let is_mssql = conn.is_some_and(|c| c.engine == DatabaseEngine::MsSql);
        let promoted: Vec<String> = entries
            .iter()
            .filter(|e| e.promoted_at_utc.is_some())
            .map(|e| e.target_database.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let databases = entries
            .iter()
            .map(|e| {
                let (check_class, check_label) = check_view(e, &clock, locale);
                TakeoverDbView {
                    target: e.target_database.clone(),
                    covered_until: fmt_opt_time(&clock, e.covered_until_utc),
                    check_class,
                    check_label,
                    last_error: e.last_error.clone().unwrap_or_default(),
                    is_promoted: e.promoted_at_utc.is_some(),
                }
            })
            .collect();
        render_template(TakeoverTemplate {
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
            page_title: say!(locale, "Notfall", "Emergency"),
            nav_standby: chrome.nav_standby,
            nav_history: chrome.nav_history,
            nav_settings: chrome.nav_settings,
            css_version: chrome.css_version,
            current_path: "/standby/takeover".to_string(),
            csrf_token: state.csrf_token.clone(),
            auth_active: state.admin_token.is_some(),
            status_message,
            status_is_error,
            is_mirroring: task.enabled,
            is_mssql,
            can_go_back: conn.is_some(),
            can_promote: conn.is_some()
                && (!is_mssql || task.restore_mode != RestoreMirrorMode::Recovery),
            databases,
            open_databases: entries
                .iter()
                .filter(|e| e.promoted_at_utc.is_none())
                .map(|e| e.target_database.clone())
                .collect(),
            has_failed_check: entries
                .iter()
                .any(|e| e.promoted_at_utc.is_none() && e.last_checkdb_passed == Some(false)),
            after: conn
                .filter(|_| !promoted.is_empty())
                .map(|c| after_view(&cfg, c, &promoted)),
            job: job_view(&state, op.as_deref(), &task.id, locale),
            task_id: task.id,
            task_name: task.name,
        })
    })
    .await;
    page.unwrap_or_else(|e| Html(format!("Takeover render error: {e}")))
        .into_response()
}

/// Stops one mirror at once and shows what to do next.
pub(super) async fn stop_mirror_handler(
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
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    if find_task(&cfg, &id).is_none() {
        let flash = state.push_flash(unknown_mirror(&id, op_id, locale), true);
        return build_prg_redirect("/standby", locale, theme, &flash, None);
    }
    let (message, is_error) = match stop_mirror(&state, &id).await {
        Ok(still_ends) => {
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::warning(
                    op_id,
                    "restore_tasks.stopped",
                    "PAUSED",
                    format!("Operator stopped the mirror '{id}'"),
                ));
            }
            let text = if still_ends {
                say!(
                    locale,
                    "Angehalten. Ein Schritt in der Datenbank läuft noch zu Ende, weil ein Abbruch die Kopie beschädigen würde. Danach wird nichts mehr eingespielt.",
                    "Stopped. One step in the database still runs to its end, because cutting it off would damage the copy. After that nothing more is applied."
                )
            } else {
                say!(
                    locale,
                    "Angehalten. Es werden keine Sicherungen mehr eingespielt.",
                    "Stopped. No more backups are applied."
                )
            };
            (text, false)
        }
        Err(err) => (
            say!(
                locale,
                "Nicht angehalten: {err} (op={op_id})",
                "Not stopped: {err} (op={op_id})"
            ),
            true,
        ),
    };
    let flash = state.push_flash(message, is_error);
    redirect_to_takeover(&id, None, Some(&flash), locale, theme)
}

/// Lets the mirror follow the main server again after a false alarm.
pub(super) async fn resume_mirror_handler(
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
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    if find_task(&cfg, &id).is_none() {
        let flash = state.push_flash(unknown_mirror(&id, op_id, locale), true);
        return build_prg_redirect("/standby", locale, theme, &flash, None);
    }
    let (message, is_error) = match set_mirror_enabled(&state, &id, true).await {
        Ok(false) => (
            say!(
                locale,
                "Nichts geändert: Die Spiegelung läuft bereits.",
                "Nothing changed: the mirror already runs."
            ),
            false,
        ),
        Ok(true) => {
            if let Ok(cat) = state.catalog.lock() {
                let _ = cat.record_audit_event(&AuditEvent::success(
                    op_id,
                    "restore_tasks.resumed",
                    format!("Operator resumed the mirror '{id}'"),
                ));
            }
            (
                say!(
                    locale,
                    "Die Spiegelung läuft wieder und holt die fehlenden Sicherungen nach.",
                    "The mirror runs again and catches up on the missing backups."
                ),
                false,
            )
        }
        Err(err) => (
            say!(
                locale,
                "Nicht fortgesetzt: {err} (op={op_id})",
                "Not resumed: {err} (op={op_id})"
            ),
            true,
        ),
    };
    let flash = state.push_flash(message, is_error);
    redirect_to_takeover(&id, None, Some(&flash), locale, theme)
}

/// Goes back to the chosen point in the background and takes over if the check finds no errors.
pub(super) async fn takeover_from_point_handler(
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
    let cfg = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    let choice = extract_urlencoded_field(&body, "stop_at").unwrap_or_default();
    let target_database = extract_urlencoded_field(&body, "target_db").unwrap_or_default();
    let is_confirmed =
        extract_urlencoded_field(&body, "confirm_takeover").as_deref() == Some("true");
    let checked = if find_task(&cfg, &id).is_none() || target_database.trim().is_empty() {
        Err(say!(
            locale,
            "Nichts geändert: Die Datenbank gibt es hier nicht mehr (op={op_id}).",
            "Nothing changed: this database no longer exists here (op={op_id})."
        ))
    } else if !find_task(&cfg, &id).is_some_and(|task| has_points_in_time(&cfg, task)) {
        Err(format!("{} (op={op_id})", needs_restore_page(locale)))
    } else if !is_confirmed {
        Err(say!(
            locale,
            "Nichts geändert: Bitte bestätige zuerst das Kästchen (op={op_id}).",
            "Nothing changed: check the confirmation box first (op={op_id})."
        ))
    } else {
        parse_point(&cfg.display_clock(locale), &choice, locale)
    };
    let stop_at_utc = match checked {
        Ok(stop_at) => stop_at,
        Err(message) => {
            let flash = state.push_flash(message, true);
            return redirect_to_takeover(&id, None, Some(&flash), locale, theme);
        }
    };
    if let Err(err) = stop_mirror(&state, &id).await {
        let flash = state.push_flash(
            say!(
                locale,
                "Nichts geändert: Die Spiegelung ließ sich nicht anhalten: {err} (op={op_id})",
                "Nothing changed: the mirror could not be stopped: {err} (op={op_id})"
            ),
            true,
        );
        return redirect_to_takeover(&id, None, Some(&flash), locale, theme);
    }
    let request = TakeoverRequest {
        target_database: target_database.trim().to_string(),
        stop_at_utc,
    };
    let task_id = id.trim().to_string();
    let job_op = state.coordinator.spawn_progress_task_in(
        crate::Lane::Emergency,
        Arc::clone(&state),
        ScheduledAction::RestoreTest,
        format!("takeover:{}", task_id.to_ascii_lowercase()),
        false,
        format!("{TAKEOVER_JOB_PREFIX}{task_id}"),
        true,
        move |bg_state, bg_op_id, progress| async move {
            let snap = bg_state.config_snapshot();
            let outcome = crate::executor::take_over_from_point(
                &snap,
                &bg_state.catalog,
                &task_id,
                &request,
                bg_op_id,
                Some(progress),
            )
            .await;
            ActionRunSummary {
                operation_id: bg_op_id,
                action: ScheduledAction::RestoreTest,
                succeeded_dbs: if outcome.passed {
                    vec![outcome.target_database.clone()]
                } else {
                    Vec::new()
                },
                failed_dbs: outcome
                    .error
                    .map(|err| vec![(outcome.target_database, err)])
                    .unwrap_or_default(),
                preflight_warnings: vec![outcome.summary],
                alert_decision: if outcome.cancelled {
                    "cancelled"
                } else if outcome.passed {
                    "standby_promoted"
                } else {
                    "standby_promote_failed"
                }
                .to_string(),
                dead_man_pinged: false,
            }
        },
    );
    redirect_to_takeover(&id, Some(job_op), None, locale, theme)
}

/// Allows this server to run backups after it became the main server.
pub(super) async fn enable_backups_after_takeover_handler(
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
    let _cfg_guard = state.config_write_lock.lock().await;
    let mut fresh = state.config_snapshot();
    let (locale, theme) = resolve_ui_prefs(&fresh, &headers, Some(&params));
    let (message, is_error) = if fresh.server.role == ServerRole::Hotspare {
        fresh.server.role = ServerRole::Combined;
        match save_config_async(fresh.clone(), state.config_path.clone()).await {
            Ok(()) => {
                state.replace_config(fresh);
                if let Ok(cat) = state.catalog.lock() {
                    let _ = cat.record_audit_event(&AuditEvent::success(
                        op_id,
                        "server.role.changed",
                        "Server role changed from hotspare to combined after a takeover",
                    ));
                }
                (
                    say!(
                        locale,
                        "Dieser Server darf jetzt Backups machen. Lege als Nächstes den Backup-Job an.",
                        "This server may run backups now. Create the backup job next."
                    ),
                    false,
                )
            }
            Err(err) => (
                say!(
                    locale,
                    "Nicht umgestellt: {err} (op={op_id})",
                    "Not changed: {err} (op={op_id})"
                ),
                true,
            ),
        }
    } else {
        (
            say!(
                locale,
                "Nichts geändert: Dieser Server darf bereits Backups machen.",
                "Nothing changed: this server may already run backups."
            ),
            false,
        )
    };
    let flash = state.push_flash(message, is_error);
    redirect_to_takeover(&id, None, Some(&flash), locale, theme)
}

/// `latest`, or a time as shown on the page. Empty is refused, so that a lost choice never counts
/// as "newest".
fn parse_point(
    clock: &DisplayClock,
    raw: &str,
    locale: Locale,
) -> Result<Option<DateTime<Utc>>, String> {
    match raw.trim() {
        "" => Err(say!(
            locale,
            "Nichts geändert: Bitte wähle zuerst einen Zeitpunkt.",
            "Nothing changed: choose a point in time first."
        )),
        "latest" => Ok(None),
        typed => clock
            .parse(typed)
            .map(Some)
            .map_err(|err| clock.explain(typed, err)),
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct TakeoverPointsRequest {
    csrf_token: Option<String>,
    task_id: String,
    target_database: String,
    /// Also plans the restore to this point: `latest` or a time.
    stop_at: Option<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct RecoveryPoint {
    value: String,
    time: String,
    kind: &'static str,
    /// `ok`, `failed` or empty when this state was never checked.
    check: &'static str,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct RecoveryDay {
    day: String,
    points: Vec<RecoveryPoint>,
    log_count: usize,
    /// First and last time that a log backup of this day covers.
    log_from: String,
    log_to: String,
}

#[derive(Debug, Serialize)]
struct RecoveryPlan {
    reaches: String,
    files: usize,
    size: String,
}

fn lsn_time(m: &BackupManifest) -> DateTime<Utc> {
    m.mssql_lsn
        .as_ref()
        .and_then(|l| l.backup_finish_utc)
        .unwrap_or(m.created_at_utc)
}

/// Results of finished checks by the time they cover, newest check first.
type CheckedPoints = Vec<(DateTime<Utc>, bool)>;

fn check_result(m: &BackupManifest, checked: &CheckedPoints) -> &'static str {
    // The end of a log is no match: a check there covers more than what this log can restore.
    let own = manifest_recoverable_boundary_utc(m);
    match checked
        .iter()
        .find(|(t, _)| (own - *t).num_seconds().abs() <= 1)
    {
        Some((_, true)) => "ok",
        Some((_, false)) => "failed",
        None => "",
    }
}

/// Groups the backups by day, newest day first. Single logs are only listed when they were checked,
/// because every second that they cover can be chosen anyway.
fn recovery_days(
    manifests: &[BackupManifest],
    checked: &CheckedPoints,
    clock: &DisplayClock,
) -> Vec<RecoveryDay> {
    let mut sorted: Vec<(DateTime<Utc>, &BackupManifest)> = manifests
        .iter()
        .map(|m| (manifest_recoverable_boundary_utc(m), m))
        .collect();
    sorted.sort_by_key(|(at, _)| *at);
    let mut days: Vec<RecoveryDay> = Vec::new();
    for (at, m) in sorted {
        let day = clock.format(at, "%Y-%m-%d");
        if days.last().is_none_or(|d| d.day != day) {
            days.push(RecoveryDay {
                day,
                points: Vec::new(),
                log_count: 0,
                log_from: String::new(),
                log_to: String::new(),
            });
        }
        let Some(today) = days.last_mut() else {
            continue;
        };
        let check = check_result(m, checked);
        let time = clock.format(at, "%H:%M");
        let is_log = m.backup_kind == BackupKind::Log;
        if is_log {
            today.log_count += 1;
            if today.log_from.is_empty() {
                today.log_from.clone_from(&time);
            }
            today.log_to.clone_from(&time);
        }
        if !is_log || !check.is_empty() {
            today.points.push(RecoveryPoint {
                value: clock.text_value(at),
                time,
                kind: match m.backup_kind {
                    BackupKind::Full => "FULL",
                    BackupKind::Diff => "DIFF",
                    BackupKind::Log => "LOG",
                },
                check,
            });
        }
    }
    days.reverse();
    days
}

async fn scan_mirror_source(
    cfg: &DaemonConfig,
    subdir: &str,
    source: &StandbyDbState,
) -> Result<Vec<BackupManifest>, String> {
    let data_dir = cfg.data_dir.clone();
    let smb_pw =
        tokio::task::spawn_blocking(move || resolve_secret(&data_dir, "DB2WORM_SMB_PASSWORD"))
            .await
            .ok()
            .flatten();
    check_network_gate(cfg).await.map_err(|e| e.to_string())?;
    let backend = open_configured_storage_interactive(cfg, smb_pw.as_ref(), None)
        .await
        .map_err(|e| redact_secret(&e.to_string(), smb_pw.as_ref()))?;
    let scanned = reconstruct_all_timelines_with_diagnostics(backend.as_ref(), subdir).await;
    let _ = backend.close().await;
    let report = scanned.map_err(|e| redact_secret(&e.to_string(), smb_pw.as_ref()))?;
    if let Some(unread) = report.diagnostics.iter().find(|d| d.is_storage_error) {
        return Err(format!("{}: {}", unread.rel_path, unread.reason));
    }
    let key = |raw: &str| db2worm_core::source_id_key(source.engine, raw);
    Ok(report
        .timelines
        .into_iter()
        .filter(|t| {
            t.engine == source.engine
                && db2worm_core::db_names_match(
                    source.engine,
                    &t.database_name,
                    &source.source_database,
                )
                && key(t
                    .source_id
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&t.database_name))
                    == key(&source.source_key)
        })
        .flat_map(|t| t.manifests)
        .collect())
}

/// Lists the points that the mirrored database can go back to, and checks one of them.
pub(super) async fn takeover_points_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TakeoverPointsRequest>,
) -> Response {
    if let Err(err) = verify_mutating_request(&state, &headers, req.csrf_token.as_deref()) {
        return err.into_response();
    }
    let op_id = OperationId::new();
    let cfg = state.config_snapshot();
    let (locale, _) = resolve_ui_prefs(&cfg, &headers, None);
    let clock = cfg.display_clock(locale);
    let fail = |message: String| {
        Json(serde_json::json!({
            "ok": false,
            "error": format!("{message} (op={op_id})"),
            "operation_id": op_id.to_string(),
        }))
        .into_response()
    };
    let source = StandbyStateStore::load(&cfg.data_dir)
        .entries_for_task(&req.task_id)
        .into_iter()
        .find(|e| {
            e.target_database
                .eq_ignore_ascii_case(req.target_database.trim())
        })
        .cloned();
    let (Some(task), Some(source)) = (find_task(&cfg, &req.task_id), source) else {
        return fail(say!(
            locale,
            "Diese Datenbank wird hier nicht gespiegelt.",
            "This database is not mirrored here."
        ));
    };
    if !has_points_in_time(&cfg, task) {
        return fail(needs_restore_page(locale));
    }
    let stop_at = match req
        .stop_at
        .as_deref()
        .map(|raw| parse_point(&clock, raw, locale))
    {
        Some(Err(message)) => return fail(message),
        Some(Ok(point)) => Some(point),
        None => None,
    };
    let manifests = match scan_mirror_source(&cfg, task.source_worm_subdir.trim(), &source).await {
        Ok(found) if found.is_empty() => {
            return fail(say!(
                locale,
                "Im Speicher liegen keine Sicherungen dieser Datenbank.",
                "The storage holds no backups of this database."
            ));
        }
        Ok(found) => found,
        Err(err) => {
            return fail(say!(
                locale,
                "Der Speicher konnte nicht gelesen werden: {err}",
                "The storage could not be read: {err}"
            ));
        }
    };
    if let Some(stop_at) = stop_at {
        return match build_mssql_plan_from_manifests(&manifests, stop_at) {
            Ok(plan) => {
                let bytes: u64 = plan
                    .steps
                    .iter()
                    .filter_map(|s| {
                        manifests
                            .iter()
                            .find(|m| m.archive_file_name == s.file_path)
                    })
                    .map(|m| m.archive_size_bytes)
                    .sum();
                let reached =
                    stop_at.map_or(plan.covered_until_utc, |t| t.min(plan.covered_until_utc));
                Json(serde_json::json!({
                    "ok": true,
                    "plan": RecoveryPlan {
                        reaches: clock.second(reached),
                        files: plan.steps.len(),
                        size: format_bytes_human(bytes),
                    },
                }))
                .into_response()
            }
            Err(err) => fail(say!(
                locale,
                "Zu diesem Zeitpunkt führt keine lückenlose Kette von Sicherungen. Wähle einen der angezeigten Stände. Ursache: {err}",
                "No complete chain of backups leads to this time. Pick one of the states shown. Cause: {err}"
            )),
        };
    }
    // Another server may have a database of the same name.
    let key = |raw: &str| db2worm_core::source_id_key(source.engine, raw);
    let checked: CheckedPoints = state
        .catalog
        .lock()
        .ok()
        .and_then(|cat| cat.list_restore_tests(2_000).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|t| {
            db2worm_core::db_names_match(source.engine, &t.database_name, &source.source_database)
                && key(t.source_id.as_deref().unwrap_or(&t.database_name))
                    == key(&source.source_key)
                // A check that could not run says nothing about the database.
                && (t.passed || check_found_errors(t))
        })
        .map(|t| (t.target_point_in_time_utc, t.passed && t.checkdb_passed))
        .collect();
    let newest = manifests.iter().map(lsn_time).max();
    let last_good = manifests
        .iter()
        .filter(|m| check_result(m, &checked) == "ok")
        .map(manifest_recoverable_boundary_utc)
        .max();
    Json(serde_json::json!({
        "ok": true,
        "newest": newest.map(|t| clock.minute(t)),
        "last_good": last_good.map(|t| clock.text_value(t)),
        "last_good_label": last_good.map(|t| clock.minute(t)),
        "days": recovery_days(&manifests, &checked, &clock),
    }))
    .into_response()
}
