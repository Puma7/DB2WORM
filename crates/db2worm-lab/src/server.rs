use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use db2worm_core::{BackupKind, Locale, OperationId};
use db2worm_daemon::{Theme, collect_daemon_status, render_status_text, resolve_secret};
use db2worm_notify::{NotificationMessage, Notifier};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;

use crate::scenarios::{LabSandbox, ScenarioId, ScenarioMeta};

const MAX_SINK_EVENTS: usize = 64;
const MAX_PREVIEW_BYTES: usize = 1024;
const MAX_LAB_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CapturedSinkEvent {
    pub id: u64,
    pub timestamp_utc: DateTime<Utc>,
    pub channel: String,
    pub method: String,
    pub path: String,
    pub body_preview: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LabStateSnapshot {
    pub scenario: ScenarioId,
    pub ui_base_url: String,
    pub lab_base_url: String,
    pub config_path: String,
    pub data_dir: String,
    pub worm_dir: String,
    pub worm_total_files: usize,
    pub worm_part_files: usize,
    pub active_backups: usize,
    pub admin_auth_enabled: bool,
    pub admin_token_hint: Option<String>,
    pub archive_password_hint: Option<String>,
    pub scenarios: Vec<ScenarioMeta>,
    pub sink_events: Vec<CapturedSinkEvent>,
}

pub struct LabController {
    pub sandbox: RwLock<Arc<LabSandbox>>,
    retired_sandboxes: Mutex<Vec<Arc<LabSandbox>>>,
    pub sink_events: Mutex<VecDeque<CapturedSinkEvent>>,
    sink_seq: AtomicU64,
    pub lab_base_url: String,
    pub ui_base_url: String,
    pub ui_bind_addr: String,
    pub default_locale: Locale,
    pub default_theme: Theme,
}

impl LabController {
    pub fn new(
        initial_scenario: ScenarioId,
        lab_base_url: String,
        ui_base_url: String,
        ui_bind_addr: String,
        default_locale: Locale,
        default_theme: Theme,
    ) -> Result<Self, String> {
        let sandbox = LabSandbox::seed(
            initial_scenario,
            &lab_base_url,
            &ui_bind_addr,
            default_locale,
            default_theme,
        )?;
        Ok(Self {
            sandbox: RwLock::new(Arc::new(sandbox)),
            retired_sandboxes: Mutex::new(Vec::new()),
            sink_events: Mutex::new(VecDeque::with_capacity(MAX_SINK_EVENTS)),
            sink_seq: AtomicU64::new(1),
            lab_base_url,
            ui_base_url,
            ui_bind_addr,
            default_locale,
            default_theme,
        })
    }

    /// Returns a cloned owning handle to the active sandbox so in-flight requests retain its `TempDir`.
    #[must_use]
    pub fn active_sandbox(&self) -> Arc<LabSandbox> {
        self.sandbox
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Drops retired sandboxes once all in-flight UI requests and background coordinator jobs finish.
    pub fn prune_idle_retired_sandboxes(&self) {
        let mut retired = self
            .retired_sandboxes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        retired.retain(|sb| {
            sb.app_state.coordinator.running_jobs_count() > 0 || Arc::strong_count(sb) > 1
        });
    }

    /// Waits for background jobs across the active and any retired sandboxes to finish before drop.
    pub async fn drain_all_sandboxes(&self, max_wait: std::time::Duration) {
        let active = self.active_sandbox();
        active.app_state.coordinator.mark_shutting_down();
        active.app_state.coordinator.drain(max_wait).await;
        let retired: Vec<Arc<LabSandbox>> = {
            let mut guard = self
                .retired_sandboxes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *guard)
        };
        for sb in retired {
            sb.app_state.coordinator.mark_shutting_down();
            sb.app_state.coordinator.drain(max_wait).await;
        }
    }

    pub fn switch_scenario(&self, scenario: ScenarioId) -> Result<LabStateSnapshot, String> {
        let fresh = Arc::new(LabSandbox::seed(
            scenario,
            &self.lab_base_url,
            &self.ui_bind_addr,
            self.default_locale,
            self.default_theme,
        )?);
        let previous = {
            let mut guard = self.sandbox.write().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *guard, fresh)
        };
        if previous.app_state.coordinator.running_jobs_count() > 0
            || Arc::strong_count(&previous) > 1
        {
            self.retired_sandboxes
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(previous);
        }
        self.prune_idle_retired_sandboxes();
        Ok(self.snapshot())
    }

    pub fn record_sink_event(&self, channel: &str, method: &str, path: &str, body: &str) -> u64 {
        let id = self.sink_seq.fetch_add(1, Ordering::Relaxed);
        let preview = truncate_utf8(body.trim(), MAX_PREVIEW_BYTES);
        let ev = CapturedSinkEvent {
            id,
            timestamp_utc: Utc::now(),
            channel: channel.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            body_preview: preview,
        };
        let mut guard = self.sink_events.lock().unwrap_or_else(|p| p.into_inner());
        if guard.len() >= MAX_SINK_EVENTS {
            guard.pop_front();
        }
        guard.push_back(ev);
        id
    }

    pub fn clear_sink(&self) {
        let mut guard = self.sink_events.lock().unwrap_or_else(|p| p.into_inner());
        guard.clear();
    }

    #[must_use]
    pub fn snapshot(&self) -> LabStateSnapshot {
        let sb = self.sandbox.read().unwrap_or_else(|p| p.into_inner());
        let (worm_total_files, worm_part_files) = sb.count_worm_files();
        let active_backups = sb
            .app_state
            .catalog
            .lock()
            .ok()
            .and_then(|c| c.active_storage_totals().ok())
            .map_or(0, |(cnt, _)| cnt);
        let sink_events = self
            .sink_events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .rev()
            .cloned()
            .collect();
        LabStateSnapshot {
            scenario: sb.scenario,
            ui_base_url: self.ui_base_url.clone(),
            lab_base_url: self.lab_base_url.clone(),
            config_path: sb.cfg_path.display().to_string(),
            data_dir: sb.data_dir.display().to_string(),
            worm_dir: sb.worm_dir.display().to_string(),
            worm_total_files,
            worm_part_files,
            active_backups,
            admin_auth_enabled: sb.admin_token.is_some(),
            admin_token_hint: sb.admin_token.clone(),
            archive_password_hint: sb.archive_password_hint.clone(),
            scenarios: ScenarioId::ALL.iter().map(|s| s.meta()).collect(),
            sink_events,
        }
    }

    pub fn render_cli_status(&self, locale: Locale) -> Result<String, String> {
        let sb = self.sandbox.read().unwrap_or_else(|p| p.into_inner());
        let cfg = sb
            .app_state
            .config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let report = collect_daemon_status(&cfg, Utc::now(), locale)
            .map_err(|e| format!("collect status: {e}"))?;
        Ok(render_status_text(&report, &sb.cfg_path, locale))
    }
}

/// Builds the live UI server router that forwards every request to the active `db2wormd` Router.
pub fn build_ui_proxy_router(controller: Arc<LabController>) -> Router {
    Router::new()
        .fallback(forward_to_active_ui)
        .with_state(controller)
}

async fn forward_to_active_ui(
    State(controller): State<Arc<LabController>>,
    req: Request,
) -> Response {
    // Retain an owning `Arc<LabSandbox>` lease across the full request lifecycle so a concurrent
    // scenario switch never deletes the `TempDir` backing an in-flight UI request.
    let sandbox_lease = controller.active_sandbox();
    let router = sandbox_lease.ui_router.clone();
    let resp = match router.oneshot(req).await {
        Ok(resp) => resp,
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Lab UI dispatch error: {err}"),
        )
            .into_response(),
    };
    drop(sandbox_lease);
    controller.prune_idle_retired_sandboxes();
    resp
}

/// Builds the Lab Control Panel + live Notification Sink router (loopback-only).
pub fn build_lab_control_router(controller: Arc<LabController>) -> Router {
    Router::new()
        .route("/", get(lab_panel_html_handler))
        .route("/api/lab/state", get(lab_state_handler))
        .route("/api/lab/status-cli", get(lab_status_cli_handler))
        .route("/api/lab/scenario", post(switch_scenario_handler))
        .route("/api/lab/inject/backup", post(inject_backup_handler))
        .route("/api/lab/inject/lsn-gap", post(inject_lsn_gap_handler))
        .route("/api/lab/inject/worm-part", post(inject_worm_part_handler))
        .route(
            "/api/lab/inject/restore-test",
            post(inject_restore_test_handler),
        )
        .route("/api/lab/inject/standby", post(inject_standby_handler))
        .route("/api/lab/inject/transfer", post(inject_transfer_handler))
        .route("/api/lab/inject/alert", post(inject_alert_handler))
        .route("/api/lab/sink/clear", post(clear_sink_handler))
        .route("/sink/webhook", post(sink_webhook_handler))
        .route(
            "/sink/telegram/{bot_token}/sendMessage",
            post(sink_telegram_handler),
        )
        .route("/sink/dms", get(sink_dms_handler).post(sink_dms_handler))
        .layer(DefaultBodyLimit::max(MAX_LAB_BODY_BYTES))
        .layer(middleware::from_fn(lab_security_headers))
        .with_state(controller)
}

async fn lab_security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
        ),
    );
    resp
}

fn check_same_origin(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Cross-site lab mutation blocked (Sec-Fetch-Site: {site})"),
        ));
    }
    if let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && !origin.is_empty()
        && let Some(host) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    {
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap_or(origin)
            .trim_end_matches('/');
        if !origin_host.eq_ignore_ascii_case(host) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("Cross-origin lab mutation blocked (Origin: {origin})"),
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Default, Deserialize)]
struct PanelQuery {
    lang: Option<String>,
    theme: Option<String>,
}

async fn lab_panel_html_handler(
    State(controller): State<Arc<LabController>>,
    Query(q): Query<PanelQuery>,
) -> Html<String> {
    let locale = q
        .lang
        .as_deref()
        .map(Locale::parse_or_default)
        .unwrap_or(controller.default_locale);
    let theme = q
        .theme
        .as_deref()
        .map(Theme::parse_or_default)
        .unwrap_or(controller.default_theme);
    let snap = controller.snapshot();
    let cli_out = controller
        .render_cli_status(locale)
        .unwrap_or_else(|e| format!("Error rendering status: {e}"));
    Html(render_lab_panel_html(&snap, &cli_out, locale, theme))
}

async fn lab_state_handler(State(controller): State<Arc<LabController>>) -> Json<LabStateSnapshot> {
    Json(controller.snapshot())
}

async fn lab_status_cli_handler(
    State(controller): State<Arc<LabController>>,
    Query(q): Query<PanelQuery>,
) -> Response {
    let locale = q
        .lang
        .as_deref()
        .map(Locale::parse_or_default)
        .unwrap_or(controller.default_locale);
    match controller.render_cli_status(locale) {
        Ok(txt) => (StatusCode::OK, txt).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct SwitchScenarioPayload {
    scenario: String,
}

async fn switch_scenario_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<SwitchScenarioPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let scenario = match ScenarioId::parse(&payload.scenario) {
        Ok(s) => s,
        Err(msg) => return (StatusCode::BAD_REQUEST, msg).into_response(),
    };
    match controller.switch_scenario(scenario) {
        Ok(snap) => (StatusCode::OK, Json(snap)).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct InjectBackupPayload {
    database: String,
    kind: String,
}

async fn inject_backup_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<InjectBackupPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let kind = match payload.kind.trim().to_ascii_uppercase().as_str() {
        "FULL" => BackupKind::Full,
        "DIFF" => BackupKind::Diff,
        "LOG" => BackupKind::Log,
        other => {
            return (
                StatusCode::BAD_REQUEST,
                format!("Unsupported kind '{other}' (expected FULL, DIFF, or LOG)"),
            )
                .into_response();
        }
    };
    let res = {
        let sb = controller.sandbox.read().unwrap_or_else(|p| p.into_inner());
        sb.inject_backup(&payload.database, kind)
    };
    match res {
        Ok(rel) => Json(serde_json::json!({ "ok": true, "path": rel })).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct InjectDbPayload {
    database: String,
}

async fn inject_lsn_gap_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<InjectDbPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let res = {
        let sb = controller.sandbox.read().unwrap_or_else(|p| p.into_inner());
        sb.inject_lsn_gap(&payload.database)
    };
    match res {
        Ok(rel) => Json(serde_json::json!({ "ok": true, "path": rel })).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct InjectPartPayload {
    database: String,
    tier: String,
}

async fn inject_worm_part_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<InjectPartPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let res = {
        let sb = controller.sandbox.read().unwrap_or_else(|p| p.into_inner());
        sb.inject_worm_part(&payload.database, &payload.tier)
    };
    match res {
        Ok(rel) => Json(serde_json::json!({ "ok": true, "path": rel })).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct InjectRestoreTestPayload {
    database: String,
    passed: bool,
}

async fn inject_restore_test_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<InjectRestoreTestPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let res = {
        let sb = controller.sandbox.read().unwrap_or_else(|p| p.into_inner());
        sb.inject_restore_test(&payload.database, payload.passed)
    };
    match res {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct InjectStandbyPayload {
    database: String,
    healthy: bool,
}

async fn inject_standby_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<InjectStandbyPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let res = {
        let sb = controller.sandbox.read().unwrap_or_else(|p| p.into_inner());
        sb.inject_standby_state(&payload.database, payload.healthy)
    };
    match res {
        Ok(()) => Json(serde_json::json!({ "ok": true })).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct InjectTransferPayload {
    database: String,
    mode: String,
    duration_secs: Option<u64>,
}

async fn inject_transfer_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<InjectTransferPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let dur = payload.duration_secs.unwrap_or(15);
    let res = {
        let sb = controller.sandbox.read().unwrap_or_else(|p| p.into_inner());
        sb.inject_active_transfer(&payload.database, &payload.mode, dur)
    };
    match res {
        Ok(op_id) => Json(serde_json::json!({
            "ok": true,
            "operation_id": op_id.to_string(),
            "mode": payload.mode,
        }))
        .into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct InjectAlertPayload {
    severity: Option<String>,
    title: Option<String>,
    body: Option<String>,
    ping_dms: Option<bool>,
}

async fn inject_alert_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
    Json(payload): Json<InjectAlertPayload>,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    let (mut notify_cfg, data_dir) = {
        let sb = controller.sandbox.read().unwrap_or_else(|p| p.into_inner());
        let cfg = sb
            .app_state
            .config
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        (cfg.notify.clone(), sb.data_dir.clone())
    };
    if let Some(ref mut tg) = notify_cfg.telegram
        && tg.bot_token.is_none()
    {
        tg.bot_token = resolve_secret(&data_dir, &tg.bot_token_env);
    }
    let notifier = match Notifier::new(notify_cfg) {
        Ok(n) => n,
        Err(err) => return (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
    };
    let op_id = OperationId::new();
    let msg = NotificationMessage {
        operation_id: op_id,
        severity: payload.severity.unwrap_or_else(|| "WARNING".to_string()),
        title: payload
            .title
            .unwrap_or_else(|| "DB2WORM Lab Simulated Alert".to_string()),
        body: payload.body.unwrap_or_else(|| {
            "Synthetic verification alert dispatched from db2worm-lab through db2worm-notify."
                .to_string()
        }),
    };
    let report = notifier.dispatch_report(&msg).await;
    let dms_ok = if payload.ping_dms.unwrap_or(true) {
        notifier.ping_dead_man_switch(op_id).await.unwrap_or(false)
    } else {
        false
    };
    Json(serde_json::json!({
        "ok": report.errors.is_empty(),
        "delivered": report.delivered_count,
        "dms_pinged": dms_ok,
        "errors": report.errors.iter().map(ToString::to_string).collect::<Vec<_>>(),
    }))
    .into_response()
}

async fn clear_sink_handler(
    State(controller): State<Arc<LabController>>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = check_same_origin(&headers) {
        return err.into_response();
    }
    controller.clear_sink();
    Json(serde_json::json!({ "ok": true })).into_response()
}

async fn sink_webhook_handler(
    State(controller): State<Arc<LabController>>,
    body: String,
) -> Json<serde_json::Value> {
    let id = controller.record_sink_event("webhook", "POST", "/sink/webhook", &body);
    Json(serde_json::json!({ "received": true, "event_id": id }))
}

async fn sink_telegram_handler(
    State(controller): State<Arc<LabController>>,
    body: String,
) -> Json<serde_json::Value> {
    // Deliberately redact the path token segment so mock bot tokens are never stored.
    let id = controller.record_sink_event(
        "telegram",
        "POST",
        "/sink/telegram/[REDACTED]/sendMessage",
        &body,
    );
    Json(serde_json::json!({ "ok": true, "result": { "message_id": id } }))
}

async fn sink_dms_handler(
    State(controller): State<Arc<LabController>>,
    req: Request,
) -> Json<serde_json::Value> {
    let method = req.method().as_str().to_string();
    let path = req.uri().to_string();
    let id = controller.record_sink_event("dead_man_switch", &method, &path, "heartbeat ping");
    Json(serde_json::json!({ "ok": true, "event_id": id }))
}

fn truncate_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &raw[..end])
}

fn append_query_preserving_hash(path: &str, lang: &str, theme: &str) -> String {
    let (base, frag) = match path.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (path, None),
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    match frag {
        Some(f) => format!("{base}{sep}lang={lang}&theme={theme}#{f}"),
        None => format!("{base}{sep}lang={lang}&theme={theme}"),
    }
}

fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_lab_panel_html(
    snap: &LabStateSnapshot,
    cli_status: &str,
    locale: Locale,
    theme: Theme,
) -> String {
    let is_de = locale == Locale::De;
    let is_dark = theme == Theme::Dark;
    let (bg, card, text, muted, border, accent, btn_bg, ok_fg, ok_bg) = if is_dark {
        (
            "#0f172a",
            "#1e293b",
            "#f1f5f9",
            "#94a3b8",
            "#334155",
            "#38bdf8",
            "#1d4ed8",
            "#34d399",
            "rgba(52,211,153,0.16)",
        )
    } else {
        (
            "#f8fafc",
            "#ffffff",
            "#0f172a",
            "#475569",
            "#e2e8f0",
            "#0284c7",
            "#0369a1",
            "#047857",
            "rgba(4,120,87,0.12)",
        )
    };
    let ui_base = html_escape(&snap.ui_base_url);
    let lang_q = if is_de { "de" } else { "en" };
    let theme_q = if is_dark { "dark" } else { "light" };
    let next_lang = if is_de { "en" } else { "de" };
    let next_theme = if is_dark { "light" } else { "dark" };

    let mut scenario_cards = String::new();
    for s in &snap.scenarios {
        let active = s.id == snap.scenario;
        let title = if is_de { s.title_de } else { s.title_en };
        let summary = if is_de { s.summary_de } else { s.summary_en };
        let badge = if active {
            if is_de {
                "<span class=\"pill ok\">AKTIV</span>"
            } else {
                "<span class=\"pill ok\">ACTIVE</span>"
            }
        } else {
            ""
        };
        let btn_label = if is_de { "Laden" } else { "Load Scenario" };
        let rec_url = append_query_preserving_hash(s.recommended_path, lang_q, theme_q);
        let _ = write!(
            scenario_cards,
            r#"<div class="card scenario{cls}">
  <div class="row"><strong>{title}</strong>{badge}</div>
  <p class="muted">{summary}</p>
  <div class="row">
    <button class="btn" onclick="switchScenario('{id}')">{btn_label}</button>
    <a class="link" href="{ui}{rec_url}" target="_blank" rel="noopener">{open_lbl} →</a>
  </div>
</div>"#,
            cls = if active { " active" } else { "" },
            title = html_escape(title),
            badge = badge,
            summary = html_escape(summary),
            id = s.id.as_str(),
            btn_label = btn_label,
            ui = ui_base,
            rec_url = html_escape(&rec_url),
            open_lbl = if is_de {
                "In Web-UI öffnen"
            } else {
                "Open in Web UI"
            }
        );
    }

    let mut sink_rows = String::new();
    if snap.sink_events.is_empty() {
        let empty_msg = if is_de {
            "Noch keine Webhook-, Telegram- oder Dead-Man's-Switch-Ereignisse empfangen."
        } else {
            "No webhook, Telegram, or dead-man's-switch events captured yet."
        };
        let _ = write!(sink_rows, "<p class=\"muted\">{empty_msg}</p>");
    } else {
        for ev in &snap.sink_events {
            let _ = write!(
                sink_rows,
                "<div class=\"sink-item\"><div class=\"row\"><span class=\"pill\">{ch}</span><code>{m} {p}</code><span class=\"muted\">{ts}</span></div><pre>{body}</pre></div>",
                ch = html_escape(&ev.channel),
                m = html_escape(&ev.method),
                p = html_escape(&ev.path),
                ts = html_escape(&ev.timestamp_utc.format("%H:%M:%S UTC").to_string()),
                body = html_escape(&ev.body_preview),
            );
        }
    }

    let mut hint_banners = String::new();
    if let Some(tok) = &snap.admin_token_hint {
        let _ = write!(
            hint_banners,
            "<div class=\"banner\"><strong>{}</strong> <code>{}</code></div>",
            if is_de {
                "Demo Admin-Token (nur Labor):"
            } else {
                "Demo Admin Token (lab only):"
            },
            html_escape(tok)
        );
    }
    if let Some(pw) = &snap.archive_password_hint {
        let _ = write!(
            hint_banners,
            "<div class=\"banner\"><strong>{}</strong> <code>{}</code> <span class=\"muted\">({})</span></div>",
            if is_de {
                "Demo Archiv-Passwort DB2WORM_7Z_PASSWORD (nur Labor):"
            } else {
                "Demo Archive Password DB2WORM_7Z_PASSWORD (lab only):"
            },
            html_escape(pw),
            if is_de {
                "für Key-Verifier in Einstellungen / Assistent 1"
            } else {
                "for Recovery-Key Verifier in Settings / Wizard 1"
            }
        );
    }

    format!(
        r#"<!doctype html>
<html lang="{lang_q}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DB2WORM Lab — Interactive Dev &amp; QA Harness</title>
<style>
:root{{--bg:{bg};--card:{card};--text:{text};--muted:{muted};--border:{border};--accent:{accent};--btn-bg:{btn_bg};--ok-fg:{ok_fg};--ok-bg:{ok_bg};}}
*{{box-sizing:border-box;}}
body{{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);line-height:1.45;}}
header{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;padding:16px 24px;border-bottom:1px solid var(--border);background:var(--card);}}
main{{max-width:1280px;margin:0 auto;padding:20px 24px 48px;display:grid;gap:20px;}}
.grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:14px;}}
.two-col{{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:16px;}}
@media (max-width:680px){{.grid,.two-col{{grid-template-columns:1fr;}}}}
.card{{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 16px;display:flex;flex-direction:column;gap:8px;}}
.card.active{{border-color:var(--accent);box-shadow:0 0 0 2px color-mix(in srgb,var(--accent) 25%,transparent);}}
.row{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;}}
.nav-links{{display:flex;flex-wrap:wrap;gap:8px;}}
.btn,a.btn-link{{display:inline-flex;align-items:center;gap:6px;padding:7px 12px;border-radius:7px;border:1px solid var(--border);background:var(--btn-bg);color:#fff;font-weight:600;font-size:13px;text-decoration:none;cursor:pointer;}}
.btn.sec,a.btn-link.sec{{background:transparent;color:var(--text);}}
.btn.warn{{background:#b45309;}}
.btn.danger{{background:#dc2626;}}
.pill{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;background:color-mix(in srgb,var(--accent) 18%,transparent);color:var(--accent);}}
.pill.ok{{background:var(--ok-bg);color:var(--ok-fg);}}
.muted{{color:var(--muted);font-size:13px;margin:0;}}
.link{{color:var(--accent);font-size:13px;font-weight:600;text-decoration:none;}}
.banner{{padding:10px 14px;border-radius:8px;border:1px solid #f59e0b;background:#f59e0b18;font-size:13px;}}
pre{{margin:0;padding:12px;border-radius:8px;background:#020617;color:#e2e8f0;font-size:12px;overflow-x:auto;white-space:pre-wrap;}}
input,select{{padding:6px 10px;border-radius:6px;border:1px solid var(--border);background:var(--bg);color:var(--text);font-size:13px;}}
.sink-item{{border-top:1px solid var(--border);padding-top:8px;margin-top:8px;display:flex;flex-direction:column;gap:6px;}}
#toast{{font-size:13px;font-weight:600;color:var(--accent);min-height:20px;}}
</style>
</head>
<body>
<header>
  <div>
    <strong>DB2WORM Lab</strong>
    <span class="pill">{scen}</span>
    <span class="muted">· UI: <a class="link" href="{ui_base}/?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">{ui_base}</a></span>
  </div>
  <div class="nav-links">
    <a class="btn-link sec" href="/?lang={next_lang}&theme={theme_q}">{lang_toggle}</a>
    <a class="btn-link sec" href="/?lang={lang_q}&theme={next_theme}">{theme_toggle}</a>
    <a class="btn-link" href="{ui_base}/?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">{open_ui}</a>
  </div>
</header>
<main>
  {hint_banners}
  <section class="card">
    <div class="row">
      <strong>{quick_title}</strong>
      <span class="muted">{stats_line}</span>
    </div>
    <div class="nav-links">
      <a class="btn-link sec" href="{ui_base}/?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">Dashboard (/)</a>
      <a class="btn-link sec" href="{ui_base}/setup?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">Setup Wizards (/setup)</a>
      <a class="btn-link sec" href="{ui_base}/backup-jobs?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">Backup Jobs (/backup-jobs)</a>
      <a class="btn-link sec" href="{ui_base}/restore?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">Restore &amp; Standby (/restore)</a>
      <a class="btn-link sec" href="{ui_base}/history?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">Audit History (/history)</a>
      <a class="btn-link sec" href="{ui_base}/settings?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">Settings (/settings)</a>
      <a class="btn-link sec" href="{ui_base}/login?lang={lang_q}&theme={theme_q}" target="_blank" rel="noopener">Login (/login)</a>
    </div>
    <div id="toast" aria-live="polite"></div>
  </section>

  <section>
    <h2 style="margin:0 0 10px;font-size:16px;">{scenarios_title}</h2>
    <div class="grid">{scenario_cards}</div>
  </section>

  <section class="two-col">
    <div class="card">
      <strong>{inject_title}</strong>
      <p class="muted">{inject_hint}</p>
      <div class="row">
        <label>DB <input id="inj-db" value="eazybusiness" size="16"></label>
        <select id="inj-kind"><option value="FULL">FULL</option><option value="DIFF">DIFF</option><option value="LOG" selected>LOG</option></select>
        <button class="btn" onclick="injectBackup()">{btn_inj_backup}</button>
      </div>
      <div class="nav-links">
        <button class="btn warn" onclick="postLab('/api/lab/inject/lsn-gap',{{database:dbVal()}})">{btn_gap}</button>
        <button class="btn warn" onclick="postLab('/api/lab/inject/worm-part',{{database:dbVal(),tier:'LOG'}})">{btn_part}</button>
        <button class="btn" onclick="postLab('/api/lab/inject/restore-test',{{database:dbVal(),passed:true}})">CHECKDB PASS</button>
        <button class="btn danger" onclick="postLab('/api/lab/inject/restore-test',{{database:dbVal(),passed:false}})">CHECKDB FAIL</button>
        <button class="btn sec" onclick="postLab('/api/lab/inject/standby',{{database:dbVal(),healthy:true}})">Standby OK</button>
        <button class="btn danger" onclick="postLab('/api/lab/inject/standby',{{database:dbVal(),healthy:false}})">Standby Corrupt</button>
        <button class="btn" onclick="postLab('/api/lab/inject/transfer',{{database:dbVal(),mode:'direct',duration_secs:20}})">{btn_tr_direct}</button>
        <button class="btn warn" onclick="postLab('/api/lab/inject/transfer',{{database:dbVal(),mode:'derp',duration_secs:20}})">{btn_tr_derp}</button>
        <button class="btn danger" onclick="postLab('/api/lab/inject/transfer',{{database:dbVal(),mode:'stalled',duration_secs:25}})">{btn_tr_stall}</button>
        <button class="btn" onclick="postLab('/api/lab/inject/alert',{{severity:'WARNING',ping_dms:true}})">{btn_alert}</button>
      </div>
    </div>
    <div class="card">
      <div class="row">
        <strong>{sink_title} ({sink_cnt})</strong>
        <button class="btn sec" onclick="postLab('/api/lab/sink/clear',{{}})">{btn_clear}</button>
      </div>
      <div>{sink_rows}</div>
    </div>
  </section>

  <section class="card">
    <div class="row">
      <strong>{cli_title}</strong>
      <span class="muted"><code>db2wormd status --config {cfg_esc} --lang {lang_q}</code></span>
    </div>
    <pre>{cli_esc}</pre>
  </section>
</main>
<script>
function dbVal(){{return document.getElementById('inj-db').value.trim()||'eazybusiness';}}
async function postLab(url,payload){{
  const t=document.getElementById('toast');
  t.textContent='Running...';
  const r=await fetch(url,{{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify(payload)}});
  const txt=await r.text();
  t.textContent=r.ok?'OK: '+txt:'Error ('+r.status+'): '+txt;
  if(r.ok)setTimeout(()=>location.reload(),350);
}}
function switchScenario(id){{postLab('/api/lab/scenario',{{scenario:id}});}}
function injectBackup(){{postLab('/api/lab/inject/backup',{{database:dbVal(),kind:document.getElementById('inj-kind').value}});}}
</script>
</body>
</html>"#,
        scen = snap.scenario.as_str(),
        lang_toggle = if is_de { "English" } else { "Deutsch" },
        theme_toggle = if is_dark { "Light" } else { "Dark" },
        open_ui = if is_de {
            "Web-UI öffnen"
        } else {
            "Open Live Web UI"
        },
        quick_title = if is_de {
            "Live-Ansichten der echten DB2WORM Web-UI"
        } else {
            "Quick-Launch Real DB2WORM Web UI Views"
        },
        stats_line = format_args!(
            "Backups: {} · WORM Files: {} (.part: {})",
            snap.active_backups, snap.worm_total_files, snap.worm_part_files
        ),
        scenarios_title = if is_de {
            "Szenario-Presets (1-Klick-Umschaltung)"
        } else {
            "1-Click Scenario Presets"
        },
        inject_title = if is_de {
            "Live-Event-Simulatoren"
        } else {
            "Live Event Injectors"
        },
        inject_hint = if is_de {
            "Verändert die laufende Sandbox (WORM-Speicher, SQLite-Katalog, Standby-Status & Benachrichtigungen) direkt ohne Neustart."
        } else {
            "Mutates the live sandbox (WORM storage, SQLite catalog, standby state & alert pipeline) without restarting."
        },
        btn_inj_backup = if is_de {
            "Backup injizieren"
        } else {
            "Inject Backup"
        },
        btn_gap = if is_de {
            "LSN-Lücke injizieren"
        } else {
            "Inject LSN Gap"
        },
        btn_part = if is_de {
            "Gesperrte .part-Datei"
        } else {
            "Inject WORM .part"
        },
        btn_tr_direct = if is_de {
            "Live-Upload (Direct)"
        } else {
            "Live Upload (Direct)"
        },
        btn_tr_derp = if is_de {
            "Live-Upload (DERP)"
        } else {
            "Live Upload (DERP)"
        },
        btn_tr_stall = if is_de {
            "Live-Upload (Stockt)"
        } else {
            "Live Upload (Stalled)"
        },
        btn_alert = if is_de {
            "Live-Alarm an Sink senden"
        } else {
            "Send Live Alert -> Sink"
        },
        sink_title = if is_de {
            "Live-Benachrichtigungs-Sink (Webhook / Telegram / DMS)"
        } else {
            "Live Notification Sink (Webhook / Telegram / DMS)"
        },
        sink_cnt = snap.sink_events.len(),
        btn_clear = if is_de { "Leeren" } else { "Clear" },
        cli_title = if is_de {
            "Headless-Linux-Konsole (db2wormd status)"
        } else {
            "Headless Linux Console Output (db2wormd status)"
        },
        cfg_esc = html_escape(&snap.config_path),
        cli_esc = html_escape(cli_status),
    )
}
