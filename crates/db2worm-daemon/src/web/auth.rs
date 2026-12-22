use super::*;

/// Dispatches a throttled external security alert (Webhook / Telegram / SMTP) when repeated
/// failed login or API token attempts hit the brute-force threshold (at most once per 5 minutes).
pub(super) fn maybe_dispatch_auth_brute_force_alert(
    state: &AppState,
    channel: &'static str,
    failures: usize,
) {
    if failures < LOGIN_RATE_LIMIT_MAX_FAILURES || !state.try_claim_auth_alert_slot() {
        return;
    }
    let op_id = OperationId::new();
    let cfg = state.config_arc();
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::failure(
            op_id,
            "auth.brute_force_alert",
            "E_AUTH_BRUTE_FORCE",
            format!(
                "Triggered security alert after {failures} failed {channel} auth attempts within 5 minutes"
            ),
        ));
    }
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let cfg_for_hydrate = Arc::clone(&cfg);
            let Ok(notify_cfg) = tokio::task::spawn_blocking(move || {
                crate::executor::hydrated_notify_config(&cfg_for_hydrate)
            })
            .await
            else {
                return;
            };
            let Ok(notifier) = Notifier::new(notify_cfg) else {
                return;
            };
            if !notifier.has_alert_channels() {
                return;
            }
            let _ = notifier
                .dispatch_report(&NotificationMessage {
                    operation_id: op_id,
                    severity: "CRITICAL".to_string(),
                    title: format!(
                        "DB2WORM Security Alert: repeated failed logins on '{}'",
                        cfg.server.server_name
                    ),
                    body: format!(
                        "Rate limit tripped after {failures} failed {channel} authentication attempts within 5 minutes on bind '{}'. Check audit logs (op={op_id}) and verify Tailscale ACLs / admin token.",
                        cfg.bind_addr
                    ),
                })
                .await;
        });
    }
}

pub(super) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn extract_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = raw.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k == cookie_name
            {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

pub(super) fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    extract_cookie_value(headers, SESSION_COOKIE_NAME)
}

pub(super) fn append_ui_pref_cookies(
    resp: &mut Response,
    locale: Option<Locale>,
    theme: Option<Theme>,
) {
    if let Some(t) = theme {
        let val = format!(
            "{THEME_COOKIE_NAME}={}; Path=/; SameSite=Lax; Max-Age=31536000",
            t.as_str()
        );
        if let Ok(hv) = HeaderValue::from_str(&val) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    if let Some(l) = locale {
        let val = format!(
            "{LANG_COOKIE_NAME}={}; Path=/; SameSite=Lax; Max-Age=31536000",
            l.code()
        );
        if let Ok(hv) = HeaderValue::from_str(&val) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
}

pub(super) fn request_is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|raw| {
            raw.split(',')
                .next()
                .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
        })
}

pub(super) fn canonical_ip_key(ip: IpAddr) -> String {
    ip.to_canonical().to_string()
}

/// Derives a bounded rate-limit bucket key per client IP (`ConnectInfo<SocketAddr>`).
/// Only trusts `X-Forwarded-For` (rightmost valid IP) or `X-Real-IP` when the immediate peer
/// (or bind address when `ConnectInfo` is absent in unit tests) is loopback behind a trusted
/// local reverse proxy such as `tailscale serve` (#57).
pub(super) fn extract_client_rate_limit_key(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> String {
    let trust_forwarded = is_loopback_bind(&state.config_arc().bind_addr)
        && peer_ip.is_none_or(|ip| ip.is_loopback());
    if trust_forwarded {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(ip) = xff
                .split(',')
                .rev()
                .find_map(|part| part.trim().parse::<IpAddr>().ok())
        {
            return canonical_ip_key(ip);
        }
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return canonical_ip_key(real_ip);
        }
    }
    peer_ip
        .map(canonical_ip_key)
        .unwrap_or_else(|| "local".to_string())
}

pub(super) fn verify_admin_token(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    verify_admin_token_with_peer(state, headers, None)
}

pub(super) fn verify_admin_token_with_peer(
    state: &AppState,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> Result<(), (StatusCode, String)> {
    let Some(expected) = state.admin_token.as_deref() else {
        return Ok(());
    };
    if extract_session_cookie(headers).is_some_and(|tok| state.is_valid_session_token(&tok)) {
        return Ok(());
    }
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer ").map(str::trim))
        .or_else(|| {
            headers
                .get("x-db2worm-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
        });
    if let Some(tok) = supplied {
        let client_key = extract_client_rate_limit_key(state, headers, peer_ip);
        // Enforce per-client-IP rate limit BEFORE comparing the token so attackers cannot
        // brute-force at wire speed after tripping the lockout threshold (#57).
        if state.is_login_rate_limited(&client_key) {
            if state.should_record_rate_limit_audit(&client_key)
                && let Ok(cat) = state.catalog.lock()
            {
                let _ = cat.record_audit_event(&AuditEvent::failure(
                    OperationId::new(),
                    "auth.rate_limited",
                    "E_RATE_LIMITED",
                    format!(
                        "API token authentication blocked by brute-force rate limit (client={client_key})"
                    ),
                ));
            }
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "Too many failed authentication attempts. Please wait 5 minutes.".to_string(),
            ));
        }
        if constant_time_eq(tok.as_bytes(), expected.as_bytes()) {
            state.clear_login_failures(&client_key);
            return Ok(());
        }
        let failures = state.record_login_failure(&client_key);
        if let Ok(cat) = state.catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "auth.token_rejected",
                "E_UNAUTHORIZED",
                format!("Rejected invalid API Bearer/X-DB2WORM-Token header (client={client_key})"),
            ));
        }
        maybe_dispatch_auth_brute_force_alert(state, "API token", failures);
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "Unauthorized: valid DB2WORM_ADMIN_TOKEN required (#47, #91)".to_string(),
    ))
}

pub(super) fn render_login_html(
    error_msg: Option<&str>,
    locale: Locale,
    theme: Theme,
    next_path: &str,
) -> String {
    let is_dark = theme == Theme::Dark;
    let is_de = locale == Locale::De;
    let escaped_next = html_escape(&sanitize_login_next_path(Some(next_path)));
    let (bg, card_bg, border, text, muted, input_bg, input_border, err_bg, err_fg, err_border) =
        if is_dark {
            (
                "#0f172a", "#1e293b", "#334155", "#f1f5f9", "#94a3b8", "#0f172a", "#475569",
                "#450a0a", "#fecaca", "#7f1d1d",
            )
        } else {
            (
                "#f8fafc", "#ffffff", "#e2e8f0", "#0f172a", "#475569", "#ffffff", "#cbd5e1",
                "#fef2f2", "#b91c1c", "#fecaca",
            )
        };
    let err_block = error_msg.map_or_else(String::new, |msg| {
        let escaped = html_escape(msg);
        format!(
            r#"<div style="background:{err_bg};color:{err_fg};border:1px solid {err_border};padding:10px 12px;border-radius:8px;margin-bottom:14px;font-size:13px;">{escaped}</div>"#
        )
    });
    let (title, subtitle, label, btn) = if is_de {
        (
            "DB2WORM Admin-Anmeldung",
            "Gib das konfigurierte Admin-Token ein (<code>DB2WORM_ADMIN_TOKEN</code> oder <code>db2wormd auth set</code>), um die Oberfläche freizuschalten.",
            "Admin-Token",
            "Anmelden",
        )
    } else {
        (
            "DB2WORM Admin Login",
            "Enter the configured admin token (<code>DB2WORM_ADMIN_TOKEN</code> or <code>db2wormd auth set</code>) to unlock the Web UI.",
            "Admin Token",
            "Sign In",
        )
    };
    let lang = locale.code();
    let theme_str = theme.as_str();
    format!(
        r#"<!DOCTYPE html>
<html lang="{lang}" data-theme="{theme_str}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="{theme_str}" />
  <title>DB2WORM — {title}</title>
  <link rel="icon" href="data:," />
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:{bg};color:{text};display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px;">
  <main style="background:{card_bg};border:1px solid {border};border-radius:12px;padding:28px;max-width:420px;width:100%;box-shadow:0 4px 20px rgba(15,23,42,.12);">
    <h1 style="margin:0 0 6px;font-size:20px;">{title}</h1>
    <p style="margin:0 0 18px;font-size:13px;color:{muted};">{subtitle}</p>
    {err_block}
    <form method="post" action="/login">
      <input type="hidden" name="next" value="{escaped_next}" />
      <label for="token" style="display:block;font-size:13px;font-weight:600;margin-bottom:6px;">{label}</label>
      <input id="token" name="token" type="password" autocomplete="current-password" required style="width:100%;box-sizing:border-box;padding:10px 12px;background:{input_bg};color:{text};border:1px solid {input_border};border-radius:8px;font-size:14px;margin-bottom:14px;" />
      <button type="submit" style="width:100%;padding:10px 14px;background:#0f766e;color:#ffffff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;">{btn}</button>
    </form>
  </main>
</body>
</html>"#
    )
}

pub(super) async fn login_page_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<UiParams>,
) -> Response {
    let next_path = sanitize_login_next_path(params.next.as_deref());
    if state.admin_token.is_none() {
        return Redirect::to(&next_path).into_response();
    }
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, Some(&params));
    Html(render_login_html(None, locale, theme, &next_path)).into_response()
}

pub(super) async fn login_submit_handler(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::Extension<axum::extract::ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    // Enforce same-origin headers BEFORE rate-limit tracking so cross-site POSTs cannot
    // lock out legitimate operators or trigger false brute-force alert storms.
    if let Err(err) = verify_same_origin_headers(&state, &headers) {
        return err.into_response();
    }
    let next_path = sanitize_login_next_path(extract_urlencoded_field(&body, "next").as_deref());
    let Some(expected) = state.admin_token.as_deref() else {
        return Redirect::to(&next_path).into_response();
    };
    let cfg = state.config_arc();
    let (locale, theme) = resolve_ui_prefs(&cfg, &headers, None);
    let peer_ip = peer.map(|axum::Extension(ci)| ci.0.ip());
    let client_key = extract_client_rate_limit_key(&state, &headers, peer_ip);
    // Enforce per-client-IP rate limit BEFORE comparing the token (#57).
    if state.is_login_rate_limited(&client_key) {
        if state.should_record_rate_limit_audit(&client_key)
            && let Ok(cat) = state.catalog.lock()
        {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "auth.rate_limited",
                "E_RATE_LIMITED",
                format!("Web UI login blocked by brute-force rate limit (client={client_key})"),
            ));
        }
        let msg = if locale == Locale::De {
            "Zu viele fehlgeschlagene Anmeldeversuche. Bitte 5 Minuten warten."
        } else {
            "Too many failed login attempts. Please wait 5 minutes and try again."
        };
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(render_login_html(Some(msg), locale, theme, &next_path)),
        )
            .into_response();
    }
    let supplied = extract_urlencoded_field(&body, "token").unwrap_or_default();
    if !constant_time_eq(supplied.trim().as_bytes(), expected.as_bytes()) {
        let failures = state.record_login_failure(&client_key);
        if let Ok(cat) = state.catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "auth.login_failed",
                "E_UNAUTHORIZED",
                format!("Rejected invalid Web UI admin login attempt (client={client_key})"),
            ));
        }
        maybe_dispatch_auth_brute_force_alert(&state, "Web UI login", failures);
        let msg = if locale == Locale::De {
            "Ungültiges Admin-Token."
        } else {
            "Invalid admin token."
        };
        return (
            StatusCode::UNAUTHORIZED,
            Html(render_login_html(Some(msg), locale, theme, &next_path)),
        )
            .into_response();
    }
    state.clear_login_failures(&client_key);
    if let Ok(cat) = state.catalog.lock() {
        let _ = cat.record_audit_event(&AuditEvent::success(
            OperationId::new(),
            "auth.login",
            "Admin Web UI session authenticated",
        ));
    }
    let session = state.issue_session_token();
    let secure_attr = if request_is_https(&headers) {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={session}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{secure_attr}",
        SESSION_TOKEN_TTL.as_secs()
    );
    let mut resp = Redirect::to(&next_path).into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

pub(super) async fn logout_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let form_csrf = extract_urlencoded_field(&body, "csrf_token");
    if let Err(err) = verify_same_origin_headers(&state, &headers) {
        return err.into_response();
    }
    let supplied_csrf = headers
        .get("x-db2worm-csrf")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            form_csrf
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if !supplied_csrf
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes()))
    {
        return (
            StatusCode::FORBIDDEN,
            "CSRF validation failed on logout: missing or invalid csrf_token (#119)".to_string(),
        )
            .into_response();
    }
    if let Some(tok) = extract_session_cookie(&headers) {
        state.revoke_session_token(&tok);
    }
    let mut resp = Redirect::to("/login").into_response();
    let clear_cookie = if request_is_https(&headers) {
        "db2worm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0; Secure"
    } else {
        "db2worm_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
    };
    resp.headers_mut()
        .insert(header::SET_COOKIE, HeaderValue::from_static(clear_cookie));
    resp
}

/// Returns `true` when a request authority (`Host` header or HTTP/2 `:authority`) cannot have been
/// produced by DNS rebinding: IP literals and `localhost` never go through attacker-controlled DNS.
pub(super) fn is_rebinding_safe_authority(raw: &str) -> bool {
    let trimmed = raw.trim();
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        // Bracketed IPv6 literal with optional port: `[::1]:8742`.
        let Some((inner, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.starts_with(':') {
            return false;
        }
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    } else {
        trimmed.split_once(':').map_or(trimmed, |(h, _)| h)
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::Ipv4Addr>().is_ok()
}

/// Blocks DNS-rebinding access to an unauthenticated Web UI.
///
/// Without an admin token the loopback bind is the only access barrier, but a malicious website can
/// re-point its own DNS name to `127.0.0.1` and then counts as same-origin in the browser. Such
/// requests always carry the foreign name in `Host`, so only rebinding-safe authorities are served.
/// With an admin token configured, the token/session cookie (never sent to foreign names) protects
/// every route, so reverse proxies and Tailnet names keep working.
pub(super) fn verify_request_authority(
    state: &AppState,
    req: &Request,
) -> Result<(), (StatusCode, String)> {
    if state.admin_token.is_some() {
        return Ok(());
    }
    let mut authorities: Vec<&str> = Vec::new();
    for raw in req.headers().get_all(header::HOST) {
        // Undecodable bytes map to an empty (rejected) authority.
        authorities.push(raw.to_str().unwrap_or(""));
    }
    if let Some(authority) = req.uri().authority() {
        authorities.push(authority.as_str());
    }
    if authorities.iter().all(|a| is_rebinding_safe_authority(a)) {
        return Ok(());
    }
    let op_id = OperationId::new();
    tracing::warn!(operation_id = %op_id, "Rejected Web UI request with untrusted Host header");
    Err((
        StatusCode::MISDIRECTED_REQUEST,
        format!(
            "Rejected request: without an admin token the DB2WORM Web UI only answers to 'localhost' or an IP address. Next step: open http://localhost with the configured port, or set an admin token with `db2wormd auth set --generate` and restart DB2WORM to use a host name (op={op_id})."
        ),
    ))
}

pub(super) async fn security_and_auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if let Err(err) = verify_request_authority(&state, &req) {
        return err.into_response();
    }
    let query_lang = if req.method() == axum::http::Method::GET {
        req.uri()
            .query()
            .and_then(|q| extract_urlencoded_field(q, "lang"))
            .filter(|v| v.eq_ignore_ascii_case("en") || v.eq_ignore_ascii_case("de"))
            .map(|v| Locale::parse_or_default(&v))
    } else {
        None
    };
    let query_theme = if req.method() == axum::http::Method::GET {
        req.uri()
            .query()
            .and_then(|q| extract_urlencoded_field(q, "theme"))
            .filter(|v| v.eq_ignore_ascii_case("dark") || v.eq_ignore_ascii_case("light"))
            .map(|v| Theme::parse_or_default(&v))
    } else {
        None
    };
    let is_static_asset = {
        let p = req.uri().path();
        p == "/assets/app.css" || p == "/assets/app.js"
    };
    let is_public = {
        let p = req.uri().path();
        p == "/health" || p == "/login" || p == "/logout" || is_static_asset
    };
    let mut resp = if !is_public && state.admin_token.is_some() {
        let peer_ip = req
            .extensions()
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .map(|ci| ci.0.ip());
        if let Err((status, msg)) = verify_admin_token_with_peer(&state, req.headers(), peer_ip) {
            let p = req.uri().path();
            let wants_html = req
                .headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/html"))
                && !p.starts_with("/api/")
                && !p.starts_with("/export/")
                && !p.starts_with("/jobs/")
                && p != "/metrics";
            if wants_html && req.method() == axum::http::Method::GET {
                let cfg_snap = state.config_arc();
                let (locale, theme) = resolve_ui_prefs(&cfg_snap, req.headers(), None);
                let next_path =
                    sanitize_login_next_path(req.uri().path_and_query().map(|pq| pq.as_str()));
                (
                    status,
                    Html(render_login_html(None, locale, theme, &next_path)),
                )
                    .into_response()
            } else {
                (status, msg).into_response()
            }
        } else {
            next.run(req).await
        }
    } else {
        next.run(req).await
    };

    if query_lang.is_some() || query_theme.is_some() {
        append_ui_pref_cookies(&mut resp, query_lang, query_theme);
    }

    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    if !is_static_asset {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    resp
}

pub(super) fn verify_same_origin_headers(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, String)> {
    let sec_fetch_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    if let Some(site) = sec_fetch_site
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Cross-site mutating request blocked (Sec-Fetch-Site: {site}, #47)"),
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
        // Privacy modes (e.g. Microsoft Edge Tracking Prevention) or `no-referrer` contexts can
        // send `Origin: null` on same-origin mutating requests while still attaching the browser-
        // protected forbidden header `Sec-Fetch-Site: same-origin` (sandboxed iframes and cross-
        // site pages send `Sec-Fetch-Site: cross-site`). Allow `null` ONLY with explicit
        // `Sec-Fetch-Site: same-origin`; the 256-bit CSRF token check still applies unconditionally.
        if origin.eq_ignore_ascii_case("null")
            && sec_fetch_site.is_some_and(|s| s.eq_ignore_ascii_case("same-origin"))
        {
            return Ok(());
        }
        let origin_host = origin
            .strip_prefix("http://")
            .or_else(|| origin.strip_prefix("https://"))
            .unwrap_or(origin)
            .trim_end_matches('/');
        let matches_host = origin_host.eq_ignore_ascii_case(host);
        // When `db2wormd` is bound to loopback behind a trusted local reverse proxy such as
        // `tailscale serve --bg 8742`, the proxy may rewrite `Host` to `127.0.0.1:8742` while
        // forwarding the public Tailnet hostname in `X-Forwarded-Host`.
        let matches_forwarded_host = !matches_host
            && is_loopback_bind(&state.config_snapshot().bind_addr)
            && headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|raw| raw.split(',').next())
                .map(str::trim)
                .is_some_and(|fwd| origin_host.eq_ignore_ascii_case(fwd));
        if !matches_host && !matches_forwarded_host {
            return Err((
                StatusCode::FORBIDDEN,
                format!("Cross-origin mutating request blocked (Origin: {origin}, #47)"),
            ));
        }
    }
    Ok(())
}

pub(super) fn verify_mutating_request(
    state: &AppState,
    headers: &HeaderMap,
    form_csrf: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    verify_admin_token(state, headers)?;
    verify_same_origin_headers(state, headers)?;

    let supplied_csrf = headers
        .get("x-db2worm-csrf")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| form_csrf.map(str::trim).filter(|s| !s.is_empty()));

    if supplied_csrf
        .is_some_and(|tok| constant_time_eq(tok.as_bytes(), state.csrf_token.as_bytes()))
    {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            "CSRF validation failed: missing or invalid csrf_token (#47)".to_string(),
        ))
    }
}
