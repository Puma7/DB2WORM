use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use db2worm_core::{OperationId, SecretString};
use lettre::message::header::ContentType;
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::chat::{WebhookTarget, with_delivery_confirmation};
use crate::dedup::DEFAULT_REMINDER_HOURS;
use crate::error::NotifyError;

const HTTP_TIMEOUT_SECS: u64 = 15;

/// SMTP TLS negotiation mode (`Auto` picks implicit TLS on port 465 and STARTTLS otherwise, #52).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    #[default]
    Auto,
    StartTls,
    ImplicitTls,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    #[serde(skip)]
    pub password: Option<SecretString>,
    pub from: String,
    pub to: Vec<String>,
    #[serde(default)]
    pub tls_mode: SmtpTlsMode,
}

pub const DEFAULT_TELEGRAM_BOT_TOKEN_ENV: &str = "DB2WORM_TELEGRAM_BOT_TOKEN";
pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";

fn default_telegram_bot_token_env() -> String {
    DEFAULT_TELEGRAM_BOT_TOKEN_ENV.to_string()
}

/// Optional Telegram Bot push notification target (`bot_token` is never serialized to TOML).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelegramConfig {
    pub chat_id: String,
    #[serde(default = "default_telegram_bot_token_env")]
    pub bot_token_env: String,
    #[serde(skip)]
    pub bot_token: Option<SecretString>,
    /// Optional custom Telegram API base URL for local testing (defaults to `https://api.telegram.org`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
}

/// Validates a Telegram chat ID (numeric user/group/supergroup ID like `-1001234567890` or `@channel_name`).
pub fn validate_telegram_chat_id(chat_id: &str) -> Result<String, String> {
    let trimmed = chat_id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(
            "notify.telegram.chat_id must be a non-empty numeric ID (e.g. 123456789 or -100...) or @channel_name"
                .to_string(),
        );
    }
    if let Some(handle) = trimmed.strip_prefix('@') {
        if handle.len() >= 5
            && handle
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Ok(trimmed.to_string());
        }
        return Err(
            "notify.telegram.chat_id '@channel' handle must be >=5 ASCII alphanumeric/underscore chars"
                .to_string(),
        );
    }
    let digits = trimmed.strip_prefix('-').unwrap_or(trimmed);
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        return Ok(trimmed.to_string());
    }
    Err(
        "notify.telegram.chat_id must be a numeric Telegram chat ID (e.g. 123456789 or -1001234567890) or @channel_name"
            .to_string(),
    )
}

fn default_reminder_hours() -> i64 {
    DEFAULT_REMINDER_HOURS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NotifyConfig {
    pub smtp: Option<SmtpConfig>,
    pub telegram: Option<TelegramConfig>,
    pub webhook_urls: Vec<String>,
    /// Dead-Man's-Switch URL (e.g., Healthchecks.io / Uptime Kuma) pinged ONLY on healthy runs.
    pub dead_man_switch_url: Option<String>,
    #[serde(default = "default_reminder_hours")]
    pub reminder_hours: i64,
    /// Opt-in escape hatch allowing plaintext `http://` or loopback webhook/heartbeat URLs (e.g. local LAN/tests, #52).
    #[serde(default)]
    pub allow_insecure_local_urls: bool,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            smtp: None,
            telegram: None,
            webhook_urls: Vec::new(),
            dead_man_switch_url: None,
            reminder_hours: DEFAULT_REMINDER_HOURS,
            allow_insecure_local_urls: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NotificationMessage {
    pub operation_id: OperationId,
    pub severity: String,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Default)]
pub struct DispatchReport {
    pub delivered_count: usize,
    pub errors: Vec<NotifyError>,
}

impl DispatchReport {
    #[must_use]
    pub fn all_succeeded(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Strips path, query string, and userinfo from a URL before logging so webhook/ping tokens never leak (#52).
#[must_use]
pub fn redact_url_for_log(raw: &str) -> String {
    match reqwest::Url::parse(raw.trim()) {
        Ok(url) => match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{}://{host}:{port}", url.scheme()),
            (Some(host), None) => format!("{}://{host}", url.scheme()),
            _ => "<redacted-url>".to_string(),
        },
        Err(_) => "<invalid-url>".to_string(),
    }
}

fn extract_embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let segs = v6.segments();
    // Deprecated IPv4-compatible IPv6 (`::a.b.c.d`, excluding `::` and `::1`).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        ));
    }
    // Deprecated RFC 2765 IPv4-translated IPv6 (`::ffff:0:a.b.c.d`, #35).
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        ));
    }
    // 6to4 prefix (`2002::/16`, embeds IPv4 in segments 1..=2, #35).
    if segs[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        ));
    }
    // Well-known NAT64 prefix (`64:ff9b::/96`) and local-use NAT64 (`64:ff9b:1::/48`, RFC 8215).
    let is_nat64_wk = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0];
    let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
    if is_nat64_wk || is_nat64_local {
        return Some(Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        ));
    }
    None
}

pub(crate) fn validate_ip_addr(
    ip: IpAddr,
    host_display: &str,
    allow_insecure_local: bool,
) -> Result<(), NotifyError> {
    // Normalize IPv4-mapped, IPv4-compatible, and NAT64 IPv6 addresses to their embedded IPv4 (#92, #118).
    let normalized = match ip {
        IpAddr::V6(v6) => extract_embedded_ipv4(v6).map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    let is_forbidden = match normalized {
        IpAddr::V4(v4) => {
            v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 0 // 0.0.0.0/8 ("this network")
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4 == Ipv4Addr::new(100, 100, 100, 200) // Alibaba Cloud IMDS
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_unspecified()
                || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || v6.is_multicast()
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2) // AWS EC2 IPv6 IMDS (fd00:ec2::254)
        }
    };
    if is_forbidden {
        return Err(NotifyError::InvalidUrl(format!(
            "link-local/metadata/reserved host '{host_display}' is forbidden"
        )));
    }
    if normalized.is_loopback() && !allow_insecure_local {
        return Err(NotifyError::InvalidUrl(format!(
            "loopback host '{host_display}' blocked unless allow_insecure_local_urls = true"
        )));
    }
    Ok(())
}

/// Validates a webhook or Dead-Man's-Switch URL against SSRF (blocks metadata/link-local always,
/// including IPv4-mapped IPv6 and trailing-dot localhost, and requires HTTPS + non-loopback unless
/// `allow_insecure_local` is explicitly enabled, #52, #92).
pub fn validate_notification_url(
    raw: &str,
    allow_insecure_local: bool,
) -> Result<reqwest::Url, NotifyError> {
    let url = reqwest::Url::parse(raw.trim())
        .map_err(|_| NotifyError::InvalidUrl("unparseable URL".to_string()))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_local => {}
        other => {
            return Err(NotifyError::InvalidUrl(format!(
                "scheme '{other}' rejected (HTTPS required)"
            )));
        }
    }
    let host = url
        .host_str()
        .ok_or_else(|| NotifyError::InvalidUrl("URL missing host".to_string()))?;
    let host_clean = host.trim_matches(['[', ']']).trim_end_matches('.');
    if host_clean.is_empty() {
        return Err(NotifyError::InvalidUrl("URL missing host".to_string()));
    }

    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        validate_ip_addr(ip, host_clean, allow_insecure_local)?;
    } else {
        let lower = host_clean.to_ascii_lowercase();
        if lower == "metadata.google.internal" || lower == "metadata.goog" {
            return Err(NotifyError::InvalidUrl(format!(
                "link-local/metadata host '{host_clean}' is forbidden"
            )));
        }
        if (lower == "localhost" || lower.ends_with(".localhost")) && !allow_insecure_local {
            return Err(NotifyError::InvalidUrl(
                "localhost blocked unless allow_insecure_local_urls = true".to_string(),
            ));
        }
    }

    Ok(url)
}

/// Fail-closed DNS resolution & SSRF validation returning validated `SocketAddr`s pinned directly
/// for both HTTP (`SsrfValidatingResolver`) and SMTP (`TlsParameters` + pinned IP) connects,
/// closing DNS-rebinding TOCTOU (#19, #92, #118).
async fn resolve_and_validate_host(
    host: &str,
    port: u16,
    allow_insecure_local: bool,
) -> Result<Vec<SocketAddr>, NotifyError> {
    let host_clean = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if host_clean.is_empty() {
        return Err(NotifyError::InvalidUrl("target host is empty".to_string()));
    }
    let lower = host_clean.to_ascii_lowercase();
    if lower == "metadata.google.internal" || lower == "metadata.goog" {
        return Err(NotifyError::InvalidUrl(format!(
            "link-local/metadata host '{host_clean}' is forbidden"
        )));
    }
    if (lower == "localhost" || lower.ends_with(".localhost")) && !allow_insecure_local {
        return Err(NotifyError::InvalidUrl(
            "localhost blocked unless allow_insecure_local_urls = true".to_string(),
        ));
    }
    if let Ok(ip) = host_clean.parse::<IpAddr>() {
        validate_ip_addr(ip, host_clean, allow_insecure_local)?;
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let resolved: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(HTTP_TIMEOUT_SECS),
        tokio::net::lookup_host((host_clean, port)),
    )
    .await
    .map_err(|_| NotifyError::HttpTransport {
        host: host_clean.to_string(),
        detail: "DNS resolution timed out".to_string(),
    })?
    .map_err(|err| NotifyError::HttpTransport {
        host: host_clean.to_string(),
        detail: format!("DNS resolution failed: {err}"),
    })?
    .collect();
    if resolved.is_empty() {
        return Err(NotifyError::HttpTransport {
            host: host_clean.to_string(),
            detail: "DNS resolution returned zero addresses".to_string(),
        });
    }
    for addr in &resolved {
        validate_ip_addr(addr.ip(), host_clean, allow_insecure_local)?;
    }
    Ok(resolved)
}

/// Custom `reqwest` DNS resolver that validates every resolved IP address at connect time and passes
/// the exact validated `SocketAddr`s directly to Hyper, closing DNS-rebinding TOCTOU completely (#118).
struct SsrfValidatingResolver {
    allow_insecure_local: bool,
}

impl reqwest::dns::Resolve for SsrfValidatingResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allow_local = self.allow_insecure_local;
        Box::pin(async move {
            let addrs = resolve_and_validate_host(&host, 0, allow_local)
                .await
                .map_err(|err| -> Box<dyn std::error::Error + Send + Sync> { Box::new(err) })?;
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

fn shared_http_client(allow_insecure_local: bool) -> Result<&'static reqwest::Client, NotifyError> {
    static STRICT_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    static LOCAL_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    let slot = if allow_insecure_local {
        &LOCAL_CLIENT
    } else {
        &STRICT_CLIENT
    };
    if let Some(existing) = slot.get() {
        return Ok(existing);
    }
    let built = reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        // Disable ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY so proxies cannot bypass SsrfValidatingResolver (#35).
        .no_proxy()
        .dns_resolver(Arc::new(SsrfValidatingResolver {
            allow_insecure_local,
        }))
        .build()?;
    Ok(slot.get_or_init(|| built))
}

fn classify_reqwest_error(safe_host: String, err: reqwest::Error) -> NotifyError {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&err);
    while let Some(src) = cur {
        if let Some(NotifyError::InvalidUrl(msg)) = src.downcast_ref::<NotifyError>() {
            return NotifyError::InvalidUrl(msg.clone());
        }
        cur = src.source();
    }
    NotifyError::HttpTransport {
        host: safe_host,
        detail: err.without_url().to_string(),
    }
}

async fn post_webhook(
    http: &reqwest::Client,
    url: reqwest::Url,
    target: WebhookTarget,
    safe_host: String,
    msg: &NotificationMessage,
) -> Result<(), NotifyError> {
    let url = with_delivery_confirmation(url, target);
    let resp = match http.post(url).json(&target.payload(msg)).send().await {
        Ok(resp) => resp,
        Err(err) => return Err(classify_reqwest_error(safe_host, err)),
    };
    if resp.status().is_success() {
        info!(operation_id = %msg.operation_id, host = %safe_host, "Webhook alert delivered");
        return Ok(());
    }
    let status = resp.status().as_u16();
    warn!(operation_id = %msg.operation_id, host = %safe_host, status, "Webhook returned non-2xx status");
    Err(match target.service_name() {
        // 408 and 429 say nothing about the link; the next run tries again.
        Some(service) if resp.status().is_client_error() && !matches!(status, 408 | 429) => {
            NotifyError::ChatRejected { service, status }
        }
        _ => NotifyError::HttpStatus {
            host: safe_host,
            status,
        },
    })
}

pub struct Notifier {
    config: NotifyConfig,
}

impl Notifier {
    pub fn new(config: NotifyConfig) -> Result<Self, NotifyError> {
        // Lazily reuse a single process-wide reqwest::Client only when HTTP webhooks/DMS are called (#105).
        Ok(Self { config })
    }

    /// Whether the alert state may be saved: somebody was informed, or no channel exists. One broken
    /// channel must not turn the working ones into a repeat alarm on every run; its error is logged.
    #[must_use]
    pub fn confirms_delivery(&self, report: &DispatchReport) -> bool {
        report.delivered_count > 0 || !self.has_alert_channels()
    }

    #[must_use]
    pub fn has_alert_channels(&self) -> bool {
        let has_webhook = self
            .config
            .webhook_urls
            .iter()
            .any(|u| !u.trim().is_empty());
        let has_smtp = self.config.smtp.as_ref().is_some_and(|s| {
            !s.host.trim().is_empty() && s.to.iter().any(|r| !r.trim().is_empty())
        });
        let has_telegram = self
            .config
            .telegram
            .as_ref()
            .is_some_and(|t| !t.chat_id.trim().is_empty());
        has_webhook || has_smtp || has_telegram
    }

    /// Sends a notification to all configured webhooks, SMTP recipients, and Telegram concurrently,
    /// returning both delivery count and every per-channel / per-recipient failure (#34, #52).
    pub async fn dispatch_report(&self, msg: &NotificationMessage) -> DispatchReport {
        let webhook_fut = async {
            let mut delivered = 0usize;
            let mut errors = Vec::new();
            for raw_url in &self.config.webhook_urls {
                if raw_url.trim().is_empty() {
                    continue;
                }
                let safe_host = redact_url_for_log(raw_url);
                let url =
                    match validate_notification_url(raw_url, self.config.allow_insecure_local_urls)
                    {
                        Ok(u) => u,
                        Err(err) => {
                            errors.push(err);
                            continue;
                        }
                    };
                let target = WebhookTarget::of(&url);
                if target == WebhookTarget::RetiredTeamsConnector {
                    errors.push(NotifyError::RetiredTeamsConnector);
                    continue;
                }
                let sent = match shared_http_client(self.config.allow_insecure_local_urls) {
                    Ok(http) => post_webhook(http, url, target, safe_host, msg).await,
                    Err(err) => Err(err),
                };
                match sent {
                    Ok(()) => delivered += 1,
                    Err(err) => errors.push(err),
                }
            }
            (delivered, errors)
        };

        let smtp_fut = async {
            if let Some(smtp) = &self.config.smtp {
                send_smtp(smtp, self.config.allow_insecure_local_urls, msg).await
            } else {
                (0, Vec::new())
            }
        };

        let tg_fut = async {
            if let Some(tg) = &self.config.telegram {
                send_telegram(tg, self.config.allow_insecure_local_urls, msg).await
            } else {
                (0, Vec::new())
            }
        };

        let ((wh_sent, wh_errs), (smtp_sent, smtp_errs), (tg_sent, tg_errs)) =
            tokio::join!(webhook_fut, smtp_fut, tg_fut);

        let mut report = DispatchReport {
            delivered_count: wh_sent + smtp_sent + tg_sent,
            errors: Vec::with_capacity(wh_errs.len() + smtp_errs.len() + tg_errs.len()),
        };
        report.errors.extend(wh_errs);
        report.errors.extend(smtp_errs);
        report.errors.extend(tg_errs);
        // Logged here, because callers treat the message as reported once one channel worked.
        for err in &report.errors {
            warn!(operation_id = %msg.operation_id, error = %err, "Notification channel failed");
        }
        report
    }

    /// Sends a notification to all configured webhooks and SMTP recipients.
    /// Collects errors without stopping remaining channels.
    pub async fn dispatch(&self, msg: &NotificationMessage) -> Vec<NotifyError> {
        self.dispatch_report(msg).await.errors
    }

    /// Pings the configured Dead-Man's-Switch heartbeat URL (`PING_URL`) after a fully healthy run.
    pub async fn ping_dead_man_switch(&self, op_id: OperationId) -> Result<bool, NotifyError> {
        let Some(raw_url) = self
            .config
            .dead_man_switch_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(false);
        };
        let safe_host = redact_url_for_log(raw_url);
        let url = validate_notification_url(raw_url, self.config.allow_insecure_local_urls)?;
        let http = shared_http_client(self.config.allow_insecure_local_urls)?;
        let resp = http
            .get(url)
            .send()
            .await
            .map_err(|err| classify_reqwest_error(safe_host.clone(), err))?;
        let ok = resp.status().is_success();
        if ok {
            info!(operation_id = %op_id, host = %safe_host, "Dead-Man's-Switch heartbeat sent");
            Ok(true)
        } else {
            let status = resp.status().as_u16();
            warn!(operation_id = %op_id, host = %safe_host, status, "Dead-Man's-Switch returned non-2xx");
            Err(NotifyError::HttpStatus {
                host: safe_host,
                status,
            })
        }
    }
}

pub(crate) fn truncate_utf16_units(raw: &str, max_units: usize, suffix: &str) -> String {
    let total_units: usize = raw.chars().map(char::len_utf16).sum();
    if total_units <= max_units {
        return raw.to_string();
    }
    let mut used = 0usize;
    let mut out = String::new();
    for ch in raw.chars() {
        let len = ch.len_utf16();
        if used + len > max_units {
            break;
        }
        out.push(ch);
        used += len;
    }
    out.push_str(suffix);
    out
}

pub fn resolve_smtp_tls_mode(mode: SmtpTlsMode, port: u16) -> SmtpTlsMode {
    match mode {
        SmtpTlsMode::Auto if port == 465 => SmtpTlsMode::ImplicitTls,
        SmtpTlsMode::Auto => SmtpTlsMode::StartTls,
        explicit => explicit,
    }
}

async fn send_smtp(
    cfg: &SmtpConfig,
    allow_insecure_local: bool,
    msg: &NotificationMessage,
) -> (usize, Vec<NotifyError>) {
    let mut errors = Vec::new();
    let recipients: Vec<&str> = cfg
        .to
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .collect();
    if recipients.is_empty() {
        errors.push(NotifyError::Smtp(
            "SMTP configuration has no non-empty recipient addresses in 'to'".to_string(),
        ));
        return (0, errors);
    }
    let resolved_addrs =
        match resolve_and_validate_host(&cfg.host, cfg.port, allow_insecure_local).await {
            Ok(addrs) => addrs,
            Err(err) => {
                errors.push(NotifyError::Smtp(format!("SMTP host rejected: {err}")));
                return (0, errors);
            }
        };
    let tls_domain = cfg
        .host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_string();

    let effective_mode = resolve_smtp_tls_mode(cfg.tls_mode, cfg.port);
    let username = cfg.username.trim();
    let has_auth = !username.is_empty() && cfg.password.as_ref().is_some_and(|p| !p.is_empty());
    if has_auth && effective_mode == SmtpTlsMode::None {
        errors.push(NotifyError::Smtp(
            "Refusing to send SMTP credentials in cleartext when tls_mode = none (use start_tls or implicit_tls)".to_string(),
        ));
        return (0, errors);
    }

    // Build transports pinned strictly to each validated IP (zero second DNS lookup / rebinding
    // TOCTOU) while preserving TLS SNI/certificate hostname verification and multi-address fallback (#19).
    let tls_cfg = match effective_mode {
        SmtpTlsMode::ImplicitTls => match TlsParameters::new(tls_domain) {
            Ok(p) => Tls::Wrapper(p),
            Err(e) => {
                errors.push(NotifyError::Smtp(format!("SMTP TLS init failed: {e}")));
                return (0, errors);
            }
        },
        SmtpTlsMode::StartTls | SmtpTlsMode::Auto => match TlsParameters::new(tls_domain) {
            Ok(p) => Tls::Required(p),
            Err(e) => {
                errors.push(NotifyError::Smtp(format!("SMTP TLS init failed: {e}")));
                return (0, errors);
            }
        },
        SmtpTlsMode::None => Tls::None,
    };
    let creds = if has_auth && let Some(pw) = &cfg.password {
        Some(Credentials::new(
            username.to_string(),
            pw.expose().to_string(),
        ))
    } else {
        None
    };
    let mailers: Vec<AsyncSmtpTransport<Tokio1Executor>> = resolved_addrs
        .into_iter()
        .map(|addr| {
            let mut builder =
                AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(addr.ip().to_string())
                    .port(addr.port())
                    .tls(tls_cfg.clone())
                    .timeout(Some(Duration::from_secs(HTTP_TIMEOUT_SECS)));
            if let Some(ref c) = creds {
                builder = builder.credentials(c.clone());
            }
            builder.build()
        })
        .collect();
    let from_mbox: lettre::message::Mailbox = match cfg.from.trim().parse() {
        Ok(m) => m,
        Err(e) => {
            errors.push(NotifyError::Smtp(format!("invalid 'from' address: {e}")));
            return (0, errors);
        }
    };

    let mut sent = 0usize;
    let mut preferred_idx: usize = 0;
    for recipient in recipients {
        let to_mbox: lettre::message::Mailbox = match recipient.parse() {
            Ok(m) => m,
            Err(e) => {
                errors.push(NotifyError::Smtp(format!(
                    "invalid 'to' address '{recipient}': {e}"
                )));
                continue;
            }
        };
        let clean_subject: String = format!("[DB2WORM {}] {}", msg.severity, msg.title)
            .chars()
            .map(|c| if matches!(c, '\r' | '\n') { ' ' } else { c })
            .collect();
        let email = match Message::builder()
            .from(from_mbox.clone())
            .to(to_mbox)
            .subject(clean_subject)
            .header(ContentType::TEXT_PLAIN)
            .body(format!("{}\n\noperation_id={}", msg.body, msg.operation_id))
        {
            Ok(e) => e,
            Err(e) => {
                errors.push(NotifyError::Smtp(e.to_string()));
                continue;
            }
        };

        let mut delivered = false;
        let mut saw_smtp_reply = false;
        let mut last_err: Option<String> = None;
        for offset in 0..mailers.len() {
            let idx = (preferred_idx + offset) % mailers.len();
            match mailers[idx].send(email.clone()).await {
                Ok(_) => {
                    preferred_idx = idx;
                    sent += 1;
                    delivered = true;
                    break;
                }
                Err(e) => {
                    let permanent = e.is_permanent();
                    let transient = e.is_transient();
                    last_err = Some(e.to_string());
                    if permanent || transient {
                        saw_smtp_reply = true;
                    }
                    if permanent {
                        break;
                    }
                }
            }
        }
        if !delivered && let Some(e) = last_err {
            errors.push(NotifyError::Smtp(format!("recipient '{recipient}': {e}")));
            if !saw_smtp_reply {
                // Every resolved SMTP endpoint failed with a transport/timeout error; stop
                // instead of multiplying the full connect timeout across remaining recipients.
                break;
            }
        }
    }
    (sent, errors)
}

async fn send_telegram(
    cfg: &TelegramConfig,
    allow_insecure_local: bool,
    msg: &NotificationMessage,
) -> (usize, Vec<NotifyError>) {
    let chat_id = match validate_telegram_chat_id(&cfg.chat_id) {
        Ok(id) => id,
        Err(err) => return (0, vec![NotifyError::Telegram(err)]),
    };
    let Some(token) = cfg
        .bot_token
        .as_ref()
        .map(|s| s.expose().trim())
        .filter(|s| !s.is_empty())
    else {
        return (
            0,
            vec![NotifyError::Telegram(format!(
                "Telegram bot token missing (store '{}' in Secret Vault or environment)",
                cfg.bot_token_env
            ))],
        );
    };
    if token.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '?' | '#' | '@' | '%')
    }) {
        return (
            0,
            vec![NotifyError::Telegram(
                "Telegram bot token contains invalid URL/control characters".to_string(),
            )],
        );
    }

    let raw_base = cfg
        .api_base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_TELEGRAM_API_BASE)
        .trim_end_matches('/');
    let safe_host = redact_url_for_log(raw_base);
    let validated_base = match validate_notification_url(raw_base, allow_insecure_local) {
        Ok(u) => u,
        Err(err) => return (0, vec![NotifyError::Telegram(err.to_string())]),
    };
    if validated_base.query().is_some() || validated_base.fragment().is_some() {
        return (
            0,
            vec![NotifyError::Telegram(format!(
                "Telegram API base URL ({safe_host}) must not contain query or fragment components"
            ))],
        );
    }
    let send_url_str = format!(
        "{}/bot{token}/sendMessage",
        validated_base.as_str().trim_end_matches('/')
    );
    let send_url = match reqwest::Url::parse(&send_url_str) {
        Ok(u) => u,
        Err(_) => {
            return (
                0,
                vec![NotifyError::Telegram(format!(
                    "Failed to construct Telegram API URL for {safe_host}"
                ))],
            );
        }
    };
    let http = match shared_http_client(allow_insecure_local) {
        Ok(c) => c,
        Err(err) => return (0, vec![NotifyError::Telegram(err.to_string())]),
    };

    // Telegram measures message length in UTF-16 code units (max 4,096; cap at 3,900 leaving
    // headroom for the truncation suffix even with non-BMP emoji, #35).
    const TELEGRAM_MAX_TEXT_UTF16: usize = 3900;
    let raw_text = format!(
        "[DB2WORM {}] {}\n{}\n\nop={}",
        msg.severity, msg.title, msg.body, msg.operation_id
    );
    let text = truncate_utf16_units(&raw_text, TELEGRAM_MAX_TEXT_UTF16, "\n… [truncated]");
    let payload = serde_json::json!({
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": true,
    });
    match http.post(send_url).json(&payload).send().await {
        Ok(resp) if resp.status().is_success() => {
            info!(operation_id = %msg.operation_id, host = %safe_host, "Telegram alert delivered");
            (1, Vec::new())
        }
        Ok(resp) => {
            let status = resp.status().as_u16();
            warn!(operation_id = %msg.operation_id, host = %safe_host, status, "Telegram API returned non-2xx status");
            (
                0,
                vec![NotifyError::Telegram(format!(
                    "Telegram API ({safe_host}) returned HTTP {status}"
                ))],
            )
        }
        Err(err) => {
            // Never leak bot token via reqwest error URL formatting.
            let classified = classify_reqwest_error(safe_host, err);
            (0, vec![NotifyError::Telegram(classified.to_string())])
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod chat_delivery_tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn message() -> NotificationMessage {
        NotificationMessage {
            operation_id: OperationId::new(),
            severity: "CRITICAL".to_string(),
            title: "Alert".to_string(),
            body: "Detail".to_string(),
        }
    }

    /// Answers one request with `status` and returns the delivery result and the request line.
    async fn deliver(target: WebhookTarget, status: u16) -> (Result<(), NotifyError>, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 8192];
            let read = sock.read(&mut buf).await.unwrap();
            let resp =
                format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            sock.write_all(resp.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..read])
                .lines()
                .next()
                .unwrap()
                .to_string()
        });
        let url = reqwest::Url::parse(&format!("http://{addr}/hook")).unwrap();
        let http = shared_http_client(true).unwrap();
        let result = post_webhook(http, url, target, "host".to_string(), &message()).await;
        (result, server.await.unwrap())
    }

    #[tokio::test]
    async fn chat_services_name_a_rejected_link_but_not_a_temporary_error() {
        let (result, request) = deliver(WebhookTarget::Discord, 204).await;
        assert!(result.is_ok());
        assert!(request.starts_with("POST /hook?wait=true "), "{request}");

        let (result, _) = deliver(WebhookTarget::Slack, 404).await;
        assert!(matches!(
            result,
            Err(NotifyError::ChatRejected {
                service: "Slack",
                status: 404
            })
        ));
        for (target, status) in [
            (WebhookTarget::Slack, 429),
            (WebhookTarget::Slack, 408),
            (WebhookTarget::Teams, 503),
            (WebhookTarget::Generic, 404),
        ] {
            let (result, _) = deliver(target, status).await;
            assert!(
                matches!(result, Err(NotifyError::HttpStatus { status: s, .. }) if s == status),
                "{target:?} {status}"
            );
        }
    }

    #[tokio::test]
    async fn retired_teams_links_are_reported_without_a_request() {
        let notifier = Notifier::new(NotifyConfig {
            webhook_urls: vec!["https://firma.webhook.office.com/webhookb2/secret".to_string()],
            ..Default::default()
        })
        .unwrap();
        let report = notifier.dispatch_report(&message()).await;
        assert_eq!(report.delivered_count, 0);
        assert!(matches!(
            report.errors[..],
            [NotifyError::RetiredTeamsConnector]
        ));
    }
}
