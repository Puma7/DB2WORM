use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::Utc;
use clap::Parser;
use db2worm_core::{ActionableError, Locale, MessageKey, OperationId, SecretString, translate};
use db2worm_notify::{
    AlertDecision, AlertState, NotificationMessage, Notifier, NotifyConfig, SmtpConfig,
    SmtpTlsMode, plan_alert_transition,
};
use db2worm_watch::{
    WatchAuditReport, WatchConfig, WatchError, WatchS3Config, run_nas_audit_planned_with_cancel,
    run_s3_audit_planned_with_cancel, write_file_atomic,
};
use tracing::{error, info, warn};

#[derive(Debug, Parser)]
#[command(
    name = "db2worm-watch",
    version,
    about = "DB2WORM independent NAS & S3 Object Lock watcher: verifies SHA-256, LSN chains, WORM immutability, and alerts independently"
)]
struct Cli {
    #[arg(long, env = "DB2WORM_BACKUP_ROOT", default_value = "/backups/DB2WORM")]
    backup_root: PathBuf,
    /// Optional HTTPS S3 Object Lock endpoint (switches watcher from local NAS directory to read-only S3 auditing).
    #[arg(long, env = "DB2WORM_S3_ENDPOINT")]
    s3_endpoint: Option<String>,
    #[arg(long, env = "DB2WORM_S3_REGION", default_value = "us-east-1")]
    s3_region: String,
    #[arg(long, env = "DB2WORM_S3_BUCKET")]
    s3_bucket: Option<String>,
    /// Prefix/subdirectory inside the S3 bucket (matches `storage.subdir`, default `DB2WORM`).
    #[arg(long, env = "DB2WORM_S3_SUBDIR", default_value = "DB2WORM")]
    s3_subdir: String,
    /// Optional custom PEM CA certificate bundle for corporate/private-CA HTTPS S3 endpoints.
    #[arg(long, env = "DB2WORM_S3_CA_CERT")]
    s3_ca_cert: Option<PathBuf>,
    /// Environment variable holding the S3 Access Key ID (default `DB2WORM_S3_ACCESS_KEY`).
    #[arg(
        long,
        env = "DB2WORM_S3_ACCESS_KEY_ENV",
        default_value = "DB2WORM_S3_ACCESS_KEY"
    )]
    s3_access_key_env: String,
    /// Environment variable holding the S3 Secret Access Key (default `DB2WORM_S3_SECRET_KEY`).
    #[arg(
        long,
        env = "DB2WORM_S3_SECRET_KEY_ENV",
        default_value = "DB2WORM_S3_SECRET_KEY"
    )]
    s3_secret_key_env: String,
    /// Optional file containing the S3 Secret Access Key (overrides `--s3-secret-key-env`, suitable for Docker/K8s secrets).
    #[arg(long, env = "DB2WORM_S3_SECRET_KEY_FILE")]
    s3_secret_key_file: Option<PathBuf>,
    /// Skip streaming remote `GET` SHA-256 archive scrubbing on S3 to avoid cloud egress fees (keeps manifest, size, LSN, sidecar & live `HEAD` Object Lock checks).
    #[arg(long, env = "DB2WORM_S3_SKIP_SCRUB", default_value_t = false)]
    s3_skip_scrub: bool,
    #[arg(long, env = "DB2WORM_STATE_DIR", default_value = "/state")]
    state_dir: PathBuf,
    /// Required databases: `"db"` or `"db:mssql:full+diff+log"` / `"db:postgres:full"`.
    #[arg(long, env = "DB2WORM_REQUIRED_DBS", value_delimiter = ',')]
    required_dbs: Vec<String>,
    /// Decommissioned databases whose locked backups remain on the target: `"db"` or its source ID. Their archives and restore chains are still verified, but no new backups are expected.
    #[arg(long, env = "DB2WORM_RETIRED_DBS", value_delimiter = ',')]
    retired_dbs: Vec<String>,
    #[arg(long, env = "DB2WORM_MAX_FULL_AGE_HOURS", default_value_t = 26)]
    max_full_age_hours: i64,
    #[arg(long, env = "DB2WORM_MAX_DIFF_AGE_MINUTES", default_value_t = 360)]
    max_diff_age_minutes_day: i64,
    #[arg(
        long,
        env = "DB2WORM_MAX_DIFF_AGE_MINUTES_NIGHT",
        default_value_t = 660
    )]
    max_diff_age_minutes_night: i64,
    #[arg(long, env = "DB2WORM_CHECK_DIFFS", default_value_t = false)]
    check_diffs: bool,
    #[arg(long, env = "DB2WORM_MAX_LOG_AGE_MINUTES", default_value_t = 45)]
    max_log_age_minutes: i64,
    #[arg(long, env = "DB2WORM_CHECK_LOGS", default_value_t = false)]
    check_logs: bool,
    #[arg(long, env = "DB2WORM_QUOTA_GB", default_value_t = 0)]
    quota_gb: u64,
    #[arg(long, env = "DB2WORM_MAX_USAGE_PERCENT", default_value_t = 85)]
    max_usage_percent: u8,
    #[arg(long, env = "DB2WORM_ORPHAN_GRACE_MINUTES", default_value_t = 30)]
    orphan_grace_minutes: i64,
    #[arg(long, env = "DB2WORM_REQUIRE_WORM_LOCKED", default_value_t = false)]
    require_worm_locked: bool,
    /// Minimum free GiB reported by the database server staging volume before raising a low-disk alert (0 disables).
    #[arg(long, env = "DB2WORM_MIN_SERVER_FREE_GB", default_value_t = 50)]
    min_server_free_gb: u64,
    /// Hours before an archive is read again and compared with its checksum (0 = in every run). Default: 24 on a NAS, 168 on S3, where reading can cost egress fees.
    #[arg(long, env = "DB2WORM_SCRUB_TTL_HOURS")]
    scrub_ttl_hours: Option<i64>,
    /// Longest time in hours that an archive may stay without such a check before the watcher raises an alarm (0 = no alarm). Must not be shorter than the hours above. Default: two days more than those.
    #[arg(long, env = "DB2WORM_SCRUB_MAX_AGE_HOURS")]
    scrub_max_age_hours: Option<i64>,
    /// Longest time one audit spends on re-hashing archives, in minutes (0 = no limit). The rest follows in the next audit. Default: 15 with an interval, 120 for a single run.
    #[arg(long, env = "DB2WORM_SCRUB_MAX_MINUTES")]
    scrub_max_minutes: Option<u64>,
    /// Grace window (minutes) after backup upload before requiring WORM immutability (`--require-worm-locked`).
    #[arg(long, env = "DB2WORM_WORM_LOCK_GRACE_MINUTES", default_value_t = 60)]
    worm_lock_grace_minutes: i64,
    /// Shortest acceptable WORM lock in days (0 = no minimum). Set it here, independent of the backup server: a server that was taken over cannot lower it. Implies `--require-worm-locked`.
    #[arg(long, env = "DB2WORM_MIN_WORM_LOCK_DAYS", default_value_t = 0, value_parser = clap::value_parser!(u32).range(0..=36_500))]
    min_worm_lock_days: u32,
    /// UTC hour (0..=23) when the daytime DIFF freshness window starts.
    #[arg(long, env = "DB2WORM_DIFF_DAYTIME_START_HOUR", default_value_t = 6)]
    diff_daytime_start_hour: u32,
    /// UTC hour (0..=23) when the daytime DIFF freshness window ends.
    #[arg(long, env = "DB2WORM_DIFF_DAYTIME_END_HOUR", default_value_t = 22)]
    diff_daytime_end_hour: u32,
    #[arg(long, env = "DB2WORM_ALLOW_EMPTY", default_value_t = false)]
    allow_empty: bool,
    #[arg(
        long,
        env = "DB2WORM_REMINDER_HOURS",
        default_value_t = db2worm_notify::DEFAULT_REMINDER_HOURS
    )]
    reminder_hours: i64,
    #[arg(long, env = "DB2WORM_WEBHOOK_URL")]
    webhook_url: Option<String>,
    #[arg(long, env = "DB2WORM_PING_URL")]
    ping_url: Option<String>,
    #[arg(
        long,
        env = "DB2WORM_ALLOW_INSECURE_LOCAL_URLS",
        default_value_t = false
    )]
    allow_insecure_local_urls: bool,
    #[arg(long, env = "DB2WORM_SMTP_HOST")]
    smtp_host: Option<String>,
    #[arg(long, env = "DB2WORM_SMTP_PORT", default_value_t = 587)]
    smtp_port: u16,
    #[arg(long, env = "DB2WORM_SMTP_TLS_MODE", default_value = "auto")]
    smtp_tls_mode: String,
    #[arg(long, env = "DB2WORM_SMTP_USER")]
    smtp_user: Option<String>,
    #[arg(
        long,
        env = "DB2WORM_SMTP_PASSWORD_ENV",
        default_value = "DB2WORM_SMTP_PASSWORD"
    )]
    smtp_password_env: String,
    #[arg(long, env = "DB2WORM_SMTP_FROM")]
    smtp_from: Option<String>,
    #[arg(long, env = "DB2WORM_SMTP_TO", value_delimiter = ',')]
    smtp_to: Vec<String>,
    /// Run continuously every N seconds (e.g., 300 in Synology Container Manager). 0 = single run.
    #[arg(long, env = "DB2WORM_WATCH_INTERVAL_SECS", default_value_t = 0)]
    interval_secs: u64,
    #[arg(long, env = "DB2WORM_LANG", default_value = "en")]
    lang: String,
}

/// Alerts and the ping wait for the audit, so a watcher with an interval hashes in small portions.
/// A single run may be the only one of the day and gets more time.
fn scrub_time_limit(cli_minutes: Option<u64>, interval_secs: u64) -> Option<Duration> {
    let minutes = cli_minutes.unwrap_or(if interval_secs == 0 { 120 } else { 15 });
    (minutes > 0).then(|| Duration::from_secs(minutes.saturating_mul(60)))
}

/// Hours after which contents are checked again, and hours without a check that raise an alarm.
fn scrub_hours(cli: &Cli, is_s3: bool) -> Result<(i64, i64), String> {
    let ttl = cli
        .scrub_ttl_hours
        .unwrap_or(if is_s3 { 168 } else { 24 })
        .max(0);
    let max_age = match cli.scrub_max_age_hours {
        None => ttl.saturating_add(48),
        Some(hours) if hours <= 0 => 0,
        Some(hours) if hours < ttl => {
            return Err(format!(
                "--scrub-max-age-hours ({hours}) must not be shorter than --scrub-ttl-hours ({ttl}): archives would count as overdue before their next check"
            ));
        }
        Some(hours) => hours,
    };
    Ok((ttl, max_age))
}

fn parse_smtp_tls_mode(raw: &str) -> SmtpTlsMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "implicit" | "implicit_tls" | "smtps" => SmtpTlsMode::ImplicitTls,
        "starttls" | "start_tls" => SmtpTlsMode::StartTls,
        "none" | "plain" => SmtpTlsMode::None,
        _ => SmtpTlsMode::Auto,
    }
}

/// `None` without any mail server. An incomplete setup is an error: otherwise nobody would notice
/// that no alert is ever sent.
fn build_smtp_config(cli: &Cli) -> Result<Option<SmtpConfig>, String> {
    let given = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let Some(host) = given(&cli.smtp_host) else {
        return Ok(None);
    };
    let from = given(&cli.smtp_from).ok_or(
        "--smtp-host is set, but the sender is missing, so no alert could be sent. Next step: set --smtp-from (or DB2WORM_SMTP_FROM)",
    )?;
    let to: Vec<String> = cli
        .smtp_to
        .iter()
        .map(|to| to.trim().to_string())
        .filter(|to| !to.is_empty())
        .collect();
    if to.is_empty() {
        return Err(
            "--smtp-host is set, but no recipient, so no alert could be sent. Next step: set --smtp-to (or DB2WORM_SMTP_TO)"
                .to_string(),
        );
    }
    let password = std::env::var(&cli.smtp_password_env)
        .ok()
        .filter(|p| !p.is_empty())
        .map(SecretString::new);
    Ok(Some(SmtpConfig {
        host,
        port: cli.smtp_port,
        username: cli.smtp_user.clone().unwrap_or_default(),
        password,
        from,
        to,
        tls_mode: parse_smtp_tls_mode(&cli.smtp_tls_mode),
    }))
}

fn read_trimmed_secret_file(path: &std::path::Path) -> Result<SecretString, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "Failed to read S3 secret key file '{}': {e}",
            path.display()
        )
    })?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(format!("S3 secret key file '{}' is empty", path.display()));
    }
    Ok(SecretString::new(trimmed.to_string()))
}

fn build_s3_config(cli: &Cli) -> Result<Option<WatchS3Config>, String> {
    let endpoint = cli
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let bucket = cli
        .s3_bucket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_other_s3_flags =
        cli.s3_ca_cert.is_some() || cli.s3_secret_key_file.is_some() || cli.s3_skip_scrub;

    let Some(endpoint) = endpoint else {
        if bucket.is_some() || has_other_s3_flags {
            return Err(
                "S3 options (--s3-bucket / --s3-ca-cert / --s3-secret-key-file / --s3-skip-scrub) require --s3-endpoint"
                    .to_string(),
            );
        }
        return Ok(None);
    };
    let Some(bucket) = bucket else {
        return Err(
            "--s3-bucket (or DB2WORM_S3_BUCKET) is required with --s3-endpoint".to_string(),
        );
    };
    let access_key_id = std::env::var(&cli.s3_access_key_env)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            format!(
                "S3 access key env var '{}' is not set or empty",
                cli.s3_access_key_env
            )
        })?;
    let secret_access_key = if let Some(ref file) = cli.s3_secret_key_file {
        read_trimmed_secret_file(file)?
    } else {
        let raw = std::env::var(&cli.s3_secret_key_env)
            .ok()
            .map(|v| v.trim_end_matches(['\r', '\n']).to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                format!(
                    "S3 secret key env var '{}' is not set or empty (or pass --s3-secret-key-file)",
                    cli.s3_secret_key_env
                )
            })?;
        SecretString::new(raw)
    };
    Ok(Some(WatchS3Config {
        endpoint: endpoint.to_string(),
        region: cli.s3_region.trim().to_string(),
        bucket: bucket.to_string(),
        subdir: cli.s3_subdir.trim().to_string(),
        access_key_id,
        secret_access_key,
        ca_cert_path: cli.s3_ca_cert.clone(),
        allow_insecure_http: false,
        skip_sha256_scrub: cli.s3_skip_scrub,
    }))
}

fn write_status_snapshot(state_dir: &std::path::Path, report: &WatchAuditReport) {
    let Ok(json) = serde_json::to_string_pretty(report) else {
        return;
    };
    if let Err(err) = write_file_atomic(&state_dir.join("watcher_status.json"), &json) {
        warn!(error = %err, "Failed to persist watcher_status.json");
    }
}

#[cfg(test)]
async fn execute_audit_cycle(
    cfg: &WatchConfig,
    notify_cfg: &NotifyConfig,
    locale: Locale,
) -> ExitCode {
    execute_audit_cycle_with_cancel(cfg, None, notify_cfg, locale, None).await
}

async fn execute_audit_cycle_with_cancel(
    cfg: &WatchConfig,
    s3_cfg: Option<&WatchS3Config>,
    notify_cfg: &NotifyConfig,
    locale: Locale,
    cancel: Option<Arc<AtomicBool>>,
) -> ExitCode {
    let target_label = if s3_cfg.is_some() { "S3" } else { "NAS" };
    let audit_res = if let Some(s3) = s3_cfg {
        Ok(run_s3_audit_planned_with_cancel(cfg, s3, Utc::now(), cancel.as_deref()).await)
    } else {
        let cfg_owned = cfg.clone();
        // Run blocking multi-GB SHA-256 verification on Tokio's blocking pool with cooperative
        // cancellation so SIGTERM/SIGINT exits promptly even during multi-TB scrubs (#51, #123).
        tokio::task::spawn_blocking(move || {
            run_nas_audit_planned_with_cancel(&cfg_owned, Utc::now(), cancel.as_deref())
        })
        .await
    };

    match audit_res {
        Ok(Err(WatchError::Cancelled)) => {
            info!("Watcher audit interrupted cleanly by shutdown signal");
            ExitCode::SUCCESS
        }
        Ok(Ok(planned)) => {
            let report = &planned.report;
            write_status_snapshot(&cfg.state_dir, report);
            if let Ok(json) = serde_json::to_string_pretty(report) {
                println!("{json}");
            }

            let mut state_committed = true;
            if let Ok(notifier) = Notifier::new(notify_cfg.clone()) {
                if report.healthy {
                    if let Err(err) = notifier.ping_dead_man_switch(report.operation_id).await {
                        warn!(operation_id = %report.operation_id, error = %err, "Dead-Man's-Switch ping failed");
                    }
                    if planned.decision == AlertDecision::SendRecovery {
                        let disp = notifier
                            .dispatch_report(&NotificationMessage {
                                operation_id: report.operation_id,
                                severity: "RECOVERY".to_string(),
                                title: "ALL CLEAR: DB2WORM backups healthy".to_string(),
                                body: format!(
                                    "All {} manifests verified cleanly on {target_label}.",
                                    report.manifests_total
                                ),
                            })
                            .await;
                        if !notifier.confirms_delivery(&disp) {
                            warn!(errors = ?disp.errors, "Recovery delivery failed; deferring AlertState commit for retry");
                            state_committed = false;
                        }
                    }
                } else if matches!(
                    planned.decision,
                    AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
                ) {
                    let disp = notifier
                        .dispatch_report(&NotificationMessage {
                            operation_id: report.operation_id,
                            severity: "CRITICAL".to_string(),
                            title: format!("DB2WORM {target_label} audit detected backup problems"),
                            body: report.problems.join("\n"),
                        })
                        .await;
                    if !notifier.confirms_delivery(&disp) {
                        warn!(errors = ?disp.errors, "Alert delivery failed; deferring AlertState commit so next cycle retries (#34)");
                        state_committed = false;
                    }
                }
            }
            let skip_noop_save = planned.decision == AlertDecision::HealthyNoOp
                && planned.alert_state_path.is_file();
            if state_committed
                && !skip_noop_save
                && let Err(err) = planned.next_alert_state.save(&planned.alert_state_path)
            {
                warn!(error = %err, "Failed to persist alert_state.json");
            }
            if report.healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Ok(Err(err)) => {
            handle_fatal_audit_error(cfg, target_label, notify_cfg, locale, err.to_string()).await;
            ExitCode::FAILURE
        }
        Err(join_err) => {
            handle_fatal_audit_error(
                cfg,
                target_label,
                notify_cfg,
                locale,
                format!("Watcher audit worker panicked/cancelled: {join_err}"),
            )
            .await;
            ExitCode::FAILURE
        }
    }
}

/// Persists an unhealthy status snapshot and dispatches a deduplicated alert on fatal audit errors
/// such as an unmounted NAS share (`RootNotFound`, #34, #51) or unreachable S3 endpoint.
async fn handle_fatal_audit_error(
    cfg: &WatchConfig,
    target_label: &str,
    notify_cfg: &NotifyConfig,
    locale: Locale,
    detail: String,
) {
    let op_id = OperationId::new();
    let now = Utc::now();
    let actionable = ActionableError::new(
        op_id,
        "E_WATCH_AUDIT",
        detail.clone(),
        translate(locale, MessageKey::NextStepCheckWormConfig),
    );
    error!("{actionable}");
    eprintln!("{actionable}");

    let problems = vec![format!("Fatal watcher audit error: {detail}")];
    let state_path = cfg.state_dir.join("alert_state.json");
    let cur_state = AlertState::load(&state_path).unwrap_or_default();
    let (decision, next_state) =
        plan_alert_transition(&cur_state, &problems, cfg.reminder_hours, now);
    let decision_label = match &decision {
        AlertDecision::SendNewAlert { .. } => "send_new_alert",
        AlertDecision::SendReminder { .. } => "send_reminder",
        AlertDecision::SuppressDuplicate => "suppress_duplicate",
        AlertDecision::SendRecovery => "send_recovery",
        AlertDecision::HealthyNoOp => "healthy_noop",
    }
    .to_string();

    let report = WatchAuditReport {
        operation_id: op_id,
        checked_at_utc: now,
        manifests_total: 0,
        manifests_verified_now: 0,
        worm_readonly_archives: 0,
        worm_immutable_archives: 0,
        orphaned_archives: 0,
        degraded_sidecars: 0,
        scrub_pending: 0,
        scrub_overdue: 0,
        oldest_check_at_utc: None,
        contents_not_checked: false,
        total_used_bytes: 0,
        active_checks: vec!["fatal_error".to_string()],
        problems: problems.clone(),
        healthy: false,
        alert_decision: decision_label,
    };
    write_status_snapshot(&cfg.state_dir, &report);

    if matches!(
        decision,
        AlertDecision::SendNewAlert { .. } | AlertDecision::SendReminder { .. }
    ) && let Ok(notifier) = Notifier::new(notify_cfg.clone())
    {
        let disp = notifier
            .dispatch_report(&NotificationMessage {
                operation_id: op_id,
                severity: "CRITICAL".to_string(),
                title: format!("DB2WORM {target_label} watcher failed to run audit"),
                body: problems.join("\n"),
            })
            .await;
        if notifier.confirms_delivery(&disp) {
            let _ = next_state.save(&state_path);
        }
    }
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let locale = Locale::parse_or_default(&cli.lang);
    let interval_secs = cli.interval_secs;
    let config = build_s3_config(&cli).and_then(|s3_cfg| {
        let hours = scrub_hours(&cli, s3_cfg.is_some())?;
        Ok((s3_cfg, hours, build_smtp_config(&cli)?))
    });
    let (s3_cfg, (scrub_ttl_hours, scrub_max_age_hours), smtp) = match config {
        Ok(config) => config,
        Err(detail) => {
            let op_id = OperationId::new();
            let actionable = ActionableError::new(
                op_id,
                "E_WATCH_CONFIG",
                detail,
                translate(locale, MessageKey::NextStepCheckWormConfig),
            );
            error!("{actionable}");
            eprintln!("{actionable}");
            return ExitCode::FAILURE;
        }
    };

    let cfg = WatchConfig {
        backup_root: cli.backup_root,
        state_dir: cli.state_dir,
        required_databases: cli.required_dbs,
        retired_databases: cli.retired_dbs,
        max_full_age_hours: cli.max_full_age_hours,
        max_diff_age_minutes_day: cli.max_diff_age_minutes_day,
        max_diff_age_minutes_night: cli.max_diff_age_minutes_night,
        check_diffs: cli.check_diffs,
        max_log_age_minutes: cli.max_log_age_minutes,
        check_logs: cli.check_logs,
        quota_bytes: cli.quota_gb.saturating_mul(db2worm_core::GIB),
        max_usage_percent: cli.max_usage_percent,
        min_server_free_bytes: cli.min_server_free_gb.saturating_mul(db2worm_core::GIB),
        max_stuck_part_age_hours: WatchConfig::default().max_stuck_part_age_hours,
        orphan_archive_grace_minutes: cli.orphan_grace_minutes,
        require_worm_locked: cli.require_worm_locked,
        worm_lock_grace_minutes: cli.worm_lock_grace_minutes.max(0),
        min_worm_lock_days: cli.min_worm_lock_days,
        verify_scrub_ttl_hours: scrub_ttl_hours,
        scrub_max_age_hours,
        scrub_time_limit: scrub_time_limit(cli.scrub_max_minutes, interval_secs),
        diff_daytime_start_hour_utc: cli.diff_daytime_start_hour.min(23),
        diff_daytime_end_hour_utc: cli.diff_daytime_end_hour.min(23),
        allow_empty_inventory: cli.allow_empty,
        reminder_hours: cli.reminder_hours,
    };

    let notify_cfg = NotifyConfig {
        smtp,
        telegram: None,
        webhook_urls: cli.webhook_url.into_iter().collect(),
        dead_man_switch_url: cli.ping_url,
        reminder_hours: cfg.reminder_hours,
        allow_insecure_local_urls: cli.allow_insecure_local_urls,
    };

    let cancel_flag = Arc::new(AtomicBool::new(false));
    if interval_secs == 0 {
        let sig_flag = Arc::clone(&cancel_flag);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            sig_flag.store(true, Ordering::SeqCst);
        });
        return execute_audit_cycle_with_cancel(
            &cfg,
            s3_cfg.as_ref(),
            &notify_cfg,
            locale,
            Some(cancel_flag),
        )
        .await;
    }

    info!(
        interval_secs,
        mode = if s3_cfg.is_some() { "s3" } else { "nas" },
        "Starting DB2WORM independent watcher loop"
    );
    let sig_flag = Arc::clone(&cancel_flag);
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        sig_flag.store(true, Ordering::SeqCst);
        let _ = stop_tx.send(true);
    });
    loop {
        if cancel_flag.load(Ordering::SeqCst) {
            info!("Shutdown signal received, stopping db2worm-watch cleanly");
            return ExitCode::SUCCESS;
        }
        let _ = execute_audit_cycle_with_cancel(
            &cfg,
            s3_cfg.as_ref(),
            &notify_cfg,
            locale,
            Some(Arc::clone(&cancel_flag)),
        )
        .await;
        if cancel_flag.load(Ordering::SeqCst) {
            info!("Shutdown signal received, stopping db2worm-watch cleanly");
            return ExitCode::SUCCESS;
        }
        tokio::select! {
            _ = stop_rx.changed() => {
                info!("Shutdown signal received, stopping db2worm-watch cleanly");
                return ExitCode::SUCCESS;
            }
            () = tokio::time::sleep(Duration::from_secs(interval_secs)) => {}
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::Utc;
    use db2worm_core::{
        BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB, MANIFEST_SCHEMA_VERSION,
        MsSqlLsnMetadata, WormProtectionLevel, sha256_file,
    };
    use db2worm_watch::run_nas_audit;
    use tempfile::tempdir;

    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn write_backup_engine(
        root: &std::path::Path,
        db: &str,
        engine: DatabaseEngine,
        kind: BackupKind,
        name: &str,
        bytes: &[u8],
        created: chrono::DateTime<Utc>,
        lsn: Option<MsSqlLsnMetadata>,
    ) -> std::path::PathBuf {
        let dir = root.join(db).join(kind.as_str());
        std::fs::create_dir_all(&dir).unwrap();
        let archive = dir.join(name);
        std::fs::write(&archive, bytes).unwrap();
        let (sha, len) = sha256_file(&archive).unwrap();
        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: name.to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: "orig.bak".to_string(),
            original_size_bytes: len,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: lsn,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            dir.join(manifest.manifest_file_name()),
            manifest.to_pretty_json().unwrap(),
        )
        .unwrap();
        archive
    }

    fn write_backup(
        root: &std::path::Path,
        db: &str,
        kind: BackupKind,
        name: &str,
        bytes: &[u8],
        lsn: Option<MsSqlLsnMetadata>,
    ) -> std::path::PathBuf {
        write_backup_engine(
            root,
            db,
            DatabaseEngine::MsSql,
            kind,
            name,
            bytes,
            Utc::now(),
            lsn,
        )
    }

    #[test]
    fn file_backups_are_checked_but_their_age_only_counts_when_required() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let now = Utc::now();
        write_backup(&nas, "shop", BackupKind::Full, "s.7z", b"db", None);
        let files = |kind, name: &str, days| {
            write_backup_engine(
                &nas.join("_files"),
                "images",
                DatabaseEngine::Files,
                kind,
                name,
                name.as_bytes(),
                now - chrono::Duration::days(days),
                None,
            )
        };
        files(BackupKind::Full, "f.7z", 30);
        let diff = files(BackupKind::Diff, "d.7z", 20);
        let mut cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("state"),
            ..Default::default()
        };
        let report = run_nas_audit(&cfg, now).unwrap();
        assert!(report.healthy, "{:?}", report.problems);
        assert_eq!(report.manifests_verified_now, 3);

        cfg.required_databases = vec!["shop".to_string(), "images".to_string()];
        let report = run_nas_audit(&cfg, now).unwrap();
        assert_eq!(report.problems.len(), 1, "{:?}", report.problems);
        assert!(
            report.problems[0].contains("'images'"),
            "{:?}",
            report.problems
        );
        files(BackupKind::Diff, "today.7z", 0);
        let report = run_nas_audit(&cfg, now).unwrap();
        assert!(report.healthy, "{:?}", report.problems);

        std::fs::write(diff, b"broken").unwrap();
        assert!(!run_nas_audit(&cfg, now).unwrap().healthy);

        std::fs::remove_dir_all(nas.join("_files/images/FULL")).unwrap();
        // Also without a list of required databases.
        for required in [cfg.required_databases.clone(), Vec::new()] {
            cfg.required_databases = required;
            let report = run_nas_audit(&cfg, now).unwrap();
            assert!(
                report
                    .problems
                    .iter()
                    .any(|p| p.contains("builds on is missing")),
                "{:?}",
                report.problems
            );
        }
    }

    #[test]
    fn watcher_detects_empty_root_digest_drift_orphans_overdue_diff_and_mixed_engines() {
        let tmp = tempdir().unwrap();

        // Regression test for #10: empty backup root MUST NOT report healthy!
        let empty_nas = tmp.path().join("empty_nas");
        std::fs::create_dir_all(&empty_nas).unwrap();
        let empty_cfg = WatchConfig {
            backup_root: empty_nas,
            state_dir: tmp.path().join("empty_state"),
            ..Default::default()
        };
        let r_empty = run_nas_audit(&empty_cfg, Utc::now()).unwrap();
        assert!(!r_empty.healthy);
        assert!(
            r_empty
                .problems
                .iter()
                .any(|p| p.contains("No backup manifests found"))
        );

        let nas = tmp.path().join("nas");
        let state = tmp.path().join("state");

        // Regression test for #18: modifying expected SHA-256 in manifest MUST invalidate cached verification
        // AND restoring expected SHA-256 MUST clear the failure!
        let arch = write_backup(&nas, "cache_db", BackupKind::Full, "c.7z", b"payload", None);
        let manifest_path = arch.parent().unwrap().join("c.7z.manifest.json");
        let orig_manifest_json = std::fs::read_to_string(&manifest_path).unwrap();

        let cache_cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: state.clone(),
            ..Default::default()
        };
        let r1 = run_nas_audit(&cache_cfg, Utc::now()).unwrap();
        assert!(r1.healthy, "unexpected: {:?}", r1.problems);
        assert_eq!(r1.manifests_verified_now, 1);

        // Tamper ONLY manifest expected SHA-256 (archive size & mtime unchanged!) -> MUST catch mismatch!
        let mut altered: BackupManifest = serde_json::from_str(&orig_manifest_json).unwrap();
        altered.archive_sha256 = "0".repeat(64);
        std::fs::write(&manifest_path, altered.to_pretty_json().unwrap()).unwrap();
        let r2 = run_nas_audit(&cache_cfg, Utc::now()).unwrap();
        assert!(!r2.healthy);
        assert_eq!(r2.manifests_verified_now, 0); // Detected straight from cached computed digest!
        assert!(
            r2.problems
                .iter()
                .any(|p| p.contains("SHA-256 checksum MISMATCH"))
        );

        // Restore valid manifest -> MUST clear previously cached mismatch!
        std::fs::write(&manifest_path, &orig_manifest_json).unwrap();
        let r3 = run_nas_audit(&cache_cfg, Utc::now()).unwrap();
        assert!(
            r3.healthy,
            "corrected manifest must clear failure: {:?}",
            r3.problems
        );

        // Regression test for #10 & #71: mixed MS SQL + PostgreSQL dump-only + overdue DIFF + orphaned `.7z` + skipped `#snapshot`!
        let now = Utc::now();
        write_backup_engine(
            &nas,
            "shop_pg",
            DatabaseEngine::PostgreSql,
            BackupKind::Full,
            "pg_full.7z",
            b"pg-dump",
            now,
            None,
        );
        // `#snapshot` & `@eaDir` must be skipped completely (#51)!
        std::fs::create_dir_all(nas.join("#snapshot").join("snap1")).unwrap();
        std::fs::write(
            nas.join("#snapshot").join("snap1").join("huge.7z"),
            b"ignored",
        )
        .unwrap();
        std::fs::create_dir_all(nas.join("@eaDir")).unwrap();
        std::fs::write(nas.join("@eaDir").join("meta.7z"), b"ignored").unwrap();

        // Orphaned `.7z` archive without `.manifest.json` (#71)
        let orphan_dir = nas.join("cache_db").join("FULL");
        std::fs::write(orphan_dir.join("orphan_no_manifest.7z"), b"orphan-bytes").unwrap();

        let mixed_cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("mixed_state"),
            required_databases: vec![
                "cache_db:mssql:full+diff".to_string(),
                "shop_pg:postgres:full".to_string(),
            ],
            check_diffs: true,
            check_logs: true,
            orphan_archive_grace_minutes: -1,
            require_worm_locked: true,
            worm_lock_grace_minutes: -1,
            ..Default::default()
        };
        let r_mix = run_nas_audit(&mixed_cfg, now).unwrap();
        assert!(!r_mix.healthy);
        assert_eq!(r_mix.orphaned_archives, 1);
        assert!(
            r_mix
                .problems
                .iter()
                .any(|p| p.contains("Orphaned archive without manifest"))
        );
        assert!(
            r_mix
                .problems
                .iter()
                .any(|p| p.contains("cache_db") && p.contains("no DIFF backup"))
        );
        assert!(r_mix.problems.iter().any(|p| p.contains("NOT WORM-locked")));
        // PostgreSQL dump-only DB MUST NOT be flagged for missing LOG or DIFF (#10)!
        assert!(
            !r_mix
                .problems
                .iter()
                .any(|p| p.contains("shop_pg") && (p.contains("LOG") || p.contains("DIFF")))
        );
        assert!(
            r_mix
                .active_checks
                .iter()
                .any(|c| c.contains("diff_max_age"))
        );
        assert!(
            r_mix
                .active_checks
                .iter()
                .any(|c| c.contains("log_max_age"))
        );
    }

    #[tokio::test]
    async fn watcher_retries_alert_after_webhook_503_and_alerts_on_missing_root() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let srv_hits = std::sync::Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = srv_hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = if n == 1 {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                };
                let _ = sock.write_all(resp).await;
                if n >= 3 {
                    break;
                }
            }
        });

        let tmp = tempdir().unwrap();
        let empty_nas = tmp.path().join("empty_nas");
        std::fs::create_dir_all(&empty_nas).unwrap();
        let state_dir = tmp.path().join("state");

        let cfg = WatchConfig {
            backup_root: empty_nas,
            state_dir: state_dir.clone(),
            ..Default::default()
        };
        let notify_cfg = NotifyConfig {
            webhook_urls: vec![format!("http://{addr}/hook")],
            allow_insecure_local_urls: true,
            ..Default::default()
        };

        // Run 1: webhook returns 503 -> AlertState MUST NOT be committed, so Run 2 retries (#34)!
        assert_eq!(
            execute_audit_cycle(&cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Run 2: retries immediately because Run 1 failed delivery -> gets 200 OK and commits AlertState!
        assert_eq!(
            execute_audit_cycle(&cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Run 3: same issue within reminder window -> suppressed (hit count stays 2)!
        assert_eq!(
            execute_audit_cycle(&cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 2);

        // Missing root -> fatal audit error MUST write unhealthy watcher_status.json AND dispatch alert (#34, #51)!
        let missing_cfg = WatchConfig {
            backup_root: tmp.path().join("does-not-exist"),
            state_dir: tmp.path().join("fatal_state"),
            ..Default::default()
        };
        assert_eq!(
            execute_audit_cycle(&missing_cfg, &notify_cfg, Locale::En).await,
            ExitCode::FAILURE
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 3);
        let snap =
            std::fs::read_to_string(missing_cfg.state_dir.join("watcher_status.json")).unwrap();
        assert!(snap.contains("Fatal watcher audit error"));

        server.abort();
    }

    #[test]
    fn watcher_detects_healthy_backups_tampered_checksum_and_lsn_gaps() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let state = tmp.path().join("state");

        let full_lsn = MsSqlLsnMetadata {
            first_lsn: "100".to_string(),
            last_lsn: "120".to_string(),
            checkpoint_lsn: "100".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g-full".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            is_damaged: false,
            ..Default::default()
        };
        let log1_lsn = MsSqlLsnMetadata {
            first_lsn: "120".to_string(),
            last_lsn: "150".to_string(),
            checkpoint_lsn: "120".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g-l1".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            is_damaged: false,
            ..Default::default()
        };

        let full_path = write_backup(
            &nas,
            "eazybusiness",
            BackupKind::Full,
            "full_1.7z",
            b"valid-full",
            Some(full_lsn),
        );
        write_backup(
            &nas,
            "eazybusiness",
            BackupKind::Log,
            "log_1.7z",
            b"valid-log",
            Some(log1_lsn),
        );

        let cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: state.clone(),
            required_databases: vec!["eazybusiness".to_string()],
            check_logs: true,
            ..Default::default()
        };

        let r1 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(r1.healthy, "unexpected problems: {:?}", r1.problems);
        assert_eq!(r1.manifests_total, 2);
        assert_eq!(r1.manifests_verified_now, 2);

        // Second run uses verification cache (0 re-hashed).
        let r2 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(r2.healthy);
        assert_eq!(r2.manifests_verified_now, 0);

        // Add a detached log creating an LSN gap (200..250 missing 150..200)!
        let gap_lsn = MsSqlLsnMetadata {
            first_lsn: "200".to_string(),
            last_lsn: "250".to_string(),
            checkpoint_lsn: "200".to_string(),
            database_backup_lsn: "100".to_string(),
            backup_set_guid: "g-l3".to_string(),
            differential_base_guid: None,
            recovery_fork_id: "fork-1".to_string(),
            is_damaged: false,
            ..Default::default()
        };
        write_backup(
            &nas,
            "eazybusiness",
            BackupKind::Log,
            "log_3.7z",
            b"detached-log",
            Some(gap_lsn),
        );
        let r3 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(!r3.healthy);
        assert!(r3.problems.iter().any(|p| p.contains("LSN gap")));
        assert_eq!(r3.alert_decision, "send_new_alert");

        // Corrupt a fresh manifest archive -> SHA-256 mismatch detected!
        let bad_path = write_backup(
            &nas,
            "otherdb",
            BackupKind::Full,
            "corrupt.7z",
            b"orig",
            None,
        );
        std::fs::write(&bad_path, b"TAMPERED").unwrap();
        let r4 = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(
            r4.problems
                .iter()
                .any(|p| p.contains("SHA-256 checksum MISMATCH"))
        );

        assert!(full_path.exists());

        // Edge-case audit coverage: invalid manifest, missing archive, stuck `.part`, quota, low server free space, missing required DB
        let bad_dir = nas.join("edge").join("FULL");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join("broken.7z.manifest.json"), b"{not-json").unwrap();
        std::fs::write(bad_dir.join("stuck.7z.part"), b"partial").unwrap();

        let missing_arch_manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "edge".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: Utc::now() - chrono::Duration::hours(48),
            created_at_epoch: (Utc::now() - chrono::Duration::hours(48)).timestamp(),
            archive_file_name: "gone.7z".to_string(),
            archive_size_bytes: 100,
            archive_sha256: "b".repeat(64),
            original_file_name: "edge.bak".to_string(),
            original_size_bytes: 200,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: GIB,
            worm_level_at_upload: WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            bad_dir.join(missing_arch_manifest.manifest_file_name()),
            missing_arch_manifest.to_pretty_json().unwrap(),
        )
        .unwrap();

        let strict_cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("state2"),
            required_databases: vec!["edge".to_string(), "never_backed_up".to_string()],
            check_logs: false,
            max_full_age_hours: 24,
            max_stuck_part_age_hours: -1,
            quota_bytes: 10,
            max_usage_percent: 50,
            min_server_free_bytes: 500 * GIB,
            ..Default::default()
        };
        let r5 = run_nas_audit(&strict_cfg, Utc::now()).unwrap();
        assert!(!r5.healthy);
        assert!(r5.problems.iter().any(|p| p.contains("Invalid manifest")));
        assert!(
            r5.problems
                .iter()
                .any(|p| p.contains("Missing backup archive"))
        );
        assert!(
            r5.problems
                .iter()
                .any(|p| p.contains("Stuck partial upload"))
        );
        assert!(r5.problems.iter().any(|p| p.contains("never_backed_up")));
        assert!(r5.problems.iter().any(|p| p.contains("NAS backup quota")));
        assert!(
            r5.problems
                .iter()
                .any(|p| p.contains("Backup server free space"))
        );

        // Status snapshot persistence & SMTP CLI builder
        write_status_snapshot(&strict_cfg.state_dir, &r5);
        let snap =
            std::fs::read_to_string(strict_cfg.state_dir.join("watcher_status.json")).unwrap();
        assert!(snap.contains("Backup server free space"));

        let cli_no_smtp = Cli::try_parse_from(["db2worm-watch"]).unwrap();
        assert!(build_smtp_config(&cli_no_smtp).unwrap().is_none());
        let cli_smtp = Cli::try_parse_from([
            "db2worm-watch",
            "--smtp-host",
            "mail.example.com",
            "--smtp-port",
            "465",
            "--smtp-tls-mode",
            "auto",
            "--smtp-user",
            "alerts@example.com",
            "--smtp-from",
            "alerts@example.com",
            "--smtp-to",
            "admin@example.com,ops@example.com",
            "--interval-secs",
            "300",
            "--check-diffs",
            "--check-logs",
        ])
        .unwrap();
        assert_eq!(cli_smtp.interval_secs, 300);
        assert!(cli_smtp.check_diffs && cli_smtp.check_logs);
        for missing in ["--smtp-to=a@example.com", "--smtp-from=a@example.com"] {
            let args = ["db2worm-watch", "--smtp-host=mail.example.com", missing];
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(build_smtp_config(&cli).is_err(), "{missing}");
        }
        let smtp_cfg = build_smtp_config(&cli_smtp).unwrap().unwrap();
        assert_eq!(smtp_cfg.host, "mail.example.com");
        assert_eq!(smtp_cfg.port, 465);
        assert_eq!(smtp_cfg.to.len(), 2);

        // Multi-server source_id isolation & case-insensitive required_databases matching (#103)
        let multi_nas = tmp.path().join("multi_nas");
        for (srv, guid_suffix) in [("srv-a", "a"), ("srv-b", "b")] {
            let dir = multi_nas.join(format!("eazy_{srv}")).join("FULL");
            std::fs::create_dir_all(&dir).unwrap();
            let arch = dir.join(format!("full_{srv}.7z"));
            std::fs::write(&arch, b"archive-bytes").unwrap();
            let (sha, len) = sha256_file(&arch).unwrap();
            let now = Utc::now();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: BackupId::new(),
                engine: DatabaseEngine::MsSql,
                database_name: "eazybusiness".to_string(),
                backup_kind: BackupKind::Full,
                is_copy_only: false,
                created_at_utc: now,
                created_at_epoch: now.timestamp(),
                archive_file_name: format!("full_{srv}.7z"),
                archive_size_bytes: len,
                archive_sha256: sha,
                original_file_name: "eazy.bak".to_string(),
                original_size_bytes: len,
                encrypted: true,
                header_encrypted: true,
                compression_level: 3,
                server_free_bytes: 200 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: "100".to_string(),
                    last_lsn: "150".to_string(),
                    checkpoint_lsn: "120".to_string(),
                    database_backup_lsn: "100".to_string(),
                    backup_set_guid: format!("guid-{guid_suffix}"),
                    differential_base_guid: None,
                    recovery_fork_id: format!("fork-{guid_suffix}"),
                    is_damaged: false,
                    ..Default::default()
                }),
                tool_version: "1.0.0-rc.4".to_string(),
                source_id: Some(format!("mssql:{srv}:1433:-:eazybusiness")),
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            };
            std::fs::write(
                dir.join(m.manifest_file_name()),
                m.to_pretty_json().unwrap(),
            )
            .unwrap();
        }
        let multi_cfg = WatchConfig {
            backup_root: multi_nas.clone(),
            state_dir: tmp.path().join("state_multi"),
            // Verify colon-delimited source_id specs work cleanly in `required_databases` (#123)!
            required_databases: vec![
                "mssql:srv-a:1433:-:eazybusiness".to_string(),
                "mssql:srv-b:1433:-:eazybusiness:mssql:full".to_string(),
            ],
            ..Default::default()
        };
        let multi_report = run_nas_audit(&multi_cfg, Utc::now()).unwrap();
        assert!(
            multi_report.healthy,
            "multi-server source_id required_databases must stay healthy: {:?}",
            multi_report.problems
        );

        // Regression test for #123 & #115:
        // 1) `verify_scrub_ttl_hours = 0` MUST scrub every run (never disable scrubbing forever).
        let scrub_zero_cfg = WatchConfig {
            backup_root: multi_nas.clone(),
            state_dir: multi_cfg.state_dir.clone(),
            verify_scrub_ttl_hours: 0,
            ..Default::default()
        };
        let r_scrub = run_nas_audit(&scrub_zero_cfg, Utc::now()).unwrap();
        assert_eq!(r_scrub.manifests_verified_now, 2);

        // 2) Cooperative SIGTERM cancellation aborts active audit cleanly.
        let cancel_flag = AtomicBool::new(true);
        assert!(matches!(
            run_nas_audit_planned_with_cancel(&multi_cfg, Utc::now(), Some(&cancel_flag)),
            Err(WatchError::Cancelled)
        ));

        // 3) Raw `.BAK` / `.trn` / `.dump` orphans (case-insensitive) are detected (#115)
        // AND per-server low free space is NOT masked by a newer healthy server (#123)!
        let srv_low_dir = multi_nas.join("low_srv").join("FULL");
        std::fs::create_dir_all(&srv_low_dir).unwrap();
        std::fs::write(srv_low_dir.join("ORPHAN_RAW.BAK"), b"raw-orphan").unwrap();
        let low_arch = srv_low_dir.join("low.7z");
        std::fs::write(&low_arch, b"low-bytes").unwrap();
        let (low_sha, low_len) = sha256_file(&low_arch).unwrap();
        let older_ts = Utc::now() - chrono::Duration::minutes(10);
        let low_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "eazybusiness".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: older_ts,
            created_at_epoch: older_ts.timestamp(),
            archive_file_name: "low.7z".to_string(),
            archive_size_bytes: low_len,
            archive_sha256: low_sha,
            original_file_name: "low.dump".to_string(),
            original_size_bytes: low_len,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 5 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.7".to_string(),
            source_id: Some("postgres:srv-low:5432:-:eazybusiness".to_string()),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            srv_low_dir.join(low_m.manifest_file_name()),
            low_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        let per_srv_cfg = WatchConfig {
            backup_root: multi_nas,
            state_dir: tmp.path().join("state_per_srv"),
            orphan_archive_grace_minutes: -1,
            min_server_free_bytes: 50 * GIB,
            ..Default::default()
        };
        let r_per_srv = run_nas_audit(&per_srv_cfg, Utc::now()).unwrap();
        assert_eq!(r_per_srv.orphaned_archives, 1);
        assert!(
            r_per_srv
                .problems
                .iter()
                .any(|p| p.contains("postgres:srv-low:5432:-") && p.contains("free space"))
        );

        // 4) Enabling `require_worm_locked` after an earlier disabled audit MUST NOT reuse an
        //    unchecked `is_immutable: false` cache entry: `immutable_checked` transitions false -> true.
        let cache_file = per_srv_cfg.state_dir.join("verified_cache.json");
        let cache_before = std::fs::read_to_string(&cache_file).unwrap();
        assert!(cache_before.contains("\"immutable_checked\":false"));
        let mut worm_cfg = per_srv_cfg.clone();
        worm_cfg.require_worm_locked = true;
        worm_cfg.worm_lock_grace_minutes = 0;
        let _ = run_nas_audit(&worm_cfg, Utc::now()).unwrap();
        let cache_after = std::fs::read_to_string(&cache_file).unwrap();
        assert!(cache_after.contains("\"immutable_checked\":true"));
        // Subsequent run hits the cached `immutable_checked == true` path without re-hashing.
        let r_worm_cached = run_nas_audit(&worm_cfg, Utc::now()).unwrap();
        assert_eq!(r_worm_cached.manifests_verified_now, 0);
        // Switching back to `require_worm_locked = false` preserves `immutable_checked: true` in cache.
        let _ = run_nas_audit(&per_srv_cfg, Utc::now()).unwrap();
        let cache_preserved = std::fs::read_to_string(&cache_file).unwrap();
        assert!(cache_preserved.contains("\"immutable_checked\":true"));

        // 5) Block 2 regressions (#21, #30, #33):
        let b2_dir = tempdir().unwrap();
        let b2_nas = b2_dir.path().join("nas");
        let b2_state = b2_dir.path().join("state");
        std::fs::create_dir_all(b2_nas.join("mssql").join("FULL")).unwrap();
        std::fs::create_dir_all(b2_nas.join("pg").join("FULL")).unwrap();
        let fresh_ts = Utc::now() - chrono::Duration::minutes(30);

        let ms_arch = b2_nas.join("mssql").join("FULL").join("shared_ms.7z");
        std::fs::write(&ms_arch, b"ms-data").unwrap();
        let (ms_sha, ms_len) = sha256_file(&ms_arch).unwrap();
        let ms_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "shared_db".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: fresh_ts,
            created_at_epoch: fresh_ts.timestamp(),
            archive_file_name: "shared_ms.7z".to_string(),
            archive_size_bytes: ms_len,
            archive_sha256: ms_sha,
            original_file_name: "shared_ms.bak".to_string(),
            original_size_bytes: ms_len,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 50 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            b2_nas
                .join("mssql")
                .join("FULL")
                .join(ms_m.manifest_file_name()),
            ms_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        // Renamed manifest copy MUST be rejected as filename mismatch (#33).
        std::fs::write(
            b2_nas
                .join("mssql")
                .join("FULL")
                .join("renamed_copy.manifest.json"),
            ms_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        // Single non-UTF-8 manifest MUST be recorded as a problem without aborting the audit (#33).
        std::fs::write(
            b2_nas
                .join("mssql")
                .join("FULL")
                .join("bad_utf8.manifest.json"),
            [0xFFu8, 0xFE, 0xFD],
        )
        .unwrap();
        // Missing-archive manifest MUST NOT satisfy bucket freshness checks (#33).
        let ghost_m = BackupManifest {
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            archive_file_name: "missing_pg.7z".to_string(),
            source_id: None,
            ..ms_m.clone()
        };
        std::fs::write(
            b2_nas
                .join("pg")
                .join("FULL")
                .join(ghost_m.manifest_file_name()),
            ghost_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        // Set chmod 444 on `shared_ms.7z` — on Linux/Unix this MUST NOT satisfy `require_worm_locked` (#21).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mut perms = std::fs::metadata(&ms_arch).unwrap().permissions();
            perms.set_mode(0o444);
            std::fs::set_permissions(&ms_arch, perms).unwrap();
        }
        let b2_cfg = WatchConfig {
            backup_root: b2_nas,
            state_dir: b2_state,
            required_databases: vec![
                "shared_db:mssql:full".to_string(),
                "shared_db:postgres:full".to_string(),
            ],
            require_worm_locked: true,
            worm_lock_grace_minutes: 0,
            ..Default::default()
        };
        let b2_rep = run_nas_audit(&b2_cfg, Utc::now()).unwrap();
        assert!(
            b2_rep
                .problems
                .iter()
                .any(|p| p.contains("Invalid UTF-8 manifest"))
        );
        assert!(
            b2_rep
                .problems
                .iter()
                .any(|p| p.contains("Manifest filename mismatch"))
        );
        // Missing PG archive must NOT silently match the healthy MS SQL bucket via engine_override (#30, #33)!
        assert!(
            b2_rep
                .problems
                .iter()
                .any(|p| p.contains("shared_db") && p.contains("no backup manifests found")),
            "expected missing PG bucket alert, got: {:?}",
            b2_rep.problems
        );
        #[cfg(unix)]
        assert!(
            b2_rep
                .problems
                .iter()
                .any(|p| p.contains("shared_ms.7z") && p.contains("NOT WORM-locked")),
            "chmod 444 must NOT satisfy require_worm_locked on Unix, got: {:?}",
            b2_rep.problems
        );
    }

    #[test]
    fn audit_detects_broken_active_fork_and_stale_plan_coverage() {
        let tmp = tempfile::tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let full_dir = nas.join("forkdb").join("FULL");
        let log_dir = nas.join("forkdb").join("LOG");
        std::fs::create_dir_all(&full_dir).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();
        let now = Utc::now();

        let write_m = |dir: &std::path::Path,
                       name: &str,
                       kind: BackupKind,
                       ts: chrono::DateTime<Utc>,
                       fork: &str,
                       guid: &str,
                       first_lsn: &str,
                       last_lsn: &str| {
            let payload = b"payload-bytes";
            std::fs::write(dir.join(name), payload).unwrap();
            let (sha, len) = db2worm_core::sha256_file(&dir.join(name)).unwrap();
            let m = BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: BackupId::new(),
                engine: DatabaseEngine::MsSql,
                database_name: "forkdb".to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: ts,
                created_at_epoch: ts.timestamp(),
                archive_file_name: name.to_string(),
                archive_size_bytes: len,
                archive_sha256: sha,
                original_file_name: format!("{name}.bak"),
                original_size_bytes: len,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 500 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                    first_lsn: first_lsn.to_string(),
                    last_lsn: last_lsn.to_string(),
                    checkpoint_lsn: first_lsn.to_string(),
                    database_backup_lsn: first_lsn.to_string(),
                    backup_set_guid: guid.to_string(),
                    differential_base_guid: None,
                    recovery_fork_id: fork.to_string(),
                    is_damaged: false,
                    backup_start_utc: Some(ts),
                    backup_finish_utc: Some(ts),
                    server_utc_offset_minutes: Some(0),
                    logical_files: Vec::new(),
                    has_backup_checksums: Some(true),
                }),
                pg_globals_status: None,
                tool_version: "1.0.0-rc.9".to_string(),
                source_id: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            };
            std::fs::write(
                dir.join(m.manifest_file_name()),
                m.to_pretty_json().unwrap(),
            )
            .unwrap();
        };

        // Recent fork-1 FULL+LOG satisfies raw FULL/LOG timestamp checks; newer fork-2 LOG is unanchored (#56).
        write_m(
            &full_dir,
            "f1.7z",
            BackupKind::Full,
            now - chrono::Duration::hours(2),
            "fork-1",
            "g-f1",
            "100",
            "110",
        );
        write_m(
            &log_dir,
            "f1_l1.7z",
            BackupKind::Log,
            now - chrono::Duration::minutes(10),
            "fork-1",
            "g-f1-l1",
            "110",
            "120",
        );
        write_m(
            &log_dir,
            "f2_l1.7z",
            BackupKind::Log,
            now - chrono::Duration::minutes(2),
            "fork-2",
            "g-f2-l1",
            "120",
            "130",
        );

        let cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("state"),
            check_logs: true,
            check_diffs: false,
            max_full_age_hours: 24,
            max_log_age_minutes: 30,
            worm_lock_grace_minutes: 60,
            ..Default::default()
        };
        let rep = run_nas_audit(&cfg, now).unwrap();
        assert!(
            rep.problems
                .iter()
                .any(|p| p.contains("broken restore chain")),
            "expected broken restore chain on unanchored active fork-2, got: {:?}",
            rep.problems
        );
        // Retiring a database lifts the age limits, not the check that its backups are restorable.
        let retired = run_nas_audit(
            &WatchConfig {
                retired_databases: vec!["forkdb".to_string()],
                ..cfg.clone()
            },
            now + chrono::Duration::days(30),
        )
        .unwrap();
        assert!(
            retired
                .problems
                .iter()
                .any(|p| p.contains("broken restore chain")),
            "{:?}",
            retired.problems
        );
        assert!(!retired.problems.iter().any(|p| p.contains("too old")));

        // Stale plan.covered_until_utc even when raw manifest created_at_utc is fresh (#56).
        let stale_nas = tmp.path().join("stale_nas");
        let stale_full_dir = stale_nas.join("forkdb").join("FULL");
        std::fs::create_dir_all(&stale_full_dir).unwrap();
        let payload = b"payload-bytes";
        std::fs::write(stale_full_dir.join("stale.7z"), payload).unwrap();
        let (sha, len) = db2worm_core::sha256_file(&stale_full_dir.join("stale.7z")).unwrap();
        let old_finish = now - chrono::Duration::hours(30);
        let stale_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "forkdb".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now - chrono::Duration::minutes(5),
            created_at_epoch: (now - chrono::Duration::minutes(5)).timestamp(),
            archive_file_name: "stale.7z".to_string(),
            archive_size_bytes: len,
            archive_sha256: sha,
            original_file_name: "stale.bak".to_string(),
            original_size_bytes: len,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 500 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: Some(db2worm_core::MsSqlLsnMetadata {
                first_lsn: "100".to_string(),
                last_lsn: "110".to_string(),
                checkpoint_lsn: "100".to_string(),
                database_backup_lsn: "100".to_string(),
                backup_set_guid: "g-stale".to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                backup_start_utc: Some(old_finish),
                backup_finish_utc: Some(old_finish),
                server_utc_offset_minutes: Some(0),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            }),
            pg_globals_status: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            stale_full_dir.join(stale_m.manifest_file_name()),
            stale_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        let stale_cfg = WatchConfig {
            backup_root: stale_nas,
            state_dir: tmp.path().join("state_stale"),
            check_logs: false,
            check_diffs: false,
            max_full_age_hours: 24,
            worm_lock_grace_minutes: 60,
            ..Default::default()
        };
        let stale_rep = run_nas_audit(&stale_cfg, now).unwrap();
        assert!(
            stale_rep
                .problems
                .iter()
                .any(|p| p.contains("recoverable chain stops at") && p.contains("max FULL age")),
            "expected stale plan coverage alert, got: {:?}",
            stale_rep.problems
        );

        // Regression test for #65: fresh PostgreSQL `AppDB` MUST NOT mask missing `appdb`.
        let pg_case_nas = tmp.path().join("pg_case_nas");
        let pg_dir = pg_case_nas.join("AppDB").join("FULL");
        std::fs::create_dir_all(&pg_dir).unwrap();
        let pg_arch = pg_dir.join("appdb_full.7z");
        std::fs::write(&pg_arch, b"pg-dump-bytes").unwrap();
        let (pg_sha, pg_len) = sha256_file(&pg_arch).unwrap();
        let pg_m = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::PostgreSql,
            database_name: "AppDB".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now - chrono::Duration::minutes(5),
            created_at_epoch: (now - chrono::Duration::minutes(5)).timestamp(),
            archive_file_name: "appdb_full.7z".to_string(),
            archive_size_bytes: pg_len,
            archive_sha256: pg_sha,
            original_file_name: "AppDB.dump".to_string(),
            original_size_bytes: pg_len,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.9".to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            pg_dir.join(pg_m.manifest_file_name()),
            pg_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        let pg_case_cfg = WatchConfig {
            backup_root: pg_case_nas,
            state_dir: tmp.path().join("state_pg_case"),
            required_databases: vec!["AppDB".to_string(), "appdb".to_string()],
            check_logs: false,
            check_diffs: false,
            max_full_age_hours: 24,
            ..Default::default()
        };
        let pg_case_rep = run_nas_audit(&pg_case_cfg, now).unwrap();
        assert!(!pg_case_rep.healthy);
        assert!(
            pg_case_rep
                .problems
                .iter()
                .any(|p| p.contains("Database 'appdb': no backup manifests found")),
            "expected missing lowercase PG 'appdb' to be reported, got: {:?}",
            pg_case_rep.problems
        );

        // Without a required list every discovered database must stay fresh, except retired ones.
        let mut retired_cfg = WatchConfig {
            required_databases: Vec::new(),
            ..pg_case_cfg
        };
        let later = now + chrono::Duration::days(3);
        let stale = run_nas_audit(&retired_cfg, later).unwrap();
        assert!(!stale.healthy);
        retired_cfg.retired_databases = vec!["appdb".to_string()];
        assert_eq!(
            run_nas_audit(&retired_cfg, later).unwrap().problems,
            stale.problems,
            "PostgreSQL names are case-sensitive"
        );
        retired_cfg.retired_databases = vec![" AppDB ".to_string()];
        let retired = run_nas_audit(&retired_cfg, later).unwrap();
        assert!(retired.healthy, "{:?}", retired.problems);
        assert_eq!(retired.manifests_total, 1);
        // An explicit requirement wins.
        retired_cfg.required_databases = vec!["AppDB".to_string()];
        assert!(!run_nas_audit(&retired_cfg, later).unwrap().healthy);
    }

    #[test]
    fn scrub_limit_leaves_the_rest_for_the_next_audit_and_never_hides_known_damage() {
        assert_eq!(scrub_time_limit(None, 300), Some(Duration::from_secs(900)));
        assert_eq!(scrub_time_limit(None, 0), Some(Duration::from_secs(7200)));
        assert_eq!(scrub_time_limit(Some(0), 300), None);

        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        write_backup(&nas, "a", BackupKind::Full, "a.7z", b"aaaa", None);
        let b = write_backup(&nas, "b", BackupKind::Full, "b.7z", b"bbbb", None);
        let unlimited = WatchConfig {
            backup_root: nas,
            state_dir: tmp.path().join("state"),
            max_full_age_hours: 10_000,
            verify_scrub_ttl_hours: 168,
            scrub_max_age_hours: 0,
            ..Default::default()
        };
        let none = WatchConfig {
            scrub_time_limit: Some(Duration::ZERO),
            ..unlimited.clone()
        };
        // One file per audit: the first one uses up the limit.
        let one = WatchConfig {
            scrub_time_limit: Some(Duration::from_nanos(1)),
            ..unlimited.clone()
        };
        let now = Utc::now();

        let first = run_nas_audit(&none, now).unwrap();
        assert!(first.healthy, "{:?}", first.problems);
        assert_eq!((first.manifests_verified_now, first.scrub_pending), (0, 2));
        let second = run_nas_audit(&one, now).unwrap();
        assert_eq!(
            (second.manifests_verified_now, second.scrub_pending),
            (1, 1)
        );
        let third = run_nas_audit(&one, now + chrono::Duration::hours(1)).unwrap();
        assert_eq!((third.manifests_verified_now, third.scrub_pending), (1, 0));

        // Both are due again: the oldest check (a) goes first, b keeps its last result.
        let due = now + chrono::Duration::hours(200);
        let fourth = run_nas_audit(&one, due).unwrap();
        assert!(fourth.healthy, "{:?}", fourth.problems);
        assert_eq!(
            (fourth.manifests_verified_now, fourth.scrub_pending),
            (1, 1)
        );
        let cache = std::fs::read_to_string(one.state_dir.join("verified_cache.json")).unwrap();
        let cache: serde_json::Value = serde_json::from_str(&cache).unwrap();
        let checked = |key: &str| cache["entries"][key]["verified_at_epoch"].as_i64();
        assert_eq!(checked("a/FULL/a.7z.manifest.json"), Some(due.timestamp()));

        // Damage that is already known stays reported while its new check waits. A changed file
        // waits as well, but goes first in the next audit.
        std::fs::write(&b, b"XXXX").unwrap();
        let found = run_nas_audit(&one, due).unwrap();
        assert!(!found.healthy);
        let later = due + chrono::Duration::hours(200);
        let waiting = run_nas_audit(&none, later).unwrap();
        assert_eq!(waiting.problems, found.problems);
        assert_eq!(waiting.scrub_pending, 2);
    }

    #[test]
    fn contents_are_checked_daily_and_a_check_that_falls_behind_raises_an_alarm() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        write_backup(&nas, "a", BackupKind::Full, "a.lzl", b"aaaa", None);
        let cfg = WatchConfig {
            backup_root: nas,
            state_dir: tmp.path().join("state"),
            max_full_age_hours: 10_000,
            ..Default::default()
        };
        let stuck = WatchConfig {
            scrub_time_limit: Some(Duration::ZERO),
            ..cfg.clone()
        };
        let start = Utc::now();
        let at = |hours: i64| start + chrono::Duration::hours(hours);
        let same_second = |a: Option<chrono::DateTime<Utc>>, b: chrono::DateTime<Utc>| {
            assert_eq!(a.map(|t| t.timestamp()), Some(b.timestamp()));
        };

        // Never checked: counts from when the watcher first saw it.
        for hours in [0, 30, 72] {
            let report = run_nas_audit(&stuck, at(hours)).unwrap();
            assert!(report.healthy, "{hours} h: {:?}", report.problems);
            assert_eq!((report.scrub_pending, report.scrub_overdue), (1, 0));
            same_second(report.oldest_check_at_utc, start);
        }
        let late = run_nas_audit(&stuck, at(73)).unwrap();
        assert!(!late.healthy);
        assert_eq!(
            (late.scrub_overdue, late.alert_decision.as_str()),
            (1, "send_new_alert")
        );
        // The same alarm is not sent again with every audit.
        let still_late = run_nas_audit(&stuck, at(74)).unwrap();
        assert_eq!(still_late.alert_decision, "suppress_duplicate");
        let checked = run_nas_audit(&cfg, at(75)).unwrap();
        assert!(checked.healthy, "{:?}", checked.problems);
        assert_eq!(checked.alert_decision, "send_recovery");
        same_second(checked.oldest_check_at_utc, at(75));

        // Damage that changes neither size nor times is found with the next daily check.
        let cache_path = cfg.state_dir.join("verified_cache.json");
        let mut cache: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&cache_path).unwrap()).unwrap();
        let archive = cfg.backup_root.join("a").join("FULL").join("a.lzl");
        let modified = std::fs::metadata(&archive).unwrap().modified().unwrap();
        std::fs::write(&archive, b"aXaa").unwrap();
        let file = std::fs::File::options().write(true).open(&archive).unwrap();
        file.set_modified(modified).unwrap();
        drop(file);
        #[cfg(unix)]
        {
            // A test cannot set the change time of a file, so the cache gets the new one.
            use std::os::unix::fs::MetadataExt as _;
            let meta = std::fs::metadata(&archive).unwrap();
            let ctime = meta.ctime() * 1_000_000_000 + meta.ctime_nsec();
            cache["entries"]["a/FULL/a.lzl.manifest.json"]["ctime_ns"] = ctime.into();
        }
        // A cache of an older version has no ages.
        cache.as_object_mut().unwrap().remove("check_ages").unwrap();
        std::fs::write(&cache_path, cache.to_string()).unwrap();
        assert!(run_nas_audit(&cfg, at(75 + 23)).unwrap().healthy);
        let found = run_nas_audit(&cfg, at(75 + 24)).unwrap();
        assert!(
            found.problems.iter().any(|p| p.contains("MISMATCH")),
            "{:?}",
            found.problems
        );
    }

    #[test]
    fn hours_between_checks_depend_on_the_storage_and_an_impossible_limit_is_refused() {
        let hours = |args: &[&str], is_s3| {
            let args = [&["db2worm-watch"], args].concat();
            scrub_hours(&Cli::try_parse_from(args).unwrap(), is_s3)
        };
        assert_eq!(hours(&[], false), Ok((24, 72)));
        assert_eq!(hours(&[], true), Ok((168, 216)));
        // A setting from before the alarm keeps its value and causes none.
        assert_eq!(hours(&["--scrub-ttl-hours", "168"], false), Ok((168, 216)));
        assert_eq!(hours(&["--scrub-max-age-hours", "24"], false), Ok((24, 24)));
        assert_eq!(hours(&["--scrub-max-age-hours", "0"], true), Ok((168, 0)));
        assert!(hours(&["--scrub-max-age-hours", "23"], false).is_err());
    }

    #[test]
    fn a_status_file_of_an_older_version_still_loads() {
        let old = serde_json::json!({
            "operation_id": OperationId::new(), "checked_at_utc": Utc::now(),
            "manifests_total": 1, "manifests_verified_now": 1, "worm_readonly_archives": 0,
            "worm_immutable_archives": 0, "orphaned_archives": 0, "total_used_bytes": 1,
            "active_checks": [], "problems": [], "healthy": true, "alert_decision": "healthy_noop"
        });
        let report: WatchAuditReport = serde_json::from_value(old).unwrap();
        assert!(report.oldest_check_at_utc.is_none() && !report.contents_not_checked);
    }

    #[test]
    fn future_dates_are_reported_and_do_not_count_as_fresh() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let now = Utc::now();
        let lsn = |last: u32| MsSqlLsnMetadata {
            first_lsn: format!("{last}0"),
            last_lsn: format!("{last}5"),
            checkpoint_lsn: format!("{last}0"),
            database_backup_lsn: "0".to_string(),
            backup_set_guid: format!("g{last}"),
            differential_base_guid: None,
            recovery_fork_id: "fork".to_string(),
            backup_start_utc: None,
            backup_finish_utc: None,
            server_utc_offset_minutes: None,
            logical_files: Vec::new(),
            has_backup_checksums: Some(true),
            is_damaged: false,
        };
        let write = |name: &str, engine, db: &str, created, lsn| {
            write_backup_engine(&nas, db, engine, BackupKind::Full, name, b"x", created, lsn)
        };
        let ms = DatabaseEngine::MsSql;
        let pg = DatabaseEngine::PostgreSql;
        let year = chrono::Duration::days(365);
        let old = now - chrono::Duration::days(3);
        write("ms_old.7z", ms, "erp", old, Some(lsn(1)));
        write("ms_future.7z", ms, "erp", now + year, Some(lsn(2)));
        write("pg_future.7z", pg, "shop", now + year, None);
        // Small differences between clocks are normal.
        write("ok.7z", pg, "ok", now + chrono::Duration::minutes(50), None);
        let cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("state"),
            ..Default::default()
        };
        let report = run_nas_audit(&cfg, now).unwrap();
        for db in ["erp", "shop"] {
            let found: Vec<_> = report
                .problems
                .iter()
                .filter(|p| p.contains(&format!("'{db}'")) && p.contains("in the future"))
                .collect();
            assert_eq!(found.len(), 1, "{:?}", report.problems);
        }
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.contains("'erp'") && p.contains("FULL backup is too old")),
            "{:?}",
            report.problems
        );
        assert!(!report.problems.iter().any(|p| p.contains("'ok'")));

        // The clock is right again: the locked future-dated backups must not alarm for a year.
        write("ms_new.7z", ms, "erp", now, Some(lsn(3)));
        write("pg_new.7z", pg, "shop", now, None);
        let fixed = run_nas_audit(&cfg, now).unwrap();
        assert!(fixed.healthy, "{:?}", fixed.problems);
    }

    #[test]
    fn a_wrong_date_in_the_manifest_does_not_replace_the_lock() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let now = Utc::now();
        let write = |db: &str, days: i64| {
            write_backup_engine(
                &nas,
                db,
                DatabaseEngine::PostgreSql,
                BackupKind::Full,
                &format!("{db}.7z"),
                b"x",
                now + chrono::Duration::days(days),
                None,
            )
        };
        write("backdated", -31);
        write("future", 400);
        let cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("state"),
            min_worm_lock_days: 30,
            ..Default::default()
        };
        let report = run_nas_audit(&cfg, now + chrono::Duration::hours(1)).unwrap();
        for subject in [
            "Archive 'backdated",
            "Manifest 'backdated",
            "Archive 'future",
        ] {
            assert!(
                report
                    .problems
                    .iter()
                    .any(|p| p.starts_with(subject) && p.contains("NOT WORM-locked")),
                "{subject}: {:?}",
                report.problems
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_does_not_count_as_a_stored_archive() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        let archive = write_backup(&nas, "shop", BackupKind::Full, "s.7z", b"db", None);
        let elsewhere = tmp.path().join("other.7z");
        std::fs::rename(&archive, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &archive).unwrap();
        let cfg = WatchConfig {
            backup_root: nas,
            state_dir: tmp.path().join("state"),
            ..Default::default()
        };
        let report = run_nas_audit(&cfg, Utc::now()).unwrap();
        assert!(
            report
                .problems
                .iter()
                .any(|p| p.starts_with("Missing backup archive")),
            "{:?}",
            report.problems
        );
    }

    #[test]
    fn retired_databases_do_not_report_the_free_space_of_their_last_backup() {
        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas");
        write_backup(&nas, "old_shop", BackupKind::Full, "o.7z", b"x", None);
        write_backup_engine(
            &nas,
            "live",
            DatabaseEngine::MsSql,
            BackupKind::Full,
            "l.7z",
            b"x",
            Utc::now() - chrono::Duration::hours(1),
            None,
        );
        let manifest_path = nas.join("old_shop/FULL/o.7z.manifest.json");
        let mut manifest: BackupManifest =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        manifest.server_free_bytes = GIB;
        std::fs::write(&manifest_path, manifest.to_pretty_json().unwrap()).unwrap();

        let mut cfg = WatchConfig {
            backup_root: nas,
            state_dir: tmp.path().join("state"),
            ..Default::default()
        };
        let low = |cfg: &WatchConfig| {
            let report = run_nas_audit(cfg, Utc::now()).unwrap();
            report.problems.iter().any(|p| p.contains("free space"))
        };
        assert!(low(&cfg));
        cfg.retired_databases = vec!["old_shop".to_string()];
        assert!(!low(&cfg));
        cfg.required_databases = vec!["live".to_string()];
        assert!(!low(&cfg));
        // An explicit requirement wins over the retired list.
        cfg.required_databases = vec!["old_shop".to_string()];
        assert!(low(&cfg));
    }

    #[test]
    fn watcher_audits_v2_lzlab_recovery_sidecars_and_flags_degraded_protection() {
        use db2worm_core::{
            ArchiveCodec, MANIFEST_SCHEMA_VERSION_V2, RecoveryProtectionStatus,
            RecoverySidecarFormat, RecoverySidecarMetadata,
        };

        let tmp = tempdir().unwrap();
        let nas = tmp.path().join("nas_v2");
        let full_dir = nas.join("erp").join("FULL");
        std::fs::create_dir_all(&full_dir).unwrap();
        let now = Utc::now();

        let arch = full_dir.join("erp_full.7z");
        let sc = full_dir.join("erp_full.7z.lzf");
        std::fs::write(&arch, b"encrypted-7z-archive-data").unwrap();
        std::fs::write(&sc, b"LZRF01-parity-sidecar-bytes").unwrap();
        let (arch_sha, arch_len) = sha256_file(&arch).unwrap();
        let (sc_sha, sc_len) = sha256_file(&sc).unwrap();

        let manifest = BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION_V2,
            backup_id: BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "erp".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: now,
            created_at_epoch: now.timestamp(),
            archive_file_name: "erp_full.7z".to_string(),
            archive_size_bytes: arch_len,
            archive_sha256: arch_sha,
            original_file_name: "erp.bak".to_string(),
            original_size_bytes: 4096,
            encrypted: true,
            header_encrypted: true,
            compression_level: 1,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.17".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: Some(ArchiveCodec::SevenZip),
            original_sha256: Some("a".repeat(64)),
            recovery_sidecar: Some(RecoverySidecarMetadata {
                file_name: "erp_full.7z.lzf".to_string(),
                size_bytes: sc_len,
                sha256: sc_sha,
                format: RecoverySidecarFormat::Lzrf01,
                parity_k: 32,
                tool_version: "0.5.0".to_string(),
                tool_sha256: None,
                status: RecoveryProtectionStatus::Verified,
            }),
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        std::fs::write(
            full_dir.join(manifest.manifest_file_name()),
            manifest.to_pretty_json().unwrap(),
        )
        .unwrap();

        let mut cfg = WatchConfig {
            backup_root: nas.clone(),
            state_dir: tmp.path().join("state_v2"),
            required_databases: vec!["erp".to_string()],
            check_diffs: false,
            check_logs: false,
            verify_scrub_ttl_hours: 168,
            ..Default::default()
        };

        // 1. Intact pair -> completely healthy, 0 orphans, 0 degraded sidecars; 2nd run hits sidecar cache!
        let ok = run_nas_audit(&cfg, now).unwrap();
        assert!(ok.healthy, "expected healthy audit, got: {:?}", ok.problems);
        assert_eq!(ok.degraded_sidecars, 0);
        assert_eq!(ok.orphaned_archives, 0);
        assert_eq!(ok.manifests_verified_now, 1);

        let cached_ok = run_nas_audit(&cfg, now + chrono::Duration::minutes(1)).unwrap();
        assert!(cached_ok.healthy);
        assert_eq!(cached_ok.degraded_sidecars, 0);
        assert_eq!(cached_ok.manifests_verified_now, 0);

        // 2. Wrong-size `.lzf` -> degraded parity size-mismatch warning
        std::fs::write(&sc, b"short").unwrap();
        let wrong_size = run_nas_audit(&cfg, now).unwrap();
        assert!(!wrong_size.healthy);
        assert_eq!(wrong_size.degraded_sidecars, 1);
        assert!(
            wrong_size
                .problems
                .iter()
                .any(|p| p.contains("Degraded parity protection") && p.contains("size mismatch"))
        );

        // 3. Same-size corrupted `.lzf` -> degraded parity SHA-256 warning, archive NOT falsely marked missing
        cfg.verify_scrub_ttl_hours = 0;
        std::fs::write(&sc, b"LZRF01-parity-sidecar-CORR!").unwrap();
        let corrupt = run_nas_audit(&cfg, now).unwrap();
        assert!(!corrupt.healthy);
        assert_eq!(corrupt.degraded_sidecars, 1);
        assert!(
            corrupt
                .problems
                .iter()
                .any(|p| p.contains("Degraded parity protection") && p.contains("SHA-256 mismatch"))
        );
        assert!(
            !corrupt
                .problems
                .iter()
                .any(|p| p.contains("no backup manifests found"))
        );

        // 4. Missing `.lzf` -> degraded parity warning + cache entry pruned
        std::fs::remove_file(&sc).unwrap();
        let missing = run_nas_audit(&cfg, now).unwrap();
        assert!(!missing.healthy);
        assert_eq!(missing.degraded_sidecars, 1);
        assert!(
            missing
                .problems
                .iter()
                .any(|p| p.contains("Degraded parity protection") && p.contains("missing"))
        );

        // 5. Orphaned `.lzl` & `.lzr` past grace window + cooperative cancellation check
        std::fs::write(full_dir.join("orphan.lzl"), b"orphan-lzl").unwrap();
        std::fs::write(full_dir.join("orphan.lzr"), b"orphan-lzr").unwrap();
        let orphan_rep = run_nas_audit(&cfg, now + chrono::Duration::hours(2)).unwrap();
        assert_eq!(orphan_rep.orphaned_archives, 2);

        let cancel = std::sync::atomic::AtomicBool::new(true);
        assert!(matches!(
            db2worm_watch::run_nas_audit_planned_with_cancel(&cfg, now, Some(&cancel)),
            Err(db2worm_watch::WatchError::Cancelled)
        ));

        // 6. Corrupt archive with intact `.lzf` sidecar is excluded from `by_db` AND reports repairability hint;
        //    missing archive with existing `.lzf` sidecar must NOT raise a false-positive orphan alert for `.lzf`.
        let _ = std::fs::remove_file(full_dir.join("orphan.lzl"));
        let _ = std::fs::remove_file(full_dir.join("orphan.lzr"));
        std::fs::write(&sc, b"LZRF01-parity-sidecar-bytes").unwrap();
        std::fs::write(&arch, b"Xncrypted-7z-archive-data").unwrap();
        let corrupt_arch_rep = run_nas_audit(&cfg, now).unwrap();
        assert!(!corrupt_arch_rep.healthy);
        assert!(
            corrupt_arch_rep.problems.iter().any(|p| {
                p.contains("SHA-256 checksum MISMATCH")
                    && p.contains("intact LZLab recovery sidecar")
                    && p.contains("db2worm-restore repair")
            }),
            "expected repairable sidecar hint on corrupt archive: {:?}",
            corrupt_arch_rep.problems
        );
        assert!(
            corrupt_arch_rep
                .problems
                .iter()
                .any(|p| p.contains("no backup manifests found")),
            "corrupt archive must be excluded from by_db so it cannot mask missing intact FULLs: {:?}",
            corrupt_arch_rep.problems
        );

        // 6b. `require_worm_locked = true` enforces WORM lock on paired `.lzf` sidecar too (fresh + cached).
        std::fs::write(&arch, b"encrypted-7z-archive-data").unwrap();
        let mut worm_cfg = cfg.clone();
        worm_cfg.require_worm_locked = true;
        worm_cfg.worm_lock_grace_minutes = 5;
        worm_cfg.verify_scrub_ttl_hours = 168;
        let locked_check = run_nas_audit(&worm_cfg, now + chrono::Duration::minutes(30)).unwrap();
        assert!(!locked_check.healthy);
        assert!(
            locked_check.problems.iter().any(|p| {
                p.contains("Degraded parity protection")
                    && p.contains("recovery sidecar")
                    && p.contains("NOT WORM-locked")
            }),
            "expected sidecar WORM-lock violation: {:?}",
            locked_check.problems
        );
        // The watcher's own minimum enables the check by itself and ends with the minimum.
        let mut min_cfg = cfg.clone();
        min_cfg.min_worm_lock_days = 30;
        min_cfg.worm_lock_grace_minutes = 5;
        for (days, must_be_locked) in [(29, true), (31, false)] {
            let rep = run_nas_audit(&min_cfg, now + chrono::Duration::days(days)).unwrap();
            assert_eq!(
                rep.problems.iter().any(|p| p.contains("NOT WORM-locked")),
                must_be_locked,
                "day {days}: {:?}",
                rep.problems
            );
        }
        // Second run within scrub TTL hits cached `immutable_checked` branch cleanly.
        let locked_cached = run_nas_audit(&worm_cfg, now + chrono::Duration::minutes(31)).unwrap();
        assert!(!locked_cached.healthy);

        std::fs::remove_file(&arch).unwrap();
        let missing_arch_rep = run_nas_audit(&cfg, now + chrono::Duration::hours(2)).unwrap();
        assert_eq!(
            missing_arch_rep.orphaned_archives, 0,
            "paired .lzf sidecar of a missing archive must not trigger false-positive orphan alert: {:?}",
            missing_arch_rep.problems
        );
    }

    #[test]
    fn cli_s3_config_validates_partial_flags_and_reads_secret_file() {
        let tmp = tempdir().unwrap();
        let key_file = tmp.path().join("s3_secret.txt");
        std::fs::write(&key_file, "super-secret-key\r\n").unwrap();

        // No S3 flags -> NAS mode (`Ok(None)`).
        let cli_nas = Cli::try_parse_from(["db2worm-watch"]).unwrap();
        assert!(build_s3_config(&cli_nas).unwrap().is_none());

        // Partial S3 flags fail closed.
        let cli_no_endpoint =
            Cli::try_parse_from(["db2worm-watch", "--s3-bucket", "worm-b"]).unwrap();
        assert!(build_s3_config(&cli_no_endpoint).is_err());

        let cli_no_bucket =
            Cli::try_parse_from(["db2worm-watch", "--s3-endpoint", "https://s3.example.com"])
                .unwrap();
        assert!(build_s3_config(&cli_no_bucket).is_err());

        // Secret file reader trims CRLF and rejects empty/missing files.
        assert_eq!(
            read_trimmed_secret_file(&key_file).unwrap().expose(),
            "super-secret-key"
        );
        let empty_file = tmp.path().join("empty.txt");
        std::fs::write(&empty_file, "\r\n").unwrap();
        assert!(read_trimmed_secret_file(&empty_file).is_err());
        assert!(read_trimmed_secret_file(&tmp.path().join("missing.txt")).is_err());

        // Endpoint + bucket + custom access-key env (missing) fails closed with env var name.
        let cli_missing_ak = Cli::try_parse_from([
            "db2worm-watch",
            "--s3-endpoint",
            "https://s3.example.com",
            "--s3-bucket",
            "worm-b",
            "--s3-access-key-env",
            "DB2WORM_TEST_NONEXISTENT_AK_98765",
            "--s3-secret-key-file",
            key_file.to_str().unwrap(),
            "--s3-skip-scrub",
        ])
        .unwrap();
        let err = build_s3_config(&cli_missing_ak).unwrap_err();
        assert!(err.contains("DB2WORM_TEST_NONEXISTENT_AK_98765"));
    }
}
