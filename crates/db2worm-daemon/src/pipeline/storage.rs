use super::*;

/// Single-source-of-truth storage factory for daemon jobs and Web UI actions.
/// Priority: `local_path` -> `s3_endpoint` (S3 Object Lock) -> `smb_unc` (Pure-Rust SMB3).
pub async fn open_configured_storage(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    open_configured_storage_inner(cfg, smb_password, None, None).await
}

/// Same as [`open_configured_storage`], with optional in-memory one-time S3 credentials
/// `(access_key, secret_key)` so disaster-restore jobs can use unsaved S3 credentials (#92).
pub async fn open_configured_storage_with_s3_override(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    s3_keys_override: Option<(&SecretString, &SecretString)>,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    open_configured_storage_inner(cfg, smb_password, s3_keys_override, None).await
}

/// Fail-fast interactive storage factory (`outage_tolerance_secs = 0`) for UI connectivity tests,
/// WORM probes, doctor checks, wizard scans, and upload benchmarks so mistyped IPs or unreachable
/// hosts fail promptly instead of waiting out the background 10-minute outage budget.
pub async fn open_configured_storage_interactive(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    s3_keys_override: Option<(&SecretString, &SecretString)>,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    open_configured_storage_inner(cfg, smb_password, s3_keys_override, Some(0)).await
}

async fn open_configured_storage_inner(
    cfg: &DaemonConfig,
    smb_password: Option<&SecretString>,
    s3_keys_override: Option<(&SecretString, &SecretString)>,
    outage_tolerance_override: Option<u64>,
) -> Result<Box<dyn StorageBackend>, PipelineError> {
    let outage_tolerance_secs = outage_tolerance_override
        .unwrap_or(cfg.storage.upload_outage_tolerance_secs)
        .min(db2worm_storage::MAX_OUTAGE_TOLERANCE_SECS);
    if let Some(local) = &cfg.storage.local_path {
        return Ok(Box::new(LocalStorageBackend::new(local)?));
    }
    if let Some(endpoint) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bucket = cfg
            .storage
            .s3_bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                PipelineError::InvalidStorageConfig(
                    "`storage.s3_bucket` is required for S3 Object Lock targets.".to_string(),
                )
            })?;
        let region = cfg
            .storage
            .s3_region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("us-east-1");
        let ak_env = cfg
            .storage
            .s3_access_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_ACCESS_KEY");
        let sk_env = cfg
            .storage
            .s3_secret_key_env
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("DB2WORM_S3_SECRET_KEY");
        let (access_key, secret_key) = if let Some((ak, sk)) = s3_keys_override {
            (ak.expose().to_string(), sk.clone())
        } else {
            let access_key = crate::secrets::resolve_secret(&cfg.data_dir, ak_env)
                .map(|s| s.expose().to_string())
                .ok_or_else(|| {
                    PipelineError::InvalidStorageConfig(format!(
                        "S3 access key '{ak_env}' is missing (set env var or save in Settings -> Secret Vault)."
                    ))
                })?;
            let secret_key =
                crate::secrets::resolve_secret(&cfg.data_dir, sk_env).ok_or_else(|| {
                    PipelineError::InvalidStorageConfig(format!(
                        "S3 secret key '{sk_env}' is missing (set env var or save in Settings -> Secret Vault)."
                    ))
                })?;
            (access_key, secret_key)
        };
        let lock_mode = cfg
            .storage
            .s3_object_lock_mode
            .or(if cfg.storage.worm_lock_days > 0 {
                Some(S3ObjectLockMode::Compliance)
            } else {
                None
            });
        let s3 = S3ObjectLockBackend::new(S3Config {
            endpoint: endpoint.to_string(),
            region: region.to_string(),
            bucket: bucket.to_string(),
            prefix: String::new(),
            access_key_id: access_key,
            secret_access_key: secret_key,
            object_lock_mode: lock_mode,
            retention_days: cfg.storage.worm_lock_days,
            allow_insecure_http: false,
            // `0` activates adaptive S3 multipart sizing (8 MiB < 10 GiB, 16 MiB >= 10 GiB).
            multipart_part_size_bytes: 0,
            ca_cert_path: cfg.storage.s3_ca_cert_path.clone(),
            outage_tolerance_secs,
        })?;
        return Ok(Box::new(s3));
    }
    let unc = cfg.storage.smb_unc.as_deref().ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "Configure `storage.local_path`, `storage.s3_endpoint`, or `storage.smb_unc`."
                .to_string(),
        )
    })?;
    let user = cfg.storage.smb_username.as_deref().ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "`storage.smb_username` is required for SMB targets.".to_string(),
        )
    })?;
    let pass = smb_password.ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "SMB password missing (set `DB2WORM_SMB_PASSWORD`).".to_string(),
        )
    })?;
    let mut smb_cfg = Smb3Config::new(unc, user, pass.clone());
    smb_cfg.require_encryption = effective_smb_require_encryption(cfg);
    smb_cfg.adaptive_large_mtu = cfg.storage.smb_adaptive_large_mtu;
    smb_cfg.parallel_streams = cfg
        .storage
        .smb_parallel_streams
        .clamp(1, SMB_MAX_PARALLEL_STREAMS);
    smb_cfg.outage_tolerance_secs = outage_tolerance_secs;
    Ok(Box::new(Smb3StorageBackend::connect(&smb_cfg).await?))
}

/// Defense-in-depth runtime guard for SMB3 transport encryption delegating to `db2worm-core`'s
/// Single Source of Truth policy (`smb_transport_requires_encryption`).
#[must_use]
pub fn effective_smb_require_encryption(cfg: &DaemonConfig) -> bool {
    db2worm_core::smb_transport_requires_encryption(
        cfg.network_profile,
        cfg.storage.smb_transport_encryption,
        extract_tailscale_ip_from_storage(&cfg.storage).is_some(),
    )
}

/// Formats negotiated storage transport telemetry (SMB3 dialect/cipher/chunk/streams/resumes or
/// S3 multipart) into a concise human-readable badge for live transfer cards and audit logs.
#[must_use]
pub fn format_transport_telemetry_badge(
    telemetry: &db2worm_storage::StorageTransferTelemetry,
) -> String {
    let mut parts = Vec::new();
    if let Some(ref dialect) = telemetry.dialect {
        parts.push(dialect.clone());
    } else {
        parts.push(telemetry.protocol.to_ascii_uppercase());
    }
    if let Some(ref cipher) = telemetry.encryption_cipher {
        parts.push(cipher.clone());
    }
    if telemetry.effective_chunk_bytes > 0 {
        let kib = telemetry.effective_chunk_bytes / 1024;
        if telemetry.active_streams > 0 {
            parts.push(format!(
                "{kib} KiB × {} stream(s)",
                telemetry.active_streams
            ));
        } else {
            parts.push(format!("{kib} KiB"));
        }
    } else if telemetry.active_streams > 1 {
        parts.push(format!("{} streams", telemetry.active_streams));
    }
    if telemetry.resumes_used > 0 {
        parts.push(format!("{} resume(s)", telemetry.resumes_used));
    }
    parts.join(" · ")
}

/// Formats transfer throughput in decimal SI units (`MB/s (Mbit/s)`) matching NIC/WAN link ratings.
#[must_use]
pub fn format_transfer_throughput(bytes: u64, elapsed: std::time::Duration) -> String {
    if bytes == 0 {
        return "0.0 MB/s (0.0 Mbit/s)".to_string();
    }
    let secs = elapsed.as_secs_f64().max(0.001);
    let mb_per_sec = (bytes as f64) / 1_000_000.0 / secs;
    let mbit_per_sec = (bytes as f64) * 8.0 / 1_000_000.0 / secs;
    format!("{mb_per_sec:.1} MB/s ({mbit_per_sec:.1} Mbit/s)")
}

/// Extracts the configured remote storage host (from `s3_endpoint` or `smb_unc`) when `local_path` is unset (#70).
#[must_use]
pub fn extract_remote_storage_host(cfg: &DaemonConfig) -> Option<String> {
    if cfg.storage.local_path.is_some() {
        return None;
    }
    if let Some(ep) = cfg
        .storage
        .s3_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(authority) = extract_host_from_endpoint(ep)
    {
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            authority.split(':').next().unwrap_or(&authority)
        };
        if !host.is_empty() {
            return Some(host.to_string());
        }
    }
    if let Some(unc) = cfg
        .storage
        .smb_unc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let stripped = unc.trim_start_matches(['\\', '/']);
        let host = stripped.split(['\\', '/']).next().unwrap_or("").trim();
        if !host.is_empty() {
            return Some(host.trim_matches(['[', ']']).to_string());
        }
    }
    None
}

/// Checks network pre-flight (TailscaleStrict or OfflineLan) BEFORE opening any storage connection,
/// verifies `tailscale_target_ip` matches the remote storage host when both are IPs, and returns the
/// full `PreflightReport` so callers surface key-expiry & unattended-mode warnings (#70).
pub async fn check_network_gate(cfg: &DaemonConfig) -> Result<PreflightReport, PipelineError> {
    let storage_host = extract_remote_storage_host(cfg);
    let storage_ip = storage_host
        .as_deref()
        .and_then(|h| h.parse::<IpAddr>().ok());

    let target_ip: IpAddr = match cfg
        .tailscale_target_ip
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let ip: IpAddr = raw.parse().map_err(|e| {
                PipelineError::PreflightBlocked(format!("invalid tailscale_target_ip '{raw}': {e}"))
            })?;
            if cfg.network_profile == NetworkProfile::TailscaleStrict
                && let Some(s_ip) = storage_ip
                && s_ip != ip
            {
                return Err(PipelineError::PreflightBlocked(format!(
                    "tailscale_target_ip ({ip}) does not match configured remote storage host IP ({s_ip}). Update tailscale_target_ip in Settings to '{s_ip}', or switch network_profile to 'offline_lan' if not using Tailscale."
                )));
            }
            ip
        }
        None if cfg.network_profile == NetworkProfile::OfflineLan => {
            storage_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        }
        None => match storage_ip {
            Some(derived) => derived,
            None => {
                return Err(PipelineError::PreflightBlocked(
                    "tailscale_target_ip is required when network_profile = tailscale_strict (or switch network_profile to 'offline_lan' in Settings if not using Tailscale)"
                        .to_string(),
                ));
            }
        },
    };

    let ts_cfg = TailscaleConfig {
        profile: cfg.network_profile,
        ..Default::default()
    };
    let report = match run_preflight(&ts_cfg, target_ip).await {
        Ok(r) => r,
        Err(err) => {
            return Err(PipelineError::PreflightBlocked(format!(
                "{err}. Hint: switch Network Profile to 'Air-Gapped Offline LAN' in Settings if testing without Tailscale, or install/start Tailscale and set the matching Tailscale Target IP."
            )));
        }
    };
    for w in &report.warnings {
        warn!(target_ip = %target_ip, warning = %w, "Tailscale pre-flight warning");
    }
    if !report.passed {
        return Err(PipelineError::PreflightBlocked(format!(
            "{} (Hint: switch Network Profile to 'Air-Gapped Offline LAN' if not using Tailscale, or verify Tailscale Target IP in Settings.)",
            report.errors.join("; ")
        )));
    }
    Ok(report)
}
