use super::*;

/// Single-source-of-truth storage factory for daemon jobs and Web UI actions.
/// Priority: `local_path` -> `s3_endpoint` (S3 Object Lock) -> `sftp_host`
/// (beta, no locks) -> `smb_unc` (Pure-Rust SMB3).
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
            let access_key = crate::secrets::resolve_secret_checked(&cfg.data_dir, ak_env)
                .map_err(|err| {
                    PipelineError::InvalidStorageConfig(crate::secrets::format_vault_access_hint(
                        &cfg.data_dir,
                        &err,
                    ))
                })?
                .map(|s| s.expose().to_string())
                .ok_or_else(|| {
                    PipelineError::InvalidStorageConfig(format!(
                        "S3 access key '{ak_env}' is missing (set env var or save in Settings -> Secret Vault)."
                    ))
                })?;
            let secret_key = crate::secrets::resolve_secret_checked(&cfg.data_dir, sk_env)
                .map_err(|err| {
                    PipelineError::InvalidStorageConfig(crate::secrets::format_vault_access_hint(
                        &cfg.data_dir,
                        &err,
                    ))
                })?
                .ok_or_else(|| {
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
    if cfg.storage.kind() == StorageKind::Sftp {
        let sftp_cfg = sftp_config(cfg, outage_tolerance_secs)?;
        return Ok(Box::new(SftpStorageBackend::connect(&sftp_cfg).await?));
    }
    let unc = cfg.storage.smb_unc.as_deref().ok_or_else(|| {
        PipelineError::InvalidStorageConfig(
            "Configure `storage.local_path`, `storage.s3_endpoint`, `storage.sftp_host`, or `storage.smb_unc`."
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

/// Builds the SFTP connection settings with the one-time login if there is one, otherwise with the
/// stored secrets.
fn sftp_config(
    cfg: &DaemonConfig,
    outage_tolerance_secs: u64,
) -> Result<SftpConfig, PipelineError> {
    let storage = &cfg.storage;
    let trimmed = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .unwrap_or_default()
            .to_string()
    };
    let username = trimmed(&storage.sftp_username);
    if username.is_empty() {
        return Err(PipelineError::InvalidStorageConfig(
            "`storage.sftp_username` is required for SFTP targets.".to_string(),
        ));
    }
    let login = match &storage.sftp_login_once {
        Some(login) => login.clone(),
        None => {
            let stored = |key: &str| {
                crate::secrets::resolve_secret_checked(&cfg.data_dir, key).map_err(|err| {
                    PipelineError::InvalidStorageConfig(crate::secrets::format_vault_access_hint(
                        &cfg.data_dir,
                        &err,
                    ))
                })
            };
            SftpLogin {
                password: stored(SFTP_PASSWORD_KEY)?,
                private_key: stored(SFTP_PRIVATE_KEY_KEY)?,
            }
        }
    };
    let host_key = Some(trimmed(&storage.sftp_host_key)).filter(|key| !key.is_empty());
    // Without a confirmed key the connection stops before the login and names the key.
    if login.is_empty() && host_key.is_some() {
        return Err(PipelineError::InvalidStorageConfig(format!(
            "SFTP password or private key missing (set `{SFTP_PASSWORD_KEY}` or `{SFTP_PRIVATE_KEY_KEY}`, or save one of them in Settings -> Secret Vault)."
        )));
    }
    Ok(SftpConfig {
        host: trimmed(&storage.sftp_host),
        port: storage.sftp_port_or_default(),
        username,
        base_path: trimmed(&storage.sftp_path),
        password: login.password,
        private_key: login.private_key,
        host_key,
        outage_tolerance_secs,
    })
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

/// `false` when `candidate` protects the way to the storage less than the saved configuration, for
/// example without the Tailscale check. Stored passwords must not be sent over such a way before
/// it is saved.
#[must_use]
pub fn keeps_transport_protection(candidate: &DaemonConfig, saved: &DaemonConfig) -> bool {
    let tailnet_ip = |cfg: &DaemonConfig| {
        cfg.tailscale_target_ip
            .clone()
            .or_else(|| extract_tailscale_ip_from_storage(&cfg.storage))
    };
    let keeps_tailscale = saved.network_profile != NetworkProfile::TailscaleStrict
        || (candidate.network_profile == NetworkProfile::TailscaleStrict
            && tailnet_ip(candidate) == tailnet_ip(saved)
            && (candidate.tailscale_require_direct || !saved.tailscale_require_direct));
    let keeps_smb_encryption = saved.storage.kind() != StorageKind::Smb
        || !effective_smb_require_encryption(saved)
        || effective_smb_require_encryption(candidate);
    keeps_tailscale && keeps_smb_encryption
}

/// Pause between two updates of the transport badge during an upload.
const TRANSPORT_BADGE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Runs `upload` and keeps the transport badge of the live view up to date while it runs.
pub(super) async fn with_live_transport_badge<T>(
    backend: &dyn StorageBackend,
    progress: Option<&crate::JobProgressHandle>,
    upload: impl Future<Output = T>,
) -> T {
    let Some(progress) = progress else {
        return upload.await;
    };
    // Both futures are polled side by side: the telemetry may wait for a lock that the upload holds
    // while it reconnects.
    let refresh_badge = async {
        loop {
            if let Some(telemetry) = backend.transport_telemetry().await {
                progress.set_transport_detail(Some(format_transport_telemetry_badge(&telemetry)));
            }
            tokio::time::sleep(TRANSPORT_BADGE_INTERVAL).await;
        }
    };
    tokio::select! {
        out = upload => out,
        () = refresh_badge => unreachable!("the badge refresh never ends"),
    }
}

/// Pause between two looks at the network path during a transfer.
pub(crate) const NETWORK_PATH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

/// Runs `upload` and calls `observe` every `interval` while it runs. Tailscale often switches from a
/// relay to a direct link only once data flows, long after the check at the start of the job.
/// Updates the live view and returns the label of the last path that was seen.
pub(crate) async fn with_live_network_path<T, F, Fut>(
    progress: Option<&crate::JobProgressHandle>,
    interval: std::time::Duration,
    observe: F,
    upload: impl Future<Output = T>,
) -> (T, Option<String>)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Option<TailscaleLinkMode>>,
{
    let last_label = Mutex::new(None);
    let watch_path = async {
        loop {
            tokio::time::sleep(interval).await;
            if let Some(mode) = observe().await {
                let label = mode.summary_label();
                if let Some(p) = progress {
                    p.set_network_path(Some(label.clone()), mode.is_relayed());
                }
                *last_label.lock().unwrap_or_else(|p| p.into_inner()) = Some(label);
            }
        }
    };
    let out = tokio::select! {
        out = upload => out,
        () = watch_path => unreachable!("the path watch never ends"),
    };
    (
        out,
        last_label.into_inner().unwrap_or_else(|p| p.into_inner()),
    )
}

/// Reads the current Tailscale path to the storage target while data flows, and raises or closes the
/// relay alert. Never blocks a transfer: other problems are ignored here, the gate before the job
/// already checked them.
pub(crate) async fn observe_network_path(
    cfg: &DaemonConfig,
    op_id: OperationId,
) -> Option<TailscaleLinkMode> {
    if cfg.network_profile != NetworkProfile::TailscaleStrict {
        return None;
    }
    let target_ip = resolve_tailscale_gate_target_ip(cfg, None).ok()?;
    let ts_cfg = TailscaleConfig {
        profile: cfg.network_profile,
        require_direct_link: cfg.tailscale_require_direct,
        ..Default::default()
    };
    let report = run_preflight(&ts_cfg, target_ip).await.ok()?;
    let mode = report
        .target_link_mode
        .clone()
        .filter(|mode| mode.is_direct() || mode.is_relayed())?;
    save_observed_tailscale_link_state(
        &cfg.data_dir,
        &ObservedTailscaleLinkState::from_preflight(&report, cfg.tailscale_require_direct),
    );
    crate::executor::report_relay_during_transfer(cfg, op_id, &report.warnings).await;
    Some(mode)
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
    } else if telemetry.protocol == "smb3" {
        parts.push("negotiating".to_string());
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

/// Extracts the configured remote storage host (from `s3_endpoint`, `sftp_host` or `smb_unc`) when `local_path` is unset (#70).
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
    if cfg.storage.kind() == StorageKind::Sftp {
        return cfg
            .storage
            .sftp_host
            .as_deref()
            .map(|host| host.trim().trim_matches(['[', ']']).to_string());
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

/// Filename persisting the latest observed Tailscale data-plane link state inside `<data_dir>/`.
pub const TAILSCALE_LINK_STATE_FILE: &str = "tailscale_link_state.json";
const MAX_TAILSCALE_LINK_STATE_BYTES: u64 = 64 * 1024;
static TAILSCALE_LINK_STATE_LOCK: Mutex<()> = Mutex::new(());

/// Lightweight persisted snapshot of the most recent Tailscale link observation (`Direct` vs
/// `DERP Relay`), read by Dashboard banners, `db2wormd status`, and Support Bundles without
/// invoking subprocesses on every page render.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedTailscaleLinkState {
    pub checked_at_utc: DateTime<Utc>,
    pub target_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_peer_hostname: Option<String>,
    pub link_mode_label: String,
    pub is_direct: bool,
    pub is_relayed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derp_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_endpoint: Option<String>,
    #[serde(default)]
    pub require_direct_link: bool,
}

impl ObservedTailscaleLinkState {
    #[must_use]
    pub fn from_preflight(report: &PreflightReport, require_direct_link: bool) -> Self {
        let link_mode_label = report
            .target_link_mode
            .as_ref()
            .map_or_else(|| "Unknown".to_string(), |m| m.summary_label());
        let is_direct = report
            .target_link_mode
            .as_ref()
            .is_some_and(db2worm_tailscale::TailscaleLinkMode::is_direct);
        let is_relayed = report
            .target_link_mode
            .as_ref()
            .is_some_and(db2worm_tailscale::TailscaleLinkMode::is_relayed);
        let (derp_region, direct_endpoint) = match &report.target_link_mode {
            Some(db2worm_tailscale::TailscaleLinkMode::DerpRelay { region }) => {
                (Some(region.clone()), None)
            }
            Some(db2worm_tailscale::TailscaleLinkMode::Direct { endpoint }) => {
                (None, Some(endpoint.clone()))
            }
            Some(db2worm_tailscale::TailscaleLinkMode::Idle { relay }) => (relay.clone(), None),
            _ => (None, None),
        };
        Self {
            checked_at_utc: Utc::now(),
            target_ip: report.target_ip.to_string(),
            target_peer_hostname: report.target_peer_hostname.clone(),
            link_mode_label,
            is_direct,
            is_relayed,
            derp_region,
            direct_endpoint,
            require_direct_link,
        }
    }

    #[must_use]
    pub fn from_diagnostics(diag: &db2worm_tailscale::TailscaleDirectDiagnostics) -> Self {
        Self {
            checked_at_utc: Utc::now(),
            target_ip: diag.target_ip.clone(),
            target_peer_hostname: diag.target_peer_hostname.clone(),
            link_mode_label: diag.link_mode_label.clone(),
            is_direct: diag.is_direct,
            is_relayed: diag.is_relayed,
            derp_region: diag.derp_region.clone(),
            direct_endpoint: diag.direct_endpoint.clone(),
            require_direct_link: diag.require_direct_link,
        }
    }
}

/// Loads `<data_dir>/tailscale_link_state.json` if present, bounded, and valid JSON.
#[must_use]
pub fn load_observed_tailscale_link_state(data_dir: &Path) -> Option<ObservedTailscaleLinkState> {
    let path = data_dir.join(TAILSCALE_LINK_STATE_FILE);
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_TAILSCALE_LINK_STATE_BYTES {
        return None;
    }
    let raw = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str::<ObservedTailscaleLinkState>(&raw).ok()
}

/// Loads the persisted Tailscale link snapshot ONLY when it belongs to `cfg`'s currently
/// configured backup target IP (preventing stale snapshots or unsaved diagnostic targets from
/// misleading Dashboard, Settings, `status`, or Support Bundles).
#[must_use]
pub fn load_observed_tailscale_link_state_for_config(
    cfg: &DaemonConfig,
) -> Option<ObservedTailscaleLinkState> {
    if cfg.network_profile != NetworkProfile::TailscaleStrict {
        return None;
    }
    let state = load_observed_tailscale_link_state(&cfg.data_dir)?;
    let expected_ip = resolve_tailscale_gate_target_ip(cfg, None).ok()?;
    let observed_ip = state.target_ip.trim().parse::<IpAddr>().ok()?;
    (observed_ip == expected_ip).then_some(state)
}

/// Persists `<data_dir>/tailscale_link_state.json` atomically via temp file + rename.
pub fn save_observed_tailscale_link_state(data_dir: &Path, state: &ObservedTailscaleLinkState) {
    let _guard = TAILSCALE_LINK_STATE_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let _ = std::fs::create_dir_all(data_dir);
    let path = data_dir.join(TAILSCALE_LINK_STATE_FILE);
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let tmp = data_dir.join(format!(
            ".{TAILSCALE_LINK_STATE_FILE}.{}.tmp",
            OperationId::new()
        ));
        if std::fs::write(&tmp, json).is_ok() {
            let _ = atomic_replace_file(&tmp, &path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

fn resolve_tailscale_gate_target_ip(
    cfg: &DaemonConfig,
    target_ip_override: Option<&str>,
) -> Result<IpAddr, PipelineError> {
    let storage_host = extract_remote_storage_host(cfg);
    let storage_ip = storage_host
        .as_deref()
        .and_then(|h| h.parse::<IpAddr>().ok());
    let raw_target = target_ip_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cfg.tailscale_target_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    match raw_target {
        Some(raw) => {
            let ip: IpAddr = raw.parse().map_err(|e| {
                PipelineError::PreflightBlocked(format!("invalid tailscale_target_ip '{raw}': {e}"))
            })?;
            if target_ip_override.is_none()
                && cfg.network_profile == NetworkProfile::TailscaleStrict
                && let Some(s_ip) = storage_ip
                && s_ip != ip
            {
                return Err(PipelineError::PreflightBlocked(format!(
                    "tailscale_target_ip ({ip}) does not match configured remote storage host IP ({s_ip}). Update tailscale_target_ip in Settings to '{s_ip}', or switch network_profile to 'offline_lan' if not using Tailscale."
                )));
            }
            Ok(ip)
        }
        None if cfg.network_profile == NetworkProfile::OfflineLan => {
            Ok(storage_ip.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)))
        }
        None => match storage_ip {
            Some(derived) => Ok(derived),
            None => Err(PipelineError::PreflightBlocked(
                "tailscale_target_ip is required when network_profile = tailscale_strict (or switch network_profile to 'offline_lan' in Settings if not using Tailscale)"
                    .to_string(),
            )),
        },
    }
}

/// Checks network pre-flight (TailscaleStrict or OfflineLan) BEFORE opening any storage connection,
/// verifies `tailscale_target_ip` matches the remote storage host when both are IPs, actively
/// hole-punches idle/relayed Tailscale peers to Direct UDP, enforces `tailscale_require_direct`,
/// persists the observed link state, and returns the full `PreflightReport` (#70).
pub async fn check_network_gate(cfg: &DaemonConfig) -> Result<PreflightReport, PipelineError> {
    let target_ip = resolve_tailscale_gate_target_ip(cfg, None)?;

    let ts_cfg = TailscaleConfig {
        profile: cfg.network_profile,
        require_direct_link: cfg.tailscale_require_direct,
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
    save_observed_tailscale_link_state(
        &cfg.data_dir,
        &ObservedTailscaleLinkState::from_preflight(&report, cfg.tailscale_require_direct),
    );
    for w in &report.warnings {
        warn!(target_ip = %target_ip, warning = %w, "Tailscale pre-flight warning");
    }
    if !report.passed {
        return Err(PipelineError::PreflightBlocked(format!(
            "{} (Hint: switch Network Profile to 'Air-Gapped Offline LAN' if not using Tailscale, or verify Tailscale Target IP / UDP 41641 direct link in Settings.)",
            report.errors.join("; ")
        )));
    }
    Ok(report)
}

/// Runs an interactive Tailscale Direct-UDP diagnostic (`status --json` + active `ping` + `netcheck`),
/// persists the observed link snapshot ONLY when the probed profile & target IP match `cfg`'s saved
/// backup destination (so diagnosing an alternate/unsaved peer never pollutes Dashboard/status), and
/// returns beginner-friendly firewall remediation steps in `locale`.
pub async fn diagnose_configured_tailscale(
    cfg: &DaemonConfig,
    target_ip_override: Option<&str>,
    network_profile_override: Option<NetworkProfile>,
    require_direct_override: Option<bool>,
    locale: Locale,
) -> Result<db2worm_tailscale::TailscaleDirectDiagnostics, PipelineError> {
    let mut probe_cfg = cfg.clone();
    if let Some(profile) = network_profile_override {
        probe_cfg.network_profile = profile;
    }
    if let Some(req_direct) = require_direct_override {
        probe_cfg.tailscale_require_direct = req_direct;
    }
    let target_ip = resolve_tailscale_gate_target_ip(&probe_cfg, target_ip_override)?;
    let ts_cfg = TailscaleConfig {
        profile: probe_cfg.network_profile,
        require_direct_link: probe_cfg.tailscale_require_direct,
        ..Default::default()
    };
    let diag =
        db2worm_tailscale::run_tailscale_diagnostics(&ts_cfg, target_ip, locale == Locale::De)
            .await
            .map_err(|err| {
                PipelineError::PreflightBlocked(format!(
                    "{err}. Hint: verify Tailscale is installed and running on this host."
                ))
            })?;
    let matches_configured_target = probe_cfg.network_profile == cfg.network_profile
        && cfg.network_profile == NetworkProfile::TailscaleStrict
        && resolve_tailscale_gate_target_ip(cfg, None).ok() == Some(target_ip);
    if diag.status != "offline_lan" && matches_configured_target {
        save_observed_tailscale_link_state(
            &cfg.data_dir,
            &ObservedTailscaleLinkState::from_diagnostics(&diag),
        );
    }
    Ok(diag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_less_protected_way_to_the_storage_is_noticed() {
        let saved = DaemonConfig {
            tailscale_require_direct: true,
            ..DaemonConfig::default()
        };
        assert!(keeps_transport_protection(&saved, &saved));
        let changed = |change: fn(&mut DaemonConfig)| {
            let mut cfg = saved.clone();
            change(&mut cfg);
            keeps_transport_protection(&cfg, &saved)
        };
        assert!(!changed(
            |cfg| cfg.network_profile = NetworkProfile::OfflineLan
        ));
        assert!(!changed(|cfg| cfg.tailscale_require_direct = false));
        assert!(!changed(
            |cfg| cfg.tailscale_target_ip = Some("100.64.0.99".to_string())
        ));
        assert!(changed(|cfg| cfg.storage.subdir = "other".to_string()));
        // More protection than saved is always fine.
        let lan = DaemonConfig {
            network_profile: NetworkProfile::OfflineLan,
            ..DaemonConfig::default()
        };
        assert!(keeps_transport_protection(&saved, &lan));
    }
}
