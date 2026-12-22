use super::*;

/// Live host health summary powering the Server Overview & Health Check card.
#[derive(Debug, Clone, Serialize)]
pub struct HostHealthSnapshot {
    pub server_name: String,
    pub os_label: String,
    pub version: String,
    pub timezone: String,
    pub local_ip: String,
    pub data_dir_free_gb: u64,
    pub min_free_disk_gb: u64,
    pub disk_healthy: bool,
    pub connections_total: usize,
    pub connections_enabled: usize,
    pub jobs_total: usize,
    pub jobs_enabled: usize,
    pub restore_tasks_total: usize,
    pub healthy: bool,
    pub warnings: Vec<String>,
}

impl HostHealthSnapshot {
    /// Free and required gigabytes when the local drive is too full.
    #[must_use]
    pub fn low_disk_gb(&self) -> Option<(u64, u64)> {
        (!self.disk_healthy).then_some((self.data_dir_free_gb, self.min_free_disk_gb))
    }
}

/// Detects the primary outbound IPv4 address via OS routing table lookup (sends zero packets).
/// Probes public and RFC 1918 / RFC 5737 routes so air-gapped `OfflineLan` hosts still detect their LAN IP (#104).
#[must_use]
pub fn detect_local_ip() -> String {
    for probe in [
        "8.8.8.8:80",
        "192.0.2.1:80",
        "10.255.255.1:80",
        "192.168.0.1:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(probe).is_ok()
            && let Ok(addr) = sock.local_addr()
            && !addr.ip().is_loopback()
            && !addr.ip().is_unspecified()
        {
            return addr.ip().to_string();
        }
    }
    "127.0.0.1".to_string()
}

/// Collects live host identity, disk headroom, DBMS connection counts, and health warnings.
#[must_use]
pub fn collect_host_health_snapshot(cfg: &DaemonConfig) -> HostHealthSnapshot {
    let free_bytes = available_space_bytes(&cfg.data_dir).unwrap_or(0);
    let data_dir_free_gb = free_bytes / GIB;
    let min_free = cfg.server.min_free_disk_gb;
    let disk_healthy = !cfg.server.health_check_enabled || data_dir_free_gb >= min_free;
    let mut warnings = Vec::new();
    if !disk_healthy {
        warnings.push(format!(
            "Local drive free space ({data_dir_free_gb} GB) is below threshold ({min_free} GB)."
        ));
    }
    let connections_total = cfg.connections.len();
    let connections_enabled = cfg.connections.iter().filter(|c| c.enabled).count();
    let jobs_total = cfg.jobs.len();
    let jobs_enabled = cfg.jobs.iter().filter(|j| j.enabled).count();
    if connections_total == 0 && cfg.databases.is_empty() {
        warnings.push("No DBMS connection or database target configured yet.".to_string());
    }
    HostHealthSnapshot {
        server_name: cfg.server.server_name.clone(),
        os_label: format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
        version: env!("CARGO_PKG_VERSION").to_string(),
        timezone: cfg.server.timezone.clone(),
        local_ip: detect_local_ip(),
        data_dir_free_gb,
        min_free_disk_gb: min_free,
        disk_healthy,
        connections_total,
        connections_enabled,
        jobs_total,
        jobs_enabled,
        restore_tasks_total: cfg.restore_tasks.len(),
        healthy: disk_healthy,
        warnings,
    }
}

/// Returns the daemon-level configured OS scripts root directory from `DB2WORM_SCRIPTS_DIR`, if set (#93).
#[must_use]
pub fn configured_scripts_dir() -> Option<PathBuf> {
    std::env::var(SCRIPTS_DIR_ENV)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Validates that `script_path` contains no shell metacharacters, is a non-symlink regular file,
/// and canonicalizes strictly inside `allowed_root` (#93).
pub fn validate_script_path_in_root(
    script_path: &str,
    allowed_root: &Path,
) -> Result<PathBuf, String> {
    let trimmed = script_path.trim();
    if trimmed.is_empty() {
        return Err("Custom script path is empty".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '&' | '|' | '<' | '>' | '^' | '%' | '!' | ';' | '"' | '\'' | '`' | '$'
            )
    }) {
        return Err(format!(
            "Custom script path '{trimmed}' contains forbidden shell metacharacters or control characters (#93)"
        ));
    }
    let canonical_root = std::fs::canonicalize(allowed_root).map_err(|e| {
        format!(
            "Configured scripts directory '{}' is not accessible: {e}",
            allowed_root.display()
        )
    })?;
    if !canonical_root.is_dir() {
        return Err(format!(
            "Configured scripts directory '{}' is not a directory",
            allowed_root.display()
        ));
    }
    let raw_path = Path::new(trimmed);
    let candidate = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        canonical_root.join(raw_path)
    };
    let sym_meta = std::fs::symlink_metadata(&candidate)
        .map_err(|_| format!("Custom script not found: '{trimmed}'"))?;
    if sym_meta.file_type().is_symlink() {
        return Err(format!(
            "Custom script '{}' must not be a symbolic link (#93)",
            candidate.display()
        ));
    }
    if !sym_meta.is_file() {
        return Err(format!(
            "Custom script '{}' must be a regular file (not a directory)",
            candidate.display()
        ));
    }
    let canonical_script = std::fs::canonicalize(&candidate).map_err(|e| {
        format!(
            "Failed to resolve custom script '{}': {e}",
            candidate.display()
        )
    })?;
    if !canonical_script.starts_with(&canonical_root) {
        return Err(format!(
            "Custom script '{}' escapes allowed scripts directory '{}' (#93)",
            canonical_script.display(),
            canonical_root.display()
        ));
    }
    Ok(canonical_script)
}

/// Returns `true` if an environment variable name holds secrets that MUST NOT be leaked to child scripts (#93, #118).
#[must_use]
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DB2WORM_")
        || upper.starts_with("AWS_")
        || upper.starts_with("AZURE_")
        || upper.starts_with("GCP_")
        || upper.starts_with("S3_")
        || upper.starts_with("SMB_")
        || upper.starts_with("SMTP_")
        || upper == "PGPASSWORD"
        || upper == "PGPASSFILE"
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("PASSPHRASE")
        || upper.ends_with("_PASS")
        || upper.contains("SECRET")
        || upper.contains("TOKEN")
        || upper.contains("CREDENTIAL")
        || upper.contains("AUTH")
        || upper.contains("API_KEY")
        || upper.contains("PRIVATE_KEY")
        || upper.contains("CERT_KEY")
        || upper.ends_with("_KEY")
}

/// Resolves an OS script path (`.ps1`, `.cmd`/`.bat`, `.sh`, or executable) into `(program, args)`
/// using pinned OS shell paths where available (#93).
#[must_use]
pub fn resolve_script_invocation(script_path: &str) -> (String, Vec<String>) {
    let trimmed = script_path.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.ends_with(".ps1") {
        let shell = if cfg!(windows) {
            std::env::var("SystemRoot")
                .map(|r| format!(r"{r}\System32\WindowsPowerShell\v1.0\powershell.exe"))
                .unwrap_or_else(|_| "powershell.exe".to_string())
        } else {
            "pwsh".to_string()
        };
        return (
            shell,
            vec![
                "-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(),
                "Bypass".to_string(),
                "-File".to_string(),
                trimmed.to_string(),
            ],
        );
    }
    if lower.ends_with(".cmd") || lower.ends_with(".bat") {
        let cmd_exe = if cfg!(windows) {
            std::env::var("SystemRoot")
                .map(|r| format!(r"{r}\System32\cmd.exe"))
                .unwrap_or_else(|_| "cmd.exe".to_string())
        } else {
            "cmd".to_string()
        };
        return (
            cmd_exe,
            vec![
                "/D".to_string(),
                "/Q".to_string(),
                "/C".to_string(),
                "call".to_string(),
                trimmed.to_string(),
            ],
        );
    }
    if lower.ends_with(".sh") {
        let sh = if cfg!(unix) && Path::new("/bin/sh").is_file() {
            "/bin/sh".to_string()
        } else {
            "sh".to_string()
        };
        return (sh, vec![trimmed.to_string()]);
    }
    (trimmed.to_string(), Vec::new())
}

/// How long the output of a finished script is still read when another process holds its pipes.
const SCRIPT_OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// Reads up to `MAX_SCRIPT_OUTPUT_BYTES` into `buf` and discards the rest, so verbose scripts never
/// die from SIGPIPE / BrokenPipe (#118).
async fn capture_script_output<R: AsyncRead + Unpin>(pipe: Option<R>, buf: &mut Vec<u8>) {
    if let Some(mut pipe) = pipe {
        let _ = (&mut pipe)
            .take(MAX_SCRIPT_OUTPUT_BYTES)
            .read_to_end(buf)
            .await;
        let _ = tokio::io::copy(&mut pipe, &mut tokio::io::sink()).await;
    }
}

/// Stops a timed-out script including the processes it started.
async fn kill_script_tree(child: &mut Child) {
    if let Some(pid) = child.id() {
        #[cfg(unix)]
        let mut kill = {
            let mut c = Command::new("kill");
            c.args(["-KILL", "--", &format!("-{pid}")]);
            c
        };
        #[cfg(not(unix))]
        let mut kill = {
            let mut c = Command::new("taskkill");
            c.args(["/T", "/F", "/PID", &pid.to_string()]);
            c
        };
        kill.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let _ = tokio::time::timeout(Duration::from_secs(10), kill.status()).await;
    }
    // Also covers hosts without the helper program; reaps the script itself.
    let _ = child.kill().await;
}

/// Executes an operator-configured OS script strictly inside `allowed_root` with secret-scrubbed
/// environment, bounded 64 KiB output capture, strict timeout, and `kill_on_drop` (#93).
pub async fn run_custom_os_script_in_dir(
    script_path: &str,
    allowed_root: &Path,
    timeout_secs: u64,
) -> Result<String, String> {
    let canonical = validate_script_path_in_root(script_path, allowed_root)?;
    let raw_canonical = canonical.to_string_lossy().to_string();
    // `cmd.exe` rejects Windows `\\?\` verbatim prefixes returned by `std::fs::canonicalize`.
    let canonical_str = if let Some(unc) = raw_canonical.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw_canonical.strip_prefix(r"\\?\") {
        local.to_string()
    } else {
        raw_canonical
    };
    let (program, args) = resolve_script_invocation(&canonical_str);
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Own process group, so a timeout also reaches the processes that the script started.
    #[cfg(unix)]
    cmd.process_group(0);

    for (k, _) in std::env::vars() {
        if is_sensitive_env_key(&k) {
            cmd.env_remove(&k);
        }
    }

    let limit = timeout_secs.clamp(1, 3600);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch custom script '{canonical_str}': {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let mut out_bytes = Vec::new();
    let mut err_bytes = Vec::new();
    let run_res = {
        let run_fut = async {
            let readers = async {
                tokio::join!(
                    capture_script_output(stdout_pipe, &mut out_bytes),
                    capture_script_output(stderr_pipe, &mut err_bytes)
                )
            };
            tokio::pin!(readers);
            tokio::select! {
                status = child.wait() => {
                    // A background process started by the script can keep the pipes open for as
                    // long as it lives, so the output only gets a short grace period.
                    let _ = tokio::time::timeout(SCRIPT_OUTPUT_GRACE, &mut readers).await;
                    status
                }
                _ = &mut readers => child.wait().await,
            }
        };
        tokio::time::timeout(Duration::from_secs(limit), run_fut).await
    };
    let Ok(status_res) = run_res else {
        kill_script_tree(&mut child).await;
        return Err(format!(
            "Custom script '{canonical_str}' timed out after {limit}s and was stopped together with the processes it started"
        ));
    };

    let status =
        status_res.map_err(|e| format!("Failed awaiting custom script '{canonical_str}': {e}"))?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&err_bytes).trim().to_string();
        return Err(format!(
            "Custom script '{canonical_str}' exited with {:?}: {stderr}",
            status.code()
        ));
    }
    Ok(String::from_utf8_lossy(&out_bytes).trim().to_string())
}

/// Executes an operator-configured OS pre/post-backup script, requiring daemon-level opt-in via
/// `DB2WORM_SCRIPTS_DIR` (#93).
pub async fn run_custom_os_script(script_path: &str, timeout_secs: u64) -> Result<String, String> {
    let Some(root) = configured_scripts_dir() else {
        return Err(format!(
            "Custom OS scripts are disabled unless {SCRIPTS_DIR_ENV} is configured in the daemon service environment (#93)"
        ));
    };
    run_custom_os_script_in_dir(script_path, &root, timeout_secs).await
}
