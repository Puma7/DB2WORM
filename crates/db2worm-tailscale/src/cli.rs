use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use chrono::Utc;
use db2worm_core::NetworkProfile;
use serde::Deserialize;
use tokio::process::Command;

use crate::{
    PreflightReport, TailscaleConfig, TailscaleDirectDiagnostics, TailscaleError,
    TailscaleLinkMode, TailscaleNetcheckSummary, TailscalePingOutcome, TailscalePingReport,
    apply_ping_upgrade_to_report, build_tailscale_direct_diagnostics, evaluate_status_json,
    parse_netcheck_output, parse_ping_output,
};

/// Maximum time to wait for a `tailscale` CLI subprocess before killing it (#53).
pub const TAILSCALE_CLI_TIMEOUT_SECS: u64 = 15;
/// Bounded timeout for active `tailscale ping --until-direct=true` hole-punching warmup.
pub const TAILSCALE_PING_TIMEOUT_SECS: u64 = 12;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawDebugPrefs {
    /// Tailscale Go `ipn.Prefs` uses `"ForceDaemon"` with `omitempty` (omitted when `false`, #53).
    #[serde(default)]
    force_daemon: bool,
}

/// Parses `tailscale debug prefs` JSON and returns whether Windows Unattended Mode (`ForceDaemon`) is enabled (#53).
pub fn parse_debug_prefs_unattended(json: &str) -> Result<bool, TailscaleError> {
    let parsed: RawDebugPrefs = serde_json::from_str(json)?;
    Ok(parsed.force_daemon)
}

#[must_use]
pub fn find_tailscale_binary() -> Option<PathBuf> {
    let candidates: &[&str] = if cfg!(windows) {
        &[r"C:\Program Files\Tailscale\tailscale.exe"]
    } else {
        &["/usr/bin/tailscale", "/usr/local/bin/tailscale"]
    };

    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.is_file() {
            return Some(path);
        }
    }

    if let Ok(path_var) = std::env::var("PATH") {
        let name = if cfg!(windows) {
            "tailscale.exe"
        } else {
            "tailscale"
        };
        for dir in std::env::split_paths(&path_var).filter(|d| d.is_absolute()) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Runs the full Tailscale pre-flight gate against a target IP address.
pub async fn run_preflight(
    config: &TailscaleConfig,
    target_ip: IpAddr,
) -> Result<PreflightReport, TailscaleError> {
    if config.profile == NetworkProfile::OfflineLan {
        return Ok(PreflightReport {
            profile: config.profile,
            target_ip,
            passed: true,
            backend_state: None,
            self_dns_name: None,
            self_addrs: Vec::new(),
            self_key_expiry: None,
            target_peer_hostname: None,
            target_peer_online: None,
            target_peer_key_expiry: None,
            target_link_mode: Some(TailscaleLinkMode::OfflineLan),
            unattended_mode: None,
            warnings: vec![
                "Offline-LAN profile active: Tailscale check skipped (enforce SMB3 transport encryption)."
                    .to_string(),
            ],
            errors: Vec::new(),
        });
    }

    let binary = config
        .binary_path
        .clone()
        .or_else(find_tailscale_binary)
        .ok_or(TailscaleError::BinaryNotFound)?;

    let status_out = tokio::time::timeout(
        Duration::from_secs(TAILSCALE_CLI_TIMEOUT_SECS),
        Command::new(&binary)
            .args(["status", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| TailscaleError::Timeout(TAILSCALE_CLI_TIMEOUT_SECS))??;

    if !status_out.status.success() {
        return Err(TailscaleError::CommandFailed {
            code: status_out.status.code(),
            stderr: String::from_utf8_lossy(&status_out.stderr)
                .trim()
                .to_string(),
        });
    }

    let status_json = String::from_utf8_lossy(&status_out.stdout);

    let unattended_mode = query_windows_unattended(&binary).await;

    let mut report = evaluate_status_json(
        config,
        target_ip,
        &status_json,
        unattended_mode,
        Utc::now(),
        cfg!(windows),
    )?;

    // Active UDP hole-punching warmup: whenever the peer is online but currently Idle or on a
    // DERP relay, probe `--until-direct=true` so Tailscale upgrades to Direct P2P BEFORE a single
    // backup byte is uploaded (and so `require_direct_link` evaluates the real active path).
    if report.backend_state.as_deref() == Some("Running")
        && report.target_peer_online == Some(true)
        && matches!(
            report.target_link_mode,
            Some(TailscaleLinkMode::Idle { .. } | TailscaleLinkMode::DerpRelay { .. })
        )
    {
        let ping = probe_direct_ping(&binary, target_ip, 3).await;
        apply_ping_upgrade_to_report(&mut report, &ping, config.require_direct_link);
    }

    Ok(report)
}

/// Actively probes `target_ip` via `tailscale ping --until-direct=true --c=<N> --timeout=2s`
/// to trigger WireGuard UDP hole-punching and observe whether a Direct P2P path or DERP relay is used.
pub async fn probe_direct_ping(
    binary: &PathBuf,
    target_ip: IpAddr,
    max_pings: u8,
) -> TailscalePingReport {
    let count = max_pings.clamp(1, 10);
    let target_str = target_ip.to_string();
    let count_arg = format!("--c={count}");
    let out = tokio::time::timeout(
        Duration::from_secs(TAILSCALE_PING_TIMEOUT_SECS),
        Command::new(binary)
            .args([
                "ping",
                "--until-direct=true",
                &count_arg,
                "--timeout=2s",
                &target_str,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await;

    match out {
        Ok(Ok(output)) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            parse_ping_output(&stdout, &stderr)
        }
        Ok(Err(err)) => TailscalePingReport {
            outcome: TailscalePingOutcome::Unreachable {
                reason: format!("failed to run tailscale ping: {err}"),
            },
            attempts: 0,
            raw_summary: err.to_string(),
        },
        Err(_) => TailscalePingReport {
            outcome: TailscalePingOutcome::Unreachable {
                reason: format!("tailscale ping timed out after {TAILSCALE_PING_TIMEOUT_SECS}s"),
            },
            attempts: 0,
            raw_summary: format!("timed out after {TAILSCALE_PING_TIMEOUT_SECS}s"),
        },
    }
}

/// Runs `tailscale netcheck` to inspect UDP reachability, Symmetric NAT, and port-mapping status.
pub async fn run_netcheck(binary: &PathBuf) -> Result<TailscaleNetcheckSummary, TailscaleError> {
    let out = tokio::time::timeout(
        Duration::from_secs(TAILSCALE_CLI_TIMEOUT_SECS),
        Command::new(binary)
            .args(["netcheck"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| TailscaleError::Timeout(TAILSCALE_CLI_TIMEOUT_SECS))??;

    if !out.status.success() {
        return Err(TailscaleError::CommandFailed {
            code: out.status.code(),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_netcheck_output(&stdout))
}

/// Runs a full interactive Tailscale direct-UDP diagnostic (`status --json` + active `ping` + `netcheck`)
/// and returns beginner-friendly verdicts and OS-/firewall-specific remediation steps.
pub async fn run_tailscale_diagnostics(
    config: &TailscaleConfig,
    target_ip: IpAddr,
    is_de: bool,
) -> Result<TailscaleDirectDiagnostics, TailscaleError> {
    if config.profile == NetworkProfile::OfflineLan {
        let rep = run_preflight(config, target_ip).await?;
        return Ok(build_tailscale_direct_diagnostics(
            &rep,
            None,
            None,
            config.require_direct_link,
            cfg!(windows),
            is_de,
        ));
    }

    let binary = config
        .binary_path
        .clone()
        .or_else(find_tailscale_binary)
        .ok_or(TailscaleError::BinaryNotFound)?;

    let status_out = tokio::time::timeout(
        Duration::from_secs(TAILSCALE_CLI_TIMEOUT_SECS),
        Command::new(&binary)
            .args(["status", "--json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| TailscaleError::Timeout(TAILSCALE_CLI_TIMEOUT_SECS))??;

    if !status_out.status.success() {
        return Err(TailscaleError::CommandFailed {
            code: status_out.status.code(),
            stderr: String::from_utf8_lossy(&status_out.stderr)
                .trim()
                .to_string(),
        });
    }

    let status_json = String::from_utf8_lossy(&status_out.stdout);
    let unattended_mode = query_windows_unattended(&binary).await;
    let mut report = evaluate_status_json(
        config,
        target_ip,
        &status_json,
        unattended_mode,
        Utc::now(),
        cfg!(windows),
    )?;

    let ping = if report.backend_state.as_deref() == Some("Running")
        && report.target_peer_online == Some(true)
    {
        let p = probe_direct_ping(&binary, target_ip, 5).await;
        apply_ping_upgrade_to_report(&mut report, &p, config.require_direct_link);
        Some(p)
    } else {
        None
    };

    let netcheck = if report.backend_state.as_deref() == Some("Running") {
        run_netcheck(&binary).await.ok()
    } else {
        None
    };

    Ok(build_tailscale_direct_diagnostics(
        &report,
        ping.as_ref(),
        netcheck.as_ref(),
        config.require_direct_link,
        cfg!(windows),
        is_de,
    ))
}

async fn query_windows_unattended(binary: &PathBuf) -> Option<bool> {
    if !cfg!(windows) {
        return None;
    }
    let output = tokio::time::timeout(
        Duration::from_secs(TAILSCALE_CLI_TIMEOUT_SECS),
        Command::new(binary)
            .args(["debug", "prefs"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_debug_prefs_unattended(&text).ok()
}
