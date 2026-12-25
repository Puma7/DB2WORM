mod cli;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use db2worm_core::{DEFAULT_KEY_EXPIRY_WARNING_DAYS, NetworkProfile};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use cli::{
    TAILSCALE_CLI_TIMEOUT_SECS, TAILSCALE_PING_TIMEOUT_SECS, find_tailscale_binary,
    parse_debug_prefs_unattended, probe_direct_ping, run_netcheck, run_preflight,
    run_tailscale_diagnostics,
};

#[derive(Debug, Error)]
pub enum TailscaleError {
    #[error("Tailscale binary not found")]
    BinaryNotFound,

    #[error("Tailscale CLI timed out after {0}s")]
    Timeout(u64),

    #[error("Tailscale CLI failed with status {code:?}: {stderr}")]
    CommandFailed { code: Option<i32>, stderr: String },

    #[error("Failed to parse Tailscale JSON output: {0}")]
    InvalidJson(#[from] serde_json::Error),

    #[error("Process execution error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct TailscaleConfig {
    pub profile: NetworkProfile,
    pub binary_path: Option<PathBuf>,
    pub key_expiry_warning_days: i64,
    pub require_unattended_on_windows: bool,
    /// When `true` (opt-in guard), fail closed if Tailscale cannot establish a direct UDP
    /// peer-to-peer link after active hole-punching and would fall back to a throttled DERP relay.
    pub require_direct_link: bool,
}

impl Default for TailscaleConfig {
    fn default() -> Self {
        Self {
            profile: NetworkProfile::TailscaleStrict,
            binary_path: find_tailscale_binary(),
            key_expiry_warning_days: DEFAULT_KEY_EXPIRY_WARNING_DAYS,
            require_unattended_on_windows: true,
            require_direct_link: false,
        }
    }
}

/// Observed Tailscale data-plane path to the backup target peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TailscaleLinkMode {
    /// Direct WireGuard UDP peer-to-peer connection (full wire speed).
    Direct { endpoint: String },
    /// Active traffic relayed via a Tailscale DERP server (often throttled to ~1–5 MB/s!).
    DerpRelay { region: String },
    /// Peer is online but no recent WireGuard handshake is active yet.
    Idle { relay: Option<String> },
    /// Offline-LAN profile (direct local Ethernet/VLAN, no Tailscale overlay).
    OfflineLan,
}

impl TailscaleLinkMode {
    #[must_use]
    pub fn summary_label(&self) -> String {
        match self {
            Self::Direct { endpoint } => format!("Direct ({endpoint})"),
            Self::DerpRelay { region } => format!("DERP Relay ({region})"),
            Self::Idle {
                relay: Some(region),
            } => format!("Tailscale Idle (home DERP: {region})"),
            Self::Idle { relay: None } => "Tailscale Idle".to_string(),
            Self::OfflineLan => "Offline LAN".to_string(),
        }
    }

    #[must_use]
    pub const fn is_relayed(&self) -> bool {
        matches!(self, Self::DerpRelay { .. })
    }

    #[must_use]
    pub const fn is_direct(&self) -> bool {
        matches!(self, Self::Direct { .. })
    }
}

/// Result of an active `tailscale ping --until-direct=true` hole-punching probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum TailscalePingOutcome {
    Direct {
        endpoint: String,
        latency_ms: Option<u32>,
    },
    DerpRelay {
        region: String,
        latency_ms: Option<u32>,
    },
    Unreachable {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscalePingReport {
    pub outcome: TailscalePingOutcome,
    pub attempts: usize,
    pub raw_summary: String,
}

/// Parsed highlights from `tailscale netcheck` for beginner-friendly NAT/firewall diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleNetcheckSummary {
    pub udp: Option<bool>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    pub mapping_varies_by_dest_ip: Option<bool>,
    pub port_mapping: Option<String>,
    pub nearest_derp: Option<String>,
    pub nearest_derp_latency_ms: Option<u32>,
}

/// Actionable troubleshooting step surfaced in the Web UI and CLI when Tailscale falls back to DERP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleFixStep {
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// End-to-end diagnostic report combining `status --json`, active `tailscale ping`, and `netcheck`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TailscaleDirectDiagnostics {
    /// One of `"direct"`, `"derp_relay"`, `"idle"`, `"offline_lan"`, or `"error"`.
    pub status: String,
    pub target_ip: String,
    pub target_peer_hostname: Option<String>,
    pub link_mode_label: String,
    pub is_direct: bool,
    pub is_relayed: bool,
    pub require_direct_link: bool,
    pub direct_endpoint: Option<String>,
    pub derp_region: Option<String>,
    pub ping_latency_ms: Option<u32>,
    pub self_addrs: Vec<String>,
    pub headline: String,
    pub summary: String,
    pub detected_causes: Vec<String>,
    pub fix_steps: Vec<TailscaleFixStep>,
    pub netcheck: Option<TailscaleNetcheckSummary>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub profile: NetworkProfile,
    pub target_ip: IpAddr,
    pub passed: bool,
    pub backend_state: Option<String>,
    pub self_dns_name: Option<String>,
    #[serde(default)]
    pub self_addrs: Vec<String>,
    pub self_key_expiry: Option<DateTime<Utc>>,
    pub target_peer_hostname: Option<String>,
    pub target_peer_online: Option<bool>,
    pub target_peer_key_expiry: Option<DateTime<Utc>>,
    #[serde(default)]
    pub target_link_mode: Option<TailscaleLinkMode>,
    pub unattended_mode: Option<bool>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawTailscaleStatus {
    backend_state: Option<String>,
    #[serde(rename = "Self")]
    self_node: Option<RawNode>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    peer: HashMap<String, RawNode>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawNode {
    host_name: Option<String>,
    #[serde(rename = "DNSName")]
    dns_name: Option<String>,
    #[serde(
        rename = "TailscaleIPs",
        default,
        deserialize_with = "deserialize_null_default"
    )]
    tailscale_ips: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    addrs: Vec<String>,
    online: Option<bool>,
    key_expiry: Option<String>,
    #[serde(default)]
    expired: bool,
    #[serde(default)]
    cur_addr: Option<String>,
    #[serde(default)]
    relay: Option<String>,
    #[serde(default)]
    active: Option<bool>,
}

/// Returns true if `ip` lies inside Tailscale's CGNAT IPv4 range (`100.64.0.0/10`) or ULA IPv6 range (`fd7a:115c:a1e0::/48`).
#[must_use]
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_tailnet_v4(v4),
        IpAddr::V6(v6) => is_tailnet_v6(v6),
    }
}

fn is_tailnet_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn is_tailnet_v6(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
}

/// Pure, deterministic evaluator for unit tests and live runs alike.
pub fn evaluate_status_json(
    config: &TailscaleConfig,
    target_ip: IpAddr,
    status_json: &str,
    unattended_mode: Option<bool>,
    now_utc: DateTime<Utc>,
    is_windows_host: bool,
) -> Result<PreflightReport, TailscaleError> {
    let raw: RawTailscaleStatus = serde_json::from_str(status_json)?;
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    if !is_tailscale_ip(target_ip) {
        errors.push(format!(
            "Target IP {target_ip} is outside the Tailscale address range (100.64.0.0/10 or fd7a:115c:a1e0::/48)."
        ));
    }

    let backend_state = raw.backend_state.clone();
    if backend_state.as_deref() != Some("Running") {
        errors.push(format!(
            "Tailscale backend is not in 'Running' state (current: {}).",
            backend_state.as_deref().unwrap_or("unknown")
        ));
    }

    let self_dns_name = raw.self_node.as_ref().and_then(|n| n.dns_name.clone());
    let self_addrs: Vec<String> = raw
        .self_node
        .as_ref()
        .map(|n| {
            n.addrs
                .iter()
                .map(|a| a.trim())
                .filter(|a| !a.is_empty())
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    match raw.self_node.as_ref() {
        None => errors.push("Tailscale status JSON is missing the local 'Self' node.".to_string()),
        Some(self_node) if self_node.expired => {
            errors.push("Local Tailscale node ('Self') key has expired.".to_string());
        }
        Some(self_node) if self_node.online != Some(true) => {
            errors.push("Local Tailscale node ('Self') is offline.".to_string());
        }
        Some(_) => {}
    }
    let self_expiry_res =
        parse_expiry(raw.self_node.as_ref().and_then(|n| n.key_expiry.as_deref()));
    let self_key_expiry = match self_expiry_res {
        ExpiryParse::Valid(dt) => {
            check_key_expiry(
                "Local server",
                Some(dt),
                now_utc,
                config.key_expiry_warning_days,
                &mut warnings,
                &mut errors,
            );
            Some(dt)
        }
        ExpiryParse::NeverExpires => None,
        ExpiryParse::Unparseable(raw_val) => {
            errors.push(format!(
                "Local server: unparseable Tailscale KeyExpiry timestamp '{raw_val}' (failing closed)."
            ));
            None
        }
    };

    let target_str = target_ip.to_string();
    // Compare parsed `IpAddr` values so IPv6 casing & zero-compression variants match accurately (#53).
    let matched_peer = raw.peer.values().find(|peer| {
        peer.tailscale_ips
            .iter()
            .any(|ip| ip.trim().parse::<IpAddr>().ok() == Some(target_ip))
    });

    let (target_peer_hostname, target_peer_online, target_peer_key_expiry, target_link_mode) =
        if let Some(peer) = matched_peer {
            let name = peer
                .host_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| peer.dns_name.clone().filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| target_str.clone());
            if peer.expired {
                errors.push(format!(
                    "Tailscale target peer '{name}' ({target_ip}) key has expired."
                ));
            }
            if peer.online != Some(true) {
                errors.push(format!(
                    "Tailscale target peer '{name}' ({target_ip}) is offline."
                ));
            }
            let cur_addr = peer
                .cur_addr
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let relay_region = peer
                .relay
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            // An address of a peer without traffic may be out of date; the ping finds out.
            let link_mode = if let Some(endpoint) = cur_addr.filter(|_| peer.active != Some(false))
            {
                Some(TailscaleLinkMode::Direct { endpoint })
            } else if peer.active == Some(true)
                && let Some(region) = relay_region.clone()
            {
                warnings.push(format_derp_warning(&name, target_ip, &region));
                if config.require_direct_link {
                    errors.push(format_require_direct_derp_error(&name, target_ip, &region));
                }
                Some(TailscaleLinkMode::DerpRelay { region })
            } else if peer.online == Some(true) {
                Some(TailscaleLinkMode::Idle {
                    relay: relay_region,
                })
            } else {
                None
            };
            let expiry = match parse_expiry(peer.key_expiry.as_deref()) {
                ExpiryParse::Valid(dt) => {
                    check_key_expiry(
                        &format!("Target NAS '{name}'"),
                        Some(dt),
                        now_utc,
                        config.key_expiry_warning_days,
                        &mut warnings,
                        &mut errors,
                    );
                    Some(dt)
                }
                ExpiryParse::NeverExpires => None,
                ExpiryParse::Unparseable(raw_val) => {
                    errors.push(format!(
                        "Target NAS '{name}': unparseable Tailscale KeyExpiry timestamp '{raw_val}' (failing closed)."
                    ));
                    None
                }
            };
            (Some(name), peer.online, expiry, link_mode)
        } else {
            errors.push(format!(
                "No Tailscale peer with target IP {target_ip} found in the active tailnet."
            ));
            (None, None, None, None)
        };

    if is_windows_host && config.require_unattended_on_windows {
        match unattended_mode {
            Some(true) => {}
            Some(false) => {
                warnings.push(
                    "Windows Tailscale Unattended Mode is DISABLED. Backup tunnel will drop after reboot without an RDP session (`tailscale up --unattended`)."
                        .to_string(),
                );
            }
            None => {
                warnings.push(
                    "Could not read Tailscale Unattended Mode automatically — please verify manually."
                        .to_string(),
                );
            }
        }
    }

    Ok(PreflightReport {
        profile: config.profile,
        target_ip,
        passed: errors.is_empty(),
        backend_state,
        self_dns_name,
        self_addrs,
        self_key_expiry,
        target_peer_hostname,
        target_peer_online,
        target_peer_key_expiry,
        target_link_mode,
        unattended_mode,
        warnings,
        errors,
    })
}

fn format_derp_warning(peer_name: &str, target_ip: IpAddr, region: &str) -> String {
    format!(
        "Tailscale target peer '{peer_name}' ({target_ip}) is currently routed through DERP relay '{region}' instead of a direct UDP link — large WORM uploads may be severely throttled (~1–5 MB/s). Check UDP port 41641 / NAT traversal or run `tailscale ping {target_ip}`."
    )
}

fn format_require_direct_derp_error(peer_name: &str, target_ip: IpAddr, region: &str) -> String {
    format!(
        "Tailscale direct UDP link is required (`tailscale_require_direct = true`), but target peer '{peer_name}' ({target_ip}) is routed through DERP relay '{region}'. Open UDP port 41641 on the server/hoster firewall or NAS router so Tailscale establishes a direct P2P tunnel, or disable `tailscale_require_direct` in Settings."
    )
}

fn format_require_direct_unreachable_error(
    peer_name: &str,
    target_ip: IpAddr,
    reason: &str,
) -> String {
    format!(
        "Tailscale direct UDP link is required (`tailscale_require_direct = true`), but active direct probe to '{peer_name}' ({target_ip}) could not establish a direct UDP path ({reason}). Open UDP port 41641 on the server/hoster firewall or NAS router, or disable `tailscale_require_direct` in Settings."
    )
}

fn parse_duration_ms(token: &str) -> Option<u32> {
    let trimmed = token.trim().trim_end_matches([',', ';', '.']);
    if let Some(ms_str) = trimmed.strip_suffix("ms") {
        let val: f64 = ms_str.trim().parse().ok()?;
        return Some(val.round().clamp(0.0, f64::from(u32::MAX)) as u32);
    }
    if let Some(us_str) = trimmed
        .strip_suffix("µs")
        .or_else(|| trimmed.strip_suffix("us"))
    {
        let val: f64 = us_str.trim().parse().ok()?;
        return Some((val / 1000.0).round().clamp(0.0, f64::from(u32::MAX)) as u32);
    }
    if let Some(s_str) = trimmed.strip_suffix('s') {
        let val: f64 = s_str.trim().parse().ok()?;
        return Some((val * 1000.0).round().clamp(0.0, f64::from(u32::MAX)) as u32);
    }
    None
}

/// Parses stdout/stderr from `tailscale ping --until-direct=true --c=<N> --timeout=2s <target_ip>`.
/// If Tailscale starts on DERP and upgrades to a direct UDP endpoint during hole-punching,
/// the final `Direct` endpoint wins cleanly.
#[must_use]
pub fn parse_ping_output(stdout: &str, stderr: &str) -> TailscalePingReport {
    let mut attempts = 0usize;
    let mut direct: Option<(String, Option<u32>)> = None;
    let mut derp: Option<(String, Option<u32>)> = None;
    let mut notes = Vec::new();

    for line in stdout.lines().chain(stderr.lines()) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(via_idx) = trimmed.find(" via ") {
            attempts += 1;
            let after_via = &trimmed[via_idx + 5..];
            let (route, latency_ms) = if let Some(in_idx) = after_via.find(" in ") {
                (
                    after_via[..in_idx].trim(),
                    parse_duration_ms(
                        after_via[in_idx + 4..]
                            .split_whitespace()
                            .next()
                            .unwrap_or(""),
                    ),
                )
            } else {
                (after_via.trim(), None)
            };
            if let Some(rest) = route.strip_prefix("DERP(") {
                let region = rest.trim_end_matches(')').trim();
                if !region.is_empty() {
                    derp = Some((region.to_string(), latency_ms));
                }
            } else if !route.is_empty() {
                direct = Some((route.to_string(), latency_ms));
            }
        } else if trimmed
            .to_ascii_lowercase()
            .contains("direct connection not established")
            || trimmed.to_ascii_lowercase().contains("timed out")
            || trimmed.to_ascii_lowercase().contains("error")
        {
            notes.push(trimmed.to_string());
        }
    }

    let raw_summary = if !notes.is_empty() {
        notes.join("; ")
    } else {
        stdout
            .lines()
            .chain(stderr.lines())
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("no output")
            .to_string()
    };

    let outcome = if let Some((endpoint, latency_ms)) = direct {
        TailscalePingOutcome::Direct {
            endpoint,
            latency_ms,
        }
    } else if let Some((region, latency_ms)) = derp {
        TailscalePingOutcome::DerpRelay { region, latency_ms }
    } else {
        TailscalePingOutcome::Unreachable {
            reason: raw_summary.clone(),
        }
    };

    TailscalePingReport {
        outcome,
        attempts,
        raw_summary,
    }
}

/// Parses plain-text output from `tailscale netcheck`.
#[must_use]
pub fn parse_netcheck_output(stdout: &str) -> TailscaleNetcheckSummary {
    let mut summary = TailscaleNetcheckSummary::default();
    let mut in_derp_list = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let body = trimmed.strip_prefix('*').map(str::trim).unwrap_or(trimmed);
        if let Some(val) = body.strip_prefix("UDP:") {
            in_derp_list = false;
            summary.udp = match val.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" => Some(true),
                "false" | "no" => Some(false),
                _ => None,
            };
        } else if let Some(val) = body.strip_prefix("IPv4:") {
            in_derp_list = false;
            let v = val.trim();
            if !v.is_empty() {
                summary.ipv4 = Some(v.to_string());
            }
        } else if let Some(val) = body.strip_prefix("IPv6:") {
            in_derp_list = false;
            let v = val.trim();
            if !v.is_empty() {
                summary.ipv6 = Some(v.to_string());
            }
        } else if let Some(val) = body.strip_prefix("MappingVariesByDestIP:") {
            in_derp_list = false;
            summary.mapping_varies_by_dest_ip = match val.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" => Some(true),
                "false" | "no" => Some(false),
                _ => None,
            };
        } else if let Some(val) = body.strip_prefix("PortMapping:") {
            in_derp_list = false;
            let v = val.trim();
            summary.port_mapping = Some(v.to_string());
        } else if let Some(val) = body.strip_prefix("Nearest DERP:") {
            in_derp_list = false;
            let v = val.trim();
            if !v.is_empty() {
                summary.nearest_derp = Some(v.to_string());
            }
        } else if body.starts_with("DERP latency:") {
            in_derp_list = true;
        } else if in_derp_list
            && summary.nearest_derp_latency_ms.is_none()
            && let Some(rest) = trimmed.strip_prefix('-')
            && let Some((_, after_colon)) = rest.split_once(':')
            && let Some(first_tok) = after_colon.split_whitespace().next()
        {
            summary.nearest_derp_latency_ms = parse_duration_ms(first_tok);
        }
    }

    summary
}

/// Folds the result of an active `tailscale ping --until-direct=true` probe into `report`.
/// - When hole-punching upgrades an `Idle` or `DerpRelay` peer to `Direct`, prior DERP warnings
///   and `tailscale_require_direct` errors are cleared and `passed` is recomputed.
/// - When the peer remains on `DERP` (or direct probing fails while `require_direct == true`),
///   warnings and fail-closed errors are enforced deterministically without duplicates.
pub fn apply_ping_upgrade_to_report(
    report: &mut PreflightReport,
    ping: &TailscalePingReport,
    require_direct: bool,
) {
    let peer_name = report
        .target_peer_hostname
        .clone()
        .unwrap_or_else(|| report.target_ip.to_string());

    match &ping.outcome {
        TailscalePingOutcome::Direct { endpoint, .. } => {
            report.target_link_mode = Some(TailscaleLinkMode::Direct {
                endpoint: endpoint.clone(),
            });
            report
                .warnings
                .retain(|w| !w.contains("routed through DERP relay"));
            report
                .errors
                .retain(|e| !e.contains("tailscale_require_direct"));
        }
        TailscalePingOutcome::DerpRelay { region, .. } => {
            report.target_link_mode = Some(TailscaleLinkMode::DerpRelay {
                region: region.clone(),
            });
            if !report
                .warnings
                .iter()
                .any(|w| w.contains("routed through DERP relay"))
            {
                report
                    .warnings
                    .push(format_derp_warning(&peer_name, report.target_ip, region));
            }
            if require_direct
                && !report
                    .errors
                    .iter()
                    .any(|e| e.contains("tailscale_require_direct"))
            {
                report.errors.push(format_require_direct_derp_error(
                    &peer_name,
                    report.target_ip,
                    region,
                ));
            }
        }
        TailscalePingOutcome::Unreachable { reason } => {
            if require_direct
                && !matches!(
                    report.target_link_mode,
                    Some(TailscaleLinkMode::Direct { .. })
                )
                && !report
                    .errors
                    .iter()
                    .any(|e| e.contains("tailscale_require_direct"))
            {
                report.errors.push(format_require_direct_unreachable_error(
                    &peer_name,
                    report.target_ip,
                    reason,
                ));
            }
        }
    }

    report.passed = report.errors.is_empty();
}

/// Builds a beginner-friendly, actionable diagnostic payload for the Web UI & CLI from
/// `PreflightReport`, optional active `TailscalePingReport`, and optional `TailscaleNetcheckSummary`.
#[must_use]
pub fn build_tailscale_direct_diagnostics(
    report: &PreflightReport,
    ping: Option<&TailscalePingReport>,
    netcheck: Option<&TailscaleNetcheckSummary>,
    require_direct_link: bool,
    is_windows_host: bool,
    is_de: bool,
) -> TailscaleDirectDiagnostics {
    let target_ip_str = report.target_ip.to_string();
    let link_mode_label = report
        .target_link_mode
        .as_ref()
        .map_or_else(|| "Unknown".to_string(), TailscaleLinkMode::summary_label);
    let is_direct = report
        .target_link_mode
        .as_ref()
        .is_some_and(TailscaleLinkMode::is_direct);
    let is_relayed = report
        .target_link_mode
        .as_ref()
        .is_some_and(TailscaleLinkMode::is_relayed);
    let direct_endpoint = match &report.target_link_mode {
        Some(TailscaleLinkMode::Direct { endpoint }) => Some(endpoint.clone()),
        _ => None,
    };
    let derp_region = match &report.target_link_mode {
        Some(TailscaleLinkMode::DerpRelay { region }) => Some(region.clone()),
        Some(TailscaleLinkMode::Idle { relay }) => relay.clone(),
        _ => None,
    };
    let ping_latency_ms = ping.and_then(|p| match p.outcome {
        TailscalePingOutcome::Direct { latency_ms, .. }
        | TailscalePingOutcome::DerpRelay { latency_ms, .. } => latency_ms,
        TailscalePingOutcome::Unreachable { .. } => None,
    });

    if report.profile == NetworkProfile::OfflineLan {
        return TailscaleDirectDiagnostics {
            status: "offline_lan".to_string(),
            target_ip: target_ip_str,
            target_peer_hostname: report.target_peer_hostname.clone(),
            link_mode_label,
            is_direct: false,
            is_relayed: false,
            require_direct_link,
            direct_endpoint: None,
            derp_region: None,
            ping_latency_ms: None,
            self_addrs: Vec::new(),
            headline: if is_de {
                "Air-Gapped Offline-LAN aktiv (kein Tailscale)".to_string()
            } else {
                "Air-Gapped Offline LAN active (Tailscale disabled)".to_string()
            },
            summary: if is_de {
                "Verbindungen laufen direkt im lokalen Netzwerk ohne Tailscale-Overlay. Stellen Sie sicher, dass SMB3-Transportverschlüsselung auf 'Erzwungen' steht.".to_string()
            } else {
                "Connections run directly over local Ethernet/VLAN without Tailscale. Keep SMB3 transport encryption set to Required.".to_string()
            },
            detected_causes: Vec::new(),
            fix_steps: Vec::new(),
            netcheck: None,
            warnings: report.warnings.clone(),
            errors: report.errors.clone(),
        };
    }

    let mut detected_causes = Vec::new();
    let mut fix_steps = Vec::new();

    if let Some(nc) = netcheck {
        if nc.udp == Some(false) {
            detected_causes.push(if is_de {
                "Tailscale netcheck meldet `UDP: false` — UDP-Verkehr wird von Firewall oder ISP blockiert.".to_string()
            } else {
                "Tailscale netcheck reports `UDP: false` — UDP packets are blocked by a firewall or ISP.".to_string()
            });
        }
        if nc.mapping_varies_by_dest_ip == Some(true) {
            detected_causes.push(if is_de {
                "Symmetrisches NAT (`MappingVariesByDestIP: true`) erkannt — automatisches UDP Hole-Punching schlägt häufig fehl; feste UDP-41641-Freigabe auf einer Seite empfohlen.".to_string()
            } else {
                "Symmetric NAT (`MappingVariesByDestIP: true`) detected — automatic UDP hole-punching often fails; open UDP 41641 on at least one side.".to_string()
            });
        }
        if nc
            .port_mapping
            .as_deref()
            .is_some_and(|p| p.trim().is_empty())
            && is_relayed
        {
            detected_causes.push(if is_de {
                "Kein UPnP / NAT-PMP Port-Mapping erkannt (`PortMapping:` leer). Eine Firewall auf Server, Hoster (z. B. Hetzner Robot) oder NAS-Router blockiert vermutlich eingehendes UDP 41641.".to_string()
            } else {
                "No UPnP / NAT-PMP port mapping detected (`PortMapping:` empty). A host, provider (e.g. Hetzner Robot), or NAS router firewall is likely blocking inbound UDP 41641.".to_string()
            });
        }
    }

    if is_relayed || (!is_direct && !report.errors.is_empty()) {
        if is_windows_host {
            fix_steps.push(TailscaleFixStep {
                title: if is_de {
                    "1. Windows-Firewall für Tailscale (UDP) öffnen".to_string()
                } else {
                    "1. Allow Tailscale inbound UDP in Windows Firewall".to_string()
                },
                detail: if is_de {
                    "Erlaubt dem Tailscale-Dienst (`tailscaled.exe`) direkte WireGuard-UDP-Verbindungen (in Administrator-PowerShell ausführen):".to_string()
                } else {
                    "Permits direct WireGuard UDP packets for `tailscaled.exe` (run in an elevated PowerShell):".to_string()
                },
                command: Some(
                    r#"New-NetFirewallRule -DisplayName "Tailscale Daemon Inbound UDP" -Direction Inbound -Program "C:\Program Files\Tailscale\tailscaled.exe" -Protocol UDP -Action Allow"#
                        .to_string(),
                ),
            });
        } else {
            fix_steps.push(TailscaleFixStep {
                title: if is_de {
                    "1. Linux-Firewall für UDP Port 41641 öffnen".to_string()
                } else {
                    "1. Allow UDP port 41641 in the Linux host firewall".to_string()
                },
                detail: if is_de {
                    "Erlaubt eingehenden WireGuard-UDP-Verkehr für direkte Tailscale-P2P-Verbindungen:".to_string()
                } else {
                    "Allows inbound WireGuard UDP traffic for direct Tailscale P2P connections:".to_string()
                },
                command: Some("sudo ufw allow 41641/udp".to_string()),
            });
        }

        fix_steps.push(TailscaleFixStep {
            title: if is_de {
                "2. Externe Hoster-/Cloud-Firewall prüfen (z. B. Hetzner Robot, AWS, Azure)".to_string()
            } else {
                "2. Check external hoster / cloud firewall (e.g. Hetzner Robot, AWS, Azure)".to_string()
            },
            detail: if is_de {
                "Sitzt dieser Server hinter einer externen Anbieter-Firewall, muss eingehendes UDP 41641 erlaubt sein. Wichtig bei Hetzner Robot: maximal 10 Eingangsregeln und keine Kommas im Ziel-Port-Feld — nutzen Sie eine eigene UDP-Regel für `41641` oder erweitern Sie eine bestehende Port-Range (z. B. `41641-65535`).".to_string()
            } else {
                "If this host sits behind a provider firewall, allow inbound UDP 41641. Note for Hetzner Robot: max 10 inbound rules and no comma lists in Destination Port — add a dedicated UDP `41641` rule or widen an existing port range (e.g. `41641-65535`).".to_string()
            },
            command: None,
        });

        fix_steps.push(TailscaleFixStep {
            title: if is_de {
                "3. NAS-Firewall & Router prüfen (Synology DSM / FRITZ!Box / UniFi)".to_string()
            } else {
                "3. Check NAS firewall & router (Synology DSM / FRITZ!Box / UniFi)".to_string()
            },
            detail: if is_de {
                "Mindestens eine Seite (Backup-Server ODER NAS) braucht erreichbares UDP 41641. Auf Synology DSM: Systemsteuerung → Sicherheit → Firewall → UDP 41641 zulassen (optional Portweiterleitung UDP 41641 im Router auf das NAS).".to_string()
            } else {
                "At least one side (backup server OR NAS) needs reachable UDP 41641. On Synology DSM: Control Panel → Security → Firewall → allow UDP 41641 (optionally forward UDP 41641 on the router to the NAS).".to_string()
            },
            command: None,
        });

        fix_steps.push(TailscaleFixStep {
            title: if is_de {
                "4. Direktverbindung verifizieren & DERP-Schutz aktivieren".to_string()
            } else {
                "4. Verify direct link & enable DERP protection".to_string()
            },
            detail: if is_de {
                "Prüfen Sie mit `tailscale ping`, dass `via <IP>:<Port>` statt `via DERP(...)` erscheint, und aktivieren Sie anschließend 'Direkte Tailscale-UDP-Verbindung erzwingen' in den Einstellungen.".to_string()
            } else {
                "Verify `tailscale ping` shows `via <IP>:<Port>` instead of `via DERP(...)`, then enable 'Require direct Tailscale UDP link' in Settings so backups can never silently fall back to DERP.".to_string()
            },
            command: Some(format!("tailscale ping {target_ip_str}")),
        });
    }

    let (status, headline, summary) = if is_direct && report.errors.is_empty() {
        let ep = direct_endpoint.as_deref().unwrap_or("P2P UDP");
        let lat = ping_latency_ms
            .map(|ms| format!(" ({ms} ms)"))
            .unwrap_or_default();
        (
            "direct".to_string(),
            if is_de {
                format!("Direkte Tailscale-UDP-Verbindung aktiv{lat}")
            } else {
                format!("Direct Tailscale UDP link active{lat}")
            },
            if is_de {
                format!(
                    "Daten fließen direkt über WireGuard P2P ({ep}) ohne DERP-Umweg — volle Leitungsgeschwindigkeit verfügbar."
                )
            } else {
                format!(
                    "Traffic flows directly via WireGuard P2P ({ep}) with zero DERP relay throttling — full link speed available."
                )
            },
        )
    } else if is_relayed {
        let reg = derp_region.as_deref().unwrap_or("unknown");
        (
            "derp_relay".to_string(),
            if is_de {
                format!("Achtung: Verkehr läuft über Tailscale-DERP-Relay ({reg})!")
            } else {
                format!("Warning: Traffic is routed via Tailscale DERP relay ({reg})!")
            },
            if is_de {
                format!(
                    "Statt einer direkten UDP-Verbindung laufen Backups über den Ersatz-Server DERP({reg}). Das drosselt Uploads typischerweise auf ~1–5 MB/s (10–30× langsamer!). Öffnen Sie UDP 41641 auf Server/Hoster-Firewall oder NAS."
                )
            } else {
                format!(
                    "Backups are currently relayed via DERP({reg}) instead of a direct UDP tunnel, typically throttling uploads to ~1–5 MB/s (10–30× slower!). Open UDP 41641 on the server/provider firewall or NAS."
                )
            },
        )
    } else if !report.errors.is_empty() {
        (
            "error".to_string(),
            if is_de {
                "Tailscale Pre-Flight fehlgeschlagen".to_string()
            } else {
                "Tailscale pre-flight failed".to_string()
            },
            report.errors.join("; "),
        )
    } else {
        (
            "idle".to_string(),
            if is_de {
                "Tailscale-Peer erreichbar (Verbindung im Leerlauf)".to_string()
            } else {
                "Tailscale peer online (link idle)".to_string()
            },
            if is_de {
                "Peer ist online, aber es konnte noch kein direkter UDP-Handshake bestätigt werden. Prüfen Sie UDP 41641 oder starten Sie den Test erneut.".to_string()
            } else {
                "Peer is online, but no direct UDP handshake was confirmed yet. Check UDP 41641 or re-run the diagnostic.".to_string()
            },
        )
    };

    TailscaleDirectDiagnostics {
        status,
        target_ip: target_ip_str,
        target_peer_hostname: report.target_peer_hostname.clone(),
        link_mode_label,
        is_direct,
        is_relayed,
        require_direct_link,
        direct_endpoint,
        derp_region,
        ping_latency_ms,
        self_addrs: report.self_addrs.clone(),
        headline,
        summary,
        detected_causes,
        fix_steps,
        netcheck: netcheck.cloned(),
        warnings: report.warnings.clone(),
        errors: report.errors.clone(),
    }
}

enum ExpiryParse {
    Valid(DateTime<Utc>),
    NeverExpires,
    Unparseable(String),
}

fn parse_expiry(raw: Option<&str>) -> ExpiryParse {
    let Some(text) = raw.map(str::trim) else {
        return ExpiryParse::NeverExpires;
    };
    if text.is_empty() || text.starts_with("0001-01-01") {
        // Tailscale uses Go zero-time when Key Expiry is disabled.
        return ExpiryParse::NeverExpires;
    }
    match DateTime::parse_from_rfc3339(text) {
        Ok(dt) => ExpiryParse::Valid(dt.with_timezone(&Utc)),
        Err(_) => ExpiryParse::Unparseable(text.to_string()),
    }
}

fn check_key_expiry(
    label: &str,
    expiry: Option<DateTime<Utc>>,
    now_utc: DateTime<Utc>,
    warning_days: i64,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let Some(exp) = expiry else {
        return;
    };
    if exp <= now_utc {
        errors.push(format!(
            "{label}: Tailscale node key expired on {}!",
            exp.to_rfc3339()
        ));
    } else if let Some(warn_delta) = Duration::try_days(warning_days.clamp(0, 36_500))
        && let Some(warn_cutoff) = now_utc.checked_add_signed(warn_delta)
        && exp <= warn_cutoff
    {
        let days_left = (exp - now_utc).num_days();
        warnings.push(format!(
            "{label}: Tailscale node key expires in {days_left} days ({}) — disable Key Expiry!",
            exp.format("%Y-%m-%d")
        ));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::str::FromStr;

    use super::*;

    const SAMPLE_STATUS_OK: &str = r#"{
        "BackendState": "Running",
        "Self": {
            "HostName": "sql-server",
            "DNSName": "sql-server.tailnet.ts.net.",
            "TailscaleIPs": ["100.64.0.20"],
            "Online": true,
            "KeyExpiry": "0001-01-01T00:00:00Z"
        },
        "Peer": {
            "nodekey:abc": {
                "HostName": "backup-nas",
                "DNSName": "backup-nas.tailnet.ts.net.",
                "TailscaleIPs": ["100.64.0.10"],
                "Online": true,
                "KeyExpiry": "0001-01-01T00:00:00Z"
            }
        }
    }"#;

    #[test]
    fn tailscale_ip_classification() {
        assert!(is_tailscale_ip(IpAddr::from_str("100.64.0.0").unwrap()));
        assert!(is_tailscale_ip(IpAddr::from_str("100.64.0.10").unwrap()));
        assert!(is_tailscale_ip(
            IpAddr::from_str("100.127.255.255").unwrap()
        ));
        assert!(!is_tailscale_ip(
            IpAddr::from_str("100.63.255.255").unwrap()
        ));
        assert!(!is_tailscale_ip(IpAddr::from_str("100.128.0.0").unwrap()));
        assert!(!is_tailscale_ip(IpAddr::from_str("99.64.0.1").unwrap()));
        assert!(!is_tailscale_ip(IpAddr::from_str("192.168.1.50").unwrap()));
        assert!(is_tailscale_ip(
            IpAddr::from_str("fd7a:115c:a1e0::1").unwrap()
        ));
        assert!(!is_tailscale_ip(
            IpAddr::from_str("fd7a:115c:a1e1::1").unwrap()
        ));
        assert!(!is_tailscale_ip(IpAddr::from_str("::1").unwrap()));
    }

    #[test]
    fn preflight_passes_for_healthy_tailnet_and_checks_unattended_variants() {
        let cfg = TailscaleConfig::default();
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = Utc::now();

        let ok =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, Some(true), now, true).unwrap();
        assert!(ok.passed);
        assert!(ok.warnings.is_empty());
        assert_eq!(ok.target_peer_hostname.as_deref(), Some("backup-nas"));
        assert_eq!(ok.target_peer_online, Some(true));
        assert_eq!(
            ok.self_dns_name.as_deref(),
            Some("sql-server.tailnet.ts.net.")
        );

        let no_unattended =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, Some(false), now, true).unwrap();
        assert!(no_unattended.passed);
        assert_eq!(no_unattended.warnings.len(), 1);
        assert!(no_unattended.warnings[0].contains("Unattended Mode"));

        let unknown_unattended =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, None, now, true).unwrap();
        assert!(unknown_unattended.passed);
        assert_eq!(unknown_unattended.warnings.len(), 1);
        assert!(unknown_unattended.warnings[0].contains("manually"));

        // Linux host does not emit Windows Unattended Mode warning.
        let linux_ok =
            evaluate_status_json(&cfg, target, SAMPLE_STATUS_OK, Some(false), now, false).unwrap();
        assert!(linux_ok.passed);
        assert!(linux_ok.warnings.is_empty());
    }

    #[test]
    fn preflight_blocks_stopped_backend_offline_peer_and_invalid_json() {
        let cfg = TailscaleConfig::default();
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = Utc::now();

        let stopped = SAMPLE_STATUS_OK.replace("Running", "Stopped");
        let rep = evaluate_status_json(&cfg, target, &stopped, Some(true), now, false).unwrap();
        assert!(!rep.passed);
        assert!(rep.errors.iter().any(|e| e.contains("Stopped")));

        let offline = SAMPLE_STATUS_OK.replace(
            r#""HostName": "backup-nas",
                "DNSName": "backup-nas.tailnet.ts.net.",
                "TailscaleIPs": ["100.64.0.10"],
                "Online": true"#,
            r#""HostName": "backup-nas",
                "DNSName": "backup-nas.tailnet.ts.net.",
                "TailscaleIPs": ["100.64.0.10"],
                "Online": false"#,
        );
        let rep_off = evaluate_status_json(&cfg, target, &offline, Some(true), now, false).unwrap();
        assert!(!rep_off.passed);
        assert!(rep_off.errors.iter().any(|e| e.contains("offline")));

        // Offline or missing local `Self` node must fail closed (#120)
        let self_offline = SAMPLE_STATUS_OK.replace(
            r#""TailscaleIPs": ["100.64.0.20"],
            "Online": true"#,
            r#""TailscaleIPs": ["100.64.0.20"],
            "Online": false"#,
        );
        let rep_self_off =
            evaluate_status_json(&cfg, target, &self_offline, Some(true), now, false).unwrap();
        assert!(!rep_self_off.passed);
        assert!(rep_self_off.errors.iter().any(|e| e.contains("Self")));

        let no_self = r#"{"BackendState":"Running","Peer":{}}"#;
        let rep_no_self =
            evaluate_status_json(&cfg, target, no_self, Some(true), now, false).unwrap();
        assert!(!rep_no_self.passed);
        assert!(
            rep_no_self
                .errors
                .iter()
                .any(|e| e.contains("missing the local 'Self'"))
        );

        let lan_ip = IpAddr::from_str("192.168.178.20").unwrap();
        let rep_lan =
            evaluate_status_json(&cfg, lan_ip, SAMPLE_STATUS_OK, Some(true), now, true).unwrap();
        assert!(!rep_lan.passed);
        assert!(rep_lan.errors.len() >= 2);

        assert!(matches!(
            evaluate_status_json(&cfg, target, "{invalid-json", None, now, false),
            Err(TailscaleError::InvalidJson(_))
        ));
    }

    #[test]
    fn preflight_handles_far_future_expiring_and_expired_keys() {
        let cfg = TailscaleConfig::default();
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-16T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let far_future = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "2027-06-01T12:00:00Z""#,
        );
        let far_rep =
            evaluate_status_json(&cfg, target, &far_future, Some(true), now, false).unwrap();
        assert!(far_rep.passed);
        assert!(far_rep.warnings.is_empty());

        let expiring_json = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "2026-12-25T12:00:00Z""#,
        );
        let warn_rep =
            evaluate_status_json(&cfg, target, &expiring_json, Some(true), now, false).unwrap();
        assert!(warn_rep.passed);
        assert_eq!(warn_rep.warnings.len(), 2);

        let expired_json = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "2026-12-01T12:00:00Z""#,
        );
        let fail_rep =
            evaluate_status_json(&cfg, target, &expired_json, Some(true), now, false).unwrap();
        assert!(!fail_rep.passed);
        assert_eq!(fail_rep.errors.len(), 2);

        // Regression tests for #53: Go `null` maps/arrays, IPv6 normalization, fail-closed unparseable KeyExpiry, ForceDaemon!
        let go_null_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": null, "Online": true },
            "Peer": null
        }"#;
        let null_rep =
            evaluate_status_json(&cfg, target, go_null_json, Some(true), now, false).unwrap();
        assert!(!null_rep.passed);
        assert!(
            null_rep
                .errors
                .iter()
                .any(|e| e.contains("No Tailscale peer"))
        );

        let ipv6_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": ["fd7a:115c:a1e0::2"], "Online": true, "KeyExpiry": "0001-01-01T00:00:00Z" },
            "Peer": {
                "nk:1": {
                    "HostName": "nas-v6",
                    "TailscaleIPs": ["FD7A:115C:A1E0:0000:0000:0000:0000:0001"],
                    "Online": true,
                    "KeyExpiry": "0001-01-01T00:00:00Z"
                }
            }
        }"#;
        let v6_target = IpAddr::from_str("fd7a:115c:a1e0::1").unwrap();
        let v6_rep =
            evaluate_status_json(&cfg, v6_target, ipv6_json, Some(true), now, false).unwrap();
        assert!(v6_rep.passed, "unexpected IPv6 errors: {:?}", v6_rep.errors);
        assert_eq!(v6_rep.target_peer_hostname.as_deref(), Some("nas-v6"));

        let bad_expiry_json = SAMPLE_STATUS_OK.replace(
            r#""KeyExpiry": "0001-01-01T00:00:00Z""#,
            r#""KeyExpiry": "not-a-timestamp""#,
        );
        let bad_exp_rep =
            evaluate_status_json(&cfg, target, &bad_expiry_json, Some(true), now, false).unwrap();
        assert!(!bad_exp_rep.passed);
        assert_eq!(bad_exp_rep.errors.len(), 2);
        assert!(bad_exp_rep.errors[0].contains("unparseable"));

        // `ForceDaemon` parsing with Go `omitempty` semantics (#53)
        assert!(parse_debug_prefs_unattended(r#"{"ForceDaemon": true}"#).unwrap());
        assert!(!parse_debug_prefs_unattended(r#"{"ForceDaemon": false}"#).unwrap());
        assert!(!parse_debug_prefs_unattended(r#"{}"#).unwrap());

        // `Expired: true` on Self and target Peer must fail closed, and blank HostName must fall back to DNSName (#76).
        let self_expired = SAMPLE_STATUS_OK.replace(
            r#""HostName": "sql-server","#,
            r#""HostName": "sql-server", "Expired": true,"#,
        );
        let self_exp_rep =
            evaluate_status_json(&cfg, target, &self_expired, Some(true), now, false).unwrap();
        assert!(!self_exp_rep.passed);
        assert!(
            self_exp_rep
                .errors
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("expired"))
        );

        let peer_expired = SAMPLE_STATUS_OK.replace(
            r#""HostName": "backup-nas","#,
            r#""HostName": "backup-nas", "Expired": true,"#,
        );
        let peer_exp_rep =
            evaluate_status_json(&cfg, target, &peer_expired, Some(true), now, false).unwrap();
        assert!(!peer_exp_rep.passed);
        assert!(
            peer_exp_rep
                .errors
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("expired"))
        );

        let blank_host =
            SAMPLE_STATUS_OK.replace(r#""HostName": "backup-nas","#, r#""HostName": "   ","#);
        let blank_host_rep =
            evaluate_status_json(&cfg, target, &blank_host, Some(true), now, false).unwrap();
        assert!(blank_host_rep.passed);
        assert_eq!(
            blank_host_rep.target_peer_hostname.as_deref(),
            Some("backup-nas.tailnet.ts.net.")
        );
    }

    #[tokio::test]
    async fn offline_lan_profile_passes_without_tailscale_cli() {
        let cfg = TailscaleConfig {
            profile: NetworkProfile::OfflineLan,
            binary_path: None,
            ..Default::default()
        };
        let rep = run_preflight(&cfg, IpAddr::from_str("192.168.10.50").unwrap())
            .await
            .unwrap();
        assert!(rep.passed);
        assert_eq!(rep.profile, NetworkProfile::OfflineLan);
        assert_eq!(rep.target_link_mode, Some(TailscaleLinkMode::OfflineLan));
        assert_eq!(
            rep.target_link_mode.as_ref().unwrap().summary_label(),
            "Offline LAN"
        );
        assert!(!rep.target_link_mode.as_ref().unwrap().is_relayed());
        assert_eq!(rep.warnings.len(), 1);
    }

    #[test]
    fn evaluates_direct_derp_relay_and_idle_tailscale_link_modes() {
        let cfg = TailscaleConfig {
            profile: NetworkProfile::TailscaleStrict,
            binary_path: None,
            key_expiry_warning_days: 14,
            require_unattended_on_windows: false,
            require_direct_link: false,
        };
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = DateTime::parse_from_rfc3339("2026-12-20T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let direct_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": ["100.64.0.2"], "Online": true, "KeyExpiry": "0001-01-01T00:00:00Z" },
            "Peer": { "k1": { "HostName": "nas", "TailscaleIPs": ["100.64.0.10"], "Online": true, "Active": true, "CurAddr": "192.168.1.50:41641", "Relay": "fra", "KeyExpiry": "0001-01-01T00:00:00Z" } }
        }"#;
        let rep_direct =
            evaluate_status_json(&cfg, target, direct_json, Some(true), now, false).unwrap();
        assert!(rep_direct.passed);
        assert!(rep_direct.warnings.is_empty());
        assert_eq!(
            rep_direct.target_link_mode,
            Some(TailscaleLinkMode::Direct {
                endpoint: "192.168.1.50:41641".to_string()
            })
        );
        assert!(!rep_direct.target_link_mode.as_ref().unwrap().is_relayed());
        assert_eq!(
            rep_direct
                .target_link_mode
                .as_ref()
                .unwrap()
                .summary_label(),
            "Direct (192.168.1.50:41641)"
        );

        let derp_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": ["100.64.0.2"], "Online": true, "KeyExpiry": "0001-01-01T00:00:00Z" },
            "Peer": { "k1": { "HostName": "nas", "TailscaleIPs": ["100.64.0.10"], "Online": true, "Active": true, "CurAddr": "", "Relay": "fra", "KeyExpiry": "0001-01-01T00:00:00Z" } }
        }"#;
        let rep_derp =
            evaluate_status_json(&cfg, target, derp_json, Some(true), now, false).unwrap();
        assert!(rep_derp.passed);
        assert_eq!(
            rep_derp.target_link_mode,
            Some(TailscaleLinkMode::DerpRelay {
                region: "fra".to_string()
            })
        );
        assert!(rep_derp.target_link_mode.as_ref().unwrap().is_relayed());
        assert_eq!(
            rep_derp.target_link_mode.as_ref().unwrap().summary_label(),
            "DERP Relay (fra)"
        );
        assert!(
            rep_derp
                .warnings
                .iter()
                .any(|w| w.contains("DERP relay 'fra'"))
        );

        let idle_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": ["100.64.0.2"], "Online": true, "KeyExpiry": "0001-01-01T00:00:00Z" },
            "Peer": { "k1": { "HostName": "nas", "TailscaleIPs": ["100.64.0.10"], "Online": true, "Active": false, "CurAddr": "", "Relay": "fra", "KeyExpiry": "0001-01-01T00:00:00Z" } }
        }"#;
        let rep_idle =
            evaluate_status_json(&cfg, target, idle_json, Some(true), now, false).unwrap();
        assert!(rep_idle.passed);
        assert!(rep_idle.warnings.is_empty());
        assert_eq!(
            rep_idle.target_link_mode,
            Some(TailscaleLinkMode::Idle {
                relay: Some("fra".to_string())
            })
        );
        assert!(!rep_idle.target_link_mode.as_ref().unwrap().is_relayed());
        assert_eq!(
            rep_idle.target_link_mode.as_ref().unwrap().summary_label(),
            "Tailscale Idle (home DERP: fra)"
        );

        // With `require_direct_link = true`, DERP relay must fail closed while Direct passes.
        let strict_cfg = TailscaleConfig {
            require_direct_link: true,
            ..cfg
        };
        let strict_direct =
            evaluate_status_json(&strict_cfg, target, direct_json, Some(true), now, false).unwrap();
        assert!(strict_direct.passed);
        assert!(strict_direct.target_link_mode.as_ref().unwrap().is_direct());

        let strict_derp =
            evaluate_status_json(&strict_cfg, target, derp_json, Some(true), now, false).unwrap();
        assert!(!strict_derp.passed);
        assert!(
            strict_derp
                .errors
                .iter()
                .any(|e| e.contains("tailscale_require_direct"))
        );
    }

    #[test]
    fn parses_tailscale_ping_and_netcheck_and_upgrades_preflight_report() {
        let ping_direct = parse_ping_output(
            "pong from backup-nas (100.64.0.10) via DERP(fra) in 18ms\n\
             pong from backup-nas (100.64.0.10) via 203.0.113.25:41641 in 15.4ms\n",
            "",
        );
        assert_eq!(ping_direct.attempts, 2);
        assert_eq!(
            ping_direct.outcome,
            TailscalePingOutcome::Direct {
                endpoint: "203.0.113.25:41641".to_string(),
                latency_ms: Some(15),
            }
        );

        let ping_derp = parse_ping_output(
            "pong from backup-nas (100.64.0.10) via DERP(fra) in 17ms\n\
             direct connection not established\n",
            "",
        );
        assert_eq!(ping_derp.attempts, 1);
        assert_eq!(
            ping_derp.outcome,
            TailscalePingOutcome::DerpRelay {
                region: "fra".to_string(),
                latency_ms: Some(17),
            }
        );

        let ping_unreach = parse_ping_output("", "timed out waiting for pong\n");
        assert_eq!(ping_unreach.attempts, 0);
        assert!(matches!(
            ping_unreach.outcome,
            TailscalePingOutcome::Unreachable { .. }
        ));
        assert_eq!(parse_duration_ms("1.2s"), Some(1200));
        assert_eq!(parse_duration_ms("500us"), Some(1));
        assert_eq!(parse_duration_ms("bad"), None);

        let nc = parse_netcheck_output(
            "Report:\n\
             \t* UDP: true\n\
             \t* IPv4: yes, 157.90.94.248:51851\n\
             \t* IPv6: no, but OS has support\n\
             \t* MappingVariesByDestIP: false\n\
             \t* PortMapping:\n\
             \t* Nearest DERP: Frankfurt\n\
             \t* DERP latency:\n\
             \t\t- fra: 5.3ms   (Frankfurt)\n",
        );
        assert_eq!(nc.udp, Some(true));
        assert_eq!(nc.ipv4.as_deref(), Some("yes, 157.90.94.248:51851"));
        assert_eq!(nc.ipv6.as_deref(), Some("no, but OS has support"));
        assert_eq!(nc.mapping_varies_by_dest_ip, Some(false));
        assert_eq!(nc.port_mapping.as_deref(), Some(""));
        assert_eq!(nc.nearest_derp.as_deref(), Some("Frankfurt"));
        assert_eq!(nc.nearest_derp_latency_ms, Some(5));

        let nc_blocked = parse_netcheck_output("* UDP: false\n* MappingVariesByDestIP: true\n");
        assert_eq!(nc_blocked.udp, Some(false));
        assert_eq!(nc_blocked.mapping_varies_by_dest_ip, Some(true));

        // Active ping upgrading DERP -> Direct must clear both DERP warning and require_direct error!
        let cfg = TailscaleConfig {
            profile: NetworkProfile::TailscaleStrict,
            binary_path: None,
            key_expiry_warning_days: 14,
            require_unattended_on_windows: false,
            require_direct_link: true,
        };
        let target = IpAddr::from_str("100.64.0.10").unwrap();
        let now = Utc::now();
        let derp_json = r#"{
            "BackendState": "Running",
            "Self": { "HostName": "sql", "TailscaleIPs": ["100.64.0.2"], "Addrs": ["157.90.94.248:41641"], "Online": true, "KeyExpiry": "0001-01-01T00:00:00Z" },
            "Peer": { "k1": { "HostName": "nas", "TailscaleIPs": ["100.64.0.10"], "Online": true, "Active": true, "CurAddr": "", "Relay": "fra", "KeyExpiry": "0001-01-01T00:00:00Z" } }
        }"#;
        let mut rep =
            evaluate_status_json(&cfg, target, derp_json, Some(true), now, false).unwrap();
        assert_eq!(rep.self_addrs, vec!["157.90.94.248:41641".to_string()]);
        assert!(!rep.passed);

        // DERP ping keeps require_direct blocked and emits rich DE/EN diagnostics.
        apply_ping_upgrade_to_report(&mut rep, &ping_derp, true);
        assert!(!rep.passed);
        assert_eq!(
            rep.errors
                .iter()
                .filter(|e| e.contains("tailscale_require_direct"))
                .count(),
            1
        );
        let diag_de =
            build_tailscale_direct_diagnostics(&rep, Some(&ping_derp), Some(&nc), true, true, true);
        assert_eq!(diag_de.status, "derp_relay");
        assert!(diag_de.is_relayed);
        assert!(!diag_de.is_direct);
        assert_eq!(diag_de.fix_steps.len(), 4);
        assert!(
            diag_de.fix_steps[0]
                .command
                .as_deref()
                .unwrap_or("")
                .contains("tailscaled.exe")
        );
        assert!(diag_de.fix_steps[1].detail.contains("Hetzner Robot"));

        let diag_en_linux = build_tailscale_direct_diagnostics(
            &rep,
            Some(&ping_derp),
            Some(&nc_blocked),
            true,
            false,
            false,
        );
        assert_eq!(diag_en_linux.status, "derp_relay");
        assert!(diag_en_linux.detected_causes.len() >= 2);
        assert!(
            diag_en_linux.fix_steps[0]
                .command
                .as_deref()
                .unwrap_or("")
                .contains("ufw allow 41641/udp")
        );

        // Now hole-punching succeeds -> Direct! Warning and require_direct error clear cleanly.
        apply_ping_upgrade_to_report(&mut rep, &ping_direct, true);
        assert!(rep.passed);
        assert!(rep.warnings.is_empty());
        assert!(rep.errors.is_empty());
        assert!(rep.target_link_mode.as_ref().unwrap().is_direct());
        let diag_ok = build_tailscale_direct_diagnostics(
            &rep,
            Some(&ping_direct),
            Some(&nc),
            true,
            true,
            false,
        );
        assert_eq!(diag_ok.status, "direct");
        assert!(diag_ok.is_direct);
        assert_eq!(diag_ok.ping_latency_ms, Some(15));
        assert!(diag_ok.fix_steps.is_empty());

        // Idle + Unreachable with require_direct = true fails closed.
        let idle_json = derp_json.replace(r#""Active": true"#, r#""Active": false"#);
        let mut rep_idle =
            evaluate_status_json(&cfg, target, &idle_json, Some(true), now, false).unwrap();
        assert!(rep_idle.passed);
        let diag_idle =
            build_tailscale_direct_diagnostics(&rep_idle, None, None, false, false, false);
        assert_eq!(diag_idle.status, "idle");
        apply_ping_upgrade_to_report(&mut rep_idle, &ping_unreach, true);
        assert!(!rep_idle.passed);
        let diag_err = build_tailscale_direct_diagnostics(
            &rep_idle,
            Some(&ping_unreach),
            None,
            true,
            false,
            true,
        );
        assert_eq!(diag_err.status, "error");

        // OfflineLan diagnostics branch.
        let mut off = rep_idle;
        off.profile = NetworkProfile::OfflineLan;
        off.target_link_mode = Some(TailscaleLinkMode::OfflineLan);
        let diag_off = build_tailscale_direct_diagnostics(&off, None, None, false, true, true);
        assert_eq!(diag_off.status, "offline_lan");
        let diag_off_en = build_tailscale_direct_diagnostics(&off, None, None, false, true, false);
        assert_eq!(diag_off_en.status, "offline_lan");
    }
}
