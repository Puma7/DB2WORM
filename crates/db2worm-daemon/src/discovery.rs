use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

/// Database engine category detected on the local host.
///
/// Officially backed up & restored today: `MsSql` (2019+) and `PostgreSql` (14+).
/// Additional engines are modeled upfront so local discovery stays honest and extensible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedEngineKind {
    MsSql,
    PostgreSql,
    MySqlMariaDb,
    Oracle,
    MongoDb,
    Sqlite,
}

impl DetectedEngineKind {
    #[must_use]
    pub const fn support_level(self) -> SupportLevel {
        match self {
            Self::MsSql | Self::PostgreSql => SupportLevel::Official,
            Self::MySqlMariaDb | Self::Oracle | Self::MongoDb | Self::Sqlite => {
                SupportLevel::DetectedOnly
            }
        }
    }

    #[must_use]
    pub const fn daemon_engine_slug(self) -> Option<&'static str> {
        match self {
            Self::MsSql => Some("mssql"),
            Self::PostgreSql => Some("postgresql"),
            Self::MySqlMariaDb | Self::Oracle | Self::MongoDb | Self::Sqlite => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MsSql => "Microsoft SQL Server",
            Self::PostgreSql => "PostgreSQL",
            Self::MySqlMariaDb => "MySQL / MariaDB",
            Self::Oracle => "Oracle Database",
            Self::MongoDb => "MongoDB",
            Self::Sqlite => "SQLite",
        }
    }

    #[must_use]
    pub const fn default_port(self) -> Option<u16> {
        match self {
            Self::MsSql => Some(1433),
            Self::PostgreSql => Some(5432),
            Self::MySqlMariaDb => Some(3306),
            Self::Oracle => Some(1521),
            Self::MongoDb => Some(27017),
            Self::Sqlite => None,
        }
    }
}

/// Whether DB2WORM currently supports full backup/restore for this detected engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    Official,
    DetectedOnly,
}

/// A database server detected on the local host (`127.0.0.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedDbServer {
    pub id: String,
    pub engine: DetectedEngineKind,
    pub engine_slug: Option<String>,
    pub support_level: SupportLevel,
    pub display_name: String,
    pub host: String,
    pub port: Option<u16>,
    pub instance_name: Option<String>,
    pub service_name: Option<String>,
    pub version_hint: Option<String>,
    pub detection_source: String,
    pub running: bool,
    pub suggested_windows_auth: bool,
    /// `true` ONLY when backed by a privileged local OS service (`sc.exe` / `systemctl`).
    /// Port-only loopback hits (`service_verified = false`) are labeled unverified in the UI
    /// and never unlock 1-click credential setup, preventing unprivileged local port-spoofing.
    #[serde(default)]
    pub service_verified: bool,
}

/// Complete local database server discovery snapshot returned by `GET /api/databases/local-servers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDiscoveryReport {
    pub scanned_at_utc: DateTime<Utc>,
    pub host_os: String,
    pub servers: Vec<DetectedDbServer>,
}

/// Parsed instance entry from a local MS SQL Server Browser UDP `1434` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlBrowserInstance {
    pub server_name: String,
    pub instance_name: String,
    pub version: Option<String>,
    pub tcp_port: Option<u16>,
}

const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(150);
const UDP_BROWSER_TIMEOUT: Duration = Duration::from_millis(200);
const SERVICE_CMD_TIMEOUT: Duration = Duration::from_millis(1500);

/// Maps a numeric SQL Server version prefix (e.g., `"16.0.1000.6"`) to its marketing name.
#[must_use]
pub fn mssql_major_version_label(version: &str) -> Option<&'static str> {
    let major = version.trim().split('.').next()?;
    match major {
        "17" => Some("SQL Server 2025"),
        "16" => Some("SQL Server 2022"),
        "15" => Some("SQL Server 2019"),
        "14" => Some("SQL Server 2017"),
        "13" => Some("SQL Server 2016"),
        _ => None,
    }
}

/// Parses an MS SQL Server Browser `SVR_RESP` (`0x05`) UDP response payload.
///
/// Format: byte `0x05`, little-endian u16 payload length, followed by `;`-delimited key/value pairs
/// with `;;` terminating each instance record.
#[must_use]
pub fn parse_sql_browser_response(bytes: &[u8]) -> Vec<SqlBrowserInstance> {
    if bytes.len() < 4 || bytes[0] != 0x05 {
        return Vec::new();
    }
    let declared_len = u16::from_le_bytes([bytes[1], bytes[2]]) as usize;
    let payload_end = (3 + declared_len).min(bytes.len());
    let text = String::from_utf8_lossy(&bytes[3..payload_end]);

    let mut out = Vec::new();
    for record in text.split(";;") {
        let trimmed = record.trim().trim_matches(';');
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split(';').collect();
        let mut server_name = String::new();
        let mut instance_name = String::new();
        let mut version = None;
        let mut tcp_port = None;
        for [raw_key, raw_val] in tokens.as_chunks::<2>().0 {
            let key = raw_key.trim();
            let val = raw_val.trim();
            if val.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("ServerName") {
                server_name = val.to_string();
            } else if key.eq_ignore_ascii_case("InstanceName") {
                instance_name = val.to_string();
            } else if key.eq_ignore_ascii_case("Version") {
                version = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("tcp")
                && let Ok(p) = val.parse::<u16>()
                && p > 0
            {
                tcp_port = Some(p);
            }
        }
        if !instance_name.is_empty() {
            out.push(SqlBrowserInstance {
                server_name,
                instance_name,
                version,
                tcp_port,
            });
        }
    }
    out
}

/// Returns `true` if `sc.exe` output reports the privileged Windows `SQLBrowser` service as active.
#[must_use]
pub fn has_active_sql_browser_service(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("SERVICE_NAME:")
            .or_else(|| trimmed.strip_prefix("DIENSTNAME:"))
            .is_some_and(|svc| svc.trim().eq_ignore_ascii_case("SQLBrowser"))
    })
}

/// Extracts the continuation resume index from an `sc.exe queryex` `MORE_DATA` (exit 234) notice
/// across English and localized Windows outputs (e.g. `... resume index 17`, `... Index 17`, `Resume Index = 42`).
#[must_use]
pub fn parse_sc_resume_index(stdout: &str) -> Option<u32> {
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("failed") && !lower.contains("index") {
            continue;
        }
        let is_more_data = lower.contains("enumservicesstatus")
            || lower.contains("more_data")
            || lower.contains("resume index")
            || lower.contains("weitere daten");
        if is_more_data {
            // Match only an explicit `(resume )index ... <N>` or `<key> =/: <N>` tail, never `FAILED 234` (#38).
            let candidate = if let Some(pos) = lower.find("index") {
                trimmed[pos + "index".len()..]
                    .split([' ', '=', ':'])
                    .find(|t| !t.is_empty())
            } else if let Some((_, after)) = trimmed.rsplit_once(['=', ':']) {
                after.split_whitespace().next()
            } else {
                None
            };
            if let Some(tok) = candidate
                && let Ok(idx) = tok.parse::<u32>()
                && idx > 0
            {
                return Some(idx);
            }
        }
    }
    None
}

/// Parses `sc.exe queryex type= service` output for active local database services
/// together with their OS process IDs (`PID`).
///
/// Never guesses a default port or sets `service_verified = true` on its own — socket ownership
/// must be verified by matching each service PID against active listening sockets (`bind_verified_service_endpoints`).
#[must_use]
pub fn parse_windows_sc_queryex(stdout: &str) -> Vec<(DetectedDbServer, Option<u32>)> {
    let mut out: Vec<(DetectedDbServer, Option<u32>)> = Vec::new();
    let mut current_idx: Option<usize> = None;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(raw_name) = trimmed
            .strip_prefix("SERVICE_NAME:")
            .or_else(|| trimmed.strip_prefix("DIENSTNAME:"))
        {
            let svc = raw_name.trim();
            if let Some(item) = (!svc.is_empty())
                .then(|| classify_windows_service_name(svc))
                .flatten()
            {
                out.push((item, None));
                current_idx = Some(out.len() - 1);
            } else {
                current_idx = None;
            }
            continue;
        }
        if let Some(idx) = current_idx
            && let Some((key, val)) = trimmed.split_once(':')
            && key.trim().eq_ignore_ascii_case("PID")
            && let Ok(pid) = val.trim().parse::<u32>()
            && pid > 0
        {
            out[idx].1 = Some(pid);
        }
    }
    out
}

/// Parses `sc.exe query` / `sc.exe queryex` output for active local database services.
#[must_use]
pub fn parse_windows_sc_services(stdout: &str) -> Vec<DetectedDbServer> {
    parse_windows_sc_queryex(stdout)
        .into_iter()
        .map(|(srv, _)| srv)
        .collect()
}

fn classify_windows_service_name(svc: &str) -> Option<DetectedDbServer> {
    let upper = svc.to_ascii_uppercase();
    if upper == "MSSQLSERVER" {
        return Some(make_detected(
            DetectedEngineKind::MsSql,
            None,
            None,
            Some(svc.to_string()),
            None,
            "windows_service",
            true,
        ));
    }
    if upper.starts_with("MSSQL$")
        && let Some(inst) = svc.get(6..).map(str::trim).filter(|s| !s.is_empty())
    {
        return Some(make_detected(
            DetectedEngineKind::MsSql,
            None,
            Some(inst.to_string()),
            Some(svc.to_string()),
            None,
            "windows_service",
            true,
        ));
    }
    if upper.starts_with("POSTGRESQL") {
        let version_hint = svc
            .rsplit('-')
            .next()
            .filter(|v| v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty())
            .map(|v| format!("PostgreSQL {v}"));
        return Some(make_detected(
            DetectedEngineKind::PostgreSql,
            None,
            None,
            Some(svc.to_string()),
            version_hint,
            "windows_service",
            false,
        ));
    }
    if upper.starts_with("MYSQL") || upper.starts_with("MARIADB") {
        let hint = if upper.starts_with("MARIADB") {
            Some("MariaDB".to_string())
        } else {
            Some("MySQL".to_string())
        };
        return Some(make_detected(
            DetectedEngineKind::MySqlMariaDb,
            None,
            None,
            Some(svc.to_string()),
            hint,
            "windows_service",
            false,
        ));
    }
    if upper.starts_with("ORACLESERVICE") {
        let sid = svc.get(13..).filter(|s| !s.is_empty()).map(str::to_string);
        return Some(make_detected(
            DetectedEngineKind::Oracle,
            None,
            sid,
            Some(svc.to_string()),
            Some("Oracle Service".to_string()),
            "windows_service",
            false,
        ));
    }
    if upper == "MONGODB" || upper.starts_with("MONGOD") {
        return Some(make_detected(
            DetectedEngineKind::MongoDb,
            None,
            None,
            Some(svc.to_string()),
            Some("MongoDB".to_string()),
            "windows_service",
            false,
        ));
    }
    None
}

/// Parses `systemctl list-units --type=service --state=running --no-pager --no-legend` output.
///
/// Never guesses a default port or sets `service_verified = true` on its own — socket ownership
/// must be verified by matching each unit's `MainPID` against listening sockets (`bind_verified_service_endpoints`).
#[must_use]
pub fn parse_systemd_services(stdout: &str) -> Vec<DetectedDbServer> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let cleaned = line.trim_start_matches(['●', '×', '*', ' ', '\t']);
        let unit = cleaned.split_whitespace().next().unwrap_or("").trim();
        let Some(base) = unit.strip_suffix(".service") else {
            continue;
        };
        if let Some(item) = classify_systemd_unit(base) {
            out.push(item);
        }
    }
    out
}

fn classify_systemd_unit(base: &str) -> Option<DetectedDbServer> {
    let lower = base.to_ascii_lowercase();
    if lower == "mssql-server" {
        return Some(make_detected(
            DetectedEngineKind::MsSql,
            None,
            None,
            Some(format!("{base}.service")),
            Some("SQL Server on Linux".to_string()),
            "systemd_service",
            false,
        ));
    }
    if lower == "postgresql"
        || lower.starts_with("postgresql@")
        || lower
            .strip_prefix("postgresql-")
            .is_some_and(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_digit()))
    {
        let hint = lower
            .strip_prefix("postgresql@")
            .and_then(|rest| rest.split('-').next())
            .or_else(|| {
                lower.strip_prefix("postgresql-").map(|rest| {
                    let end = rest
                        .find(|c: char| !c.is_ascii_digit())
                        .unwrap_or(rest.len());
                    &rest[..end]
                })
            })
            .filter(|v| !v.is_empty())
            .map(|v| format!("PostgreSQL {v}"));
        return Some(make_detected(
            DetectedEngineKind::PostgreSql,
            None,
            None,
            Some(format!("{base}.service")),
            hint,
            "systemd_service",
            false,
        ));
    }
    if lower == "mysql" || lower == "mysqld" || lower == "mariadb" {
        let hint = if lower == "mariadb" {
            Some("MariaDB".to_string())
        } else {
            Some("MySQL".to_string())
        };
        return Some(make_detected(
            DetectedEngineKind::MySqlMariaDb,
            None,
            None,
            Some(format!("{base}.service")),
            hint,
            "systemd_service",
            false,
        ));
    }
    if lower == "mongod" || lower == "mongodb" {
        return Some(make_detected(
            DetectedEngineKind::MongoDb,
            None,
            None,
            Some(format!("{base}.service")),
            Some("MongoDB".to_string()),
            "systemd_service",
            false,
        ));
    }
    if lower.starts_with("oracle") {
        return Some(make_detected(
            DetectedEngineKind::Oracle,
            None,
            None,
            Some(format!("{base}.service")),
            Some("Oracle".to_string()),
            "systemd_service",
            false,
        ));
    }
    None
}

fn parse_loopback_or_wildcard_port(addr: &str) -> Option<u16> {
    let (host, port_str) = addr.rsplit_once(':')?;
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let clean_host = unbracketed.split('%').next().unwrap_or(unbracketed);
    let host_ok = matches!(clean_host, "127.0.0.1" | "0.0.0.0" | "*" | "::" | "::1")
        || clean_host.eq_ignore_ascii_case("::ffff:127.0.0.1");
    if !host_ok {
        return None;
    }
    port_str.parse::<u16>().ok().filter(|&p| p > 0)
}

/// Parses `netstat -ano -p TCP` output (locale-independent: matches listening foreign `0.0.0.0:0`/`[::]:0`)
/// into a map of `pid -> sorted deduplicated listening ports` reachable via loopback.
#[must_use]
pub fn parse_netstat_listening_pids(stdout: &str) -> BTreeMap<u32, Vec<u16>> {
    let mut map: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 5 || !cols[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        // Listening TCP sockets on every Windows locale have foreign address 0.0.0.0:0 or [::]:0.
        if !matches!(cols[2], "0.0.0.0:0" | "[::]:0" | "*:*") {
            continue;
        }
        let Some(port) = parse_loopback_or_wildcard_port(cols[1]) else {
            continue;
        };
        let Ok(pid) = cols[cols.len() - 1].parse::<u32>() else {
            continue;
        };
        if pid > 0 {
            let entry = map.entry(pid).or_default();
            if !entry.contains(&port) {
                entry.push(port);
            }
        }
    }
    for ports in map.values_mut() {
        ports.sort_unstable();
    }
    map
}

/// Parsed systemd unit metadata from `systemctl show --property=Id,MainPID,ControlGroup`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SystemdUnitInfo {
    pub main_pid: Option<u32>,
    pub control_group: Option<String>,
}

/// Parses `systemctl show --property=Id,MainPID,ControlGroup <units...>` output into
/// `unit_name -> SystemdUnitInfo`, independent of property order within each record (#75).
#[must_use]
pub fn parse_systemctl_show_units(stdout: &str) -> BTreeMap<String, SystemdUnitInfo> {
    let mut map = BTreeMap::new();
    let mut cur_id: Option<String> = None;
    let mut cur_info = SystemdUnitInfo::default();
    let flush = |id: &mut Option<String>,
                 info: &mut SystemdUnitInfo,
                 out: &mut BTreeMap<String, SystemdUnitInfo>| {
        if let Some(u) = id.take() {
            let taken = std::mem::take(info);
            if taken.main_pid.is_some() || taken.control_group.is_some() {
                out.insert(u, taken);
            }
        } else {
            *info = SystemdUnitInfo::default();
        }
    };
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(&mut cur_id, &mut cur_info, &mut map);
            continue;
        }
        if let Some(id) = trimmed.strip_prefix("Id=") {
            let id = id.trim();
            cur_id = (!id.is_empty()).then(|| id.to_string());
        } else if let Some(pid_str) = trimmed.strip_prefix("MainPID=") {
            if let Ok(pid) = pid_str.trim().parse::<u32>()
                && pid > 0
            {
                cur_info.main_pid = Some(pid);
            }
        } else if let Some(cg) = trimmed.strip_prefix("ControlGroup=") {
            let cg = cg.trim();
            if cg.starts_with('/') && !cg.contains("..") {
                cur_info.control_group = Some(cg.to_string());
            }
        }
    }
    flush(&mut cur_id, &mut cur_info, &mut map);
    map
}

/// Parses newline-separated positive PIDs from a Linux `cgroup.procs` file (#75).
#[must_use]
pub fn parse_cgroup_procs(contents: &str) -> Vec<u32> {
    let mut pids = Vec::new();
    for line in contents.lines() {
        if let Ok(pid) = line.trim().parse::<u32>()
            && pid > 0
            && !pids.contains(&pid)
        {
            pids.push(pid);
        }
    }
    pids
}

/// Parses `systemctl show --property=Id,MainPID <units...>` output into `unit_name -> MainPID`,
/// independent of the order in which systemd emits `Id` and `MainPID` within each record.
#[must_use]
pub fn parse_systemctl_show_pids(stdout: &str) -> BTreeMap<String, u32> {
    parse_systemctl_show_units(stdout)
        .into_iter()
        .filter_map(|(u, info)| info.main_pid.map(|pid| (u, pid)))
        .collect()
}

/// Parses `ss -H -ltnp` output into a map of `pid -> sorted deduplicated listening ports`.
/// When `ss` runs without privileges to inspect peer PIDs, no `pid=` tokens are emitted and
/// the returned map is empty (preventing unverified endpoints from being marked trusted).
#[must_use]
pub fn parse_ss_listening_pids(stdout: &str) -> BTreeMap<u32, Vec<u16>> {
    let mut map: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || !cols[0].eq_ignore_ascii_case("LISTEN") {
            continue;
        }
        let Some(port) = parse_loopback_or_wildcard_port(cols[3]) else {
            continue;
        };
        let Some(users_idx) = line.find("users:(") else {
            continue;
        };
        let bytes = &line.as_bytes()[users_idx + 7..];
        let mut i = 0usize;
        let mut in_quotes = false;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_quotes = false;
                }
                i += 1;
                continue;
            }
            if b == b'"' {
                in_quotes = true;
                i += 1;
                continue;
            }
            // Match `pid=<digits>` strictly outside quoted process names (`comm`) and preceded by
            // a field delimiter so a rogue executable named `pid=1842` can never spoof a PID (#16).
            if bytes[i..].starts_with(b"pid=") {
                let prev_ok = i == 0 || matches!(bytes[i - 1], b',' | b'(' | b' ' | b'\t');
                if prev_ok {
                    let mut j = i + 4;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    let next_ok =
                        j > i + 4 && (j == bytes.len() || matches!(bytes[j], b',' | b')' | b' '));
                    if next_ok
                        && let Ok(digits) = std::str::from_utf8(&bytes[i + 4..j])
                        && let Ok(pid) = digits.parse::<u32>()
                        && pid > 0
                    {
                        let entry = map.entry(pid).or_default();
                        if !entry.contains(&port) {
                            entry.push(port);
                        }
                    }
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
    }
    for ports in map.values_mut() {
        ports.sort_unstable();
    }
    map
}

/// Binds each detected OS service to its actual PID-owned listening port(s) that also passed
/// wire-protocol verification.
///
/// Only services whose exact OS PID owns a protocol-verified loopback/wildcard listening port
/// receive `service_verified = true` (source suffixed with `+pid_verified`). Services whose
/// socket ownership cannot be proven keep `port = None` and `service_verified = false`.
#[must_use]
pub fn bind_verified_service_endpoints(
    services: Vec<(DetectedDbServer, Option<u32>)>,
    pid_ports: &BTreeMap<u32, Vec<u16>>,
    protocol_verified_ports: &[(DetectedEngineKind, u16)],
    browser_preferred_ports: &BTreeMap<String, u16>,
) -> Vec<DetectedDbServer> {
    let multi = services
        .into_iter()
        .map(|(srv, pid_opt)| (srv, pid_opt.into_iter().collect()))
        .collect();
    bind_verified_service_endpoints_multi_pid(
        multi,
        pid_ports,
        protocol_verified_ports,
        browser_preferred_ports,
    )
}

/// Binds discovered OS services to listening ports owned by any PID in the service's process tree
/// or systemd cgroup (handling forked workers such as `mssql-server` on Linux, #75).
#[must_use]
pub fn bind_verified_service_endpoints_multi_pid(
    services: Vec<(DetectedDbServer, Vec<u32>)>,
    pid_ports: &BTreeMap<u32, Vec<u16>>,
    protocol_verified_ports: &[(DetectedEngineKind, u16)],
    browser_preferred_ports: &BTreeMap<String, u16>,
) -> Vec<DetectedDbServer> {
    let mut out = Vec::with_capacity(services.len());
    for (srv, pids) in services {
        let mut owned: Vec<u16> = pids
            .iter()
            .filter_map(|pid| pid_ports.get(pid))
            .flat_map(|ports| ports.iter().copied())
            .collect();
        owned.sort_unstable();
        owned.dedup();

        if srv.support_level == SupportLevel::Official {
            let verified_owned: Vec<u16> = owned
                .iter()
                .copied()
                .filter(|&p| protocol_verified_ports.contains(&(srv.engine, p)))
                .collect();

            // Prefer the SQL Browser advertised port ONLY if the service's own PID actually owns it;
            // otherwise skip MS SQL's default DAC port (1434) when another verified listener exists
            // (e.g. custom port 1444 > 1434) and fall back to the lowest verified owned port.
            let inst_key = srv
                .instance_name
                .as_deref()
                .unwrap_or("mssqlserver")
                .to_ascii_lowercase();
            let chosen_port = browser_preferred_ports
                .get(&inst_key)
                .copied()
                .filter(|p| verified_owned.contains(p))
                .or_else(|| {
                    (srv.engine == DetectedEngineKind::MsSql)
                        .then(|| {
                            verified_owned
                                .iter()
                                .copied()
                                .find(|&p| p != MSSQL_DAC_TCP_PORT)
                        })
                        .flatten()
                })
                .or_else(|| verified_owned.first().copied());

            if let Some(port) = chosen_port {
                let verified_src = format!("{}+pid_verified", srv.detection_source);
                out.push(make_detected(
                    srv.engine,
                    Some(port),
                    srv.instance_name,
                    srv.service_name,
                    srv.version_hint,
                    &verified_src,
                    srv.suggested_windows_auth,
                ));
            } else {
                // Socket ownership could not be proven: keep port=None and service_verified=false!
                out.push(srv);
            }
        } else {
            // Informational-only engines never enable 1-click credentials; attach PID-owned port if known.
            let port = owned.first().copied();
            out.push(make_detected(
                srv.engine,
                port,
                srv.instance_name,
                srv.service_name,
                srv.version_hint,
                &srv.detection_source,
                false,
            ));
        }
    }
    out
}

/// Converts a SQL Browser discovery record into a `DetectedDbServer`.
#[must_use]
pub fn from_sql_browser_instance(
    inst: &SqlBrowserInstance,
    windows_host: bool,
) -> DetectedDbServer {
    let is_default = inst.instance_name.eq_ignore_ascii_case("MSSQLSERVER");
    let instance_opt = (!is_default).then(|| inst.instance_name.clone());
    let version_hint = inst.version.as_deref().map(|v| {
        if let Some(label) = mssql_major_version_label(v) {
            format!("{label} ({v})")
        } else {
            format!("v{v}")
        }
    });
    make_detected(
        DetectedEngineKind::MsSql,
        inst.tcp_port.or_else(|| is_default.then_some(1433)),
        instance_opt,
        Some(if is_default {
            "MSSQLSERVER".to_string()
        } else {
            format!("MSSQL${}", inst.instance_name)
        }),
        version_hint,
        "sql_browser",
        windows_host,
    )
}

#[must_use]
pub fn make_detected(
    engine: DetectedEngineKind,
    port: Option<u16>,
    instance_name: Option<String>,
    service_name: Option<String>,
    version_hint: Option<String>,
    detection_source: &str,
    suggested_windows_auth: bool,
) -> DetectedDbServer {
    let support_level = engine.support_level();
    let endpoint = match (&instance_name, port) {
        (Some(inst), Some(p)) => format!(r"127.0.0.1\{inst} (:{p})"),
        (Some(inst), None) => format!(r"127.0.0.1\{inst}"),
        (None, Some(p)) => format!("127.0.0.1:{p}"),
        (None, None) => "127.0.0.1".to_string(),
    };
    let display_name = format!("{} · {endpoint}", engine.label());
    let slug_inst = instance_name
        .as_deref()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let id = format!(
        "{}-{}-{}",
        engine.daemon_engine_slug().unwrap_or(match engine {
            DetectedEngineKind::MySqlMariaDb => "mysql",
            DetectedEngineKind::Oracle => "oracle",
            DetectedEngineKind::MongoDb => "mongodb",
            DetectedEngineKind::Sqlite => "sqlite",
            _ => "db",
        }),
        if slug_inst.is_empty() {
            "default"
        } else {
            &slug_inst
        },
        port.unwrap_or(0)
    );
    let service_verified = is_os_verified_source(detection_source);
    DetectedDbServer {
        id,
        engine,
        engine_slug: engine.daemon_engine_slug().map(str::to_string),
        support_level,
        display_name,
        host: "127.0.0.1".to_string(),
        port,
        instance_name,
        service_name,
        version_hint,
        detection_source: detection_source.to_string(),
        running: true,
        suggested_windows_auth,
        service_verified,
    }
}

fn is_os_verified_source(detection_source: &str) -> bool {
    let mut has_os_svc = false;
    let mut has_pid_verified = false;
    for part in detection_source.split('+') {
        if matches!(part, "windows_service" | "systemd_service") {
            has_os_svc = true;
        } else if part == "pid_verified" {
            has_pid_verified = true;
        }
    }
    has_os_svc && has_pid_verified
}

/// Deduplicates and merges overlapping local discovery hits on the exact same verified endpoint.
#[must_use]
pub fn merge_detected_servers(candidates: Vec<DetectedDbServer>) -> Vec<DetectedDbServer> {
    let mut merged: BTreeMap<(DetectedEngineKind, String), DetectedDbServer> = BTreeMap::new();

    for cand in candidates {
        // Key by exact `(engine, port)` (or `(engine, svc)` when port is unknown) so:
        // - An unverified OS service with `port = None` NEVER merges with a `tcp_probe` on port 5432/1433.
        // - Two clusters on different ports (e.g. 5432 vs 5433) remain strictly distinct.
        // - PID-verified SQL Server + SQL Browser + tcp_probe on the SAME port merge cleanly.
        let key_tag = match cand.port {
            Some(p) => format!("port:{p}"),
            None => format!(
                "svc:{}",
                cand.service_name
                    .as_deref()
                    .or(cand.instance_name.as_deref())
                    .unwrap_or("unknown")
                    .to_ascii_lowercase()
            ),
        };
        let key = (cand.engine, key_tag);
        merged
            .entry(key)
            .and_modify(|existing| {
                // Only upgrade `instance_name` / `service_name` / `version_hint` on an exact same-port match.
                if existing.instance_name.is_none() && cand.instance_name.is_some() {
                    existing.instance_name = cand.instance_name.clone();
                }
                if existing.service_name.is_none() && cand.service_name.is_some() {
                    existing.service_name = cand.service_name.clone();
                }
                if let Some(ref vh) = cand.version_hint
                    && existing
                        .version_hint
                        .as_ref()
                        .is_none_or(|cur| vh.len() > cur.len())
                {
                    existing.version_hint = Some(vh.clone());
                }
                for src in cand.detection_source.split('+') {
                    if !src.is_empty() && !existing.detection_source.split('+').any(|s| s == src) {
                        existing.detection_source.push('+');
                        existing.detection_source.push_str(src);
                    }
                }
                existing.suggested_windows_auth |= cand.suggested_windows_auth;
                existing.service_verified |= cand.service_verified;
                if existing.host == "127.0.0.1" && cand.host != "127.0.0.1" {
                    existing.host = cand.host.clone();
                }
                let host = existing.host.clone();
                let refreshed = make_detected(
                    existing.engine,
                    existing.port,
                    existing.instance_name.clone(),
                    existing.service_name.clone(),
                    existing.version_hint.clone(),
                    &existing.detection_source,
                    existing.suggested_windows_auth,
                );
                existing.id = refreshed.id;
                existing.display_name = refreshed.display_name;
                existing.service_verified = refreshed.service_verified;
                existing.host = host;
            })
            .or_insert(cand);
    }

    let mut list: Vec<DetectedDbServer> = merged.into_values().collect();
    list.sort_by(|a, b| {
        a.support_level
            .cmp(&b.support_level)
            .then_with(|| b.service_verified.cmp(&a.service_verified))
            .then_with(|| a.engine.cmp(&b.engine))
            .then_with(|| a.display_name.cmp(&b.display_name))
    });
    list
}

/// Minimal MS-TDS 7.x `PRELOGIN` probe packet (VERSION + ENCRYPTION=NOT_SUP + TERMINATOR).
const TDS_PRELOGIN_PACKET: [u8; 26] = [
    0x12, 0x01, 0x00, 0x1a, 0x00, 0x00, 0x01,
    0x00, // TDS Header: Prelogin (0x12), EOM, len 26
    0x00, 0x00, 0x0b, 0x00, 0x06, // VERSION @ payload offset 11, len 6
    0x01, 0x00, 0x11, 0x00, 0x01, // ENCRYPTION @ payload offset 17, len 1
    0xff, // TERMINATOR
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // VERSION bytes
    0x02, // ENCRYPT_NOT_SUP
];

/// PostgreSQL wire-protocol v3 `SSLRequest` packet (`len=8`, `code=80877103`).
const PG_SSL_REQUEST_PACKET: [u8; 8] = [0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f];

async fn connect_loopback_tcp(port: u16) -> Option<(TcpStream, &'static str)> {
    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    if let Ok(Ok(stream)) = timeout(TCP_PROBE_TIMEOUT, TcpStream::connect(v4)).await {
        return Some((stream, "127.0.0.1"));
    }
    let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
    timeout(TCP_PROBE_TIMEOUT, TcpStream::connect(v6))
        .await
        .ok()
        .and_then(Result::ok)
        .map(|s| (s, "::1"))
}

/// Checks if a local loopback TCP port (`127.0.0.1:<port>` or `[::1]:<port>`) accepts a connection within 150ms.
pub async fn probe_local_tcp_port(port: u16) -> bool {
    connect_loopback_tcp(port).await.is_some()
}

/// Verifies a loopback TCP port speaks the expected database wire protocol and returns the
/// loopback host (`"127.0.0.1"` or `"::1"`) that answered (#75).
pub async fn probe_local_db_protocol_addr(
    engine: DetectedEngineKind,
    port: u16,
) -> Option<&'static str> {
    let (mut stream, host) = connect_loopback_tcp(port).await?;
    let ok = match engine {
        DetectedEngineKind::PostgreSql => {
            let fut = async {
                stream.write_all(&PG_SSL_REQUEST_PACKET).await?;
                let mut byte = [0u8; 1];
                stream.read_exact(&mut byte).await?;
                Ok::<bool, std::io::Error>(matches!(byte[0], b'S' | b'N'))
            };
            timeout(TCP_PROBE_TIMEOUT, fut)
                .await
                .is_ok_and(|res| res.unwrap_or(false))
        }
        DetectedEngineKind::MsSql => {
            let fut = async {
                stream.write_all(&TDS_PRELOGIN_PACKET).await?;
                let mut hdr = [0u8; 8];
                stream.read_exact(&mut hdr).await?;
                let pkt_len = u16::from_be_bytes([hdr[2], hdr[3]]);
                Ok::<bool, std::io::Error>(hdr[0] == 0x04 && pkt_len >= 8)
            };
            timeout(TCP_PROBE_TIMEOUT, fut)
                .await
                .is_ok_and(|res| res.unwrap_or(false))
        }
        DetectedEngineKind::MySqlMariaDb
        | DetectedEngineKind::Oracle
        | DetectedEngineKind::MongoDb
        | DetectedEngineKind::Sqlite => true,
    };
    ok.then_some(host)
}

/// Verifies a loopback TCP port speaks the expected database wire protocol before reporting it.
/// Tries `127.0.0.1:<port>` first and falls back to `[::1]:<port>` for IPv6-only listeners (#75).
pub async fn probe_local_db_protocol(engine: DetectedEngineKind, port: u16) -> bool {
    probe_local_db_protocol_addr(engine, port).await.is_some()
}

/// Sends a single-byte `CLNT_UCAST_EX` (`0x02`) UDP probe to a local SQL Server Browser socket.
pub async fn probe_sql_browser_addr(target: SocketAddr) -> Vec<SqlBrowserInstance> {
    if !target.ip().is_loopback() {
        return Vec::new();
    }
    let Ok(sock) = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await
    else {
        return Vec::new();
    };
    if sock.send_to(&[0x02], target).await.is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 4096];
    match timeout(UDP_BROWSER_TIMEOUT, sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => parse_sql_browser_response(&buf[..n]),
        _ => Vec::new(),
    }
}

type OsDiscoverySnapshot = (
    Vec<(DetectedDbServer, Vec<u32>)>,
    BTreeMap<u32, Vec<u16>>,
    bool,
);

async fn query_local_os_services() -> OsDiscoverySnapshot {
    #[cfg(windows)]
    {
        let sc_fut = async {
            // `sc.exe queryex type= service` lists active services by default (`state= active` is invalid
            // in Windows sc.exe and returns exit 87!). Use the max 256 KiB Win32 EnumServicesStatusEx buffer
            // and continue via `ri=` if Windows still returns ERROR_MORE_DATA (234).
            const ERROR_MORE_DATA: i32 = 234;
            let mut full_text = String::new();
            let mut resume_index: u32 = 0;
            for _ in 0..16 {
                let mut cmd = tokio::process::Command::new("sc.exe");
                cmd.args(["queryex", "type=", "service", "bufsize=", "262144"]);
                if resume_index > 0 {
                    cmd.args(["ri=", &resume_index.to_string()]);
                }
                cmd.stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .kill_on_drop(true);
                let Ok(Ok(out)) = timeout(SERVICE_CMD_TIMEOUT, cmd.output()).await else {
                    break;
                };
                let code = out.status.code();
                if !out.status.success() && code != Some(ERROR_MORE_DATA) {
                    break;
                }
                let chunk = String::from_utf8_lossy(&out.stdout);
                full_text.push_str(&chunk);
                full_text.push('\n');
                if out.status.success() {
                    break;
                }
                match parse_sc_resume_index(&chunk) {
                    Some(next) if next > resume_index => resume_index = next,
                    _ => break,
                }
            }
            if !full_text.is_empty() {
                return (
                    parse_windows_sc_queryex(&full_text),
                    has_active_sql_browser_service(&full_text),
                );
            }
            (Vec::new(), false)
        };
        let netstat_fut = async {
            let mut cmd = tokio::process::Command::new("netstat.exe");
            // Omit `-p TCP` so dual-stack/IPv6 `[::]` listeners are included (`parse_netstat_listening_pids`
            // already filters strictly to `TCP` rows, #38).
            cmd.args(["-ano"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            if let Ok(Ok(out)) = timeout(SERVICE_CMD_TIMEOUT, cmd.output()).await
                && out.status.success()
            {
                return parse_netstat_listening_pids(&String::from_utf8_lossy(&out.stdout));
            }
            BTreeMap::new()
        };
        let ((services, sql_browser), pid_ports) = tokio::join!(sc_fut, netstat_fut);
        let services_multi = services
            .into_iter()
            .map(|(srv, pid_opt)| (srv, pid_opt.into_iter().collect()))
            .collect();
        (services_multi, pid_ports, sql_browser)
    }
    #[cfg(not(windows))]
    {
        let units_fut = async {
            let mut cmd = tokio::process::Command::new("systemctl");
            cmd.args([
                "list-units",
                "--type=service",
                "--state=running",
                "--no-pager",
                "--no-legend",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
            if let Ok(Ok(out)) = timeout(SERVICE_CMD_TIMEOUT, cmd.output()).await
                && out.status.success()
            {
                return parse_systemd_services(&String::from_utf8_lossy(&out.stdout));
            }
            Vec::new()
        };
        let ss_fut = async {
            let mut cmd = tokio::process::Command::new("ss");
            cmd.args(["-H", "-ltnp"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            if let Ok(Ok(out)) = timeout(SERVICE_CMD_TIMEOUT, cmd.output()).await
                && out.status.success()
            {
                return parse_ss_listening_pids(&String::from_utf8_lossy(&out.stdout));
            }
            BTreeMap::new()
        };
        let (services, pid_ports) = tokio::join!(units_fut, ss_fut);
        if services.is_empty() {
            return (Vec::new(), pid_ports, false);
        }
        let unit_names: Vec<String> = services
            .iter()
            .filter_map(|s| s.service_name.clone())
            .collect();
        let mut unit_infos = BTreeMap::new();
        if !unit_names.is_empty() {
            let mut cmd = tokio::process::Command::new("systemctl");
            cmd.arg("show").arg("--property=Id,MainPID,ControlGroup");
            for u in &unit_names {
                cmd.arg(u);
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            if let Ok(Ok(out)) = timeout(SERVICE_CMD_TIMEOUT, cmd.output()).await
                && out.status.success()
            {
                unit_infos = parse_systemctl_show_units(&String::from_utf8_lossy(&out.stdout));
            }
        }
        let with_pids = services
            .into_iter()
            .map(|s| {
                let mut pids = Vec::new();
                if let Some(info) = s.service_name.as_deref().and_then(|u| unit_infos.get(u)) {
                    if let Some(ref cg) = info.control_group {
                        for p in read_cgroup_pids(cg) {
                            if !pids.contains(&p) {
                                pids.push(p);
                            }
                        }
                    }
                    if let Some(main_pid) = info.main_pid
                        && !pids.contains(&main_pid)
                    {
                        pids.push(main_pid);
                    }
                }
                (s, pids)
            })
            .collect();
        (with_pids, pid_ports, false)
    }
}

#[cfg(not(windows))]
fn read_cgroup_pids(control_group: &str) -> Vec<u32> {
    if !control_group.starts_with('/') || control_group.contains("..") {
        return Vec::new();
    }
    let trimmed = control_group.trim_start_matches('/');
    for base in ["/sys/fs/cgroup", "/sys/fs/cgroup/systemd"] {
        let path = std::path::Path::new(base)
            .join(trimmed)
            .join("cgroup.procs");
        if let Ok(contents) = std::fs::read_to_string(path) {
            let pids = parse_cgroup_procs(&contents);
            if !pids.is_empty() {
                return pids;
            }
        }
    }
    Vec::new()
}

/// Default TCP port for the MS SQL Dedicated Administrator Connection (DAC).
const MSSQL_DAC_TCP_PORT: u16 = 1434;

const DEFAULT_LOCAL_TCP_PROBES: &[(DetectedEngineKind, u16)] = &[
    (DetectedEngineKind::MsSql, 1433),
    (DetectedEngineKind::PostgreSql, 5432),
    (DetectedEngineKind::PostgreSql, 5433),
    (DetectedEngineKind::MySqlMariaDb, 3306),
    (DetectedEngineKind::Oracle, 1521),
    (DetectedEngineKind::MongoDb, 27017),
];

/// Collects secondary non-chosen ports (default DAC `1434` and named-instance dynamic DAC ports)
/// owned by already-bound Official MS SQL services so raw `tcp_probe` does not emit phantom cards (#75).
fn suppressed_mssql_secondary_ports(
    os_services: &[(DetectedDbServer, Vec<u32>)],
    pid_ports: &BTreeMap<u32, Vec<u16>>,
    bound_candidates: &[DetectedDbServer],
) -> BTreeSet<u16> {
    let chosen_mssql_ports: BTreeSet<u16> = bound_candidates
        .iter()
        .filter(|c| c.engine == DetectedEngineKind::MsSql)
        .filter_map(|c| c.port)
        .collect();
    let mut suppressed = BTreeSet::new();
    for ((srv, pids), bound) in os_services.iter().zip(bound_candidates.iter()) {
        if srv.engine != DetectedEngineKind::MsSql || srv.support_level != SupportLevel::Official {
            continue;
        }
        let Some(primary_port) = bound.port else {
            continue;
        };
        for pid in pids {
            if let Some(ports) = pid_ports.get(pid) {
                for &p in ports {
                    if p != primary_port && !chosen_mssql_ports.contains(&p) {
                        suppressed.insert(p);
                    }
                }
            }
        }
    }
    suppressed
}

/// Scans ONLY `127.0.0.1` loopback ports (with wire-protocol verification for official engines),
/// resolves actual listening sockets owned by active OS database service PIDs (`sc.exe queryex` +
/// `netstat -ano` on Windows; `systemctl show` + `ss -H -ltnp` on Linux), and enriches MS SQL
/// version metadata via local SQL Browser (`127.0.0.1:1434`) ONLY when the privileged `SQLBrowser`
/// OS service is active.
pub async fn discover_local_db_servers() -> LocalDiscoveryReport {
    let browser_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1434);
    discover_local_db_servers_with_probes(DEFAULT_LOCAL_TCP_PROBES, browser_addr, true).await
}

/// Testable core for `discover_local_db_servers` accepting explicit loopback port probes.
pub async fn discover_local_db_servers_with_probes(
    tcp_probes: &[(DetectedEngineKind, u16)],
    browser_addr: SocketAddr,
    include_os_services: bool,
) -> LocalDiscoveryReport {
    let windows_host = cfg!(windows);
    let (os_services_with_pids, pid_ports, query_sql_browser) = if include_os_services {
        query_local_os_services().await
    } else {
        (Vec::new(), BTreeMap::new(), true)
    };

    // Probe BOTH static defaults AND every actual listening port owned by an Official OS DB service
    // (automatically discovering non-default ports such as PostgreSQL 5433/6432 or SQL Server 51433).
    let mut probe_targets: Vec<(DetectedEngineKind, u16)> = tcp_probes.to_vec();
    for (srv, pids) in &os_services_with_pids {
        if srv.support_level == SupportLevel::Official {
            for pid in pids {
                if let Some(ports) = pid_ports.get(pid) {
                    for &p in ports {
                        if !probe_targets.contains(&(srv.engine, p)) {
                            probe_targets.push((srv.engine, p));
                        }
                    }
                }
            }
        }
    }

    let tcp_fut = async move {
        let mut set = tokio::task::JoinSet::new();
        for (engine, port) in probe_targets {
            set.spawn(async move {
                (
                    engine,
                    port,
                    probe_local_db_protocol_addr(engine, port).await,
                )
            });
        }
        let mut out = Vec::new();
        while let Some(res) = set.join_next().await {
            if let Ok(item) = res {
                out.push(item);
            }
        }
        out
    };
    let browser_fut = async move {
        if query_sql_browser {
            probe_sql_browser_addr(browser_addr).await
        } else {
            Vec::new()
        }
    };
    let (tcp_results, browser_instances) = tokio::join!(tcp_fut, browser_fut);

    let protocol_verified_ports: Vec<(DetectedEngineKind, u16)> = tcp_results
        .iter()
        .filter(|(_, _, host_opt)| host_opt.is_some())
        .map(|&(eng, port, _)| (eng, port))
        .collect();
    let verified_hosts: BTreeMap<(DetectedEngineKind, u16), &'static str> = tcp_results
        .iter()
        .filter_map(|&(eng, port, host_opt)| host_opt.map(|h| ((eng, port), h)))
        .collect();
    let mut browser_preferred_ports: BTreeMap<String, u16> = BTreeMap::new();
    for inst in &browser_instances {
        if let Some(p) = inst.tcp_port {
            browser_preferred_ports.insert(inst.instance_name.to_ascii_lowercase(), p);
        }
    }

    let mut candidates = bind_verified_service_endpoints_multi_pid(
        os_services_with_pids.clone(),
        &pid_ports,
        &protocol_verified_ports,
        &browser_preferred_ports,
    );
    let suppressed_mssql_ports =
        suppressed_mssql_secondary_ports(&os_services_with_pids, &pid_ports, &candidates);
    for inst in &browser_instances {
        candidates.push(from_sql_browser_instance(inst, windows_host));
    }
    for (engine, port, host_opt) in tcp_results {
        if let Some(verified_host) = host_opt
            && !(engine == DetectedEngineKind::MsSql && suppressed_mssql_ports.contains(&port))
        {
            let mut det = make_detected(
                engine,
                Some(port),
                None,
                None,
                None,
                "tcp_probe",
                windows_host && engine == DetectedEngineKind::MsSql,
            );
            det.host = verified_host.to_string();
            candidates.push(det);
        }
    }
    for cand in &mut candidates {
        if let Some(port) = cand.port
            && let Some(&verified_host) = verified_hosts.get(&(cand.engine, port))
        {
            cand.host = verified_host.to_string();
        }
    }

    LocalDiscoveryReport {
        scanned_at_utc: Utc::now(),
        host_os: format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
        servers: merge_detected_servers(candidates),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn engine_metadata_and_sql_version_labels_cover_all_variants() {
        for eng in [
            DetectedEngineKind::MsSql,
            DetectedEngineKind::PostgreSql,
            DetectedEngineKind::MySqlMariaDb,
            DetectedEngineKind::Oracle,
            DetectedEngineKind::MongoDb,
            DetectedEngineKind::Sqlite,
        ] {
            assert!(!eng.label().is_empty());
            let item = make_detected(eng, eng.default_port(), None, None, None, "test", false);
            assert_eq!(item.engine, eng);
            assert_eq!(item.support_level, eng.support_level());
        }
        assert_eq!(
            DetectedEngineKind::MsSql.daemon_engine_slug(),
            Some("mssql")
        );
        assert_eq!(
            DetectedEngineKind::PostgreSql.daemon_engine_slug(),
            Some("postgresql")
        );
        assert_eq!(DetectedEngineKind::MySqlMariaDb.daemon_engine_slug(), None);
        assert_eq!(DetectedEngineKind::Sqlite.default_port(), None);

        assert_eq!(
            mssql_major_version_label("17.0.1000.1"),
            Some("SQL Server 2025")
        );
        assert_eq!(
            mssql_major_version_label("16.0.4125.3"),
            Some("SQL Server 2022")
        );
        assert_eq!(
            mssql_major_version_label("15.0.2000.5"),
            Some("SQL Server 2019")
        );
        assert_eq!(
            mssql_major_version_label("14.0.1000.1"),
            Some("SQL Server 2017")
        );
        assert_eq!(
            mssql_major_version_label("13.0.1601.5"),
            Some("SQL Server 2016")
        );
        assert_eq!(mssql_major_version_label("11.0.2100"), None);
    }

    #[test]
    fn sql_browser_parser_windows_sc_systemd_and_merge_deduplicate_cleanly() {
        // 1) MS SQL Browser UDP response with default + named instance + unknown version
        let payload = "ServerName;SQL01;InstanceName;MSSQLSERVER;IsClustered;No;Version;16.0.4125.3;tcp;1433;;ServerName;SQL01;InstanceName;WAWI;IsClustered;No;Version;15.0.2000.5;tcp;51433;;ServerName;SQL01;InstanceName;LEGACY;Version;10.50.1600;;";
        let mut packet = vec![0x05];
        packet.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        packet.extend_from_slice(payload.as_bytes());
        let parsed = parse_sql_browser_response(&packet);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].instance_name, "MSSQLSERVER");
        assert_eq!(parsed[0].tcp_port, Some(1433));
        assert_eq!(parsed[1].instance_name, "WAWI");
        assert_eq!(parsed[1].tcp_port, Some(51433));
        assert_eq!(parsed[2].tcp_port, None);
        assert!(parse_sql_browser_response(&[0x04, 0x00, 0x00, 0x00]).is_empty());
        assert!(parse_sql_browser_response(&[0x05, 0x00]).is_empty());

        let browser_default = from_sql_browser_instance(&parsed[0], true);
        assert_eq!(browser_default.instance_name, None);
        assert_eq!(browser_default.port, Some(1433));
        assert!(
            browser_default
                .version_hint
                .as_deref()
                .unwrap()
                .contains("SQL Server 2022")
        );
        let browser_wawi = from_sql_browser_instance(&parsed[1], true);
        assert_eq!(browser_wawi.instance_name.as_deref(), Some("WAWI"));
        assert_eq!(browser_wawi.port, Some(51433));
        let browser_legacy = from_sql_browser_instance(&parsed[2], false);
        assert_eq!(browser_legacy.version_hint.as_deref(), Some("v10.50.1600"));

        // 2) Windows sc.exe queryex parser (EN & DE localized headers + PIDs) + SQLBrowser check
        let sc_out = "\
SERVICE_NAME: Spooler
        PID                : 100
SERVICE_NAME: SQLBrowser
        PID                : 200
SERVICE_NAME: MSSQLSERVER
        PID                : 4100
DIENSTNAME: MSSQL$WAWI
        PID                : 4120
SERVICE_NAME: postgresql-x64-17
        PID                : 5188
SERVICE_NAME: MariaDB
        PID                : 6001
SERVICE_NAME: MySQL80
        PID                : 6002
SERVICE_NAME: OracleServiceXE
        PID                : 6003
SERVICE_NAME: MongoDB
        PID                : 6004
SERVICE_NAME:
";
        assert!(has_active_sql_browser_service(sc_out));
        assert!(!has_active_sql_browser_service("SERVICE_NAME: Spooler\n"));
        assert_eq!(
            parse_sc_resume_index(
                "[SC] EnumServicesStatus: MORE_DATA, need 25258 bytes resume index 17\n"
            ),
            Some(17)
        );
        assert_eq!(
            parse_sc_resume_index(
                "[SC] EnumServicesStatus: weitere Daten, benötigt 25258 Bytes fortsetzen bei Index 42\n"
            ),
            Some(42)
        );
        assert_eq!(parse_sc_resume_index("SERVICE_NAME: MSSQLSERVER\n"), None);
        let win_with_pids = parse_windows_sc_queryex(sc_out);
        assert_eq!(win_with_pids.len(), 7);
        // Raw OS service records NEVER claim `service_verified` or guess default ports before PID socket binding!
        assert!(
            win_with_pids
                .iter()
                .all(|(s, _)| !s.service_verified && s.port.is_none())
        );
        let win = parse_windows_sc_services(sc_out);
        assert_eq!(win.len(), 7);
        assert!(
            win.iter()
                .any(|s| s.instance_name.as_deref() == Some("WAWI"))
        );
        assert!(
            win.iter()
                .any(|s| s.version_hint.as_deref() == Some("PostgreSQL 17"))
        );
        assert!(win.iter().any(|s| s.engine == DetectedEngineKind::Oracle));
        assert!(win.iter().any(|s| s.engine == DetectedEngineKind::MongoDb));

        // 2b) Locale-independent Windows netstat -ano parser (EN LISTENING + DE ABHÖREN)
        // Real PostgreSQL (PID 5188) listens on non-default 5433, while a rogue non-service PID 9999 holds 5432!
        let netstat_out = "\
  TCP    0.0.0.0:1433           0.0.0.0:0              LISTENING       4100
  TCP    0.0.0.0:51433          0.0.0.0:0              ABHÖREN         4120
  TCP    127.0.0.1:5433         0.0.0.0:0              ABHÖREN         5188
  TCP    127.0.0.1:5432         0.0.0.0:0              LISTENING       9999
  TCP    127.0.0.1:5433         127.0.0.1:55123        ESTABLISHED     5188
  TCP    192.168.1.50:3306      0.0.0.0:0              LISTENING       6001
  TCP    [::]:3306              [::]:0                 LISTENING       6001
";
        let win_pid_ports = parse_netstat_listening_pids(netstat_out);
        assert_eq!(win_pid_ports.get(&4100).unwrap(), &[1433]);
        assert_eq!(win_pid_ports.get(&4120).unwrap(), &[51433]);
        assert_eq!(win_pid_ports.get(&5188).unwrap(), &[5433]);
        assert_eq!(win_pid_ports.get(&9999).unwrap(), &[5432]);
        assert_eq!(win_pid_ports.get(&6001).unwrap(), &[3306]);

        let proto_ok = vec![
            (DetectedEngineKind::MsSql, 1433),
            (DetectedEngineKind::MsSql, 51433),
            (DetectedEngineKind::PostgreSql, 5433),
            (DetectedEngineKind::PostgreSql, 5432), // Rogue listener on 5432!
        ];
        let mut browser_pref = BTreeMap::new();
        browser_pref.insert("wawi".to_string(), 51433);
        let bound_win = bind_verified_service_endpoints(
            win_with_pids,
            &win_pid_ports,
            &proto_ok,
            &browser_pref,
        );
        // Real postgresql-x64-17 is bound to its ACTUAL PID-owned port 5433 (service_verified = true), NOT 5432!
        let pg_win = bound_win
            .iter()
            .find(|s| s.engine == DetectedEngineKind::PostgreSql)
            .unwrap();
        assert_eq!(pg_win.port, Some(5433));
        assert!(pg_win.service_verified);

        // 3) Linux systemd + systemctl show + ss -H -ltnp parsers (non-default port 5433 vs unprivileged empty ss)
        let sysd_out = "\
sshd.service loaded active running OpenSSH
mssql-server.service loaded active running Microsoft SQL Server
postgresql@16-main.service loaded active running PostgreSQL Cluster 16-main
mariadb.service loaded active running MariaDB
mysql.service loaded active running MySQL
mongod.service loaded active running MongoDB
oracle-xe.service loaded active running Oracle XE
";
        let lin = parse_systemd_services(sysd_out);
        assert_eq!(lin.len(), 6);
        assert!(lin.iter().all(|s| !s.service_verified && s.port.is_none()));
        assert!(
            lin.iter()
                .any(|s| s.version_hint.as_deref() == Some("PostgreSQL 16"))
        );
        assert!(lin.iter().any(|s| s.engine == DetectedEngineKind::MsSql));

        // Exercise BOTH property orderings (`MainPID` before `Id` AND `Id` before `MainPID`, plus MainPID=0)
        let show_out = "\
MainPID=1842
Id=postgresql@16-main.service

Id=postgresql.service
MainPID=0

Id=mssql-server.service
MainPID=2310";
        let unit_pids = parse_systemctl_show_pids(show_out);
        assert_eq!(unit_pids.get("postgresql@16-main.service"), Some(&1842));
        assert_eq!(unit_pids.get("postgresql.service"), None);
        assert_eq!(unit_pids.get("mssql-server.service"), Some(&2310));

        let ss_out = "\
LISTEN 0 244 127.0.0.1:5433 0.0.0.0:* users:((\"postgres\",pid=1842,fd=6))
LISTEN 0 128 0.0.0.0:1433 0.0.0.0:* users:((\"sqlservr\",pid=2310,fd=12))
LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"rogue\",pid=9999,fd=3))
";
        let ss_pids = parse_ss_listening_pids(ss_out);
        assert_eq!(ss_pids.get(&1842).unwrap(), &[5433]);
        assert_eq!(ss_pids.get(&2310).unwrap(), &[1433]);
        // Unprivileged `ss` output (no `users:(...)`) produces an empty map so nothing is falsely marked verified!
        assert!(parse_ss_listening_pids("LISTEN 0 244 127.0.0.1:5432 0.0.0.0:*\n").is_empty());
        let lin_with_pids: Vec<_> = lin
            .into_iter()
            .map(|s| {
                let pid = s
                    .service_name
                    .as_deref()
                    .and_then(|u| unit_pids.get(u).copied());
                (s, pid)
            })
            .collect();
        // When `ss` has no PID visibility, NO systemd service may become `service_verified`!
        let lin_unpriv = bind_verified_service_endpoints(
            lin_with_pids.clone(),
            &BTreeMap::new(),
            &proto_ok,
            &BTreeMap::new(),
        );
        assert!(
            lin_unpriv
                .iter()
                .all(|s| !s.service_verified && s.port.is_none())
        );
        // When `ss` proves PID 1842 owns 5433, `postgresql@16-main` gets 5433 (verified), NOT 5432!
        let lin_priv =
            bind_verified_service_endpoints(lin_with_pids, &ss_pids, &proto_ok, &BTreeMap::new());
        let pg_lin = lin_priv
            .iter()
            .find(|s| s.engine == DetectedEngineKind::PostgreSql)
            .unwrap();
        assert_eq!(pg_lin.port, Some(5433));
        assert!(pg_lin.service_verified);

        // 4) Merge deduplicates overlapping exact-port hits while keeping rogue port 5432 UNVERIFIED & distinct!
        let mut combined = Vec::new();
        combined.extend(bound_win);
        combined.push(browser_default);
        combined.push(browser_wawi);
        combined.push(make_detected(
            DetectedEngineKind::MsSql,
            Some(1433),
            None,
            None,
            None,
            "tcp_probe",
            true,
        ));
        // Rogue port-only listener on 5432 MUST stay unverified and NEVER merge with real Postgres on 5433!
        combined.push(make_detected(
            DetectedEngineKind::PostgreSql,
            Some(5432),
            None,
            None,
            None,
            "tcp_probe",
            false,
        ));
        let merged = merge_detected_servers(combined);
        // Official servers come strictly before DetectedOnly, and verified before unverified!
        let first_detected_only = merged
            .iter()
            .position(|s| s.support_level == SupportLevel::DetectedOnly)
            .unwrap();
        assert!(
            merged[..first_detected_only]
                .iter()
                .all(|s| s.support_level == SupportLevel::Official)
        );
        // Default MSSQL on 1433 merged into 1 verified entry with SQL Server 2022 + combined source
        let def_mssql: Vec<_> = merged
            .iter()
            .filter(|s| s.engine == DetectedEngineKind::MsSql && s.port == Some(1433))
            .collect();
        assert_eq!(def_mssql.len(), 1);
        assert!(def_mssql[0].service_verified);
        assert!(def_mssql[0].detection_source.contains("sql_browser"));
        assert!(def_mssql[0].detection_source.contains("tcp_probe"));
        // Named WAWI instance verified on PID-owned port 51433
        let wawi = merged
            .iter()
            .find(|s| s.instance_name.as_deref() == Some("WAWI"))
            .unwrap();
        assert_eq!(wawi.port, Some(51433));
        assert!(wawi.service_verified);
        // Real Postgres on 5433 is verified; rogue Postgres on 5432 stays unverified!
        let pg_5433 = merged
            .iter()
            .find(|s| s.engine == DetectedEngineKind::PostgreSql && s.port == Some(5433))
            .unwrap();
        assert!(pg_5433.service_verified);
        let pg_5432 = merged
            .iter()
            .find(|s| s.engine == DetectedEngineKind::PostgreSql && s.port == Some(5432))
            .unwrap();
        assert!(!pg_5432.service_verified);
    }

    #[tokio::test]
    async fn local_tcp_and_udp_browser_probes_work_on_loopback_and_reject_non_loopback() {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = tcp_listener.local_addr().unwrap().port();
        assert!(probe_local_tcp_port(open_port).await);
        assert!(probe_local_db_protocol(DetectedEngineKind::MySqlMariaDb, open_port).await);
        drop(tcp_listener);
        assert!(!probe_local_db_protocol(DetectedEngineKind::PostgreSql, open_port).await);

        // Non-loopback UDP SQL Browser target is refused immediately.
        let non_loopback: SocketAddr = "203.0.113.10:1434".parse().unwrap();
        assert!(probe_sql_browser_addr(non_loopback).await.is_empty());

        // Mock local UDP SQL Browser listener responds with a named instance.
        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut req = [0u8; 16];
            if let Ok((_, peer)) = udp_srv.recv_from(&mut req).await {
                let body =
                    "ServerName;LOCAL;InstanceName;SQLEXPRESS;Version;16.0.1000.6;tcp;49888;;";
                let mut resp = vec![0x05];
                resp.extend_from_slice(&(body.len() as u16).to_le_bytes());
                resp.extend_from_slice(body.as_bytes());
                let _ = udp_srv.send_to(&resp, peer).await;
            }
        });
        let found = probe_sql_browser_addr(udp_addr).await;
        responder.await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].instance_name, "SQLEXPRESS");
        assert_eq!(found[0].tcp_port, Some(49888));

        // Exercise wire-protocol verification: a generic non-DB loopback socket MUST be rejected
        // for PostgreSQL and MS SQL, while genuine protocol responses succeed (marked service_verified=false).
        let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_port = decoy_listener.local_addr().unwrap().port();
        let decoy_task = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut s, _)) = decoy_listener.accept().await {
                    let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                }
            }
        });
        assert!(!probe_local_db_protocol(DetectedEngineKind::PostgreSql, decoy_port).await);
        assert!(!probe_local_db_protocol(DetectedEngineKind::MsSql, decoy_port).await);
        decoy_task.await.unwrap();

        // Exercise `discover_local_db_servers_with_probes` against live local PG + TDS + UDP mocks!
        let mock_pg = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_pg_port = mock_pg.local_addr().unwrap().port();
        let pg_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = mock_pg.accept().await {
                let mut req = [0u8; 8];
                if s.read_exact(&mut req).await.is_ok() && req == PG_SSL_REQUEST_PACKET {
                    let _ = s.write_all(b"S").await;
                }
            }
        });
        let mock_tds = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_tds_port = mock_tds.local_addr().unwrap().port();
        let tds_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = mock_tds.accept().await {
                let mut req = [0u8; 26];
                if s.read_exact(&mut req).await.is_ok() && req[0] == 0x12 {
                    // Valid TDS TABULAR_RESULT (0x04), EOM (0x01), length 8
                    let _ = s
                        .write_all(&[0x04, 0x01, 0x00, 0x08, 0x00, 0x00, 0x01, 0x00])
                        .await;
                }
            }
        });
        let mock_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_udp_addr = mock_udp.local_addr().unwrap();
        let udp_task = tokio::spawn(async move {
            let mut req = [0u8; 16];
            if let Ok((_, peer)) = mock_udp.recv_from(&mut req).await {
                let body = "ServerName;HOST;InstanceName;WAWI;Version;16.0.4125.3;tcp;51433;;";
                let mut resp = vec![0x05];
                resp.extend_from_slice(&(body.len() as u16).to_le_bytes());
                resp.extend_from_slice(body.as_bytes());
                let _ = mock_udp.send_to(&resp, peer).await;
            }
        });
        let custom_rep = discover_local_db_servers_with_probes(
            &[
                (DetectedEngineKind::PostgreSql, mock_pg_port),
                (DetectedEngineKind::MsSql, mock_tds_port),
            ],
            mock_udp_addr,
            false,
        )
        .await;
        pg_task.await.unwrap();
        tds_task.await.unwrap();
        udp_task.await.unwrap();
        assert_eq!(custom_rep.servers.len(), 3);
        // Without a backing OS service, port-only/UDP-only hits MUST be marked `service_verified = false`!
        assert!(custom_rep.servers.iter().all(|s| !s.service_verified));
        assert!(
            custom_rep
                .servers
                .iter()
                .any(|s| s.instance_name.as_deref() == Some("WAWI"))
        );
        // `FAILED 234` must never be parsed as an `sc.exe` resume index (#38).
        assert_eq!(
            parse_sc_resume_index("[SC] EnumServicesStatusEx FAILED 234:\nMore data"),
            None
        );
        assert_eq!(
            parse_sc_resume_index("More data is available; resume index = 42"),
            Some(42)
        );
        assert_eq!(
            parse_sc_resume_index("More data is available; resume index 17"),
            Some(17)
        );
        assert_eq!(
            parse_sc_resume_index("EnumServicesStatus MORE_DATA = 9"),
            Some(9)
        );
        assert_eq!(parse_sc_resume_index("EnumServicesStatus MORE_DATA"), None);
        assert_eq!(
            parse_sc_resume_index("FAILED 234 resume index 12"),
            Some(12)
        );
        assert!(
            custom_rep
                .servers
                .iter()
                .any(|s| s.engine == DetectedEngineKind::PostgreSql && s.port == Some(mock_pg_port))
        );
        assert!(
            custom_rep
                .servers
                .iter()
                .any(|s| s.engine == DetectedEngineKind::MsSql && s.port == Some(mock_tds_port))
        );

        // Full local discovery completes quickly without panicking on any host.
        let report = discover_local_db_servers().await;
        assert!(!report.host_os.is_empty());
    }

    #[test]
    fn parse_ss_listening_pids_ignores_spoofed_comm_strings() {
        let ss_output = "\
LISTEN 0 128 127.0.0.1:1025 0.0.0.0:* users:((\"pid=1842\",pid=9999,fd=3))
LISTEN 0 128 127.0.0.1:1026 0.0.0.0:* users:((\"a,pid=1842,fd=1\",pid=8888,fd=3))
LISTEN 0 128 127.0.0.1:1027 0.0.0.0:* users:((\"a\\\",pid=1842,fd=1\",pid=7777,fd=3))
LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:((\"postgres\",pid=1842,fd=5))
";
        let map = parse_ss_listening_pids(ss_output);
        assert_eq!(map.get(&1842).map(Vec::as_slice), Some(&[5432][..]));
        assert_eq!(map.get(&9999).map(Vec::as_slice), Some(&[1025][..]));
        assert_eq!(map.get(&8888).map(Vec::as_slice), Some(&[1026][..]));
        assert_eq!(map.get(&7777).map(Vec::as_slice), Some(&[1027][..]));
    }

    #[test]
    fn bind_and_merge_skip_mssql_dac_port_and_keep_ten_instances_distinct() {
        let mut sc_output = String::from(
            "SERVICE_NAME: MSSQLSERVER\n\
             \tPID : 1000\n",
        );
        let mut pid_ports = BTreeMap::new();
        pid_ports.insert(1000, vec![MSSQL_DAC_TCP_PORT, 1444]);
        let mut proto_ok = vec![
            (DetectedEngineKind::MsSql, MSSQL_DAC_TCP_PORT),
            (DetectedEngineKind::MsSql, 1444),
        ];

        for idx in 1..=9u16 {
            let pid = 1000 + u32::from(idx);
            let port = 1450 + idx * 10;
            sc_output.push_str(&format!("SERVICE_NAME: MSSQL$INST{idx}\n\tPID : {pid}\n"));
            pid_ports.insert(pid, vec![port]);
            proto_ok.push((DetectedEngineKind::MsSql, port));
        }

        // Without SQL Browser, default instance owning [1434 (DAC), 1444] MUST pick 1444 and suppress raw 1434.
        let services = parse_windows_sc_queryex(&sc_output);
        assert_eq!(services.len(), 10);
        let services_multi: Vec<_> = services
            .iter()
            .cloned()
            .map(|(s, pid)| (s, pid.into_iter().collect()))
            .collect();
        let bound = bind_verified_service_endpoints(
            services.clone(),
            &pid_ports,
            &proto_ok,
            &BTreeMap::new(),
        );
        assert_eq!(bound[0].port, Some(1444));
        assert!(bound[0].service_verified);
        let suppressed = suppressed_mssql_secondary_ports(&services_multi, &pid_ports, &bound);
        assert!(suppressed.contains(&MSSQL_DAC_TCP_PORT));

        let mut merged_inputs = bound.clone();
        // Raw tcp_probe on 1434 is filtered by `suppressed_mssql_secondary_ports` in live discovery;
        // verify all 10 instances remain distinct after merging with tcp_probe hits on their real ports.
        for &(_, port) in &proto_ok {
            if port != MSSQL_DAC_TCP_PORT {
                merged_inputs.push(make_detected(
                    DetectedEngineKind::MsSql,
                    Some(port),
                    None,
                    None,
                    None,
                    "tcp_probe",
                    true,
                ));
            }
        }
        let merged = merge_detected_servers(merged_inputs);
        assert_eq!(merged.len(), 10);
        assert!(merged.iter().all(|s| s.service_verified));
        assert!(merged.iter().all(|s| s.port != Some(MSSQL_DAC_TCP_PORT)));
        assert!(merged.iter().any(|s| s.port == Some(1444)));

        // If 1434 is the sole verified listener owned by a SQL Server PID, fall back honestly and do not suppress.
        let sole_dac_services =
            parse_windows_sc_queryex("SERVICE_NAME: MSSQLSERVER\n\tPID : 2000\n");
        let sole_dac_multi: Vec<_> = sole_dac_services
            .iter()
            .cloned()
            .map(|(s, pid)| (s, pid.into_iter().collect()))
            .collect();
        let sole_dac_ports = BTreeMap::from([(2000, vec![MSSQL_DAC_TCP_PORT])]);
        let sole_bound = bind_verified_service_endpoints(
            sole_dac_services,
            &sole_dac_ports,
            &[(DetectedEngineKind::MsSql, MSSQL_DAC_TCP_PORT)],
            &BTreeMap::new(),
        );
        assert_eq!(sole_bound[0].port, Some(MSSQL_DAC_TCP_PORT));
        assert!(
            suppressed_mssql_secondary_ports(&sole_dac_multi, &sole_dac_ports, &sole_bound)
                .is_empty()
        );

        // With SQL Browser preferring 1444 on default instance, 1444 is selected and raw 1434 is suppressed.
        let browser_pref = BTreeMap::from([("mssqlserver".to_string(), 1444)]);
        let browser_bound =
            bind_verified_service_endpoints(services, &pid_ports, &proto_ok, &browser_pref);
        assert_eq!(browser_bound[0].port, Some(1444));
        assert!(
            suppressed_mssql_secondary_ports(&services_multi, &pid_ports, &browser_bound)
                .contains(&MSSQL_DAC_TCP_PORT)
        );
    }

    #[test]
    fn block5_discovery_handles_pgdg_ipv6_forked_mssql_and_dynamic_dac() {
        // 1. PGDG RPM units postgresql-14..18 are classified while postgresql-common is ignored.
        let pg16 = classify_systemd_unit("postgresql-16").expect("PGDG 16");
        assert_eq!(pg16.engine, DetectedEngineKind::PostgreSql);
        assert_eq!(pg16.version_hint.as_deref(), Some("PostgreSQL 16"));
        assert!(classify_systemd_unit("postgresql-18").is_some());
        assert!(classify_systemd_unit("postgresql-common").is_none());

        // 2. IPv6 loopback, zone suffixes, and v4-mapped IPv6 listeners are accepted; non-loopback rejected.
        assert_eq!(parse_loopback_or_wildcard_port("[::1]:5432"), Some(5432));
        assert_eq!(parse_loopback_or_wildcard_port("::1:5432"), Some(5432));
        assert_eq!(parse_loopback_or_wildcard_port("[::1%lo]:5433"), Some(5433));
        assert_eq!(
            parse_loopback_or_wildcard_port("127.0.0.1%lo:1433"),
            Some(1433)
        );
        assert_eq!(
            parse_loopback_or_wildcard_port("[::ffff:127.0.0.1]:1433"),
            Some(1433)
        );
        assert_eq!(parse_loopback_or_wildcard_port("[fe80::1%eth0]:1433"), None);
        assert_eq!(parse_loopback_or_wildcard_port("10.0.0.5:1433"), None);

        // 3. ControlGroup + forked cgroup.procs binds mssql-server watchdog (PID 100) to child worker (PID 101).
        let show = "Id=mssql-server.service\nMainPID=100\nControlGroup=/system.slice/mssql-server.service\n\nId=bad.service\nMainPID=0\nControlGroup=/../escape\n";
        let units = parse_systemctl_show_units(show);
        let ms = units.get("mssql-server.service").expect("mssql unit");
        assert_eq!(ms.main_pid, Some(100));
        assert_eq!(
            ms.control_group.as_deref(),
            Some("/system.slice/mssql-server.service")
        );
        assert!(!units.contains_key("bad.service"));
        assert_eq!(
            parse_cgroup_procs("100\n101\n101\n0\ninvalid\n"),
            vec![100, 101]
        );

        let mssql_srv = classify_systemd_unit("mssql-server").unwrap();
        let pid_ports = BTreeMap::from([(101u32, vec![1434u16, 1444u16])]);
        let multi = vec![(mssql_srv.clone(), vec![100u32, 101u32])];
        let proto_ok = vec![
            (DetectedEngineKind::MsSql, 1434u16),
            (DetectedEngineKind::MsSql, 1444u16),
        ];
        let bound = bind_verified_service_endpoints_multi_pid(
            multi.clone(),
            &pid_ports,
            &proto_ok,
            &BTreeMap::new(),
        );
        assert_eq!(bound[0].port, Some(1444));
        assert!(bound[0].service_verified);

        // 4. Named MS SQL instance dynamic DAC port (49812) is suppressed when SQL Browser picks 51433.
        let named = make_detected(
            DetectedEngineKind::MsSql,
            None,
            Some("SQL2022".to_string()),
            Some("MSSQL$SQL2022".to_string()),
            None,
            "windows_service",
            true,
        );
        let named_multi = vec![(named, vec![500u32])];
        let named_ports = BTreeMap::from([(500u32, vec![49812u16, 51433u16])]);
        let named_proto = vec![
            (DetectedEngineKind::MsSql, 49812u16),
            (DetectedEngineKind::MsSql, 51433u16),
        ];
        let browser_pref = BTreeMap::from([("sql2022".to_string(), 51433u16)]);
        let named_bound = bind_verified_service_endpoints_multi_pid(
            named_multi.clone(),
            &named_ports,
            &named_proto,
            &browser_pref,
        );
        assert_eq!(named_bound[0].port, Some(51433));
        let suppressed = suppressed_mssql_secondary_ports(&named_multi, &named_ports, &named_bound);
        assert_eq!(suppressed, BTreeSet::from([49812u16]));
    }

    #[tokio::test]
    async fn ipv6_loopback_pg_protocol_probe_succeeds() {
        let Ok(listener) = TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req = [0u8; 8];
                    if sock.read_exact(&mut req).await.is_ok() {
                        let _ = sock.write_all(b"N").await;
                    }
                }
            }
        });
        assert_eq!(
            probe_local_db_protocol_addr(DetectedEngineKind::PostgreSql, port).await,
            Some("::1")
        );
        let unused_browser = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1);
        let report = discover_local_db_servers_with_probes(
            &[(DetectedEngineKind::PostgreSql, port)],
            unused_browser,
            false,
        )
        .await;
        assert_eq!(
            report
                .servers
                .iter()
                .find(|s| s.port == Some(port))
                .map(|s| s.host.as_str()),
            Some("::1"),
            "discovered IPv6-only endpoint must preserve ::1 host"
        );
        srv.abort();
    }
}
