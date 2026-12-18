use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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

/// Parses `sc.exe query type= service state= active` output for active local database services.
#[must_use]
pub fn parse_windows_sc_services(stdout: &str) -> Vec<DetectedDbServer> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(raw_name) = trimmed
            .strip_prefix("SERVICE_NAME:")
            .or_else(|| trimmed.strip_prefix("DIENSTNAME:"))
        else {
            continue;
        };
        let svc = raw_name.trim();
        if svc.is_empty() {
            continue;
        }
        if let Some(item) = classify_windows_service_name(svc) {
            out.push(item);
        }
    }
    out
}

fn classify_windows_service_name(svc: &str) -> Option<DetectedDbServer> {
    let upper = svc.to_ascii_uppercase();
    if upper == "MSSQLSERVER" {
        return Some(make_detected(
            DetectedEngineKind::MsSql,
            Some(1433),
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
            Some(5432),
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
            Some(3306),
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
            Some(1521),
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
            Some(27017),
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
            Some(1433),
            None,
            Some(format!("{base}.service")),
            Some("SQL Server on Linux".to_string()),
            "systemd_service",
            false,
        ));
    }
    if lower == "postgresql" || lower.starts_with("postgresql@") {
        let hint = lower
            .strip_prefix("postgresql@")
            .and_then(|rest| rest.split('-').next())
            .filter(|v| !v.is_empty())
            .map(|v| format!("PostgreSQL {v}"));
        return Some(make_detected(
            DetectedEngineKind::PostgreSql,
            Some(5432),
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
            Some(3306),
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
            Some(27017),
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
            Some(1521),
            None,
            Some(format!("{base}.service")),
            Some("Oracle".to_string()),
            "systemd_service",
            false,
        ));
    }
    None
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
    detection_source
        .split('+')
        .any(|part| matches!(part, "windows_service" | "systemd_service"))
}

/// Deduplicates and merges overlapping local discovery hits (e.g. OS service + TCP probe + SQL Browser).
#[must_use]
pub fn merge_detected_servers(candidates: Vec<DetectedDbServer>) -> Vec<DetectedDbServer> {
    let mut merged: BTreeMap<(DetectedEngineKind, String), DetectedDbServer> = BTreeMap::new();

    for cand in candidates {
        // Key by `(engine, normalized_instance_or_port)` so default instance (`None` + `1433`)
        // merges cleanly while named instances (`WAWI`, `SQLEXPRESS`) or secondary ports (`5433`) remain distinct.
        let key_tag = if let Some(ref inst) = cand.instance_name {
            format!("inst:{}", inst.to_ascii_lowercase())
        } else if let Some(p) = cand.port
            && Some(p) != cand.engine.default_port()
        {
            format!("port:{p}")
        } else {
            "default".to_string()
        };
        let key = (cand.engine, key_tag);
        merged
            .entry(key)
            .and_modify(|existing| {
                // Keep OS-verified port authoritative regardless of candidate ordering:
                // - If `cand` upgrades an unverified hit to OS-verified, replace port with `cand.port`.
                // - Only adopt a dynamic port onto an OS-verified service from another verified source
                //   (or an active Windows SQLBrowser service).
                if !existing.service_verified && cand.service_verified {
                    existing.port = cand.port;
                } else {
                    let can_enrich_port = !existing.service_verified
                        || cand.service_verified
                        || cand.detection_source == "sql_browser";
                    if existing.port.is_none() && cand.port.is_some() && can_enrich_port {
                        existing.port = cand.port;
                    }
                }
                if existing.service_name.is_none() && cand.service_name.is_some() {
                    existing.service_name = cand.service_name.clone();
                }
                // Prefer richer version hints (e.g. SQL Browser "SQL Server 2022 (16.0...)") over generic ones.
                if let Some(ref vh) = cand.version_hint
                    && existing
                        .version_hint
                        .as_ref()
                        .is_none_or(|cur| vh.len() > cur.len())
                {
                    existing.version_hint = Some(vh.clone());
                }
                if !existing
                    .detection_source
                    .split('+')
                    .any(|s| s == cand.detection_source)
                {
                    existing.detection_source.push('+');
                    existing.detection_source.push_str(&cand.detection_source);
                }
                existing.suggested_windows_auth |= cand.suggested_windows_auth;
                existing.service_verified |= cand.service_verified;
                // Recompute canonical display name & ID after enriching port/instance.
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

/// Checks if a local loopback TCP port (`127.0.0.1:<port>`) accepts a connection within 150ms.
pub async fn probe_local_tcp_port(port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    timeout(TCP_PROBE_TIMEOUT, TcpStream::connect(addr))
        .await
        .is_ok_and(|res| res.is_ok())
}

/// Verifies a loopback TCP port speaks the expected database wire protocol before reporting it.
///
/// - `PostgreSql`: sends `SSLRequest` and requires a `'S'` or `'N'` 1-byte protocol response.
/// - `MsSql`: sends MS-TDS `PRELOGIN` (`0x12`) and requires a `TABULAR_RESULT` (`0x04`) header
///   with a valid length (`>= 8`).
/// - Informational-only engines (`MySqlMariaDb`, `Oracle`, `MongoDb`, `Sqlite`): connect-only
///   since they are never offered for 1-click credential setup.
pub async fn probe_local_db_protocol(engine: DetectedEngineKind, port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let Ok(Ok(mut stream)) = timeout(TCP_PROBE_TIMEOUT, TcpStream::connect(addr)).await else {
        return false;
    };
    match engine {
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
    }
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

async fn query_local_os_services() -> (Vec<DetectedDbServer>, bool) {
    #[cfg(windows)]
    {
        let mut cmd = tokio::process::Command::new("sc.exe");
        cmd.args(["query", "type=", "service", "state=", "active"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if let Ok(Ok(out)) = timeout(SERVICE_CMD_TIMEOUT, cmd.output()).await
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return (
                parse_windows_sc_services(&text),
                has_active_sql_browser_service(&text),
            );
        }
        (Vec::new(), false)
    }
    #[cfg(not(windows))]
    {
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
            return (
                parse_systemd_services(&String::from_utf8_lossy(&out.stdout)),
                false,
            );
        }
        (Vec::new(), false)
    }
}

const DEFAULT_LOCAL_TCP_PROBES: &[(DetectedEngineKind, u16)] = &[
    (DetectedEngineKind::MsSql, 1433),
    (DetectedEngineKind::PostgreSql, 5432),
    (DetectedEngineKind::PostgreSql, 5433),
    (DetectedEngineKind::MySqlMariaDb, 3306),
    (DetectedEngineKind::Oracle, 1521),
    (DetectedEngineKind::MongoDb, 27017),
];

/// Scans ONLY `127.0.0.1` loopback ports (with wire-protocol verification for official engines),
/// local OS services (`sc.exe` / `systemctl`), and local SQL Server Browser (`127.0.0.1:1434`,
/// ONLY when the privileged Windows `SQLBrowser` OS service is active) in parallel.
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
    let tcp_fut = async move {
        let mut set = tokio::task::JoinSet::new();
        for &(engine, port) in tcp_probes {
            set.spawn(async move { (engine, port, probe_local_db_protocol(engine, port).await) });
        }
        let mut out = Vec::with_capacity(tcp_probes.len());
        while let Some(res) = set.join_next().await {
            if let Ok(item) = res {
                out.push(item);
            }
        }
        out
    };
    let os_fut = async move {
        if include_os_services {
            query_local_os_services().await
        } else {
            (Vec::new(), true)
        }
    };
    let (tcp_results, (os_services, query_sql_browser)) = tokio::join!(tcp_fut, os_fut);
    // Only probe UDP 1434 when the privileged Windows SQLBrowser service is confirmed active
    // (or in unit tests where `include_os_services == false` passes a mock loopback UDP socket).
    let browser_instances = if query_sql_browser {
        probe_sql_browser_addr(browser_addr).await
    } else {
        Vec::new()
    };

    let mut candidates = os_services;
    for inst in &browser_instances {
        candidates.push(from_sql_browser_instance(inst, windows_host));
    }
    for (engine, port, is_open) in tcp_results {
        if is_open {
            candidates.push(make_detected(
                engine,
                Some(port),
                None,
                None,
                None,
                "tcp_probe",
                windows_host && engine == DetectedEngineKind::MsSql,
            ));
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

        // 2) Windows sc.exe parser (both English and German localized headers) + SQLBrowser check
        let sc_out = "\
SERVICE_NAME: Spooler
SERVICE_NAME: SQLBrowser
SERVICE_NAME: MSSQLSERVER
DIENSTNAME: MSSQL$WAWI
SERVICE_NAME: postgresql-x64-17
SERVICE_NAME: MariaDB
SERVICE_NAME: MySQL80
SERVICE_NAME: OracleServiceXE
SERVICE_NAME: MongoDB
SERVICE_NAME:
";
        assert!(has_active_sql_browser_service(sc_out));
        assert!(!has_active_sql_browser_service("SERVICE_NAME: Spooler\n"));
        let win = parse_windows_sc_services(sc_out);
        assert_eq!(win.len(), 7);
        assert!(win.iter().all(|s| s.service_verified));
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

        // 3) Linux systemd parser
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
        assert!(
            lin.iter()
                .any(|s| s.version_hint.as_deref() == Some("PostgreSQL 16"))
        );
        assert!(lin.iter().any(|s| s.engine == DetectedEngineKind::MsSql));

        // 4) Merge deduplicates overlapping TCP + service + SQL Browser hits while preserving named instances & secondary ports
        let mut combined = Vec::new();
        combined.extend(win);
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
        combined.push(make_detected(
            DetectedEngineKind::PostgreSql,
            Some(5433),
            None,
            None,
            None,
            "tcp_probe",
            false,
        ));
        let merged = merge_detected_servers(combined);
        // Official servers come strictly before DetectedOnly!
        let first_detected_only = merged
            .iter()
            .position(|s| s.support_level == SupportLevel::DetectedOnly)
            .unwrap();
        assert!(
            merged[..first_detected_only]
                .iter()
                .all(|s| s.support_level == SupportLevel::Official)
        );
        // Default MSSQL merged into 1 entry with port 1433 + SQL Server 2022 + combined source
        let def_mssql: Vec<_> = merged
            .iter()
            .filter(|s| s.engine == DetectedEngineKind::MsSql && s.instance_name.is_none())
            .collect();
        assert_eq!(def_mssql.len(), 1);
        assert!(def_mssql[0].detection_source.contains("sql_browser"));
        assert!(def_mssql[0].detection_source.contains("tcp_probe"));
        // Named WAWI instance merged with SQL Browser dynamic port 51433
        let wawi = merged
            .iter()
            .find(|s| s.instance_name.as_deref() == Some("WAWI"))
            .unwrap();
        assert_eq!(wawi.port, Some(51433));
        // Secondary PG port 5433 kept distinct from default 5432
        assert!(
            merged
                .iter()
                .any(|s| s.engine == DetectedEngineKind::PostgreSql && s.port == Some(5433))
        );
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
}
