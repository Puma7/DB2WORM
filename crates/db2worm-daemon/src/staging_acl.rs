//! Cross-platform staging directory ACL discovery, verification, and safe auto-provisioning
//! for native database backup producers (MS SQL on Windows & Linux; PostgreSQL on Windows & Linux).
//!
//! Security invariant: NEVER grants database service accounts access to `<data_dir>` itself
//! (which stores `secrets.enc.json` and `vault.key`) — write/modify permissions are scoped
//! strictly to `<staging_root>` (e.g., `<data_dir>/staging` or an explicit `temp_staging_dir`).

use std::path::{Component, Path, PathBuf};
#[cfg(unix)]
use std::sync::OnceLock;

/// Outcome of inspecting or provisioning staging directory permissions for a local DB service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagingAclStatus {
    /// Staging folder already grants (or just received) the required permissions.
    Ok { detail: String },
    /// No foreign DB service account requires extra ACLs (e.g. remote host or PostgreSQL).
    NotApplicable { detail: String },
    /// Permissions are missing and could not be applied automatically; includes exact fix command.
    NeedsManualFix {
        account: String,
        fix_command: String,
        reason: String,
    },
    /// Refused because `staging_root` overlaps or encloses `data_dir` (Secret Vault protection).
    UnsafeTarget { reason: String },
}

/// Returns `true` when `host` refers to the local machine where DB2WORM is running, also by its
/// computer name, its full DNS name or one of its own addresses.
#[must_use]
pub fn is_local_host(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    if matches!(trimmed.as_str(), "" | "." | "(local)" | "localhost") {
        return true;
    }
    let address = trimmed.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = address.parse::<std::net::IpAddr>() {
        // Only an address of this machine can be bound.
        return ip.is_loopback() || std::net::UdpSocket::bind((ip, 0)).is_ok();
    }
    std::env::var("COMPUTERNAME").is_ok_and(|name| is_name_of_computer(&trimmed, &name))
}

/// Compares a host name, with or without its domain, with the name of this computer. Windows cuts
/// that name to 15 characters.
fn is_name_of_computer(host: &str, computer: &str) -> bool {
    let short = host.split('.').next().unwrap_or_default();
    let computer = computer.trim();
    !computer.is_empty()
        && (short.eq_ignore_ascii_case(computer)
            || (computer.len() == 15
                && short
                    .get(..15)
                    .is_some_and(|start| start.eq_ignore_ascii_case(computer))))
}

/// Maps an optional MS SQL instance name to its Windows Service name (`MSSQLSERVER` or `MSSQL$<Name>`).
/// Returns `None` if `instance_name` contains unexpected/unsafe characters.
#[must_use]
pub fn mssql_windows_service_name(instance_name: Option<&str>) -> Option<String> {
    let Some(raw) = instance_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return Some("MSSQLSERVER".to_string());
    };
    if raw.eq_ignore_ascii_case("MSSQLSERVER") {
        return Some("MSSQLSERVER".to_string());
    }
    if raw.len() > 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    Some(format!("MSSQL${raw}"))
}

/// Validates a Windows service/account identity strictly before passing it to `icacls.exe`.
pub fn validate_windows_account_name(account: &str) -> Result<&str, String> {
    let trimmed = account.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Windows account name must be 1..=128 characters".to_string());
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'\\' | b'$' | b'.' | b'-' | b'_' | b'@' | b' ')
    }) {
        return Err(format!(
            "Windows account name '{trimmed}' contains disallowed characters"
        ));
    }
    Ok(trimmed)
}

const WELL_KNOWN_SYSTEM_ALIASES: &[&str] = &[
    r"nt authority\system",
    "localsystem",
    r".\localsystem",
    "nt-autorität\\system",
    "nt-autorit\u{fffd}t\\system",
    "nt-autoritaet\\system",
    "*s-1-5-18",
    "s-1-5-18",
];
const WELL_KNOWN_LOCAL_SERVICE_ALIASES: &[&str] = &[
    r"nt authority\local service",
    r"nt authority\localservice",
    "localservice",
    "nt-autorität\\lokaler dienst",
    "nt-autorit\u{fffd}t\\lokaler dienst",
    "nt-autoritaet\\lokaler dienst",
    "*s-1-5-19",
    "s-1-5-19",
];
const WELL_KNOWN_NETWORK_SERVICE_ALIASES: &[&str] = &[
    r"nt authority\network service",
    r"nt authority\networkservice",
    "networkservice",
    "nt-autorität\\netzwerkdienst",
    "nt-autorit\u{fffd}t\\netzwerkdienst",
    "nt-autoritaet\\netzwerkdienst",
    "*s-1-5-20",
    "s-1-5-20",
];

fn match_well_known_windows_account(
    raw: &str,
) -> Option<(&'static str, &'static str, &'static [&'static str])> {
    let lower = raw.trim().to_lowercase();
    if WELL_KNOWN_SYSTEM_ALIASES.contains(&lower.as_str()) {
        return Some((
            r"NT AUTHORITY\SYSTEM",
            "*S-1-5-18",
            WELL_KNOWN_SYSTEM_ALIASES,
        ));
    }
    if WELL_KNOWN_LOCAL_SERVICE_ALIASES.contains(&lower.as_str()) {
        return Some((
            r"NT AUTHORITY\LOCAL SERVICE",
            "*S-1-5-19",
            WELL_KNOWN_LOCAL_SERVICE_ALIASES,
        ));
    }
    if WELL_KNOWN_NETWORK_SERVICE_ALIASES.contains(&lower.as_str()) {
        return Some((
            r"NT AUTHORITY\NETWORK SERVICE",
            "*S-1-5-20",
            WELL_KNOWN_NETWORK_SERVICE_ALIASES,
        ));
    }
    None
}

/// Maps well-known Windows built-in service accounts (`SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`,
/// including German localized forms) to locale-independent `icacls.exe` Well-Known SIDs
/// (`*S-1-5-18`, `*S-1-5-19`, `*S-1-5-20`) so grants succeed on non-English Windows Server editions.
/// Virtual service accounts (`NT SERVICE\MSSQLSERVER`, `NT SERVICE\MSSQL$INSTANCE`) and custom
/// domain accounts are returned unchanged.
#[must_use]
pub fn windows_icacls_grant_principal(account: &str) -> String {
    if let Some((_, sid, _)) = match_well_known_windows_account(account) {
        return sid.to_string();
    }
    account.trim().to_string()
}

/// Normalizes a Windows service account name returned by `sc.exe qc` into a canonical ASCII identity
/// (mapping English, German localized, and SID forms of well-known service accounts).
#[must_use]
pub fn normalize_windows_service_account(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((canonical, _, _)) = match_well_known_windows_account(trimmed) {
        return Some(canonical.to_string());
    }
    validate_windows_account_name(trimmed)
        .ok()
        .map(ToString::to_string)
}

/// Extracts `SERVICE_START_NAME` from `sc.exe qc <service>` stdout (language-independent key).
#[must_use]
pub fn parse_sc_qc_service_start_name(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SERVICE_START_NAME") {
            let value = rest.trim_start().strip_prefix(':')?.trim();
            return normalize_windows_service_account(value);
        }
    }
    None
}

/// Parses Windows `icacls.exe <dir>` output and returns `true` only when `account` holds
/// inherited (`(OI)` + `(CI)`) Modify/Full/Write access and NO explicit `DENY` ACE.
/// Matches English, German (`NT-AUTORITÄT\...`, both UTF-8 and OEM CP850 lossy decoding), and
/// Well-Known SID representations for built-in service accounts.
#[must_use]
pub fn parse_icacls_has_modify_for_account(icacls_stdout: &str, account: &str) -> bool {
    let Some(norm) = normalize_windows_service_account(account) else {
        return false;
    };
    let needles: Vec<String> =
        if let Some((_, _, aliases)) = match_well_known_windows_account(&norm) {
            aliases.iter().map(|a| format!("{a}:")).collect()
        } else {
            vec![format!("{}:", norm.to_lowercase())]
        };
    let mut saw_allow = false;
    let mut saw_deny = false;

    for line in icacls_stdout.lines() {
        let lower = line.to_lowercase();
        let matched = needles.iter().find_map(|needle| {
            let pos = lower.find(needle.as_str())?;
            // Ensure we didn't match a suffix of another account name (preceded by start-of-line or space).
            if pos > 0 && !lower.as_bytes()[pos - 1].is_ascii_whitespace() {
                return None;
            }
            Some(&lower[pos + needle.len()..])
        });
        let Some(rest) = matched else {
            continue;
        };
        let perms = rest.trim();
        if perms.contains("(deny)") || perms.contains("(n)") {
            saw_deny = true;
            continue;
        }
        let has_inherit = perms.contains("(oi)") && perms.contains("(ci)");
        let has_write = perms.contains("(f)")
            || perms.contains("(m)")
            || perms.contains("(w)")
            || perms.contains(",w)");
        if has_inherit && has_write {
            saw_allow = true;
        }
    }
    saw_allow && !saw_deny
}

fn effective_acl_perm(entry_rest: &str) -> &str {
    if let Some((_, eff)) = entry_rest.split_once("#effective:") {
        eff.trim()
    } else {
        entry_rest.split_whitespace().next().unwrap_or("").trim()
    }
}

/// Parses Linux `getfacl` output and returns `true` when `user` has effective `rwx` access AND
/// default `rwx` inheritance on a staging directory (or owns it with `user::rwx`).
#[must_use]
pub fn parse_linux_getfacl_has_rwx_for_user(getfacl_stdout: &str, user: &str) -> bool {
    let target = user.trim();
    if target.is_empty() {
        return false;
    }
    let user_prefix = format!("user:{target}:");
    let default_prefix = format!("default:user:{target}:");
    let mut owner_is_user = false;
    let mut owner_rwx = false;
    let mut access_rwx = false;
    let mut default_rwx = false;
    let mut other_rwx = false;

    for raw_line in getfacl_stdout.lines() {
        let line = raw_line.trim();
        if let Some(owner) = line.strip_prefix("# owner:") {
            owner_is_user = owner.trim() == target;
            continue;
        }
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("user::") {
            if effective_acl_perm(rest) == "rwx" {
                owner_rwx = true;
            }
        } else if let Some(rest) = line.strip_prefix(&user_prefix) {
            if effective_acl_perm(rest) == "rwx" {
                access_rwx = true;
            }
        } else if let Some(rest) = line.strip_prefix(&default_prefix) {
            if effective_acl_perm(rest) == "rwx" {
                default_rwx = true;
            }
        } else if let Some(rest) = line.strip_prefix("other::")
            && effective_acl_perm(rest) == "rwx"
        {
            other_rwx = true;
        }
    }

    (owner_is_user && owner_rwx) || (access_rwx && default_rwx) || other_rwx
}

/// Parses Linux `getfacl` output and returns `true` when newly created files (e.g. `.bak`/`.trn`
/// owned by `mssql:mssql`) will inherit read access for `daemon_user` via a default ACL entry.
#[must_use]
pub fn parse_linux_getfacl_has_default_read_for_user(
    getfacl_stdout: &str,
    daemon_user: &str,
) -> bool {
    let target = daemon_user.trim();
    if target.is_empty() {
        return false;
    }
    let default_user_prefix = format!("default:user:{target}:");
    for raw_line in getfacl_stdout.lines() {
        let line = raw_line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(&default_user_prefix) {
            if effective_acl_perm(rest).starts_with('r') {
                return true;
            }
        } else if let Some(rest) = line.strip_prefix("default:other::")
            && effective_acl_perm(rest).starts_with('r')
        {
            return true;
        }
    }
    false
}

/// Builds the Linux `setfacl` entry list granting `rwx` + mask to SQL Server AND preserving
/// read/cleanup access for a separate non-root daemon user (e.g. `db2worm`).
#[must_use]
pub fn linux_staging_acl_spec(account: &str, daemon_user: Option<&str>) -> String {
    let acct = account.trim();
    if let Some(du) = daemon_user
        .map(str::trim)
        .filter(|d| !d.is_empty() && *d != acct && *d != "root")
    {
        format!("u:{du}:rwx,u:{acct}:rwx,m::rwx")
    } else {
        format!("u:{acct}:rwx,m::rwx")
    }
}

/// Parses Linux `getfacl` output on a parent directory (e.g. `/var/lib/db2worm`) and checks
/// whether `user` has at least traverse (`x`) permission to descend into `<parent>/staging`.
#[must_use]
pub fn parse_linux_getfacl_has_traverse_for_user(getfacl_stdout: &str, user: &str) -> bool {
    let target = user.trim();
    if target.is_empty() {
        return false;
    }
    let user_prefix = format!("user:{target}:");
    let mut owner_is_user = false;
    let mut owner_x = false;
    let mut user_x = false;
    let mut other_x = false;

    for raw_line in getfacl_stdout.lines() {
        let line = raw_line.trim();
        if let Some(owner) = line.strip_prefix("# owner:") {
            owner_is_user = owner.trim() == target;
            continue;
        }
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("user::") {
            if effective_acl_perm(rest).ends_with('x') {
                owner_x = true;
            }
        } else if let Some(rest) = line.strip_prefix(&user_prefix) {
            if effective_acl_perm(rest).ends_with('x') {
                user_x = true;
            }
        } else if let Some(rest) = line.strip_prefix("other::")
            && effective_acl_perm(rest).ends_with('x')
        {
            other_x = true;
        }
    }

    (owner_is_user && owner_x) || user_x || other_x
}

#[cfg(windows)]
fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path
    }
}

#[cfg(not(windows))]
fn strip_windows_verbatim(path: PathBuf) -> PathBuf {
    path
}

/// Resolves `path` to an absolute canonical filesystem path using its deepest existing ancestor
/// when the leaf does not exist yet. Fails closed (`None`) on empty paths, dangling symlinks,
/// unresolvable roots, or `..` traversal in a non-existent tail.
fn resolve_canonical_path(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    if let Ok(canon) = std::fs::canonicalize(&abs) {
        return Some(strip_windows_verbatim(canon));
    }

    let comps: Vec<Component<'_>> = abs.components().collect();
    for i in (1..=comps.len()).rev() {
        let prefix: PathBuf = comps[..i].iter().collect();
        if std::fs::symlink_metadata(&prefix).is_ok() {
            let tail = &comps[i..];
            if tail
                .iter()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
            {
                return None;
            }
            let mut resolved = strip_windows_verbatim(std::fs::canonicalize(&prefix).ok()?);
            for comp in tail {
                if let Component::Normal(seg) = comp {
                    resolved.push(seg);
                }
            }
            return Some(resolved);
        }
    }
    None
}

fn normalized_components(path: &Path) -> Vec<String> {
    path.components()
        .map(|c| {
            let raw = c.as_os_str().to_string_lossy();
            if cfg!(windows) {
                raw.to_ascii_lowercase()
            } else {
                raw.into_owned()
            }
        })
        .collect()
}

fn path_eq_or_ancestor(candidate_ancestor: &Path, descendant: &Path) -> bool {
    let anc = normalized_components(candidate_ancestor);
    let desc = normalized_components(descendant);
    !anc.is_empty() && desc.len() >= anc.len() && desc[..anc.len()] == anc[..]
}

fn is_strict_descendant_of(child: &Path, parent: &Path) -> bool {
    let (Some(c), Some(p)) = (
        resolve_canonical_path(child),
        resolve_canonical_path(parent),
    ) else {
        return false;
    };
    let c_parts = normalized_components(&c);
    let p_parts = normalized_components(&p);
    !p_parts.is_empty() && c_parts.len() > p_parts.len() && c_parts[..p_parts.len()] == p_parts[..]
}

/// Enforces that `staging_root` is NEVER `data_dir` itself or an ancestor of `data_dir`
/// after resolving symlinks/junctions and `..` segments, so granting SQL Server write
/// permissions on staging can never expose `secrets.enc.json` / `vault.key`.
#[must_use]
pub fn is_safe_staging_grant_target(staging_root: &Path, data_dir: &Path) -> bool {
    let (Some(s), Some(d)) = (
        resolve_canonical_path(staging_root),
        resolve_canonical_path(data_dir),
    ) else {
        return false;
    };
    !path_eq_or_ancestor(&s, &d)
}

/// Builds the exact copy/paste OS command to grant a local SQL Server service account access
/// ONLY to `staging_root` (keeping `data_dir` / Secret Vault locked down).
#[must_use]
pub fn format_staging_acl_fix_command(
    staging_root: &Path,
    data_dir: &Path,
    account: Option<&str>,
    is_windows: bool,
) -> String {
    let staging_str = staging_root.display();
    if is_windows {
        let acct = account
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(r"NT SERVICE\MSSQLSERVER");
        let principal = windows_icacls_grant_principal(acct);
        format!("icacls \"{staging_str}\" /grant \"{principal}:(OI)(CI)M\"")
    } else {
        let acct = account
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("mssql");
        let spec = linux_staging_acl_spec(acct, (acct != "db2worm").then_some("db2worm"));
        let inside_data = is_strict_descendant_of(staging_root, data_dir)
            || (staging_root.starts_with(data_dir) && staging_root != data_dir);
        if inside_data {
            format!(
                "sudo setfacl -m u:{acct}:--x '{}' && sudo setfacl -m {spec} -d -m {spec} '{staging_str}'",
                data_dir.display()
            )
        } else {
            format!("sudo setfacl -m {spec} -d -m {spec} '{staging_str}'")
        }
    }
}

/// Detects the local OS service account running MS SQL Server without requiring SQL `VIEW SERVER STATE`.
#[must_use]
pub fn detect_local_mssql_service_account(instance_name: Option<&str>) -> Option<String> {
    #[cfg(windows)]
    {
        detect_local_mssql_service_account_windows(instance_name)
    }
    #[cfg(unix)]
    {
        let _ = instance_name;
        detect_local_mssql_service_account_unix()
    }
}

#[cfg(windows)]
fn detect_local_mssql_service_account_windows(instance_name: Option<&str>) -> Option<String> {
    let sys32 = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32");
    let sc_exe = sys32.join("sc.exe");

    let query_account = |svc_name: &str| -> Option<String> {
        let out = std::process::Command::new(&sc_exe)
            .args(["qc", svc_name])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        parse_sc_qc_service_start_name(&stdout)
    };

    let primary = mssql_windows_service_name(instance_name)?;
    if let Some(acct) = query_account(&primary) {
        return Some(acct);
    }

    // If no explicit instance was given and default `MSSQLSERVER` is not installed, check if
    // there is a single unambiguous local named SQL Server instance (`MSSQL$<Name>`).
    if instance_name.is_none_or(|s| s.trim().is_empty())
        && let Ok(out) = std::process::Command::new(&sc_exe)
            .args(["query", "type=", "service", "state=", "all"])
            .output()
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut named: Vec<String> = Vec::new();
        for line in stdout.lines() {
            if let Some(rest) = line.trim().strip_prefix("SERVICE_NAME:") {
                let svc = rest.trim();
                if svc.to_ascii_uppercase().starts_with("MSSQL$") {
                    named.push(svc.to_string());
                }
            }
        }
        if named.len() == 1 {
            return query_account(&named[0]);
        }
    }
    None
}

#[cfg(unix)]
fn current_unix_username() -> Option<String> {
    static CUR_USER: OnceLock<Option<String>> = OnceLock::new();
    CUR_USER
        .get_or_init(|| {
            let out = std::process::Command::new("id").arg("-un").output().ok()?;
            if !out.status.success() {
                return None;
            }
            let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!name.is_empty()).then_some(name)
        })
        .clone()
}

#[cfg(unix)]
fn detect_local_mssql_service_account_unix() -> Option<String> {
    let out = std::process::Command::new("id")
        .args(["-u", "mssql"])
        .output()
        .ok()?;
    out.status.success().then(|| "mssql".to_string())
}

/// Read-only inspection of staging directory ACLs for `doctor` (never mutates permissions).
#[must_use]
pub fn inspect_mssql_staging_acl(
    staging_root: &Path,
    data_dir: &Path,
    instance_name: Option<&str>,
) -> StagingAclStatus {
    if !is_safe_staging_grant_target(staging_root, data_dir) {
        return StagingAclStatus::UnsafeTarget {
            reason: format!(
                "Staging path '{}' overlaps data_dir '{}'; refusing to expose Secret Vault directory",
                staging_root.display(),
                data_dir.display()
            ),
        };
    }

    let Some(account) = detect_local_mssql_service_account(instance_name) else {
        return StagingAclStatus::NotApplicable {
            detail: "No local SQL Server OS service account detected on this host".to_string(),
        };
    };

    #[cfg(windows)]
    {
        inspect_mssql_staging_acl_windows(staging_root, data_dir, &account)
    }
    #[cfg(unix)]
    {
        inspect_mssql_staging_acl_unix(staging_root, data_dir, &account)
    }
}

/// Best-effort automatic provisioning of staging directory ACLs for local MS SQL Server
/// (grants Modify ONLY on `staging_root`, keeping `data_dir` / Secret Vault locked down).
#[must_use]
pub fn ensure_mssql_staging_acl(
    staging_root: &Path,
    data_dir: &Path,
    instance_name: Option<&str>,
) -> StagingAclStatus {
    ensure_mssql_staging_acl_for_operation(staging_root, None, data_dir, instance_name)
}

/// Gives a SQL Server on this host access to a work directory such as `<data_dir>/standby_work`
/// before restore files are written there. Remote servers and servers with their own staging share
/// need no grant. A failure is only logged, because the restore itself reports what it cannot read.
pub(crate) async fn provision_mssql_work_root(
    work_root: &Path,
    data_dir: &Path,
    conn: &crate::jobs::DbmsConnectionConfig,
) {
    if conn.engine != db2worm_core::DatabaseEngine::MsSql
        || conn.sql_server_staging_dir.is_some()
        || !is_local_host(&conn.host)
    {
        return;
    }
    let root = work_root.to_path_buf();
    let dir = data_dir.to_path_buf();
    let instance = conn.instance_name.clone();
    let status = tokio::task::spawn_blocking(move || {
        ensure_mssql_staging_acl(&root, &dir, instance.as_deref())
    })
    .await;
    match status {
        Ok(StagingAclStatus::NeedsManualFix {
            fix_command,
            reason,
            ..
        }) => tracing::warn!(
            work_root = %work_root.display(),
            reason = %reason,
            fix_command = %fix_command,
            "SQL Server may not be able to read the restore work directory"
        ),
        Ok(StagingAclStatus::UnsafeTarget { reason }) => tracing::warn!(
            work_root = %work_root.display(),
            reason = %reason,
            "Skipped the automatic grant for the restore work directory"
        ),
        _ => {}
    }
}

/// Provisions `staging_root` AND, when an already-created per-operation directory (`operation_dir`)
/// exists prior to provisioning default ACLs (e.g. Linux first run on a fresh staging root),
/// grants the required ACL on `operation_dir` as well.
#[must_use]
pub fn ensure_mssql_staging_acl_for_operation(
    staging_root: &Path,
    operation_dir: Option<&Path>,
    data_dir: &Path,
    instance_name: Option<&str>,
) -> StagingAclStatus {
    if !is_safe_staging_grant_target(staging_root, data_dir) {
        return StagingAclStatus::UnsafeTarget {
            reason: format!(
                "Staging path '{}' overlaps data_dir '{}'; refusing to expose Secret Vault directory",
                staging_root.display(),
                data_dir.display()
            ),
        };
    }
    if let Some(op_dir) = operation_dir {
        let same_as_root = resolve_canonical_path(op_dir)
            .zip(resolve_canonical_path(staging_root))
            .is_some_and(|(o, r)| normalized_components(&o) == normalized_components(&r));
        if !is_safe_staging_grant_target(op_dir, data_dir)
            || (!same_as_root && !is_strict_descendant_of(op_dir, staging_root))
        {
            return StagingAclStatus::UnsafeTarget {
                reason: format!(
                    "Operation staging path '{}' is outside staging_root '{}' or overlaps data_dir '{}'",
                    op_dir.display(),
                    staging_root.display(),
                    data_dir.display()
                ),
            };
        }
    }

    // Always re-verify live OS permissions (never skip via an in-process cache): vault operations
    // such as `save_secret()` call `chmod 0700` on `data_dir`, which masks POSIX ACLs on Linux
    // (`user:mssql:--x` -> `#effective:---`) and must be detected and repaired before the next backup.
    if let Err(err) = std::fs::create_dir_all(staging_root) {
        return StagingAclStatus::NeedsManualFix {
            account: detect_local_mssql_service_account(instance_name)
                .unwrap_or_else(|| "SQL Server service".to_string()),
            fix_command: format_staging_acl_fix_command(
                staging_root,
                data_dir,
                None,
                cfg!(windows),
            ),
            reason: format!(
                "Failed to create staging directory '{}': {err}",
                staging_root.display()
            ),
        };
    }

    let Some(account) = detect_local_mssql_service_account(instance_name) else {
        return StagingAclStatus::NotApplicable {
            detail: "No local SQL Server OS service account detected on this host".to_string(),
        };
    };

    #[cfg(windows)]
    let root_status = match inspect_mssql_staging_acl_windows(staging_root, data_dir, &account) {
        StagingAclStatus::NeedsManualFix { .. } => {
            apply_mssql_staging_acl_windows(staging_root, data_dir, &account)
        }
        other => other,
    };
    #[cfg(unix)]
    let root_status = match inspect_mssql_staging_acl_unix(staging_root, data_dir, &account) {
        StagingAclStatus::NeedsManualFix { .. } => {
            apply_mssql_staging_acl_unix(staging_root, data_dir, &account)
        }
        other => other,
    };

    if !matches!(root_status, StagingAclStatus::Ok { .. }) {
        return root_status;
    }

    // If `pipeline.rs` already created the per-operation directory before default ACLs were set on
    // `staging_root`, ensure the operation directory itself grants access immediately too.
    if let Some(op_dir) = operation_dir
        && op_dir.exists()
        && is_strict_descendant_of(op_dir, staging_root)
    {
        #[cfg(windows)]
        let op_status = match inspect_mssql_staging_acl_windows(op_dir, data_dir, &account) {
            StagingAclStatus::NeedsManualFix { .. } => {
                apply_mssql_staging_acl_windows(op_dir, data_dir, &account)
            }
            other => other,
        };
        #[cfg(unix)]
        let op_status = ensure_operation_dir_acl_unix(op_dir, data_dir, &account);
        if !matches!(op_status, StagingAclStatus::Ok { .. }) {
            return op_status;
        }
    }

    root_status
}

#[cfg(windows)]
fn inspect_mssql_staging_acl_windows(
    staging_root: &Path,
    data_dir: &Path,
    account: &str,
) -> StagingAclStatus {
    let fix_cmd = format_staging_acl_fix_command(staging_root, data_dir, Some(account), true);
    if !staging_root.exists() {
        return StagingAclStatus::NeedsManualFix {
            account: account.to_string(),
            fix_command: fix_cmd,
            reason: format!(
                "Staging directory '{}' does not exist yet (will be created and granted Modify for SQL Server on first backup when running as LocalSystem)",
                staging_root.display()
            ),
        };
    }
    let sys32 = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32");
    let out = match std::process::Command::new(sys32.join("icacls.exe"))
        .arg(staging_root)
        .output()
    {
        Ok(o) => o,
        Err(err) => {
            return StagingAclStatus::NeedsManualFix {
                account: account.to_string(),
                fix_command: fix_cmd,
                reason: format!("Unable to inspect ACLs via icacls.exe: {err}"),
            };
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && parse_icacls_has_modify_for_account(&stdout, account) {
        StagingAclStatus::Ok {
            detail: format!(
                "Staging '{}' grants inherited Modify rights to local SQL Server service account",
                staging_root.display()
            ),
        }
    } else {
        StagingAclStatus::NeedsManualFix {
            account: account.to_string(),
            fix_command: fix_cmd,
            reason: format!(
                "Local SQL Server service account lacks inherited Modify rights on staging '{}'",
                staging_root.display()
            ),
        }
    }
}

#[cfg(windows)]
fn apply_mssql_staging_acl_windows(
    staging_root: &Path,
    data_dir: &Path,
    account: &str,
) -> StagingAclStatus {
    let fix_cmd = format_staging_acl_fix_command(staging_root, data_dir, Some(account), true);
    let valid_acct = match validate_windows_account_name(account) {
        Ok(a) => a,
        Err(err) => {
            return StagingAclStatus::NeedsManualFix {
                account: account.to_string(),
                fix_command: fix_cmd,
                reason: err,
            };
        }
    };
    let sys32 = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32");
    let grant_principal = windows_icacls_grant_principal(valid_acct);
    let grant_arg = format!("{grant_principal}:(OI)(CI)M");
    let out = match std::process::Command::new(sys32.join("icacls.exe"))
        .arg(staging_root)
        .arg("/grant")
        .arg(&grant_arg)
        .output()
    {
        Ok(o) => o,
        Err(err) => {
            return StagingAclStatus::NeedsManualFix {
                account: account.to_string(),
                fix_command: fix_cmd,
                reason: format!("Failed to invoke icacls.exe: {err}"),
            };
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return StagingAclStatus::NeedsManualFix {
            account: account.to_string(),
            fix_command: fix_cmd,
            reason: format!(
                "icacls.exe could not grant staging permissions automatically ({stderr})"
            ),
        };
    }
    inspect_mssql_staging_acl_windows(staging_root, data_dir, valid_acct)
}

#[cfg(unix)]
fn inspect_mssql_staging_acl_unix(
    staging_root: &Path,
    data_dir: &Path,
    account: &str,
) -> StagingAclStatus {
    let fix_cmd = format_staging_acl_fix_command(staging_root, data_dir, Some(account), false);
    if !staging_root.exists() {
        return StagingAclStatus::NeedsManualFix {
            account: account.to_string(),
            fix_command: fix_cmd,
            reason: format!(
                "Staging directory '{}' does not exist yet",
                staging_root.display()
            ),
        };
    }

    let getfacl = |path: &Path| -> Option<String> {
        let out = std::process::Command::new("getfacl")
            .args(["-p", "--"])
            .arg(path)
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };

    if let Some(staging_acl) = getfacl(staging_root) {
        let staging_ok = parse_linux_getfacl_has_rwx_for_user(&staging_acl, account);
        let daemon_user = current_unix_username();
        let daemon_read_ok = match daemon_user.as_deref() {
            Some(du) if du != account && du != "root" => {
                parse_linux_getfacl_has_default_read_for_user(&staging_acl, du)
            }
            _ => true,
        };
        let parent_ok = if is_strict_descendant_of(staging_root, data_dir) {
            getfacl(data_dir)
                .map(|p_acl| parse_linux_getfacl_has_traverse_for_user(&p_acl, account))
                .unwrap_or(false)
        } else {
            true
        };
        if staging_ok && daemon_read_ok && parent_ok {
            return StagingAclStatus::Ok {
                detail: format!(
                    "Staging '{}' grants rwx + default inheritance to local '{}' user and preserves daemon read access",
                    staging_root.display(),
                    account
                ),
            };
        }
        return StagingAclStatus::NeedsManualFix {
            account: account.to_string(),
            fix_command: fix_cmd,
            reason: format!(
                "Local '{}' user or daemon read-inheritance ACL missing on staging '{}'",
                account,
                staging_root.display()
            ),
        };
    }

    // Fallback when `getfacl` is not installed: check POSIX mode bits (world-rwx).
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(staging_root)
        && (meta.permissions().mode() & 0o007) == 0o007
    {
        return StagingAclStatus::Ok {
            detail: format!(
                "Staging '{}' is writable (POSIX fallback; install `acl` for fine-grained setfacl)",
                staging_root.display()
            ),
        };
    }
    StagingAclStatus::NeedsManualFix {
        account: account.to_string(),
        fix_command: fix_cmd,
        reason: format!(
            "Cannot verify '{}' write access on '{}' (`getfacl` not installed)",
            account,
            staging_root.display()
        ),
    }
}

#[cfg(unix)]
fn apply_mssql_staging_acl_unix(
    staging_root: &Path,
    data_dir: &Path,
    account: &str,
) -> StagingAclStatus {
    let fix_cmd = format_staging_acl_fix_command(staging_root, data_dir, Some(account), false);
    if is_strict_descendant_of(staging_root, data_dir) {
        let _ = std::process::Command::new("setfacl")
            .args(["-m", &format!("u:{account}:--x"), "--"])
            .arg(data_dir)
            .output();
    }
    let spec = linux_staging_acl_spec(account, current_unix_username().as_deref());
    let out = match std::process::Command::new("setfacl")
        .args(["-m", &spec, "-d", "-m", &spec, "--"])
        .arg(staging_root)
        .output()
    {
        Ok(o) => o,
        Err(err) => {
            return StagingAclStatus::NeedsManualFix {
                account: account.to_string(),
                fix_command: fix_cmd,
                reason: format!("`setfacl` unavailable ({err})"),
            };
        }
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return StagingAclStatus::NeedsManualFix {
            account: account.to_string(),
            fix_command: fix_cmd,
            reason: format!("`setfacl` failed ({stderr})"),
        };
    }
    inspect_mssql_staging_acl_unix(staging_root, data_dir, account)
}

#[cfg(unix)]
fn ensure_operation_dir_acl_unix(
    op_dir: &Path,
    data_dir: &Path,
    account: &str,
) -> StagingAclStatus {
    match inspect_mssql_staging_acl_unix(op_dir, data_dir, account) {
        StagingAclStatus::Ok { detail } => StagingAclStatus::Ok { detail },
        _ => apply_mssql_staging_acl_unix(op_dir, data_dir, account),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn host_service_account_and_safety_helpers_validate_all_cases() {
        assert!(is_local_host("127.0.0.1"));
        assert!(is_local_host("localhost"));
        assert!(is_local_host("."));
        assert!(is_local_host("(local)"));
        assert!(is_local_host("::1"));
        assert!(is_local_host("[::1]"));
        assert!(!is_local_host("100.64.0.10"));
        assert!(!is_local_host("sql.example.invalid"));
        assert!(is_name_of_computer("sql01", "SQL01"));
        assert!(is_name_of_computer("SQL01.corp.example", "SQL01"));
        assert!(is_name_of_computer("warehouse-server-2", "WAREHOUSE-SERVE"));
        assert!(!is_name_of_computer("sql012", "SQL01"));
        assert!(!is_name_of_computer("sql01", ""));
        assert!(!is_local_host("sql.corp.local"));

        assert_eq!(
            mssql_windows_service_name(None).as_deref(),
            Some("MSSQLSERVER")
        );
        assert_eq!(
            mssql_windows_service_name(Some("MSSQLSERVER")).as_deref(),
            Some("MSSQLSERVER")
        );
        assert_eq!(
            mssql_windows_service_name(Some("WAWISERVER")).as_deref(),
            Some("MSSQL$WAWISERVER")
        );
        assert!(mssql_windows_service_name(Some("BAD;whoami")).is_none());

        assert_eq!(
            validate_windows_account_name(r"NT SERVICE\MSSQL$WAWISERVER").unwrap(),
            r"NT SERVICE\MSSQL$WAWISERVER"
        );
        assert!(validate_windows_account_name("").is_err());
        assert!(validate_windows_account_name(r"NT SERVICE\MSSQL&calc").is_err());

        assert_eq!(
            normalize_windows_service_account("LocalSystem").as_deref(),
            Some(r"NT AUTHORITY\SYSTEM")
        );
        assert_eq!(
            normalize_windows_service_account(r"NT Authority\NetworkService").as_deref(),
            Some(r"NT AUTHORITY\NETWORK SERVICE")
        );
        assert_eq!(
            normalize_windows_service_account(r"NT Authority\LocalService").as_deref(),
            Some(r"NT AUTHORITY\LOCAL SERVICE")
        );
        assert!(normalize_windows_service_account("   ").is_none());

        let sc_out = "SERVICE_NAME: MSSQL$WAWISERVER\n        TYPE               : 10  WIN32_OWN_PROCESS\n        SERVICE_START_NAME : NT SERVICE\\MSSQL$WAWISERVER\n";
        assert_eq!(
            parse_sc_qc_service_start_name(sc_out).as_deref(),
            Some(r"NT SERVICE\MSSQL$WAWISERVER")
        );
        assert!(parse_sc_qc_service_start_name("NO_MATCH_HERE").is_none());

        // Security invariant: NEVER allow granting on data_dir itself, an ancestor, `..` traversal,
        // or symlinks/junctions aliasing data_dir or its parent.
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let staging_existing = data_dir.join("staging");
        std::fs::create_dir_all(&staging_existing).unwrap();
        let staging_future = data_dir.join("future_staging");
        let external_staging = dir.path().join("external_staging");

        assert!(is_safe_staging_grant_target(&staging_existing, &data_dir));
        assert!(is_safe_staging_grant_target(&staging_future, &data_dir));
        assert!(is_safe_staging_grant_target(&external_staging, &data_dir));
        assert!(!is_safe_staging_grant_target(&data_dir, &data_dir));
        assert!(!is_safe_staging_grant_target(dir.path(), &data_dir));
        assert!(!is_safe_staging_grant_target(
            &staging_existing.join(".."),
            &data_dir
        ));
        assert!(!is_safe_staging_grant_target(
            &data_dir.join("nonexistent").join(".."),
            &data_dir
        ));
        assert!(!is_safe_staging_grant_target(Path::new(""), &data_dir));
        assert!(!is_safe_staging_grant_target(
            &staging_existing,
            Path::new("")
        ));

        #[cfg(unix)]
        {
            let link_to_vault = data_dir.join("link_vault");
            std::os::unix::fs::symlink(&data_dir, &link_to_vault).unwrap();
            assert!(!is_safe_staging_grant_target(&link_to_vault, &data_dir));

            let link_to_parent = data_dir.join("link_parent");
            std::os::unix::fs::symlink(dir.path(), &link_to_parent).unwrap();
            assert!(!is_safe_staging_grant_target(&link_to_parent, &data_dir));

            let dangling = data_dir.join("dangling_link");
            std::os::unix::fs::symlink(data_dir.join("does_not_exist"), &dangling).unwrap();
            assert!(!is_safe_staging_grant_target(&dangling, &data_dir));
        }

        // Linux ACL spec helper preserves daemon read access for separate non-root daemon users
        assert_eq!(
            linux_staging_acl_spec("mssql", Some("db2worm")),
            "u:db2worm:rwx,u:mssql:rwx,m::rwx"
        );
        assert_eq!(
            linux_staging_acl_spec("mssql", Some("root")),
            "u:mssql:rwx,m::rwx"
        );
        assert_eq!(
            linux_staging_acl_spec("mssql", Some("mssql")),
            "u:mssql:rwx,m::rwx"
        );
        assert_eq!(linux_staging_acl_spec("mssql", None), "u:mssql:rwx,m::rwx");
    }

    #[test]
    fn icacls_and_getfacl_parsers_handle_allow_deny_missing_inherit_and_effective_masks() {
        let ok_icacls = "\
C:\\ProgramData\\DB2WORM\\data\\staging NT SERVICE\\MSSQL$WAWISERVER:(OI)(CI)(M)
                                    NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)
";
        assert!(parse_icacls_has_modify_for_account(
            ok_icacls,
            r"NT SERVICE\MSSQL$WAWISERVER"
        ));
        assert!(parse_icacls_has_modify_for_account(
            ok_icacls,
            "LocalSystem"
        ));
        assert!(!parse_icacls_has_modify_for_account(
            ok_icacls,
            r"NT SERVICE\MSSQLSERVER"
        ));

        // Missing (OI)(CI) inheritance must NOT pass
        let no_inherit = r"C:\staging NT SERVICE\MSSQL$WAWISERVER:(M)";
        assert!(!parse_icacls_has_modify_for_account(
            no_inherit,
            r"NT SERVICE\MSSQL$WAWISERVER"
        ));

        // Explicit DENY overrides allow
        let with_deny = "\
C:\\staging NT SERVICE\\MSSQL$WAWISERVER:(OI)(CI)(M)
            NT SERVICE\\MSSQL$WAWISERVER:(DENY)(W)
";
        assert!(!parse_icacls_has_modify_for_account(
            with_deny,
            r"NT SERVICE\MSSQL$WAWISERVER"
        ));

        // Linux getfacl: allow with default inheritance vs masked #effective:r-x & daemon read inheritance
        let ok_facl = "\
# file: /var/lib/db2worm/staging
# owner: db2worm
# group: db2worm
user::rwx
user:db2worm:rwx
user:mssql:rwx
group::r-x
mask::rwx
other::---
default:user::rwx
default:user:db2worm:rwx
default:user:mssql:rwx
default:mask::rwx
";
        assert!(parse_linux_getfacl_has_rwx_for_user(ok_facl, "mssql"));
        assert!(parse_linux_getfacl_has_rwx_for_user(ok_facl, "db2worm"));
        assert!(!parse_linux_getfacl_has_rwx_for_user(ok_facl, "nobody"));
        assert!(parse_linux_getfacl_has_default_read_for_user(
            ok_facl, "db2worm"
        ));
        assert!(!parse_linux_getfacl_has_default_read_for_user(
            ok_facl, "nobody"
        ));
        assert!(!parse_linux_getfacl_has_default_read_for_user(ok_facl, ""));

        let masked_facl = "\
# owner: db2worm
user::rwx
user:mssql:rwx\t\t#effective:r-x
default:user:db2worm:rwx\t\t#effective:---
default:user:mssql:rwx
";
        assert!(!parse_linux_getfacl_has_rwx_for_user(masked_facl, "mssql"));
        assert!(!parse_linux_getfacl_has_default_read_for_user(
            masked_facl,
            "db2worm"
        ));
        assert!(parse_linux_getfacl_has_default_read_for_user(
            "default:other::r-x\n",
            "db2worm"
        ));

        let parent_facl = "\
# owner: db2worm
user::rwx
user:mssql:--x
other::---
";
        assert!(parse_linux_getfacl_has_traverse_for_user(
            parent_facl,
            "mssql"
        ));
        assert!(parse_linux_getfacl_has_traverse_for_user(
            parent_facl,
            "db2worm"
        ));
        assert!(!parse_linux_getfacl_has_traverse_for_user(
            parent_facl,
            "nobody"
        ));

        // German Windows Server 2019 localized `icacls` output (both UTF-8 & OEM CP850 lossy U+FFFD)
        let german_icacls = "\
C:\\ProgramData\\DB2WORM\\data\\staging NT-AUTORITÄT\\NETZWERKDIENST:(OI)(CI)(M)
                                    NT-AUTORIT\u{fffd}T\\SYSTEM:(I)(OI)(CI)(F)
                                    *S-1-5-19:(OI)(CI)(M)
";
        assert!(parse_icacls_has_modify_for_account(
            german_icacls,
            r"NT AUTHORITY\NETWORK SERVICE"
        ));
        assert!(parse_icacls_has_modify_for_account(
            german_icacls,
            "NetworkService"
        ));
        assert!(parse_icacls_has_modify_for_account(
            german_icacls,
            "LocalSystem"
        ));
        assert!(parse_icacls_has_modify_for_account(
            german_icacls,
            r"NT AUTHORITY\LOCAL SERVICE"
        ));
        assert_eq!(
            windows_icacls_grant_principal(r"NT AUTHORITY\SYSTEM"),
            "*S-1-5-18"
        );
        assert_eq!(
            windows_icacls_grant_principal(r"NT AUTHORITY\LOCAL SERVICE"),
            "*S-1-5-19"
        );
        assert_eq!(
            windows_icacls_grant_principal(r"NT AUTHORITY\NETWORK SERVICE"),
            "*S-1-5-20"
        );
        assert_eq!(
            windows_icacls_grant_principal("NT-AUTORITÄT\\NETZWERKDIENST"),
            "*S-1-5-20"
        );
        assert_eq!(
            windows_icacls_grant_principal(r"NT SERVICE\MSSQL$WAWISERVER"),
            r"NT SERVICE\MSSQL$WAWISERVER"
        );
        let german_deny = "\
C:\\staging NT-AUTORITÄT\\NETZWERKDIENST:(OI)(CI)(M)
            NT-AUTORITÄT\\NETZWERKDIENST:(DENY)(W)
";
        assert!(!parse_icacls_has_modify_for_account(
            german_deny,
            r"NT AUTHORITY\NETWORK SERVICE"
        ));

        // Fix command formatting (Windows double-quoted cmd/SID vs Linux nested vs Linux external)
        assert_eq!(
            format_staging_acl_fix_command(
                Path::new(r"C:\ProgramData\DB2WORM\data\staging"),
                Path::new(r"C:\ProgramData\DB2WORM\data"),
                Some(r"NT SERVICE\MSSQL$WAWISERVER"),
                true,
            ),
            "icacls \"C:\\ProgramData\\DB2WORM\\data\\staging\" /grant \"NT SERVICE\\MSSQL$WAWISERVER:(OI)(CI)M\""
        );
        assert_eq!(
            format_staging_acl_fix_command(
                Path::new(r"C:\ProgramData\DB2WORM\data\staging"),
                Path::new(r"C:\ProgramData\DB2WORM\data"),
                Some(r"NT AUTHORITY\NETWORK SERVICE"),
                true,
            ),
            "icacls \"C:\\ProgramData\\DB2WORM\\data\\staging\" /grant \"*S-1-5-20:(OI)(CI)M\""
        );
        let linux_nested = format_staging_acl_fix_command(
            Path::new("/var/lib/db2worm/staging"),
            Path::new("/var/lib/db2worm"),
            Some("mssql"),
            false,
        );
        assert!(linux_nested.contains("setfacl -m u:mssql:--x '/var/lib/db2worm'"));
        assert!(linux_nested.contains(
            "setfacl -m u:db2worm:rwx,u:mssql:rwx,m::rwx -d -m u:db2worm:rwx,u:mssql:rwx,m::rwx '/var/lib/db2worm/staging'"
        ));
        let linux_ext = format_staging_acl_fix_command(
            Path::new("/mnt/staging"),
            Path::new("/var/lib/db2worm"),
            None,
            false,
        );
        assert_eq!(
            linux_ext,
            "sudo setfacl -m u:db2worm:rwx,u:mssql:rwx,m::rwx -d -m u:db2worm:rwx,u:mssql:rwx,m::rwx '/mnt/staging'"
        );
    }

    #[test]
    fn inspect_and_ensure_refuse_unsafe_vault_overlap_and_run_cleanly() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let staging = data_dir.join("staging");
        let op_dir = staging.join("op_01");
        let outside_op = dir.path().join("outside");

        // Refuse granting on data_dir itself or an op_dir outside staging_root
        assert!(matches!(
            inspect_mssql_staging_acl(&data_dir, &data_dir, None),
            StagingAclStatus::UnsafeTarget { .. }
        ));
        assert!(matches!(
            ensure_mssql_staging_acl(&data_dir, &data_dir, None),
            StagingAclStatus::UnsafeTarget { .. }
        ));
        assert!(matches!(
            ensure_mssql_staging_acl_for_operation(&staging, Some(&outside_op), &data_dir, None),
            StagingAclStatus::UnsafeTarget { .. }
        ));
        assert!(matches!(
            ensure_mssql_staging_acl_for_operation(&staging, Some(&data_dir), &data_dir, None),
            StagingAclStatus::UnsafeTarget { .. }
        ));

        // On non-MSSQL CI hosts this returns NotApplicable; on hosts with local mssql/SQL Server
        // it creates staging and checks/grants cleanly without panicking.
        std::fs::create_dir_all(&op_dir).unwrap();
        let status =
            ensure_mssql_staging_acl_for_operation(&staging, Some(&op_dir), &data_dir, None);
        assert!(!matches!(status, StagingAclStatus::UnsafeTarget { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn unix_staging_acl_inspect_and_apply_cover_missing_and_owned_dirs() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let staging = data_dir.join("staging");
        let op_dir = staging.join("op_precreated");

        let cur_user = current_unix_username().unwrap_or_else(|| "root".to_string());

        // Missing staging dir reports NeedsManualFix
        let missing = inspect_mssql_staging_acl_unix(&staging, &data_dir, &cur_user);
        assert!(matches!(missing, StagingAclStatus::NeedsManualFix { .. }));

        // Existing owned dir + pre-created operation dir cover both root & op ACL helpers
        std::fs::create_dir_all(&op_dir).unwrap();
        let existing = inspect_mssql_staging_acl_unix(&staging, &data_dir, &cur_user);
        assert!(matches!(
            existing,
            StagingAclStatus::Ok { .. } | StagingAclStatus::NeedsManualFix { .. }
        ));
        let applied = apply_mssql_staging_acl_unix(&staging, &data_dir, &cur_user);
        assert!(!matches!(applied, StagingAclStatus::UnsafeTarget { .. }));
        let op_applied = ensure_operation_dir_acl_unix(&op_dir, &data_dir, &cur_user);
        assert!(!matches!(op_applied, StagingAclStatus::UnsafeTarget { .. }));
    }
}
