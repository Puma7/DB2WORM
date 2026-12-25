use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, NaiveDateTime, Utc};
use db2worm_core::{OperationId, atomic_replace_file};
use db2worm_notify::redact_url_for_log;
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::{ConfigError, DaemonConfig, OperatingMode};

/// Subdirectory inside `data_dir` storing automatic timestamped `db2worm.toml` snapshots.
pub const CONFIG_HISTORY_DIR_NAME: &str = "config_history";
/// Maximum number of rotated `db2worm.toml` snapshots kept on disk.
pub const MAX_CONFIG_HISTORY: usize = 10;
/// Maximum allowed config snapshot file size (512 KiB) to guard against malformed inputs.
pub const MAX_CONFIG_SNAPSHOT_BYTES: usize = 512 * 1024;
const MAX_SNAPSHOT_ID_LEN: usize = 96;
const MAX_LCS_DIFF_LINES: usize = 1_500;

static CONFIG_HISTORY_IO_LOCK: Mutex<()> = Mutex::new(());
static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum ConfigHistoryError {
    #[error("Invalid config snapshot ID: {0}")]
    InvalidId(String),

    #[error("Config snapshot not found: {0}")]
    NotFound(String),

    #[error("No config snapshots available for rollback")]
    EmptyHistory,

    #[error("Config snapshot exceeds maximum allowed size ({MAX_CONFIG_SNAPSHOT_BYTES} bytes)")]
    TooLarge,

    #[error("Config history I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Config snapshot failed validation: {0}")]
    Config(#[from] ConfigError),

    #[error("Config snapshot TOML parse failed: {0}")]
    TomlParse(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigSnapshotMeta {
    pub id: String,
    pub created_at_utc: DateTime<Utc>,
    pub reason: String,
    pub size_bytes: u64,
    pub sha256_prefix: String,
}

#[derive(Debug, Clone)]
pub struct ConfigRollbackOutcome {
    pub snapshot: ConfigSnapshotMeta,
    pub restored_config: DaemonConfig,
    pub pre_rollback_snapshot_saved: bool,
    /// Set when the snapshot carried a different operating mode and the live mode was kept.
    pub mode_preserved: Option<OperatingMode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigDiffKind {
    Context,
    Added,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigDiffLine {
    pub kind: ConfigDiffKind,
    pub line: String,
}

#[must_use]
pub fn config_history_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_HISTORY_DIR_NAME)
}

/// Renders a `DaemonConfig` as pretty TOML with webhook/DMS/S3/Telegram URLs redacted and
/// in-memory secret fields cleared (Single Source of Truth for Web UI previews and diffs).
#[must_use]
pub fn redact_config_for_display(cfg: &DaemonConfig) -> String {
    let mut redacted = cfg.clone();
    redacted.storage.s3_endpoint = redacted
        .storage
        .s3_endpoint
        .as_deref()
        .map(redact_url_for_log);
    redacted.notify.webhook_urls = redacted
        .notify
        .webhook_urls
        .iter()
        .map(|u| redact_url_for_log(u))
        .collect();
    redacted.notify.dead_man_switch_url = redacted
        .notify
        .dead_man_switch_url
        .as_deref()
        .map(redact_url_for_log);
    if let Some(ref mut smtp) = redacted.notify.smtp {
        smtp.password = None;
    }
    if let Some(ref mut tg) = redacted.notify.telegram {
        tg.bot_token = None;
        tg.api_base_url = tg.api_base_url.as_deref().map(redact_url_for_log);
    }
    for job in &mut redacted.jobs {
        job.notifications.dead_man_switch_url = job
            .notifications
            .dead_man_switch_url
            .as_deref()
            .map(redact_url_for_log);
    }
    redacted
        .to_pretty_toml()
        .unwrap_or_else(|e| format!("# error rendering config: {e}"))
}

/// Validates a snapshot identifier to guarantee strict path-traversal resistance.
pub fn validate_snapshot_id(raw: &str) -> Result<String, ConfigHistoryError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SNAPSHOT_ID_LEN
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ConfigHistoryError::InvalidId(trimmed.to_string()));
    }
    Ok(trimmed.to_string())
}

fn sanitize_reason_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(32));
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 28 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "save".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sha256_hex_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Formats a TOML parse failure using ONLY its byte span (never source excerpts or values)
/// so malformed secret-bearing lines (e.g. webhook URLs) can never leak into logs or errors.
fn sanitize_toml_parse_error(err: &toml::de::Error) -> String {
    match err.span() {
        Some(span) => format!(
            "TOML syntax or schema error at bytes {}..{}",
            span.start, span.end
        ),
        None => "TOML syntax or schema error".to_string(),
    }
}

fn parse_snapshot_meta_from_stem(
    stem: &str,
    size_bytes: u64,
    bytes: &[u8],
) -> Option<ConfigSnapshotMeta> {
    // Expected format: `<YYYYMMDDTHHMMSSZ>_<ulid8>_<reason>`
    let mut parts = stem.splitn(3, '_');
    let ts_raw = parts.next()?;
    let _nonce = parts.next()?;
    let reason = parts.next().unwrap_or("save").to_string();
    let naive = NaiveDateTime::parse_from_str(ts_raw, "%Y%m%dT%H%M%SZ").ok()?;
    let created_at_utc = naive.and_utc();
    let sha_full = sha256_hex_bytes(bytes);
    Some(ConfigSnapshotMeta {
        id: stem.to_string(),
        created_at_utc,
        reason,
        size_bytes,
        sha256_prefix: sha_full[..12].to_string(),
    })
}

fn ensure_private_history_dir(dir: &Path) -> Result<(), ConfigHistoryError> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private_snapshot_atomic(dest: &Path, data: &[u8]) -> Result<(), ConfigHistoryError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_history_dir(parent)?;
    let tmp = parent.join(format!(".cfg-snap-{}.tmp", OperationId::new()));
    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?
        };
        #[cfg(not(unix))]
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(ConfigHistoryError::Io(err));
    }
    #[cfg(windows)]
    if let Err(err) = crate::secrets::restrict_windows_file_acl(&tmp) {
        tracing::warn!(
            path = %tmp.display(),
            error = %err,
            "Failed applying restricted Windows ACL to config history snapshot"
        );
    }
    if let Err(err) = atomic_replace_file(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(ConfigHistoryError::Io(err));
    }
    Ok(())
}

fn read_snapshot_file_bounded(path: &Path) -> Result<Vec<u8>, ConfigHistoryError> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_CONFIG_SNAPSHOT_BYTES as u64 {
        return Err(ConfigHistoryError::TooLarge);
    }
    let bytes = std::fs::read(path)?;
    if bytes.len() > MAX_CONFIG_SNAPSHOT_BYTES {
        return Err(ConfigHistoryError::TooLarge);
    }
    Ok(bytes)
}

fn list_snapshots_unlocked(data_dir: &Path) -> Result<Vec<ConfigSnapshotMeta>, ConfigHistoryError> {
    let dir = config_history_dir(data_dir);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Some(stem) = name.strip_suffix(".toml") else {
            continue;
        };
        if validate_snapshot_id(stem).is_err() {
            continue;
        }
        entries.push((stem.to_string(), path));
    }
    // Sort newest-first by `<YYYYMMDDTHHMMSSZ>_<ulid>_<reason>` stem (chronological + monotonic ULID).
    entries.sort_by(|a, b| b.0.cmp(&a.0));

    let mut metas = Vec::with_capacity(entries.len());
    for (stem, path) in entries {
        if let Ok(bytes) = read_snapshot_file_bounded(&path)
            && let Some(meta) = parse_snapshot_meta_from_stem(&stem, bytes.len() as u64, &bytes)
        {
            metas.push(meta);
        }
    }
    Ok(metas)
}

/// Captures a snapshot of the existing on-disk `config_path` into `<data_dir>/config_history/`
/// BEFORE overwriting it, rotating to keep at most [`MAX_CONFIG_HISTORY`] (10) snapshots.
///
/// Returns `Ok(None)` when `config_path` does not exist yet or when its exact bytes are already
/// identical to the most recent snapshot (avoiding redundant duplicates).
pub fn capture_config_snapshot(
    data_dir: &Path,
    config_path: &Path,
    reason: &str,
) -> Result<Option<ConfigSnapshotMeta>, ConfigHistoryError> {
    let _guard = CONFIG_HISTORY_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    capture_config_snapshot_unlocked(data_dir, config_path, reason, None)
}

/// Same as [`capture_config_snapshot`], additionally skipping snapshot creation when the current
/// on-disk config already matches `next_toml_preview` byte-for-byte (no-op saves).
pub fn capture_config_snapshot_if_changed(
    data_dir: &Path,
    config_path: &Path,
    next_toml: &str,
    reason: &str,
) -> Result<Option<ConfigSnapshotMeta>, ConfigHistoryError> {
    let _guard = CONFIG_HISTORY_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    capture_config_snapshot_unlocked(data_dir, config_path, reason, Some(next_toml.as_bytes()))
}

fn capture_config_snapshot_unlocked(
    data_dir: &Path,
    config_path: &Path,
    reason: &str,
    next_bytes: Option<&[u8]>,
) -> Result<Option<ConfigSnapshotMeta>, ConfigHistoryError> {
    if !config_path.is_file() {
        return Ok(None);
    }
    let current_bytes = read_snapshot_file_bounded(config_path)?;
    if current_bytes.is_empty() {
        return Ok(None);
    }
    if let Some(next) = next_bytes
        && current_bytes == next
    {
        return Ok(None);
    }
    let current_text = String::from_utf8(current_bytes.clone())
        .map_err(|_| ConfigHistoryError::TomlParse("config file is not valid UTF-8".to_string()))?;
    // Only archive syntactically valid `DaemonConfig` TOML so rollback targets are always parseable.
    let _: DaemonConfig = toml::from_str(&current_text)
        .map_err(|e| ConfigHistoryError::TomlParse(sanitize_toml_parse_error(&e)))?;

    let existing = list_snapshots_unlocked(data_dir)?;
    let current_sha = sha256_hex_bytes(&current_bytes);
    if let Some(latest) = existing.first() {
        let latest_path = config_history_dir(data_dir).join(format!("{}.toml", latest.id));
        if let Ok(latest_bytes) = read_snapshot_file_bounded(&latest_path)
            && sha256_hex_bytes(&latest_bytes) == current_sha
        {
            return Ok(None);
        }
    }

    let now = Utc::now();
    let op = OperationId::new().to_string();
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed) % 1_000_000;
    let ulid_ts = op.get(..10).unwrap_or(op.as_str());
    let ulid_rand = op.get(10..16).unwrap_or("");
    let nonce = format!("{ulid_ts}{seq:06}{ulid_rand}");
    let reason_slug = sanitize_reason_slug(reason);
    let id = format!("{}_{}_{}", now.format("%Y%m%dT%H%M%SZ"), nonce, reason_slug);
    let dest = config_history_dir(data_dir).join(format!("{id}.toml"));
    write_private_snapshot_atomic(&dest, &current_bytes)?;

    // Prune oldest snapshots beyond `MAX_CONFIG_HISTORY`.
    let after = list_snapshots_unlocked(data_dir)?;
    for stale in after.iter().skip(MAX_CONFIG_HISTORY) {
        let stale_path = config_history_dir(data_dir).join(format!("{}.toml", stale.id));
        let _ = std::fs::remove_file(stale_path);
    }

    Ok(Some(ConfigSnapshotMeta {
        id,
        created_at_utc: now,
        reason: reason_slug,
        size_bytes: current_bytes.len() as u64,
        sha256_prefix: current_sha[..12].to_string(),
    }))
}

/// Lists all valid config snapshots in `<data_dir>/config_history/`, newest first.
pub fn list_config_snapshots(
    data_dir: &Path,
) -> Result<Vec<ConfigSnapshotMeta>, ConfigHistoryError> {
    let _guard = CONFIG_HISTORY_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    list_snapshots_unlocked(data_dir)
}

/// Loads and parses a specific snapshot by ID, returning `(meta, raw_toml, parsed_config)`.
pub fn load_config_snapshot(
    data_dir: &Path,
    id: &str,
) -> Result<(ConfigSnapshotMeta, String, DaemonConfig), ConfigHistoryError> {
    let _guard = CONFIG_HISTORY_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    load_config_snapshot_unlocked(data_dir, id)
}

fn load_config_snapshot_unlocked(
    data_dir: &Path,
    id: &str,
) -> Result<(ConfigSnapshotMeta, String, DaemonConfig), ConfigHistoryError> {
    let clean_id = validate_snapshot_id(id)?;
    let path = config_history_dir(data_dir).join(format!("{clean_id}.toml"));
    if !path.is_file() {
        return Err(ConfigHistoryError::NotFound(clean_id));
    }
    let bytes = read_snapshot_file_bounded(&path)?;
    let raw = String::from_utf8(bytes.clone()).map_err(|_| {
        ConfigHistoryError::TomlParse("snapshot file is not valid UTF-8".to_string())
    })?;
    let parsed: DaemonConfig = toml::from_str(&raw)
        .map_err(|e| ConfigHistoryError::TomlParse(sanitize_toml_parse_error(&e)))?;
    let meta =
        parse_snapshot_meta_from_stem(&clean_id, bytes.len() as u64, &bytes).unwrap_or_else(|| {
            ConfigSnapshotMeta {
                id: clean_id.clone(),
                created_at_utc: Utc::now(),
                reason: "snapshot".to_string(),
                size_bytes: bytes.len() as u64,
                sha256_prefix: sha256_hex_bytes(&bytes)[..12].to_string(),
            }
        });
    Ok((meta, raw, parsed))
}

/// Computes a concise line-by-line unified diff transforming `current_toml` into `target_toml`.
/// Uses exact LCS dynamic programming for normal configs and falls back safely to a linear diff
/// if either document exceeds [`MAX_LCS_DIFF_LINES`] lines.
#[must_use]
pub fn diff_toml_texts(current_toml: &str, target_toml: &str) -> Vec<ConfigDiffLine> {
    let a: Vec<&str> = current_toml.lines().collect();
    let b: Vec<&str> = target_toml.lines().collect();

    if a.len() > MAX_LCS_DIFF_LINES || b.len() > MAX_LCS_DIFF_LINES {
        let mut out = Vec::with_capacity(a.len() + b.len());
        for line in a {
            out.push(ConfigDiffLine {
                kind: ConfigDiffKind::Removed,
                line: line.to_string(),
            });
        }
        for line in b {
            out.push(ConfigDiffLine {
                kind: ConfigDiffKind::Added,
                line: line.to_string(),
            });
        }
        return out;
    }

    let n = a.len();
    let m = b.len();
    let cols = m + 1;
    let mut dp = vec![0u32; (n + 1) * cols];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * cols + j] = if a[i] == b[j] {
                dp[(i + 1) * cols + (j + 1)] + 1
            } else {
                dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
            };
        }
    }

    let mut full = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            full.push(ConfigDiffLine {
                kind: ConfigDiffKind::Context,
                line: a[i].to_string(),
            });
            i += 1;
            j += 1;
        } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
            full.push(ConfigDiffLine {
                kind: ConfigDiffKind::Removed,
                line: a[i].to_string(),
            });
            i += 1;
        } else {
            full.push(ConfigDiffLine {
                kind: ConfigDiffKind::Added,
                line: b[j].to_string(),
            });
            j += 1;
        }
    }
    while i < n {
        full.push(ConfigDiffLine {
            kind: ConfigDiffKind::Removed,
            line: a[i].to_string(),
        });
        i += 1;
    }
    while j < m {
        full.push(ConfigDiffLine {
            kind: ConfigDiffKind::Added,
            line: b[j].to_string(),
        });
        j += 1;
    }
    full
}

/// Computes a redacted unified diff showing what rolling back from `current_cfg` to snapshot `id`
/// will change (`-` lines removed from current config, `+` lines restored from snapshot).
pub fn build_redacted_rollback_diff(
    data_dir: &Path,
    current_cfg: &DaemonConfig,
    id: &str,
) -> Result<(ConfigSnapshotMeta, Vec<ConfigDiffLine>, bool), ConfigHistoryError> {
    let (meta, _raw, mut target_cfg) = load_config_snapshot(data_dir, id)?;
    let _ = keep_operating_mode(current_cfg, &mut target_cfg);
    let current_redacted = redact_config_for_display(current_cfg);
    let target_redacted = redact_config_for_display(&target_cfg);
    let lines = diff_toml_texts(&current_redacted, &target_redacted);
    let has_changes = lines.iter().any(|l| l.kind != ConfigDiffKind::Context);
    Ok((meta, lines, has_changes))
}

/// A rollback keeps the operating mode, and with it the confirmation that the recovery key is saved:
/// production needs it, and a snapshot from before the switch does not have it yet.
fn keep_operating_mode(live: &DaemonConfig, restored: &mut DaemonConfig) -> Option<OperatingMode> {
    if live.mode == restored.mode {
        return None;
    }
    restored.mode = live.mode;
    restored.recovery_key_confirmed |= live.recovery_key_confirmed;
    Some(live.mode)
}

/// The chosen snapshot, or the newest one without an ID.
fn rollback_target_id(data_dir: &Path, id: Option<&str>) -> Result<String, ConfigHistoryError> {
    match id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => validate_snapshot_id(explicit),
        None => Ok(list_snapshots_unlocked(data_dir)?
            .into_iter()
            .next()
            .ok_or(ConfigHistoryError::EmptyHistory)?
            .id),
    }
}

/// The configuration that [`rollback_config_to_snapshot`] would restore, without changing anything.
pub fn load_rollback_target(
    data_dir: &Path,
    id: Option<&str>,
) -> Result<DaemonConfig, ConfigHistoryError> {
    let _guard = CONFIG_HISTORY_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let target_id = rollback_target_id(data_dir, id)?;
    let (_, _, config) = load_config_snapshot_unlocked(data_dir, &target_id)?;
    Ok(config)
}

/// Validates snapshot `id` (or the latest snapshot if `None`), saves the current on-disk
/// `db2worm.toml` as a `"pre-rollback"` snapshot so even rollbacks are reversible, and atomically
/// writes the restored `DaemonConfig` back to `config_path`.
///
/// If the live `db2worm.toml` is syntactically broken (emergency CLI rescue), rollback still
/// proceeds with `pre_rollback_snapshot_saved = false`. Any I/O error while saving the
/// `pre-rollback` snapshot fails closed BEFORE overwriting a valid live config.
pub fn rollback_config_to_snapshot(
    data_dir: &Path,
    config_path: &Path,
    id: Option<&str>,
) -> Result<ConfigRollbackOutcome, ConfigHistoryError> {
    let _guard = CONFIG_HISTORY_IO_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let target_id = rollback_target_id(data_dir, id)?;

    // Load & semantically validate the target snapshot BEFORE touching the live `db2worm.toml`.
    let (meta, _raw, mut restored_cfg) = load_config_snapshot_unlocked(data_dir, &target_id)?;
    // A rollback never switches the operating mode: TEST -> PRODUCTION must pass the guided cutover,
    // and PRODUCTION -> TEST would silently stop DIFF/LOG backups. An unreadable live config
    // (emergency rescue) keeps the snapshot's mode.
    let mode_preserved = match DaemonConfig::load_unvalidated(config_path) {
        Ok(live) => keep_operating_mode(&live, &mut restored_cfg),
        Err(_) => None,
    };
    restored_cfg.validate()?;

    // Snapshot the current config as `pre-rollback` so the rollback itself can be undone.
    // Allow emergency rollback when live `db2worm.toml` is broken TOML, but fail closed on
    // I/O errors so a valid live config is never overwritten without preserving an undo copy.
    let restored_toml = restored_cfg.to_pretty_toml()?;
    let pre_rollback_snapshot_saved = match capture_config_snapshot_unlocked(
        data_dir,
        config_path,
        "pre-rollback",
        Some(restored_toml.as_bytes()),
    ) {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(ConfigHistoryError::TomlParse(_)) => false,
        Err(err) => return Err(err),
    };

    restored_cfg.save(config_path)?;
    Ok(ConfigRollbackOutcome {
        snapshot: meta,
        restored_config: restored_cfg,
        pre_rollback_snapshot_saved,
        mode_preserved,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn sample_cfg(data_dir: &Path, server_name: &str, worm_days: u32) -> DaemonConfig {
        let mut cfg = DaemonConfig {
            data_dir: data_dir.to_path_buf(),
            ..Default::default()
        };
        cfg.server.server_name = server_name.to_string();
        cfg.storage.worm_lock_days = worm_days;
        cfg.storage.retention_days = worm_days.max(35);
        cfg
    }

    #[test]
    fn snapshot_capture_dedup_rotation_diff_and_reversible_rollback_work() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let cfg_path = dir.path().join("db2worm.toml");

        // No file yet -> Ok(None)
        assert!(
            capture_config_snapshot(&data_dir, &cfg_path, "initial")
                .unwrap()
                .is_none()
        );
        assert!(list_config_snapshots(&data_dir).unwrap().is_empty());

        // Write v1 and capture snapshot before saving v2
        let v1 = sample_cfg(&data_dir, "sql-prod-01", 30);
        v1.save(&cfg_path).unwrap();
        let snap1 = capture_config_snapshot(&data_dir, &cfg_path, "settings save")
            .unwrap()
            .expect("first snapshot must be captured");
        assert_eq!(snap1.reason, "settings-save");
        assert_eq!(snap1.sha256_prefix.len(), 12);

        // Identical config must NOT produce a duplicate snapshot
        assert!(
            capture_config_snapshot(&data_dir, &cfg_path, "dup-save")
                .unwrap()
                .is_none()
        );
        // No-op `capture_config_snapshot_if_changed` skips when target matches current bytes
        let v1_toml = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(
            capture_config_snapshot_if_changed(&data_dir, &cfg_path, &v1_toml, "noop")
                .unwrap()
                .is_none()
        );

        // Mutate config 12 times to verify MAX_CONFIG_HISTORY = 10 rotation cap
        for i in 2..=13u32 {
            let next = sample_cfg(&data_dir, &format!("sql-prod-{i:02}"), 30 + i);
            let next_toml = next.to_pretty_toml().unwrap();
            let _ = capture_config_snapshot_if_changed(
                &data_dir,
                &cfg_path,
                &next_toml,
                &format!("change-{i}"),
            )
            .unwrap();
            next.save(&cfg_path).unwrap();
        }
        let snaps = list_config_snapshots(&data_dir).unwrap();
        assert_eq!(snaps.len(), MAX_CONFIG_HISTORY);
        // Newest snapshot is change-13 (which captured v12 right before saving v13)
        assert_eq!(snaps[0].reason, "change-13");

        // Diff between current (v13) and oldest kept snapshot shows changes & redacts webhook URLs
        let mut live_v13 = DaemonConfig::load(&cfg_path).unwrap();
        live_v13.notify.webhook_urls = vec!["https://hooks.example.test/services/SECRET123".into()];
        let (diff_meta, diff_lines, has_changes) =
            build_redacted_rollback_diff(&data_dir, &live_v13, &snaps[0].id).unwrap();
        assert_eq!(diff_meta.id, snaps[0].id);
        assert!(has_changes);
        assert!(diff_lines.iter().any(|l| l.kind == ConfigDiffKind::Removed));
        assert!(diff_lines.iter().any(|l| l.kind == ConfigDiffKind::Added));
        assert!(
            !diff_lines.iter().any(|l| l.line.contains("SECRET123")),
            "redacted diff preview must never leak webhook URL paths/tokens"
        );

        // Rollback to latest snapshot (v12) restores sql-prod-12 AND records a `pre-rollback` snapshot of v13
        let rb = rollback_config_to_snapshot(&data_dir, &cfg_path, None).unwrap();
        assert_eq!(rb.snapshot.id, snaps[0].id);
        assert!(rb.pre_rollback_snapshot_saved);
        assert_eq!(rb.restored_config.server.server_name, "sql-prod-12");
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().server.server_name,
            "sql-prod-12"
        );
        let after_rb = list_config_snapshots(&data_dir).unwrap();
        assert_eq!(after_rb.len(), MAX_CONFIG_HISTORY);
        assert_eq!(after_rb[0].reason, "pre-rollback");

        // Rolling back again with None undoes the rollback back to sql-prod-13!
        let undone = rollback_config_to_snapshot(&data_dir, &cfg_path, None).unwrap();
        assert!(undone.pre_rollback_snapshot_saved);
        assert_eq!(undone.restored_config.server.server_name, "sql-prod-13");
    }

    #[test]
    fn rollback_never_switches_operating_mode_but_rescue_of_broken_config_does() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let cfg_path = dir.path().join("db2worm.toml");
        let mut old = sample_cfg(&data_dir, "old-server", 30);
        old.mode = OperatingMode::Test;
        old.save(&cfg_path).unwrap();
        let snap = capture_config_snapshot(&data_dir, &cfg_path, "settings save")
            .unwrap()
            .unwrap();
        let mut live = sample_cfg(&data_dir, "live-server", 30);
        live.mode = OperatingMode::Production;
        live.encrypt_archives = false;
        live.save(&cfg_path).unwrap();
        // The restored config must be valid in the preserved Production mode.
        let err = rollback_config_to_snapshot(&data_dir, &cfg_path, Some(&snap.id));
        assert!(
            matches!(err, Err(ConfigHistoryError::Config(_))),
            "encrypted Production without a confirmed recovery key must stay rejected"
        );
        assert_eq!(DaemonConfig::load(&cfg_path).unwrap().mode, live.mode);

        old.encrypt_archives = false;
        old.save(&cfg_path).unwrap();
        let plain = capture_config_snapshot(&data_dir, &cfg_path, "settings save")
            .unwrap()
            .unwrap();
        live.save(&cfg_path).unwrap();
        let kept = rollback_config_to_snapshot(&data_dir, &cfg_path, Some(&plain.id)).unwrap();
        assert_eq!(kept.mode_preserved, Some(OperatingMode::Production));
        assert_eq!(kept.restored_config.server.server_name, "old-server");
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().mode,
            OperatingMode::Production
        );

        std::fs::write(&cfg_path, "not [ toml").unwrap();
        let rescued = rollback_config_to_snapshot(&data_dir, &cfg_path, Some(&plain.id)).unwrap();
        assert_eq!(rescued.mode_preserved, None);
        assert_eq!(rescued.restored_config.mode, OperatingMode::Test);
        let unchanged = rollback_config_to_snapshot(&data_dir, &cfg_path, Some(&plain.id)).unwrap();
        assert_eq!(unchanged.mode_preserved, None);
    }

    #[test]
    fn snapshot_validation_blocks_path_traversal_and_corrupt_rollback_targets() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let cfg_path = dir.path().join("db2worm.toml");
        let live = sample_cfg(&data_dir, "intact-server", 30);
        live.save(&cfg_path).unwrap();

        for bad in [
            "",
            "   ",
            "../secrets.enc.json",
            "foo/bar",
            r"foo\bar",
            ".hidden",
            "a..b",
            "bad id with spaces",
            &"x".repeat(MAX_SNAPSHOT_ID_LEN + 1),
        ] {
            assert!(
                matches!(
                    validate_snapshot_id(bad),
                    Err(ConfigHistoryError::InvalidId(_))
                ),
                "expected InvalidId for {bad:?}"
            );
        }

        assert!(matches!(
            rollback_config_to_snapshot(&data_dir, &cfg_path, None),
            Err(ConfigHistoryError::EmptyHistory)
        ));
        assert!(matches!(
            load_config_snapshot(&data_dir, "20261221T000000Z_0123456789_missing"),
            Err(ConfigHistoryError::NotFound(_))
        ));

        // Corrupt snapshot file must be rejected BEFORE touching live db2worm.toml, and its
        // error message must NEVER echo raw secret-bearing lines from the broken TOML!
        let hist_dir = config_history_dir(&data_dir);
        std::fs::create_dir_all(&hist_dir).unwrap();
        let bad_id = "20261221T010203Z_0123456789_corrupt";
        std::fs::write(
            hist_dir.join(format!("{bad_id}.toml")),
            "webhook_urls = \"https://hooks.example/SECRET_LEAK_TOKEN\" [broken",
        )
        .unwrap();
        let corrupt_err = rollback_config_to_snapshot(&data_dir, &cfg_path, Some(bad_id))
            .expect_err("corrupt snapshot must fail");
        assert!(matches!(corrupt_err, ConfigHistoryError::TomlParse(_)));
        assert!(
            !corrupt_err.to_string().contains("SECRET_LEAK_TOKEN"),
            "TOML parse error must never echo source excerpts"
        );
        // Live config remains completely untouched!
        assert_eq!(
            DaemonConfig::load(&cfg_path).unwrap().server.server_name,
            "intact-server"
        );
    }

    #[test]
    fn config_history_redaction_bounds_diff_and_emergency_rescue_branches() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let cfg_path = dir.path().join("db2worm.toml");

        // 1. `redact_config_for_display` clears SMTP/Telegram secrets and redacts S3/DMS/job/Telegram URLs.
        let mut rich = sample_cfg(&data_dir, "rich-server", 30);
        rich.storage.s3_endpoint = Some("https://user:s3pass@s3.example.test/bucket?tok=9".into());
        rich.notify.dead_man_switch_url =
            Some("https://hc.example.test/ping/SECRET-DMS-TOKEN".into());
        rich.notify.smtp = Some(db2worm_notify::SmtpConfig {
            host: "smtp.example.test".into(),
            port: 587,
            username: "alerts".into(),
            password: Some(db2worm_core::SecretString::new("SMTP_SECRET_PW")),
            from: "alerts@example.test".into(),
            to: vec!["ops@example.test".into()],
            tls_mode: db2worm_notify::SmtpTlsMode::Auto,
        });
        rich.notify.telegram = Some(db2worm_notify::TelegramConfig {
            chat_id: "-100123456".into(),
            bot_token_env: "DB2WORM_TELEGRAM_BOT_TOKEN".into(),
            bot_token: Some(db2worm_core::SecretString::new("TG_BOT_SECRET")),
            api_base_url: Some("https://tg.example.test/bot/SECRET_TG_PATH".into()),
        });
        let mut job = crate::jobs::BackupJobConfig::default();
        job.notifications.dead_man_switch_url =
            Some("https://dms.example.test/job/SECRET-JOB-TOKEN".into());
        rich.jobs.push(job);

        let rendered = redact_config_for_display(&rich);
        for leaked in [
            "s3pass",
            "SECRET-DMS-TOKEN",
            "SMTP_SECRET_PW",
            "TG_BOT_SECRET",
            "SECRET_TG_PATH",
            "SECRET-JOB-TOKEN",
        ] {
            assert!(
                !rendered.contains(leaked),
                "redacted config must never expose {leaked}"
            );
        }

        // 2. `sanitize_reason_slug` handles symbols-only and >28-char reasons cleanly.
        assert_eq!(sanitize_reason_slug("   ---!!!   "), "save");
        let long_slug =
            sanitize_reason_slug("A very long operator change description beyond limit");
        assert!(long_slug.len() <= 28 && !long_slug.ends_with('-'));

        // 3. `capture_config_snapshot`: empty file -> Ok(None), non-UTF8 -> TomlParse,
        //    corrupt TOML -> TomlParse, oversized file -> TooLarge.
        std::fs::write(&cfg_path, "").unwrap();
        assert!(
            capture_config_snapshot(&data_dir, &cfg_path, "empty")
                .unwrap()
                .is_none()
        );

        std::fs::write(&cfg_path, [0xff, 0xfe, 0xfd]).unwrap();
        assert!(matches!(
            capture_config_snapshot(&data_dir, &cfg_path, "non-utf8"),
            Err(ConfigHistoryError::TomlParse(_))
        ));

        std::fs::write(&cfg_path, "bind_addr = [unterminated").unwrap();
        assert!(matches!(
            capture_config_snapshot(&data_dir, &cfg_path, "corrupt"),
            Err(ConfigHistoryError::TomlParse(_))
        ));

        std::fs::write(&cfg_path, vec![b' '; MAX_CONFIG_SNAPSHOT_BYTES + 1]).unwrap();
        assert!(matches!(
            capture_config_snapshot(&data_dir, &cfg_path, "too-big"),
            Err(ConfigHistoryError::TooLarge)
        ));

        // 4. `list_config_snapshots` ignores subdirs, dotfiles, non-.toml files, invalid IDs,
        //    and oversized files; `load_config_snapshot` handles non-UTF8 and custom stems.
        let valid_cfg = sample_cfg(&data_dir, "rescue-source", 30);
        valid_cfg.save(&cfg_path).unwrap();
        let snap = capture_config_snapshot(&data_dir, &cfg_path, "baseline")
            .unwrap()
            .expect("baseline snapshot");

        let hist_dir = config_history_dir(&data_dir);
        std::fs::create_dir_all(hist_dir.join("nested_subdir")).unwrap();
        std::fs::write(hist_dir.join(".hidden.toml"), "ignored").unwrap();
        std::fs::write(hist_dir.join("readme.txt"), "ignored").unwrap();
        std::fs::write(hist_dir.join("bad id.toml"), "ignored").unwrap();
        std::fs::write(
            hist_dir.join("20261221T000000Z_nonce_huge.toml"),
            vec![b' '; MAX_CONFIG_SNAPSHOT_BYTES + 1],
        )
        .unwrap();
        let listed = list_config_snapshots(&data_dir).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, snap.id);

        std::fs::write(hist_dir.join("nonutf8_snap.toml"), [0xff, 0xfe]).unwrap();
        assert!(matches!(
            load_config_snapshot(&data_dir, "nonutf8_snap"),
            Err(ConfigHistoryError::TomlParse(_))
        ));

        let custom_stem = "custom-manual-backup";
        std::fs::write(
            hist_dir.join(format!("{custom_stem}.toml")),
            valid_cfg.to_pretty_toml().unwrap(),
        )
        .unwrap();
        let (custom_meta, _, custom_parsed) = load_config_snapshot(&data_dir, custom_stem).unwrap();
        assert_eq!(custom_meta.id, custom_stem);
        assert_eq!(custom_meta.reason, "snapshot");
        assert_eq!(custom_parsed.server.server_name, "rescue-source");

        // 5. `diff_toml_texts`: trailing removals/additions + linear fallback above MAX_LCS_DIFF_LINES.
        let tail_diff = diff_toml_texts("a\nb\nc", "a\nd\ne\nf");
        assert!(tail_diff.iter().any(|l| l.kind == ConfigDiffKind::Context));
        assert!(tail_diff.iter().any(|l| l.kind == ConfigDiffKind::Removed));
        assert!(tail_diff.iter().any(|l| l.kind == ConfigDiffKind::Added));

        let rem_tail = diff_toml_texts("x\ny\nz", "x");
        assert_eq!(
            rem_tail
                .iter()
                .filter(|l| l.kind == ConfigDiffKind::Removed)
                .count(),
            2
        );

        let big_a = "line_a\n".repeat(MAX_LCS_DIFF_LINES + 1);
        let big_b = "line_b\n".repeat(3);
        let big_diff = diff_toml_texts(&big_a, &big_b);
        assert_eq!(big_diff.len(), MAX_LCS_DIFF_LINES + 1 + 3);
        assert_eq!(big_diff[0].kind, ConfigDiffKind::Removed);
        assert_eq!(big_diff.last().unwrap().kind, ConfigDiffKind::Added);

        // 6. Emergency rollback succeeds even when live `db2worm.toml` is syntactically broken
        //    (`pre_rollback_snapshot_saved == false`), and identical-config rollback is a safe no-op save.
        std::fs::write(&cfg_path, "broken = [toml").unwrap();
        let rescued = rollback_config_to_snapshot(&data_dir, &cfg_path, Some(&snap.id)).unwrap();
        assert!(!rescued.pre_rollback_snapshot_saved);
        assert_eq!(rescued.restored_config.server.server_name, "rescue-source");

        let identical = rollback_config_to_snapshot(&data_dir, &cfg_path, Some(&snap.id)).unwrap();
        assert!(!identical.pre_rollback_snapshot_saved);
    }
}
