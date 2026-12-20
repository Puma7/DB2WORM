use std::path::{Path, PathBuf};

use sysinfo::Disks;

use crate::error::CoreError;
use crate::types::BackupKind;

pub const GIB: u64 = 1024 * 1024 * 1024;

/// Minimum reserve for FULL/DIFF backups (20 GiB default headroom on top of projected backup size).
pub const DEFAULT_FULL_RESERVE_BYTES: u64 = 20 * GIB;
/// Hard emergency floor for LOG backups so transaction logs never fill the OS drive to 0 bytes.
pub const DEFAULT_LOG_RESERVE_BYTES: u64 = 5 * GIB;

#[derive(Debug, Clone, Copy)]
pub struct DiskGuardConfig {
    pub full_reserve_bytes: u64,
    pub diff_reserve_bytes: u64,
    pub log_reserve_bytes: u64,
    /// Multiplier applied to DB size for FULL staging (e.g. 1.5 covers native `.bak` + `.7z` temporarily).
    pub staging_multiplier_percent: u64,
}

impl Default for DiskGuardConfig {
    fn default() -> Self {
        Self {
            full_reserve_bytes: DEFAULT_FULL_RESERVE_BYTES,
            diff_reserve_bytes: DEFAULT_FULL_RESERVE_BYTES,
            log_reserve_bytes: DEFAULT_LOG_RESERVE_BYTES,
            staging_multiplier_percent: 150,
        }
    }
}

impl DiskGuardConfig {
    /// Builds a `DiskGuardConfig` honoring `server.min_free_disk_gb` and a workload-specific
    /// staging multiplier (e.g. `100` for raw unarchived uploads, `150` for compressed 7z/zip,
    /// `200` for uncompressed `-mx=0` Store archives).
    #[must_use]
    pub fn with_min_free_gb(min_free_disk_gb: u64, staging_multiplier_percent: u64) -> Self {
        let reserve = min_free_disk_gb.saturating_mul(GIB);
        let log_reserve = if min_free_disk_gb == 0 {
            0
        } else {
            min_free_disk_gb.min(5).max(1).saturating_mul(GIB)
        };
        Self {
            full_reserve_bytes: reserve,
            diff_reserve_bytes: reserve,
            log_reserve_bytes: log_reserve,
            staging_multiplier_percent: staging_multiplier_percent.clamp(100, 300),
        }
    }

    /// Hard emergency floor (bytes) enforced during long-running 7-Zip compression so an
    /// incompressible database or concurrent host activity can never fill the volume to 0 bytes.
    /// Returns `0` when reserves are explicitly disabled (e.g. in unit tests).
    #[must_use]
    pub fn emergency_floor_bytes(&self) -> u64 {
        self.log_reserve_bytes.min(self.full_reserve_bytes)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCheckResult {
    pub mount_point: PathBuf,
    pub available_bytes: u64,
    pub required_bytes: u64,
}

impl DiskCheckResult {
    #[must_use]
    pub const fn is_sufficient(&self) -> bool {
        self.available_bytes >= self.required_bytes
    }
}

/// Calculates dynamically required free space on the staging volume for the given backup tier.
#[must_use]
pub fn required_staging_bytes(
    db_data_bytes: u64,
    backup_kind: BackupKind,
    config: &DiskGuardConfig,
) -> u64 {
    match backup_kind {
        BackupKind::Full => {
            let scaled = (u128::from(db_data_bytes)
                .saturating_mul(u128::from(config.staging_multiplier_percent))
                / 100)
                .min(u128::from(u64::MAX)) as u64;
            scaled.saturating_add(config.full_reserve_bytes)
        }
        BackupKind::Diff => {
            let projected = db_data_bytes / 2;
            projected.saturating_add(config.diff_reserve_bytes)
        }
        BackupKind::Log => config.log_reserve_bytes,
    }
}

/// Calculates required *remaining* free space on the staging volume AFTER the native `.bak`/`.dump`
/// file is already written and BEFORE 7-Zip/ZIP creates the sibling archive file.
///
/// - Level `0` (Store) budgets `100%` of `native_file_bytes` plus tier reserve.
/// - Compressed levels (`1..=9`) budget the archive fraction implied by `staging_multiplier_percent`
///   (`max(25%, multiplier - 100%)`, default `50%`) plus tier reserve.
#[must_use]
pub fn required_compression_staging_bytes(
    native_file_bytes: u64,
    backup_kind: BackupKind,
    compression_level: u8,
    config: &DiskGuardConfig,
) -> u64 {
    let archive_pct = if compression_level == 0 {
        100u64
    } else {
        config
            .staging_multiplier_percent
            .saturating_sub(100)
            .max(25)
    };
    let projected_archive = (u128::from(native_file_bytes).saturating_mul(u128::from(archive_pct))
        / 100)
        .min(u128::from(u64::MAX)) as u64;
    let reserve = match backup_kind {
        BackupKind::Full => config.full_reserve_bytes,
        BackupKind::Diff => config.diff_reserve_bytes,
        BackupKind::Log => config.log_reserve_bytes,
    };
    projected_archive.saturating_add(reserve)
}

/// Checks available bytes on the actual volume hosting `target_path` (works on Windows & Linux).
pub fn check_available_space(
    target_path: &Path,
    required_bytes: u64,
) -> Result<DiskCheckResult, CoreError> {
    let canonical = resolve_existing_ancestor(target_path)?;
    let disks = Disks::new_with_refreshed_list();

    let best_match = disks
        .list()
        .iter()
        .filter(|disk| path_is_on_mount(&canonical, disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len())
        .or_else(|| find_mapped_windows_drive_disk(&disks, target_path, &canonical));

    let Some(disk) = best_match else {
        return Err(CoreError::DiskVolumeNotFound(
            canonical.display().to_string(),
        ));
    };

    let result = DiskCheckResult {
        mount_point: disk.mount_point().to_path_buf(),
        available_bytes: disk.available_space(),
        required_bytes,
    };

    if !result.is_sufficient() {
        return Err(CoreError::InsufficientDiskSpace {
            mount: result.mount_point.display().to_string(),
            available_bytes: result.available_bytes,
            required_bytes: result.required_bytes,
        });
    }

    Ok(result)
}

/// Returns available bytes on the volume hosting `target_path` without failing on a threshold.
pub fn available_space_bytes(target_path: &Path) -> Result<u64, CoreError> {
    Ok(check_available_space(target_path, 0)?.available_bytes)
}

fn resolve_existing_ancestor(path: &Path) -> Result<PathBuf, CoreError> {
    let mut current = path.to_path_buf();
    while !current.exists() {
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent.to_path_buf(),
            _ => {
                // Relative non-existent paths (e.g. `staging/sub`) resolve against the current directory (#50).
                if current.is_relative() {
                    current = std::env::current_dir().map_err(|source| CoreError::Io {
                        path: path.display().to_string(),
                        source,
                    })?;
                }
                break;
            }
        }
    }
    std::fs::canonicalize(&current).map_err(|source| CoreError::Io {
        path: current.display().to_string(),
        source,
    })
}

pub(crate) fn path_is_on_mount(canonical_path: &Path, mount_point: &Path) -> bool {
    let raw_path = canonical_path.to_string_lossy();
    let raw_mount = mount_point.to_string_lossy();
    let norm_path = normalize_mount_string(&raw_path);
    let norm_mount = normalize_mount_string(&raw_mount);

    if norm_mount.is_empty() {
        return false;
    }

    #[cfg(windows)]
    {
        let p = norm_path.replace('/', "\\").to_ascii_lowercase();
        let m = norm_mount.replace('/', "\\").to_ascii_lowercase();
        if m.ends_with('\\') {
            p.starts_with(&m)
        } else {
            p == m || p.starts_with(&format!("{m}\\"))
        }
    }
    #[cfg(not(windows))]
    {
        // Component-boundary check ensures `/var2/staging` never matches mount `/var` (#50).
        Path::new(&norm_path).starts_with(Path::new(&norm_mount))
    }
}

#[cfg(windows)]
fn find_mapped_windows_drive_disk<'a>(
    disks: &'a Disks,
    target_path: &Path,
    canonical: &Path,
) -> Option<&'a sysinfo::Disk> {
    // Only match a logical drive letter (`Z:\...`) when the drive root ITSELF maps to the same UNC
    // share as `canonical` — never let a local symlink (e.g. `C:\link -> \\server\share`) match `C:\` (#34).
    let logical = std::path::absolute(target_path).ok()?;
    let mut comps = logical.components();
    let prefix = match comps.next()? {
        std::path::Component::Prefix(p) => p,
        _ => return None,
    };
    let drive_letter = match prefix.kind() {
        std::path::Prefix::Disk(ch) | std::path::Prefix::VerbatimDisk(ch) => ch as char,
        _ => return None,
    };
    let drive_root = PathBuf::from(format!("{drive_letter}:\\"));
    let root_canonical = std::fs::canonicalize(&drive_root).ok()?;
    let root_norm = normalize_mount_string(&root_canonical.to_string_lossy()).to_ascii_lowercase();
    let canon_norm = normalize_mount_string(&canonical.to_string_lossy()).to_ascii_lowercase();
    let is_unc_mapped = root_norm.starts_with(r"\\") && canon_norm.starts_with(&root_norm);
    if !is_unc_mapped {
        return None;
    }
    disks
        .list()
        .iter()
        .filter(|disk| path_is_on_mount(&drive_root, disk.mount_point()))
        .max_by_key(|disk| disk.mount_point().as_os_str().len())
}

#[cfg(not(windows))]
fn find_mapped_windows_drive_disk<'a>(
    _disks: &'a Disks,
    _target_path: &Path,
    _canonical: &Path,
) -> Option<&'a sysinfo::Disk> {
    None
}

pub(crate) fn normalize_mount_string(raw: &str) -> String {
    // Handle `\\?\UNC\server\share\...` -> `\\server\share\...` before plain `\\?\` (#50).
    if let Some(rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        format!(r"\\{rest}")
    } else {
        raw.strip_prefix(r"\\?\").unwrap_or(raw).to_string()
    }
}

/// Atomically replaces `dest` with `tmp` without ever pre-deleting the live destination file (#99).
/// On Windows, retries transient sharing violations from antivirus/indexers with brief backoff
/// and cleans up `tmp` if all attempts fail.
pub fn atomic_replace_file(tmp: &Path, dest: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        if let Err(err) = std::fs::rename(tmp, dest) {
            let _ = std::fs::remove_file(tmp);
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut last_err = None;
        for delay_ms in [0u64, 25, 25, 25, 25] {
            if delay_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            }
            match std::fs::rename(tmp, dest) {
                Ok(()) => return Ok(()),
                Err(err) => last_err = Some(err),
            }
        }
        let _ = std::fs::remove_file(tmp);
        Err(last_err.unwrap_or_else(|| std::io::Error::other("atomic rename failed")))
    }
}
