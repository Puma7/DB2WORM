//! Second copy of a backup in a folder of this server, for example on a USB drive or in a cloud
//! sync folder. It is written beside the upload, so it exists even when the NAS is unreachable.

use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom, Write};
use std::time::SystemTime;

use db2worm_core::{MANIFEST_FILE_SUFFIX, Sha256StreamHasher, available_space_bytes};
use db2worm_storage::RemoteEntry;

use super::*;

/// Space that stays free on the drive of the copy folder.
const FREE_SPACE_FLOOR_BYTES: u64 = 256 * 1024 * 1024;
/// A `.part` file of an interrupted copy is removed once nothing has written to it for this long.
const STALE_PART_SECS: u64 = 24 * 3600;
/// Length of the operation id in the name of a `.part` file.
const ULID_LEN: usize = 26;
const COPY_BUFFER_BYTES: usize = 1024 * 1024;
/// Manifests are small; anything larger in the folder is not one of ours.
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// Which backups get a second copy. A FULL always does: nothing can be restored without one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalCopyContent {
    #[default]
    All,
    FullAndDiff,
    FullAndLog,
    FullOnly,
}

impl LocalCopyContent {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::FullAndDiff => "full_and_diff",
            Self::FullAndLog => "full_and_log",
            Self::FullOnly => "full_only",
        }
    }

    #[must_use]
    pub fn parse_or_default(raw: Option<&str>) -> Self {
        [Self::FullAndDiff, Self::FullAndLog, Self::FullOnly]
            .into_iter()
            .find(|content| raw == Some(content.as_str()))
            .unwrap_or_default()
    }

    #[must_use]
    pub const fn includes(self, kind: BackupKind) -> bool {
        match kind {
            BackupKind::Full => true,
            BackupKind::Diff => matches!(self, Self::All | Self::FullAndDiff),
            BackupKind::Log => matches!(self, Self::All | Self::FullAndLog),
        }
    }
}

/// Where a job keeps its second copy and for how long.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCopyTarget {
    pub root: PathBuf,
    pub subfolder_per_database: bool,
    /// Copies older than this are removed after a new FULL or DIFF. `None` keeps all of them.
    #[serde(default)]
    pub retention_days: Option<u32>,
    /// Shorter limit for DIFF and LOG copies. `None` treats them like FULL copies.
    #[serde(default)]
    pub diff_log_retention_days: Option<u32>,
    /// Space for the copies of all databases of the job. The oldest go first.
    #[serde(default)]
    pub max_gb: Option<u32>,
    #[serde(default)]
    pub content: LocalCopyContent,
    /// Emergency folder: a copy is only written when the upload fails.
    #[serde(default)]
    pub only_on_failure: bool,
    /// Reads every copy again after writing it.
    #[serde(default)]
    pub verify_after_write: bool,
    /// Copies are only removed if the newest FULL is not older than this. `None` means two days.
    #[serde(default)]
    pub full_max_age_hours: Option<i64>,
}

impl LocalCopyTarget {
    /// Whether a backup of this kind belongs into the folder.
    #[must_use]
    pub const fn takes(&self, kind: BackupKind) -> bool {
        self.content.includes(kind)
    }

    /// Days for FULL copies and for DIFF and LOG copies. The second one is never the longer one,
    /// because a DIFF or LOG is worthless without its FULL.
    fn limits(&self) -> (Option<u32>, Option<u32>) {
        let full = self.retention_days.filter(|days| *days > 0);
        let diff_log = self.diff_log_retention_days.filter(|days| *days > 0);
        let shorter = match (full, diff_log) {
            (Some(full), Some(diff_log)) => Some(full.min(diff_log)),
            (full, diff_log) => diff_log.or(full),
        };
        (full, shorter)
    }

    fn max_bytes(&self) -> Option<u64> {
        self.max_gb
            .filter(|gb| *gb > 0)
            .map(|gb| u64::from(gb) * db2worm_core::disk::GIB)
    }

    fn database_dir(&self, database_name: &str) -> PathBuf {
        if self.subfolder_per_database {
            self.root.join(sanitize_identifier(database_name))
        } else {
            self.root.clone()
        }
    }

    fn dir_for(&self, manifest: &BackupManifest) -> PathBuf {
        self.database_dir(&manifest.database_name)
            .join(manifest.backup_kind.as_str())
    }
}

/// Canonical form of `path`, also when its last parts do not exist yet.
fn resolve_path(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut missing = Vec::new();
    let mut current = absolute.as_path();
    loop {
        if let Ok(mut resolved) = std::fs::canonicalize(current) {
            resolved.extend(missing.iter().rev());
            return resolved;
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name.to_os_string());
                current = parent;
            }
            _ => return absolute,
        }
    }
}

/// Lower-case `\\server\share\folder` form of a network path.
fn normalize_unc(raw: &str) -> Option<String> {
    let path = raw.trim().replace('/', "\\").to_lowercase();
    let rest = path
        .strip_prefix(r"\\?\unc\")
        .or_else(|| path.strip_prefix(r"\\").filter(|r| !r.starts_with('?')))?;
    let parts: Vec<&str> = rest.split('\\').filter(|p| !p.is_empty()).collect();
    (parts.len() >= 2).then(|| format!(r"\\{}\", parts.join(r"\")))
}

/// Whether `path` is `folder` or lies in it. Windows ignores upper and lower case, also in parts of
/// a path that do not exist yet.
pub(crate) fn is_inside(path: &Path, folder: &Path) -> bool {
    let (path, folder) = (&resolve_path(path), &resolve_path(folder));
    if cfg!(windows) {
        let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
        lower(path).starts_with(lower(folder))
    } else {
        path.starts_with(folder)
    }
}

/// Why `root` cannot hold the second copy: it lies in the backup storage or the working folder, so
/// it would be no second copy, and cleaning it up would remove the originals.
#[must_use]
pub fn local_copy_folder_conflict(
    cfg: &DaemonConfig,
    staging_override: Option<&Path>,
    root: &Path,
) -> Option<&'static str> {
    const IN_STORAGE: &str = "the folder lies inside the backup storage itself, so it would not be a second copy. Next step: choose a folder on another drive";
    const IN_STAGING: &str = "the folder lies inside the temporary working folder, which is cleaned up regularly. Next step: choose another folder";
    let resolved = resolve_path(root);
    let staging = staging_override.map_or_else(|| cfg.data_dir.join("staging"), Path::to_path_buf);
    if is_inside(&resolved, &staging) {
        return Some(IN_STAGING);
    }
    let subdir = cfg.storage.subdir.replace('\\', "/");
    if let Some(local) = cfg.storage.local_path.as_ref() {
        return is_inside(&resolved, &local.join(subdir)).then_some(IN_STORAGE);
    }
    let storage = normalize_unc(&format!("{}/{subdir}", cfg.storage.smb_unc.as_deref()?))?;
    [root.to_string_lossy(), resolved.to_string_lossy()]
        .iter()
        .filter_map(|candidate| normalize_unc(candidate))
        .any(|candidate| candidate.starts_with(&storage))
        .then_some(IN_STORAGE)
}

/// Name of the cloud sync service that `path` belongs to, judged by the folder name.
#[must_use]
pub fn cloud_sync_service(path: &str) -> Option<&'static str> {
    let path = path.to_lowercase();
    [
        ("onedrive", "OneDrive"),
        ("dropbox", "Dropbox"),
        ("google drive", "Google Drive"),
        ("googledrive", "Google Drive"),
        ("icloud", "iCloud"),
        ("nextcloud", "Nextcloud"),
    ]
    .into_iter()
    .find_map(|(needle, name)| path.contains(needle).then_some(name))
}

/// Copies a finished backup into the folder and verifies the SHA-256 of what was written.
pub(crate) async fn write_local_copy(
    cfg: &DaemonConfig,
    staging_root: Option<&Path>,
    target: &LocalCopyTarget,
    archive: &Path,
    sidecar: Option<&Path>,
    manifest: &BackupManifest,
    op_id: OperationId,
) -> Result<PathBuf, String> {
    if let Some(conflict) = local_copy_folder_conflict(cfg, staging_root, &target.root) {
        return Err(format!(
            "copy folder '{}': {conflict}",
            target.root.display()
        ));
    }
    let (target, archive) = (target.clone(), archive.to_path_buf());
    let sidecar = sidecar.map(Path::to_path_buf);
    // The lock belongs to the file on the NAS, not to this copy.
    let mut manifest = manifest.clone();
    manifest.worm_lock_until_utc = None;
    let root = target.root.clone();
    let result = tokio::task::spawn_blocking(move || {
        copy_blocking(&target, &archive, sidecar.as_deref(), &manifest, op_id)
    })
    .await
    .unwrap_or_else(|err| Err(format!("copy task stopped unexpectedly: {err}")));
    match result {
        Ok(path) => {
            info!(operation_id = %op_id, dest = %path.display(), "Wrote the second copy of the backup");
            Ok(path)
        }
        Err(err) => {
            warn!(operation_id = %op_id, folder = %root.display(), error = %err, "Writing the second copy of the backup failed");
            Err(format!("copy folder '{}': {err}", root.display()))
        }
    }
}

fn copy_blocking(
    target: &LocalCopyTarget,
    archive: &Path,
    sidecar: Option<&Path>,
    manifest: &BackupManifest,
    op_id: OperationId,
) -> Result<PathBuf, String> {
    let dir = target.dir_for(manifest);
    std::fs::create_dir_all(&dir).map_err(|err| format!("cannot create the folder: {err}"))?;
    remove_stale_parts(&dir);

    let sidecar = sidecar.zip(manifest.recovery_sidecar.as_ref());
    let needed = manifest
        .archive_size_bytes
        .saturating_add(sidecar.map_or(0, |(_, meta)| meta.size_bytes))
        .saturating_add(FREE_SPACE_FLOOR_BYTES);
    if !has_space(&dir, needed) {
        prune_old_copies(target, manifest, op_id);
        if !has_space(&dir, needed) {
            let missing = needed.saturating_sub(available_space_bytes(&dir).unwrap_or(needed));
            make_room(target, manifest, missing, op_id);
        }
        if !has_space(&dir, needed) {
            let free = available_space_bytes(&dir).unwrap_or(0);
            return Err(format!(
                "not enough free space, {:.1} GiB needed and {:.1} GiB free",
                gib(needed),
                gib(free)
            ));
        }
    }

    let dest_archive = dir.join(&manifest.archive_file_name);
    let read_back = target.verify_after_write;
    copy_verified(
        archive,
        &dest_archive,
        &manifest.archive_sha256,
        read_back,
        op_id,
    )?;
    let dest_manifest = dir.join(manifest.manifest_file_name());
    let dest_sidecar = sidecar.map(|(_, meta)| dir.join(&meta.file_name));
    let rest = || {
        if let Some(((source, meta), dest)) = sidecar.zip(dest_sidecar.as_ref()) {
            copy_verified(source, dest, &meta.sha256, read_back, op_id)?;
        }
        // The manifest comes last: a copy without one is incomplete.
        let json = manifest.to_pretty_json().map_err(|err| err.to_string())?;
        write_atomic(&dest_manifest, op_id, |file| {
            file.write_all(json.as_bytes())
                .map_err(|err| err.to_string())
        })
    };
    if let Err(err) = rest() {
        // No cleanup would ever find them without a manifest.
        if !dest_manifest.is_file() {
            for file in std::iter::once(&dest_archive).chain(&dest_sidecar) {
                let _ = std::fs::remove_file(file);
            }
        }
        return Err(err);
    }
    if manifest.backup_kind != BackupKind::Log {
        prune_old_copies(target, manifest, op_id);
    }
    Ok(dest_archive)
}

#[allow(clippy::cast_precision_loss)]
fn gib(bytes: u64) -> f64 {
    bytes as f64 / db2worm_core::disk::GIB as f64
}

/// Network folders may not report their free space; then the copy itself shows whether it fits.
fn has_space(dir: &Path, needed: u64) -> bool {
    available_space_bytes(dir).map_or(true, |free| free >= needed)
}

fn copy_verified(
    source: &Path,
    dest: &Path,
    expected_sha256: &str,
    read_back: bool,
    op_id: OperationId,
) -> Result<(), String> {
    write_atomic(dest, op_id, |file| {
        let mut input = std::fs::File::open(source).map_err(|err| err.to_string())?;
        let (sha256, written) = hash_stream(&mut input, |chunk| file.write_all(chunk))?;
        let on_disk = file.metadata().map_err(|err| err.to_string())?.len();
        if !sha256.eq_ignore_ascii_case(expected_sha256) || on_disk != written {
            return Err("the copied file differs from the backup".to_string());
        }
        if read_back {
            file.sync_all().map_err(|err| err.to_string())?;
            check_written(file, expected_sha256)?;
        }
        Ok(())
    })
}

/// SHA-256 and length of `input`; every chunk is also handed to `sink`.
fn hash_stream(
    input: &mut std::fs::File,
    mut sink: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<(String, u64), String> {
    let mut hasher = Sha256StreamHasher::new();
    let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
    loop {
        let read = input.read(&mut buffer).map_err(|err| err.to_string())?;
        if read == 0 {
            return Ok(hasher.finalize_hex());
        }
        hasher.update(&buffer[..read]);
        sink(&buffer[..read]).map_err(|err| err.to_string())?;
    }
}

/// Reads a finished copy from its start and compares it with the backup.
fn check_written(file: &mut std::fs::File, expected_sha256: &str) -> Result<(), String> {
    file.seek(SeekFrom::Start(0))
        .map_err(|err| err.to_string())?;
    let (sha256, _) = hash_stream(file, |_| Ok(()))?;
    if sha256.eq_ignore_ascii_case(expected_sha256) {
        Ok(())
    } else {
        Err("the copy was damaged while writing; the drive may be faulty".to_string())
    }
}

/// Writes `dest` under a temporary name, flushes it to disk and renames it.
fn write_atomic(
    dest: &Path,
    op_id: OperationId,
    fill: impl FnOnce(&mut std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    let name = dest.file_name().unwrap_or_default().to_string_lossy();
    let part = dest.with_file_name(format!(".{name}.{op_id}.part"));
    let result = std::fs::File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&part)
        .map_err(|err| err.to_string())
        .and_then(|mut file| {
            fill(&mut file)?;
            file.sync_all().map_err(|err| err.to_string())
        })
        .and_then(|()| atomic_replace_file(&part, dest).map_err(|err| err.to_string()));
    if result.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    result
}

/// Removes `.{file}.{operation_id}.part` files that a crash left behind.
fn remove_stale_parts(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_own_part = name
            .to_str()
            .and_then(|n| n.strip_prefix('.')?.strip_suffix(".part")?.rsplit_once('.'))
            .is_some_and(|(_, id)| {
                id.len() == ULID_LEN && id.bytes().all(|b| b.is_ascii_alphanumeric())
            });
        let is_stale = entry
            .metadata()
            .ok()
            .filter(std::fs::Metadata::is_file)
            .and_then(|m| m.modified().ok())
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age.as_secs() >= STALE_PART_SECS);
        if is_own_part && is_stale {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// A database whose copies lie in a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CopyDatabase {
    pub engine: DatabaseEngine,
    pub name: String,
    pub source_id: Option<String>,
}

impl CopyDatabase {
    fn of(manifest: &BackupManifest) -> Self {
        Self {
            engine: manifest.engine,
            name: manifest.database_name.clone(),
            source_id: manifest.source_id.clone(),
        }
    }

    pub(crate) fn owns(&self, manifest: &BackupManifest) -> bool {
        let key = |source_id: Option<&str>, name: &str| {
            db2worm_catalog::catalog_identity_key(self.engine, source_id, name)
        };
        self.engine == manifest.engine
            && key(self.source_id.as_deref(), &self.name)
                == key(manifest.source_id.as_deref(), &manifest.database_name)
    }
}

type Copy = (PathBuf, BackupManifest);

/// Whether the folder holds a complete copy of this backup.
pub(crate) fn has_copy(target: &LocalCopyTarget, manifest: &BackupManifest) -> bool {
    let dir = target.dir_for(manifest);
    let has = |name: &str, bytes: u64| {
        std::fs::metadata(dir.join(name)).is_ok_and(|m| m.is_file() && m.len() == bytes)
    };
    dir.join(manifest.manifest_file_name()).is_file()
        && has(&manifest.archive_file_name, manifest.archive_size_bytes)
        && manifest
            .recovery_sidecar
            .as_ref()
            .is_none_or(|sc| has(&sc.file_name, sc.size_bytes))
}

/// All complete copies of `database`, with their folders.
fn list_copies(target: &LocalCopyTarget, database: &CopyDatabase) -> Vec<Copy> {
    let mut copies = read_copies(&target.database_dir(&database.name));
    copies.retain(|(_, manifest)| database.owns(manifest));
    copies
}

/// The databases that have copies in the folder.
pub(crate) fn databases_in_copy_folder(target: &LocalCopyTarget) -> Vec<CopyDatabase> {
    let dirs: Vec<PathBuf> = if target.subfolder_per_database {
        std::fs::read_dir(&target.root)
            .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
            .unwrap_or_default()
    } else {
        vec![target.root.clone()]
    };
    let mut databases = Vec::new();
    for (_, manifest) in dirs.iter().flat_map(|dir| read_copies(dir)) {
        let database = CopyDatabase::of(&manifest);
        if !databases.contains(&database) {
            databases.push(database);
        }
    }
    databases
}

/// Complete copies below the folder that holds `FULL`, `DIFF` and `LOG`.
fn read_copies(database_dir: &Path) -> Vec<Copy> {
    let mut copies = Vec::new();
    for kind in [BackupKind::Full, BackupKind::Diff, BackupKind::Log] {
        let dir = database_dir.join(kind.as_str());
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|n| n.ends_with(MANIFEST_FILE_SUFFIX)) else {
                continue;
            };
            // `DirEntry::metadata` does not follow symlinks.
            if !entry
                .metadata()
                .is_ok_and(|m| m.is_file() && m.len() <= MAX_MANIFEST_BYTES)
            {
                continue;
            }
            let Some(mut manifest) = std::fs::read_to_string(entry.path())
                .ok()
                .and_then(|raw| BackupManifest::from_json(&raw).ok())
            else {
                continue;
            };
            if manifest.manifest_file_name() == name && manifest.backup_kind == kind {
                // Copies written by older versions carry the lock of the file on the NAS.
                manifest.worm_lock_until_utc = None;
                copies.push((dir.clone(), manifest));
            }
        }
    }
    copies
}

pub(super) fn stored_bytes(manifest: &BackupManifest) -> u64 {
    let sidecar = manifest.recovery_sidecar.as_ref();
    manifest
        .archive_size_bytes
        .saturating_add(sidecar.map_or(0, |sc| sc.size_bytes))
}

/// Backups past their limit. Those that a kept DIFF or LOG needs are not among them, and there are
/// none for a database whose newest FULL is older than `full_max_age_hours`.
fn expired_copies(
    manifests: &[BackupManifest],
    (full_days, diff_log_days): (Option<u32>, Option<u32>),
    full_max_age_hours: Option<i64>,
    now: DateTime<Utc>,
) -> HashSet<BackupId> {
    let expired_after = |days: Option<u32>| -> HashSet<BackupId> {
        let Some(retention_days) = days else {
            return HashSet::new();
        };
        let policy = RetentionPolicy {
            retention_days,
            worm_lock_days: 0,
            require_fresh_full_hours: full_max_age_hours
                .unwrap_or(db2worm_catalog::DEFAULT_FRESH_FULL_MAX_HOURS),
        };
        let plan = plan_retention(manifests, &policy, now);
        plan.deletable.iter().map(|m| m.backup_id).collect()
    };
    let by_full = expired_after(full_days);
    if full_days == diff_log_days {
        return by_full;
    }
    let by_diff_log = expired_after(diff_log_days);
    manifests
        .iter()
        .filter(|m| match m.backup_kind {
            BackupKind::Full => {
                by_full.contains(&m.backup_id) && by_diff_log.contains(&m.backup_id)
            }
            // A physical PostgreSQL FULL cannot start without the WAL written during it.
            _ if m.pg_pitr.is_some() => by_full.contains(&m.backup_id),
            _ => by_diff_log.contains(&m.backup_id),
        })
        .map(|m| m.backup_id)
        .collect()
}

/// What a cleanup removes and what is left after it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CopyCleanup {
    pub kept: usize,
    pub kept_bytes: u64,
    pub oldest_kept_utc: Option<DateTime<Utc>>,
    pub removed: usize,
    pub removed_bytes: u64,
    /// The backups of the last day alone already need more than the limit.
    pub is_over_limit: bool,
    /// Expired backups that could not be deleted. They count as kept.
    pub not_removed: usize,
}

impl CopyCleanup {
    fn keep(&mut self, copy: &BackupManifest, bytes: u64) {
        self.kept += 1;
        self.kept_bytes += bytes;
        self.oldest_kept_utc = Some(self.oldest_kept_utc.map_or(copy.created_at_utc, |oldest| {
            oldest.min(copy.created_at_utc)
        }));
    }
}

/// `stored` are backups of the same databases that reached the backup storage. Only an emergency
/// folder counts them, because it holds single backups instead of whole chains.
fn plan_cleanup(
    target: &LocalCopyTarget,
    max_bytes: Option<u64>,
    copies: &[Copy],
    stored: &[BackupManifest],
    now: DateTime<Utc>,
) -> (HashSet<BackupId>, CopyCleanup) {
    let mut manifests: Vec<BackupManifest> = copies.iter().map(|(_, m)| m.clone()).collect();
    if target.only_on_failure {
        manifests.extend(stored.iter().cloned().map(|mut m| {
            m.worm_lock_until_utc = None;
            m
        }));
    }
    let expire = |limits| {
        let mut expired = expired_copies(&manifests, limits, target.full_max_age_hours, now);
        if target.only_on_failure {
            // Another emergency copy is no replacement: the newer FULL must be in the storage.
            let is_superseded = |copy: &BackupManifest| {
                let database = CopyDatabase::of(copy);
                stored.iter().any(|m| {
                    m.backup_kind == BackupKind::Full
                        && m.created_at_utc > copy.created_at_utc
                        && database.owns(m)
                })
            };
            for (_, copy) in copies {
                if expired.contains(&copy.backup_id) && !is_superseded(copy) {
                    expired.remove(&copy.backup_id);
                }
            }
        }
        expired
    };
    let kept_bytes = |expired: &HashSet<BackupId>| -> u64 {
        copies
            .iter()
            .filter(|(_, m)| !expired.contains(&m.backup_id))
            .map(|(_, m)| stored_bytes(m))
            .sum()
    };
    let (full_days, diff_log_days) = target.limits();
    let mut expired = expire((full_days, diff_log_days));
    if let Some(max_bytes) = max_bytes
        && kept_bytes(&expired) > max_bytes
    {
        // Shortens the time for all databases alike, day by day, until the rest fits.
        let oldest_days = copies
            .iter()
            .map(|(_, m)| (now - m.created_at_utc).num_days())
            .max()
            .and_then(|days| u32::try_from(days).ok())
            .unwrap_or(0);
        let start = full_days.map_or(oldest_days, |days| days.min(oldest_days));
        for days in (1..=start).rev() {
            let shorter = |limit: Option<u32>| Some(limit.map_or(days, |limit| limit.min(days)));
            let limits = (shorter(full_days), shorter(diff_log_days));
            let candidate = expire(limits);
            if kept_bytes(&candidate) < kept_bytes(&expired) {
                expired = candidate;
            }
            if kept_bytes(&expired) <= max_bytes {
                break;
            }
        }
    }
    let mut cleanup = CopyCleanup::default();
    for (_, m) in copies {
        if expired.contains(&m.backup_id) {
            cleanup.removed += 1;
            cleanup.removed_bytes += stored_bytes(m);
        } else {
            cleanup.keep(m, stored_bytes(m));
        }
    }
    cleanup.is_over_limit = max_bytes.is_some_and(|max| cleanup.kept_bytes > max);
    (expired, cleanup)
}

fn list_all_copies(target: &LocalCopyTarget, databases: &[CopyDatabase]) -> Vec<Copy> {
    let mut seen = HashSet::new();
    databases
        .iter()
        .flat_map(|database| list_copies(target, database))
        .filter(|(_, m)| seen.insert(m.backup_id))
        .collect()
}

/// What the next cleanup would do. Changes nothing.
pub(crate) fn preview_copy_cleanup(
    target: &LocalCopyTarget,
    databases: &[CopyDatabase],
    stored: &[BackupManifest],
) -> CopyCleanup {
    let copies = list_all_copies(target, databases);
    plan_cleanup(target, target.max_bytes(), &copies, stored, Utc::now()).1
}

/// Applies the limits to the copies of all `databases` of a job at once. The result counts what is
/// really left, also when a file could not be deleted.
pub(crate) fn clean_copy_folder(
    target: &LocalCopyTarget,
    databases: &[CopyDatabase],
    stored: &[BackupManifest],
    op_id: OperationId,
) -> CopyCleanup {
    let copies = list_all_copies(target, databases);
    let (expired, mut cleanup) =
        plan_cleanup(target, target.max_bytes(), &copies, stored, Utc::now());
    for (copy, bytes_left) in remove_copies(&copies, &expired, op_id) {
        cleanup.keep(copy, bytes_left);
        cleanup.not_removed += 1;
        cleanup.removed -= 1;
        cleanup.removed_bytes -= bytes_left;
    }
    cleanup.is_over_limit = target
        .max_bytes()
        .is_some_and(|max| cleanup.kept_bytes > max);
    cleanup
}

/// Removes the copies of one database that are past their limit in days.
fn prune_old_copies(target: &LocalCopyTarget, current: &BackupManifest, op_id: OperationId) {
    let limits = target.limits();
    // Whether an emergency copy is still needed depends on the storage; the job checks that.
    if limits == (None, None) || target.only_on_failure {
        return;
    }
    let copies = list_copies(target, &CopyDatabase::of(current));
    let manifests: Vec<BackupManifest> = copies.iter().map(|(_, m)| m.clone()).collect();
    remove_copies(
        &copies,
        &expired_copies(&manifests, limits, target.full_max_age_hours, Utc::now()),
        op_id,
    );
}

/// Removes the oldest copies of one database when the drive is full, but only in a folder with a
/// size limit and only if that frees the `missing` bytes.
fn make_room(target: &LocalCopyTarget, current: &BackupManifest, missing: u64, op_id: OperationId) {
    if target.max_bytes().is_none() || target.only_on_failure {
        return;
    }
    let copies = list_copies(target, &CopyDatabase::of(current));
    let used: u64 = copies.iter().map(|(_, m)| stored_bytes(m)).sum();
    let (expired, cleanup) = plan_cleanup(
        target,
        Some(used.saturating_sub(missing)),
        &copies,
        &[],
        Utc::now(),
    );
    if cleanup.removed_bytes >= missing {
        remove_copies(&copies, &expired, op_id);
    }
}

/// Returns the copies that could not be deleted completely, with the bytes they still use.
fn remove_copies<'a>(
    copies: &'a [Copy],
    expired: &HashSet<BackupId>,
    op_id: OperationId,
) -> Vec<(&'a BackupManifest, u64)> {
    let mut left = Vec::new();
    for (dir, manifest) in copies {
        if !expired.contains(&manifest.backup_id) {
            continue;
        }
        let sidecar = manifest.recovery_sidecar.as_ref().map(|sc| &sc.file_name);
        // The manifest goes last, so an interrupted cleanup is finished by the next one.
        let files = std::iter::once(&manifest.archive_file_name)
            .chain(sidecar)
            .cloned()
            .chain(std::iter::once(manifest.manifest_file_name()));
        let removed =
            files
                .into_iter()
                .try_for_each(|name| match std::fs::remove_file(dir.join(name)) {
                    Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err),
                    _ => Ok(()),
                });
        match removed {
            Ok(()) => info!(
                operation_id = %op_id,
                archive = %manifest.archive_file_name,
                "Removed an expired second copy"
            ),
            Err(err) => {
                warn!(
                    operation_id = %op_id,
                    archive = %manifest.archive_file_name,
                    error = %err,
                    "Could not remove an expired second copy; the next backup tries again"
                );
                let sidecar = manifest.recovery_sidecar.as_ref();
                let bytes_left =
                    std::iter::once((&manifest.archive_file_name, manifest.archive_size_bytes))
                        .chain(sidecar.map(|sc| (&sc.file_name, sc.size_bytes)))
                        .filter(|(name, _)| dir.join(name).symlink_metadata().is_ok())
                        .map(|(_, bytes)| bytes)
                        .sum();
                left.push((manifest, bytes_left));
            }
        }
    }
    left
}

/// Whether the service can write into the folder. Leaves nothing behind, also no new folder.
pub(crate) fn check_copy_folder_writable(root: &Path) -> std::io::Result<()> {
    let missing: Vec<&Path> = root.ancestors().take_while(|dir| !dir.exists()).collect();
    let probe = root.join(format!(".db2worm_test.{}.tmp", OperationId::new()));
    let written = std::fs::create_dir_all(root).and_then(|()| std::fs::write(&probe, b"ok"));
    let removed = std::fs::remove_file(&probe);
    for dir in missing {
        // Only removes empty folders.
        let _ = std::fs::remove_dir(dir);
    }
    written.and(removed)
}

/// Stands in for the backup storage while that is unreachable, so that a job can still write its
/// second copy. Every access fails with the original cause.
pub(crate) struct OfflineStorage {
    cause: String,
}

impl OfflineStorage {
    pub(crate) fn new(cause: impl Into<String>) -> Self {
        Self {
            cause: cause.into(),
        }
    }

    fn error<T>(&self) -> Result<T, StorageError> {
        Err(StorageError::Io(std::io::Error::other(self.cause.clone())))
    }
}

#[async_trait]
impl StorageBackend for OfflineStorage {
    async fn ensure_dir(&self, _: &str) -> Result<(), StorageError> {
        self.error()
    }

    async fn list_dir(&self, _: &str) -> Result<Vec<RemoteEntry>, StorageError> {
        self.error()
    }

    async fn write_file_from_local(&self, _: &Path, _: &str) -> Result<u64, StorageError> {
        self.error()
    }

    async fn write_bytes(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
        self.error()
    }

    async fn read_bytes(&self, _: &str) -> Result<Vec<u8>, StorageError> {
        self.error()
    }

    async fn file_size(&self, _: &str) -> Result<Option<u64>, StorageError> {
        self.error()
    }

    async fn rename_no_replace(&self, _: &str, _: &str) -> Result<(), StorageError> {
        self.error()
    }

    async fn overwrite_existing(&self, _: &str, _: &[u8]) -> Result<(), StorageError> {
        self.error()
    }

    async fn delete_file(&self, _: &str) -> Result<(), StorageError> {
        self.error()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    const ARCHIVE: &[u8] = b"archive bytes";

    fn manifest(kind: BackupKind, age_days: i64) -> BackupManifest {
        let backup_id = BackupId::new();
        let created = Utc::now() - chrono::Duration::days(age_days);
        let mut hasher = Sha256StreamHasher::new();
        hasher.update(ARCHIVE);
        let base = BackupManifest::build_base_name("shop", kind, created, backup_id);
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id,
            engine: DatabaseEngine::PostgreSql,
            database_name: "shop".to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: format!("{base}.7z"),
            archive_size_bytes: ARCHIVE.len() as u64,
            archive_sha256: hasher.finalize_hex().0,
            original_file_name: "shop.dump".to_string(),
            original_size_bytes: 20,
            encrypted: false,
            header_encrypted: false,
            compression_level: 1,
            server_free_bytes: 1,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: Some(Utc::now() + chrono::Duration::days(300)),
            pg_pitr: None,
        }
    }

    struct Folder {
        dir: tempfile::TempDir,
        cfg: DaemonConfig,
        target: LocalCopyTarget,
    }

    impl Folder {
        fn new(retention_days: Option<u32>) -> Self {
            let dir = tempdir().unwrap();
            let cfg = DaemonConfig {
                data_dir: dir.path().join("data"),
                ..DaemonConfig::default()
            };
            let target = LocalCopyTarget {
                root: dir.path().join("copies"),
                subfolder_per_database: true,
                retention_days,
                ..Default::default()
            };
            Self { dir, cfg, target }
        }

        async fn copy(&self, m: &BackupManifest) -> Result<PathBuf, String> {
            let source = self.dir.path().join("source.7z");
            std::fs::write(&source, ARCHIVE).unwrap();
            write_local_copy(
                &self.cfg,
                None,
                &self.target,
                &source,
                None,
                m,
                OperationId::new(),
            )
            .await
        }

        fn files(&self, kind: BackupKind) -> Vec<String> {
            let mut names: Vec<String> =
                std::fs::read_dir(self.target.root.join("shop").join(kind.as_str()))
                    .map(|dir| {
                        dir.map(|e| e.unwrap().file_name().into_string().unwrap())
                            .collect()
                    })
                    .unwrap_or_default();
            names.sort();
            names
        }
    }

    #[tokio::test]
    async fn copies_are_verified_and_claim_no_lock() {
        let folder = Folder::new(None);
        let good = manifest(BackupKind::Full, 0);
        let path = folder.copy(&good).await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), ARCHIVE);
        let raw = std::fs::read_to_string(path.with_file_name(good.manifest_file_name())).unwrap();
        let copied = BackupManifest::from_json(&raw).unwrap();
        assert_eq!(copied.worm_lock_until_utc, None);

        let mut damaged = manifest(BackupKind::Diff, 0);
        damaged.archive_sha256 = "0".repeat(64);
        let err = folder.copy(&damaged).await.unwrap_err();
        assert!(err.contains("differs from the backup"), "{err}");
        assert!(folder.files(BackupKind::Diff).is_empty());

        let mut huge = manifest(BackupKind::Diff, 0);
        huge.archive_size_bytes = u64::MAX / 2;
        let err = folder.copy(&huge).await.unwrap_err();
        assert!(err.contains("not enough free space"), "{err}");
    }

    #[tokio::test]
    async fn expired_copies_go_but_never_without_a_fresh_full_or_a_limit() {
        for (days, expired_stays) in [(None, true), (Some(0), true), (Some(14), false)] {
            let folder = Folder::new(days);
            let old = manifest(BackupKind::Full, 40);
            folder.copy(&old).await.unwrap();
            // Written by an older version: the copy carries the lock of the file on the NAS.
            let old_dir = folder.target.dir_for(&old);
            std::fs::write(
                old_dir.join(old.manifest_file_name()),
                old.to_pretty_json().unwrap(),
            )
            .unwrap();
            assert_eq!(folder.files(BackupKind::Full).len(), 2, "no fresh FULL yet");
            let foreign = old_dir.join("holiday.jpg");
            std::fs::write(&foreign, b"photo").unwrap();

            folder.copy(&manifest(BackupKind::Log, 39)).await.unwrap();
            assert_eq!(folder.files(BackupKind::Full).len(), 3);
            folder.copy(&manifest(BackupKind::Full, 0)).await.unwrap();
            assert_eq!(
                old_dir.join(&old.archive_file_name).exists(),
                expired_stays,
                "{days:?}"
            );
            assert_eq!(
                old_dir.join(old.manifest_file_name()).exists(),
                expired_stays
            );
            assert!(foreign.exists());
        }

        // A LOG inside the limit still needs the FULL before it.
        let folder = Folder::new(Some(14));
        let base = manifest(BackupKind::Full, 40);
        for m in [&base, &manifest(BackupKind::Log, 5)] {
            folder.copy(m).await.unwrap();
        }
        let path = folder.copy(&manifest(BackupKind::Full, 0)).await.unwrap();
        assert!(path.with_file_name(&base.archive_file_name).exists());
    }

    #[tokio::test]
    async fn copies_of_other_databases_and_mislabelled_manifests_stay() {
        let mut folder = Folder::new(Some(14));
        folder.target.subfolder_per_database = false;
        let mut other = manifest(BackupKind::Full, 40);
        other.database_name = "erp".to_string();
        folder.copy(&other).await.unwrap();
        let dir = folder.target.root.join("FULL");
        let renamed = manifest(BackupKind::Full, 40);
        std::fs::write(
            dir.join(format!("copy{MANIFEST_FILE_SUFFIX}")),
            renamed.to_pretty_json().unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join(format!("bad{MANIFEST_FILE_SUFFIX}")), b"{").unwrap();
        folder.copy(&manifest(BackupKind::Full, 0)).await.unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 6);
    }

    /// Kinds and ages in days of the copies that stay.
    fn kept_after(
        target: &LocalCopyTarget,
        backups: &[(BackupKind, i64)],
        gb_each: u64,
        stored: &[BackupManifest],
    ) -> (Vec<(BackupKind, i64)>, CopyCleanup) {
        let copies: Vec<Copy> = backups
            .iter()
            .map(|(kind, age)| {
                let mut m = manifest(*kind, *age);
                m.archive_size_bytes = gb_each * db2worm_core::disk::GIB;
                m.worm_lock_until_utc = None;
                (PathBuf::new(), m)
            })
            .collect();
        let (expired, cleanup) =
            plan_cleanup(target, target.max_bytes(), &copies, stored, Utc::now());
        let kept: Vec<_> = copies
            .iter()
            .zip(backups)
            .filter(|((_, m), _)| !expired.contains(&m.backup_id))
            .map(|(_, backup)| *backup)
            .collect();
        assert_eq!(cleanup.kept, kept.len());
        assert_eq!(cleanup.kept + cleanup.removed, backups.len());
        (kept, cleanup)
    }

    #[tokio::test]
    async fn a_full_drive_only_loses_old_copies_if_the_new_one_then_fits() {
        let gib = db2worm_core::disk::GIB;
        for (max_gb, missing, stays) in [
            (Some(100), gib, false),
            (Some(100), 100 * gib, true),
            (None, gib, true),
        ] {
            let mut folder = Folder::new(None);
            folder.target.max_gb = max_gb;
            let old = manifest(BackupKind::Full, 3);
            for m in [&old, &manifest(BackupKind::Full, 0)] {
                let path = folder.copy(m).await.unwrap();
                // As large as a real one, for the plan.
                let mut large = (*m).clone();
                large.archive_size_bytes = 10 * gib;
                std::fs::write(
                    path.with_file_name(m.manifest_file_name()),
                    large.to_pretty_json().unwrap(),
                )
                .unwrap();
            }
            make_room(&folder.target, &old, missing, OperationId::new());
            let path = folder.target.dir_for(&old).join(&old.archive_file_name);
            assert_eq!(path.exists(), stays, "{max_gb:?} {missing}");
        }
    }

    #[tokio::test]
    async fn a_failed_copy_leaves_no_archive_without_manifest() {
        let folder = Folder::new(None);
        let m = manifest(BackupKind::Full, 0);
        // A folder in the place of the manifest makes the last step fail.
        let dir = folder.target.dir_for(&m);
        let blocker = dir.join(m.manifest_file_name());
        std::fs::create_dir_all(blocker.join("x")).unwrap();
        folder.copy(&m).await.unwrap_err();
        assert!(!dir.join(&m.archive_file_name).exists());
        std::fs::remove_dir_all(&blocker).unwrap();
        folder.copy(&m).await.unwrap();
        assert_eq!(folder.files(BackupKind::Full).len(), 2);
    }

    #[test]
    fn diff_and_log_copies_can_go_earlier_than_full_copies() {
        use BackupKind::{Diff, Full, Log};
        let backups = [
            (Full, 40),
            (Full, 20),
            (Diff, 19),
            (Log, 18),
            (Full, 7),
            (Diff, 6),
            (Log, 5),
            (Log, 3),
            (Full, 0),
        ];
        let target = |full, diff_log| LocalCopyTarget {
            retention_days: full,
            diff_log_retention_days: diff_log,
            ..Default::default()
        };
        let kept = |target: &LocalCopyTarget| kept_after(target, &backups, 1, &[]).0;
        // The LOG of day 3 needs the DIFF and the LOG before it, although both are too old.
        let recent = [(Full, 7), (Diff, 6), (Log, 5), (Log, 3), (Full, 0)];
        let with_old_full = [&[(Full, 20)], &recent[..]].concat();
        assert_eq!(kept(&target(Some(30), Some(4))), with_old_full);
        assert_eq!(kept(&target(Some(4), None)), recent);
        // Longer DIFF and LOG copies would be worthless without their FULL.
        assert_eq!(kept(&target(Some(4), Some(30))), recent);
        let all_fulls = [&[(Full, 40)], &with_old_full[..]].concat();
        assert_eq!(kept(&target(None, Some(4))), all_fulls);
        assert_eq!(kept(&target(None, None)), backups);
    }

    #[test]
    fn size_limit_removes_the_oldest_but_never_the_newest_chain() {
        use BackupKind::{Full, Log};
        let backups = [(Full, 5), (Log, 4), (Full, 3), (Log, 2), (Full, 0)];
        let limited = |max_gb| {
            let target = LocalCopyTarget {
                max_gb: Some(max_gb),
                ..Default::default()
            };
            kept_after(&target, &backups, 10, &[])
        };
        let (kept, cleanup) = limited(50);
        assert_eq!(kept, backups);
        assert_eq!(cleanup.removed_bytes, 0);
        let (kept, cleanup) = limited(49);
        assert_eq!(kept, backups[2..]);
        assert!(!cleanup.is_over_limit);
        assert_eq!(limited(29).0, [(Full, 0)]);
        // A weekly FULL is no reason to keep everything.
        let weekly = LocalCopyTarget {
            retention_days: Some(10),
            full_max_age_hours: Some(8 * 24),
            ..Default::default()
        };
        assert_eq!(
            kept_after(&weekly, &[(Full, 20), (Full, 13), (Full, 6)], 1, &[]).0,
            [(Full, 6)]
        );
        let (kept, cleanup) = limited(5);
        assert_eq!(kept, [(Full, 0)]);
        assert!(cleanup.is_over_limit);

        // Without a fresh FULL nothing goes, whatever the limit says.
        let target = LocalCopyTarget {
            retention_days: Some(1),
            max_gb: Some(1),
            ..Default::default()
        };
        let old = [(Full, 9), (Full, 5)];
        let (kept, cleanup) = kept_after(&target, &old, 10, &[]);
        assert_eq!(kept, old);
        assert!(cleanup.is_over_limit);
    }

    #[test]
    fn emergency_copies_go_once_a_newer_full_is_in_the_storage() {
        use BackupKind::{Full, Log};
        let target = LocalCopyTarget {
            retention_days: Some(5),
            only_on_failure: true,
            ..Default::default()
        };
        let backups = [(Full, 9), (Log, 8), (Log, 2)];
        assert_eq!(kept_after(&target, &backups, 1, &[]).0, backups);
        // A newer emergency copy does not count, only a FULL in the storage.
        let outage = [(Full, 9), (Full, 0)];
        assert_eq!(kept_after(&target, &outage, 1, &[]).0, outage);
        assert_eq!(
            kept_after(&target, &outage, 1, &[manifest(Full, 10)]).0,
            outage
        );
        let stored = [manifest(Full, 3), manifest(Full, 0)];
        let kept = kept_after(&target, &backups, 1, &stored).0;
        assert_eq!(kept, [(Log, 2)]);
    }

    #[test]
    fn full_backups_are_always_copied() {
        for (raw, diff, log) in [
            (None, true, true),
            (Some("full_and_diff"), true, false),
            (Some("full_and_log"), false, true),
            (Some("full_only"), false, false),
        ] {
            let content = LocalCopyContent::parse_or_default(raw);
            assert_eq!(content.as_str(), raw.unwrap_or("all"));
            let kinds = [BackupKind::Full, BackupKind::Diff, BackupKind::Log];
            assert_eq!(kinds.map(|k| content.includes(k)), [true, diff, log]);
        }
    }

    #[tokio::test]
    async fn copies_are_read_again_on_request() {
        let mut folder = Folder::new(None);
        folder.target.verify_after_write = true;
        folder.copy(&manifest(BackupKind::Full, 0)).await.unwrap();
        assert_eq!(folder.files(BackupKind::Full).len(), 2);

        let path = folder.dir.path().join("copy");
        std::fs::write(&path, b"archive bytez").unwrap();
        let mut file = std::fs::File::open(&path).unwrap();
        let expected = manifest(BackupKind::Full, 0).archive_sha256;
        let err = check_written(&mut file, &expected).unwrap_err();
        assert!(err.contains("damaged while writing"), "{err}");
    }

    #[tokio::test]
    async fn databases_are_found_by_their_copies() {
        for is_split in [true, false] {
            let mut folder = Folder::new(None);
            folder.target.subfolder_per_database = is_split;
            assert_eq!(databases_in_copy_folder(&folder.target), []);
            let full = manifest(BackupKind::Full, 0);
            let mut other = manifest(BackupKind::Full, 0);
            other.database_name = "erp".to_string();
            for m in [&full, &manifest(BackupKind::Log, 0), &other] {
                folder.copy(m).await.unwrap();
            }
            let found = databases_in_copy_folder(&folder.target);
            assert_eq!(found.len(), 2);
            assert!(found.contains(&CopyDatabase::of(&full)));
        }
    }

    #[test]
    fn folder_test_leaves_nothing_behind() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("a/b");
        check_copy_folder_writable(&root).unwrap();
        assert!(!dir.path().join("a").exists());
        std::fs::create_dir_all(&root).unwrap();
        check_copy_folder_writable(&root).unwrap();
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::write(dir.path().join("file"), b"").unwrap();
        let blocked = dir.path().join("file/sub");
        assert!(check_copy_folder_writable(&blocked).is_err());
    }

    #[test]
    fn only_old_part_files_of_a_copy_are_removed() {
        let dir = tempdir().unwrap();
        let id = OperationId::new();
        let long_ago = SystemTime::now() - std::time::Duration::from_secs(STALE_PART_SECS + 60);
        let make = |name: String, is_old: bool| {
            let path = dir.path().join(name);
            let file = std::fs::File::create(&path).unwrap();
            if is_old {
                file.set_modified(long_ago).unwrap();
            }
            path
        };
        let stale = make(format!(".a.7z.{id}.part"), true);
        let kept = [
            make(format!(".b.7z.{id}.part"), false),
            make(".download.part".to_string(), true),
            make("a.7z".to_string(), true),
        ];
        remove_stale_parts(dir.path());
        assert!(!stale.exists());
        assert!(kept.iter().all(|p| p.exists()));
        remove_stale_parts(&dir.path().join("missing"));
    }

    #[tokio::test]
    async fn folders_inside_the_storage_or_the_working_folder_are_refused() {
        let folder = Folder::new(Some(14));
        let mut cfg = folder.cfg.clone();
        let nas = folder.dir.path().join("nas");
        cfg.storage.local_path = Some(nas.clone());
        cfg.storage.subdir = "DB2WORM".to_string();
        let custom_staging = folder.dir.path().join("work");
        let conflict = |cfg: &DaemonConfig, root: &Path| {
            local_copy_folder_conflict(cfg, Some(&custom_staging), root)
        };
        assert!(conflict(&cfg, &nas.join("DB2WORM")).is_some());
        assert!(conflict(&cfg, &nas.join("DB2WORM/copies")).is_some());
        assert!(conflict(&cfg, &nas.join("copies")).is_none());
        assert!(conflict(&cfg, &custom_staging.join("x")).is_some());
        assert!(local_copy_folder_conflict(&cfg, None, &cfg.data_dir.join("staging/x")).is_some());

        cfg.storage.local_path = None;
        cfg.storage.smb_unc = Some(r"\\NAS\backup".to_string());
        assert_eq!(
            normalize_unc(r"\\?\UNC\nas\Backup\"),
            normalize_unc("//NAS/backup")
        );
        assert!(conflict(&cfg, Path::new("//nas/backup/DB2WORM/x")).is_some());
        assert!(conflict(&cfg, Path::new("//nas/backup/other")).is_none());
        assert!(conflict(&cfg, &folder.target.root).is_none());
        cfg.storage.smb_unc = None;
        assert!(conflict(&cfg, Path::new("//nas/backup/DB2WORM")).is_none());

        let mut inside = Folder::new(None);
        inside.cfg.storage.local_path = Some(inside.dir.path().to_path_buf());
        inside.cfg.storage.subdir = String::new();
        let err = inside
            .copy(&manifest(BackupKind::Full, 0))
            .await
            .unwrap_err();
        assert!(err.contains("inside the backup storage"), "{err}");
        assert!(!inside.target.root.exists());
    }

    #[test]
    fn cloud_folders_are_recognised_by_name() {
        assert_eq!(
            cloud_sync_service(r"C:\Users\x\OneDrive - Firma\Backup"),
            Some("OneDrive")
        );
        assert_eq!(cloud_sync_service("/srv/copies"), None);
    }

    #[tokio::test]
    async fn offline_storage_reports_the_cause_everywhere() {
        let offline = OfflineStorage::new("NAS is off");
        let path = Path::new("x");
        let errors = [
            offline.ensure_dir("a").await.unwrap_err(),
            offline.list_dir("a").await.unwrap_err(),
            offline.write_file_from_local(path, "a").await.unwrap_err(),
            offline.write_bytes("a", b"").await.unwrap_err(),
            offline.read_bytes("a").await.unwrap_err(),
            offline.file_size("a").await.unwrap_err(),
            offline.rename_no_replace("a", "b").await.unwrap_err(),
            offline.overwrite_existing("a", b"").await.unwrap_err(),
            offline.delete_file("a").await.unwrap_err(),
        ];
        assert!(errors.iter().all(|e| e.to_string().contains("NAS is off")));
    }
}
