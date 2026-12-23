//! Second copy of a backup in a folder of this server, for example on a USB drive or in a cloud
//! sync folder. It is written beside the upload, so it exists even when the NAS is unreachable.

use std::io::{Read, Write};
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

/// Where a job keeps its second copy and for how long.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCopyTarget {
    pub root: PathBuf,
    pub subfolder_per_database: bool,
    /// Copies older than this are removed after a new FULL or DIFF. `None` keeps all of them.
    #[serde(default)]
    pub retention_days: Option<u32>,
}

impl LocalCopyTarget {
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
    if resolved.starts_with(resolve_path(&staging)) {
        return Some(IN_STAGING);
    }
    let subdir = cfg.storage.subdir.replace('\\', "/");
    if let Some(local) = cfg.storage.local_path.as_ref() {
        return resolved
            .starts_with(resolve_path(&local.join(subdir)))
            .then_some(IN_STORAGE);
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
pub(super) async fn write_local_copy(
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
            let free = available_space_bytes(&dir).unwrap_or(0);
            return Err(format!(
                "not enough free space, {:.1} GiB needed and {:.1} GiB free",
                gib(needed),
                gib(free)
            ));
        }
    }

    let dest_archive = dir.join(&manifest.archive_file_name);
    copy_verified(archive, &dest_archive, &manifest.archive_sha256, op_id)?;
    if let Some((source, meta)) = sidecar {
        copy_verified(source, &dir.join(&meta.file_name), &meta.sha256, op_id)?;
    }
    // The manifest comes last: a copy without one is incomplete.
    let json = manifest.to_pretty_json().map_err(|err| err.to_string())?;
    write_atomic(&dir.join(manifest.manifest_file_name()), op_id, |file| {
        file.write_all(json.as_bytes())
            .map_err(|err| err.to_string())
    })?;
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
    op_id: OperationId,
) -> Result<(), String> {
    write_atomic(dest, op_id, |file| {
        let mut input = std::fs::File::open(source).map_err(|err| err.to_string())?;
        let mut hasher = Sha256StreamHasher::new();
        let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
        loop {
            let read = input.read(&mut buffer).map_err(|err| err.to_string())?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            file.write_all(&buffer[..read])
                .map_err(|err| err.to_string())?;
        }
        let (sha256, written) = hasher.finalize_hex();
        let on_disk = file.metadata().map_err(|err| err.to_string())?.len();
        if !sha256.eq_ignore_ascii_case(expected_sha256) || on_disk != written {
            return Err("the copied file differs from the backup".to_string());
        }
        Ok(())
    })
}

/// Writes `dest` under a temporary name, flushes it to disk and renames it.
fn write_atomic(
    dest: &Path,
    op_id: OperationId,
    fill: impl FnOnce(&mut std::fs::File) -> Result<(), String>,
) -> Result<(), String> {
    let name = dest.file_name().unwrap_or_default().to_string_lossy();
    let part = dest.with_file_name(format!(".{name}.{op_id}.part"));
    let result = std::fs::File::create(&part)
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

fn is_same_database(a: &BackupManifest, b: &BackupManifest) -> bool {
    let key = |m: &BackupManifest| {
        db2worm_catalog::catalog_identity_key(m.engine, m.source_id.as_deref(), &m.database_name)
    };
    a.engine == b.engine && key(a) == key(b)
}

/// All complete copies of the database that `current` belongs to, with their folders.
fn list_copies(
    target: &LocalCopyTarget,
    current: &BackupManifest,
) -> Vec<(PathBuf, BackupManifest)> {
    let database_dir = target.database_dir(&current.database_name);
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
            if manifest.manifest_file_name() == name
                && manifest.backup_kind == kind
                && is_same_database(&manifest, current)
            {
                // Copies written by older versions carry the lock of the file on the NAS.
                manifest.worm_lock_until_utc = None;
                copies.push((dir.clone(), manifest));
            }
        }
    }
    copies
}

/// Removes copies past their retention time. Backups that a kept DIFF or LOG needs stay, and
/// nothing goes unless a FULL from the last two days is among the copies.
fn prune_old_copies(target: &LocalCopyTarget, current: &BackupManifest, op_id: OperationId) {
    let Some(retention_days) = target.retention_days.filter(|days| *days > 0) else {
        return;
    };
    let copies = list_copies(target, current);
    let manifests: Vec<BackupManifest> = copies.iter().map(|(_, m)| m.clone()).collect();
    let policy = RetentionPolicy {
        retention_days,
        worm_lock_days: 0,
        require_fresh_full_hours: db2worm_catalog::DEFAULT_FRESH_FULL_MAX_HOURS,
    };
    let deletable: std::collections::HashSet<BackupId> =
        plan_retention(&manifests, &policy, Utc::now())
            .deletable
            .iter()
            .map(|m| m.backup_id)
            .collect();
    for (dir, manifest) in copies {
        if !deletable.contains(&manifest.backup_id) {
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
            Err(err) => warn!(
                operation_id = %op_id,
                archive = %manifest.archive_file_name,
                error = %err,
                "Could not remove an expired second copy; the next backup tries again"
            ),
        }
    }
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
