//! Backups of files and folders (Beta).
//!
//! Each backup is one tar file, packed and stored like a database backup below
//! [`db2worm_core::FILE_BACKUP_DIR`]. A FULL holds every file. A DIFF holds the files that changed
//! since the last FULL. The last entry of both is the index: the list of all files that existed at
//! that time. So a restore of FULL and DIFF leaves out files that were deleted in between.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use db2worm_archiver::{SevenZipArchiver, SevenZipConfig};
use db2worm_core::{
    ArchiveCodec, BackupId, BackupKind, BackupManifest, DatabaseEngine, SecretString,
    check_available_space,
};
use db2worm_storage::StorageBackend;
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::engine::{
    ReconstructedDbTimeline, RestoreError, RestoreStageHooks, create_private_dir_all,
    estimate_required_extract_bytes, is_raw_unarchived_manifest,
    stage_and_decrypt_postgres_dump_with_hooks,
};

/// Name of the index inside the tar file.
pub const INDEX_ENTRY: &str = ".db2worm/index.json";

pub const INDEX_VERSION: u32 = 1;

/// Phase that the restore reports while it writes the files.
pub const PHASE_WRITING_FILES: &str = "writing_files";

const COPY_BUFFER_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Folder,
    Link,
}

/// One file, folder or symbolic link. The short field names keep the index small.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// Path inside the archive, see [`archive_path`].
    #[serde(rename = "p")]
    pub path: String,
    #[serde(rename = "k")]
    pub kind: EntryKind,
    #[serde(rename = "s")]
    pub size: u64,
    #[serde(rename = "m")]
    pub mtime_ns: i64,
    /// Unchanged since the FULL, so its content is only there.
    #[serde(rename = "b", default, skip_serializing_if = "std::ops::Not::not")]
    pub is_in_base: bool,
}

/// All files that existed when the backup ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileIndex {
    pub version: u32,
    pub job_name: String,
    pub created_at_utc: DateTime<Utc>,
    /// The FULL that a DIFF builds on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_backup_id: Option<BackupId>,
    pub folders: Vec<String>,
    pub entries: Vec<IndexEntry>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoredFiles {
    pub files: u64,
    pub bytes: u64,
    /// Path and reason of everything that could not be written.
    pub failed: Vec<(String, String)>,
}

/// Which files to restore, and where to.
#[derive(Debug, Clone, Copy)]
pub struct FileRestoreRequest<'a> {
    /// `None` restores the newest state.
    pub backup_id: Option<BackupId>,
    /// Must be empty or missing.
    pub target_dir: &'a Path,
    /// Folder for the unpacked archives. Its contents are removed again.
    pub work_dir: &'a Path,
    /// Original path of one file or folder. `None` restores everything.
    pub only: Option<&'a str>,
}

/// Path inside the archive for an absolute path of a server: `/srv/a` becomes `srv/a`, `D:\a`
/// becomes `D/a`, `\\nas\share\a` becomes `UNC/nas/share/a`. Works on every system, so that a
/// Windows backup can be restored on Linux. `None` for a relative path or one with `..`.
#[must_use]
pub fn archive_path(original: &str) -> Option<String> {
    let raw = original.trim();
    // `fs::canonicalize` writes `\\?\D:\a` and `\\?\UNC\nas\share`.
    let raw = raw.strip_prefix(r"\\?\").map_or_else(
        || raw.to_string(),
        |rest| {
            rest.strip_prefix(r"UNC\")
                .map_or_else(|| rest.to_string(), |share| format!(r"\\{share}"))
        },
    );
    let bytes = raw.as_bytes();
    let has_drive =
        bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':');
    let (prefix, rest) = if has_drive {
        let rest = raw[2..].replace('\\', "/");
        if !rest.is_empty() && !rest.starts_with('/') {
            return None;
        }
        (raw[..1].to_ascii_uppercase(), rest)
    } else if let Some(share) = raw.strip_prefix(r"\\") {
        ("UNC".to_string(), share.replace('\\', "/"))
    } else if raw.starts_with('/') {
        (String::new(), raw)
    } else {
        return None;
    };
    let mut parts: Vec<&str> = vec![prefix.as_str()];
    parts.extend(rest.split('/'));
    parts.retain(|part| !part.is_empty() && *part != ".");
    (!parts.contains(&"..")).then(|| parts.join("/"))
}

/// Paths from Windows ignore upper and lower case.
fn is_windows_archive_path(path: &str) -> bool {
    let first = path.split('/').next().unwrap_or_default();
    first == "UNC" || (first.len() == 1 && first.as_bytes()[0].is_ascii_uppercase())
}

fn is_at_or_below(path: &str, folder: &str) -> bool {
    if folder.is_empty() {
        return true;
    }
    let Some(head) = path.get(..folder.len()) else {
        return false;
    };
    let is_same = if is_windows_archive_path(folder) {
        head.to_lowercase() == folder.to_lowercase()
    } else {
        head == folder
    };
    is_same && matches!(path.as_bytes().get(folder.len()), None | Some(b'/'))
}

/// File backups that can be restored, newest first: every FULL, and each DIFF with a FULL before it.
#[must_use]
pub fn restorable_file_backups(manifests: &[BackupManifest]) -> Vec<&BackupManifest> {
    let first_full = manifests
        .iter()
        .filter(|m| m.engine == DatabaseEngine::Files && m.backup_kind == BackupKind::Full)
        .map(|m| m.created_at_utc)
        .min();
    let mut usable: Vec<&BackupManifest> = manifests
        .iter()
        .filter(|m| {
            m.engine == DatabaseEngine::Files
                && (m.backup_kind == BackupKind::Full
                    || first_full.is_some_and(|full| full < m.created_at_utc))
        })
        .collect();
    usable.sort_by_key(|m| std::cmp::Reverse(m.created_at_utc));
    usable
}

pub(crate) fn newest_restorable(manifests: &[BackupManifest]) -> Option<&BackupManifest> {
    restorable_file_backups(manifests).first().copied()
}

/// Downloads, checks and unpacks a file backup into an empty folder. Existing files are never
/// changed.
pub async fn restore_files(
    backend: &dyn StorageBackend,
    base_subdir: &str,
    timeline: &ReconstructedDbTimeline,
    request: FileRestoreRequest<'_>,
    password: Option<&SecretString>,
    hooks: &RestoreStageHooks<'_>,
) -> Result<RestoredFiles, RestoreError> {
    let usable = restorable_file_backups(&timeline.manifests);
    let chosen = match request.backup_id {
        Some(id) => usable.iter().find(|m| m.backup_id == id),
        None => usable.first(),
    }
    .ok_or_else(|| RestoreError::NoManifestsFound(timeline.database_name.clone()))?;
    let only = match request.only.map(str::trim).filter(|raw| !raw.is_empty()) {
        Some(raw) => Some(archive_path(raw).ok_or_else(|| {
            RestoreError::Files(format!(
                "'{raw}' is not a complete path. Next step: enter the path as it was on the server, for example /srv/images or D:\\Images"
            ))
        })?),
        None => None,
    };
    prepare_target(request.target_dir)?;

    let stage = async |manifest: &BackupManifest| {
        let archiver = seven_zip_for(manifest)?;
        let (tar, _) = stage_and_decrypt_postgres_dump_with_hooks(
            backend,
            base_subdir,
            manifest,
            Some(&timeline.manifest_dirs),
            archiver.as_ref(),
            password,
            request.work_dir,
            hooks,
        )
        .await?;
        Ok::<_, RestoreError>(StagedTar(PathBuf::from(tar)))
    };

    let newest = stage(chosen).await?;
    let index = read_index(&newest.0)?;
    let wanted: Vec<IndexEntry> = index
        .entries
        .into_iter()
        .filter(|e| {
            only.as_deref()
                .is_none_or(|folder| is_at_or_below(&e.path, folder))
        })
        .collect();
    if let Some(folder) = only.as_deref()
        && wanted.is_empty()
    {
        return Err(RestoreError::Files(format!(
            "'{folder}' is not part of this backup. Next step: check the path, or choose an older backup if it was deleted before this one"
        )));
    }
    let total: u64 = wanted.iter().map(|e| e.size).sum();
    check_available_space(
        request.target_dir,
        total.saturating_add(hooks.disk_floor_bytes),
    )?;

    let (in_base, in_newest): (Vec<_>, Vec<_>) = wanted.into_iter().partition(|e| e.is_in_base);
    let mut unpacker = Unpacker::new(request.target_dir.to_path_buf(), hooks.cancel_flag.clone());
    hooks.report_phase(PHASE_WRITING_FILES, Some(chosen.database_name.clone()));
    unpacker = unpacker.unpack(newest, in_newest).await?;
    if !in_base.is_empty() {
        let base = index
            .base_backup_id
            .and_then(|id| timeline.manifests.iter().find(|m| m.backup_id == id))
            .ok_or_else(|| {
                RestoreError::Files(format!(
                    "The full backup that this backup builds on is missing on the storage. The files that changed after it are in '{}'. Next step: choose another backup",
                    request.target_dir.display()
                ))
            })?;
        let base_tar = stage(base).await?;
        hooks.report_phase(PHASE_WRITING_FILES, Some(chosen.database_name.clone()));
        unpacker = unpacker.unpack(base_tar, in_base).await?;
    }
    let restored = unpacker.finish();
    info!(
        job = %timeline.database_name,
        files = restored.files,
        bytes = restored.bytes,
        failed = restored.failed.len(),
        "Restored files"
    );
    Ok(restored)
}

fn seven_zip_for(manifest: &BackupManifest) -> Result<Option<SevenZipArchiver>, RestoreError> {
    if manifest.effective_codec() == ArchiveCodec::LzLabV1 || is_raw_unarchived_manifest(manifest) {
        return Ok(None);
    }
    let cap = estimate_required_extract_bytes(&[manifest]).max(64 * 1024 * 1024);
    let config = SevenZipConfig::discover()?.with_max_extract_bytes(cap);
    Ok(Some(SevenZipArchiver::new(config)?))
}

/// Removes the unpacked archive as soon as it is no longer needed: it is as large as its files.
struct StagedTar(PathBuf);

impl Drop for StagedTar {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn prepare_target(target: &Path) -> Result<(), RestoreError> {
    if !target.is_absolute() {
        return Err(RestoreError::Files(format!(
            "'{}' is not a complete path. Next step: enter the target folder with its full path",
            target.display()
        )));
    }
    let next_step = |err: &io::Error| {
        RestoreError::Files(format!(
            "The target folder '{}' cannot be used: {err}. Next step: choose a folder that the user of DB2WORM may write to",
            target.display()
        ))
    };
    create_private_dir_all(target).map_err(|err| next_step(&err))?;
    let mut entries = std::fs::read_dir(target).map_err(|err| next_step(&err))?;
    if entries.next().is_some() {
        return Err(RestoreError::Files(format!(
            "The target folder '{}' is not empty. Nothing was changed. Next step: choose a new or empty folder",
            target.display()
        )));
    }
    Ok(())
}

/// Reads the index of a tar file that a file backup wrote.
pub fn read_index(tar: &Path) -> Result<FileIndex, RestoreError> {
    let mut archive = tar::Archive::new(File::open(tar)?);
    for entry in archive.entries_with_seek()? {
        let entry = entry?;
        if &*entry.path_bytes() != INDEX_ENTRY.as_bytes() {
            continue;
        }
        let index: FileIndex = serde_json::from_reader(io::BufReader::new(entry))
            .map_err(|err| RestoreError::Files(format!("The list of files is damaged: {err}")))?;
        if index.version > INDEX_VERSION {
            return Err(RestoreError::Files(
                "This backup comes from a newer version of DB2WORM. Next step: update DB2WORM on this computer"
                    .to_string(),
            ));
        }
        return Ok(index);
    }
    Err(RestoreError::Files(
        "The backup contains no list of files. Next step: choose another backup".to_string(),
    ))
}

struct Unpacker {
    target: PathBuf,
    cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    done: RestoredFiles,
    /// Created last, so that no file is ever written through a link.
    links: Vec<(String, PathBuf, PathBuf)>,
    /// Folders get their rights and dates last, because writing into them changes both.
    folders: Vec<(PathBuf, u32, i64)>,
}

impl Unpacker {
    fn new(target: PathBuf, cancel: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>) -> Self {
        Self {
            target,
            cancel,
            done: RestoredFiles::default(),
            links: Vec::new(),
            folders: Vec::new(),
        }
    }

    async fn unpack(
        mut self,
        tar: StagedTar,
        wanted: Vec<IndexEntry>,
    ) -> Result<Self, RestoreError> {
        tokio::task::spawn_blocking(move || {
            let result = self.unpack_blocking(&tar.0, &wanted);
            if matches!(result, Err(RestoreError::Cancelled)) {
                // The folder was empty before.
                let _ = std::fs::remove_dir_all(&self.target);
            }
            result.map(|()| self)
        })
        .await
        .map_err(|err| RestoreError::Io(io::Error::other(err.to_string())))?
    }

    fn unpack_blocking(&mut self, tar: &Path, wanted: &[IndexEntry]) -> Result<(), RestoreError> {
        let mut missing: HashMap<&str, &IndexEntry> =
            wanted.iter().map(|e| (e.path.as_str(), e)).collect();
        let mut archive = tar::Archive::new(File::open(tar)?);
        for entry in archive.entries_with_seek()? {
            self.stop_if_cancelled()?;
            let mut entry = entry?;
            let name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
            let Some(known) = missing.remove(name.trim_end_matches('/')) else {
                continue;
            };
            let written = match self.destination(&entry) {
                Ok(dest) => self.write_entry(&mut entry, known, &dest),
                Err(err) => Err(err),
            };
            match written {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                    return Err(RestoreError::Cancelled);
                }
                Err(err) if err.kind() == io::ErrorKind::StorageFull => return Err(err.into()),
                Err(err) => self.done.failed.push((name, err.to_string())),
            }
        }
        let mut lost: Vec<&str> = missing.into_keys().collect();
        lost.sort_unstable();
        self.done.failed.extend(
            lost.into_iter()
                .map(|path| (path.to_string(), "not found in the backup".to_string())),
        );
        Ok(())
    }

    fn stop_if_cancelled(&self) -> Result<(), RestoreError> {
        let is_cancelled = self
            .cancel
            .as_ref()
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire));
        if is_cancelled {
            Err(RestoreError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Never leaves the target folder, whatever the archive says.
    fn destination<R: Read>(&self, entry: &tar::Entry<'_, R>) -> io::Result<PathBuf> {
        let path = entry.path()?;
        let mut dest = self.target.clone();
        for part in path.components() {
            match part {
                Component::Normal(name) if !is_unusable_name(&name.to_string_lossy()) => {
                    dest.push(name);
                }
                Component::CurDir => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "this name is not allowed on this system",
                    ));
                }
            }
        }
        Ok(dest)
    }

    fn write_entry<R: Read>(
        &mut self,
        entry: &mut tar::Entry<'_, R>,
        known: &IndexEntry,
        dest: &Path,
    ) -> io::Result<()> {
        // Neither setuid nor setgid: the owner is not restored either.
        let mode = entry.header().mode().unwrap_or(0o644) & 0o777;
        if known.kind == EntryKind::Folder {
            std::fs::create_dir_all(dest)?;
            self.folders
                .push((dest.to_path_buf(), mode, known.mtime_ns));
            return Ok(());
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if known.kind == EntryKind::Link {
            let to = entry
                .link_name()?
                .ok_or_else(|| io::Error::other("the link has no target"))?
                .into_owned();
            self.links
                .push((known.path.clone(), dest.to_path_buf(), to));
            return Ok(());
        }
        // `create_new`: names that differ only in upper and lower case must not overwrite each other.
        let mut file = File::options().write(true).create_new(true).open(dest)?;
        let copied = self.copy(entry, &mut file).and_then(|bytes| {
            if bytes == entry.size() {
                Ok(bytes)
            } else {
                Err(io::Error::other("the file is incomplete in the backup"))
            }
        });
        let bytes = match copied {
            Ok(bytes) => bytes,
            Err(err) => {
                drop(file);
                let _ = std::fs::remove_file(dest);
                return Err(err);
            }
        };
        let _ = file.set_modified(system_time(known.mtime_ns));
        set_mode(dest, mode);
        self.done.files += 1;
        self.done.bytes += bytes;
        Ok(())
    }

    fn copy(&self, from: &mut impl Read, to: &mut File) -> io::Result<u64> {
        let mut buffer = vec![0u8; COPY_BUFFER_BYTES];
        let mut total = 0u64;
        loop {
            if self.stop_if_cancelled().is_err() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let n = from.read(&mut buffer)?;
            if n == 0 {
                return Ok(total);
            }
            to.write_all(&buffer[..n])?;
            total += n as u64;
        }
    }

    fn finish(mut self) -> RestoredFiles {
        for (path, dest, to) in std::mem::take(&mut self.links) {
            match create_link(&to, &dest) {
                Ok(()) => self.done.files += 1,
                Err(err) => self.done.failed.push((path, err.to_string())),
            }
        }
        // Inner folders first: a folder without write access would block the ones in it.
        self.folders
            .sort_by_key(|(path, _, _)| std::cmp::Reverse(path.components().count()));
        for (path, mode, mtime_ns) in &self.folders {
            if let Ok(folder) = File::open(path) {
                let _ = folder.set_modified(system_time(*mtime_ns));
            }
            set_mode(path, *mode);
        }
        self.done
    }
}

/// Windows treats `a:b` as a hidden stream of the file `a`, and rejects the other characters.
fn is_unusable_name(name: &str) -> bool {
    cfg!(windows) && name.contains(['<', '>', ':', '"', '|', '?', '*'])
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn create_link(to: &Path, dest: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(to, dest)
    }
    #[cfg(not(unix))]
    {
        let _ = dest;
        Err(io::Error::other(format!(
            "links are not restored on Windows (it points to '{}')",
            to.display()
        )))
    }
}

fn system_time(ns: i64) -> SystemTime {
    let offset = Duration::from_nanos(ns.unsigned_abs());
    let time = if ns >= 0 {
        UNIX_EPOCH.checked_add(offset)
    } else {
        UNIX_EPOCH.checked_sub(offset)
    };
    time.unwrap_or(UNIX_EPOCH)
}

/// Nanoseconds since 1970, as stored in [`IndexEntry::mtime_ns`].
#[must_use]
pub fn mtime_ns(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_nanos()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_nanos()).map_or(i64::MIN, |ns| -ns),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn archive_paths_of_all_systems() {
        for (original, expected) in [
            ("/srv/images/", Some("srv/images")),
            ("/srv/./a//b", Some("srv/a/b")),
            ("/", Some("")),
            (r"d:\Images\2026", Some("D/Images/2026")),
            (r"D:\", Some("D")),
            ("D:/a", Some("D/a")),
            (r"\\nas\share\a", Some("UNC/nas/share/a")),
            (r"\\?\D:\a", Some("D/a")),
            (r"\\?\UNC\nas\share", Some("UNC/nas/share")),
            ("D:a", None),
            ("images", None),
            ("/srv/../etc", None),
            ("", None),
        ] {
            assert_eq!(archive_path(original).as_deref(), expected, "{original}");
        }
        assert!(is_at_or_below("srv/a", "srv/a"));
        assert!(is_at_or_below("srv/a/b", "srv/a"));
        assert!(!is_at_or_below("srv/ab", "srv/a"));
        assert!(is_at_or_below("D/Images/x", "D/images"));
    }

    fn entry(path: &str, kind: EntryKind, size: u64) -> IndexEntry {
        IndexEntry {
            path: path.to_string(),
            kind,
            size,
            mtime_ns: 1_000,
            is_in_base: false,
        }
    }

    /// A tar entry with a name that `tar::Builder` itself refuses to write.
    fn add_raw(tar: &mut tar::Builder<File>, name: &str, content: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar.append(&header, content).unwrap();
    }

    #[test]
    fn a_forged_archive_never_writes_outside_the_target() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("forged.tar");
        let absolute = dir.path().join("absolute.txt").display().to_string();
        let mut tar = tar::Builder::new(File::create(&path).unwrap());
        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_size(0);
        tar.append_link(&mut link, "out", dir.path()).unwrap();
        for name in [
            "../escaped.txt",
            absolute.as_str(),
            "out/through-link.txt",
            "good.txt",
        ] {
            add_raw(&mut tar, name, b"x");
        }
        tar.finish().unwrap();
        drop(tar);

        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let mut unpacker = Unpacker::new(target.clone(), None);
        let wanted = [
            entry("out", EntryKind::Link, 0),
            entry("../escaped.txt", EntryKind::File, 1),
            entry(&absolute, EntryKind::File, 1),
            entry("out/through-link.txt", EntryKind::File, 1),
            entry("good.txt", EntryKind::File, 1),
            entry("lost.txt", EntryKind::File, 1),
        ];
        unpacker.unpack_blocking(&path, &wanted).unwrap();
        let done = unpacker.finish();
        let failed: Vec<&str> = done.failed.iter().map(|(p, _)| p.as_str()).collect();
        assert!(failed.contains(&"../escaped.txt"), "{failed:?}");
        assert!(failed.contains(&"lost.txt"), "{failed:?}");
        assert!(target.join("good.txt").is_file());
        for outside in ["escaped.txt", "absolute.txt", "through-link.txt"] {
            assert!(!dir.path().join(outside).exists(), "{outside}");
        }
    }

    #[test]
    fn indexes_that_cannot_be_used_name_the_next_step() {
        let dir = tempdir().unwrap();
        let write = |name: &str, content: &[u8]| {
            let path = dir.path().join("t.tar");
            let mut tar = tar::Builder::new(File::create(&path).unwrap());
            add_raw(&mut tar, name, content);
            tar.finish().unwrap();
            read_index(&path).unwrap_err().to_string()
        };
        assert!(write("other", b"{}").contains("choose another backup"));
        assert!(write(INDEX_ENTRY, b"{").contains("damaged"));
        let newer = serde_json::to_vec(&FileIndex {
            version: INDEX_VERSION + 1,
            job_name: String::new(),
            created_at_utc: Utc::now(),
            base_backup_id: None,
            folders: Vec::new(),
            entries: Vec::new(),
        })
        .unwrap();
        assert!(write(INDEX_ENTRY, &newer).contains("update DB2WORM"));
    }

    #[test]
    fn times_before_1970_survive() {
        for ns in [0, 5, -5, 1_800_000_000_123_456_789] {
            assert_eq!(mtime_ns(system_time(ns)), ns);
        }
    }
}
