//! Writes the found files into one tar file, with the index as its last entry.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use db2worm_core::file_index::{
    EntryKind, FileIndex, INDEX_ENTRY, IndexEntry, archive_name_bytes, mtime_ns, tar_file_name,
};
use db2worm_core::hash::sha256_file;
use db2worm_core::{BackupKind, DatabaseEngine, check_available_space};

use super::BaseState;
use super::frozen::SourceView;
use super::scan::{FoundEntry, Problem, Scan, reason};
use super::sqlite::{self, CopyError, JournalState};
use crate::pipeline::{BackupProducer, PipelineError, ProducedBackup};
use crate::run_profile::PHASE_PACKING_FILES;

const BUFFER_BYTES: usize = 1024 * 1024;
/// Free space is checked again after this many bytes.
const SPACE_CHECK_BYTES: u64 = 512 * 1024 * 1024;

/// What went into the tar file.
#[derive(Debug, Clone)]
pub(super) struct Packed {
    pub(super) index: FileIndex,
    pub(super) problems: Vec<Problem>,
}

pub(super) struct PackRequest {
    pub(super) scan: Scan,
    pub(super) base: Option<BaseState>,
    /// The index without its entries.
    pub(super) index: FileIndex,
    pub(super) cancel: Arc<AtomicBool>,
    pub(super) min_free_bytes: u64,
}

/// Lets the backup pipeline pack, encrypt, upload and check files like a database backup.
pub(super) struct FileProducer {
    source_id: String,
    request: std::sync::Mutex<Option<PackRequest>>,
    packed: std::sync::Mutex<Option<Packed>>,
}

impl FileProducer {
    pub(super) fn new(source_id: String, request: PackRequest) -> Self {
        Self {
            source_id,
            request: std::sync::Mutex::new(Some(request)),
            packed: std::sync::Mutex::new(None),
        }
    }

    pub(super) fn into_packed(self) -> Option<Packed> {
        self.packed.into_inner().unwrap_or_else(|p| p.into_inner())
    }
}

#[async_trait]
impl BackupProducer for FileProducer {
    async fn produce_backup(
        &self,
        job_id: &str,
        backup_kind: BackupKind,
        is_copy_only: bool,
        staging_dir: &Path,
    ) -> Result<ProducedBackup, PipelineError> {
        let request = self
            .request
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .ok_or_else(|| PipelineError::Producer("the files were already packed".to_string()))?;
        let file_name = tar_file_name(job_id, request.index.base_backup_id);
        let tar = staging_dir.join(&file_name);
        let target = tar.clone();
        let (packed, size) = tokio::task::spawn_blocking(move || pack(request, &target))
            .await
            .map_err(|err| PipelineError::Producer(format!("packing stopped: {err}")))??;
        *self.packed.lock().unwrap_or_else(|p| p.into_inner()) = Some(packed);
        Ok(ProducedBackup {
            engine: DatabaseEngine::Files,
            database_name: job_id.to_string(),
            backup_kind,
            is_copy_only,
            local_file_path: tar,
            sidecar_files: Vec::new(),
            original_file_name: file_name,
            original_size_bytes: size,
            mssql_lsn: None,
            source_id: Some(self.source_id.clone()),
            pg_globals_status: None,
            pg_pitr: None,
        })
    }

    fn phase(&self) -> &'static str {
        PHASE_PACKING_FILES
    }

    fn source_identity(&self, _job_id: &str) -> Option<(DatabaseEngine, String)> {
        Some((DatabaseEngine::Files, self.source_id.clone()))
    }
}

/// Why one file is not in the tar file. Everything else ends the whole backup.
enum PackError {
    /// The file cannot be read. The tar file is as before.
    Source(io::Error),
    Fatal(PipelineError),
}

impl From<PipelineError> for PackError {
    fn from(err: PipelineError) -> Self {
        Self::Fatal(err)
    }
}

/// One finished entry of the tar file.
struct Added {
    entry: IndexEntry,
    /// The journals of this SQLite database are already part of the entry.
    includes_journals: bool,
    /// Why the content may be incomplete.
    doubt: Option<String>,
}

impl From<IndexEntry> for Added {
    fn from(entry: IndexEntry) -> Self {
        Self {
            entry,
            includes_journals: false,
            doubt: None,
        }
    }
}

struct TarWriter<'a> {
    tar: tar::Builder<BufWriter<File>>,
    view: &'a SourceView,
    path: PathBuf,
    cancel: Arc<AtomicBool>,
    min_free_bytes: u64,
    written_since_check: u64,
}

pub(super) fn pack(request: PackRequest, target: &Path) -> Result<(Packed, u64), PipelineError> {
    let PackRequest {
        scan,
        base,
        mut index,
        cancel,
        min_free_bytes,
    } = request;
    let base_entries: HashMap<&str, &IndexEntry> = base
        .iter()
        .flat_map(|b| &b.entries)
        .map(|e| (e.path.as_str(), e))
        .collect();
    let keep = |old: &IndexEntry| IndexEntry {
        is_in_base: true,
        ..old.clone()
    };
    if let Some(ref base) = base {
        index.entries.extend(scan.kept_from(base).map(keep));
    }
    let mut problems = scan.problems;
    let mut journals_done: HashSet<String> = HashSet::new();
    let mut writer = TarWriter {
        view: &scan.view,
        tar: tar::Builder::new(BufWriter::with_capacity(
            BUFFER_BYTES,
            File::create(target)?,
        )),
        path: target.to_path_buf(),
        cancel,
        min_free_bytes,
        written_since_check: 0,
    };
    for found in &scan.found {
        if journals_done.contains(&found.entry.path) {
            continue;
        }
        if found.entry.is_in_base && !(found.has_journal && writer.is_sqlite(found)) {
            index.entries.push(found.entry.clone());
            continue;
        }
        let known = base_entries.get(found.entry.path.as_str()).copied();
        match writer.add(found, known) {
            Ok(added) => {
                if added.includes_journals {
                    journals_done.extend(sqlite::journal_names(&added.entry.path));
                }
                if let Some(doubt) = added.doubt {
                    problems.push((found.source.display().to_string(), doubt));
                }
                index.entries.push(added.entry);
            }
            // Deleted since the scan.
            Err(PackError::Source(err)) if err.kind() == io::ErrorKind::NotFound => {}
            Err(PackError::Source(err)) => {
                problems.push((found.source.display().to_string(), reason(&err)));
                // An older version is better than none.
                index.entries.extend(known.map(keep));
            }
            Err(PackError::Fatal(err)) => return Err(err),
        }
    }
    if !index.entries.iter().any(|e| e.kind == EntryKind::File) && !problems.is_empty() {
        return Err(PipelineError::Producer(format!(
            "none of the files could be read. {}",
            super::describe_problems(&problems)
        )));
    }
    let size = writer.finish(&index)?;
    Ok((Packed { index, problems }, size))
}

impl TarWriter<'_> {
    /// `known` is the same file in the FULL.
    fn add(&mut self, found: &FoundEntry, known: Option<&IndexEntry>) -> Result<Added, PackError> {
        self.check_state(0)?;
        match self.try_add(found, known) {
            // Another program shortened the file meanwhile. That is over by now, or it is a file
            // that never holds still.
            Err(PackError::Source(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                self.try_add(found, known)
            }
            result => result,
        }
    }

    fn check_state(&mut self, next_bytes: u64) -> Result<(), PipelineError> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(PipelineError::Cancelled);
        }
        self.written_since_check = self.written_since_check.saturating_add(next_bytes);
        if self.written_since_check < SPACE_CHECK_BYTES {
            return Ok(());
        }
        self.written_since_check = 0;
        let folder = self.path.parent().unwrap_or(&self.path);
        check_available_space(folder, self.min_free_bytes.saturating_add(next_bytes))?;
        Ok(())
    }

    /// `true` if the file cannot be read, so that adding it reports the reason.
    fn is_sqlite(&self, found: &FoundEntry) -> bool {
        open_scanned(&self.view.path(&found.source))
            .and_then(|mut file| sqlite::read_header(&mut file))
            .map_or(true, |header| header.is_some())
    }

    fn try_add(
        &mut self,
        found: &FoundEntry,
        known: Option<&IndexEntry>,
    ) -> Result<Added, PackError> {
        if found.entry.kind != EntryKind::File {
            return self.add_folder_or_link(found).map(Added::from);
        }
        // On a frozen drive a database and its journals belong together as they are.
        if self.view.is_frozen(&found.source) {
            let snapshot = self.view.path(&found.source);
            let added = open_scanned(&snapshot)
                .map_err(PackError::Source)
                .and_then(|file| self.add_file(found, file));
            match added {
                Ok(entry) => return Ok(entry.into()),
                Err(fatal @ PackError::Fatal(_)) => return Err(fatal),
                // For example a file of OneDrive that is only in the cloud: only the drive itself
                // can load it.
                Err(PackError::Source(_)) => {}
            }
        }
        let mut file = open_scanned(&found.source).map_err(PackError::Source)?;
        if let Some(header) = sqlite::read_header(&mut file).map_err(PackError::Source)? {
            // Closing the file later would end the lock that SQLite needs for its copy.
            drop(file);
            return self.add_sqlite(found, known, header.is_wal);
        }
        self.add_file(found, file).map(Added::from)
    }

    fn add_folder_or_link(&mut self, found: &FoundEntry) -> Result<IndexEntry, PackError> {
        let source = self.view.path(&found.source);
        let entry = found.entry.clone();
        let mut header = tar::Header::new_gnu();
        let name = tar_name(&entry).map_err(PackError::Source)?;
        let meta = std::fs::symlink_metadata(&source).map_err(PackError::Source)?;
        header.set_metadata(&meta);
        header.set_size(0);
        let written = if entry.kind == EntryKind::Link {
            let to = std::fs::read_link(&source).map_err(PackError::Source)?;
            self.tar.append_link(&mut header, name, to)
        } else {
            self.tar.append_data(&mut header, name, io::empty())
        };
        written.map_err(|err| PackError::Fatal(err.into()))?;
        Ok(entry)
    }

    /// Lets SQLite copy the database, so that another program can keep using it meanwhile.
    fn add_sqlite(
        &mut self,
        found: &FoundEntry,
        known: Option<&IndexEntry>,
        is_wal: bool,
    ) -> Result<Added, PackError> {
        let source = found.source.as_path();
        let before = JournalState::of(source);
        let mut failure = None;
        // Without its journal nobody uses a database in WAL mode, and SQLite would create one.
        if !is_wal || before.has_journal() {
            // Taken before copying: a change meanwhile then counts as new in the next backup.
            let meta = std::fs::symlink_metadata(source).map_err(PackError::Source)?;
            self.check_state(meta.len())?;
            let copy = self.path.with_extension("sqlite-copy");
            let added = match sqlite::copy(source, &copy, is_wal, &self.cancel) {
                Ok(()) => Some(self.add_sqlite_copy(found, known, &copy, &meta)),
                Err(CopyError::Cancelled) => Some(Err(PipelineError::Cancelled.into())),
                Err(CopyError::Failed(reason)) => {
                    failure = Some(reason);
                    None
                }
            };
            let _ = std::fs::remove_file(&copy);
            if let Some(added) = added {
                return added;
            }
        }
        let start = self.position()?;
        let file = open_scanned(source).map_err(PackError::Source)?;
        let mut added = Added::from(self.add_file(found, file)?);
        if before.has_journal() || JournalState::of(source) != before {
            let Some(reason) = failure else {
                self.cut_back_to(start)?;
                return Err(PackError::Source(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "another program keeps changing this file",
                )));
            };
            added.doubt = Some(format!(
                "SQLite database in use, stored but possibly damaged: {reason}"
            ));
        }
        Ok(added)
    }

    fn add_sqlite_copy(
        &mut self,
        found: &FoundEntry,
        known: Option<&IndexEntry>,
        copy: &Path,
        meta: &std::fs::Metadata,
    ) -> Result<Added, PackError> {
        let failed = |err: io::Error| PackError::Fatal(err.into());
        let (sha256, size) = sha256_file(copy).map_err(|err| failed(io::Error::other(err)))?;
        let entry = IndexEntry {
            size,
            mtime_ns: meta.modified().map_or(0, mtime_ns),
            mode: super::scan::mode(meta),
            is_in_base: false,
            sha256: Some(sha256),
            ..found.entry.clone()
        };
        let finished = |entry| Added {
            entry,
            includes_journals: true,
            doubt: None,
        };
        if let Some(known) = known
            && (known.kind, &known.sha256, known.mode) == (entry.kind, &entry.sha256, entry.mode)
        {
            return Ok(finished(IndexEntry {
                is_in_base: true,
                ..known.clone()
            }));
        }
        self.check_state(size)?;
        let mut header = tar::Header::new_gnu();
        header.set_metadata(meta);
        header.set_size(size);
        let name = tar_name(&entry).map_err(PackError::Source)?;
        let content = File::open(copy).map_err(failed)?;
        self.tar
            .append_data(&mut header, name, content)
            .map_err(failed)?;
        Ok(finished(entry))
    }

    fn add_file(&mut self, found: &FoundEntry, file: File) -> Result<IndexEntry, PackError> {
        let mut entry = found.entry.clone();
        entry.is_in_base = false;
        let mut header = tar::Header::new_gnu();
        let name = tar_name(&entry).map_err(PackError::Source)?;
        let meta = file.metadata().map_err(PackError::Source)?;
        // Taken before reading: a change during the backup then counts as new in the next one.
        entry.size = meta.len();
        entry.mtime_ns = meta.modified().map_or(0, mtime_ns);
        entry.mode = super::scan::mode(&meta);
        // The size may have changed a lot since the scan.
        self.check_state(entry.size)?;
        header.set_metadata(&meta);
        header.set_size(entry.size);
        let start = self.position()?;
        let mut source = SourceReader {
            file,
            remaining: entry.size,
            cancel: Arc::clone(&self.cancel),
            failure: None,
        };
        let Err(err) = self.tar.append_data(&mut header, name, &mut source) else {
            return Ok(entry);
        };
        if self.cancel.load(Ordering::Acquire) {
            return Err(PackError::Fatal(PipelineError::Cancelled));
        }
        let Some(failure) = source.failure else {
            return Err(PackError::Fatal(err.into()));
        };
        self.cut_back_to(start)?;
        Err(PackError::Source(failure))
    }

    fn position(&mut self) -> Result<u64, PipelineError> {
        Ok(self.tar.get_mut().stream_position()?)
    }

    /// Removes an entry that is only half written.
    fn cut_back_to(&mut self, start: u64) -> Result<(), PipelineError> {
        let out = self.tar.get_mut();
        out.seek(SeekFrom::Start(start))?;
        out.get_ref().set_len(start)?;
        Ok(())
    }

    fn finish(mut self, index: &FileIndex) -> Result<u64, PipelineError> {
        let json = serde_json::to_vec(index)
            .map_err(|err| PipelineError::Producer(format!("the list of files failed: {err}")))?;
        let mut header = tar::Header::new_gnu();
        header.set_size(json.len() as u64);
        header.set_mode(0o600);
        self.tar
            .append_data(&mut header, INDEX_ENTRY, json.as_slice())?;
        let mut out = self.tar.into_inner()?;
        out.flush()?;
        Ok(out.get_ref().metadata()?.len())
    }
}

/// Opens a file that the scan found. Who may write to the folder could have replaced it, or a folder
/// above it, meanwhile: with a link to a file that only the service may read, or with a pipe that
/// blocks forever.
fn open_scanned(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() || !is_still_at(&file, path)? {
        return Err(io::Error::other(
            "it was replaced or moved during the backup",
        ));
    }
    Ok(file)
}

/// Whether `path`, which had no links in it, still leads to `file` itself.
#[cfg(target_os = "linux")]
fn is_still_at(file: &File, path: &Path) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    match std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
        Ok(opened) => Ok(opened == path),
        Err(_) => Ok(std::fs::canonicalize(path)? == path),
    }
}

#[cfg(not(target_os = "linux"))]
fn is_still_at(_file: &File, path: &Path) -> io::Result<bool> {
    Ok(!std::fs::symlink_metadata(path)?.is_symlink())
}

/// The name inside the archive, exactly as the system has it.
fn tar_name(entry: &IndexEntry) -> io::Result<PathBuf> {
    let raw = archive_name_bytes(&entry.path);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(std::ffi::OsString::from_vec(raw).into())
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(raw).map(PathBuf::from).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the name contains invalid characters; rename the file",
            )
        })
    }
}

/// Reads exactly as many bytes as the header of the tar entry says, and remembers whether reading
/// failed, not writing.
struct SourceReader {
    file: File,
    remaining: u64,
    cancel: Arc<AtomicBool>,
    failure: Option<io::Error>,
}

impl SourceReader {
    fn fail(&mut self, err: io::Error) -> io::Error {
        let kind = err.kind();
        self.failure = Some(err);
        // Not `Interrupted`, which `io::copy` would try again.
        io::Error::new(
            if kind == io::ErrorKind::Interrupted {
                io::ErrorKind::Other
            } else {
                kind
            },
            "reading the file failed",
        )
    }
}

impl Read for SourceReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        if self.cancel.load(Ordering::Acquire) {
            return Err(io::Error::other("cancelled"));
        }
        let limit = usize::try_from(self.remaining).map_or(buf.len(), |r| r.min(buf.len()));
        match self.file.read(&mut buf[..limit]) {
            Ok(0) => Err(self.fail(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "another program keeps changing this file",
            ))),
            Ok(n) => {
                self.remaining -= n as u64;
                Ok(n)
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => Err(err),
            Err(err) => Err(self.fail(err)),
        }
    }
}
