//! Writes the found files into one tar file, with the index as its last entry.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use db2worm_core::file_index::{
    EntryKind, FileIndex, INDEX_ENTRY, IndexEntry, archive_name_bytes, mtime_ns, tar_file_name,
};
use db2worm_core::{BackupKind, DatabaseEngine, check_available_space};

use super::BaseState;
use super::scan::{FoundEntry, Problem, Scan, reason};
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

struct TarWriter {
    tar: tar::Builder<BufWriter<File>>,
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
    let mut writer = TarWriter {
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
        if found.entry.is_in_base {
            index.entries.push(found.entry.clone());
            continue;
        }
        match writer.add(found) {
            Ok(entry) => index.entries.push(entry),
            // Deleted since the scan.
            Err(PackError::Source(err)) if err.kind() == io::ErrorKind::NotFound => {}
            Err(PackError::Source(err)) => {
                problems.push((found.source.display().to_string(), reason(&err)));
                // An older version is better than none.
                index
                    .entries
                    .extend(base_entries.get(found.entry.path.as_str()).map(|e| keep(e)));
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

impl TarWriter {
    fn add(&mut self, found: &FoundEntry) -> Result<IndexEntry, PackError> {
        self.check_state(0)?;
        match self.try_add(found) {
            // Another program shortened the file meanwhile. That is over by now, or it is a file
            // that never holds still.
            Err(PackError::Source(err)) if err.kind() == io::ErrorKind::UnexpectedEof => {
                self.try_add(found)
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

    fn try_add(&mut self, found: &FoundEntry) -> Result<IndexEntry, PackError> {
        let mut entry = found.entry.clone();
        let mut header = tar::Header::new_gnu();
        let name = tar_name(&entry).map_err(PackError::Source)?;
        if entry.kind != EntryKind::File {
            let meta = std::fs::symlink_metadata(&found.source).map_err(PackError::Source)?;
            header.set_metadata(&meta);
            header.set_size(0);
            let written = if entry.kind == EntryKind::Link {
                let to = std::fs::read_link(&found.source).map_err(PackError::Source)?;
                self.tar.append_link(&mut header, name, to)
            } else {
                self.tar.append_data(&mut header, name, io::empty())
            };
            written.map_err(|err| PackError::Fatal(err.into()))?;
            return Ok(entry);
        }
        let file = open_scanned(&found.source).map_err(PackError::Source)?;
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
