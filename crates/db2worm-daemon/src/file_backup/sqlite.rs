//! Copies SQLite databases that another program may be using, with the backup function of SQLite
//! itself. A plain copy could mix old and new pages, or miss what only the journal holds.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use db2worm_core::file_index::mtime_ns;
use rusqlite::backup::{Backup, StepResult};
use rusqlite::{Connection, OpenFlags};

/// Every SQLite database starts with it.
const MAGIC: &[u8] = b"SQLite format 3\0";
/// Position of the byte that is 2 for a database in WAL mode.
const WAL_BYTE: usize = 18;
const HEADER_BYTES: usize = 20;

const WAL: &str = "-wal";
const ROLLBACK: &str = "-journal";
/// Only an index of the `-wal` file; SQLite builds it again.
const SHARED_MEMORY: &str = "-shm";

const PAGES_PER_STEP: i32 = 1000;
/// Lets other programs write between two steps.
const PAUSE: Duration = Duration::from_millis(5);
/// SQLite starts again when the database changes between two steps. After this many times the copy
/// is made in one go, and writing programs wait.
const MAX_RESTARTS: u32 = 3;
/// How long writing programs may have to wait. Many give up after a while.
const MAX_WRITE_BLOCK: Duration = Duration::from_secs(20);
/// How long another program may keep the database locked.
const MAX_LOCKED: Duration = Duration::from_secs(30);
const LOCKED_PAUSE: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Header {
    pub(super) is_wal: bool,
}

/// `None` if the file is no SQLite database. The file is at its start again afterwards.
pub(super) fn read_header(file: &mut File) -> io::Result<Option<Header>> {
    let mut start = Vec::with_capacity(HEADER_BYTES);
    file.by_ref()
        .take(HEADER_BYTES as u64)
        .read_to_end(&mut start)?;
    file.rewind()?;
    Ok(
        (start.len() == HEADER_BYTES && start.starts_with(MAGIC)).then(|| Header {
            is_wal: start[WAL_BYTE] == 2,
        }),
    )
}

/// The database that a journal with this name belongs to.
pub(super) fn database_of_journal(name: &OsStr) -> Option<OsString> {
    // Names on Windows are UTF-8 here as well, and the ending is plain ASCII.
    let name = name.to_str()?;
    [WAL, ROLLBACK]
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .filter(|database| !database.is_empty())
        .map(OsString::from)
}

/// Archive paths of the files that belong to an open database.
pub(super) fn journal_names(database: &str) -> [String; 3] {
    [WAL, ROLLBACK, SHARED_MEMORY].map(|suffix| format!("{database}{suffix}"))
}

type SizeAndDate = Option<(u64, i64)>;

/// Shows whether anybody writes to a database.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct JournalState {
    database: SizeAndDate,
    journals: [SizeAndDate; 2],
}

impl JournalState {
    pub(super) fn of(database: &Path) -> Self {
        let look = |suffix: &str| {
            let mut path = database.as_os_str().to_os_string();
            path.push(suffix);
            let meta = std::fs::symlink_metadata(PathBuf::from(path)).ok()?;
            Some((meta.len(), meta.modified().map_or(0, mtime_ns)))
        };
        Self {
            database: look(""),
            journals: [WAL, ROLLBACK].map(look),
        }
    }

    pub(super) fn has_journal(&self) -> bool {
        self.journals.iter().flatten().any(|(size, _)| *size > 0)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CopyError {
    Cancelled,
    /// SQLite cannot copy the database; the text says why.
    Failed(String),
}

impl From<rusqlite::Error> for CopyError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Failed(err.to_string())
    }
}

/// Copies the last committed state of `source` into the new file `target`, including what only the
/// journal holds.
pub(super) fn copy(
    source: &Path,
    target: &Path,
    is_wal: bool,
    cancel: &AtomicBool,
) -> Result<(), CopyError> {
    let _ = std::fs::remove_file(target);
    let from = open_read_only(source)?;
    let mut to = Connection::open(target)?;
    // The copy is only a temporary file.
    to.execute_batch("PRAGMA synchronous = OFF; PRAGMA journal_mode = OFF;")?;
    let backup = Backup::new(&from, &mut to)?;
    let mut held_since: Option<Instant> = None;
    let mut locked_since: Option<Instant> = None;
    let mut restarts = 0;
    let mut remaining = i32::MAX;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(CopyError::Cancelled);
        }
        // An open read transaction keeps the state. In WAL mode nobody has to wait for it.
        if held_since.is_none() && (is_wal || restarts >= MAX_RESTARTS) {
            from.execute_batch("BEGIN; PRAGMA schema_version;")?;
            held_since = Some(Instant::now());
        }
        if !is_wal && held_since.is_some_and(|since| since.elapsed() > MAX_WRITE_BLOCK) {
            return Err(CopyError::Failed(
                "another program keeps writing to it, and a copy in one go would block that program for too long".to_string(),
            ));
        }
        match backup.step(PAGES_PER_STEP)? {
            StepResult::Done => return Ok(()),
            StepResult::Busy | StepResult::Locked => {
                if locked_since.get_or_insert_with(Instant::now).elapsed() > MAX_LOCKED {
                    return Err(CopyError::Failed(
                        "another program keeps it locked".to_string(),
                    ));
                }
                std::thread::sleep(LOCKED_PAUSE);
            }
            _ => {
                locked_since = None;
                let left = backup.progress().remaining;
                // Without a restart there is less left after every step.
                if left >= remaining {
                    restarts += 1;
                }
                remaining = left;
                if held_since.is_none() {
                    std::thread::sleep(PAUSE);
                }
            }
        }
    }
}

fn open_read_only(source: &Path) -> rusqlite::Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        // `readonly_shm`: SQLite would otherwise create a `-shm` file that belongs to the service,
        // and the program of the database could not write to it.
        let path: String = source
            .as_os_str()
            .as_bytes()
            .iter()
            .map(|byte| match byte {
                b'/' => "/".to_string(),
                b if b.is_ascii_alphanumeric() => char::from(*b).to_string(),
                b => format!("%{b:02X}"),
            })
            .collect();
        Connection::open_with_flags(
            format!("file://{path}?readonly_shm=1"),
            flags | OpenFlags::SQLITE_OPEN_URI,
        )
    }
    #[cfg(not(unix))]
    Connection::open_with_flags(source, flags)
}
