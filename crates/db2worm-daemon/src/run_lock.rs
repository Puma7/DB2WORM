//! Keeps the daemon and a `run-once` started beside it from working on the same backups at once.
//!
//! Every job of the daemon holds `<data_dir>/run.lock` shared, `run-once` holds it alone. The
//! operating system releases the lock when a process ends, so a crash never leaves one behind.

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;
use std::time::Duration;

use tracing::{info, warn};

const RUN_LOCK_FILE: &str = "run.lock";
const POLL: Duration = Duration::from_millis(500);

/// Held until dropped. Empty where the file system knows no locks; jobs must run there, too.
#[derive(Debug)]
pub(crate) struct RunLock {
    _file: Option<File>,
}

fn open(data_dir: &Path) -> std::io::Result<File> {
    let path = data_dir.join(RUN_LOCK_FILE);
    // `run-once` may have created the file as another user. Reading is enough for a lock.
    File::open(&path).or_else(|_| {
        std::fs::create_dir_all(data_dir)?;
        OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
    })
}

/// `None` while another process holds the lock.
fn try_lock(data_dir: &Path, lock: fn(&File) -> Result<(), TryLockError>) -> Option<RunLock> {
    let result = open(data_dir)
        .map_err(TryLockError::Error)
        .and_then(|file| lock(&file).map(|()| file));
    match result {
        Ok(file) => Some(RunLock { _file: Some(file) }),
        Err(TryLockError::WouldBlock) => None,
        Err(TryLockError::Error(err)) => {
            warn!(error = %err, "Cannot lock '{RUN_LOCK_FILE}' in the data folder; continuing without it");
            Some(RunLock { _file: None })
        }
    }
}

pub(crate) fn try_shared(data_dir: &Path) -> Option<RunLock> {
    try_lock(data_dir, File::try_lock_shared)
}

/// Waits until no `run-once` is working.
pub(crate) async fn shared(data_dir: &Path) -> RunLock {
    let mut has_reported = false;
    loop {
        if let Some(lock) = try_shared(data_dir) {
            return lock;
        }
        if !has_reported {
            info!("Waiting for a 'db2wormd run-once' that is running beside the service");
            has_reported = true;
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Holds off the jobs of the daemon while a command-line run works.
#[derive(Debug)]
pub struct ExclusiveRunLock {
    _lock: RunLock,
}

impl ExclusiveRunLock {
    /// Waits up to `max_wait` for running jobs. The error is meant for the operator.
    pub async fn acquire(data_dir: &Path, max_wait: Duration) -> Result<Self, String> {
        let deadline = tokio::time::Instant::now() + max_wait;
        loop {
            if let Some(lock) = try_lock(data_dir, File::try_lock) {
                return Ok(Self { _lock: lock });
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "The DB2WORM service or another 'run-once' is running a job with the data folder '{}' right now, and two runs at once could damage a backup chain. Next step: repeat the command when that job is done, or start the job in the web interface, which queues it",
                    data_dir.display()
                ));
            }
            tokio::time::sleep(POLL.min(max_wait)).await;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn run_once_and_daemon_jobs_exclude_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let short = Duration::from_millis(10);
        let full = try_shared(dir.path()).unwrap();
        let log = try_shared(dir.path()).unwrap();
        let err = ExclusiveRunLock::acquire(dir.path(), short).await;
        assert!(err.unwrap_err().contains("Next step"));
        drop(full);
        assert!(ExclusiveRunLock::acquire(dir.path(), short).await.is_err());
        drop(log);

        let once = ExclusiveRunLock::acquire(dir.path(), short).await.unwrap();
        assert!(try_shared(dir.path()).is_none());
        assert!(ExclusiveRunLock::acquire(dir.path(), short).await.is_err());
        assert!(
            tokio::time::timeout(short, shared(dir.path()))
                .await
                .is_err()
        );
        drop(once);
        shared(dir.path()).await;
    }
}
