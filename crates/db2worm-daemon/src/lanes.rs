//! Decides which background jobs may run side by side.
//!
//! - **Heavy** work (FULL, DIFF, restore tests, hotspare syncs) stays one at a time: it shares the
//!   staging disk, the CPU and the upload bandwidth.
//! - **LOG** backups have their own lane, so a FULL that takes hours no longer delays the recovery
//!   point of the other databases.
//! - An **emergency** restore starts at once.
//! - Maintenance (updates, benchmarks, cutover, catalog reconstruction) needs all lanes.
//!
//! Two jobs never work on the same database: each one holds the database's locks meanwhile. The
//! exception is a LOG backup beside a FULL or DIFF of the same database: SQL Server allows both at
//! once, and a FULL that takes an hour must not cost an hour of recovery points.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, RwLock};

use crate::run_lock::{self, RunLock};

/// Serializes every read-modify-write of `daemon_alert_state.json`.
pub(crate) static ALERT_STATE_LOCK: AsyncMutex<()> = AsyncMutex::const_new(());

/// Retention deletes under the write half. An emergency restore holds the read half, so the
/// archives that it reads do not expire underneath it.
pub(crate) static RETENTION_GATE: RwLock<()> = RwLock::const_new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Heavy,
    Log,
    Emergency,
}

/// Holds one lane until dropped.
#[derive(Debug)]
pub struct LaneGuard {
    _lane: OwnedMutexGuard<()>,
    _run_lock: Option<RunLock>,
}

/// Holds all lanes until dropped.
#[derive(Debug)]
pub struct ExclusiveGuard {
    _lanes: [LaneGuard; 3],
}

#[derive(Debug, Clone, Default)]
pub struct ExecutionLanes {
    heavy: Arc<AsyncMutex<()>>,
    emergency: Arc<AsyncMutex<()>>,
    log: Arc<AsyncMutex<()>>,
    /// Data folder whose `run-once` runs must not overlap with ours.
    data_dir: Arc<OnceLock<PathBuf>>,
}

impl ExecutionLanes {
    /// From now on, jobs and a `run-once` with the same data folder wait for each other.
    pub(crate) fn exclude_run_once(&self, data_dir: &Path) {
        let _ = self.data_dir.set(data_dir.to_path_buf());
    }

    pub async fn enter(&self, lane: Lane) -> LaneGuard {
        let mutex = match lane {
            Lane::Heavy => &self.heavy,
            Lane::Log => &self.log,
            Lane::Emergency => &self.emergency,
        };
        let guard = Arc::clone(mutex).lock_owned().await;
        let run_lock = match self.data_dir.get() {
            // An emergency restore waits for nobody.
            Some(dir) if lane == Lane::Emergency => run_lock::try_shared(dir),
            Some(dir) => Some(run_lock::shared(dir).await),
            None => None,
        };
        LaneGuard {
            _lane: guard,
            _run_lock: run_lock,
        }
    }

    /// Waits for all lanes. Always the same order, with the LOG lane last: LOG backups go on while
    /// this waits for a long FULL.
    pub async fn exclusive(&self) -> ExclusiveGuard {
        ExclusiveGuard {
            _lanes: [
                self.enter(Lane::Heavy).await,
                self.enter(Lane::Emergency).await,
                self.enter(Lane::Log).await,
            ],
        }
    }

    /// Takes all lanes only when nothing runs right now.
    #[must_use]
    pub fn try_exclusive(&self) -> Option<ExclusiveGuard> {
        let try_enter = |mutex: &Arc<AsyncMutex<()>>| {
            Some(LaneGuard {
                _lane: Arc::clone(mutex).try_lock_owned().ok()?,
                _run_lock: match self.data_dir.get() {
                    Some(dir) => Some(run_lock::try_shared(dir)?),
                    None => None,
                },
            })
        };
        Some(ExclusiveGuard {
            _lanes: [
                try_enter(&self.heavy)?,
                try_enter(&self.emergency)?,
                try_enter(&self.log)?,
            ],
        })
    }

    fn is_heavy_busy(&self) -> bool {
        self.heavy.try_lock().is_err()
    }
}

/// What a postponed LOG backup waits for.
#[derive(Debug, Clone)]
enum LogBlocker {
    Database(Arc<AsyncMutex<()>>),
    HeavyLane,
}

/// Collects the databases that a LOG run left out because a longer job was using them. The
/// coordinator repeats the run once they are free.
#[derive(Debug, Clone, Default)]
pub struct LogDeferral {
    lanes: ExecutionLanes,
    blockers: Arc<Mutex<Vec<LogBlocker>>>,
}

impl LogDeferral {
    #[must_use]
    pub fn new(lanes: ExecutionLanes) -> Self {
        Self {
            lanes,
            blockers: Arc::default(),
        }
    }

    /// `true` while a FULL may still be on its way, so a missing FULL is no error yet.
    pub(crate) fn is_full_possibly_running(&self) -> bool {
        self.lanes.is_heavy_busy()
    }

    /// Repeats the LOG run once LOG backups of this database are admitted again.
    pub(crate) fn wait_for_log_gate(&self, locks: &DatabaseLocks) {
        self.push(LogBlocker::Database(Arc::clone(&locks.log)));
    }

    /// Repeats the LOG run once the FULL or DIFF of this database is done.
    pub(crate) fn wait_for_data_backup(&self, locks: &DatabaseLocks) {
        self.push(LogBlocker::Database(Arc::clone(&locks.data)));
    }

    pub(crate) fn wait_for_heavy_lane(&self) {
        self.push(LogBlocker::HeavyLane);
    }

    fn push(&self, blocker: LogBlocker) {
        self.blockers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(blocker);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blockers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }

    /// Returns once the first postponed database is free again.
    pub async fn wait_until_free(&self) {
        let first = self
            .blockers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .first()
            .cloned();
        match first {
            Some(LogBlocker::Database(lock)) => drop(lock.lock().await),
            Some(LogBlocker::HeavyLane) => drop(self.lanes.enter(Lane::Heavy).await),
            None => {}
        }
    }
}

/// The locks of one database on one server.
///
/// - `data` is held by everything but a LOG backup, for as long as it runs.
/// - `log` is held by LOG backups. A FULL or DIFF holds it as well until its own backup starts,
///   because it first uploads what earlier runs left behind. A restore holds it to its end.
///
/// Whoever waits for both takes `data` first. A LOG backup only ever tries `data`.
#[derive(Debug, Clone, Default)]
pub(crate) struct DatabaseLocks {
    data: Arc<AsyncMutex<()>>,
    log: Arc<AsyncMutex<()>>,
}

impl DatabaseLocks {
    /// Keeps every other job away from the database.
    pub(crate) async fn lock_all(&self) -> DatabaseGuard {
        let data = Arc::clone(&self.data).lock_owned().await;
        let log = Arc::clone(&self.log).lock_owned().await;
        DatabaseGuard {
            data: Some(data),
            log: LogGate(Arc::new(Mutex::new(Some(log)))),
        }
    }

    /// For a LOG backup, which may run beside a FULL or DIFF.
    pub(crate) async fn lock_for_log(&self) -> DatabaseGuard {
        self.with_log(Arc::clone(&self.log).lock_owned().await)
    }

    /// Like [`Self::lock_for_log`], but `None` instead of waiting.
    pub(crate) fn try_lock_for_log(&self) -> Option<DatabaseGuard> {
        let log = Arc::clone(&self.log).try_lock_owned().ok()?;
        Some(self.with_log(log))
    }

    fn with_log(&self, log: OwnedMutexGuard<()>) -> DatabaseGuard {
        DatabaseGuard {
            data: Arc::clone(&self.data).try_lock_owned().ok(),
            log: LogGate(Arc::new(Mutex::new(Some(log)))),
        }
    }

    fn is_in_use(&self) -> bool {
        Arc::strong_count(&self.data) > 1 || Arc::strong_count(&self.log) > 1
    }
}

/// Holds the locks of one database until dropped.
#[derive(Debug)]
pub(crate) struct DatabaseGuard {
    data: Option<OwnedMutexGuard<()>>,
    log: LogGate,
}

impl DatabaseGuard {
    /// `true` for a LOG backup while a FULL or DIFF of the same database runs.
    pub(crate) const fn is_beside_data_backup(&self) -> bool {
        self.data.is_none()
    }

    pub(crate) fn log_gate(&self) -> LogGate {
        self.log.clone()
    }
}

/// Lets a FULL or DIFF admit LOG backups of its database before it is done itself.
#[derive(Debug, Clone)]
pub struct LogGate(Arc<Mutex<Option<OwnedMutexGuard<()>>>>);

impl LogGate {
    pub(crate) fn open(&self) {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).take();
    }
}

/// The locks of one database on one server. `source_id` comes from `build_source_id`.
pub(crate) fn database_locks(data_dir: &Path, source_id: &str) -> DatabaseLocks {
    static LOCKS: Mutex<Option<HashMap<String, DatabaseLocks>>> = Mutex::new(None);
    let key = format!("{}|{}", data_dir.display(), source_id.to_lowercase());
    let mut guard = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
    let locks = guard.get_or_insert_with(HashMap::new);
    locks.retain(|known, lock| *known == key || lock.is_in_use());
    locks.entry(key).or_default().clone()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::time::Duration;

    async fn finishes<F: Future>(fut: F) -> bool {
        tokio::time::timeout(Duration::from_millis(50), fut)
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn log_and_emergency_run_beside_heavy_work_but_not_beside_maintenance() {
        let lanes = ExecutionLanes::default();
        let full = lanes.enter(Lane::Heavy).await;
        assert!(finishes(lanes.enter(Lane::Log)).await);
        assert!(finishes(lanes.enter(Lane::Emergency)).await);
        assert!(!finishes(lanes.enter(Lane::Heavy)).await);
        assert!(lanes.try_exclusive().is_none());

        // Maintenance that waits for the FULL must not hold up LOG backups.
        let waiting = tokio::spawn({
            let lanes = lanes.clone();
            async move { lanes.exclusive().await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(finishes(lanes.enter(Lane::Log)).await);

        drop(full);
        let maintenance = waiting.await;
        assert!(maintenance.is_ok());
        assert!(!finishes(lanes.enter(Lane::Log)).await);
        assert!(!finishes(lanes.enter(Lane::Emergency)).await);
        drop(maintenance);
        assert!(lanes.try_exclusive().is_some());
    }

    #[tokio::test]
    async fn jobs_wait_for_a_run_once_but_an_emergency_does_not() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("db2worm-lanes-{}", std::process::id()));
        let lanes = ExecutionLanes::default();
        lanes.exclude_run_once(&dir);
        let once = run_lock::ExclusiveRunLock::acquire(&dir, Duration::ZERO).await?;
        assert!(!finishes(lanes.enter(Lane::Log)).await);
        assert!(finishes(lanes.enter(Lane::Emergency)).await);
        assert!(lanes.try_exclusive().is_none());
        drop(once);
        let job = lanes.enter(Lane::Log).await;
        assert!(
            run_lock::ExclusiveRunLock::acquire(&dir, Duration::ZERO)
                .await
                .is_err()
        );
        drop(job);
        assert!(lanes.try_exclusive().is_some());
        let _ = std::fs::remove_dir_all(dir);
        Ok(())
    }

    #[tokio::test]
    async fn database_locks_are_shared_per_server_database_and_data_dir() {
        let dir = Path::new("/a");
        let held = database_locks(dir, "mssql:SRV:1433:-:ERP").lock_all().await;
        assert!(
            database_locks(dir, "mssql:srv:1433:-:erp")
                .try_lock_for_log()
                .is_none()
        );
        assert!(
            database_locks(dir, "mssql:srv:1433:-:shop")
                .try_lock_for_log()
                .is_some()
        );
        assert!(
            database_locks(Path::new("/b"), "mssql:srv:1433:-:erp")
                .try_lock_for_log()
                .is_some()
        );
        drop(held);
        assert!(
            database_locks(dir, "mssql:srv:1433:-:erp")
                .try_lock_for_log()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_log_runs_beside_a_full_but_not_beside_a_restore_or_another_log() {
        let locks = DatabaseLocks::default();
        let full = locks.lock_all().await;
        assert!(!full.is_beside_data_backup());
        // The FULL still uploads what earlier runs left behind.
        assert!(locks.try_lock_for_log().is_none());
        assert!(!finishes(locks.lock_for_log()).await);

        full.log_gate().open();
        let log = locks.lock_for_log().await;
        assert!(log.is_beside_data_backup());
        assert!(locks.try_lock_for_log().is_none());
        drop(full);
        // A restore or the next FULL waits for the LOG that is still running.
        assert!(!finishes(locks.lock_all()).await);
        drop(log);

        // Alone, a LOG keeps the FULL away: it may have to upload an earlier one itself.
        let log = locks.try_lock_for_log().unwrap();
        assert!(!log.is_beside_data_backup());
        assert!(!finishes(locks.lock_all()).await);
        drop(log);
        assert!(finishes(locks.lock_all()).await);
    }

    #[tokio::test]
    async fn postponed_log_waits_for_the_database_or_the_heavy_lane() {
        let lanes = ExecutionLanes::default();
        let empty = LogDeferral::new(lanes.clone());
        assert!(empty.is_empty() && finishes(empty.wait_until_free()).await);

        let locks = DatabaseLocks::default();
        let for_gate = LogDeferral::new(lanes.clone());
        for_gate.wait_for_log_gate(&locks);
        let for_full = LogDeferral::new(lanes.clone());
        for_full.wait_for_data_backup(&locks);
        assert!(!for_gate.is_empty());
        let held = locks.lock_all().await;
        assert!(!finishes(for_gate.wait_until_free()).await);
        held.log_gate().open();
        assert!(finishes(for_gate.wait_until_free()).await);
        assert!(!finishes(for_full.wait_until_free()).await);
        drop(held);
        assert!(finishes(for_full.wait_until_free()).await);

        let deferral = LogDeferral::new(lanes.clone());
        deferral.wait_for_heavy_lane();
        let full = lanes.enter(Lane::Heavy).await;
        assert!(deferral.is_full_possibly_running());
        assert!(!finishes(deferral.wait_until_free()).await);
        drop(full);
        assert!(!deferral.is_full_possibly_running());
        assert!(finishes(deferral.wait_until_free()).await);
    }
}
