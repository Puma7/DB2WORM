//! Decides which background jobs may run side by side.
//!
//! - **Heavy** work (FULL, DIFF, restore tests, hotspare syncs) stays one at a time: it shares the
//!   staging disk, the CPU and the upload bandwidth.
//! - **LOG** backups have their own lane, so a FULL that takes hours no longer delays the recovery
//!   point of the other databases.
//! - An **emergency** restore starts at once.
//! - Maintenance (updates, benchmarks, cutover, catalog reconstruction) needs all lanes.
//!
//! Two jobs never work on the same database: each one holds the database's lock meanwhile.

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

    pub(crate) fn wait_for_database(&self, lock: Arc<AsyncMutex<()>>) {
        self.push(LogBlocker::Database(lock));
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

/// The lock of one database on one server. `source_id` comes from `build_source_id`.
pub(crate) fn database_lock(data_dir: &Path, source_id: &str) -> Arc<AsyncMutex<()>> {
    static LOCKS: Mutex<Option<HashMap<String, Arc<AsyncMutex<()>>>>> = Mutex::new(None);
    let key = format!("{}|{}", data_dir.display(), source_id.to_lowercase());
    let mut guard = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
    let locks = guard.get_or_insert_with(HashMap::new);
    locks.retain(|known, lock| *known == key || Arc::strong_count(lock) > 1);
    Arc::clone(locks.entry(key).or_default())
}

#[cfg(test)]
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
    async fn database_lock_is_shared_per_server_database_and_data_dir() {
        let dir = Path::new("/a");
        let lock = database_lock(dir, "mssql:SRV:1433:-:ERP");
        let held = lock.lock().await;
        assert!(
            database_lock(dir, "mssql:srv:1433:-:erp")
                .try_lock()
                .is_err()
        );
        assert!(
            database_lock(dir, "mssql:srv:1433:-:shop")
                .try_lock()
                .is_ok()
        );
        assert!(
            database_lock(Path::new("/b"), "mssql:srv:1433:-:erp")
                .try_lock()
                .is_ok()
        );
        drop(held);
        assert!(
            database_lock(dir, "mssql:srv:1433:-:erp")
                .try_lock()
                .is_ok()
        );
    }

    #[tokio::test]
    async fn postponed_log_waits_for_the_database_or_the_heavy_lane() {
        let lanes = ExecutionLanes::default();
        let empty = LogDeferral::new(lanes.clone());
        assert!(empty.is_empty() && finishes(empty.wait_until_free()).await);

        let lock = Arc::new(AsyncMutex::new(()));
        let deferral = LogDeferral::new(lanes.clone());
        deferral.wait_for_database(Arc::clone(&lock));
        assert!(!deferral.is_empty());
        let held = lock.lock().await;
        assert!(!finishes(deferral.wait_until_free()).await);
        drop(held);
        assert!(finishes(deferral.wait_until_free()).await);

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
