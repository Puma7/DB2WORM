use super::*;

/// How long a sync may still wait for the network or the storage once a failover is waiting.
pub(crate) const OUTAGE_GRACE: Duration = Duration::from_secs(30);

/// How long an interrupted check may hold up the failover while its database is dropped.
const CHECK_DROP_LIMIT: Duration = Duration::from_secs(30);

struct Waiting {
    op_id: OperationId,
    data_dir: PathBuf,
    task_id: String,
    target_database: Option<String>,
}

/// Failovers that wait for [`STANDBY_LOCK`] or hold it.
static WAITING: Mutex<Vec<Waiting>> = Mutex::new(Vec::new());

fn waiting() -> MutexGuard<'static, Vec<Waiting>> {
    WAITING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Asks a running sync to make way for a failover, until dropped.
///
/// The sync stops its isolated check and all work on databases that the failover does not concern.
/// It still finishes the databases that are about to be promoted: backups that are not applied
/// before the promotion can never be applied afterwards.
pub(crate) struct PromotionRequest(OperationId);

impl PromotionRequest {
    pub(crate) fn announce(
        op_id: OperationId,
        data_dir: &Path,
        task_id: &str,
        target_database: Option<&str>,
    ) -> Self {
        waiting().push(Waiting {
            op_id,
            data_dir: data_dir.to_path_buf(),
            task_id: task_id.trim().to_string(),
            target_database: target_database
                .map(|db| db.trim().to_string())
                .filter(|db| !db.is_empty()),
        });
        Self(op_id)
    }
}

impl Drop for PromotionRequest {
    fn drop(&mut self) {
        waiting().retain(|w| w.op_id != self.0);
    }
}

fn is_waiting(data_dir: &Path) -> bool {
    waiting().iter().any(|w| w.data_dir == data_dir)
}

/// Whether failovers wait and none of them concerns this task (and database, when given).
pub(super) fn is_waiting_elsewhere(
    data_dir: &Path,
    task_id: &str,
    target_db: Option<&str>,
) -> bool {
    let all = waiting();
    let mut here = all.iter().filter(|w| w.data_dir == data_dir).peekable();
    here.peek().is_some()
        && !here.any(|w| {
            w.task_id.eq_ignore_ascii_case(task_id.trim())
                && match (w.target_database.as_deref(), target_db) {
                    (Some(promoted), Some(db)) => promoted.eq_ignore_ascii_case(db),
                    _ => true,
                }
        })
}

/// Whether a failover waits for exactly this database.
pub(super) fn is_waiting_for(data_dir: &Path, task_id: &str, target_db: &str) -> bool {
    is_waiting(data_dir) && !is_waiting_elsewhere(data_dir, task_id, Some(target_db))
}

async fn wait_until(is_true: impl Fn() -> bool) {
    while !is_true() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Runs `work`, but gives up (`None`) once a failover has waited for `grace`.
pub(crate) async fn unless_failover_waits<T>(
    data_dir: &Path,
    grace: Duration,
    work: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        done = work => Some(done),
        () = async {
            wait_until(|| is_waiting(data_dir)).await;
            tokio::time::sleep(grace).await;
        } => None,
    }
}

/// Runs a check, but gives up (`None`) as soon as a failover waits or the operator stops the mirror.
/// A check works on its own copy, so it may be cut off at any time.
pub(super) async fn unless_check_must_end<T>(
    data_dir: &Path,
    progress: Option<&crate::JobProgressHandle>,
    check: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        done = unless_failover_waits(data_dir, Duration::ZERO, check) => done,
        () = async {
            match progress {
                Some(p) => p.cancel_handle().wait_stop_requested().await,
                None => std::future::pending().await,
            }
        } => None,
    }
}

/// Runs `work`, but gives up (`None`) as soon as only failovers of other databases wait.
pub(super) async fn unless_failover_waits_elsewhere<T>(
    data_dir: &Path,
    task_id: &str,
    target_db: Option<&str>,
    work: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        done = work => Some(done),
        () = wait_until(|| is_waiting_elsewhere(data_dir, task_id, target_db)) => None,
    }
}

/// Drops the database of a check that was cut off. The server may need a moment to notice that.
pub(super) async fn drop_interrupted_check(
    executor: &dyn StandbyTargetExecutor,
    engine: DatabaseEngine,
    check_db: &str,
) {
    let mut last_error = "timed out".to_string();
    let dropped = tokio::time::timeout(CHECK_DROP_LIMIT, async {
        loop {
            let res = match engine {
                DatabaseEngine::MsSql => executor.drop_mssql_database(check_db).await,
                DatabaseEngine::PostgreSql | DatabaseEngine::Files => {
                    executor.drop_postgres_check_database(check_db).await
                }
            };
            match res {
                Ok(()) => break,
                Err(err) => last_error = err,
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    })
    .await;
    if dropped.is_err() {
        warn!(check_db = %check_db, error = %last_error, "Could not drop the check database after a failover stopped the check. Next step: drop it on the target server, or leave it to the next check");
    }
}
