use super::*;

/// Persistent warm-standby cursor & verification state file under `<data_dir>/standby_state.json`.
pub const STANDBY_STATE_FILE: &str = "standby_state.json";

/// After this time without backups, one database of a `*` task counts as removed from its server.
const RETIRED_SOURCE_DAYS: i64 = 14;

/// Failed attempts to rebuild a mirror from the same FULL backup.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeedFailure {
    pub full_guid: String,
    pub count: u32,
    pub last_failed_utc: DateTime<Utc>,
}

/// Persisted cursor and verification state for one `(task_id, source_key)` warm-standby database.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StandbyDbState {
    pub task_id: String,
    pub source_key: String,
    pub source_database: String,
    pub target_database: String,
    pub engine: DatabaseEngine,
    pub applied_full_guid: Option<String>,
    pub applied_recovery_fork_id: Option<String>,
    pub applied_last_lsn: Option<String>,
    pub applied_backup_id: Option<String>,
    pub covered_until_utc: Option<DateTime<Utc>>,
    pub last_sync_utc: Option<DateTime<Utc>>,
    pub last_checkdb_utc: Option<DateTime<Utc>>,
    pub last_checkdb_passed: Option<bool>,
    pub last_checkdb_summary: Option<String>,
    pub verified_full_guid: Option<String>,
    pub last_applied_steps: usize,
    pub last_error: Option<String>,
    /// Hard failover fence set by Emergency Promote (`WITH RECOVERY`): refuses automatic re-seed (#113).
    #[serde(default)]
    pub promoted_at_utc: Option<DateTime<Utc>>,
    /// Most recent FULL backup GUID on which isolated `DBCC CHECKDB` / PG check was attempted (pass OR fail, #113).
    #[serde(default)]
    pub last_attempted_checkdb_full_guid: Option<String>,
    /// Timestamp of the last CHECKDB attempt (used for cooldown on repeated failures, #113).
    #[serde(default)]
    pub last_attempted_checkdb_utc: Option<DateTime<Utc>>,
    /// Last applied restore mode (`NoRecovery` / `Standby` / `Recovery`) for mode-transition detection (#113).
    #[serde(default)]
    pub applied_restore_mode: Option<RestoreMirrorMode>,
    /// Cumulative logical file metadata from the applied FULL+DIFF+LOG chain for incremental WITH MOVE (#70).
    #[serde(default)]
    pub applied_logical_files: Vec<MsSqlLogicalFile>,
    /// The PostgreSQL mirror was created with a write mark. Without the mark it is not ours anymore.
    #[serde(default)]
    pub pg_write_protected: bool,
    /// Judging by the rhythm of the stored backups, a newer one should have arrived by this time.
    #[serde(default)]
    pub newer_backup_expected_by_utc: Option<DateTime<Utc>>,
    /// Spaces out rebuilds that keep failing, because each one downloads the whole FULL again.
    #[serde(default)]
    pub seed_failure: Option<SeedFailure>,
    /// Set by "Mirror again" after a failover: the target may still hold the production database, so
    /// the mirror is only rebuilt once no database with that name exists.
    #[serde(default)]
    pub requires_absent_target: bool,
    /// Started when an operator went back to an earlier point on this server. Until the takeover
    /// succeeds, the online database is only such a candidate, so another point may replace it.
    #[serde(default)]
    pub takeover_candidate_since_utc: Option<DateTime<Utc>>,
}

impl StandbyDbState {
    /// The last check ended without a result, for example because the connection broke. That says
    /// nothing about damage in the database.
    #[must_use]
    pub fn check_incomplete(&self) -> bool {
        self.last_checkdb_passed == Some(false)
            && self
                .last_checkdb_summary
                .as_deref()
                .is_some_and(|text| !super::reports_corruption(text))
    }

    #[must_use]
    pub fn empty(
        task_id: impl Into<String>,
        source_key: impl Into<String>,
        source_database: impl Into<String>,
        target_database: impl Into<String>,
        engine: DatabaseEngine,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            source_key: source_key.into(),
            source_database: source_database.into(),
            target_database: target_database.into(),
            engine,
            applied_full_guid: None,
            applied_recovery_fork_id: None,
            applied_last_lsn: None,
            applied_backup_id: None,
            covered_until_utc: None,
            last_sync_utc: None,
            last_checkdb_utc: None,
            last_checkdb_passed: None,
            last_checkdb_summary: None,
            verified_full_guid: None,
            last_applied_steps: 0,
            last_error: None,
            promoted_at_utc: None,
            last_attempted_checkdb_full_guid: None,
            last_attempted_checkdb_utc: None,
            applied_restore_mode: None,
            applied_logical_files: Vec::new(),
            pg_write_protected: false,
            newer_backup_expected_by_utc: None,
            seed_failure: None,
            requires_absent_target: false,
            takeover_candidate_since_utc: None,
        }
    }

    /// Forgets which backups the target contains, so that the next sync rebuilds it.
    pub(super) fn clear_cursor(&mut self) {
        self.applied_full_guid = None;
        self.applied_recovery_fork_id = None;
        self.applied_last_lsn = None;
        self.applied_backup_id = None;
        self.covered_until_utc = None;
        self.applied_restore_mode = None;
        self.applied_logical_files.clear();
    }

    /// Whether the last look at the storage found no newer backup although one was due.
    #[must_use]
    pub fn source_is_silent(&self) -> bool {
        self.promoted_at_utc.is_none()
            && matches!(
                (self.last_sync_utc, self.newer_backup_expected_by_utc),
                (Some(looked), Some(expected)) if looked > expected
            )
    }

    /// Whether the last look at the storage proves that backups still arrive. A promoted mirror is
    /// no longer updated, so it proves nothing.
    fn source_delivers(&self) -> bool {
        self.promoted_at_utc.is_none()
            && matches!(
                (self.last_sync_utc, self.newer_backup_expected_by_utc),
                (Some(looked), Some(expected)) if looked <= expected
            )
    }
}

/// Tasks whose next run skips the pause after failed rebuilds, by data directory and task ID.
static SEED_RETRY_REQUESTS: Mutex<BTreeSet<(PathBuf, String)>> = Mutex::new(BTreeSet::new());

fn seed_retry_requests() -> MutexGuard<'static, BTreeSet<(PathBuf, String)>> {
    SEED_RETRY_REQUESTS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

fn seed_retry_key(data_dir: &Path, task_id: &str) -> (PathBuf, String) {
    (data_dir.to_path_buf(), task_id.trim().to_ascii_lowercase())
}

/// Atomic JSON store tracking incremental warm-standby restore progress and `DBCC CHECKDB` results.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StandbyStateStore {
    pub entries: BTreeMap<String, StandbyDbState>,
}

impl StandbyStateStore {
    #[must_use]
    pub fn entry_key(task_id: &str, source_key: &str) -> String {
        Self::entry_key_for_engine(DatabaseEngine::MsSql, task_id, source_key)
    }

    #[must_use]
    pub fn entry_key_for_engine(engine: DatabaseEngine, task_id: &str, source_key: &str) -> String {
        format!(
            "{}::{}",
            task_id.trim().to_ascii_lowercase(),
            db2worm_core::source_id_key(engine, source_key)
        )
    }

    /// Loads `standby_state.json`, failing closed (`Err`) if the file exists (or existence cannot
    /// be determined) but cannot be read or parsed. All sync/promote/scheduler decision paths MUST
    /// call this instead of `load` so a transient lock or corrupt file never drops failover fences (#14).
    pub fn load_checked(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join(STANDBY_STATE_FILE);
        match path.try_exists() {
            Ok(false) => return Ok(Self::default()),
            Ok(true) => {}
            Err(err) => {
                return Err(format!(
                    "failed checking standby state file '{}': {err}",
                    path.display()
                ));
            }
        }
        let raw = std::fs::read_to_string(&path).map_err(|err| {
            format!(
                "failed reading standby state file '{}': {err}",
                path.display()
            )
        })?;
        serde_json::from_str(&raw).map_err(|err| {
            format!(
                "failed parsing standby state file '{}': {err}",
                path.display()
            )
        })
    }

    /// Display-only loader that logs and returns an empty store when `standby_state.json` cannot be
    /// read or parsed. Mutating sync/promote/scheduler paths MUST use [`Self::load_checked`] (#14).
    #[must_use]
    pub fn load(data_dir: &Path) -> Self {
        match Self::load_checked(data_dir) {
            Ok(store) => store,
            Err(err) => {
                warn!(error = %err, "Failed loading standby_state.json; returning empty state for read-only display (#14)");
                Self::default()
            }
        }
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(data_dir).map_err(|e| format!("create data_dir failed: {e}"))?;
        let path = data_dir.join(STANDBY_STATE_FILE);
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize standby state failed: {e}"))?;
        let tmp = data_dir.join(format!(".standby_state.{}.tmp", OperationId::new()));
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)
                .map_err(|e| format!("create standby state tmp failed: {e}"))?;
            f.write_all(json.as_bytes())
                .map_err(|e| format!("write standby state tmp failed: {e}"))?;
            f.sync_all()
                .map_err(|e| format!("sync standby state tmp failed: {e}"))?;
        }
        db2worm_core::atomic_replace_file(&tmp, &path)
            .map_err(|e| format!("atomic replace standby_state.json failed: {e}"))
    }

    #[must_use]
    pub fn get(&self, task_id: &str, source_key: &str) -> Option<&StandbyDbState> {
        self.entries.get(&Self::entry_key(task_id, source_key))
    }

    #[must_use]
    pub fn get_for_engine(
        &self,
        engine: DatabaseEngine,
        task_id: &str,
        source_key: &str,
    ) -> Option<&StandbyDbState> {
        let key = Self::entry_key_for_engine(engine, task_id, source_key);
        if let Some(found) = self.entries.get(&key)
            && (engine != DatabaseEngine::PostgreSql
                || (found.engine == DatabaseEngine::PostgreSql
                    && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &found.source_key)
                        == db2worm_core::source_id_key(DatabaseEngine::PostgreSql, source_key)))
        {
            return Some(found);
        }
        // Preserve pre-upgrade lowercased PostgreSQL entries only when their stored `source_key`
        // matches case-sensitively, so `Shop` and `shop` can never collide (#65).
        if engine == DatabaseEngine::PostgreSql {
            let legacy_key = Self::entry_key(task_id, source_key);
            if legacy_key != key
                && let Some(entry) = self.entries.get(&legacy_key)
                && entry.engine == DatabaseEngine::PostgreSql
                && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &entry.source_key)
                    == db2worm_core::source_id_key(DatabaseEngine::PostgreSql, source_key)
            {
                return Some(entry);
            }
        }
        None
    }

    pub fn upsert(&mut self, state: StandbyDbState) {
        let key = Self::entry_key_for_engine(state.engine, &state.task_id, &state.source_key);
        if state.engine == DatabaseEngine::PostgreSql {
            let state_src_key =
                db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &state.source_key);
            // If a legacy lowercased entry for a DIFFERENT-case PG DB occupies `key`, relocate it
            // to its case-preserving key instead of overwriting its cursor or failover fence (#65).
            let relocate = self.entries.get(&key).and_then(|e| {
                if e.engine == DatabaseEngine::PostgreSql
                    && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &e.source_key)
                        != state_src_key
                {
                    let new_k = Self::entry_key_for_engine(e.engine, &e.task_id, &e.source_key);
                    (new_k != key).then_some(new_k)
                } else {
                    None
                }
            });
            if let Some(new_k) = relocate
                && let Some(existing) = self.entries.remove(&key)
            {
                self.entries.insert(new_k, existing);
            }
            let legacy_key = Self::entry_key(&state.task_id, &state.source_key);
            if legacy_key != key
                && self.entries.get(&legacy_key).is_some_and(|e| {
                    e.engine == DatabaseEngine::PostgreSql
                        && db2worm_core::source_id_key(DatabaseEngine::PostgreSql, &e.source_key)
                            == state_src_key
                })
            {
                self.entries.remove(&legacy_key);
            }
        }
        self.entries.insert(key, state);
    }

    /// Lets the next run of `task_id` rebuild its mirrors at once, for an operator who fixed the cause.
    ///
    /// The run applies this itself under [`super::STANDBY_LOCK`], so the request also survives
    /// waiting behind another standby task.
    pub fn request_seed_retry(data_dir: &Path, task_id: &str) {
        seed_retry_requests().insert(seed_retry_key(data_dir, task_id));
    }

    /// Ends the pause after failed rebuilds if an operator asked for it. Needs [`super::STANDBY_LOCK`].
    pub(crate) fn apply_seed_retry_request(data_dir: &Path, task_id: &str) -> Result<(), String> {
        if !seed_retry_requests().remove(&seed_retry_key(data_dir, task_id)) {
            return Ok(());
        }
        let mut store = Self::load_checked(data_dir)?;
        let prefix = format!("{}::", task_id.trim().to_ascii_lowercase());
        let mut changed = false;
        for (key, entry) in &mut store.entries {
            if key.starts_with(&prefix) && entry.seed_failure.take().is_some() {
                changed = true;
            }
        }
        if changed {
            store.save(data_dir)?;
        }
        Ok(())
    }

    /// Lifts the failover fence of `target_database`, or of all promoted databases of the task.
    ///
    /// The forgotten mirror is rebuilt from scratch, but never over an existing database. Returns the
    /// released databases. Needs [`super::STANDBY_LOCK`].
    pub(crate) fn mirror_again(
        data_dir: &Path,
        task_id: &str,
        target_database: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let mut store = Self::load_checked(data_dir)?;
        let prefix = format!("{}::", task_id.trim().to_ascii_lowercase());
        let mut released = BTreeSet::new();
        for (key, entry) in &mut store.entries {
            if !key.starts_with(&prefix)
                || entry.promoted_at_utc.is_none()
                || target_database.is_some_and(|db| {
                    !db2worm_core::db_names_match(entry.engine, &entry.target_database, db)
                })
            {
                continue;
            }
            released.insert(entry.target_database.clone());
            let mut fresh = StandbyDbState::empty(
                &entry.task_id,
                &entry.source_key,
                &entry.source_database,
                &entry.target_database,
                entry.engine,
            );
            fresh.requires_absent_target = true;
            *entry = fresh;
        }
        if !released.is_empty() {
            store.save(data_dir)?;
        }
        Ok(released.into_iter().collect())
    }

    /// Moves the [`StandbyDbState::requires_absent_target`] mark away from entries that a promotion
    /// without an earlier sync stored under the target name. Returns whether there was one.
    pub(super) fn take_absent_target_mark(
        &mut self,
        engine: DatabaseEngine,
        task_id: &str,
        target_database: &str,
    ) -> bool {
        let prefix = format!("{}::", task_id.trim().to_ascii_lowercase());
        let mut found = false;
        self.entries.retain(|key, e| {
            let is_marked = key.starts_with(&prefix)
                && e.requires_absent_target
                && db2worm_core::db_names_match(engine, &e.target_database, target_database);
            found |= is_marked;
            !is_marked
        });
        found
    }

    /// Mirrors of `task` whose main server stopped delivering backups.
    ///
    /// A `*` task skips a database that has been silent for weeks while others still get backups:
    /// it was removed from the main server, but its locked backups remain.
    #[must_use]
    pub fn silent_sources(&self, task: &RestoreMirrorTaskConfig) -> Vec<&StandbyDbState> {
        let mirrors = self.mirrors_of(task);
        let others_deliver = mirrors.iter().any(|e| e.source_delivers());
        mirrors
            .into_iter()
            .filter(|e| e.source_is_silent())
            .filter(|e| {
                let retired = e
                    .last_sync_utc
                    .zip(e.newer_backup_expected_by_utc)
                    .is_some_and(|(looked, expected)| {
                        looked - expected > chrono::Duration::days(RETIRED_SOURCE_DAYS)
                    });
                !(others_deliver && retired)
            })
            .collect()
    }

    /// Mirrors of `task` that get backups, and those that do not (promoted, or silent).
    pub(crate) fn mirrors_by_delivery(
        &self,
        task: &RestoreMirrorTaskConfig,
    ) -> (Vec<&StandbyDbState>, Vec<&StandbyDbState>) {
        self.mirrors_of(task)
            .into_iter()
            .partition(|e| e.source_delivers())
    }

    /// Entries of `task` for the databases that it mirrors now.
    pub(crate) fn mirrors_of(&self, task: &RestoreMirrorTaskConfig) -> Vec<&StandbyDbState> {
        let source = task.source_database.trim();
        self.entries_for_task(&task.id)
            .into_iter()
            .filter(|e| {
                source == "*" || db2worm_core::db_names_match(e.engine, &e.source_database, source)
            })
            .collect()
    }

    #[must_use]
    pub fn entries_for_task(&self, task_id: &str) -> Vec<&StandbyDbState> {
        let prefix = format!("{}::", task_id.trim().to_ascii_lowercase());
        self.entries
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v)
            .collect()
    }
}

/// Persistent ownership registry tracking temporary `<db>_RestoreTest` databases created by
/// DB2WORM so crash recovery can clean up its own stale test DBs while refusing to drop foreign DBs.
pub const OWNED_RESTORE_TEST_DBS_FILE: &str = "owned_restore_test_dbs.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RestoreTestOwnershipStore {
    #[serde(default)]
    pub owned_keys: BTreeSet<String>,
}

impl RestoreTestOwnershipStore {
    /// Builds a canonical ownership key scoped by engine, endpoint, and database name
    /// (case-insensitive for MS SQL, exact-case for PostgreSQL).
    #[must_use]
    pub fn build_key(
        engine: DatabaseEngine,
        host: &str,
        port: Option<u16>,
        instance_name: Option<&str>,
        target_db: &str,
    ) -> String {
        let default_port = match engine {
            DatabaseEngine::MsSql => 1433,
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => 5432,
        };
        let eff_port = port.unwrap_or(default_port);
        let inst = instance_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "-".to_string());
        let engine_slug = match engine {
            DatabaseEngine::MsSql => "mssql",
            DatabaseEngine::PostgreSql | DatabaseEngine::Files => "postgresql",
        };
        format!(
            "{engine_slug}:{}:{eff_port}:{inst}:{}",
            host.trim().to_ascii_lowercase(),
            db2worm_core::db_name_key(engine, target_db),
        )
    }

    /// Loads `<data_dir>/owned_restore_test_dbs.json`, failing closed on corrupt JSON or I/O errors.
    pub fn load_checked(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join(OWNED_RESTORE_TEST_DBS_FILE);
        match std::fs::read_to_string(&path) {
            Ok(raw) => serde_json::from_str(&raw).map_err(|err| {
                format!(
                    "Failed parsing restore-test ownership registry '{}': {err}",
                    path.display()
                )
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(format!(
                "Failed reading restore-test ownership registry '{}': {err}",
                path.display()
            )),
        }
    }

    #[must_use]
    pub fn is_owned(&self, key: &str) -> bool {
        self.owned_keys.contains(key)
    }

    pub fn record_owned(&mut self, data_dir: &Path, key: String) -> Result<(), String> {
        self.owned_keys.insert(key);
        self.save(data_dir)
    }

    pub fn remove_owned(&mut self, data_dir: &Path, key: &str) -> Result<(), String> {
        if self.owned_keys.remove(key) {
            self.save(data_dir)?;
        }
        Ok(())
    }

    fn save(&self, data_dir: &Path) -> Result<(), String> {
        use std::io::Write as _;
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        let target = data_dir.join(OWNED_RESTORE_TEST_DBS_FILE);
        let tmp = data_dir.join(format!(
            ".{OWNED_RESTORE_TEST_DBS_FILE}.{}.tmp",
            OperationId::new()
        ));
        let payload = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        if let Err(err) = f.write_all(&payload).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(err.to_string());
        }
        drop(f);
        db2worm_core::atomic_replace_file(&tmp, &target).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            e.to_string()
        })
    }
}
