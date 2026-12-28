//! Backup files that SQL Server finished although the run around them failed.
//!
//! `BACKUP LOG` truncates the transaction log the moment it ends, and a regular FULL becomes the base
//! of all later DIFFs. When anything fails between that moment and the pending-upload journal, the
//! file in staging is the only copy. The next run of the same database picks it up here.

use super::*;

/// A staging directory without a journal entry that holds one regular LOG or FULL.
struct Leftover {
    dir: PathBuf,
    backup_id: BackupId,
    native_file: PathBuf,
    kind: BackupKind,
    marker: StagingMarker,
}

fn staging_base(cfg: &DaemonConfig, opts: &PipelineExecutionOptions) -> PathBuf {
    opts.staging_root_override
        .clone()
        .unwrap_or_else(|| cfg.data_dir.join("staging"))
}

/// Staging directories that belong to a pending upload, as written and with links resolved.
pub(super) fn journaled_staging_dirs(
    data_dir: &Path,
) -> Result<std::collections::HashSet<PathBuf>, PipelineError> {
    let mut dirs = std::collections::HashSet::new();
    for rec in list_pending_uploads_checked(data_dir, None, None)? {
        dirs.extend(std::fs::canonicalize(&rec.staging_dir));
        dirs.insert(rec.staging_dir);
    }
    Ok(dirs)
}

pub(super) fn is_journaled(dir: &Path, journaled: &std::collections::HashSet<PathBuf>) -> bool {
    journaled.contains(dir)
        || std::fs::canonicalize(dir).is_ok_and(|canonical| journaled.contains(&canonical))
}

/// The backup operation directories directly below `staging`. Links are never followed.
fn operation_dirs(staging: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(staging) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| {
            is_db2worm_op_staging_dir_name(&e.file_name().to_string_lossy())
                && e.file_type().is_ok_and(|t| t.is_dir())
        })
        .map(|e| e.path())
        .collect()
}

/// The kind of a native SQL Server file that DB2WORM must not lose.
fn irreplaceable_kind(file_name: &str) -> Option<BackupKind> {
    let name = file_name.to_ascii_lowercase();
    if name.ends_with(".trn") {
        Some(BackupKind::Log)
    } else if name.ends_with("_full.bak") {
        Some(BackupKind::Full)
    } else {
        None
    }
}

/// The leftovers of one database in `staging`, oldest first.
fn find_leftovers(cfg: &DaemonConfig, staging: &Path, source_id: &str) -> Vec<Leftover> {
    // A damaged journal may belong to any directory, so nothing can be decided then.
    let Ok(journaled) = journaled_staging_dirs(&cfg.data_dir) else {
        return Vec::new();
    };
    let wanted = db2worm_core::source_id_key(DatabaseEngine::MsSql, source_id);
    let mut found: Vec<Leftover> = operation_dirs(staging)
        .into_iter()
        .filter(|dir| !is_journaled(dir, &journaled))
        .filter_map(|dir| {
            let marker = read_staging_marker(&dir)?;
            let owner = marker.owner.as_ref()?;
            if marker.copy_only
                || db2worm_core::source_id_key(DatabaseEngine::MsSql, &owner.source_id) != wanted
            {
                return None;
            }
            let raw_id = dir.file_name()?.to_str()?.rsplit('_').next()?.to_string();
            let backup_id = serde_json::from_value(serde_json::Value::String(raw_id)).ok()?;
            let mut natives = std::fs::read_dir(&dir).ok()?.flatten().filter_map(|e| {
                let kind = irreplaceable_kind(&e.file_name().to_string_lossy())?;
                Some((e.path(), kind))
            });
            let (native_file, kind) = natives.next()?;
            if natives.next().is_some() {
                return None;
            }
            Some(Leftover {
                dir,
                backup_id,
                native_file,
                kind,
                marker,
            })
        })
        .collect();
    found.sort_by_key(|l| l.marker.created_at_utc);
    found
}

/// Journals the finished files that earlier runs of this database left in staging, so that the
/// normal replay uploads them. Files that cannot be read back stay where they are.
pub(super) async fn adopt_leftovers(
    cfg: &DaemonConfig,
    producer: &dyn BackupProducer,
    catalog: &Mutex<CatalogStore>,
    database_name: &str,
    next_kind: BackupKind,
    opts: &PipelineExecutionOptions,
    lzlab: Option<&LzLabArchiver>,
) -> Result<usize, PipelineError> {
    let Some((DatabaseEngine::MsSql, source_id)) = producer.source_identity(database_name) else {
        return Ok(0);
    };
    let staging = staging_base(cfg, opts);
    let mut leftovers = find_leftovers(cfg, &staging, &source_id);
    // The new FULL replaces an old one anyway.
    // Beside a running FULL, its file is no leftover.
    leftovers.retain(|l| {
        l.kind == BackupKind::Log || (next_kind != BackupKind::Full && !opts.is_beside_data_backup)
    });
    if leftovers.is_empty() {
        return Ok(0);
    }
    // Another server may have a database of the same name. The storage target does not matter: a newer
    // FULL moves the differential base wherever it is stored.
    let source_key = db2worm_core::source_id_key(DatabaseEngine::MsSql, &source_id);
    let stored: Vec<BackupManifest> = catalog
        .lock()
        .map_err(|_| PipelineError::Producer("Catalog mutex poisoned".to_string()))?
        .list_all_active_for_database(database_name)?
        .into_iter()
        .map(|row| row.manifest)
        .filter(|m| {
            m.engine == DatabaseEngine::MsSql
                && m.source_id.as_deref().is_some_and(|id| {
                    db2worm_core::source_id_key(DatabaseEngine::MsSql, id) == source_key
                })
        })
        .collect();

    let mut adopted = 0;
    for left in leftovers {
        let is_superseded = left.kind == BackupKind::Full
            && stored.iter().any(|m| {
                m.backup_kind == BackupKind::Full
                    && !m.is_copy_only
                    && m.created_at_utc > left.marker.created_at_utc
            });
        if is_superseded || stored.iter().any(|m| m.backup_id == left.backup_id) {
            continue;
        }
        let produced = match producer
            .read_finished_backup(database_name, &left.native_file)
            .await
        {
            Ok(produced) => produced,
            Err(err) => {
                warn!(
                    db = database_name,
                    file = %left.native_file.display(),
                    error = %err,
                    "An earlier run left a backup file that cannot be used; it stays in place"
                );
                continue;
            }
        };
        let guid = produced.mssql_lsn.as_ref().map(|l| &l.backup_set_guid);
        let is_stored = guid.is_some_and(|guid| {
            stored
                .iter()
                .filter_map(|m| m.mssql_lsn.as_ref())
                .any(|l| l.backup_set_guid.eq_ignore_ascii_case(guid))
        });
        if is_stored || produced.is_copy_only || produced.backup_kind != left.kind {
            continue;
        }
        let rec = PendingUploadRecord {
            backup_id: left.backup_id,
            database_name: produced.database_name,
            engine: produced.engine,
            backup_kind: produced.backup_kind,
            is_copy_only: false,
            staging_dir: left.dir.clone(),
            local_native_path: produced.local_file_path,
            original_file_name: produced.original_file_name,
            original_size_bytes: produced.original_size_bytes,
            sidecar_files: Vec::new(),
            created_at_utc: produced
                .mssql_lsn
                .as_ref()
                .and_then(|l| l.backup_finish_utc)
                .unwrap_or(left.marker.created_at_utc),
            mssql_lsn: produced.mssql_lsn,
            source_id: produced.source_id,
            pg_globals_status: None,
            pg_pitr: None,
            archive_format: opts.archive_format,
            subfolder_per_database: opts.subfolder_per_database,
            local_archive_path: None,
            local_recovery_sidecar_path: None,
            lzlab_profile: opts.lzlab_profile,
            lzlab_codec: opts.lzlab_codec,
            lzlab_zstd_level: opts.lzlab_zstd_level,
            lzlab_threads: lzlab.and_then(|lz| lz.config().max_threads),
            recovery_parity_k: opts.recovery_parity_k,
            manifest: None,
            local_copy: opts
                .local_copy
                .clone()
                .filter(|t| t.takes(left.marker.backup_kind)),
            server_free_bytes: check_available_space(&left.dir, 0)
                .map(|disk| disk.available_bytes)
                .unwrap_or_default(),
        };
        save_pending_record(&cfg.data_dir, &rec)?;
        adopted += 1;
        info!(
            db = database_name,
            backup_id = %rec.backup_id,
            kind = rec.backup_kind.as_str(),
            "Continuing with a finished backup file that an earlier run left in staging"
        );
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::success(
                left.marker.operation_id,
                "backup.leftover_adopted",
                format!(
                    "{database_name}: the {} of an interrupted run is complete and will be uploaded now",
                    rec.backup_kind.as_str()
                ),
            ));
        }
    }
    Ok(adopted)
}

/// Deletes FULL files of failed runs once a newer regular FULL is stored: no later DIFF builds on
/// them. LOG files are never deleted here.
pub(super) fn remove_superseded_fulls(
    cfg: &DaemonConfig,
    opts: &PipelineExecutionOptions,
    source_id: Option<&str>,
    stored_full_utc: DateTime<Utc>,
) {
    let Some(source_id) = source_id else {
        return;
    };
    for left in find_leftovers(cfg, &staging_base(cfg, opts), source_id) {
        if left.kind == BackupKind::Full
            && left.marker.created_at_utc < stored_full_utc
            && std::fs::remove_dir_all(&left.dir).is_ok()
        {
            info!(
                staging_dir = %left.dir.display(),
                "Removed the FULL of a failed run because a newer FULL is stored"
            );
        }
    }
}

/// Describes every irreplaceable file in staging that no pending upload takes care of.
pub(crate) fn report_leftovers(data_dir: &Path, extra_staging_roots: &[PathBuf]) -> Vec<String> {
    let Ok(journaled) = journaled_staging_dirs(data_dir) else {
        return Vec::new();
    };
    let mut roots = vec![data_dir.join("staging")];
    roots.extend(extra_staging_roots.iter().cloned());
    roots.sort();
    roots.dedup();
    let mut reports = Vec::new();
    for dir in roots.iter().flat_map(|root| operation_dirs(root)) {
        if is_journaled(&dir, &journaled) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut kind = None;
        let mut bytes = 0u64;
        for entry in entries.flatten() {
            bytes += entry.metadata().map_or(0, |m| m.len());
            kind = kind.or(irreplaceable_kind(&entry.file_name().to_string_lossy()));
        }
        let Some(kind) = kind else {
            continue;
        };
        let owner = read_staging_marker(&dir).and_then(|m| m.owner);
        let next_step = match (&owner, kind) {
            (Some(o), BackupKind::Log) => format!(
                "the next LOG, DIFF or FULL backup of '{}' uploads it if it is complete. If this message comes back, run a DIFF or FULL backup and then delete the folder",
                o.database_name
            ),
            (Some(o), _) => format!(
                "the next backup of '{}' uploads it, or a new FULL replaces and removes it",
                o.database_name
            ),
            (None, BackupKind::Log) => {
                "run a DIFF or FULL backup of this database, then delete the folder".to_string()
            }
            (None, _) => "run a FULL backup of this database, then delete the folder".to_string(),
        };
        reports.push(format!(
            "A {} file of an interrupted run is still in '{}' ({} MB). Next step: {next_step}",
            kind.as_str(),
            dir.display(),
            bytes.div_ceil(1_000_000)
        ));
    }
    reports
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::AtomicI64;

    use db2worm_catalog::ChainBreak;
    use tempfile::{TempDir, tempdir};

    use super::*;

    const DB: &str = "shop";

    #[derive(Clone, Copy, PartialEq)]
    enum Outcome {
        Works,
        /// The server finished the file, then a later step fails.
        FailsAfterCommit,
        /// The server is still writing when the daemon stops.
        NeverReturns,
        /// The operator cancels while the server is still writing.
        Cancelled,
    }

    /// A SQL Server that writes its LSN position into every file.
    struct FakeServer {
        source_id: &'static str,
        next: Mutex<Outcome>,
        position: AtomicI64,
        full_position: AtomicI64,
        is_readable: bool,
        /// Signalled once a backup that never returns has written its file.
        hangs: tokio::sync::Notify,
    }

    impl FakeServer {
        fn new() -> Self {
            Self {
                source_id: "mssql:sql1:default:-:shop",
                next: Mutex::new(Outcome::Works),
                position: AtomicI64::new(1),
                hangs: tokio::sync::Notify::new(),
                full_position: AtomicI64::new(0),
                is_readable: true,
            }
        }

        fn produced(&self, path: PathBuf, copy_only: bool) -> ProducedBackup {
            let text = std::fs::read_to_string(&path).unwrap();
            let mut parts = text.split(' ');
            let kind = match parts.next().unwrap() {
                "FULL" => BackupKind::Full,
                "DIFF" => BackupKind::Diff,
                _ => BackupKind::Log,
            };
            let number = |s: Option<&str>| s.unwrap().parse::<i64>().unwrap();
            let (position, full) = (number(parts.next()), number(parts.next()));
            // A LOG starts where the one before it ended, everything else overlaps.
            let first = position * 100 - if kind == BackupKind::Log { 100 } else { 10 };
            let time = DateTime::from_timestamp(1_750_000_000 + position * 60, 0);
            ProducedBackup {
                engine: DatabaseEngine::MsSql,
                database_name: DB.to_string(),
                backup_kind: kind,
                is_copy_only: copy_only,
                original_file_name: path.file_name().unwrap().to_string_lossy().into_owned(),
                original_size_bytes: text.len() as u64,
                local_file_path: path,
                sidecar_files: Vec::new(),
                mssql_lsn: Some(MsSqlLsnMetadata {
                    first_lsn: first.to_string(),
                    last_lsn: (position * 100).to_string(),
                    checkpoint_lsn: first.to_string(),
                    database_backup_lsn: "1".to_string(),
                    backup_set_guid: format!("guid-{position}"),
                    differential_base_guid: (kind == BackupKind::Diff)
                        .then(|| format!("guid-{full}")),
                    recovery_fork_id: "fork".to_string(),
                    backup_start_utc: time,
                    backup_finish_utc: time,
                    ..Default::default()
                }),
                source_id: Some(self.source_id.to_string()),
                pg_globals_status: None,
                pg_pitr: None,
            }
        }
    }

    #[async_trait]
    impl BackupProducer for FakeServer {
        async fn produce_backup(
            &self,
            _: &str,
            _: BackupKind,
            _: bool,
            _: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            unreachable!("the pipeline uses the commit hook")
        }

        async fn produce_backup_with_commit_hook(
            &self,
            _: &str,
            kind: BackupKind,
            copy_only: bool,
            staging_dir: &Path,
            on_committed: &(dyn Fn(PathBuf) + Send + Sync),
        ) -> Result<ProducedBackup, PipelineError> {
            let position = self.position.fetch_add(1, Ordering::SeqCst);
            if kind == BackupKind::Full {
                self.full_position.store(position, Ordering::SeqCst);
            }
            let ext = kind.native_mssql_extension();
            let path = staging_dir.join(format!("{DB}_{}.{ext}", kind.as_str()));
            let full = self.full_position.load(Ordering::SeqCst);
            std::fs::write(&path, format!("{} {position} {full}", kind.as_str()))?;
            let outcome = std::mem::replace(&mut *self.next.lock().unwrap(), Outcome::Works);
            if matches!(outcome, Outcome::NeverReturns | Outcome::Cancelled) {
                self.hangs.notify_one();
                std::future::pending::<()>().await;
            }
            on_committed(path.clone());
            if outcome == Outcome::FailsAfterCommit {
                return Err(PipelineError::Producer("VERIFYONLY failed".to_string()));
            }
            Ok(self.produced(path, copy_only))
        }

        fn source_identity(&self, _: &str) -> Option<(DatabaseEngine, String)> {
            Some((DatabaseEngine::MsSql, self.source_id.to_string()))
        }

        async fn read_finished_backup(
            &self,
            _: &str,
            native_file: &Path,
        ) -> Result<ProducedBackup, PipelineError> {
            if self.is_readable {
                Ok(self.produced(native_file.to_path_buf(), false))
            } else {
                Err(PipelineError::Producer("incomplete".to_string()))
            }
        }
    }

    struct Fixture {
        dir: TempDir,
        cfg: DaemonConfig,
        backend: Box<dyn StorageBackend>,
        /// Runs like the scheduler with a second copy in this folder.
        copies: Option<PathBuf>,
        /// A FULL or DIFF of the database runs at the same time.
        is_beside_data_backup: bool,
        catalog: Mutex<CatalogStore>,
        server: FakeServer,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempdir().unwrap();
            let storage = dir.path().join("storage");
            std::fs::create_dir_all(&storage).unwrap();
            let mut cfg = DaemonConfig {
                data_dir: dir.path().join("data"),
                network_profile: NetworkProfile::OfflineLan,
                encrypt_archives: false,
                ..Default::default()
            };
            cfg.storage.local_path = Some(storage.clone());
            Self {
                dir,
                copies: None,
                is_beside_data_backup: false,
                cfg,
                backend: Box::new(LocalStorageBackend::new(&storage).unwrap()),
                catalog: Mutex::new(CatalogStore::open_in_memory().unwrap()),
                server: FakeServer::new(),
            }
        }

        async fn run(
            &self,
            kind: BackupKind,
            copy_only: bool,
            outcome: Outcome,
        ) -> Result<(), PipelineError> {
            *self.server.next.lock().unwrap() = outcome;
            let guard = DiskGuardConfig {
                full_reserve_bytes: 0,
                diff_reserve_bytes: 0,
                log_reserve_bytes: 0,
                ..Default::default()
            };
            let cancel = crate::JobCancelHandle::new();
            let opts = PipelineExecutionOptions {
                archive_format: ArchiveFormat::None,
                preflight_already_verified: self.copies.is_some(),
                is_beside_data_backup: self.is_beside_data_backup,
                local_copy: self.copies.clone().map(|root| LocalCopyTarget {
                    root,
                    subfolder_per_database: true,
                    retention_days: None,
                    ..Default::default()
                }),
                progress: (outcome == Outcome::Cancelled).then(|| {
                    crate::JobCoordinator::new()
                        .make_progress_handle(OperationId::new(), cancel.clone())
                }),
                ..Default::default()
            };
            let run = execute_backup_pipeline_with_options(
                &self.cfg,
                &self.server,
                None,
                self.backend.as_ref(),
                &self.catalog,
                DB,
                kind,
                copy_only,
                1024,
                None,
                WormProtectionLevel::Configured,
                &guard,
                &opts,
            );
            if outcome == Outcome::NeverReturns {
                tokio::select! {
                    _ = run => panic!("the backup returned"),
                    () = self.server.hangs.notified() => return Ok(()),
                }
            }
            if outcome == Outcome::Cancelled {
                let (result, ()) = tokio::join!(run, async {
                    self.server.hangs.notified().await;
                    cancel.try_request_cancel().unwrap();
                });
                return result.map(|_| ());
            }
            run.await.map(|_| ())
        }

        async fn works(&self, kind: BackupKind) {
            self.run(kind, false, Outcome::Works).await.unwrap();
        }

        /// Native files that are still in staging.
        fn staged(&self) -> Vec<String> {
            let mut names: Vec<String> = operation_dirs(&self.cfg.data_dir.join("staging"))
                .iter()
                .flat_map(|dir| std::fs::read_dir(dir).unwrap().flatten())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|name| irreplaceable_kind(name).is_some())
                .collect();
            names.sort();
            names
        }

        fn stored(&self) -> usize {
            let catalog = self.catalog.lock().unwrap();
            catalog.list_all_active_for_database(DB).unwrap().len()
        }

        fn chain_break(&self) -> Option<ChainBreak> {
            let target = &self.cfg.storage.target_id;
            let catalog = self.catalog.lock().unwrap();
            catalog
                .mssql_chain_break(DB, self.server.source_id, target)
                .unwrap()
        }
    }

    use BackupKind::{Diff, Full, Log};
    use Outcome::{Cancelled, FailsAfterCommit, NeverReturns, Works};

    #[tokio::test]
    async fn a_log_beside_a_running_full_leaves_its_files_alone() {
        let mut fx = Fixture::new();
        fx.works(Full).await;
        // The new FULL is still being written: its file has no journal yet.
        fx.run(Full, false, NeverReturns).await.unwrap();
        // Another one is done and waits for its upload.
        let storage = std::mem::replace(
            &mut fx.backend,
            Box::new(super::super::local_copy::OfflineStorage::new("offline")),
        );
        assert!(fx.run(Full, false, Works).await.is_err());
        fx.backend = storage;
        assert_eq!(fx.staged(), ["shop_FULL.bak", "shop_FULL.bak"]);

        fx.is_beside_data_backup = true;
        fx.works(Log).await;
        assert_eq!(fx.staged(), ["shop_FULL.bak", "shop_FULL.bak"]);
        assert_eq!(fx.stored(), 2);

        // Without a FULL beside it, the same files are leftovers.
        fx.is_beside_data_backup = false;
        fx.works(Log).await;
        assert!(fx.staged().is_empty());
        assert!(fx.stored() >= 4);
    }

    #[tokio::test]
    async fn a_full_admits_logs_as_soon_as_its_own_backup_starts() {
        let fx = Fixture::new();
        let locks = crate::lanes::DatabaseLocks::default();
        let guard = locks.lock_all().await;
        let gate = guard.log_gate();
        let opts = PipelineExecutionOptions {
            archive_format: ArchiveFormat::None,
            log_gate: Some(gate),
            ..Default::default()
        };
        *fx.server.next.lock().unwrap() = NeverReturns;
        let guard_cfg = DiskGuardConfig::default();
        let run = execute_backup_pipeline_with_options(
            &fx.cfg,
            &fx.server,
            None,
            fx.backend.as_ref(),
            &fx.catalog,
            DB,
            Full,
            false,
            1024,
            None,
            WormProtectionLevel::Configured,
            &guard_cfg,
            &opts,
        );
        assert!(locks.try_lock_for_log().is_none());
        tokio::select! {
            _ = run => panic!("the backup returned"),
            () = fx.server.hangs.notified() => {}
        }
        let log = locks.try_lock_for_log().unwrap();
        assert!(log.is_beside_data_backup());
    }

    #[tokio::test]
    async fn a_cancelled_full_that_the_server_may_have_finished_is_kept() {
        let fx = Fixture::new();
        let err = fx.run(Full, false, Cancelled).await.unwrap_err();
        assert!(matches!(err, PipelineError::Cancelled), "{err}");
        assert_eq!(fx.staged(), ["shop_FULL.bak"]);
        fx.works(Diff).await;
        assert_eq!((fx.stored(), fx.chain_break()), (2, None));

        assert!(fx.run(Full, true, Cancelled).await.is_err());
        assert!(fx.staged().is_empty());
    }

    #[tokio::test]
    async fn a_pending_log_gets_a_new_name_when_other_content_holds_its_own() {
        for is_same_size in [true, false] {
            let mut fx = Fixture::new();
            fx.works(Full).await;
            let online =
                std::mem::replace(&mut fx.backend, Box::new(OfflineStorage::new("NAS off")));
            assert!(fx.run(Log, false, Works).await.is_err());
            fx.backend = online;
            let pending = list_pending_uploads(&fx.cfg.data_dir, None);
            let manifest = pending[0].manifest.clone().unwrap();
            let dir = fx.dir.path().join("storage/DB2WORM/shop/LOG");
            std::fs::create_dir_all(&dir).unwrap();
            let taken = dir.join(&manifest.archive_file_name);
            let size = manifest.archive_size_bytes as usize + usize::from(!is_same_size);
            std::fs::write(&taken, vec![b'x'; size]).unwrap();

            fx.works(Log).await;
            assert_eq!((fx.stored(), fx.chain_break()), (3, None));
            assert_eq!(std::fs::read(&taken).unwrap(), vec![b'x'; size]);
            assert!(list_pending_uploads(&fx.cfg.data_dir, None).is_empty());
        }
    }

    #[tokio::test]
    async fn a_backup_stays_in_the_journal_until_the_catalog_knows_it() {
        let mut fx = Fixture::new();
        let path = fx.dir.path().join("catalog.db");
        fx.catalog = Mutex::new(CatalogStore::open(&path).unwrap());
        fx.works(Full).await;
        let sql = rusqlite::Connection::open(&path).unwrap();
        sql.execute_batch(
            "CREATE TRIGGER disk_full BEFORE INSERT ON backups BEGIN SELECT RAISE(ABORT, 'disk full'); END;",
        )
        .unwrap();
        assert!(fx.run(Log, false, Works).await.is_err());
        assert_eq!(list_pending_uploads(&fx.cfg.data_dir, None).len(), 1);

        sql.execute_batch("DROP TRIGGER disk_full;").unwrap();
        fx.works(Log).await;
        assert_eq!((fx.stored(), fx.chain_break()), (3, None));
    }

    #[tokio::test]
    async fn a_pending_backup_of_another_server_is_left_alone() {
        let mut fx = Fixture::new();
        let online = std::mem::replace(&mut fx.backend, Box::new(OfflineStorage::new("NAS off")));
        assert!(fx.run(Log, false, Works).await.is_err());
        fx.backend = online;
        fx.server.source_id = "mssql:sql2:default:-:shop";
        fx.works(Log).await;
        assert_eq!(fx.stored(), 1);
        assert_eq!(list_pending_uploads(&fx.cfg.data_dir, None).len(), 1);
    }

    #[test]
    fn an_interrupted_cluster_copy_of_postgres_is_removed() {
        for (engine, is_removed) in [
            (DatabaseEngine::PostgreSql, true),
            (DatabaseEngine::MsSql, false),
        ] {
            let dir = tempdir().unwrap();
            let op = dir.path().join("staging").join(format!(
                "{}_shop_{}",
                OperationId::new(),
                BackupId::new()
            ));
            std::fs::create_dir_all(op.join(PG_BASEBACKUP_DIR)).unwrap();
            let marker = StagingMarker {
                backup_kind: Full,
                copy_only: false,
                operation_id: OperationId::new(),
                created_at_utc: Utc::now(),
                engine: Some(engine),
                owner: None,
            };
            let json = serde_json::to_string(&marker).unwrap();
            std::fs::write(op.join(STAGING_MARKER_FILE), json).unwrap();
            cleanup_stale_staging_dirs(dir.path(), &[]);
            assert_eq!(!op.exists(), is_removed);
        }
    }

    #[tokio::test]
    async fn the_next_log_repairs_the_chain_after_a_failure_behind_the_commit() {
        let fx = Fixture::new();
        fx.works(Full).await;
        fx.works(Log).await;
        assert!(fx.run(Log, false, FailsAfterCommit).await.is_err());
        assert_eq!(fx.staged(), ["shop_LOG.trn"]);

        fx.works(Log).await;
        assert_eq!(fx.stored(), 4);
        assert_eq!(fx.chain_break(), None);
        assert!(fx.staged().is_empty());
        // Nothing is left to do for later runs.
        fx.works(Log).await;
        assert_eq!(fx.stored(), 5);
    }

    #[tokio::test]
    async fn a_leftover_does_not_stop_the_second_copy_during_an_outage() {
        let mut fx = Fixture::new();
        fx.works(Full).await;
        assert!(fx.run(Log, false, FailsAfterCommit).await.is_err());
        let copies = fx.dir.path().join("copies");
        let copied_logs = || {
            std::fs::read_dir(copies.join(DB).join("LOG")).map_or(0, |dir| {
                dir.flatten()
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".trn"))
                    .count()
            })
        };
        let online = std::mem::replace(&mut fx.backend, Box::new(OfflineStorage::new("NAS off")));
        fx.copies = Some(copies.clone());
        let err = fx.run(Log, false, Works).await.unwrap_err();
        assert!(matches!(err, PipelineError::OnlyLocalCopy { .. }), "{err}");
        assert_eq!(copied_logs(), 1);
        assert_eq!(list_pending_uploads(&fx.cfg.data_dir, None).len(), 2);

        // Both LOGs follow, and the older one gets its copy too.
        fx.backend = online;
        fx.copies = None;
        fx.works(Log).await;
        assert_eq!(fx.stored(), 4);
        assert_eq!(copied_logs(), 2);
        assert_eq!(fx.chain_break(), None);
    }

    #[tokio::test]
    async fn files_of_a_daemon_that_stopped_during_the_backup_are_used_later() {
        let fx = Fixture::new();
        fx.run(Full, false, NeverReturns).await.unwrap();
        assert_eq!(fx.staged(), ["shop_FULL.bak"]);
        // The LOG run uploads that FULL before it is interrupted itself.
        fx.run(Log, false, NeverReturns).await.unwrap();
        assert_eq!(fx.stored(), 1);
        assert_eq!(cleanup_stale_staging_dirs(&fx.cfg.data_dir, &[]), 0);
        assert_eq!(fx.staged(), ["shop_LOG.trn"]);
        let reports = report_leftovers(&fx.cfg.data_dir, &[]);
        assert_eq!(reports.len(), 1, "{reports:?}");
        assert!(reports[0].contains("Next step") && reports[0].contains(DB));

        fx.works(Diff).await;
        assert_eq!(fx.stored(), 3);
        assert_eq!(fx.chain_break(), None);
        assert!(report_leftovers(&fx.cfg.data_dir, &[]).is_empty());
    }

    #[tokio::test]
    async fn a_copy_only_backup_is_not_kept_when_the_daemon_stops() {
        let fx = Fixture::new();
        fx.run(Full, true, NeverReturns).await.unwrap();
        assert!(operation_dirs(&fx.cfg.data_dir.join("staging")).is_empty());
    }

    #[tokio::test]
    async fn an_unusable_log_stays_in_place_and_the_gap_is_visible_until_a_diff() {
        let mut fx = Fixture::new();
        fx.server.is_readable = false;
        fx.works(Full).await;
        fx.works(Log).await;
        fx.run(Log, false, NeverReturns).await.unwrap();
        fx.works(Log).await;
        assert_eq!(fx.chain_break(), Some(ChainBreak::LogGap));
        let alert = || {
            let source = fx.server.source_id;
            crate::executor::broken_chain_detail(&fx.cfg, &fx.catalog, DB, source, Log)
        };
        assert!(alert().unwrap().contains("run a DIFF or FULL backup"));
        // The alert stays until the gap is closed, however many LOG backups work.
        fx.works(Log).await;
        assert!(alert().is_some());
        fx.works(Diff).await;
        fx.works(Log).await;
        assert_eq!((fx.chain_break(), alert()), (None, None));
        fx.works(Full).await;
        assert_eq!(fx.staged(), ["shop_LOG.trn"]);
    }

    #[tokio::test]
    async fn a_gap_after_a_test_full_asks_for_a_full_and_not_for_a_diff() {
        let mut fx = Fixture::new();
        fx.server.is_readable = false;
        fx.run(Full, true, Works).await.unwrap();
        fx.works(Log).await;
        fx.run(Log, false, NeverReturns).await.unwrap();
        fx.works(Log).await;
        assert_eq!(fx.chain_break(), Some(ChainBreak::LogGap));
        let source = fx.server.source_id;
        let alert =
            crate::executor::broken_chain_detail(&fx.cfg, &fx.catalog, DB, source, Log).unwrap();
        assert!(alert.contains("run a FULL backup"), "{alert}");
        assert!(alert.contains("a DIFF does not help"), "{alert}");
        fx.works(Full).await;
        fx.works(Log).await;
        assert_eq!(fx.chain_break(), None);
    }

    #[tokio::test]
    async fn files_of_another_server_are_not_used() {
        let mut fx = Fixture::new();
        fx.works(Full).await;
        fx.run(Log, false, NeverReturns).await.unwrap();
        fx.server.source_id = "mssql:sql2:default:-:shop";
        fx.works(Log).await;
        assert_eq!(fx.stored(), 2);
        assert_eq!(fx.staged(), ["shop_LOG.trn"]);
    }

    #[tokio::test]
    async fn a_full_of_another_server_does_not_replace_a_leftover() {
        let mut fx = Fixture::new();
        fx.run(Full, false, NeverReturns).await.unwrap();
        fx.server.source_id = "mssql:sql2:default:-:shop";
        fx.works(Full).await;
        assert_eq!(fx.stored(), 1);
        fx.server.source_id = "mssql:sql1:default:-:shop";
        fx.works(Diff).await;
        assert_eq!(fx.stored(), 3);
        assert!(fx.staged().is_empty());
    }

    #[tokio::test]
    async fn a_new_full_replaces_the_full_of_a_failed_run_but_no_log() {
        let fx = Fixture::new();
        assert!(fx.run(Full, false, FailsAfterCommit).await.is_err());
        assert_eq!(fx.staged(), ["shop_FULL.bak"]);
        fx.works(Full).await;
        assert!(fx.staged().is_empty());
        assert_eq!(fx.stored(), 1);
        assert!(fx.run(Log, false, FailsAfterCommit).await.is_err());
        assert_eq!(fx.staged(), ["shop_LOG.trn"]);
        fx.run(Full, false, Works).await.unwrap();
        assert_eq!(fx.stored(), 3);
    }

    #[test]
    fn markers_of_older_versions_still_load() {
        let dir = tempdir().unwrap();
        std::fs::write(
            dir.path().join(STAGING_MARKER_FILE),
            format!(
                r#"{{"backup_kind":"LOG","copy_only":false,"operation_id":"{}","created_at_utc":"2026-01-01T00:00:00Z"}}"#,
                OperationId::new()
            ),
        )
        .unwrap();
        assert_eq!(read_staging_marker(dir.path()).unwrap().owner, None);
    }
}
