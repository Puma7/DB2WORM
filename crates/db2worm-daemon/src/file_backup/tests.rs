use std::fs;

use tempfile::{TempDir, tempdir};

use super::restore::run_file_restore;
use super::*;
use crate::{BackgroundJobStatus, JobCancelHandle, JobCoordinator};
use db2worm_core::NetworkProfile;

struct Setup {
    dir: TempDir,
    cfg: DaemonConfig,
    job: FileJobConfig,
    catalog: Mutex<CatalogStore>,
    coordinator: JobCoordinator,
}

impl Setup {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        // The real path: macOS and some CI systems have a link above their temporary folder.
        let root = fs::canonicalize(dir.path()).unwrap();
        fs::create_dir_all(root.join("src/2026")).unwrap();
        fs::write(root.join("src/a.txt"), "first").unwrap();
        fs::write(root.join("src/2026/b.jpg"), "picture").unwrap();
        fs::write(root.join("src/2026/c.tmp"), "junk").unwrap();
        let mut cfg = DaemonConfig {
            data_dir: root.join("data"),
            network_profile: NetworkProfile::OfflineLan,
            tailscale_target_ip: None,
            ..Default::default()
        };
        cfg.storage.local_path = Some(root.join("nas"));
        cfg.storage.smb_unc = None;
        cfg.server.min_free_disk_gb = 0;
        fs::create_dir_all(&cfg.data_dir).unwrap();
        fs::create_dir_all(root.join("nas")).unwrap();
        let job = FileJobConfig {
            id: "images".to_string(),
            name: "Images".to_string(),
            folders: vec![root.join("src")],
            exclude: vec!["*.tmp".to_string()],
            encrypt: false,
            ..FileJobConfig::default()
        };
        Self {
            dir,
            cfg,
            job,
            catalog: Mutex::new(CatalogStore::open_in_memory().unwrap()),
            coordinator: JobCoordinator::new(),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        fs::canonicalize(self.dir.path()).unwrap().join(rel)
    }

    fn progress(&self) -> JobProgressHandle {
        let op = OperationId::new();
        let status =
            BackgroundJobStatus::new_queued(op, ScheduledAction::FullRegular, None, None, true);
        self.coordinator.record_job_entry(op, status);
        self.coordinator
            .make_progress_handle(op, JobCancelHandle::new())
    }

    async fn back_up(&self) -> ActionRunSummary {
        let progress = self.progress();
        run_file_backup(
            &self.cfg,
            &self.job,
            &self.catalog,
            progress.operation_id(),
            &progress,
        )
        .await
    }

    async fn back_up_ok(&self) {
        let summary = self.back_up().await;
        assert!(summary.failed_dbs.is_empty(), "{summary:?}");
        assert_eq!(summary.succeeded_dbs, ["Images"]);
        assert!(!summary.dead_man_pinged);
    }

    /// Newest first.
    fn stored(&self) -> Vec<CatalogBackupRow> {
        let mut rows = open_catalog(&self.cfg.data_dir)
            .unwrap()
            .list_all_active_for_database("images")
            .unwrap();
        // The catalog itself sorts by whole seconds.
        rows.sort_by_key(|r| std::cmp::Reverse(r.manifest.created_at_utc));
        rows
    }

    fn kinds(&self) -> Vec<BackupKind> {
        self.stored()
            .iter()
            .map(|r| r.manifest.backup_kind)
            .collect()
    }

    async fn restore(&self, row: &CatalogBackupRow, target: &str) -> ActionRunSummary {
        self.restore_part(row, target, None).await
    }

    async fn restore_part(
        &self,
        row: &CatalogBackupRow,
        target: &str,
        only: Option<String>,
    ) -> ActionRunSummary {
        let progress = self.progress();
        let restore = FileRestore {
            job_name: "Images".to_string(),
            backup_id: row.manifest.backup_id,
            target_dir: self.path(target),
            only,
        };
        run_file_restore(
            &self.cfg,
            &restore,
            &self.catalog,
            progress.operation_id(),
            &progress,
        )
        .await
    }

    /// Where a file of the job is after a restore.
    fn restored(&self, target: &str, rel: &str) -> PathBuf {
        let source = self.path("src").join(rel);
        let inside = db2worm_core::file_index::archive_path(&source.display().to_string()).unwrap();
        self.path(target).join(inside)
    }

    fn audit(&self) -> Vec<(String, Option<String>)> {
        self.catalog
            .lock()
            .unwrap()
            .list_audit_events(None, 50)
            .unwrap()
            .into_iter()
            .map(|e| (e.action, e.error_code))
            .collect()
    }
}

#[tokio::test]
async fn full_then_changes_then_restore_of_both_states() {
    let mut setup = Setup::new();
    setup.job.encrypt = true;
    let missing = setup.back_up().await;
    assert!(missing.failed_dbs[0].1.contains("archive password"));
    crate::secrets::save_secret(
        &setup.cfg.data_dir,
        "DB2WORM_7Z_PASSWORD",
        "File-Test-Pass-1!",
    )
    .unwrap();

    setup.back_up_ok().await;
    fs::write(setup.path("src/a.txt"), "second, longer").unwrap();
    fs::write(setup.path("src/new.txt"), "new").unwrap();
    fs::remove_file(setup.path("src/2026/b.jpg")).unwrap();
    fs::write(setup.path("src/2026/d.jpg"), "").unwrap();
    setup.back_up_ok().await;

    let rows = setup.stored();
    assert_eq!(setup.kinds(), [BackupKind::Diff, BackupKind::Full]);
    assert!(rows.iter().all(|r| r.manifest.encrypted));
    assert!(
        rows.iter()
            .all(|r| r.rel_path.starts_with("DB2WORM/_files/images/"))
    );
    // Nothing of it is in the catalog of the databases.
    let databases = setup
        .catalog
        .lock()
        .unwrap()
        .list_backups(None, 10)
        .unwrap();
    assert!(databases.is_empty());

    let done = setup.restore(&rows[0], "out-new").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    let read = |target: &str, rel: &str| fs::read_to_string(setup.restored(target, rel));
    assert_eq!(read("out-new", "a.txt").unwrap(), "second, longer");
    assert_eq!(read("out-new", "new.txt").unwrap(), "new");
    assert_eq!(read("out-new", "2026/d.jpg").unwrap(), "");
    assert!(
        read("out-new", "2026/b.jpg").is_err(),
        "deleted files stay deleted"
    );
    assert!(read("out-new", "2026/c.tmp").is_err(), "excluded");
    let modified = |path: PathBuf| fs::metadata(path).unwrap().modified().unwrap();
    assert_eq!(
        modified(setup.restored("out-new", "a.txt")),
        modified(setup.path("src/a.txt"))
    );

    let done = setup.restore(&rows[1], "out-old").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    assert_eq!(read("out-old", "a.txt").unwrap(), "first");
    assert_eq!(read("out-old", "2026/b.jpg").unwrap(), "picture");
    assert!(read("out-old", "new.txt").is_err());

    // Never into a folder with files.
    let refused = setup.restore(&rows[0], "out-old").await;
    assert!(refused.failed_dbs[0].1.contains("not empty"));
    assert_eq!(read("out-old", "a.txt").unwrap(), "first");

    let only = Some(setup.path("src/2026").display().to_string());
    let done = setup.restore_part(&rows[0], "out-part", only).await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    assert!(read("out-part", "2026/d.jpg").is_ok());
    assert!(read("out-part", "a.txt").is_err());

    let audit = setup.audit();
    for expected in [
        "file_backup.complete",
        "file_restore.complete",
        "file_backup.failed",
    ] {
        assert!(
            audit.iter().any(|(action, _)| action == expected),
            "{audit:?}"
        );
    }
    let left = fs::read_dir(setup.cfg.data_dir.join("standby_work")).unwrap();
    assert_eq!(left.count(), 0, "unpacked archives are removed");
}

#[tokio::test]
async fn unchanged_files_are_not_stored_again() {
    let setup = Setup::new();
    let big: Vec<u8> = (0..400_000u32)
        .flat_map(|n| n.wrapping_mul(2_654_435_761).to_le_bytes())
        .collect();
    fs::write(setup.path("src/big.bin"), &big).unwrap();
    setup.back_up_ok().await;
    setup.back_up_ok().await;
    let rows = setup.stored();
    assert_eq!(setup.kinds(), [BackupKind::Diff, BackupKind::Full]);
    assert!(rows[1].manifest.original_size_bytes > 1_500_000);
    assert!(rows[0].manifest.original_size_bytes < 100_000);

    let done = setup.restore(&rows[0], "out").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    assert_eq!(fs::read(setup.restored("out", "big.bin")).unwrap(), big);
}

#[tokio::test]
async fn a_full_backup_replaces_a_base_that_is_old_lost_or_elsewhere() {
    let mut setup = Setup::new();
    setup.back_up_ok().await;
    let base = BaseState::load(&setup.cfg.data_dir, "images").unwrap();

    let old = BaseState {
        created_at_utc: Utc::now() - Duration::days(30),
        ..base.clone()
    };
    old.save(&setup.cfg.data_dir, "images").unwrap();
    setup.back_up_ok().await;
    assert_eq!(setup.kinds(), [BackupKind::Full, BackupKind::Full]);

    // An older full backup is no base any more, because the cleanup may delete it.
    base.save(&setup.cfg.data_dir, "images").unwrap();
    setup.back_up_ok().await;
    assert_eq!(setup.kinds()[0], BackupKind::Full);

    let newest = setup.stored().remove(0);
    fs::remove_file(setup.path("nas").join(&newest.rel_path)).unwrap();
    setup.back_up_ok().await;
    assert_eq!(setup.kinds()[0], BackupKind::Full);

    fs::write(setup.cfg.data_dir.join("file_jobs/images.json"), "broken").unwrap();
    setup.back_up_ok().await;
    assert_eq!(setup.kinds()[0], BackupKind::Full);

    setup.back_up_ok().await;
    assert_eq!(setup.kinds()[0], BackupKind::Diff);
    setup.cfg.storage.subdir = "OTHER".to_string();
    setup.back_up_ok().await;
    assert_eq!(setup.kinds()[0], BackupKind::Full);
}

#[tokio::test]
async fn an_unplugged_drive_keeps_its_last_backup_and_raises_an_alert() {
    let mut setup = Setup::new();
    fs::create_dir_all(setup.path("drive")).unwrap();
    fs::write(setup.path("drive/keep.txt"), "keep me").unwrap();
    setup.job.folders.push(setup.path("drive"));
    setup.back_up_ok().await;
    let mut base = BaseState::load(&setup.cfg.data_dir, "images").unwrap();
    base.created_at_utc = Utc::now() - Duration::days(90);
    base.save(&setup.cfg.data_dir, "images").unwrap();

    // Only the empty mount point is left.
    fs::remove_file(setup.path("drive/keep.txt")).unwrap();
    let summary = setup.back_up().await;
    assert!(
        summary.failed_dbs[0].1.contains("is the drive connected"),
        "{summary:?}"
    );
    assert_eq!(
        setup.kinds()[0],
        BackupKind::Diff,
        "a full backup would lose the drive"
    );
    assert!(summary.failed_dbs[0].1.contains("full backup is due"));
    let alerts =
        std::fs::read_to_string(setup.cfg.data_dir.join("daemon_alert_state.json")).unwrap();
    assert!(alerts.contains("files:images"));

    // Not even the mount point.
    fs::remove_dir(setup.path("drive")).unwrap();
    let summary = setup.back_up().await;
    assert!(summary.failed_dbs[0].1.contains("not found"), "{summary:?}");
    let done = setup.restore(&setup.stored()[0], "out").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    let kept = setup
        .restored("out", "")
        .with_file_name("drive")
        .join("keep.txt");
    assert_eq!(fs::read_to_string(kept).unwrap(), "keep me");
    assert!(setup.audit().contains(&(
        "file_backup.failed".to_string(),
        Some("E_FILES_MISSING".to_string())
    )));
}

#[tokio::test]
async fn nothing_is_stored_when_no_file_can_be_read() {
    let mut setup = Setup::new();
    setup.job.folders = vec![setup.path("gone")];
    let summary = setup.back_up().await;
    assert!(
        summary.failed_dbs[0].1.contains("nothing was stored"),
        "{summary:?}"
    );
    fs::create_dir_all(setup.path("gone")).unwrap();
    let summary = setup.back_up().await;
    assert!(
        summary.failed_dbs[0].1.contains("hold no files"),
        "{summary:?}"
    );
    assert!(setup.stored().is_empty());
}

#[tokio::test]
async fn own_data_is_left_out() {
    let mut setup = Setup::new();
    setup.job.folders = vec![setup.path("")];
    setup.back_up_ok().await;
    let base = BaseState::load(&setup.cfg.data_dir, "images").unwrap();
    assert!(base.entries.iter().any(|e| e.path.ends_with("src/a.txt")));
    assert!(
        !base
            .entries
            .iter()
            .any(|e| e.path.contains("/data") || e.path.contains("/nas"))
    );

    setup.job.folders = vec![setup.cfg.data_dir.clone()];
    let summary = setup.back_up().await;
    assert!(
        summary.failed_dbs[0].1.contains("belongs to DB2WORM"),
        "{summary:?}"
    );
}

#[tokio::test]
async fn a_cancelled_run_stores_nothing_and_raises_no_alert() {
    let setup = Setup::new();
    let progress = setup.progress();
    progress.cancel_handle().request_cancel();
    let summary = run_file_backup(
        &setup.cfg,
        &setup.job,
        &setup.catalog,
        progress.operation_id(),
        &progress,
    )
    .await;
    assert_eq!(summary.alert_decision, "cancelled");
    assert!(setup.stored().is_empty());
    assert!(!setup.cfg.data_dir.join("daemon_alert_state.json").exists());
}

#[tokio::test]
async fn a_new_server_finds_the_backups_on_the_storage() {
    let setup = Setup::new();
    setup.back_up_ok().await;
    fs::remove_file(setup.cfg.data_dir.join(CATALOG_FILE)).unwrap();
    assert!(setup.stored().is_empty());
    let count =
        super::restore::read_catalog_from_storage(&storage_config(&setup.cfg), &setup.progress())
            .await
            .unwrap();
    assert_eq!(count, 1);
    let done = setup.restore(&setup.stored()[0], "out").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn links_rights_and_odd_names_survive() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let setup = Setup::new();
    symlink("a.txt", setup.path("src/link")).unwrap();
    symlink("/etc", setup.path("src/etc")).unwrap();
    let odd = std::ffi::OsStr::from_bytes(b"caf\xe9.txt");
    // Looks the same as text, but is another file.
    let twin = std::ffi::OsStr::from_bytes(b"caf\xe8.txt");
    fs::write(setup.path("src").join(odd), "latin1").unwrap();
    fs::write(setup.path("src").join(twin), "twin").unwrap();
    let long = format!("{}/{}", "d".repeat(120), "f".repeat(200));
    fs::create_dir_all(setup.path("src").join("d".repeat(120))).unwrap();
    fs::write(setup.path("src").join(&long), "long").unwrap();
    fs::set_permissions(setup.path("src/a.txt"), fs::Permissions::from_mode(0o4640)).unwrap();
    fs::write(setup.path("src/run.sh"), "echo").unwrap();
    let set_mode = |mode| {
        fs::set_permissions(setup.path("src/run.sh"), fs::Permissions::from_mode(mode)).unwrap();
    };
    set_mode(0o600);
    setup.back_up_ok().await;
    set_mode(0o750); // changes neither size nor date
    setup.back_up_ok().await;

    let done = setup.restore(&setup.stored()[0], "out").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    let at = |rel: &str| setup.restored("out", rel);
    assert_eq!(fs::read_link(at("link")).unwrap(), Path::new("a.txt"));
    assert_eq!(fs::read_link(at("etc")).unwrap(), Path::new("/etc"));
    assert_eq!(fs::read_to_string(at(&long)).unwrap(), "long");
    assert_eq!(
        fs::read_to_string(at("a.txt").with_file_name(odd)).unwrap(),
        "latin1"
    );
    assert_eq!(
        fs::read_to_string(at("a.txt").with_file_name(twin)).unwrap(),
        "twin"
    );
    let mode = fs::metadata(at("a.txt")).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o640, "never setuid");
    let mode = fs::metadata(at("run.sh")).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o750);
}

#[test]
fn a_file_that_shrinks_while_it_is_read_leaves_the_archive_intact() {
    let dir = tempdir().unwrap();
    let file = |name: &str, content: &str, size: u64| {
        let source = dir.path().join(name);
        fs::write(&source, content).unwrap();
        super::scan::FoundEntry {
            source,
            entry: IndexEntry {
                path: format!("x/{name}"),
                kind: EntryKind::File,
                size,
                mtime_ns: 1,
                mode: None,
                is_in_base: false,
                sha256: None,
            },
            has_journal: false,
        }
    };
    let mut gone = file("gone", "g", 1);
    gone.source = dir.path().join("missing");
    let found = vec![file("a", "aaa", 3), gone, file("b", "bbbb", 1)];
    let target = dir.path().join("out.tar");
    let request = PackRequest {
        scan: Scan {
            found,
            ..Scan::default()
        },
        base: None,
        index: FileIndex {
            version: INDEX_VERSION,
            job_name: "x".to_string(),
            created_at_utc: Utc::now(),
            base_backup_id: None,
            folders: Vec::new(),
            entries: Vec::new(),
        },
        cancel: Arc::new(AtomicBool::new(false)),
        min_free_bytes: 0,
    };
    let (packed, size) = super::pack::pack(request, &target).unwrap();
    assert_eq!(size, fs::metadata(&target).unwrap().len());
    assert!(packed.problems.is_empty(), "a deleted file is no problem");
    let index = db2worm_restore::files::read_index(&target).unwrap();
    let sizes: Vec<_> = index
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e.size))
        .collect();
    assert_eq!(
        sizes,
        [("x/a", 3), ("x/b", 4)],
        "the size at the time of reading"
    );
}

#[test]
fn exclusions_match_names_and_paths() {
    let excluded = |pattern: &str, path: &str| {
        let rule = super::scan::Rule::new(pattern).unwrap();
        rule.matches(path.rsplit('/').next().unwrap(), path)
    };
    assert!(excluded("*.tmp", "srv/a/x.tmp"));
    assert!(!excluded("*.tmp", "srv/a/x.tmp.jpg"));
    assert!(excluded("Thumbs.db", "srv/Thumbs.db"));
    assert!(excluded("cache/", "srv/cache"));
    assert!(excluded("i?g*7", "srv/img_007"));
    assert!(!excluded("i?g", "srv/ig"));
    assert!(excluded("/srv/a/cache", "srv/a/cache"));
    assert!(!excluded("/srv/a/cache", "srv/b/cache"));
    assert!(excluded("/srv/*/cache", "srv/b/cache"));
    assert!(super::scan::Rule::new("  ").is_none());
}

#[tokio::test]
async fn an_excluded_source_folder_is_left_out() {
    let mut setup = Setup::new();
    fs::create_dir_all(setup.path("private")).unwrap();
    fs::write(setup.path("private/a.txt"), "a").unwrap();
    setup.job.folders.push(setup.path("private"));
    for rule in [
        "private".to_string(),
        setup.path("private").display().to_string(),
    ] {
        setup.job.exclude = vec![rule];
        let found = super::scan::scan(
            &setup.job,
            &[],
            SourceView::default(),
            None,
            &AtomicBool::new(false),
        )
        .unwrap();
        let private = setup.path("private");
        assert!(!found.found.is_empty());
        assert!(found.found.iter().all(|f| !f.source.starts_with(&private)));
        assert!(found.problems.is_empty());
    }
}

#[test]
fn exclusions_do_not_make_a_folder_an_unplugged_drive() {
    let mut setup = Setup::new();
    let base = BaseState {
        backup_id: BackupId::new(),
        created_at_utc: Utc::now(),
        source_id: String::new(),
        target_id: String::new(),
        subdir: String::new(),
        rel_path: String::new(),
        archive_bytes: 0,
        entries: super::scan::scan(
            &setup.job,
            &[],
            SourceView::default(),
            None,
            &AtomicBool::new(false),
        )
        .unwrap()
        .found
        .into_iter()
        .map(|f| f.entry)
        .collect(),
    };
    setup.job.exclude = vec!["a.txt".to_string(), "2026".to_string()];
    let scan = || {
        super::scan::scan(
            &setup.job,
            &[],
            SourceView::default(),
            Some(&base),
            &AtomicBool::new(false),
        )
        .unwrap()
    };
    assert!(scan().problems.is_empty());

    fs::remove_dir_all(setup.path("src")).unwrap();
    fs::create_dir(setup.path("src")).unwrap();
    assert_eq!(scan().problems.len(), 1);
}

#[tokio::test]
async fn encryption_and_a_deleted_job_start_with_a_new_full() {
    let setup = Setup::new();
    setup.back_up_ok().await;
    let base = BaseState::load(&setup.cfg.data_dir, "images").unwrap();
    let mut cfg = storage_config(&setup.cfg);
    let source = source_id("images");
    let mut rows = setup.stored();
    cfg.encrypt_archives = false;
    assert!(base.is_current(&cfg, &source, &rows));
    // A newer FULL of another server or on another storage does not matter.
    for change in [
        |r: &mut CatalogBackupRow| r.target_id = "other".to_string(),
        |r: &mut CatalogBackupRow| r.manifest.source_id = Some("files:other:images".to_string()),
    ] {
        let mut other = rows[0].clone();
        other.manifest.backup_id = BackupId::new();
        other.manifest.created_at_utc = Utc::now();
        change(&mut other);
        rows.push(other);
    }
    assert!(base.is_current(&cfg, &source, &rows));
    cfg.encrypt_archives = true;
    assert!(!base.is_current(&cfg, &source, &rows));

    forget_base(&setup.cfg.data_dir, "images");
    setup.back_up_ok().await;
    assert_eq!(setup.kinds(), [BackupKind::Full, BackupKind::Full]);
}

#[cfg(unix)]
#[test]
fn a_file_that_was_replaced_since_the_scan_is_not_read() {
    let dir = tempdir().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    fs::create_dir_all(root.join("src/sub")).unwrap();
    fs::create_dir_all(root.join("secret")).unwrap();
    for name in [
        "src/link",
        "src/pipe",
        "src/sub/key",
        "src/ok",
        "secret/key",
    ] {
        fs::write(root.join(name), name).unwrap();
    }
    let job = FileJobConfig {
        folders: vec![root.join("src")],
        ..FileJobConfig::default()
    };
    let scanned = scan(
        &job,
        &[],
        SourceView::default(),
        None,
        &AtomicBool::new(false),
    )
    .unwrap();
    fs::remove_file(root.join("src/link")).unwrap();
    std::os::unix::fs::symlink(root.join("secret/key"), root.join("src/link")).unwrap();
    fs::remove_dir_all(root.join("src/sub")).unwrap();
    std::os::unix::fs::symlink(root.join("secret"), root.join("src/sub")).unwrap();
    fs::remove_file(root.join("src/pipe")).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(root.join("src/pipe"))
        .status()
        .unwrap();
    assert!(made.success());

    let request = PackRequest {
        scan: scanned,
        base: None,
        index: FileIndex {
            version: INDEX_VERSION,
            job_name: "x".to_string(),
            created_at_utc: Utc::now(),
            base_backup_id: None,
            folders: Vec::new(),
            entries: Vec::new(),
        },
        cancel: Arc::new(AtomicBool::new(false)),
        min_free_bytes: 0,
    };
    let (packed, _) = super::pack::pack(request, &root.join("out.tar")).unwrap();
    let files: Vec<_> = packed
        .index
        .entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.path.rsplit('/').next().unwrap())
        .collect();
    assert_eq!(files, ["ok"]);
    assert_eq!(packed.problems.len(), 3, "{:?}", packed.problems);
}

/// Reads a restored database with everything that lies next to it.
fn rows_in(database: &Path) -> i64 {
    let db = rusqlite::Connection::open(database).unwrap();
    let state: String = db
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(state, "ok");
    db.query_row("SELECT count(*) FROM t", [], |r| r.get(0))
        .unwrap()
}

/// A database that stays open, as in a running program.
fn open_database(path: &Path, journal_mode: &str) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(path).unwrap();
    db.pragma_update(None, "journal_mode", journal_mode)
        .unwrap();
    db.execute_batch(
        "PRAGMA wal_autocheckpoint = 0; CREATE TABLE t (x); INSERT INTO t VALUES (1);",
    )
    .unwrap();
    db
}

#[tokio::test]
async fn sqlite_databases_in_use_are_stored_complete() {
    let setup = Setup::new();
    let open: Vec<_> = ["wal", "delete", "persist"]
        .into_iter()
        .map(|mode| {
            let name = format!("{mode} ä%.db");
            let db = open_database(&setup.path("src").join(&name), mode);
            (name, db)
        })
        .collect();
    setup.back_up_ok().await;
    for (_, db) in &open {
        // Neither the size nor, in WAL mode, the date of the database file changes.
        db.execute("INSERT INTO t VALUES (2)", []).unwrap();
    }
    setup.back_up_ok().await;
    // Not committed, so not part of the next backup.
    for (_, db) in &open {
        db.execute_batch("BEGIN; INSERT INTO t VALUES (3);")
            .unwrap();
    }
    setup.back_up_ok().await;

    let rows = setup.stored();
    for (row, expected) in rows.iter().zip([2, 2, 1]) {
        let target = format!("out-{}", row.manifest.backup_id);
        let done = setup.restore(row, &target).await;
        assert!(done.failed_dbs.is_empty(), "{done:?}");
        for (name, _) in &open {
            assert_eq!(rows_in(&setup.restored(&target, name)), expected, "{name}");
        }
    }
    // The programs go on undisturbed.
    for (_, db) in &open {
        db.execute_batch("COMMIT").unwrap();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn an_open_but_unchanged_sqlite_database_is_not_stored_again() {
    let setup = Setup::new();
    let db = open_database(&setup.path("src/a.db"), "wal");
    db.execute_batch("CREATE TABLE big (x); INSERT INTO big VALUES (randomblob(300000));")
        .unwrap();
    setup.back_up_ok().await;
    setup.back_up_ok().await;
    let base = BaseState::load(&setup.cfg.data_dir, "images").unwrap();
    assert!(!base.entries.iter().any(|e| e.path.contains(".db-")));
    assert!(setup.stored()[0].manifest.original_size_bytes < 100_000);
    // Closing removes the journal and changes the file, but not its content.
    drop(db);
    setup.back_up_ok().await;
    let done = setup.restore(&setup.stored()[0], "out").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    assert_eq!(rows_in(&setup.restored("out", "a.db")), 1);
    // Nothing is left next to the database of the other program.
    let left: Vec<_> = fs::read_dir(setup.path("src"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("a.db"))
        .collect();
    assert_eq!(left, ["a.db"]);
}

#[cfg(unix)]
#[tokio::test]
async fn a_sqlite_database_that_sqlite_cannot_copy_is_stored_with_an_alert() {
    let setup = Setup::new();
    let path = setup.path("src/broken.db");
    let mut content = b"SQLite format 3\0".to_vec();
    content.resize(200, 7);
    fs::write(&path, &content).unwrap();
    setup.back_up_ok().await; // nobody uses it, so the file is as good as the original
    fs::write(setup.path("src/broken.db-journal"), "in use").unwrap();
    let summary = setup.back_up().await;
    assert!(
        summary.failed_dbs[0].1.contains("possibly damaged"),
        "{summary:?}"
    );
    let done = setup.restore(&setup.stored()[0], "out").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    assert_eq!(
        fs::read(setup.restored("out", "broken.db")).unwrap(),
        content
    );
    assert!(setup.restored("out", "broken.db-journal").exists());
}

#[test]
fn a_sqlite_database_that_changes_all_the_time_is_copied_in_the_end() {
    use std::sync::atomic::Ordering;
    let dir = tempdir().unwrap();
    let path = fs::canonicalize(dir.path()).unwrap().join("busy.db");
    let db = open_database(&path, "delete");
    db.execute_batch(
        "PRAGMA synchronous = OFF;
         CREATE TABLE a (x); CREATE TABLE b (x); INSERT INTO a VALUES (0); INSERT INTO b VALUES (0);
         CREATE TABLE big (x); INSERT INTO big VALUES (zeroblob(30000000));",
    )
    .unwrap();
    db.busy_timeout(std::time::Duration::from_secs(20)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = std::thread::spawn({
        let stop = Arc::clone(&stop);
        move || {
            while !stop.load(Ordering::Acquire) {
                db.execute_batch("BEGIN; UPDATE a SET x = x + 1; UPDATE b SET x = x + 1; COMMIT;")
                    .unwrap();
            }
        }
    });
    let copy = dir.path().join("copy");
    let result = super::sqlite::copy(&path, &copy, false, &AtomicBool::new(false));
    stop.store(true, Ordering::Release);
    writer.join().unwrap();
    assert_eq!(result, Ok(()));
    let db = rusqlite::Connection::open(&copy).unwrap();
    let (a, b): (i64, i64) = db
        .query_row("SELECT a.x, b.x FROM a, b", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(a, b);
    assert!(a > 0);
    assert_eq!(
        super::sqlite::copy(&path, &copy, false, &AtomicBool::new(true)),
        Err(super::sqlite::CopyError::Cancelled)
    );
}

/// Needs the rights of an administrator, which the service has and GitHub's Windows machines too.
#[cfg(windows)]
#[tokio::test]
async fn files_that_other_programs_lock_are_read_from_a_snapshot() {
    use std::io::Write as _;
    use std::os::windows::fs::OpenOptionsExt;

    let setup = Setup::new();
    let locked = setup.path("src/locked.dat");
    fs::write(&locked, "old content").unwrap();
    // Nobody else may open it, as with an Outlook file.
    let mut program = fs::File::options()
        .write(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();
    assert!(fs::File::open(&locked).is_err());
    setup.back_up_ok().await;
    // The same size, and the file stays open.
    program.write_all(b"new content").unwrap();
    setup.back_up_ok().await;
    fs::write(setup.path("src/a.txt"), "after").unwrap();

    let rows = setup.stored();
    assert_eq!(setup.kinds(), [BackupKind::Diff, BackupKind::Full]);
    for (row, target, expected) in [
        (&rows[1], "out-old", "old content"),
        (&rows[0], "out-new", "new content"),
    ] {
        let done = setup.restore(row, target).await;
        assert!(done.failed_dbs.is_empty(), "{done:?}");
        let read = fs::read_to_string(setup.restored(target, "locked.dat"));
        assert_eq!(read.unwrap(), expected);
    }
    assert!(
        !setup
            .cfg
            .data_dir
            .join(BASE_DIR)
            .join(SNAPSHOT_LIST)
            .exists(),
        "the snapshots are removed"
    );
}

#[cfg(windows)]
#[test]
fn a_snapshot_is_removed_also_after_a_crash() {
    fn exists(id: &str) -> bool {
        let output = std::process::Command::new("vssadmin")
            .args(["list", "shadows"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout)
            .to_lowercase()
            .contains(&id.to_lowercase())
    }
    let dir = tempdir().unwrap();
    let list = dir.path().join("snapshots.txt");
    let folder = fs::canonicalize(dir.path()).unwrap();
    let view = SourceView::freeze(std::slice::from_ref(&folder), list.clone());
    assert_eq!(view.failure(), None);
    assert!(view.is_frozen(&folder.join("x")));
    let first = fs::read_to_string(&list).unwrap().trim().to_string();
    assert!(first.starts_with('{') && exists(&first), "{first}");
    std::mem::forget(view);
    let view = SourceView::freeze(&[folder], list.clone());
    let second = fs::read_to_string(&list).unwrap().trim().to_string();
    drop(view);
    assert!(!exists(&first) && !exists(&second), "{first} {second}");
    assert!(!list.exists());
}

#[tokio::test]
async fn the_second_copy_can_be_restored_without_the_storage() {
    let mut setup = Setup::new();
    // Inside a folder of the job: the copies must not end up in the next backup.
    setup.job.local_copy_dir = Some(setup.path("src/usb"));
    setup.back_up_ok().await;
    fs::write(setup.path("src/a.txt"), "second").unwrap();
    setup.back_up_ok().await;
    let base = BaseState::load(&setup.cfg.data_dir, "images").unwrap();
    assert!(!base.entries.iter().any(|e| e.path.contains("/usb/_files")));

    let rows = setup.stored();
    let mut from_copy = setup;
    from_copy.cfg.storage.local_path = Some(from_copy.path("src/usb"));
    from_copy.cfg.storage.subdir = String::new();
    fs::remove_file(from_copy.cfg.data_dir.join(CATALOG_FILE)).unwrap();
    let count = super::restore::read_catalog_from_storage(
        &storage_config(&from_copy.cfg),
        &from_copy.progress(),
    )
    .await
    .unwrap();
    assert_eq!(count, 2);
    let done = from_copy.restore(&rows[0], "out").await;
    assert!(done.failed_dbs.is_empty(), "{done:?}");
    let read = |rel: &str| fs::read_to_string(from_copy.restored("out", rel)).unwrap();
    assert_eq!(
        (read("a.txt"), read("2026/b.jpg")),
        ("second".into(), "picture".into())
    );
}

#[tokio::test]
async fn a_failed_second_copy_raises_an_alert_but_the_backup_counts() {
    let mut setup = Setup::new();
    fs::write(setup.path("file"), "").unwrap();
    setup.job.local_copy_dir = Some(setup.path("file"));
    let summary = setup.back_up().await;
    assert!(
        summary.failed_dbs[0].1.contains("second copy failed"),
        "{summary:?}"
    );
    assert_eq!(setup.kinds(), [BackupKind::Full]);
}

/// Files below `dir`, without their folders.
fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names
}

#[tokio::test]
async fn a_new_copy_folder_also_gets_the_full_of_the_diff() {
    let mut setup = Setup::new();
    setup.back_up_ok().await;
    setup.job.local_copy_dir = Some(setup.path("usb"));
    let full_dir = setup.path("usb/_files/images/FULL");
    fs::write(setup.path("src/a.txt"), "second").unwrap();
    setup.back_up_ok().await;
    assert_eq!(setup.kinds(), [BackupKind::Diff, BackupKind::Full]);
    let full = &setup.stored()[1].manifest;
    let copied = file_names(&full_dir);
    assert!(copied.contains(&full.archive_file_name), "{copied:?}");
    assert!(copied.contains(&full.manifest_file_name()), "{copied:?}");
    assert!(file_names(&setup.cfg.data_dir.join("standby_work")).is_empty());

    // A damaged copy is replaced, and a FULL that cannot be fetched raises an alert.
    let archive = full_dir.join(&full.archive_file_name);
    fs::write(&archive, "x").unwrap();
    setup.back_up_ok().await;
    assert_eq!(
        fs::metadata(&archive).unwrap().len(),
        full.archive_size_bytes
    );
    fs::remove_dir_all(&full_dir).unwrap();
    fs::write(&full_dir, "").unwrap();
    let summary = setup.back_up().await;
    let message = &summary.failed_dbs[0].1;
    assert!(message.contains("the full backup that"), "{message}");
}

#[tokio::test]
async fn copies_of_other_jobs_are_left_out_but_not_the_rest_of_their_folder() {
    let mut setup = Setup::new();
    fs::create_dir_all(setup.path("src/cloud/_files/other/FULL")).unwrap();
    fs::write(setup.path("src/cloud/_files/other/FULL/x.7z"), "x").unwrap();
    fs::write(setup.path("src/cloud/letter.txt"), "x").unwrap();
    setup.cfg.file_jobs = vec![FileJobConfig {
        local_copy_dir: Some(setup.path("src/cloud")),
        ..FileJobConfig::default()
    }];
    setup.back_up_ok().await;
    let base = BaseState::load(&setup.cfg.data_dir, "images").unwrap();
    let has = |name: &str| base.entries.iter().any(|e| e.path.contains(name));
    assert!(has("/cloud/letter.txt") && !has("_files"));
}
