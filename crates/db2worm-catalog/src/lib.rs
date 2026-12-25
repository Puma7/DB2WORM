pub mod error;
pub mod forecast;
pub mod retention;
pub mod store;

pub use error::CatalogError;
pub use forecast::{
    FORECAST_WINDOW_DAYS, StorageForecast, WORM_LOCK_WARN_FREE_QUOTA_PERCENT,
    WormLockedSpaceEstimate, WormScheduleInput, compute_storage_forecast,
    compute_storage_forecast_from_samples, count_diff_runs_per_day, count_log_runs_per_day,
    estimate_worm_locked_space, fallback_diff_archive_bytes, fallback_log_archive_bytes,
};
pub use retention::{
    DEFAULT_FRESH_FULL_MAX_HOURS, RetentionPlan, RetentionPolicy, catalog_identity_key,
    plan_retention,
};
pub use store::{
    AuditEventQuery, AuditSortField, BackupWindowAggregate, CatalogBackupRow, CatalogStore,
    ChainBreak, CsvBackupRow, DatabaseSummary, LIFECYCLE_ACTIVE, LIFECYCLE_DELETED,
    LIFECYCLE_PENDING_DELETE, MAX_MANIFEST_BYTES, PassedRestoreTest, RestoreTestRecord,
    RunProfileRow, SortDirection, audit_outcome_as_str, parse_audit_outcome_filter,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::{Duration, Utc};
    use db2worm_core::{
        AuditEvent, BackupId, BackupKind, BackupManifest, DatabaseEngine, GIB,
        MANIFEST_SCHEMA_VERSION, OperationId, WormProtectionLevel, sha256_file,
    };
    use db2worm_storage::{LocalStorageBackend, upload_backup_atomic};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn run_profiles_are_listed_read_and_pruned() {
        let store = CatalogStore::open_in_memory().unwrap();
        let now = Utc::now();
        let row = |id: &str, age_days: i64, is_log: bool| RunProfileRow {
            operation_id: id.to_string(),
            started_at_utc: now - Duration::days(age_days),
            is_log,
            is_backup: true,
            summary_json: format!("summary {id}"),
            samples_json: format!("samples {id}"),
        };
        for r in [
            row("old", 91, false),
            row("full", 2, false),
            row("log", 1, true),
        ] {
            store.record_run_profile(&r).unwrap();
        }
        let ids = |include_logs, limit| -> Vec<String> {
            store
                .list_run_profiles(true, include_logs, limit)
                .unwrap()
                .into_iter()
                .map(|(id, _)| id)
                .collect()
        };
        assert_eq!(ids(true, 10), ["log", "full", "old"]);
        assert_eq!(ids(false, 10), ["full", "old"]);
        assert_eq!(ids(true, 1), ["log"]);
        let mut restore = row("restore", 0, false);
        restore.is_backup = false;
        store.record_run_profile(&restore).unwrap();
        let mut small_sync = row("small_sync", 0, true);
        small_sync.is_backup = false;
        store.record_run_profile(&small_sync).unwrap();
        assert_eq!(store.list_run_profiles(false, true, 10).unwrap().len(), 2);
        assert_eq!(ids(true, 1), ["log"]);
        assert_eq!(
            store.list_run_profiles(false, false, 10).unwrap(),
            [("restore".to_string(), restore.summary_json)]
        );
        assert_eq!(
            store.run_profile("full").unwrap(),
            Some(("summary full".to_string(), "samples full".to_string()))
        );
        assert_eq!(store.run_profile("unknown").unwrap(), None);
        assert!(store.has_run_profile("full").unwrap());
        assert!(!store.has_run_profile("unknown").unwrap());

        store.prune_old_records(90, 90, now).unwrap();
        assert_eq!(ids(true, 10), ["log", "full"]);
    }

    #[test]
    fn runs_stored_before_schema_v8_keep_their_kind() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("catalog.db");
        drop(CatalogStore::open(&db_path).unwrap());
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute_batch(
            r#"ALTER TABLE run_profiles DROP COLUMN is_backup;
               DELETE FROM schema_migrations WHERE version = 8;
               INSERT INTO run_profiles VALUES
                   ('full', '2026-12-23T01:00:00+00:00', 0, '{"action":"full_regular"}', '[]'),
                   ('sync', '2026-12-23T02:00:00+00:00', 0, '{"action":"restore_test"}', '[]'),
                   ('damaged', '2026-12-23T03:00:00+00:00', 0, '{', '[]');"#,
        )
        .unwrap();
        drop(raw);
        let store = CatalogStore::open(&db_path).unwrap();
        let ids = |backups| -> Vec<String> {
            let runs = store.list_run_profiles(backups, true, 10).unwrap();
            runs.into_iter().map(|(id, _)| id).collect()
        };
        assert_eq!(ids(true), ["damaged", "full"]);
        assert_eq!(ids(false), ["sync"]);
    }

    #[test]
    fn the_last_run_of_a_job_is_its_latest_backup() {
        let store = CatalogStore::open_in_memory().unwrap();
        let now = Utc::now();
        for (id, summary, hours_ago, is_backup) in [
            ("old", r#"{"job_name":"Nightly"}"#, 30, true),
            (
                "latest",
                r#"{"job_id":"job-1","job_name":"Renamed"}"#,
                6,
                true,
            ),
            (
                "other",
                r#"{"job_id":"job-2","job_name":"Nightly"}"#,
                5,
                true,
            ),
            (
                "restore",
                r#"{"job_id":"job-1","job_name":"Nightly"}"#,
                4,
                false,
            ),
            ("damaged", "{", 3, true),
        ] {
            store
                .record_run_profile(&RunProfileRow {
                    operation_id: id.to_string(),
                    started_at_utc: now - chrono::Duration::hours(hours_ago),
                    is_log: false,
                    is_backup,
                    summary_json: summary.to_string(),
                    samples_json: "[]".to_string(),
                })
                .unwrap();
        }
        let last = |id, old_name| {
            let run = store.last_backup_run(id, old_name).unwrap();
            run.map(|(id, _)| id)
        };
        assert_eq!(last("JOB-1", Some("Nightly")).as_deref(), Some("latest"));
        // Runs without an ID belong to the job with their name.
        assert_eq!(last("job-3", Some("Nightly")).as_deref(), Some("old"));
        assert_eq!(last("job-3", None), None);
    }

    #[test]
    fn recording_a_backup_again_updates_size_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("catalog.db");
        let store = CatalogStore::open(&db_path).unwrap();
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let now = Utc::now();
        let mut m = mk_manifest_at("erp", BackupKind::Full, now, GIB, false);
        store.record_backup("nas", "root/erp/a.7z", &m).unwrap();

        m.archive_size_bytes = 3 * GIB;
        m.archive_sha256 = "b".repeat(64);
        store.record_backup("nas", "root/erp/a.7z", &m).unwrap();
        let columns = || {
            raw.query_row(
                "SELECT archive_size_bytes, archive_sha256 FROM backups",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .unwrap()
        };
        assert_eq!(columns(), ((3 * GIB).cast_signed(), "b".repeat(64)));

        m.archive_size_bytes = 5 * GIB;
        m.archive_sha256 = "c".repeat(64);
        store
            .record_backups_batch(&[("nas", "root/erp/a.7z", &m)])
            .unwrap();
        assert_eq!(columns(), ((5 * GIB).cast_signed(), "c".repeat(64)));
    }

    #[test]
    fn pruning_returns_all_freed_pages_to_the_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("catalog.db");
        let store = CatalogStore::open(&db_path).unwrap();
        let now = Utc::now();
        for _ in 0..200 {
            let mut ev = AuditEvent::success(OperationId::new(), "bulk", "x".repeat(4000));
            ev.timestamp_utc = now - Duration::days(120);
            store.record_audit_event(&ev).unwrap();
        }
        assert_eq!(store.prune_old_records(90, 90, now).unwrap().0, 200);
        let free: i64 = rusqlite::Connection::open(&db_path)
            .unwrap()
            .query_row("PRAGMA freelist_count", [], |r| r.get(0))
            .unwrap();
        assert_eq!(free, 0);
    }

    fn mk_manifest_at(
        db: &str,
        kind: BackupKind,
        created: chrono::DateTime<Utc>,
        size: u64,
        is_copy_only: bool,
    ) -> BackupManifest {
        let id = BackupId::new();
        let base = BackupManifest::build_base_name(db, kind, created, id);
        BackupManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            backup_id: id,
            engine: DatabaseEngine::MsSql,
            database_name: db.to_string(),
            backup_kind: kind,
            is_copy_only,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: format!("{base}.7z"),
            archive_size_bytes: size,
            archive_sha256: "a".repeat(64),
            original_file_name: format!("{db}.{}", kind.native_mssql_extension()),
            original_size_bytes: size * 2,
            encrypted: true,
            header_encrypted: true,
            compression_level: 3,
            server_free_bytes: 200 * GIB,
            worm_level_at_upload: WormProtectionLevel::Configured,
            mssql_lsn: None,
            tool_version: "1.0.0-rc.1".to_string(),
            source_id: None,
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        }
    }

    #[test]
    fn retention_keeps_the_full_that_a_file_backup_builds_on() {
        let now = Utc::now();
        let file_backup = |kind, days| BackupManifest {
            engine: DatabaseEngine::Files,
            source_id: Some("files:srv:images".to_string()),
            ..mk_manifest_at("images", kind, now - Duration::days(days), GIB, false)
        };
        let policy = RetentionPolicy {
            retention_days: 30,
            worm_lock_days: 0,
            require_fresh_full_hours: 48,
        };
        let manifests = vec![
            file_backup(BackupKind::Full, 120),
            file_backup(BackupKind::Diff, 119),
            file_backup(BackupKind::Full, 60),
            file_backup(BackupKind::Diff, 5),
            file_backup(BackupKind::Full, 0),
        ];
        let plan = plan_retention(&manifests, &policy, now);
        let deletable: Vec<_> = plan.deletable.iter().map(|m| m.backup_id).collect();
        assert_eq!(deletable, [manifests[0].backup_id, manifests[1].backup_id]);
        assert_eq!(plan.protected_by_chain, 1);
        // Between two full backups nothing is deleted at all.
        assert!(
            plan_retention(&manifests[..4], &policy, now)
                .deletable
                .is_empty()
        );

        // A DIFF names its full backup, which is not always the one right before it.
        let mut manifests = vec![
            file_backup(BackupKind::Full, 120),
            file_backup(BackupKind::Full, 60),
            file_backup(BackupKind::Diff, 5),
            file_backup(BackupKind::Full, 0),
        ];
        manifests[2].original_file_name =
            db2worm_core::file_index::tar_file_name("images", Some(manifests[0].backup_id));
        let plan = plan_retention(&manifests, &policy, now);
        let deletable: Vec<_> = plan.deletable.iter().map(|m| m.backup_id).collect();
        assert_eq!(deletable, [manifests[1].backup_id]);
    }

    #[test]
    fn storage_forecast_calculates_days_remaining_and_extra_space() {
        let now = Utc::now();
        let manifests = vec![
            mk_manifest_at(
                "eazybusiness",
                BackupKind::Full,
                now - Duration::days(10),
                50 * GIB,
                false,
            ),
            mk_manifest_at(
                "eazybusiness",
                BackupKind::Full,
                now - Duration::days(5),
                50 * GIB,
                false,
            ),
            mk_manifest_at(
                "eazybusiness",
                BackupKind::Full,
                now - Duration::hours(1),
                50 * GIB,
                false,
            ),
        ];
        // 150 GiB over exactly 10 days = 15 GiB/day -> 200 GiB free = 13 days left;
        // 35 days needs 525 GiB -> 125 GiB extra above 400 GiB quota.
        let f = compute_storage_forecast(&manifests, 200 * GIB, 400 * GIB, 35, now);
        assert_eq!(f.usage_percent, 50);
        assert_eq!(f.free_bytes, 200 * GIB);
        assert_eq!(f.avg_daily_bytes, 15 * GIB);
        assert_eq!(f.estimated_days_remaining, Some(13));
        assert_eq!(f.projected_retention_bytes, 525 * GIB);
        assert_eq!(f.recommended_extra_bytes, 125 * GIB);

        let empty = compute_storage_forecast(&[], 0, 0, 35, now);
        assert_eq!(empty.usage_percent, 100);
        assert_eq!(empty.avg_daily_bytes, 0);
        assert_eq!(empty.estimated_days_remaining, None);

        // Over-quota clamps usage_percent to 100 and free_bytes to 0; old manifests outside window ignored
        let old_only = vec![mk_manifest_at(
            "eazybusiness",
            BackupKind::Full,
            now - Duration::days(FORECAST_WINDOW_DAYS + 5),
            50 * GIB,
            false,
        )];
        let over = compute_storage_forecast(&old_only, 500 * GIB, 400 * GIB, 35, now);
        assert_eq!(over.usage_percent, 100);
        assert_eq!(over.free_bytes, 0);
        assert_eq!(over.avg_daily_bytes, 0);
        assert_eq!(over.recommended_extra_bytes, 0);

        // Large-volume forecast (`used_bytes > u64::MAX / 100`) must compute exact percentage in u128 (#121)!
        let huge_quota = 4_000_000_000_000_000_000u64;
        let huge_used = 1_000_000_000_000_000_000u64; // 25% exactly; overflows u64 when * 100!
        let huge = compute_storage_forecast(&[], huge_used, huge_quota, 35, now);
        assert_eq!(huge.usage_percent, 25);
    }

    #[test]
    fn worm_locked_space_estimator_and_diff_counter_cover_all_boundaries() {
        // 1) DIFF counter: standard window, overnight wrap-around, single-hour, and invalid inputs.
        assert_eq!(count_diff_runs_per_day(5, 21, 4), 5);
        assert_eq!(count_diff_runs_per_day(22, 4, 2), 4);
        assert_eq!(count_diff_runs_per_day(20, 2, 3), 3);
        assert_eq!(count_diff_runs_per_day(12, 12, 4), 1);
        assert_eq!(count_diff_runs_per_day(23, 23, 4), 1);
        assert_eq!(count_diff_runs_per_day(5, 21, 0), 0);
        assert_eq!(count_diff_runs_per_day(24, 23, 4), 0);
        assert_eq!(count_diff_runs_per_day(0, 24, 4), 0);

        // 1b) LOG counter: matches scheduler's minute-of-day modulo rule for non-divisors of 1440.
        assert_eq!(count_log_runs_per_day(0, 5), 0);
        assert_eq!(count_log_runs_per_day(10, 5), 144);
        assert_eq!(count_log_runs_per_day(1000, 5), 2); // minutes 5 and 1005
        assert_eq!(count_log_runs_per_day(1000, 439), 2); // minutes 439 and 1439
        assert_eq!(count_log_runs_per_day(1000, 440), 1); // minute 440 only
        assert_eq!(count_log_runs_per_day(1500, 1439), 1);
        assert_eq!(count_log_runs_per_day(1500, 1440), 0);

        // 2) Onboarding scenario: 100 GiB DB (~50 GiB compressed), 30 daily FULLs, 30-day WORM lock, 1 TiB quota.
        let trial_30d = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 30,
            quota_bytes: 1024 * GIB,
            used_bytes: 0,
            full_count: 30,
            full_archive_bytes: 50 * GIB,
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 0,
            logs_per_day: 0,
            log_archive_bytes: 0,
        });
        assert_eq!(trial_30d.full_count, 30);
        assert_eq!(trial_30d.diff_count, 0);
        assert_eq!(trial_30d.log_count, 0);
        assert_eq!(trial_30d.full_locked_bytes, 1500 * GIB);
        assert_eq!(trial_30d.estimated_locked_bytes, 1500 * GIB);
        assert_eq!(trial_30d.free_quota_bytes, 1024 * GIB);
        assert_eq!(trial_30d.pct_of_free_quota, 146);
        assert_eq!(trial_30d.pct_of_total_quota, 146);
        assert!(trial_30d.exceeds_warn_threshold);
        assert!(trial_30d.exceeds_free_quota);
        assert!(trial_30d.exceeds_total_quota);

        // 3) Recommended 7-day trial lock on same 100 GiB DB (350 GiB / 1024 GiB = 34% < 50% -> safe).
        let trial_7d = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 7,
            quota_bytes: 1024 * GIB,
            used_bytes: 0,
            full_count: 7,
            full_archive_bytes: 50 * GIB,
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 0,
            logs_per_day: 144,
            log_archive_bytes: 0,
        });
        assert_eq!(trial_7d.full_count, 7);
        assert_eq!(trial_7d.estimated_locked_bytes, 350 * GIB);
        assert_eq!(trial_7d.pct_of_free_quota, 34);
        assert!(!trial_7d.exceeds_warn_threshold);
        assert!(!trial_7d.exceeds_free_quota);
        assert!(!trial_7d.exceeds_total_quota);

        // 4) Exact 50% warn threshold & exact 100% quota boundaries (with partial used_bytes).
        let at_50_pct = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 10,
            quota_bytes: 1000 * GIB,
            used_bytes: 400 * GIB, // free = 600 GiB; 10 * 30 = 300 GiB == exact 50% of free (30% of total)
            full_count: 10,
            full_archive_bytes: 30 * GIB,
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 0,
            logs_per_day: 0,
            log_archive_bytes: 0,
        });
        assert_eq!(at_50_pct.free_quota_bytes, 600 * GIB);
        assert_eq!(at_50_pct.pct_of_free_quota, 50);
        assert_eq!(at_50_pct.pct_of_total_quota, 30);
        assert!(at_50_pct.exceeds_warn_threshold);
        assert!(!at_50_pct.exceeds_free_quota);
        assert!(!at_50_pct.exceeds_total_quota);

        let just_below_50 = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 1,
            quota_bytes: 1000 * GIB,
            used_bytes: 0,
            full_count: 1,
            full_archive_bytes: 500 * GIB - 1,
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 0,
            logs_per_day: 0,
            log_archive_bytes: 0,
        });
        assert!(!just_below_50.exceeds_warn_threshold);

        let exact_100 = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 10,
            quota_bytes: 1000 * GIB,
            used_bytes: 200 * GIB, // free = 800 GiB; locked = 800 GiB -> exact 100% of free, not exceeding
            full_count: 10,
            full_archive_bytes: 80 * GIB,
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 0,
            logs_per_day: 0,
            log_archive_bytes: 0,
        });
        assert_eq!(exact_100.pct_of_free_quota, 100);
        assert!(!exact_100.exceeds_free_quota);
        assert!(!exact_100.exceeds_total_quota);

        let exact_total_quota = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 10,
            quota_bytes: 1000 * GIB,
            used_bytes: 0,
            full_count: 10,
            full_archive_bytes: 100 * GIB,
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 0,
            logs_per_day: 0,
            log_archive_bytes: 0,
        });
        assert!(!exact_total_quota.exceeds_total_quota);

        // 5) Zero lock days / zero archive bytes / zero free quota edge cases.
        let zero_lock = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 0,
            quota_bytes: 1024 * GIB,
            used_bytes: 100 * GIB,
            full_count: 30,
            full_archive_bytes: 50 * GIB,
            diff_count: 150,
            diff_archive_bytes: 5 * GIB,
            log_count: 4320,
            logs_per_day: 144,
            log_archive_bytes: 1024 * 1024,
        });
        assert_eq!(zero_lock.estimated_locked_bytes, 0);
        assert_eq!(zero_lock.free_quota_bytes, 924 * GIB);
        assert!(!zero_lock.exceeds_warn_threshold);

        let zero_archive = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 30,
            quota_bytes: 1024 * GIB,
            used_bytes: 0,
            full_count: 30,
            full_archive_bytes: 0,
            diff_count: 150,
            diff_archive_bytes: 0,
            log_count: 4320,
            logs_per_day: 144,
            log_archive_bytes: 0,
        });
        assert_eq!(zero_archive.estimated_locked_bytes, 0);
        assert!(!zero_archive.exceeds_warn_threshold);

        let full_nas = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 7,
            quota_bytes: 100 * GIB,
            used_bytes: 100 * GIB,
            full_count: 7,
            full_archive_bytes: 10 * GIB,
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 0,
            logs_per_day: 0,
            log_archive_bytes: 0,
        });
        assert_eq!(full_nas.free_quota_bytes, 0);
        assert_eq!(full_nas.pct_of_free_quota, u16::MAX);
        assert!(full_nas.exceeds_warn_threshold);
        assert!(full_nas.exceeds_free_quota);

        // 6) Production tiers (default DIFF=10% & LOG=5%/day min 1MiB, plus explicit sizes).
        let prod_default = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 10,
            quota_bytes: 2000 * GIB,
            used_bytes: 0,
            full_count: 20,
            full_archive_bytes: 20 * GIB,
            diff_count: 40, // 40 DIFFs * (20 GiB / 10 = 2 GiB) = 80 GiB
            diff_archive_bytes: 0,
            log_count: 100, // 100 LOGs * ((20 GiB / 20) / 10 = 102.4 MiB) = 10 GiB
            logs_per_day: 10,
            log_archive_bytes: 0,
        });
        assert_eq!(prod_default.full_count, 20);
        assert_eq!(prod_default.full_locked_bytes, 400 * GIB);
        assert_eq!(prod_default.diff_count, 40);
        assert_eq!(prod_default.diff_locked_bytes, 80 * GIB);
        assert_eq!(prod_default.log_count, 100);
        assert_eq!(prod_default.log_locked_bytes, 100 * (GIB.div_ceil(10)));
        assert_eq!(
            prod_default.estimated_locked_bytes,
            prod_default.full_locked_bytes
                + prod_default.diff_locked_bytes
                + prod_default.log_locked_bytes
        );

        let prod_explicit = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 30,
            quota_bytes: 2000 * GIB,
            used_bytes: 0,
            full_count: 22,
            full_archive_bytes: 10 * GIB,
            diff_count: 44,
            diff_archive_bytes: 3 * GIB,
            log_count: 264,
            logs_per_day: 12,
            log_archive_bytes: 2 * 1024 * 1024,
        });
        assert_eq!(prod_explicit.full_count, 22);
        assert_eq!(prod_explicit.diff_count, 44);
        assert_eq!(prod_explicit.diff_locked_bytes, 132 * GIB);
        assert_eq!(prod_explicit.log_count, 264);
        assert_eq!(prod_explicit.log_locked_bytes, 264 * 2 * 1024 * 1024);

        let tiny_log_floor = estimate_worm_locked_space(&WormScheduleInput {
            worm_lock_days: 30,
            quota_bytes: 500 * GIB,
            used_bytes: 0,
            full_count: 1,
            full_archive_bytes: 1024, // tiny -> default LOG hits 1 MiB floor
            diff_count: 0,
            diff_archive_bytes: 0,
            log_count: 4,
            logs_per_day: 4,
            log_archive_bytes: 0,
        });
        assert_eq!(tiny_log_floor.full_count, 1);
        assert_eq!(tiny_log_floor.diff_locked_bytes, 0);
        assert_eq!(tiny_log_floor.log_count, 4);
        assert_eq!(tiny_log_floor.log_locked_bytes, 4 * 1024 * 1024);

        // Direct fallback helper tests (kills every mutant in fallback_diff/log_archive_bytes).
        assert_eq!(fallback_diff_archive_bytes(100 * GIB), 10 * GIB);
        assert_eq!(fallback_log_archive_bytes(100 * GIB, 0), 0);
        assert_eq!(
            fallback_log_archive_bytes(100 * GIB, 144),
            (100 * GIB / 20).div_ceil(144)
        );
        assert_eq!(fallback_log_archive_bytes(1024, 144), 1024 * 1024);
    }

    #[test]
    fn retention_aborts_without_fresh_full_and_protects_chains_and_worm() {
        let now = Utc::now();
        let policy = RetentionPolicy {
            retention_days: 30,
            worm_lock_days: 35,
            require_fresh_full_hours: 48,
        };

        // Without fresh FULL -> abort completely!
        let only_old = vec![mk_manifest_at(
            "db1",
            BackupKind::Full,
            now - Duration::days(40),
            10 * GIB,
            false,
        )];
        let aborted = plan_retention(&only_old, &policy, now);
        assert!(aborted.aborted_no_fresh_full);
        assert!(aborted.deletable.is_empty());

        // With fresh FULL:
        // - Day 50 FULL + Day 49 LOG: expired & unlocked -> 2 deletable!
        // - Day 36 FULL + Day 36 DIFF: older than WORM (35d), BUT Day 29 LOG depends on them -> 2 protected_by_chain!
        // - Day 32 COPY_ONLY FULL: older than retention (30d), inside WORM (35d) -> 1 protected_by_worm!
        let manifests = vec![
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(50),
                10 * GIB,
                false,
            ),
            mk_manifest_at("db1", BackupKind::Log, now - Duration::days(49), GIB, false),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(36),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db1",
                BackupKind::Diff,
                now - Duration::days(36) + Duration::hours(4),
                2 * GIB,
                false,
            ),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(32),
                10 * GIB,
                true,
            ),
            mk_manifest_at("db1", BackupKind::Log, now - Duration::days(29), GIB, false),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::hours(2),
                10 * GIB,
                false,
            ),
        ];
        // COPY_ONLY fresh FULL must NOT satisfy the fresh-FULL guard!
        let only_copy_only = vec![
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::days(50),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db1",
                BackupKind::Full,
                now - Duration::hours(1),
                10 * GIB,
                true,
            ),
        ];
        assert!(plan_retention(&only_copy_only, &policy, now).aborted_no_fresh_full);

        let plan = plan_retention(&manifests, &policy, now);
        assert!(!plan.aborted_no_fresh_full);
        assert_eq!(plan.deletable.len(), 2);
        // Exact deletable items must be Day 50 FULL + Day 49 LOG (never Day 36 FULL/DIFF!)
        assert_eq!(plan.deletable[0].backup_id, manifests[0].backup_id);
        assert_eq!(plan.deletable[1].backup_id, manifests[1].backup_id);
        assert!(plan.deletable[0].created_at_utc < plan.deletable[1].created_at_utc);
        assert_eq!(plan.protected_by_worm, 1);
        assert_eq!(plan.protected_by_chain, 2);

        // Verify BOTH sides of `>= retention_cutoff || >= worm_cutoff` protect chain ancestors:
        // Case A: LOG expired retention (30d) but STILL inside WORM (35d) -> protects Day 40 FULL!
        let worm_only_chain = vec![
            mk_manifest_at(
                "dbA",
                BackupKind::Full,
                now - Duration::days(40),
                10 * GIB,
                false,
            ),
            mk_manifest_at("dbA", BackupKind::Log, now - Duration::days(32), GIB, false),
            mk_manifest_at(
                "dbA",
                BackupKind::Full,
                now - Duration::hours(2),
                10 * GIB,
                false,
            ),
        ];
        let plan_a = plan_retention(&worm_only_chain, &policy, now);
        assert!(plan_a.deletable.is_empty());
        assert_eq!(plan_a.protected_by_worm, 1);
        assert_eq!(plan_a.protected_by_chain, 1);

        // Regression tests for #64: fresh FULL must ALSO survive pruning (`>= retention || >= worm`).
        let short_policy = RetentionPolicy {
            retention_days: 1,
            worm_lock_days: 0,
            require_fresh_full_hours: 48,
        };
        let sole_30h_regular = vec![mk_manifest_at(
            "db64a",
            BackupKind::Full,
            now - Duration::hours(30),
            10 * GIB,
            false,
        )];
        let r1 = plan_retention(&sole_30h_regular, &short_policy, now);
        assert!(r1.aborted_no_fresh_full);
        assert!(r1.deletable.is_empty());

        let mixed_30h_plus_copy = vec![
            mk_manifest_at(
                "db64b",
                BackupKind::Full,
                now - Duration::hours(30),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db64b",
                BackupKind::Full,
                now - Duration::hours(36),
                10 * GIB,
                true,
            ),
            mk_manifest_at(
                "db64b",
                BackupKind::Full,
                now - Duration::hours(2),
                10 * GIB,
                true,
            ),
        ];
        let r2 = plan_retention(&mixed_30h_plus_copy, &short_policy, now);
        assert!(r2.aborted_no_fresh_full);
        assert_eq!(r2.deletable.len(), 1);
        assert_eq!(r2.deletable[0].backup_id, mixed_30h_plus_copy[1].backup_id);

        let worm_kept_policy = RetentionPolicy {
            retention_days: 1,
            worm_lock_days: 7,
            require_fresh_full_hours: 48,
        };
        let worm_kept_regular = vec![
            mk_manifest_at(
                "db64c",
                BackupKind::Full,
                now - Duration::days(10),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db64c",
                BackupKind::Full,
                now - Duration::hours(30),
                10 * GIB,
                false,
            ),
        ];
        let r3 = plan_retention(&worm_kept_regular, &worm_kept_policy, now);
        assert!(!r3.aborted_no_fresh_full);
        assert_eq!(r3.protected_by_worm, 1);
        assert_eq!(r3.deletable.len(), 1);
        assert_eq!(r3.deletable[0].backup_id, worm_kept_regular[0].backup_id);

        let sole_30h_copy_only = vec![mk_manifest_at(
            "db64d",
            BackupKind::Full,
            now - Duration::hours(30),
            10 * GIB,
            true,
        )];
        let r4 = plan_retention(&sole_30h_copy_only, &short_policy, now);
        assert!(r4.aborted_no_fresh_full);
        assert!(r4.deletable.is_empty());

        let worm_kept_copy_only = vec![
            mk_manifest_at(
                "db64e",
                BackupKind::Full,
                now - Duration::days(10),
                10 * GIB,
                true,
            ),
            mk_manifest_at(
                "db64e",
                BackupKind::Full,
                now - Duration::hours(30),
                10 * GIB,
                true,
            ),
        ];
        let r5 = plan_retention(&worm_kept_copy_only, &worm_kept_policy, now);
        assert!(!r5.aborted_no_fresh_full);
        assert_eq!(r5.protected_by_worm, 1);
        assert_eq!(r5.deletable.len(), 1);
        assert_eq!(r5.deletable[0].backup_id, worm_kept_copy_only[0].backup_id);

        // Exact boundary checks (`created_at_utc == retention_cutoff` and `== worm_cutoff`)
        // for both regular and copy-only FULLs (kills `>=` -> `>` mutants in retention.rs).
        let boundary_ret_policy = RetentionPolicy {
            retention_days: 1,
            worm_lock_days: 0,
            require_fresh_full_hours: 48,
        };
        let boundary_reg_ret = vec![
            mk_manifest_at(
                "db64f",
                BackupKind::Full,
                now - Duration::days(10),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db64f",
                BackupKind::Full,
                now - Duration::days(1),
                10 * GIB,
                false,
            ),
        ];
        let rf = plan_retention(&boundary_reg_ret, &boundary_ret_policy, now);
        assert!(!rf.aborted_no_fresh_full);
        assert_eq!(rf.deletable.len(), 1);

        let boundary_co_ret = vec![
            mk_manifest_at(
                "db64g",
                BackupKind::Full,
                now - Duration::days(10),
                10 * GIB,
                true,
            ),
            mk_manifest_at(
                "db64g",
                BackupKind::Full,
                now - Duration::days(1),
                10 * GIB,
                true,
            ),
        ];
        let rg = plan_retention(&boundary_co_ret, &boundary_ret_policy, now);
        assert!(!rg.aborted_no_fresh_full);
        assert_eq!(rg.deletable.len(), 1);

        let boundary_worm_policy = RetentionPolicy {
            retention_days: 1,
            worm_lock_days: 7,
            require_fresh_full_hours: 200,
        };
        let boundary_reg_worm = vec![
            mk_manifest_at(
                "db64h",
                BackupKind::Full,
                now - Duration::days(15),
                10 * GIB,
                false,
            ),
            mk_manifest_at(
                "db64h",
                BackupKind::Full,
                now - Duration::days(7),
                10 * GIB,
                false,
            ),
        ];
        let rh = plan_retention(&boundary_reg_worm, &boundary_worm_policy, now);
        assert!(!rh.aborted_no_fresh_full);
        assert_eq!(rh.protected_by_worm, 1);
        assert_eq!(rh.deletable.len(), 1);

        let boundary_co_worm = vec![
            mk_manifest_at(
                "db64i",
                BackupKind::Full,
                now - Duration::days(15),
                10 * GIB,
                true,
            ),
            mk_manifest_at(
                "db64i",
                BackupKind::Full,
                now - Duration::days(7),
                10 * GIB,
                true,
            ),
        ];
        let ri = plan_retention(&boundary_co_worm, &boundary_worm_policy, now);
        assert!(!ri.aborted_no_fresh_full);
        assert_eq!(ri.protected_by_worm, 1);
        assert_eq!(ri.deletable.len(), 1);

        // Case B: LOG past WORM (10d) but STILL inside retention (35d) -> protects Day 40 FULL!
        let policy_short_worm = RetentionPolicy {
            retention_days: 35,
            worm_lock_days: 10,
            require_fresh_full_hours: 48,
        };
        let ret_only_chain = vec![
            mk_manifest_at(
                "dbB",
                BackupKind::Full,
                now - Duration::days(40),
                10 * GIB,
                false,
            ),
            mk_manifest_at("dbB", BackupKind::Log, now - Duration::days(20), GIB, false),
            mk_manifest_at(
                "dbB",
                BackupKind::Full,
                now - Duration::hours(2),
                10 * GIB,
                false,
            ),
        ];
        let plan_b = plan_retention(&ret_only_chain, &policy_short_worm, now);
        assert!(plan_b.deletable.is_empty());
        assert_eq!(plan_b.protected_by_chain, 1);

        // Regression test for #8: bridge LOG crossing retention cutoff MUST be protected + invariant check!
        let cutoff = now - Duration::days(35);
        let mk_lsn_manifest = |kind: BackupKind,
                               created: chrono::DateTime<Utc>,
                               first: &str,
                               last: &str,
                               guid: &str,
                               diff_base: Option<&str>,
                               fork: &str|
         -> BackupManifest {
            let mut m = mk_manifest_at("erp", kind, created, GIB, false);
            m.mssql_lsn = Some(db2worm_core::MsSqlLsnMetadata {
                first_lsn: first.to_string(),
                last_lsn: last.to_string(),
                checkpoint_lsn: first.to_string(),
                database_backup_lsn: "0".to_string(),
                backup_set_guid: guid.to_string(),
                differential_base_guid: diff_base.map(str::to_string),
                recovery_fork_id: fork.to_string(),
                is_damaged: false,
                backup_start_utc: Some(created),
                backup_finish_utc: Some(created),
                server_utc_offset_minutes: Some(0),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            });
            m
        };
        let to_hdr = |m: &BackupManifest| -> db2worm_db_mssql::BackupHeaderInfo {
            let l = m.mssql_lsn.as_ref().unwrap();
            db2worm_db_mssql::BackupHeaderInfo {
                file_path: m.archive_file_name.clone(),
                database_name: m.database_name.clone(),
                backup_kind: m.backup_kind,
                is_copy_only: m.is_copy_only,
                is_damaged: l.is_damaged,
                first_lsn: l.first_lsn.parse().unwrap(),
                last_lsn: l.last_lsn.parse().unwrap(),
                checkpoint_lsn: l.checkpoint_lsn.parse().unwrap(),
                database_backup_lsn: l.database_backup_lsn.parse().unwrap(),
                backup_set_guid: l.backup_set_guid.clone(),
                differential_base_guid: l.differential_base_guid.clone(),
                recovery_fork_id: l.recovery_fork_id.clone(),
                backup_start_utc: l.backup_start_utc.unwrap(),
                backup_finish_utc: l.backup_finish_utc.unwrap(),
                server_utc_offset_minutes: l.server_utc_offset_minutes,
                logical_files: Vec::new(),
                has_backup_checksums: l.has_backup_checksums,
            }
        };

        let m_old_del_full = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::days(10),
            "0",
            "50",
            "g-old",
            None,
            "fork-1",
        );
        let m_old_del_log = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::days(9),
            "50",
            "80",
            "g-old-log",
            None,
            "fork-1",
        );
        let m_bridge_full = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::minutes(90),
            "0",
            "100",
            "g-f1",
            None,
            "fork-1",
        );
        // Wrong-fork log in same time window must NOT be treated as bridge log (kills same_fork mutant!)
        let m_other_fork_log = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::minutes(10),
            "100",
            "150",
            "g-other-fork",
            None,
            "fork-OTHER",
        );
        let m_bridge_log_a = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::minutes(5),
            "100",
            "150",
            "g-la",
            None,
            "fork-1",
        );
        let m_in_win_log_b = mk_lsn_manifest(
            BackupKind::Log,
            cutoff + Duration::minutes(5),
            "150",
            "200",
            "g-lb",
            None,
            "fork-1",
        );
        let m_fresh_full = mk_lsn_manifest(
            BackupKind::Full,
            now - Duration::hours(1),
            "201",
            "300",
            "g-f2",
            None,
            "fork-1",
        );
        let bridge_set = vec![
            m_old_del_full.clone(),
            m_old_del_log.clone(),
            m_bridge_full.clone(),
            m_other_fork_log.clone(),
            m_bridge_log_a.clone(),
            m_in_win_log_b.clone(),
            m_fresh_full.clone(),
        ];
        let default_pol = RetentionPolicy::default();
        let before_hdrs: Vec<_> = bridge_set.iter().map(to_hdr).collect();
        let before_plan = db2worm_db_mssql::resolve_restore_chain(
            &before_hdrs,
            Some(m_in_win_log_b.created_at_utc),
        )
        .unwrap();
        assert_eq!(before_plan.steps.len(), 3);

        let bridge_ret = plan_retention(&bridge_set, &default_pol, now);
        assert!(!bridge_ret.aborted_no_fresh_full);
        // Bridge FULL + Bridge LOG A MUST NOT be deletable; old chain + wrong-fork log ARE deletable!
        let del_ids: std::collections::HashSet<_> =
            bridge_ret.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!del_ids.contains(&m_bridge_full.backup_id));
        assert!(!del_ids.contains(&m_bridge_log_a.backup_id));
        assert!(del_ids.contains(&m_old_del_full.backup_id));
        assert!(del_ids.contains(&m_old_del_log.backup_id));
        assert!(del_ids.contains(&m_other_fork_log.backup_id));
        assert_eq!(bridge_ret.protected_by_chain, 2);

        // Unrelated expired DIFFs (before `full` even with matching base GUID, or in-range with
        // wrong base GUID) must NOT be falsely protected as the retained LOG's DIFF anchor
        // (kills both `&& -> ||` mutants in `plan_retention`).
        let m_before_full_diff = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff - Duration::minutes(95),
            "50",
            "80",
            "g-before-full-diff",
            Some("g-f1"),
            "fork-1",
        );
        let m_wrong_base_diff = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff - Duration::minutes(40),
            "100",
            "120",
            "g-wrong-diff",
            Some("g-old"),
            "fork-1",
        );
        let mut diff_filter_set = bridge_set.clone();
        diff_filter_set.push(m_before_full_diff.clone());
        diff_filter_set.push(m_wrong_base_diff.clone());
        let diff_ret = plan_retention(&diff_filter_set, &default_pol, now);
        let diff_del_ids: std::collections::HashSet<_> =
            diff_ret.deletable.iter().map(|m| m.backup_id).collect();
        assert!(diff_del_ids.contains(&m_before_full_diff.backup_id));
        assert!(diff_del_ids.contains(&m_wrong_base_diff.backup_id));

        // Concurrent/clock-skewed DIFF or FULL whose `last_lsn > retained_log.last_lsn` MUST NOT
        // be selected as the LOG's base anchor (otherwise expired bridge LOGs before that anchor
        // would be pruned!), while exact equality `last_lsn == retained_log.last_lsn` IS a valid anchor.
        let m_ahead_diff = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff - Duration::minutes(2),
            "160",
            "250",
            "g-ahead-diff",
            Some("g-f1"),
            "fork-1",
        );
        let m_ahead_full = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::minutes(1),
            "180",
            "260",
            "g-ahead-full",
            None,
            "fork-1",
        );
        let mut lsn_ancestry_set = bridge_set.clone();
        lsn_ancestry_set.push(m_ahead_diff.clone());
        lsn_ancestry_set.push(m_ahead_full.clone());
        let lsn_anc_ret = plan_retention(&lsn_ancestry_set, &default_pol, now);
        let lsn_anc_del: std::collections::HashSet<_> =
            lsn_anc_ret.deletable.iter().map(|m| m.backup_id).collect();
        // True ancestor FULL (`last_lsn=100`) and bridge LOG (`100..150`) MUST stay protected;
        // the clock-skewed ahead DIFF (`last_lsn=250`) and ahead FULL (`last_lsn=260`) are NOT ancestors of LOG (`last_lsn=200`).
        assert!(!lsn_anc_del.contains(&m_bridge_full.backup_id));
        assert!(!lsn_anc_del.contains(&m_bridge_log_a.backup_id));
        assert!(lsn_anc_del.contains(&m_ahead_diff.backup_id));
        assert!(lsn_anc_del.contains(&m_ahead_full.backup_id));

        // Boundary check (`cand_last_lsn == target_last_lsn`, kills `<=` -> `<` mutants on both FULL and DIFF).
        let eq_full = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::minutes(30),
            "100",
            "200",
            "g-eq-full",
            None,
            "fork-eq",
        );
        let eq_diff = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff - Duration::minutes(15),
            "150",
            "200",
            "g-eq-diff",
            Some("g-eq-full"),
            "fork-eq",
        );
        let eq_log = mk_lsn_manifest(
            BackupKind::Log,
            cutoff + Duration::minutes(5),
            "200",
            "200",
            "g-eq-log",
            None,
            "fork-eq",
        );
        let eq_fresh = mk_lsn_manifest(
            BackupKind::Full,
            now - Duration::hours(1),
            "201",
            "300",
            "g-eq-fresh",
            None,
            "fork-eq",
        );
        let eq_ret = plan_retention(
            &[
                eq_full.clone(),
                eq_diff.clone(),
                eq_log.clone(),
                eq_fresh.clone(),
            ],
            &default_pol,
            now,
        );
        let eq_del: std::collections::HashSet<_> =
            eq_ret.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!eq_del.contains(&eq_full.backup_id));
        assert!(!eq_del.contains(&eq_diff.backup_id));
        assert_eq!(eq_ret.protected_by_chain, 2);

        // Retained LOG without LSN metadata falls back to timestamp-based bridge protection
        // (protects expired LOGs >= anchor, deletes expired LOGs < anchor).
        let mut m_no_lsn_retained = mk_manifest_at(
            "orders",
            BackupKind::Log,
            cutoff + Duration::minutes(10),
            1024,
            false,
        );
        m_no_lsn_retained.mssql_lsn = None;
        let mut no_lsn_set = bridge_set.clone();
        no_lsn_set.push(m_no_lsn_retained);
        let no_lsn_ret = plan_retention(&no_lsn_set, &default_pol, now);
        let no_lsn_del: std::collections::HashSet<_> =
            no_lsn_ret.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!no_lsn_del.contains(&m_bridge_log_a.backup_id));
        assert!(no_lsn_del.contains(&m_old_del_log.backup_id));

        // Invariant (#8): every in-window point resolvable BEFORE pruning MUST stay resolvable AFTER pruning!
        let remaining_hdrs: Vec<_> = bridge_set
            .iter()
            .filter(|m| !del_ids.contains(&m.backup_id))
            .map(to_hdr)
            .collect();
        for target_ts in [m_in_win_log_b.created_at_utc, m_fresh_full.created_at_utc] {
            assert!(
                db2worm_db_mssql::resolve_restore_chain(&remaining_hdrs, Some(target_ts)).is_ok(),
                "in-window target {target_ts} must stay resolvable after pruning"
            );
        }

        // Actual DIFF base matching (`differential_base_guid`) + wrong-GUID DIFF ignored + missing-base fail-closed (#8):
        let f_real_base = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::days(3),
            "10",
            "20",
            "g-base-A",
            None,
            "fork-1",
        );
        let f_other = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::days(2),
            "20",
            "30",
            "g-base-B",
            None,
            "fork-1",
        );
        let d_in_window = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff + Duration::hours(1),
            "30",
            "40",
            "g-diff-A",
            Some("g-base-A"),
            "fork-1",
        );
        let diff_plan = plan_retention(
            &[
                f_real_base.clone(),
                f_other.clone(),
                d_in_window,
                m_fresh_full.clone(),
            ],
            &default_pol,
            now,
        );
        let diff_del: std::collections::HashSet<_> =
            diff_plan.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!diff_del.contains(&f_real_base.backup_id));
        assert!(diff_del.contains(&f_other.backup_id));

        // Fail-closed when base FULL for retained DIFF/LOG is missing (dependencies cannot be established, #8)
        // Expired COPY_ONLY FULL must remain deletable (kills `!older.is_copy_only &&` mutant on line 138)!
        let orphan_older = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::days(5),
            "1",
            "5",
            "g-orph-old",
            None,
            "fork-1",
        );
        let orphan_copy_only = mk_manifest_at(
            "erp",
            BackupKind::Full,
            cutoff - Duration::days(5),
            GIB,
            true,
        );
        let orphan_retained = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff + Duration::hours(1),
            "50",
            "60",
            "g-orph-diff",
            Some("g-missing-full"),
            "fork-1",
        );
        let fail_closed = plan_retention(
            &[
                orphan_older.clone(),
                orphan_copy_only.clone(),
                orphan_retained,
                m_fresh_full.clone(),
            ],
            &default_pol,
            now,
        );
        assert!(
            !fail_closed
                .deletable
                .iter()
                .any(|m| m.backup_id == orphan_older.backup_id)
        );
        assert!(
            fail_closed
                .deletable
                .iter()
                .any(|m| m.backup_id == orphan_copy_only.backup_id)
        );

        // Regression test for #67 + line 95 mutant killers:
        // 1. Test-mode daily COPY_ONLY FULL series MUST prune old unlocked copies!
        let mut copy_only_series = Vec::new();
        for day in 0..120 {
            copy_only_series.push(mk_manifest_at(
                "testdb",
                BackupKind::Full,
                now - Duration::days(day),
                GIB,
                true,
            ));
        }
        let co_plan = plan_retention(&copy_only_series, &default_pol, now);
        assert!(!co_plan.aborted_no_fresh_full);
        assert_eq!(co_plan.deletable.len(), 84); // Days 36..=119 deleted; Days 0..=35 retained!

        // 2. Old-only COPY_ONLY FULLs without a fresh anchor MUST abort (kills `>=` -> `<` on line 95)!
        let stale_co_only = vec![
            mk_manifest_at(
                "stale_co",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                true,
            ),
            mk_manifest_at(
                "stale_co",
                BackupKind::Full,
                now - Duration::days(10),
                GIB,
                true,
            ),
        ];
        let stale_co_plan = plan_retention(&stale_co_only, &default_pol, now);
        assert!(stale_co_plan.aborted_no_fresh_full);
        assert!(stale_co_plan.deletable.is_empty());

        // 3. Fresh COPY_ONLY LOG (not FULL) and fresh regular LOG MUST NOT satisfy fresh COPY_ONLY FULL guard!
        let co_fresh_log_only = vec![
            mk_manifest_at(
                "co_log",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                true,
            ),
            mk_manifest_at(
                "co_log",
                BackupKind::Log,
                now - Duration::hours(1),
                GIB,
                true,
            ),
        ];
        assert!(plan_retention(&co_fresh_log_only, &default_pol, now).aborted_no_fresh_full);
        let reg_fresh_log_only = vec![
            mk_manifest_at(
                "reg_log",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                true,
            ),
            mk_manifest_at(
                "reg_log",
                BackupKind::Log,
                now - Duration::hours(1),
                GIB,
                false,
            ),
        ];
        assert!(plan_retention(&reg_fresh_log_only, &default_pol, now).aborted_no_fresh_full);

        // 4. Retained COPY_ONLY LOG must NOT protect an unrelated expired regular FULL (kills line 121 `||` -> `&&`)!
        let retained_co_log_set = vec![
            mk_manifest_at(
                "co_ign",
                BackupKind::Full,
                cutoff - Duration::days(10),
                GIB,
                false,
            ),
            mk_manifest_at(
                "co_ign",
                BackupKind::Log,
                cutoff + Duration::hours(1),
                GIB,
                true,
            ),
            mk_manifest_at(
                "co_ign",
                BackupKind::Full,
                now - Duration::hours(1),
                GIB,
                false,
            ),
        ];
        let retained_co_plan = plan_retention(&retained_co_log_set, &default_pol, now);
        assert_eq!(retained_co_plan.deletable.len(), 1);
        assert_eq!(
            retained_co_plan.deletable[0].backup_id,
            retained_co_log_set[0].backup_id
        );

        // Mixed cutover: expired copy-only pruned while regular chain without fresh regular FULL stays aborted (#67)
        let mixed_cutover = vec![
            mk_manifest_at(
                "mix",
                BackupKind::Full,
                now - Duration::days(50),
                GIB,
                false,
            ),
            mk_manifest_at("mix", BackupKind::Full, now - Duration::days(50), GIB, true),
            mk_manifest_at("mix", BackupKind::Full, now - Duration::hours(1), GIB, true),
        ];
        let mix_plan = plan_retention(&mixed_cutover, &default_pol, now);
        assert!(mix_plan.aborted_no_fresh_full);
        assert_eq!(mix_plan.deletable.len(), 1);
        assert!(mix_plan.deletable[0].is_copy_only);

        // Per-object `worm_lock_until_utc` takes strict precedence over mutable `policy.worm_lock_days`:
        // 1) Old backup with active `worm_lock_until_utc = now + 1s` stays protected even when policy worm_lock_days = 0.
        let mut locked_obj = mk_manifest_at(
            "per_obj",
            BackupKind::Full,
            now - Duration::days(45),
            GIB,
            false,
        );
        locked_obj.worm_lock_until_utc = Some(now + Duration::seconds(1));
        // 2) Backup with `worm_lock_until_utc == now` (exact expiry boundary) is deletable even when policy worm_lock_days = 30!
        let mut exact_exp_obj = mk_manifest_at(
            "per_obj",
            BackupKind::Full,
            now - Duration::days(10),
            GIB,
            false,
        );
        exact_exp_obj.worm_lock_until_utc = Some(now);
        // 3) Backup with `worm_lock_until_utc = now - 1d` is deletable even when policy worm_lock_days = 30!
        let mut past_exp_obj = mk_manifest_at(
            "per_obj",
            BackupKind::Full,
            now - Duration::days(12),
            GIB,
            false,
        );
        past_exp_obj.worm_lock_until_utc = Some(now - Duration::days(1));
        // 4) Legacy manifest without `worm_lock_until_utc` falls back to `worm_cutoff` (protected when policy = 30d).
        let legacy_in_worm = mk_manifest_at(
            "per_obj",
            BackupKind::Full,
            now - Duration::days(15),
            GIB,
            false,
        );
        let fresh_per_obj = mk_manifest_at(
            "per_obj",
            BackupKind::Full,
            now - Duration::hours(2),
            GIB,
            false,
        );
        let short_ret_long_worm = RetentionPolicy {
            retention_days: 7,
            worm_lock_days: 30,
            require_fresh_full_hours: 48,
        };
        let per_obj_plan = plan_retention(
            &[
                locked_obj.clone(),
                exact_exp_obj.clone(),
                past_exp_obj.clone(),
                legacy_in_worm.clone(),
                fresh_per_obj.clone(),
            ],
            &short_ret_long_worm,
            now,
        );
        assert!(!per_obj_plan.aborted_no_fresh_full);
        assert_eq!(per_obj_plan.protected_by_worm, 2); // locked_obj + legacy_in_worm
        let del_ids: Vec<_> = per_obj_plan.deletable.iter().map(|m| m.backup_id).collect();
        assert_eq!(del_ids.len(), 2);
        assert!(del_ids.contains(&exact_exp_obj.backup_id));
        assert!(del_ids.contains(&past_exp_obj.backup_id));

        // Even with policy `worm_lock_days = 0`, `locked_obj` (with `worm_lock_until_utc = now + 1s`) stays protected!
        let zero_worm_pol = RetentionPolicy {
            retention_days: 7,
            worm_lock_days: 0,
            require_fresh_full_hours: 48,
        };
        let zero_worm_plan = plan_retention(&[locked_obj, fresh_per_obj], &zero_worm_pol, now);
        assert_eq!(zero_worm_plan.protected_by_worm, 1);
        assert!(zero_worm_plan.deletable.is_empty());

        // Anchor via DIFF protects FULL + DIFF + post-DIFF bridge/quiet LOGs + overlapping pre-timestamp LOG
        // while allowing pre-DIFF LOGs, equal-LSN pre-timestamp LOGs, and expired COPY_ONLY LOGs to prune
        // (kills parse_lsn None/Some(0)/Some(1), line 171 `||`->`&&`, line 187 `>`->`>=`, line 188 `&&`->`||`!)
        let f_diff_anchor = mk_lsn_manifest(
            BackupKind::Full,
            cutoff - Duration::hours(6),
            "100",
            "120",
            "g-fda",
            None,
            "fork-2",
        );
        let log_pre_diff = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(5),
            "120",
            "140",
            "g-lpre",
            None,
            "fork-2",
        );
        // Pre-timestamp LOG whose last_lsn == anchor.last_lsn (160): NOT needed after DIFF -> deletable!
        let log_pre_eq_anchor = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(4),
            "140",
            "160",
            "g-lpre-eq",
            None,
            "fork-2",
        );
        // Overlapping LOG whose timestamp < anchor.created_at_utc YET last_lsn (170) > anchor.last_lsn (160) -> MUST be protected!
        let log_overlap_before_ts = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(3) - Duration::minutes(5),
            "155",
            "170",
            "g-loverlap",
            None,
            "fork-2",
        );
        let diff_anchor = mk_lsn_manifest(
            BackupKind::Diff,
            cutoff - Duration::hours(3),
            "140",
            "160",
            "g-da",
            Some("g-fda"),
            "fork-2",
        );
        let mut log_copy_only_bridge = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(2) - Duration::minutes(10),
            "160",
            "180",
            "g-lco-bridge",
            None,
            "fork-2",
        );
        log_copy_only_bridge.is_copy_only = true;
        let log_quiet_post_diff = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::hours(2),
            "160",
            "160",
            "g-lquiet",
            None,
            "fork-2",
        );
        let log_post_diff_bridge = mk_lsn_manifest(
            BackupKind::Log,
            cutoff - Duration::minutes(10),
            "160",
            "180",
            "g-lpost",
            None,
            "fork-2",
        );
        let log_after_cutoff = mk_lsn_manifest(
            BackupKind::Log,
            cutoff + Duration::minutes(10),
            "180",
            "200",
            "g-lin",
            None,
            "fork-2",
        );
        let fresh_f2 = mk_lsn_manifest(
            BackupKind::Full,
            now - Duration::hours(1),
            "200",
            "220",
            "g-f2-fresh",
            None,
            "fork-2",
        );
        let da_plan = plan_retention(
            &[
                f_diff_anchor.clone(),
                log_pre_diff.clone(),
                log_pre_eq_anchor.clone(),
                log_overlap_before_ts.clone(),
                diff_anchor.clone(),
                log_copy_only_bridge.clone(),
                log_quiet_post_diff.clone(),
                log_post_diff_bridge.clone(),
                log_after_cutoff,
                fresh_f2,
            ],
            &default_pol,
            now,
        );
        let da_del: std::collections::HashSet<_> =
            da_plan.deletable.iter().map(|m| m.backup_id).collect();
        assert!(da_del.contains(&log_pre_diff.backup_id));
        assert!(da_del.contains(&log_pre_eq_anchor.backup_id));
        assert!(da_del.contains(&log_copy_only_bridge.backup_id));
        assert!(!da_del.contains(&f_diff_anchor.backup_id));
        assert!(!da_del.contains(&diff_anchor.backup_id));
        assert!(!da_del.contains(&log_overlap_before_ts.backup_id));
        assert!(!da_del.contains(&log_quiet_post_diff.backup_id));
        assert!(!da_del.contains(&log_post_diff_bridge.backup_id));
        assert_eq!(da_plan.protected_by_chain, 5);

        // Regression test for #121: multi-engine grouping (same DB name on MS SQL & PG must stay isolated),
        // blank source_id normalized to database_name, case-variant DB names unified, and extreme
        // `require_fresh_full_hours` clamped without panicking!
        let mut pg_old = mk_manifest_at(
            "shared",
            BackupKind::Full,
            now - Duration::days(60),
            GIB,
            false,
        );
        pg_old.engine = DatabaseEngine::PostgreSql;
        pg_old.source_id = Some("   ".to_string());
        let mut mssql_fresh = mk_manifest_at(
            "SHARED",
            BackupKind::Full,
            now - Duration::hours(1),
            GIB,
            false,
        );
        mssql_fresh.engine = DatabaseEngine::MsSql;
        let mut mssql_old_lower = mk_manifest_at(
            "shared",
            BackupKind::Full,
            now - Duration::days(60),
            GIB,
            false,
        );
        mssql_old_lower.engine = DatabaseEngine::MsSql;
        mssql_old_lower.source_id = Some(String::new());
        let multi_engine_plan = plan_retention(
            &[pg_old.clone(), mssql_fresh.clone(), mssql_old_lower.clone()],
            &default_pol,
            now,
        );
        // MS SQL bucket has fresh FULL -> old lowercase `shared` is deletable; PG bucket lacks fresh FULL -> aborted & NOT deleted!
        assert!(multi_engine_plan.aborted_no_fresh_full);
        assert_eq!(multi_engine_plan.deletable.len(), 1);
        assert_eq!(
            multi_engine_plan.deletable[0].backup_id,
            mssql_old_lower.backup_id
        );

        // Extreme `require_fresh_full_hours` must not panic chrono::Duration!
        let huge_hours_pol = RetentionPolicy {
            require_fresh_full_hours: i64::MAX,
            ..default_pol
        };
        let _ = plan_retention(&[mssql_fresh], &huge_hours_pol, now);
    }

    #[tokio::test]
    async fn sqlite_catalog_roundtrips_and_reconstructs_after_total_server_loss() {
        let tmp = tempdir().unwrap();
        let nas_dir = tmp.path().join("nas");
        let staging_dir = tmp.path().join("staging");
        std::fs::create_dir_all(&staging_dir).unwrap();

        let local_archive = staging_dir.path_join_sample("full.7z");
        let (sha, len) = sha256_file(&local_archive).unwrap();
        let mut m_full = mk_manifest_at("eazybusiness", BackupKind::Full, Utc::now(), len, false);
        m_full.archive_sha256 = sha;

        let backend = LocalStorageBackend::new_simulated_worm(&nas_dir).unwrap();
        upload_backup_atomic(&backend, "DB2WORM", &local_archive, &m_full)
            .await
            .unwrap();

        // Simulate brand-new disaster recovery server with an empty SQLite DB.
        // Also place a `_probe` directory on NAS to verify internal directories are ignored.
        std::fs::create_dir_all(nas_dir.join("DB2WORM").join("_probe")).unwrap();
        let db_path = tmp.path().join("catalog.db");
        let store = CatalogStore::open(&db_path).unwrap();
        assert_eq!(store.schema_version().unwrap(), 8);
        // Reopening an already-v5 catalog hits the fast read-only schema check.
        let store_reopen = CatalogStore::open(&db_path).unwrap();
        assert_eq!(store_reopen.schema_version().unwrap(), 8);
        drop(store_reopen);

        let imported = store
            .reconstruct_from_storage("synology-1", &backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(imported, 1);

        // Add DIFF + LOG with varying WORM levels to exercise conservative rank & filtered queries
        let mut m_diff = mk_manifest_at(
            "eazybusiness",
            BackupKind::Diff,
            Utc::now() + Duration::minutes(1),
            len,
            false,
        );
        m_diff.worm_level_at_upload = WormProtectionLevel::SnapshotProtected;
        let mut m_log = mk_manifest_at(
            "eazybusiness",
            BackupKind::Log,
            Utc::now() + Duration::minutes(2),
            len,
            false,
        );
        m_log.worm_level_at_upload = WormProtectionLevel::Standard;
        store
            .record_backup("synology-1", "DB2WORM/eazybusiness/DIFF/d.7z", &m_diff)
            .unwrap();
        store
            .record_backup("synology-1", "DB2WORM/eazybusiness/LOG/l.7z", &m_log)
            .unwrap();
        assert_eq!(
            store.list_backups(Some("eazybusiness"), 10).unwrap().len(),
            3
        );

        // Update WORM level to Verified (simulating db2worm-watch confirmation).
        assert_eq!(
            store
                .update_worm_level(
                    m_full.backup_id,
                    "synology-1",
                    WormProtectionLevel::Verified
                )
                .unwrap(),
            1
        );

        for (target, found) in [
            (Some("Synology-1"), 1),
            (Some("new-nas"), 0),
            (Some(" "), 1),
        ] {
            let scoped = store.database_summaries_for_target(target).unwrap();
            assert_eq!(scoped.len(), found, "{target:?}");
        }
        let summaries = store.database_summaries().unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].database_name, "eazybusiness");
        // Conservative rank reports lowest WORM level (Standard from m_log)
        assert_eq!(summaries[0].worm_level, WormProtectionLevel::Standard);
        assert!(summaries[0].latest_full_utc.is_some());
        assert!(summaries[0].latest_diff_utc.is_some());
        assert!(summaries[0].latest_log_utc.is_some());
        assert!(summaries[0].recoverable_until_utc.is_some());

        // Regression test for #9: LOG-only DB without any FULL MUST report recoverable_until_utc == None!
        let m_orphan_log = mk_manifest_at("orphan_db", BackupKind::Log, Utc::now(), len, false);
        store
            .record_backup("synology-1", "DB2WORM/orphan_db/LOG/o.7z", &m_orphan_log)
            .unwrap();
        let after_orphan = store.database_summaries().unwrap();
        let orphan_sum = after_orphan
            .iter()
            .find(|s| s.database_name == "orphan_db")
            .unwrap();
        assert!(orphan_sum.latest_uploaded_utc.is_some());
        assert!(orphan_sum.recoverable_until_utc.is_none());

        // Restore test + audit search (both filtered and unfiltered, Success and Failure)
        let op = OperationId::new();
        store
            .record_restore_test(&RestoreTestRecord {
                operation_id: op,
                database_name: "eazybusiness".to_string(),
                tested_at_utc: Utc::now(),
                target_point_in_time_utc: Utc::now(),
                duration_secs: 42,
                files_restored: 5,
                checkdb_passed: true,
                passed: true,
                summary: "CHECKDB OK, Top-20 row counts matched".to_string(),
                source_id: None,
            })
            .unwrap();
        assert_eq!(store.list_restore_tests(10).unwrap().len(), 1);

        store
            .record_audit_event(&AuditEvent::success(op, "backup.full", "Uploaded to NAS"))
            .unwrap();
        store
            .record_audit_event(&AuditEvent::failure(
                OperationId::new(),
                "backup.log",
                "E_TEST",
                "Simulated error",
            ))
            .unwrap();
        assert_eq!(store.list_audit_events(None, 10).unwrap().len(), 2);
        assert_eq!(
            store.list_audit_events(Some("Uploaded"), 10).unwrap().len(),
            1
        );
        assert!(
            store
                .list_audit_events(Some("NoMatch"), 10)
                .unwrap()
                .is_empty()
        );

        // Also test audit search escaping `%` / `_` literals and matching `error_code` (#121)
        assert_eq!(
            store.list_audit_events(Some("E_TEST"), 10).unwrap().len(),
            1
        );
        assert!(
            store.list_audit_events(Some("%"), 10).unwrap().is_empty(),
            "literal '%' must be escaped in LIKE search"
        );
        assert!(
            store.list_audit_events(Some("___"), 10).unwrap().is_empty(),
            "literal '_' must be escaped in LIKE search"
        );

        // Regression test for #30 & #121: `pending_delete` rows MUST NOT be returned by
        // `list_backups_for_retention` (they must never satisfy restore-chain or fresh-FULL anchors!)
        let (cnt_before, bytes_before) = store.active_storage_totals().unwrap();
        assert_eq!(cnt_before, 4);
        assert!(bytes_before > 0);
        assert_eq!(
            store
                .mark_backup_lifecycle(m_log.backup_id, "synology-1", LIFECYCLE_PENDING_DELETE)
                .unwrap(),
            1
        );
        assert_eq!(
            store
                .list_pending_deletes("eazybusiness", "synology-1")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_backups_for_retention("eazybusiness", "synology-1")
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            store
                .list_all_active_for_database("eazybusiness")
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            store
                .mark_backup_lifecycle(m_log.backup_id, "synology-1", LIFECYCLE_DELETED)
                .unwrap(),
            1
        );
        let (cnt_after, _) = store.active_storage_totals().unwrap();
        assert_eq!(cnt_after, 3);
        assert_eq!(
            store
                .list_backups_for_retention("eazybusiness", "synology-1")
                .unwrap()
                .len(),
            2
        );

        // Regression test for #121: `reconstruct_from_storage` MUST skip orphaned, oversized,
        // non-UTF-8, malformed JSON, nested-dir, and internal `_worm_probes` entries cleanly!
        let orphan_m = mk_manifest_at("orphan_rec", BackupKind::Full, Utc::now(), 1024, false);
        let orphan_dir = nas_dir.join("DB2WORM").join("orphan_rec").join("FULL");
        std::fs::create_dir_all(orphan_dir.join("nested_sub")).unwrap();
        std::fs::create_dir_all(nas_dir.join("DB2WORM").join("_worm_probes")).unwrap();
        std::fs::write(
            nas_dir
                .join("DB2WORM")
                .join("_worm_probes")
                .join("probe.txt"),
            b"probe",
        )
        .unwrap();
        std::fs::write(
            orphan_dir.join(orphan_m.manifest_file_name()),
            orphan_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        std::fs::write(
            orphan_dir.join("bad_utf8.manifest.json"),
            [0xFF, 0xFE, 0xFD],
        )
        .unwrap();
        std::fs::write(orphan_dir.join("bad_json.manifest.json"), b"{corrupt").unwrap();
        std::fs::write(
            orphan_dir.join("oversized.manifest.json"),
            vec![b' '; MAX_MANIFEST_BYTES + 16],
        )
        .unwrap();
        let fresh_store = CatalogStore::open_in_memory().unwrap();
        let rec_count = fresh_store
            .reconstruct_from_storage("synology-1", &backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(
            rec_count, 1,
            "only manifests with an existing non-empty archive may be reconstructed"
        );

        // Cover PostgreSQL `database_summaries` (`Full` anchor & non-`Full` -> `None`)
        let mut pg_full = mk_manifest_at("pg_app", BackupKind::Full, Utc::now(), 2048, false);
        pg_full.engine = DatabaseEngine::PostgreSql;
        pg_full.mssql_lsn = None;
        fresh_store
            .record_backup("synology-1", "DB2WORM/pg_app/FULL/pg.7z", &pg_full)
            .unwrap();
        let mut pg_log_only = mk_manifest_at("pg_no_full", BackupKind::Log, Utc::now(), 512, false);
        pg_log_only.engine = DatabaseEngine::PostgreSql;
        pg_log_only.mssql_lsn = None;
        fresh_store
            .record_backup("synology-1", "DB2WORM/pg_no_full/LOG/pg.7z", &pg_log_only)
            .unwrap();
        let pg_sums = fresh_store.database_summaries().unwrap();
        assert!(
            pg_sums
                .iter()
                .any(|s| s.database_name == "pg_app" && s.recoverable_until_utc.is_some())
        );
        assert!(
            pg_sums
                .iter()
                .any(|s| s.database_name == "pg_no_full" && s.recoverable_until_utc.is_none())
        );

        // Cover CatalogStore::open parent-creation error & empty reconstruct subdir
        let blocker = nas_dir.join("not_a_dir");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(CatalogStore::open(&blocker.join("catalog.db")).is_err());
        assert_eq!(
            fresh_store
                .reconstruct_from_storage("synology-1", &backend, "DB2WORM_MISSING_SUBDIR")
                .await
                .unwrap(),
            0
        );
    }

    #[test]
    fn sqlite_catalog_handles_concurrent_open_and_migrations_without_busy_failure() {
        let tmp = tempdir().unwrap();
        let db_path = tmp.path().join("concurrent_catalog.db");
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..8 {
                let p = db_path.clone();
                handles.push(scope.spawn(move || {
                    let store = CatalogStore::open(&p).unwrap();
                    assert_eq!(store.schema_version().unwrap(), 8);
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
        });
    }

    #[test]
    fn latest_full_original_size_ignores_32_row_log_cap_and_summaries_isolate_sources() {
        let tmp = tempdir().unwrap();
        let store = CatalogStore::open(&tmp.path().join("multi.db")).unwrap();
        let now = Utc::now();

        let mut full_a = mk_manifest_at(
            "eazybusiness",
            BackupKind::Full,
            now - Duration::hours(12),
            10 * GIB,
            false,
        );
        full_a.original_size_bytes = 25 * GIB;
        full_a.source_id = Some("mssql:srv-a:1433:-:eazybusiness".to_string());
        store
            .record_backup("nas", "DB2WORM/a/FULL/full_a.7z", &full_a)
            .unwrap();

        let mut full_b = mk_manifest_at(
            "eazybusiness",
            BackupKind::Full,
            now - Duration::hours(10),
            4 * GIB,
            false,
        );
        full_b.original_size_bytes = 8 * GIB;
        full_b.source_id = Some("mssql:srv-b:1433:-:eazybusiness".to_string());
        store
            .record_backup("nas", "DB2WORM/b/FULL/full_b.7z", &full_b)
            .unwrap();

        // Insert 40 newer LOG rows so a general 32-row list_backups query would completely miss FULLs (#98)
        for i in 0..40 {
            let mut log = mk_manifest_at(
                "eazybusiness",
                BackupKind::Log,
                now - Duration::minutes(40 - i),
                10 * 1024 * 1024,
                false,
            );
            log.original_size_bytes = 20 * 1024 * 1024;
            log.source_id = Some("mssql:srv-a:1433:-:eazybusiness".to_string());
            store
                .record_backup("nas", &format!("DB2WORM/a/LOG/log_{i}.7z"), &log)
                .unwrap();
        }

        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", Some("mssql:srv-a:1433:-:eazybusiness"))
                .unwrap(),
            Some(25 * GIB)
        );
        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", Some("mssql:srv-b:1433:-:eazybusiness"))
                .unwrap(),
            Some(8 * GIB)
        );
        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", None)
                .unwrap(),
            Some(8 * GIB)
        );
        // Unknown `source_id` must NOT borrow another distinct server's FULL size (#121)!
        assert_eq!(
            store
                .latest_full_original_size("eazybusiness", Some("mssql:srv-c:1433:-:eazybusiness"))
                .unwrap(),
            None
        );
        assert_eq!(
            store.latest_full_original_size("unknown", None).unwrap(),
            None
        );

        // database_summaries MUST keep srv-a and srv-b separate instead of collapsing them (#103)
        let summaries = store.database_summaries().unwrap();
        assert_eq!(summaries.len(), 2);
        assert!(
            summaries
                .iter()
                .any(|s| s.source_id.as_deref() == Some("mssql:srv-a:1433:-:eazybusiness"))
        );
        assert!(
            summaries
                .iter()
                .any(|s| s.source_id.as_deref() == Some("mssql:srv-b:1433:-:eazybusiness"))
        );

        // Lightweight SQL forecast samples, single-transaction batch insert & pruning (#104)
        let samples = store
            .list_forecast_samples_since(
                (now - Duration::days(FORECAST_WINDOW_DAYS)).timestamp(),
                None,
            )
            .unwrap();
        assert_eq!(samples.len(), 42);
        let f_sql = compute_storage_forecast_from_samples(&samples, 15 * GIB, 100 * GIB, 35, now);
        assert!(f_sql.avg_daily_bytes > 0);
        assert_eq!(f_sql.usage_percent, 15);

        // Batch insert empty & non-empty + pruning old audit/deleted rows
        assert_eq!(store.record_backups_batch(&[]).unwrap(), 0);
        let old_m = mk_manifest_at(
            "legacy_db",
            BackupKind::Full,
            now - Duration::days(120),
            2 * GIB,
            false,
        );
        assert_eq!(
            store
                .record_backups_batch(&[("nas", "DB2WORM/legacy/FULL/old.7z", &old_m)])
                .unwrap(),
            1
        );
        store
            .mark_backup_lifecycle(old_m.backup_id, "nas", LIFECYCLE_DELETED)
            .unwrap();
        // Retention must not make a server look new.
        assert_eq!(
            store
                .first_known_backup_utc()
                .unwrap()
                .map(|t| t.timestamp()),
            Some(old_m.created_at_utc.timestamp())
        );
        let mut old_ev = AuditEvent::success(OperationId::new(), "old.action", "stale");
        old_ev.timestamp_utc = now - Duration::days(120);
        store.record_audit_event(&old_ev).unwrap();
        let (pruned_audit, pruned_deleted) = store.prune_old_records(90, 90, now).unwrap();
        assert_eq!(pruned_audit, 1);
        assert_eq!(pruned_deleted, 1);

        // Cover retention fresh-FULL clamp boundary (`MAX_POLICY_DAYS * 24` kills `* -> +` and `* -> /` mutants;
        // MAX_POLICY_DAYS = 365_000, so 365_000 + 24 = 365_024 < 500_000 < 365_000 * 24 = 8_760_000)
        let ancient_full = mk_manifest_at(
            "long_ret",
            BackupKind::Full,
            now - Duration::hours(500_000),
            1024,
            false,
        );
        let very_old_full = mk_manifest_at(
            "long_ret",
            BackupKind::Full,
            now - Duration::hours(600_000),
            1024,
            false,
        );
        let long_policy = RetentionPolicy {
            retention_days: 22_000,
            worm_lock_days: 30,
            require_fresh_full_hours: 1_000_000,
        };
        let long_plan = plan_retention(&[very_old_full, ancient_full], &long_policy, now);
        assert!(
            !long_plan.aborted_no_fresh_full,
            "500,000h-old FULL must satisfy require_fresh_full_hours=1,000,000 (clamped at MAX_POLICY_DAYS*24)"
        );
        assert_eq!(long_plan.deletable.len(), 1);

        // Exercise remaining CatalogStore query & update paths (including case-insensitive fallback)
        assert_eq!(
            store
                .update_worm_level(old_m.backup_id, "nas", WormProtectionLevel::Verified)
                .unwrap(),
            0
        );
        assert!(
            store
                .latest_full_original_size("nonexistent_db", None)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .latest_full_original_size("EAZYBUSINESS", Some("mssql:srv-a:1433:-:eazybusiness"))
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .latest_full_original_size("EAZYBUSINESS", None)
                .unwrap()
                .is_some()
        );
        assert!(!store.list_backups(None, 10).unwrap().is_empty());
        assert!(
            store
                .list_backups(Some("nonexistent_db"), 10)
                .unwrap()
                .is_empty()
        );

        // Verify schema v4 helpers: covering-index stamp, scalar CSV projection, and restore_tests pruning.
        let stamp_before = store.active_catalog_stamp().unwrap();
        assert!(stamp_before.0 >= 1);
        let csv_rows = store.list_backup_csv_rows().unwrap();
        assert_eq!(csv_rows.len() as u64, stamp_before.0);
        assert_eq!(csv_rows[0].database_name, "eazybusiness");

        let old_rt = RestoreTestRecord {
            operation_id: OperationId::new(),
            database_name: "eazybusiness".to_string(),
            tested_at_utc: now - Duration::days(400),
            target_point_in_time_utc: now - Duration::days(400),
            duration_secs: 5,
            files_restored: 1,
            checkdb_passed: true,
            passed: true,
            summary: "old test".to_string(),
            source_id: None,
        };
        store.record_restore_test(&old_rt).unwrap();
        assert_eq!(store.list_restore_tests(10).unwrap().len(), 1);
        let _ = store.prune_old_records(90, 90, now).unwrap();
        assert!(
            store.list_restore_tests(10).unwrap().is_empty(),
            "restore_tests older than 365 days must be pruned"
        );
    }

    #[test]
    fn list_recent_per_timeline_keeps_older_daily_db_alongside_noisy_log_db() {
        let store = CatalogStore::open_in_memory().unwrap();
        let now = Utc::now();
        let old_daily = mk_manifest_at(
            "daily_db",
            BackupKind::Full,
            now - Duration::days(30),
            GIB,
            false,
        );
        store
            .record_backup("nas-a", "daily_db/FULL/old.7z", &old_daily)
            .unwrap();
        for i in 0..40 {
            let log_m = mk_manifest_at(
                "noisy_db",
                BackupKind::Log,
                now - Duration::minutes(i),
                1024,
                false,
            );
            store
                .record_backup("nas-a", &format!("noisy_db/LOG/l_{i}.7z"), &log_m)
                .unwrap();
        }
        let other_target = mk_manifest_at("other_db", BackupKind::Full, now, GIB, false);
        store
            .record_backup("nas-b", "other_db/FULL/o.7z", &other_target)
            .unwrap();

        // Two servers sharing a DB name on the same target must retain separate quotas (#28).
        let mut src_a = mk_manifest_at(
            "shared_db",
            BackupKind::Full,
            now - Duration::days(10),
            GIB,
            false,
        );
        src_a.source_id = Some("mssql:srv-a:1433:-:shared_db".to_string());
        store
            .record_backup("nas-a", "shared_db/FULL/a.7z", &src_a)
            .unwrap();
        for i in 0..6 {
            let mut src_b = mk_manifest_at(
                "shared_db",
                BackupKind::Full,
                now - Duration::minutes(i),
                GIB,
                false,
            );
            src_b.source_id = Some("mssql:srv-b:1433:-:shared_db".to_string());
            store
                .record_backup("nas-a", &format!("shared_db/FULL/b_{i}.7z"), &src_b)
                .unwrap();
        }

        let scoped = store
            .list_recent_per_timeline(Some("nas-a"), None, 5)
            .unwrap();
        assert_eq!(
            scoped.len(),
            12,
            "5 noisy logs + 1 older daily FULL + 1 srv-a + 5 srv-b must all appear (#28)"
        );
        // Subdirectory filter MUST apply before ROW_NUMBER() so newer FULLs under `current/`
        // never consume the quota of an older FULL under `archive_old/` (escaping `_` literally).
        let old_sub = mk_manifest_at(
            "sub_db",
            BackupKind::Full,
            now - Duration::days(20),
            GIB,
            false,
        );
        store
            .record_backup("nas-a", "archive_old/sub_db/FULL/old.7z", &old_sub)
            .unwrap();
        let lookalike_sub = mk_manifest_at(
            "sub_db",
            BackupKind::Full,
            now - Duration::days(1),
            GIB,
            false,
        );
        store
            .record_backup("nas-a", "archiveXold/sub_db/FULL/wrong.7z", &lookalike_sub)
            .unwrap();
        for i in 0..6 {
            let newer_sub = mk_manifest_at(
                "sub_db",
                BackupKind::Full,
                now - Duration::minutes(i),
                GIB,
                false,
            );
            store
                .record_backup(
                    "nas-a",
                    &format!("current/sub_db/FULL/n_{i}.7z"),
                    &newer_sub,
                )
                .unwrap();
        }
        let sub_only = store
            .list_recent_per_timeline(Some("nas-a"), Some("archive_old"), 2)
            .unwrap();
        assert_eq!(sub_only.len(), 1);
        assert_eq!(sub_only[0].rel_path, "archive_old/sub_db/FULL/old.7z");

        // Explicit share-root filter (`Some("")`) must exclude nested `current/sub_db/FULL/*` rows
        // so they never crowd out an older root-level `sub_db/FULL/root.7z` before ROW_NUMBER().
        let root_sub = mk_manifest_at(
            "sub_db",
            BackupKind::Full,
            now - Duration::days(30),
            GIB,
            false,
        );
        store
            .record_backup("nas-a", "sub_db/FULL/root.7z", &root_sub)
            .unwrap();
        let root_only = store
            .list_recent_per_timeline(Some("nas-a"), Some(""), 2)
            .unwrap();
        assert!(
            root_only
                .iter()
                .any(|r| r.rel_path == "sub_db/FULL/root.7z"),
            "root-level row must not be evicted by nested subdirs"
        );
        assert!(
            root_only
                .iter()
                .all(|r| !r.rel_path.starts_with("current/sub_db/FULL/")),
            "nested subdir rows must be excluded on explicit share-root query"
        );
        assert!(
            scoped
                .iter()
                .any(|r| r.manifest.source_id.as_deref() == Some("mssql:srv-a:1433:-:shared_db"))
        );
        assert!(
            scoped
                .iter()
                .any(|r| r.manifest.database_name == "daily_db")
        );
        assert!(
            !scoped
                .iter()
                .any(|r| r.manifest.database_name == "other_db")
        );

        let s1 = store.active_catalog_stamp_with_worm().unwrap();
        store
            .update_worm_level(
                old_daily.backup_id,
                "nas-a",
                WormProtectionLevel::SnapshotProtected,
            )
            .unwrap();
        let s2 = store.active_catalog_stamp_with_worm().unwrap();
        store
            .update_worm_level(
                old_daily.backup_id,
                "nas-a",
                WormProtectionLevel::Configured,
            )
            .unwrap();
        let s3 = store.active_catalog_stamp_with_worm().unwrap();
        store
            .update_worm_level(old_daily.backup_id, "nas-a", WormProtectionLevel::Verified)
            .unwrap();
        let s4 = store.active_catalog_stamp_with_worm().unwrap();
        assert_ne!(s1.3, s2.3);
        assert_ne!(s2.3, s3.3);
        assert_ne!(s3.3, s4.3);
        assert_ne!(
            s1.3, s4.3,
            "WORM level upgrade must invalidate summaries_cache stamp (#40)"
        );
    }

    #[tokio::test]
    async fn reconstruct_finds_an_old_database_named_files_but_no_file_backups() {
        let dir = tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path()).unwrap();
        let write = |database: &str, tier: &str| {
            let tier = dir.path().join(tier);
            std::fs::create_dir_all(&tier).unwrap();
            let mut manifest =
                mk_manifest_at(database, BackupKind::Full, Utc::now(), 10 * GIB, false);
            manifest.archive_size_bytes = 7;
            manifest.original_size_bytes = 7;
            std::fs::write(tier.join(&manifest.archive_file_name), b"content").unwrap();
            std::fs::write(
                tier.join(manifest.manifest_file_name()),
                manifest.to_pretty_json().unwrap(),
            )
            .unwrap();
        };
        write("_files", "root/_files/FULL");
        write("photos", "root/_files/photos/FULL");
        write("full", "root/_files/FULL/FULL");

        let store = CatalogStore::open_in_memory().unwrap();
        let imported = store
            .reconstruct_from_storage("nas", &backend, "root")
            .await
            .unwrap();
        assert_eq!(imported, 1);
        assert_eq!(
            store.database_summaries().unwrap()[0].database_name,
            "_files"
        );
    }

    #[tokio::test]
    async fn flat_layout_reconstruct_pg_casing_and_engine_size_lookup_work() {
        let dir = tempdir().unwrap();
        let backend = LocalStorageBackend::new(dir.path()).unwrap();
        let now = Utc::now();

        // Flat layout: <root>/FULL/<archive> + .manifest.json (#36).
        let flat_dir = dir.path().join("flat");
        let full_tier = flat_dir.join("FULL");
        std::fs::create_dir_all(&full_tier).unwrap();
        let mut pg_upper = mk_manifest_at("AppDB", BackupKind::Full, now, 10 * GIB, false);
        pg_upper.engine = DatabaseEngine::PostgreSql;
        pg_upper.original_size_bytes = 20 * GIB;
        let flat_arch = full_tier.join(&pg_upper.archive_file_name);
        let flat_bytes = b"pg-dump-content";
        std::fs::write(&flat_arch, flat_bytes).unwrap();
        pg_upper.archive_size_bytes = flat_bytes.len() as u64;
        pg_upper.original_size_bytes = flat_bytes.len() as u64;
        std::fs::write(
            full_tier.join(pg_upper.manifest_file_name()),
            pg_upper.to_pretty_json().unwrap(),
        )
        .unwrap();

        // Also test a nested database literally named `FULL` under `<root>/FULL/FULL/` (#36).
        let named_full_dir = full_tier.join("FULL");
        std::fs::create_dir_all(&named_full_dir).unwrap();
        let mut db_named_full = mk_manifest_at("FULL", BackupKind::Full, now, 8 * GIB, false);
        let named_full_bytes = b"mssql-full-db-content";
        db_named_full.archive_size_bytes = named_full_bytes.len() as u64;
        db_named_full.original_size_bytes = named_full_bytes.len() as u64;
        std::fs::write(
            named_full_dir.join(&db_named_full.archive_file_name),
            named_full_bytes,
        )
        .unwrap();
        std::fs::write(
            named_full_dir.join(db_named_full.manifest_file_name()),
            db_named_full.to_pretty_json().unwrap(),
        )
        .unwrap();

        // Renamed manifest and size-mismatched manifest MUST be skipped during reconstruction (#59).
        let mut renamed_m = mk_manifest_at("renamed_bad", BackupKind::Full, now, 12, false);
        let renamed_bytes = b"twelve-bytes";
        renamed_m.archive_size_bytes = renamed_bytes.len() as u64;
        renamed_m.original_size_bytes = renamed_bytes.len() as u64;
        std::fs::write(full_tier.join(&renamed_m.archive_file_name), renamed_bytes).unwrap();
        std::fs::write(
            full_tier.join("copy_spoof.manifest.json"),
            renamed_m.to_pretty_json().unwrap(),
        )
        .unwrap();
        let mut bad_size_m = mk_manifest_at("size_bad", BackupKind::Full, now, 999, false);
        bad_size_m.original_size_bytes = 999;
        std::fs::write(full_tier.join(&bad_size_m.archive_file_name), b"short").unwrap();
        std::fs::write(
            full_tier.join(bad_size_m.manifest_file_name()),
            bad_size_m.to_pretty_json().unwrap(),
        )
        .unwrap();

        let store = CatalogStore::open_in_memory().unwrap();
        let imported = store
            .reconstruct_from_storage("local-flat", &backend, "flat")
            .await
            .unwrap();
        assert_eq!(imported, 2);

        // PostgreSQL preserves case in `database_summaries` and `plan_retention` (#36).
        let mut pg_lower = mk_manifest_at("appdb", BackupKind::Full, now, 12 * GIB, false);
        pg_lower.engine = DatabaseEngine::PostgreSql;
        pg_lower.original_size_bytes = 24 * GIB;
        store
            .record_backup("local-flat", "flat/FULL/lower.dump", &pg_lower)
            .unwrap();
        let summaries = store.database_summaries().unwrap();
        assert_eq!(summaries.len(), 3);
        assert!(summaries.iter().any(|s| s.database_name == "FULL"));
        let ret = plan_retention(
            &[pg_upper.clone(), pg_lower.clone()],
            &RetentionPolicy::default(),
            now,
        );
        assert!(!ret.aborted_no_fresh_full);
        assert_eq!(ret.deletable.len(), 0);
        assert_eq!(
            store
                .latest_full_original_size_for_engine(
                    "appdb",
                    None,
                    Some(DatabaseEngine::PostgreSql)
                )
                .unwrap(),
            Some(24 * GIB)
        );
        assert_eq!(
            store
                .latest_full_original_size_for_engine("AppDB", None, Some(DatabaseEngine::MsSql))
                .unwrap(),
            None
        );

        // Exact `source_id` match on `LOWER(database_name)` beats an earlier untagged legacy row (#36).
        let mut legacy_exact = mk_manifest_at("Sales", BackupKind::Full, now, GIB, false);
        legacy_exact.source_id = None;
        legacy_exact.original_size_bytes = 2 * GIB;
        let mut tagged_lower = mk_manifest_at("sales", BackupKind::Full, now, 5 * GIB, false);
        tagged_lower.source_id = Some("mssql:srv1:1433:-:sales".to_string());
        tagged_lower.original_size_bytes = 10 * GIB;
        store
            .record_backup("t", "Sales/FULL/legacy.7z", &legacy_exact)
            .unwrap();
        store
            .record_backup("t", "sales/FULL/tagged.7z", &tagged_lower)
            .unwrap();
        assert_eq!(
            store
                .latest_full_original_size_for_engine(
                    "Sales",
                    Some("mssql:srv1:1433:-:sales"),
                    Some(DatabaseEngine::MsSql),
                )
                .unwrap(),
            Some(10 * GIB)
        );

        // Two i64::MAX rows must NOT overflow SQLite aggregates (`TOTAL()` replaces `SUM()`, #59).
        let ov_store = CatalogStore::open_in_memory().unwrap();
        let mut huge1 = mk_manifest_at("huge1", BackupKind::Full, now, i64::MAX as u64, false);
        huge1.original_size_bytes = i64::MAX as u64;
        let mut huge2 = mk_manifest_at("huge2", BackupKind::Full, now, i64::MAX as u64, false);
        huge2.original_size_bytes = i64::MAX as u64;
        ov_store
            .record_backup("t", "huge1/FULL/a.7z", &huge1)
            .unwrap();
        ov_store
            .record_backup("t", "huge2/FULL/b.7z", &huge2)
            .unwrap();
        let (cnt, bytes) = ov_store.active_storage_totals().unwrap();
        assert_eq!(cnt, 2);
        assert!(bytes > i64::MAX as u64);
        let (scnt, _, sbytes) = ov_store.active_catalog_stamp().unwrap();
        assert_eq!(scnt, 2);
        assert!(sbytes > i64::MAX as u64);
    }

    #[test]
    fn latest_published_mssql_anchor_guid_scopes_by_kind_copy_only_and_source() {
        let tmp = tempdir().unwrap();
        let store = CatalogStore::open(&tmp.path().join("anchor.db")).unwrap();
        let now = Utc::now();

        let mk = |name: &str,
                  kind: BackupKind,
                  mins_ago: i64,
                  copy_only: bool,
                  src: &str,
                  guid: &str| {
            let mut m = mk_manifest_at(
                name,
                kind,
                now - Duration::minutes(mins_ago),
                100,
                copy_only,
            );
            m.source_id = Some(src.to_string());
            m.mssql_lsn = Some(db2worm_core::MsSqlLsnMetadata {
                first_lsn: "10".to_string(),
                last_lsn: "20".to_string(),
                checkpoint_lsn: "10".to_string(),
                database_backup_lsn: "10".to_string(),
                backup_set_guid: guid.to_string(),
                differential_base_guid: None,
                recovery_fork_id: "fork-1".to_string(),
                is_damaged: false,
                backup_start_utc: Some(m.created_at_utc),
                backup_finish_utc: Some(m.created_at_utc),
                server_utc_offset_minutes: Some(0),
                logical_files: Vec::new(),
                has_backup_checksums: Some(true),
            });
            m
        };

        let full_srv1 = mk("App", BackupKind::Full, 60, false, "srv1", "guid-full-1");
        let log_srv1 = mk("App", BackupKind::Log, 20, false, "srv1", "guid-log-1");
        let copy_srv1 = mk("App", BackupKind::Full, 5, true, "srv1", "guid-copy-1");
        let full_srv2 = mk("App", BackupKind::Full, 1, false, "srv2", "guid-full-2");

        for (i, m) in [full_srv1, log_srv1, copy_srv1, full_srv2]
            .iter()
            .enumerate()
        {
            store.record_backup("t", &format!("App/{i}.7z"), m).unwrap();
        }

        let base = |db: &str, source: &str, target: &str| {
            store.latest_full_rel_path(db, source, target).unwrap()
        };
        assert_eq!(base("app", "SRV1", "T").as_deref(), Some("App/0.7z"));
        assert_eq!(base("App", "srv2", "t").as_deref(), Some("App/3.7z"));
        assert_eq!(base("App", "srv3", "t"), None);
        assert_eq!(base("App", "srv1", "other-target"), None);

        assert_eq!(
            store
                .latest_published_mssql_anchor_guid("app", Some("SRV1"), BackupKind::Diff)
                .unwrap()
                .as_deref(),
            Some("guid-full-1")
        );
        assert_eq!(
            store
                .latest_published_mssql_anchor_guid("App", Some("srv1"), BackupKind::Log)
                .unwrap()
                .as_deref(),
            Some("guid-log-1")
        );
        assert_eq!(
            store
                .latest_published_mssql_anchor_guid("App", Some("srv1"), BackupKind::Full)
                .unwrap(),
            None
        );
        assert_eq!(
            store
                .latest_published_mssql_anchor_guid("App", Some("unknown"), BackupKind::Diff)
                .unwrap(),
            None
        );
    }

    #[test]
    fn catalog_queries_merge_mssql_case_variants_and_isolate_postgres_case() {
        let dir = tempdir().unwrap();
        let store = CatalogStore::open(&dir.path().join("case.db")).unwrap();
        let now = Utc::now();
        let mk =
            |db: &str, engine: DatabaseEngine, kind: BackupKind, mins_ago: i64| BackupManifest {
                schema_version: MANIFEST_SCHEMA_VERSION,
                backup_id: BackupId::new(),
                engine,
                database_name: db.to_string(),
                backup_kind: kind,
                is_copy_only: false,
                created_at_utc: now - Duration::minutes(mins_ago),
                created_at_epoch: (now - Duration::minutes(mins_ago)).timestamp(),
                archive_file_name: format!("{db}_{mins_ago}.7z"),
                archive_size_bytes: 128,
                archive_sha256: "b".repeat(64),
                original_file_name: format!("{db}.bak"),
                original_size_bytes: 256,
                encrypted: false,
                header_encrypted: false,
                compression_level: 0,
                server_free_bytes: 100 * GIB,
                worm_level_at_upload: WormProtectionLevel::Configured,
                mssql_lsn: (engine == DatabaseEngine::MsSql).then(|| {
                    db2worm_core::MsSqlLsnMetadata {
                        backup_set_guid: format!("g-{db}-{mins_ago}"),
                        recovery_fork_id: format!("fork-{db}"),
                        first_lsn: "100".to_string(),
                        last_lsn: "200".to_string(),
                        checkpoint_lsn: "150".to_string(),
                        database_backup_lsn: "0".to_string(),
                        ..Default::default()
                    }
                }),
                tool_version: "1.0.0-rc.9".to_string(),
                source_id: None,
                pg_globals_status: None,
                archive_codec: None,
                original_sha256: None,
                recovery_sidecar: None,
                lzlab_variant: None,
                worm_lock_until_utc: None,
                pg_pitr: None,
            };

        let ms_upper = mk("Sales", DatabaseEngine::MsSql, BackupKind::Full, 60);
        let ms_lower = mk("sales", DatabaseEngine::MsSql, BackupKind::Log, 30);
        let ms_pending = mk("SaLeS", DatabaseEngine::MsSql, BackupKind::Diff, 15);
        let pg_upper = mk("Shop", DatabaseEngine::PostgreSql, BackupKind::Full, 40);
        let pg_lower = mk("shop", DatabaseEngine::PostgreSql, BackupKind::Full, 20);
        let pg_same_name = mk("sales", DatabaseEngine::PostgreSql, BackupKind::Full, 10);

        store
            .record_backup("Synology-1", "a.7z", &ms_upper)
            .unwrap();
        store
            .record_backup("synology-1", "b.7z", &ms_lower)
            .unwrap();
        store
            .record_backup("SYNOLOGY-1", "c.7z", &ms_pending)
            .unwrap();
        store
            .mark_backup_lifecycle(ms_pending.backup_id, "synology-1", "pending_delete")
            .unwrap();
        assert_eq!(
            store
                .update_worm_level(
                    ms_upper.backup_id,
                    "sYnOlOgY-1",
                    WormProtectionLevel::Verified
                )
                .unwrap(),
            1
        );
        store
            .record_backup("synology-1", "d.7z", &pg_upper)
            .unwrap();
        store
            .record_backup("synology-1", "e.7z", &pg_lower)
            .unwrap();
        store
            .record_backup("synology-1", "f.7z", &pg_same_name)
            .unwrap();

        // MS SQL mixed-case active & pending rows merge across case-insensitive target_id,
        // without pulling in PostgreSQL `sales` when queried as `Sales`.
        let ret_ms = store
            .list_backups_for_retention("Sales", "synology-1")
            .unwrap();
        assert_eq!(ret_ms.len(), 2);
        assert!(
            ret_ms
                .iter()
                .all(|r| r.manifest.engine == DatabaseEngine::MsSql)
        );

        let pend_ms = store.list_pending_deletes("sales", "Synology-1").unwrap();
        assert_eq!(pend_ms.len(), 1);
        assert_eq!(pend_ms[0].manifest.backup_id, ms_pending.backup_id);

        assert_eq!(
            store.list_all_active_for_database("SALES").unwrap().len(),
            2
        );
        assert_eq!(store.list_backups(Some("Shop"), 10).unwrap().len(), 1);
        assert_eq!(store.list_backups(Some("shop"), 10).unwrap().len(), 1);
        assert_eq!(
            store
                .list_backups_for_retention("Shop", "synology-1")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_backups_for_retention("shop", "synology-1")
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn audit_event_query_supports_outcome_filter_all_sort_modes_and_batch_insert() {
        let store = CatalogStore::open_in_memory().unwrap();
        assert_eq!(store.record_audit_events_batch(&[]).unwrap(), 0);

        let now = Utc::now();
        let ev_warn = AuditEvent {
            timestamp_utc: now - Duration::minutes(3),
            operation_id: OperationId::new(),
            action: "zeta.probe".to_string(),
            outcome: db2worm_core::AuditOutcome::Warning,
            error_code: None,
            detail: "WORM auto-lock still pending".to_string(),
        };
        let ev_ok = AuditEvent {
            timestamp_utc: now - Duration::minutes(2),
            operation_id: OperationId::new(),
            action: "alpha.backup".to_string(),
            outcome: db2worm_core::AuditOutcome::Success,
            error_code: None,
            detail: "Uploaded ERP backup".to_string(),
        };
        let ev_fail = AuditEvent {
            timestamp_utc: now - Duration::minutes(1),
            operation_id: OperationId::new(),
            action: "middle.restore".to_string(),
            outcome: db2worm_core::AuditOutcome::Failure,
            error_code: Some("E_DISK".to_string()),
            detail: "Staging space low".to_string(),
        };
        assert_eq!(
            store
                .record_audit_events_batch(&[ev_warn.clone(), ev_ok.clone(), ev_fail.clone()])
                .unwrap(),
            3
        );

        // Parser & canonical string helpers (including unrecognized fallback)
        assert_eq!(AuditSortField::parse_or_default(None), AuditSortField::Time);
        assert_eq!(
            AuditSortField::parse_or_default(Some(" ACTION ")),
            AuditSortField::Action
        );
        assert_eq!(
            AuditSortField::parse_or_default(Some("outcome")),
            AuditSortField::Outcome
        );
        assert_eq!(
            AuditSortField::parse_or_default(Some("operation_id")),
            AuditSortField::OperationId
        );
        assert_eq!(
            AuditSortField::parse_or_default(Some("invalid; DROP TABLE")),
            AuditSortField::Time
        );
        assert_eq!(AuditSortField::Time.as_str(), "time");
        assert_eq!(AuditSortField::Action.as_str(), "action");
        assert_eq!(AuditSortField::Outcome.as_str(), "outcome");
        assert_eq!(AuditSortField::OperationId.as_str(), "operation_id");

        assert_eq!(SortDirection::parse_or_default(None), SortDirection::Desc);
        assert_eq!(
            SortDirection::parse_or_default(Some("ASC")),
            SortDirection::Asc
        );
        assert_eq!(
            SortDirection::parse_or_default(Some("bogus")),
            SortDirection::Desc
        );
        assert_eq!(SortDirection::Desc.as_str(), "desc");
        assert_eq!(SortDirection::Asc.as_str(), "asc");

        assert_eq!(
            parse_audit_outcome_filter(Some("success")),
            Some(db2worm_core::AuditOutcome::Success)
        );
        assert_eq!(
            parse_audit_outcome_filter(Some("WARNING")),
            Some(db2worm_core::AuditOutcome::Warning)
        );
        assert_eq!(
            parse_audit_outcome_filter(Some("failure")),
            Some(db2worm_core::AuditOutcome::Failure)
        );
        assert_eq!(parse_audit_outcome_filter(Some("all")), None);
        assert_eq!(parse_audit_outcome_filter(None), None);
        assert_eq!(
            audit_outcome_as_str(db2worm_core::AuditOutcome::Success),
            "success"
        );
        assert_eq!(
            audit_outcome_as_str(db2worm_core::AuditOutcome::Warning),
            "warning"
        );
        assert_eq!(
            audit_outcome_as_str(db2worm_core::AuditOutcome::Failure),
            "failure"
        );

        // Outcome filter + combined search
        let only_fail = store
            .query_audit_events(&AuditEventQuery {
                search_query: Some("E_DISK"),
                outcome: Some(db2worm_core::AuditOutcome::Failure),
                sort_by: AuditSortField::Time,
                sort_dir: SortDirection::Desc,
                limit: 10,
            })
            .unwrap();
        assert_eq!(only_fail.len(), 1);
        assert_eq!(only_fail[0].action, "middle.restore");

        let mismatched = store
            .query_audit_events(&AuditEventQuery {
                search_query: Some("E_DISK"),
                outcome: Some(db2worm_core::AuditOutcome::Success),
                sort_by: AuditSortField::Time,
                sort_dir: SortDirection::Desc,
                limit: 10,
            })
            .unwrap();
        assert!(mismatched.is_empty());

        // Exercise every (AuditSortField, SortDirection) combination
        let time_asc = store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::Time,
                sort_dir: SortDirection::Asc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(time_asc[0].action, "zeta.probe");
        assert_eq!(time_asc[2].action, "middle.restore");

        let action_asc = store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::Action,
                sort_dir: SortDirection::Asc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            action_asc
                .iter()
                .map(|e| e.action.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha.backup", "middle.restore", "zeta.probe"]
        );

        let action_desc = store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::Action,
                sort_dir: SortDirection::Desc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            action_desc
                .iter()
                .map(|e| e.action.as_str())
                .collect::<Vec<_>>(),
            vec!["zeta.probe", "middle.restore", "alpha.backup"]
        );

        let outcome_asc = store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::Outcome,
                sort_dir: SortDirection::Asc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(outcome_asc[0].outcome, db2worm_core::AuditOutcome::Failure);
        assert_eq!(outcome_asc[2].outcome, db2worm_core::AuditOutcome::Warning);

        let outcome_desc = store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::Outcome,
                sort_dir: SortDirection::Desc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(outcome_desc[0].outcome, db2worm_core::AuditOutcome::Warning);
        assert_eq!(outcome_desc[2].outcome, db2worm_core::AuditOutcome::Failure);

        let op_asc = store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::OperationId,
                sort_dir: SortDirection::Asc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        let op_desc = store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::OperationId,
                sort_dir: SortDirection::Desc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(op_asc.len(), 3);
        assert_eq!(op_desc.len(), 3);
        assert!(op_asc[0].operation_id <= op_asc[2].operation_id);
        assert!(op_desc[0].operation_id >= op_desc[2].operation_id);

        // Out-of-order batch inserts (including subsecond timestamps & identical timestamps)
        // must sort chronologically by `timestamp_utc` rather than insertion `id`.
        let ooo_store = CatalogStore::open_in_memory().unwrap();
        let t_base = chrono::DateTime::parse_from_rfc3339("2026-12-19T12:00:00+00:00")
            .unwrap()
            .with_timezone(&Utc);
        let t_subsec = t_base + Duration::milliseconds(250);
        let t_newer = t_base + Duration::minutes(5);
        let t_oldest = t_base - Duration::minutes(10);
        ooo_store
            .record_audit_events_batch(&[
                AuditEvent {
                    timestamp_utc: t_newer,
                    operation_id: OperationId::new(),
                    action: "ev.newest".to_string(),
                    outcome: db2worm_core::AuditOutcome::Success,
                    error_code: None,
                    detail: "inserted first but newest timestamp".to_string(),
                },
                AuditEvent {
                    timestamp_utc: t_oldest,
                    operation_id: OperationId::new(),
                    action: "ev.oldest".to_string(),
                    outcome: db2worm_core::AuditOutcome::Success,
                    error_code: None,
                    detail: "inserted second but oldest timestamp".to_string(),
                },
                AuditEvent {
                    timestamp_utc: t_subsec,
                    operation_id: OperationId::new(),
                    action: "ev.subsec".to_string(),
                    outcome: db2worm_core::AuditOutcome::Success,
                    error_code: None,
                    detail: "250ms after base".to_string(),
                },
                AuditEvent {
                    timestamp_utc: t_base,
                    operation_id: OperationId::new(),
                    action: "ev.base_first".to_string(),
                    outcome: db2worm_core::AuditOutcome::Success,
                    error_code: None,
                    detail: "exact base timestamp (first)".to_string(),
                },
                AuditEvent {
                    timestamp_utc: t_base,
                    operation_id: OperationId::new(),
                    action: "ev.base_second".to_string(),
                    outcome: db2worm_core::AuditOutcome::Success,
                    error_code: None,
                    detail: "exact base timestamp (second)".to_string(),
                },
            ])
            .unwrap();

        let chrono_asc = ooo_store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::Time,
                sort_dir: SortDirection::Asc,
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            chrono_asc
                .iter()
                .map(|e| e.action.as_str())
                .collect::<Vec<_>>(),
            vec![
                "ev.oldest",
                "ev.base_first",
                "ev.base_second",
                "ev.subsec",
                "ev.newest"
            ]
        );

        let chrono_desc_top2 = ooo_store
            .query_audit_events(&AuditEventQuery {
                sort_by: AuditSortField::Time,
                sort_dir: SortDirection::Desc,
                limit: 2,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(
            chrono_desc_top2
                .iter()
                .map(|e| e.action.as_str())
                .collect::<Vec<_>>(),
            vec!["ev.newest", "ev.subsec"]
        );
    }

    #[test]
    fn sqlite_catalog_handles_10000_backups_and_5000_audit_events_within_budget() {
        let dir = tempdir().unwrap();
        let store = CatalogStore::open(&dir.path().join("catalog-perf.db")).unwrap();

        const BACKUP_COUNT: usize = 10_000;
        const AUDIT_COUNT: usize = 5_000;
        let base_time = Utc::now() - Duration::days(30);
        let dbs = [
            ("ERP_Prod", DatabaseEngine::MsSql),
            ("CRM_Prod", DatabaseEngine::MsSql),
            ("Warehouse", DatabaseEngine::MsSql),
            ("analytics_pg", DatabaseEngine::PostgreSql),
            ("billing_pg", DatabaseEngine::PostgreSql),
        ];

        let mut manifests = Vec::with_capacity(BACKUP_COUNT);
        let mut rel_paths = Vec::with_capacity(BACKUP_COUNT);
        for i in 0..BACKUP_COUNT {
            let (db_name, engine) = dbs[i % dbs.len()];
            let kind = if engine == DatabaseEngine::PostgreSql || i % 100 == 0 {
                BackupKind::Full
            } else if i % 20 == 0 {
                BackupKind::Diff
            } else {
                BackupKind::Log
            };
            let ts = base_time + Duration::minutes(i as i64);
            let mut m = mk_manifest_at(db_name, kind, ts, 1_048_576, false);
            m.engine = engine;
            if engine == DatabaseEngine::PostgreSql {
                m.original_file_name = format!("{db_name}.dump");
                m.mssql_lsn = None;
            }
            let rel = format!(
                "DB2WORM/{db_name}/{}/{}",
                kind.as_str(),
                m.archive_file_name
            );
            rel_paths.push(rel);
            manifests.push(m);
        }
        let batch_refs: Vec<(&str, &str, &BackupManifest)> = manifests
            .iter()
            .zip(rel_paths.iter())
            .map(|(m, rel)| ("synology-1", rel.as_str(), m))
            .collect();
        assert_eq!(
            store.record_backups_batch(&batch_refs).unwrap(),
            BACKUP_COUNT
        );

        let mut events = Vec::with_capacity(AUDIT_COUNT);
        for i in 0..AUDIT_COUNT {
            let outcome = match i % 25 {
                0 => db2worm_core::AuditOutcome::Failure,
                1 => db2worm_core::AuditOutcome::Warning,
                _ => db2worm_core::AuditOutcome::Success,
            };
            events.push(AuditEvent {
                timestamp_utc: base_time + Duration::seconds(i as i64 * 10),
                operation_id: OperationId::new(),
                action: match i % 3 {
                    0 => "backup.full".to_string(),
                    1 => "backup.log".to_string(),
                    _ => "worm.probe".to_string(),
                },
                outcome,
                error_code: (outcome == db2worm_core::AuditOutcome::Failure)
                    .then(|| "E_TRANSIENT".to_string()),
                detail: format!("Synthetic event #{i} for perf verification"),
            });
        }
        assert_eq!(
            store.record_audit_events_batch(&events).unwrap(),
            AUDIT_COUNT
        );

        // Measure critical catalog & history queries against realistic multi-month volume
        let t_summaries = std::time::Instant::now();
        let summaries = store.database_summaries().unwrap();
        let summaries_elapsed = t_summaries.elapsed();
        assert_eq!(summaries.len(), dbs.len());
        assert_eq!(
            summaries.iter().map(|s| s.backup_count).sum::<usize>(),
            BACKUP_COUNT
        );
        assert!(
            summaries_elapsed < std::time::Duration::from_secs(5),
            "database_summaries() over {BACKUP_COUNT} rows took too long: {summaries_elapsed:?}"
        );

        let t_timelines = std::time::Instant::now();
        let timelines = store
            .list_recent_per_timeline(Some("synology-1"), None, 50)
            .unwrap();
        let timelines_elapsed = t_timelines.elapsed();
        assert!(timelines.len() >= dbs.len());
        assert!(
            timelines_elapsed < std::time::Duration::from_secs(3),
            "list_recent_per_timeline() over {BACKUP_COUNT} rows took too long: {timelines_elapsed:?}"
        );

        let t_retention = std::time::Instant::now();
        let erp_rows = store
            .list_backups_for_retention("ERP_Prod", "synology-1")
            .unwrap();
        let retention_elapsed = t_retention.elapsed();
        assert_eq!(erp_rows.len(), BACKUP_COUNT / dbs.len());
        assert!(
            retention_elapsed < std::time::Duration::from_secs(3),
            "list_backups_for_retention() over {BACKUP_COUNT} rows took too long: {retention_elapsed:?}"
        );

        let t_audit = std::time::Instant::now();
        let failed_events = store
            .query_audit_events(&AuditEventQuery {
                search_query: Some("E_TRANSIENT"),
                outcome: Some(db2worm_core::AuditOutcome::Failure),
                sort_by: AuditSortField::Action,
                sort_dir: SortDirection::Asc,
                limit: 200,
            })
            .unwrap();
        let audit_elapsed = t_audit.elapsed();
        assert_eq!(failed_events.len(), AUDIT_COUNT / 25);
        assert!(
            audit_elapsed < std::time::Duration::from_secs(2),
            "query_audit_events() over {AUDIT_COUNT} rows took too long: {audit_elapsed:?}"
        );
    }

    #[test]
    fn window_aggregates_and_time_filtered_lists_return_exact_totals_above_list_limit() {
        let store = CatalogStore::open_in_memory().unwrap();
        let now = Utc::now();
        let cutoff = now - Duration::days(7);

        // 1 old backup outside 7d window + 1 deleted backup inside window (both must be excluded)
        let old_m = mk_manifest_at(
            "erp",
            BackupKind::Full,
            now - Duration::days(10),
            9_999,
            false,
        );
        store
            .record_backup("nas-1", "DB2WORM/erp/FULL/old.7z", &old_m)
            .unwrap();
        let deleted_m = mk_manifest_at(
            "erp",
            BackupKind::Diff,
            now - Duration::hours(5),
            7_777,
            false,
        );
        store
            .record_backup("nas-1", "DB2WORM/erp/DIFF/del.7z", &deleted_m)
            .unwrap();
        store
            .mark_backup_lifecycle(deleted_m.backup_id, "nas-1", LIFECYCLE_DELETED)
            .unwrap();

        // 1 FULL (archive=1000, orig=2000), 2 DIFF (archive=500 each), 5 LOG (archive=100 each) inside window
        let mut in_window = Vec::new();
        in_window.push(mk_manifest_at(
            "erp",
            BackupKind::Full,
            now - Duration::hours(12),
            1_000,
            false,
        ));
        for idx in 0..2 {
            in_window.push(mk_manifest_at(
                "erp",
                BackupKind::Diff,
                now - Duration::hours(6 - idx),
                500,
                false,
            ));
        }
        for idx in 0..5 {
            in_window.push(mk_manifest_at(
                "erp",
                BackupKind::Log,
                now - Duration::minutes(60 - idx * 10),
                100,
                false,
            ));
        }
        let batch: Vec<(&str, &str, &BackupManifest)> = in_window
            .iter()
            .map(|m| ("nas-1", m.archive_file_name.as_str(), m))
            .collect();
        store.record_backups_batch(&batch).unwrap();

        let agg = store.summarize_backups_since(cutoff.timestamp()).unwrap();
        assert_eq!(agg.total_count, 8);
        assert_eq!(agg.full_count, 1);
        assert_eq!(agg.diff_count, 2);
        assert_eq!(agg.log_count, 5);
        assert_eq!(agg.total_archive_bytes, 2_500);
        assert_eq!(agg.total_original_bytes, 5_000);

        let listed = store.list_backups_since(cutoff.timestamp(), 3).unwrap();
        assert_eq!(listed.len(), 3);
        // Newest first (LOG backups)
        assert_eq!(listed[0].manifest.backup_kind, BackupKind::Log);
        assert!(listed[0].manifest.created_at_epoch >= listed[1].manifest.created_at_epoch);

        // Audit events: 2 old + 5 in window, query with limit 2
        let mut evs = Vec::new();
        for idx in 0..2 {
            let mut ev = AuditEvent::success(OperationId::new(), "old.ev", format!("old {idx}"));
            ev.timestamp_utc = now - Duration::days(12 + idx);
            evs.push(ev);
        }
        for idx in 0..5 {
            let mut ev = AuditEvent::success(OperationId::new(), "new.ev", format!("new {idx}"));
            ev.timestamp_utc = now - Duration::minutes(30 - idx * 5);
            evs.push(ev);
        }
        store.record_audit_events_batch(&evs).unwrap();

        assert_eq!(store.count_audit_events_since(cutoff).unwrap(), 5);
        let recent_evs = store.list_audit_events_since(cutoff, 2).unwrap();
        assert_eq!(recent_evs.len(), 2);
        assert_eq!(recent_evs[0].detail, "new 4");
        assert_eq!(recent_evs[1].detail, "new 3");
    }

    #[tokio::test]
    async fn schema_v5_sidecar_bytes_and_truncated_archive_retention() {
        let dir = tempdir().unwrap();
        let store = CatalogStore::open(&dir.path().join("cat_v5.db")).unwrap();
        let now = Utc::now();

        let mut m = mk_manifest_at("ShopDB", BackupKind::Full, now, 1000, false);
        m.schema_version = db2worm_core::MANIFEST_SCHEMA_VERSION_V2;
        m.recovery_sidecar = Some(db2worm_core::RecoverySidecarMetadata {
            file_name: format!("{}.lzf", m.archive_file_name),
            size_bytes: 250,
            sha256: "b".repeat(64),
            format: db2worm_core::RecoverySidecarFormat::Lzrf01,
            parity_k: 32,
            tool_version: "0.7.2".to_string(),
            tool_sha256: None,
            status: db2worm_core::RecoveryProtectionStatus::Verified,
        });
        store
            .record_backup("nas-1", "ShopDB/FULL/shop.7z", &m)
            .unwrap();

        let (cnt, used) = store.active_storage_totals().unwrap();
        assert_eq!(cnt, 1);
        assert_eq!(used, 1250);
        let (_, _, stamp_bytes) = store.active_catalog_stamp().unwrap();
        assert_eq!(stamp_bytes, 1250);
        let samples = store
            .list_forecast_samples_since((now - Duration::days(1)).timestamp(), None)
            .unwrap();
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].1, 1250);
        let agg = store
            .summarize_backups_since((now - Duration::days(1)).timestamp())
            .unwrap();
        assert_eq!(agg.total_archive_bytes, 1250);
        let summaries = store.database_summaries().unwrap();
        assert_eq!(summaries[0].total_archive_bytes, 1250);
        let fc = compute_storage_forecast(&[m.clone()], 1250, 10_000, 30, now);
        assert!(fc.avg_daily_bytes >= 1250);

        // Reconstruction retains a non-empty truncated archive when its paired LZLab sidecar is intact.
        let worm = dir.path().join("worm");
        let tier = worm.join("DB2WORM").join("ShopDB").join("FULL");
        std::fs::create_dir_all(&tier).unwrap();
        let truncated_bytes = b"truncated-but-non-empty";
        let sidecar_bytes = vec![0x5Au8; 250];
        std::fs::write(tier.join(&m.archive_file_name), truncated_bytes).unwrap();
        std::fs::write(
            tier.join(format!("{}.lzf", m.archive_file_name)),
            &sidecar_bytes,
        )
        .unwrap();
        std::fs::write(
            tier.join(m.manifest_file_name()),
            serde_json::to_string_pretty(&m).unwrap(),
        )
        .unwrap();

        let backend = db2worm_storage::LocalStorageBackend::new(&worm).unwrap();
        let rebuilt = CatalogStore::open_in_memory().unwrap();
        let count = rebuilt
            .reconstruct_from_storage("nas-1", &backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(count, 1);

        // Without the paired sidecar, a truncated archive MUST still be skipped.
        std::fs::remove_file(tier.join(format!("{}.lzf", m.archive_file_name))).unwrap();
        let rebuilt_no_sc = CatalogStore::open_in_memory().unwrap();
        let count_no_sc = rebuilt_no_sc
            .reconstruct_from_storage("nas-1", &backend, "DB2WORM")
            .await
            .unwrap();
        assert_eq!(count_no_sc, 0);

        // Live v4 -> v5 migration backfills `sidecar_size_bytes` from existing `manifest_json` rows.
        let v4_path = dir.path().join("v4_upgrade.db");
        {
            let conn = rusqlite::Connection::open(&v4_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at_utc TEXT NOT NULL);
                 INSERT INTO schema_migrations (version, applied_at_utc) VALUES (4, '2026-12-01T00:00:00Z');
                 CREATE TABLE backups (
                     backup_id TEXT NOT NULL,
                     target_id TEXT NOT NULL,
                     database_name TEXT NOT NULL,
                     engine TEXT NOT NULL,
                     backup_kind TEXT NOT NULL,
                     is_copy_only INTEGER NOT NULL,
                     created_at_epoch INTEGER NOT NULL,
                     archive_size_bytes INTEGER NOT NULL,
                     archive_sha256 TEXT NOT NULL,
                     rel_path TEXT NOT NULL,
                     verified_worm_level TEXT NOT NULL,
                     manifest_json TEXT NOT NULL,
                     lifecycle_state TEXT NOT NULL DEFAULT 'active',
                     PRIMARY KEY (backup_id, target_id)
                 );
                 CREATE INDEX idx_backups_lifecycle_time_size
                     ON backups (lifecycle_state, created_at_epoch DESC, archive_size_bytes);
                 CREATE TABLE restore_tests (
                     operation_id TEXT PRIMARY KEY,
                     database_name TEXT NOT NULL,
                     tested_at_utc TEXT NOT NULL,
                     target_point_in_time_utc TEXT NOT NULL,
                     duration_secs INTEGER NOT NULL,
                     files_restored INTEGER NOT NULL,
                     checkdb_passed INTEGER NOT NULL,
                     passed INTEGER NOT NULL,
                     summary TEXT NOT NULL
                 );
                 INSERT INTO restore_tests VALUES
                     ('op-1', 'ShopDB', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 5, 1, 1, 1, 'ok');",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO backups (
                     backup_id, target_id, database_name, engine, backup_kind, is_copy_only,
                     created_at_epoch, archive_size_bytes, archive_sha256, rel_path,
                     verified_worm_level, manifest_json, lifecycle_state
                 ) VALUES (?1, 'nas-1', 'ShopDB', 'ms_sql', 'full', 0, ?2, 1000, ?3, 'ShopDB/FULL/shop.7z', 'verified', ?4, 'active')",
                rusqlite::params![
                    m.backup_id.to_string(),
                    m.created_at_epoch,
                    m.archive_sha256,
                    m.to_pretty_json().unwrap(),
                ],
            )
            .unwrap();
        }
        let upgraded = CatalogStore::open(&v4_path).unwrap();
        assert_eq!(upgraded.schema_version().unwrap(), 8);
        assert_eq!(upgraded.active_storage_totals().unwrap(), (1, 1250));
        let old_tests = upgraded.latest_passed_restore_tests().unwrap();
        assert_eq!(old_tests.len(), 1);
        assert_eq!(old_tests[0].source_id, None);
    }

    #[test]
    fn retention_protects_postgres_physical_base_wal_ranges_bridge_wals_and_history_files() {
        let now = Utc::now();
        let policy = RetentionPolicy {
            retention_days: 35,
            worm_lock_days: 0,
            require_fresh_full_hours: 48,
        };

        let mk_pg = |kind: BackupKind,
                     age_hours: i64,
                     pitr: db2worm_core::PgPitrMetadata|
         -> BackupManifest {
            let mut m = mk_manifest_at(
                "pg_cluster",
                kind,
                now - Duration::hours(age_hours),
                1024,
                false,
            );
            m.engine = DatabaseEngine::PostgreSql;
            m.pg_pitr = Some(pitr);
            m
        };

        // Scenario 1: Retention cutoff falls between expired pre-completion WAL `02` and retained
        // physical basebackup FULL (`start_wal = 02, stop_wal = 03`), plus expired out-of-range WAL `01`,
        // wrong-timeline WAL `02` (tl=2), expired `.backup` (deletable), and expired `.history` (protected).
        let wal01_old = mk_pg(
            BackupKind::Log,
            37 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000001".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let wal02_pre_base = mk_pg(
            BackupKind::Log,
            36 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000002".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let wal02_tl2 = mk_pg(
            BackupKind::Log,
            36 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 2,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000020000000000000002".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let hist_expired = mk_pg(
            BackupKind::Log,
            37 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 2,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: None,
                auxiliary_file_name: Some("00000002.history".to_string()),
                wal_segsize_bytes: None,
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let bkp_expired = mk_pg(
            BackupKind::Log,
            37 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: None,
                auxiliary_file_name: Some("000000010000000000000001.00000028.backup".to_string()),
                wal_segsize_bytes: None,
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let retained_base = mk_pg(
            BackupKind::Full,
            34 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000002".to_string()),
                stop_wal: Some("000000010000000000000003".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let fresh_base = mk_pg(
            BackupKind::Full,
            2,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000010".to_string()),
                stop_wal: Some("000000010000000000000010".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );

        let plan1 = plan_retention(
            &[
                wal01_old.clone(),
                wal02_pre_base.clone(),
                wal02_tl2.clone(),
                hist_expired.clone(),
                bkp_expired.clone(),
                retained_base.clone(),
                fresh_base.clone(),
            ],
            &policy,
            now,
        );
        let del1: std::collections::HashSet<_> =
            plan1.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!del1.contains(&wal02_pre_base.backup_id));
        assert!(!del1.contains(&hist_expired.backup_id));
        assert!(del1.contains(&wal01_old.backup_id));
        assert!(del1.contains(&wal02_tl2.backup_id));
        assert!(del1.contains(&bkp_expired.backup_id));
        assert_eq!(plan1.protected_by_chain, 2);

        // Scenario 2: Retained WAL `05` anchors onto expired physical FULL `03..04` and protects
        // expired bridge WALs `03` and `04`, while older expired physical FULL `01..01` + WAL `01` delete!
        let old_base_01 = mk_pg(
            BackupKind::Full,
            45 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000001".to_string()),
                stop_wal: Some("000000010000000000000001".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let expired_anchor_base = mk_pg(
            BackupKind::Full,
            40 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000003".to_string()),
                stop_wal: Some("000000010000000000000004".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let wal03_bridge = mk_pg(
            BackupKind::Log,
            40 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000003".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let wal04_bridge = mk_pg(
            BackupKind::Log,
            39 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000004".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let wal05_retained = mk_pg(
            BackupKind::Log,
            30 * 24,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000005".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        let plan2 = plan_retention(
            &[
                old_base_01.clone(),
                wal01_old.clone(),
                expired_anchor_base.clone(),
                wal03_bridge.clone(),
                wal04_bridge.clone(),
                wal05_retained.clone(),
                fresh_base,
            ],
            &policy,
            now,
        );
        let del2: std::collections::HashSet<_> =
            plan2.deletable.iter().map(|m| m.backup_id).collect();
        assert!(del2.contains(&old_base_01.backup_id));
        assert!(del2.contains(&wal01_old.backup_id));
        assert!(!del2.contains(&expired_anchor_base.backup_id));
        assert!(!del2.contains(&wal03_bridge.backup_id));
        assert!(!del2.contains(&wal04_bridge.backup_id));
        assert_eq!(plan2.protected_by_chain, 3);

        // Scenario 3: Copy-only physical PostgreSQL basebackup (Test mode / `copy_only = true`)
        // is STILL protected when a retained WAL segment depends on it, even if NO regular expired
        // backups exist!
        let mut expired_copy_only_base = expired_anchor_base.clone();
        expired_copy_only_base.backup_id = BackupId::new();
        expired_copy_only_base.is_copy_only = true;
        let mut fresh_copy_only_base = mk_pg(
            BackupKind::Full,
            2,
            db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000010".to_string()),
                stop_wal: Some("000000010000000000000010".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        );
        fresh_copy_only_base.is_copy_only = true;
        let plan3 = plan_retention(
            &[
                expired_copy_only_base.clone(),
                wal05_retained.clone(),
                fresh_copy_only_base.clone(),
            ],
            &policy,
            now,
        );
        assert!(
            !plan3
                .deletable
                .iter()
                .any(|m| m.backup_id == expired_copy_only_base.backup_id)
        );
        assert_eq!(plan3.protected_by_chain, 1);

        // Scenario 4: Newer physical base backup spans the 1-day retention cutoff (ran -25h..-23h,
        // `start_wal=03..stop_wal=05`). Targets during [-24h, -23h) cannot use `base_new` because
        // `finished_at_utc (-23h) > target`, so `base_old` (-30h, `01..02`) and its bridge WALs
        // (`01`, `02`, `03`) MUST remain protected until targets before `base_new` expire!
        let pol_1d = RetentionPolicy {
            retention_days: 1,
            worm_lock_days: 0,
            require_fresh_full_hours: 48,
        };
        let mk_pg_min = |kind: BackupKind,
                         age_mins: i64,
                         pitr: db2worm_core::PgPitrMetadata|
         -> BackupManifest {
            let mut m = mk_manifest_at(
                "pg_span",
                kind,
                now - Duration::minutes(age_mins),
                1024,
                false,
            );
            m.engine = DatabaseEngine::PostgreSql;
            m.pg_pitr = Some(pitr);
            m
        };
        let mk_full_meta = |tl: u32, start: &str, stop: &str| db2worm_core::PgPitrMetadata {
            timeline_id: tl,
            start_wal: Some(start.to_string()),
            stop_wal: Some(stop.to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: Some(4096),
            system_identifier: None,
            wal_commits_inspected: false,
        };
        let mk_wal_meta = |tl: u32, wal: &str, commit: Option<chrono::DateTime<Utc>>| {
            db2worm_core::PgPitrMetadata {
                timeline_id: tl,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some(wal.to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: commit,
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            }
        };

        let s4_ancient_base = mk_pg_min(
            BackupKind::Full,
            48 * 60,
            mk_full_meta(1, "000000010000000000000000", "000000010000000000000000"),
        );
        let s4_wal00 = mk_pg_min(
            BackupKind::Log,
            48 * 60,
            mk_wal_meta(1, "000000010000000000000000", None),
        );
        let s4_base_old = mk_pg_min(
            BackupKind::Full,
            30 * 60,
            mk_full_meta(1, "000000010000000000000001", "000000010000000000000002"),
        );
        let s4_wal01 = mk_pg_min(
            BackupKind::Log,
            30 * 60,
            mk_wal_meta(1, "000000010000000000000001", None),
        );
        let s4_wal02 = mk_pg_min(
            BackupKind::Log,
            29 * 60,
            mk_wal_meta(1, "000000010000000000000002", None),
        );
        let s4_wal03 = mk_pg_min(
            BackupKind::Log,
            24 * 60 + 30,
            mk_wal_meta(1, "000000010000000000000003", None),
        );
        let s4_wal04_during = mk_pg_min(
            BackupKind::Log,
            23 * 60 + 30,
            mk_wal_meta(1, "000000010000000000000004", None),
        );
        let s4_base_new = mk_pg_min(
            BackupKind::Full,
            23 * 60,
            mk_full_meta(1, "000000010000000000000003", "000000010000000000000005"),
        );
        let s4_wal05 = mk_pg_min(
            BackupKind::Log,
            22 * 60,
            mk_wal_meta(1, "000000010000000000000005", None),
        );

        // 4a: With retained `wal04` archived during `base_new` (-23.5h)
        let plan4a = plan_retention(
            &[
                s4_ancient_base.clone(),
                s4_wal00.clone(),
                s4_base_old.clone(),
                s4_wal01.clone(),
                s4_wal02.clone(),
                s4_wal03.clone(),
                s4_wal04_during,
                s4_base_new.clone(),
                s4_wal05.clone(),
            ],
            &pol_1d,
            now,
        );
        let del4a: std::collections::HashSet<_> =
            plan4a.deletable.iter().map(|m| m.backup_id).collect();
        assert!(del4a.contains(&s4_ancient_base.backup_id));
        assert!(del4a.contains(&s4_wal00.backup_id));
        assert!(!del4a.contains(&s4_base_old.backup_id));
        assert!(!del4a.contains(&s4_wal01.backup_id));
        assert!(!del4a.contains(&s4_wal02.backup_id));
        assert!(!del4a.contains(&s4_wal03.backup_id));
        assert_eq!(plan4a.protected_by_chain, 4);

        // 4b: Without `wal04` (quiet window between -24h and -23h): cutoff-gap guard STILL protects
        // `base_old` + `wal01..=wal03`!
        let plan4b = plan_retention(
            &[
                s4_ancient_base.clone(),
                s4_wal00.clone(),
                s4_base_old.clone(),
                s4_wal01.clone(),
                s4_wal02.clone(),
                s4_wal03.clone(),
                s4_base_new,
                s4_wal05.clone(),
            ],
            &pol_1d,
            now,
        );
        let del4b: std::collections::HashSet<_> =
            plan4b.deletable.iter().map(|m| m.backup_id).collect();
        assert!(del4b.contains(&s4_ancient_base.backup_id));
        assert!(del4b.contains(&s4_wal00.backup_id));
        assert!(!del4b.contains(&s4_base_old.backup_id));
        assert!(!del4b.contains(&s4_wal01.backup_id));
        assert!(!del4b.contains(&s4_wal02.backup_id));
        assert!(!del4b.contains(&s4_wal03.backup_id));
        assert_eq!(plan4b.protected_by_chain, 4);

        // 4c: Once `base_new` sits right at `retention_cutoff` (-24h) alongside a newer fresh base
        // (-2h) and `wal_exact` is at -24h, `base_old`, `wal01`, and `wal02` can safely expire
        // (while `wal03` stays as `base_at_cutoff.start_wal`).
        let s4_base_at_cutoff = mk_pg_min(
            BackupKind::Full,
            24 * 60,
            mk_full_meta(1, "000000010000000000000003", "000000010000000000000005"),
        );
        let s4_wal_at_cutoff = mk_pg_min(
            BackupKind::Log,
            24 * 60,
            mk_wal_meta(1, "000000010000000000000004", None),
        );
        let s4_fresh_base = mk_pg_min(
            BackupKind::Full,
            2 * 60,
            mk_full_meta(1, "000000010000000000000010", "000000010000000000000010"),
        );
        let plan4c = plan_retention(
            &[
                s4_base_old.clone(),
                s4_wal01.clone(),
                s4_wal02.clone(),
                s4_wal03.clone(),
                s4_base_at_cutoff.clone(),
                s4_wal_at_cutoff,
                s4_wal05.clone(),
                s4_fresh_base,
            ],
            &pol_1d,
            now,
        );
        let del4c: std::collections::HashSet<_> =
            plan4c.deletable.iter().map(|m| m.backup_id).collect();
        assert!(del4c.contains(&s4_base_old.backup_id));
        assert!(del4c.contains(&s4_wal01.backup_id));
        assert!(del4c.contains(&s4_wal02.backup_id));
        assert!(!del4c.contains(&s4_wal03.backup_id));
        assert_eq!(plan4c.protected_by_chain, 1);

        // 4d: Step-1 timestamp & `last_commit_utc` guard in isolation (`base_at_cutoff` sits AT
        // `retention_cutoff` so cutoff-gap guard does not trigger, while a retained WAL archived at
        // -23h carries `last_commit_utc = -24.5h < base_at_cutoff`): must anchor onto `base_old`!
        let s4_wal_late_archive = mk_pg_min(
            BackupKind::Log,
            23 * 60,
            mk_wal_meta(
                1,
                "000000010000000000000004",
                Some(now - Duration::minutes(24 * 60 + 30)),
            ),
        );
        let plan4d = plan_retention(
            &[
                s4_base_old.clone(),
                s4_wal01.clone(),
                s4_wal02.clone(),
                s4_wal03.clone(),
                s4_base_at_cutoff,
                s4_wal_late_archive,
            ],
            &pol_1d,
            now,
        );
        let del4d: std::collections::HashSet<_> =
            plan4d.deletable.iter().map(|m| m.backup_id).collect();
        assert!(!del4d.contains(&s4_base_old.backup_id));
        assert!(!del4d.contains(&s4_wal01.backup_id));
        assert!(!del4d.contains(&s4_wal02.backup_id));
        assert!(!del4d.contains(&s4_wal03.backup_id));
        assert_eq!(plan4d.protected_by_chain, 4);

        // 4e: Cross-timeline spanning cutoff (`base_old` on tl=1, `base_new` promoted to tl=2 at -23h):
        // preserves `base_old` and all tl=1 bridge WALs >= `01` (`01`, `02`, `03`) while deleting `00`.
        let s4_base_tl2 = mk_pg_min(
            BackupKind::Full,
            23 * 60,
            mk_full_meta(2, "000000020000000000000004", "000000020000000000000005"),
        );
        let s4_wal05_tl2 = mk_pg_min(
            BackupKind::Log,
            22 * 60,
            mk_wal_meta(2, "000000020000000000000005", None),
        );
        let plan4e = plan_retention(
            &[
                s4_wal00.clone(),
                s4_base_old.clone(),
                s4_wal01.clone(),
                s4_wal02.clone(),
                s4_wal03.clone(),
                s4_base_tl2,
                s4_wal05_tl2,
            ],
            &pol_1d,
            now,
        );
        let del4e: std::collections::HashSet<_> =
            plan4e.deletable.iter().map(|m| m.backup_id).collect();
        assert!(del4e.contains(&s4_wal00.backup_id));
        assert!(!del4e.contains(&s4_base_old.backup_id));
        assert!(!del4e.contains(&s4_wal01.backup_id));
        assert!(!del4e.contains(&s4_wal02.backup_id));
        assert!(!del4e.contains(&s4_wal03.backup_id));
        assert_eq!(plan4e.protected_by_chain, 4);

        // 4f: When a target switches from physical PITR back to logical dumps (no physical FULL
        // exists after `retention_cutoff`), expired physical bases can be pruned once expired.
        let mut s4_fresh_logical = mk_manifest_at(
            "pg_span",
            BackupKind::Full,
            now - Duration::hours(2),
            1024,
            false,
        );
        s4_fresh_logical.engine = DatabaseEngine::PostgreSql;
        let plan4f = plan_retention(&[s4_base_old.clone(), s4_fresh_logical], &pol_1d, now);
        assert_eq!(plan4f.deletable.len(), 1);
        assert_eq!(plan4f.deletable[0].backup_id, s4_base_old.backup_id);
        assert_eq!(plan4f.protected_by_chain, 0);
    }

    #[test]
    fn database_summaries_honestly_compute_postgres_physical_pitr_rpo_gaps_and_worm_level() {
        let now = Utc::now();
        let store = CatalogStore::open_in_memory().unwrap();

        let mk_pg = |db: &str,
                     kind: BackupKind,
                     age_mins: i64,
                     archive: &str,
                     worm: WormProtectionLevel,
                     pitr: Option<db2worm_core::PgPitrMetadata>| {
            let mut m = mk_manifest_at(db, kind, now - Duration::minutes(age_mins), 1024, false);
            m.engine = DatabaseEngine::PostgreSql;
            m.archive_file_name = archive.to_string();
            m.worm_level_at_upload = worm;
            m.pg_pitr = pitr;
            m
        };

        // 1. Intact PG physical chain: base (Verified, -120m, `02..02`) + WAL `02` (Verified) +
        //    WAL `03` (Standard, commit -15m) + GAP `04` missing + WAL `05` (commit -5m).
        //    Must stop honestly at `-15m` (NOT `-5m`!) and report conservative WORM = Standard!
        let commit_03 = now - Duration::minutes(15);
        let commit_05 = now - Duration::minutes(5);
        let base_ok = mk_pg(
            "pg_pitr_ok",
            BackupKind::Full,
            120,
            "base.7z",
            WormProtectionLevel::Verified,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000002".to_string()),
                stop_wal: Some("000000010000000000000002".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        );
        let wal_02 = mk_pg(
            "pg_pitr_ok",
            BackupKind::Log,
            119,
            "000000010000000000000002.wal",
            WormProtectionLevel::Verified,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000002".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: Some(now - Duration::minutes(119)),
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        );
        let wal_03 = mk_pg(
            "pg_pitr_ok",
            BackupKind::Log,
            10,
            "000000010000000000000003.wal",
            WormProtectionLevel::Standard,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000003".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: Some(commit_03),
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        );
        let wal_05_detached = mk_pg(
            "pg_pitr_ok",
            BackupKind::Log,
            4,
            "000000010000000000000005.wal",
            WormProtectionLevel::Verified,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000005".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: Some(commit_05),
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        );
        store
            .record_backup("s3-1", "pg_pitr_ok/FULL/base.7z", &base_ok)
            .unwrap();
        store
            .record_backup("s3-1", "pg_pitr_ok/LOG/wal02", &wal_02)
            .unwrap();
        store
            .record_backup("s3-1", "pg_pitr_ok/LOG/wal03", &wal_03)
            .unwrap();
        store
            .record_backup("s3-1", "pg_pitr_ok/LOG/wal05", &wal_05_detached)
            .unwrap();

        // The same gap an hour later is reported.
        for (rel_path, age_mins, src) in [
            ("pg_gap/base", 300, &base_ok),
            ("pg_gap/wal02", 299, &wal_02),
            ("pg_gap/wal05", 65, &wal_05_detached),
        ] {
            let mut m = src.clone();
            m.backup_id = BackupId::new();
            m.database_name = "pg_gap".to_string();
            m.created_at_utc = now - Duration::minutes(age_mins);
            m.created_at_epoch = m.created_at_utc.timestamp();
            if let Some(commit) = m.pg_pitr.as_mut().and_then(|p| p.last_commit_utc.as_mut()) {
                *commit = m.created_at_utc;
            }
            store.record_backup("s3-1", rel_path, &m).unwrap();
        }

        // 2. Broken physical base (missing mandatory `start_wal = 02`) must fail closed (`None`)!
        let base_broken = mk_pg(
            "pg_pitr_broken",
            BackupKind::Full,
            60,
            "broken_base.7z",
            WormProtectionLevel::Verified,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000002".to_string()),
                stop_wal: Some("000000010000000000000003".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        );
        store
            .record_backup("s3-1", "pg_pitr_broken/FULL/broken_base.7z", &base_broken)
            .unwrap();

        let sums = store.database_summaries().unwrap();
        let ok_sum = sums
            .iter()
            .find(|s| s.database_name == "pg_pitr_ok")
            .unwrap();
        assert_eq!(ok_sum.recoverable_until_utc, Some(commit_03));
        assert_eq!(ok_sum.worm_level, WormProtectionLevel::Standard);
        assert!(ok_sum.pg_physical_pitr);
        // Segment `04` may still arrive, so a young gap is not reported yet.
        assert_eq!(ok_sum.chain_break, None);
        // Standard-level chain must never advertise an exact WORM lock expiry.
        assert_eq!(ok_sum.worm_lock_until_utc, None);

        let gap_sum = sums.iter().find(|s| s.database_name == "pg_gap").unwrap();
        assert_eq!(gap_sum.chain_break, Some(ChainBreak::LogGap));

        let broken_sum = sums
            .iter()
            .find(|s| s.database_name == "pg_pitr_broken")
            .unwrap();
        assert_eq!(broken_sum.recoverable_until_utc, None);
        assert!(!broken_sum.pg_physical_pitr);

        // 3. Verified physical PG chain with exact `worm_lock_until_utc` takes conservative min across base + WALs,
        //    and switching to a newer logical dump flips `pg_physical_pitr` back to false.
        let lock_early = now + Duration::days(20);
        let lock_late = now + Duration::days(30);
        let mut locked_base = mk_pg(
            "pg_locked",
            BackupKind::Full,
            90,
            "locked_base.7z",
            WormProtectionLevel::Verified,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: Some("000000010000000000000002".to_string()),
                stop_wal: Some("000000010000000000000002".to_string()),
                wal_segment_name: None,
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: None,
                total_uncompressed_bytes: Some(4096),
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        );
        locked_base.worm_lock_until_utc = Some(lock_late);
        let mut locked_wal = mk_pg(
            "pg_locked",
            BackupKind::Log,
            80,
            "locked_wal02.wal",
            WormProtectionLevel::Verified,
            Some(db2worm_core::PgPitrMetadata {
                timeline_id: 1,
                start_wal: None,
                stop_wal: None,
                wal_segment_name: Some("000000010000000000000002".to_string()),
                auxiliary_file_name: None,
                wal_segsize_bytes: Some(16 * 1024 * 1024),
                last_commit_utc: Some(now - Duration::minutes(80)),
                total_uncompressed_bytes: None,
                system_identifier: None,
                wal_commits_inspected: false,
            }),
        );
        locked_wal.worm_lock_until_utc = Some(lock_early);
        store
            .record_backup("s3-1", "pg_locked/FULL/locked_base.7z", &locked_base)
            .unwrap();
        store
            .record_backup("s3-1", "pg_locked/LOG/locked_wal02.wal", &locked_wal)
            .unwrap();
        let sums2 = store.database_summaries().unwrap();
        let locked_sum = sums2
            .iter()
            .find(|s| s.database_name == "pg_locked")
            .unwrap();
        assert!(locked_sum.pg_physical_pitr);
        assert_eq!(locked_sum.worm_lock_until_utc, Some(lock_early));

        // Newer logical pg_dump supersedes physical PITR cleanly.
        let mut newer_logical = mk_pg(
            "pg_locked",
            BackupKind::Full,
            5,
            "logical_dump.7z",
            WormProtectionLevel::Configured,
            None,
        );
        newer_logical.worm_lock_until_utc = Some(lock_late);
        store
            .record_backup("s3-1", "pg_locked/FULL/logical_dump.7z", &newer_logical)
            .unwrap();
        let sums3 = store.database_summaries().unwrap();
        let superseded = sums3
            .iter()
            .find(|s| s.database_name == "pg_locked")
            .unwrap();
        assert!(!superseded.pg_physical_pitr);
        assert_eq!(superseded.worm_lock_until_utc, Some(lock_late));

        // 4. Legacy MS SQL without LSN headers + mixed exact/legacy `worm_lock_until_utc`:
        let mut ms_exact = mk_manifest_at(
            "ms_lock_ok",
            BackupKind::Full,
            now - Duration::hours(2),
            1024,
            false,
        );
        ms_exact.worm_level_at_upload = WormProtectionLevel::Verified;
        ms_exact.worm_lock_until_utc = Some(lock_early);
        store
            .record_backup("nas", "ms_lock_ok/FULL/f.7z", &ms_exact)
            .unwrap();
        let mut ms_mixed_full = mk_manifest_at(
            "ms_lock_mixed",
            BackupKind::Full,
            now - Duration::hours(2),
            1024,
            false,
        );
        ms_mixed_full.worm_level_at_upload = WormProtectionLevel::Verified;
        ms_mixed_full.worm_lock_until_utc = Some(lock_late);
        let mut ms_mixed_log = mk_manifest_at(
            "ms_lock_mixed",
            BackupKind::Log,
            now - Duration::hours(1),
            512,
            false,
        );
        ms_mixed_log.worm_level_at_upload = WormProtectionLevel::Verified;
        ms_mixed_log.worm_lock_until_utc = None;
        store
            .record_backup("nas", "ms_lock_mixed/FULL/f.7z", &ms_mixed_full)
            .unwrap();
        store
            .record_backup("nas", "ms_lock_mixed/LOG/l.7z", &ms_mixed_log)
            .unwrap();
        let sums4 = store.database_summaries().unwrap();
        let s_exact = sums4
            .iter()
            .find(|s| s.database_name == "ms_lock_ok")
            .unwrap();
        assert_eq!(s_exact.worm_lock_until_utc, Some(lock_early));
        assert!(!s_exact.pg_physical_pitr);
        let s_mixed = sums4
            .iter()
            .find(|s| s.database_name == "ms_lock_mixed")
            .unwrap();
        assert_eq!(
            s_mixed.worm_lock_until_utc, None,
            "mixing exact and legacy None lock manifests must fail closed to None"
        );
    }

    trait TempHelper {
        fn path_join_sample(&self, name: &str) -> std::path::PathBuf;
    }

    impl TempHelper for std::path::PathBuf {
        fn path_join_sample(&self, name: &str) -> std::path::PathBuf {
            let p = self.join(name);
            std::fs::write(&p, b"sample-encrypted-7z-content").unwrap();
            p
        }
    }
}
