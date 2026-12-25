pub mod chain;
pub mod client;
pub mod error;
pub mod system_id;

pub use chain::{
    DEFAULT_PG_WAL_SEGSIZE_BYTES, PgArchiveFileKind, PgBaseBackupInfo, PgBestReachablePlan,
    PgRestorePlan, PgWalSegmentInfo, build_pg_staging_db_name, extract_pg_pitr_chain_inputs,
    find_unanchored_pg_wal, format_wal_filename, lsn_to_wal_filename, next_wal_coords,
    next_wal_coords_with_segsize, parse_pg_archive_filename, parse_pg_backup_manifest_wal_range,
    parse_pg_lsn, parse_pg_wal_segment_size_bytes, parse_pg_waldump_last_commit_utc,
    parse_wal_filename, pg_system_identifiers_compatible, render_pg_pitr_auto_conf,
    resolve_pg_best_reachable_chain, resolve_pg_best_reachable_chain_with_segsize,
    resolve_pg_pitr_chain, resolve_pg_pitr_chain_with_segsize,
};
pub use client::{
    DEFAULT_POSTGRES_PORT, PG_HOTSPARE_LIVE_COMMENT_MARKER, PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER,
    PG_RESTORE_TEST_COMMENT_MARKER, PgArchiverState, PgConfig, PgDatabaseInfo,
    PgDumpDatabaseDefinition, PgHotsparePreSwapPlan, PgHotspareSlotState, PgHotspareStatus,
    PgOwnership, PgRestorePurpose, PgTargetDbOwnership, PgWalCommitScan, PgWriteMark,
    build_pg_basebackup_args, build_pg_dump_args, build_pg_dumpall_globals_args,
    build_pg_dumpall_globals_no_passwords_args, build_pg_restore_live_args,
    build_pg_restore_verify_args, build_pg_verifybackup_args, build_psql_cluster_size_args,
    build_psql_discover_args, check_pg_tool_version, discover_postgres_databases,
    drop_postgres_check_database, dump_database_and_verify, dump_globals,
    dump_globals_with_fallback, extract_pg_backup_manifest_wal_range_from_file,
    extract_pg_wal_last_commit_utc, is_pg_role_error, parse_pg_archiver_state,
    parse_pg_cluster_size_bytes, parse_pg_dump_database_definition, parse_pg_hotspare_slot_state,
    parse_pg_hotspare_write_mark, parse_pg_server_major_version, parse_pg_target_db_ownership,
    parse_psql_discover_output, plan_pg_hotspare_pre_swap, query_postgres_archiver_state,
    query_postgres_cluster_size_bytes, query_postgres_db_ownership, query_postgres_hotspare,
    query_postgres_server_major_version, query_postgres_system_identifier,
    query_postgres_wal_segment_size, release_postgres_hotspare, restore_database_and_verify,
    run_basebackup_and_verify, validate_pg_database_name,
};
pub use error::{AMCHECK_CORRUPTION, PgError};
pub use system_id::{read_control_file_system_identifier, read_wal_system_identifier};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::Path;

    use chrono::{DateTime, TimeZone, Utc};
    use db2worm_core::SecretString;

    use super::*;

    fn utc(hour: u32, min: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 16, hour, min, 0).unwrap()
    }

    #[test]
    fn wal_filename_parsing_formatting_and_wraparound() {
        assert_eq!(DEFAULT_PG_WAL_SEGSIZE_BYTES, 16_777_216);
        assert_eq!(
            parse_wal_filename("000000010000000A000000FE").unwrap(),
            (1, 0xA, 0xFE)
        );
        assert_eq!(
            format_wal_filename(1, 0xA, 0xFE),
            "000000010000000A000000FE"
        );
        assert_eq!(next_wal_coords(1, 0xA, 0xFE), (1, 0xA, 0xFF));
        assert_eq!(next_wal_coords(1, 0xA, 0xFF), (1, 0xB, 0x00));
        // Custom 64 MiB WAL segment size wraps at 0x3F (64 segments per 4 GiB log_id)
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x3E, 64 * 1024 * 1024),
            (1, 0xA, 0x3F)
        );
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x3F, 64 * 1024 * 1024),
            (1, 0xB, 0x00)
        );
        // Exact 4 GiB max boundary (`max_seg = 0`) wraps immediately; zero / oversized safely default to 16 MiB (`0xFF`)
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x00, 0x1_0000_0000),
            (1, 0xB, 0x00)
        );
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0x00, 0x1_0000_0001),
            (1, 0xA, 0x01)
        );
        assert_eq!(
            next_wal_coords_with_segsize(1, 0xA, 0xFF, 0),
            (1, 0xB, 0x00)
        );
        assert!(matches!(
            parse_wal_filename("000000010000000A"),
            Err(PgError::InvalidWalFilename(_))
        ));
        assert!(matches!(
            parse_wal_filename("ZZZZZZZZ0000000000000001"),
            Err(PgError::InvalidWalFilename(_))
        ));
    }

    #[test]
    fn pg_pitr_chain_resolves_across_wraparound_rejects_delayed_arrival_and_detects_gaps() {
        let base = PgBaseBackupInfo {
            backup_id: "b1".to_string(),
            path: "base/b1".to_string(),
            timeline_id: 1,
            start_wal: "0000000100000001000000FE".to_string(),
            stop_wal: "0000000100000001000000FF".to_string(),
            finished_at_utc: utc(2, 0),
            verified: true,
            system_identifier: None,
        };
        let wals = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FE".to_string(),
                path: "wal/FE".to_string(),
                archived_at_utc: utc(1, 55),
                last_commit_utc: Some(utc(1, 55)),
                system_identifier: None,
                wal_commits_inspected: true,
            },
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FF".to_string(),
                path: "wal/FF".to_string(),
                archived_at_utc: utc(2, 1),
                last_commit_utc: Some(utc(2, 1)),
                system_identifier: None,
                wal_commits_inspected: true,
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000000".to_string(),
                path: "wal/00".to_string(),
                archived_at_utc: utc(2, 15),
                last_commit_utc: Some(utc(2, 15)),
                system_identifier: None,
                wal_commits_inspected: true,
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000001".to_string(),
                path: "wal/01".to_string(),
                archived_at_utc: utc(2, 30),
                last_commit_utc: Some(utc(2, 30)),
                system_identifier: None,
                wal_commits_inspected: true,
            },
        ];

        let plan =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(utc(2, 20))).unwrap();
        assert_eq!(plan.wal_segments.len(), 4);
        assert_eq!(plan.covered_until_utc, utc(2, 30));
        assert!(plan.commit_coverage_verified);

        // Regression test for #19: delayed archival receipt (`archived_at_utc = 04:00`) WITHOUT
        // verified `last_commit_utc` MUST NOT claim coverage beyond `base.finished_at_utc` (`02:00`)!
        let delayed_only = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FE".to_string(),
                path: "wal/FE".to_string(),
                archived_at_utc: utc(4, 0),
                last_commit_utc: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FF".to_string(),
                path: "wal/FF".to_string(),
                archived_at_utc: utc(4, 0),
                last_commit_utc: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
        ];
        assert!(matches!(
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &delayed_only, Some(utc(3, 59))),
            Err(PgError::TargetTimeNotCovered { .. })
        ));
        let unverified_latest =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &delayed_only, None).unwrap();
        assert_eq!(unverified_latest.covered_until_utc, utc(2, 0));
        assert!(!unverified_latest.commit_coverage_verified);
        let at_base_only =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &delayed_only, Some(utc(2, 0)))
                .unwrap();
        assert!(at_base_only.commit_coverage_verified);
        let base_window_commit =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals[..2], None).unwrap();
        assert_eq!(base_window_commit.covered_until_utc, utc(2, 1));
        assert!(base_window_commit.commit_coverage_verified);

        // Pre-base commit timestamps must NOT falsely set `commit_coverage_verified` (#36).
        let pre_base_only = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FE".to_string(),
                path: "wal/FE".to_string(),
                archived_at_utc: utc(2, 0),
                last_commit_utc: Some(utc(1, 55)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FF".to_string(),
                path: "wal/FF".to_string(),
                archived_at_utc: utc(2, 0),
                last_commit_utc: Some(utc(2, 0)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        ];
        let pre_base_plan =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &pre_base_only, None).unwrap();
        assert!(!pre_base_plan.commit_coverage_verified);

        // Also cover loop 2 (beyond `stop_wal`): equal/earlier commit stays unverified, strictly later verifies (#36).
        let mut loop2_eq = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FE".to_string(),
                path: "wal/FE".to_string(),
                archived_at_utc: utc(2, 0),
                last_commit_utc: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FF".to_string(),
                path: "wal/FF".to_string(),
                archived_at_utc: utc(2, 0),
                last_commit_utc: None,
                system_identifier: None,
                wal_commits_inspected: false,
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000000".to_string(),
                path: "wal/00".to_string(),
                archived_at_utc: utc(2, 0),
                last_commit_utc: Some(utc(2, 0)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        ];
        assert!(
            !resolve_pg_pitr_chain(std::slice::from_ref(&base), &loop2_eq, None)
                .unwrap()
                .commit_coverage_verified
        );
        loop2_eq.push(PgWalSegmentInfo {
            file_name: "000000010000000200000001".to_string(),
            path: "wal/01".to_string(),
            archived_at_utc: utc(2, 1),
            last_commit_utc: Some(utc(2, 1)),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        assert!(
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &loop2_eq, None)
                .unwrap()
                .commit_coverage_verified
        );

        // Custom 64 MiB WAL segment size wraps at seg 0x3F instead of 0xFF (#36).
        let base_64m = PgBaseBackupInfo {
            backup_id: "b-64m".to_string(),
            path: "base".to_string(),
            timeline_id: 1,
            start_wal: "00000001000000010000003F".to_string(),
            stop_wal: "000000010000000200000000".to_string(),
            finished_at_utc: utc(2, 0),
            verified: true,
            system_identifier: None,
        };
        let wals_64m = vec![
            PgWalSegmentInfo {
                file_name: "00000001000000010000003F".to_string(),
                path: "wal/3F".to_string(),
                archived_at_utc: utc(2, 0),
                last_commit_utc: Some(utc(2, 0)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
            PgWalSegmentInfo {
                file_name: "000000010000000200000000".to_string(),
                path: "wal/00".to_string(),
                archived_at_utc: utc(2, 5),
                last_commit_utc: Some(utc(2, 5)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        ];
        let plan_64m = resolve_pg_pitr_chain_with_segsize(
            std::slice::from_ref(&base_64m),
            &wals_64m,
            Some(utc(2, 5)),
            64 * 1024 * 1024,
        )
        .unwrap();
        assert_eq!(plan_64m.wal_segments.len(), 2);
        assert!(plan_64m.commit_coverage_verified);

        // Extra WAL segment on another timeline (2) is ignored; stopping early when target already covered works!
        let mut wals_with_extra = wals.clone();
        wals_with_extra.push(PgWalSegmentInfo {
            file_name: "0000000200000001000000FE".to_string(),
            path: "wal/tl2".to_string(),
            archived_at_utc: utc(2, 5),
            last_commit_utc: Some(utc(2, 5)),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        wals_with_extra.push(PgWalSegmentInfo {
            file_name: "000000010000000200000002".to_string(),
            path: "wal/02".to_string(),
            archived_at_utc: utc(2, 45),
            last_commit_utc: Some(utc(2, 45)),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let early = resolve_pg_pitr_chain(
            std::slice::from_ref(&base),
            &wals_with_extra,
            Some(utc(2, 15)),
        )
        .unwrap();
        // PostgreSQL stops only at a commit LATER than the target, so that segment is staged too.
        assert_eq!(early.wal_segments.len(), 4);
        assert_eq!(early.covered_until_utc, utc(2, 30));
        assert_eq!(early.target_utc, Some(utc(2, 15)));

        // Requesting basebackup finish time (`utc(2, 0)`) still MUST include BOTH start_wal (FE) and stop_wal (FF)!
        let at_base =
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(utc(2, 0))).unwrap();
        assert_eq!(at_base.wal_segments.len(), 2);
        assert_eq!(at_base.covered_until_utc, utc(2, 1));

        // Requesting a time beyond latest WAL MUST return TargetTimeNotCovered!
        assert!(matches!(
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &wals, Some(utc(3, 0))),
            Err(PgError::TargetTimeNotCovered { .. })
        ));

        // Missing WAL inside basebackup start..=stop range MUST report exact expected & next_available!
        let missing_start = vec![
            PgWalSegmentInfo {
                file_name: "0000000100000001000000FD".to_string(),
                path: "wal/FD".to_string(),
                archived_at_utc: utc(1, 50),
                last_commit_utc: Some(utc(1, 50)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
            wals[1].clone(),
            wals[2].clone(),
        ];
        assert!(matches!(
            resolve_pg_pitr_chain(std::slice::from_ref(&base), &missing_start, None),
            Err(PgError::WalGapDetected {
                timeline: 1,
                expected,
                next_available,
            }) if expected == "0000000100000001000000FE"
                && next_available == "0000000100000001000000FF"
        ));

        // Timeline mismatch on ONLY stop_wal OR ONLY start_wal MUST fail!
        let mut wrong_stop_tl = base.clone();
        wrong_stop_tl.stop_wal = "0000000200000001000000FF".to_string();
        assert!(matches!(
            resolve_pg_pitr_chain(&[wrong_stop_tl], &wals, None),
            Err(PgError::InvalidWalFilename(_))
        ));
        let mut wrong_start_tl = base.clone();
        wrong_start_tl.start_wal = "0000000200000001000000FE".to_string();
        assert!(matches!(
            resolve_pg_pitr_chain(&[wrong_start_tl], &wals, None),
            Err(PgError::InvalidWalFilename(_))
        ));

        // Remove middle segment 000000010000000200000000 -> MUST fail with WalGapDetected!
        let broken = vec![wals[0].clone(), wals[1].clone(), wals[3].clone()];
        let err = resolve_pg_pitr_chain(std::slice::from_ref(&base), &broken, None).unwrap_err();
        assert!(matches!(err, PgError::WalGapDetected { timeline: 1, .. }));

        // Unverified base backup must be ignored -> NoBaseBackupFound.
        let mut unverified = base.clone();
        unverified.verified = false;
        assert!(matches!(
            resolve_pg_pitr_chain(&[unverified.clone()], &wals, None),
            Err(PgError::NoBaseBackupFound)
        ));
        assert!(matches!(
            resolve_pg_best_reachable_chain(&[unverified], &wals, None),
            Err(PgError::NoBaseBackupFound)
        ));

        // Best-reachable prefix: WAL 00010001FE + FF present, 00020000 missing, 00020001 detached
        // -> resolves cleanly through FF (02:01) with an explicit WAL-gap limitation!
        let best_gap =
            resolve_pg_best_reachable_chain(std::slice::from_ref(&base), &broken, None).unwrap();
        assert_eq!(best_gap.plan.covered_until_utc, utc(2, 1));
        assert_eq!(best_gap.plan.wal_segments.len(), 2);
        assert!(best_gap.limitation.as_deref().is_some_and(
            |l| l.contains("WAL gap detected") && l.contains("000000010000000200000000")
        ));

        // Best-reachable with requested target beyond gap reports BOTH gap and requested time.
        let best_gap_target =
            resolve_pg_best_reachable_chain(std::slice::from_ref(&base), &broken, Some(utc(3, 0)))
                .unwrap();
        assert_eq!(best_gap_target.plan.covered_until_utc, utc(2, 1));
        assert!(best_gap_target.plan.target_utc.is_none());
        assert!(
            best_gap_target
                .limitation
                .as_deref()
                .is_some_and(|l| l.contains("WAL gap detected") && l.contains("before requested"))
        );

        // Exact base finish boundary `target_utc == base.finished_at_utc` is eligible (`<= limit`).
        let best_at_base = resolve_pg_best_reachable_chain(
            std::slice::from_ref(&base),
            &wals[..2],
            Some(utc(2, 0)),
        )
        .unwrap();
        assert_eq!(best_at_base.plan.base_backup.backup_id, "b1");
        assert!(best_at_base.limitation.is_none());

        // When an older base backup reaches a strictly LATER commit timestamp than a newer base
        // backup on another timeline, the older base wins by higher `covered_until_utc`.
        let newer_shorter_tl2 = PgBaseBackupInfo {
            backup_id: "b-newer-shorter".to_string(),
            path: "base-newer-shorter".to_string(),
            timeline_id: 2,
            start_wal: "000000020000000100000001".to_string(),
            stop_wal: "000000020000000100000001".to_string(),
            finished_at_utc: utc(2, 10),
            verified: true,
            system_identifier: None,
        };
        let mut wals_two_tls = wals.clone();
        wals_two_tls.push(PgWalSegmentInfo {
            file_name: "000000020000000100000001".to_string(),
            path: "wal/tl2-only".to_string(),
            archived_at_utc: utc(2, 10),
            last_commit_utc: Some(utc(2, 10)),
            system_identifier: None,
            wal_commits_inspected: false,
        });
        let older_wins_coverage = resolve_pg_best_reachable_chain(
            &[base.clone(), newer_shorter_tl2],
            &wals_two_tls,
            None,
        )
        .unwrap();
        assert_eq!(older_wins_coverage.plan.base_backup.backup_id, "b1");
        assert_eq!(older_wins_coverage.plan.covered_until_utc, utc(2, 30));

        // Best-reachable intact chain with target == covered_until replays everything (no commit
        // after the target exists) and has NO limitation, while target > covered_until clears `target_utc` and reports "exceeds latest covered".
        let best_exact =
            resolve_pg_best_reachable_chain(std::slice::from_ref(&base), &wals, Some(utc(2, 30)))
                .unwrap();
        assert_eq!(best_exact.plan.covered_until_utc, utc(2, 30));
        assert!(best_exact.plan.target_utc.is_none());
        assert!(best_exact.limitation.is_none());
        let best_past =
            resolve_pg_best_reachable_chain(std::slice::from_ref(&base), &wals, Some(utc(4, 0)))
                .unwrap();
        assert!(best_past.plan.target_utc.is_none());
        assert!(
            best_past
                .limitation
                .as_deref()
                .is_some_and(|l| l.contains("exceeds latest covered"))
        );

        // An OLDER retained incomplete base backup must NOT trigger a false fallback warning when
        // the NEWEST base backup (`b1`) is completely intact!
        let broken_older_base = PgBaseBackupInfo {
            backup_id: "b-older-broken".to_string(),
            path: "base-older".to_string(),
            timeline_id: 1,
            start_wal: "000000010000000000000001".to_string(),
            stop_wal: "000000010000000000000002".to_string(),
            finished_at_utc: utc(1, 0),
            verified: true,
            system_identifier: None,
        };
        let intact_with_old_broken =
            resolve_pg_best_reachable_chain(&[broken_older_base, base.clone()], &wals, None)
                .unwrap();
        assert_eq!(intact_with_old_broken.plan.base_backup.backup_id, "b1");
        assert!(intact_with_old_broken.limitation.is_none());

        // Same-timestamp broken base must also NOT emit a "newer base incomplete" warning (`>`).
        let broken_same_ts_base = PgBaseBackupInfo {
            backup_id: "b-same-ts-broken".to_string(),
            path: "base-same-ts".to_string(),
            timeline_id: 1,
            start_wal: "000000010000000000000009".to_string(),
            stop_wal: "00000001000000000000000A".to_string(),
            finished_at_utc: utc(2, 0),
            verified: true,
            system_identifier: None,
        };
        let intact_with_same_ts_broken =
            resolve_pg_best_reachable_chain(&[broken_same_ts_base, base.clone()], &wals, None)
                .unwrap();
        assert_eq!(intact_with_same_ts_broken.plan.base_backup.backup_id, "b1");
        assert!(intact_with_same_ts_broken.limitation.is_none());

        // Newer incomplete base backup (missing mandatory WAL) falls back to older intact base
        // backup and emits a limitation warning.
        let broken_newer_base = PgBaseBackupInfo {
            backup_id: "b-newer-broken".to_string(),
            path: "base-newer".to_string(),
            timeline_id: 1,
            start_wal: "000000010000000200000005".to_string(),
            stop_wal: "000000010000000200000006".to_string(),
            finished_at_utc: utc(3, 30),
            verified: true,
            system_identifier: None,
        };
        let fallback_plan = resolve_pg_best_reachable_chain(
            &[base.clone(), broken_newer_base.clone()],
            &wals,
            None,
        )
        .unwrap();
        assert_eq!(fallback_plan.plan.base_backup.backup_id, "b1");
        assert!(
            fallback_plan
                .limitation
                .as_deref()
                .is_some_and(|l| l.contains("Newer PostgreSQL base backup is incomplete"))
        );
        // If ALL bases are broken, fail closed with WalGapDetected from the newest base.
        assert!(matches!(
            resolve_pg_best_reachable_chain(&[broken_newer_base], &wals, None),
            Err(PgError::WalGapDetected { .. })
        ));

        // Tie-breaking: equal covered_until keeps the newer intact base (`b-tie-new`), and a
        // gap-free older base beats an equal-coverage newer base that hit a post-stop gap!
        let tie_older = PgBaseBackupInfo {
            backup_id: "b-tie-old".to_string(),
            path: "base-old".to_string(),
            timeline_id: 1,
            start_wal: "0000000100000001000000FE".to_string(),
            stop_wal: "0000000100000001000000FF".to_string(),
            finished_at_utc: utc(1, 50),
            verified: true,
            system_identifier: None,
        };
        let tie_newer = PgBaseBackupInfo {
            backup_id: "b-tie-new".to_string(),
            path: "base-new".to_string(),
            timeline_id: 1,
            start_wal: "0000000100000001000000FE".to_string(),
            stop_wal: "0000000100000001000000FF".to_string(),
            finished_at_utc: utc(2, 0),
            verified: true,
            system_identifier: None,
        };
        let tie_keep_newest =
            resolve_pg_best_reachable_chain(&[tie_older.clone(), tie_newer], &wals[..2], None)
                .unwrap();
        assert_eq!(tie_keep_newest.plan.base_backup.backup_id, "b-tie-new");
        let gap_newer_tl2 = PgBaseBackupInfo {
            backup_id: "b-tl2-gapped".to_string(),
            path: "base-tl2".to_string(),
            timeline_id: 2,
            start_wal: "000000020000000100000001".to_string(),
            stop_wal: "000000020000000100000001".to_string(),
            finished_at_utc: utc(2, 1),
            verified: true,
            system_identifier: None,
        };
        let wals_tie_gap = vec![
            wals[0].clone(),
            wals[1].clone(),
            PgWalSegmentInfo {
                file_name: "000000020000000100000001".to_string(),
                path: "wal/tl2-01".to_string(),
                archived_at_utc: utc(2, 1),
                last_commit_utc: Some(utc(2, 1)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
            PgWalSegmentInfo {
                file_name: "000000020000000100000003".to_string(),
                path: "wal/tl2-03".to_string(),
                archived_at_utc: utc(2, 5),
                last_commit_utc: Some(utc(2, 5)),
                system_identifier: None,
                wal_commits_inspected: false,
            },
        ];
        let tie_prefer_gap_free =
            resolve_pg_best_reachable_chain(&[tie_older, gap_newer_tl2], &wals_tie_gap, None)
                .unwrap();
        assert_eq!(tie_prefer_gap_free.plan.base_backup.backup_id, "b-tie-old");
        assert!(tie_prefer_gap_free.limitation.is_none());

        // `extract_pg_pitr_chain_inputs`: ignores non-PG, non-pitr, DIFF, auxiliary logs, and
        // incomplete FULLs; picks the newest `wal_segsize_bytes` deterministically.
        let mk_m = |eng, kind, ts, pitr| db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            engine: eng,
            database_name: "pgdb".to_string(),
            backup_kind: kind,
            is_copy_only: false,
            created_at_utc: ts,
            created_at_epoch: ts.timestamp(),
            archive_file_name: "a.7z".to_string(),
            archive_size_bytes: 10,
            archive_sha256: "a".repeat(64),
            original_file_name: "a.tar".to_string(),
            original_size_bytes: 10,
            encrypted: false,
            header_encrypted: false,
            compression_level: 0,
            server_free_bytes: 1000,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Verified,
            mssql_lsn: None,
            pg_globals_status: None,
            tool_version: "1.0.0-rc.24".to_string(),
            source_id: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: pitr,
        };
        let p_base = db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: Some("000000010000000100000001".to_string()),
            stop_wal: Some("000000010000000100000002".to_string()),
            wal_segment_name: None,
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(64 * 1024 * 1024),
            last_commit_utc: None,
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        };
        let p_wal_old = db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: Some("000000010000000100000001".to_string()),
            auxiliary_file_name: None,
            wal_segsize_bytes: Some(16 * 1024 * 1024),
            last_commit_utc: Some(utc(2, 0)),
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        };
        let p_aux = db2worm_core::PgPitrMetadata {
            timeline_id: 1,
            start_wal: None,
            stop_wal: None,
            wal_segment_name: None,
            auxiliary_file_name: Some("00000001.history".to_string()),
            wal_segsize_bytes: None,
            last_commit_utc: None,
            total_uncompressed_bytes: None,
            system_identifier: None,
            wal_commits_inspected: false,
        };
        let mut p_base_eq = p_base.clone();
        p_base_eq.wal_segsize_bytes = Some(32 * 1024 * 1024);
        let (ex_bases, ex_wals, ex_sz) = extract_pg_pitr_chain_inputs(&[
            mk_m(
                db2worm_core::DatabaseEngine::MsSql,
                db2worm_core::BackupKind::Full,
                utc(3, 0),
                Some(p_base.clone()),
            ),
            mk_m(
                db2worm_core::DatabaseEngine::PostgreSql,
                db2worm_core::BackupKind::Full,
                utc(2, 0),
                None,
            ),
            mk_m(
                db2worm_core::DatabaseEngine::PostgreSql,
                db2worm_core::BackupKind::Diff,
                utc(2, 5),
                Some(p_wal_old.clone()),
            ),
            mk_m(
                db2worm_core::DatabaseEngine::PostgreSql,
                db2worm_core::BackupKind::Log,
                utc(1, 50),
                Some(p_wal_old),
            ),
            mk_m(
                db2worm_core::DatabaseEngine::PostgreSql,
                db2worm_core::BackupKind::Full,
                utc(2, 10),
                Some(p_base),
            ),
            mk_m(
                db2worm_core::DatabaseEngine::PostgreSql,
                db2worm_core::BackupKind::Full,
                utc(2, 10),
                Some(p_base_eq),
            ),
            mk_m(
                db2worm_core::DatabaseEngine::PostgreSql,
                db2worm_core::BackupKind::Log,
                utc(2, 15),
                Some(p_aux),
            ),
        ]);
        assert_eq!(ex_bases.len(), 2);
        assert_eq!(ex_wals.len(), 1);
        assert_eq!(ex_sz, 64 * 1024 * 1024);
    }

    #[test]
    fn pg_cli_argument_builders_harden_tls_conninfo_and_data_block_verify() {
        let cfg = PgConfig::new(
            "127.0.0.1",
            DEFAULT_POSTGRES_PORT,
            "postgres",
            Some(SecretString::new("super-secret-pg")),
        );
        assert_eq!(cfg.ssl_mode, "require");
        cfg.validate().unwrap();

        let dump = build_pg_dump_args(&cfg, "shopdb", Path::new("/tmp/shopdb.dump"));
        assert!(dump.contains(&"--format=custom".to_string()));
        assert!(dump.contains(&"--compress=0".to_string()));
        assert!(dump.contains(&"--".to_string()));
        assert!(!dump.iter().any(|a| a.contains("super-secret-pg")));

        let globals = build_pg_dumpall_globals_args(&cfg, Path::new("/tmp/globals.sql"));
        assert!(globals.contains(&"--globals-only".to_string()));
        let globals_no_pw =
            build_pg_dumpall_globals_no_passwords_args(&cfg, Path::new("/tmp/globals.sql"));
        assert!(globals_no_pw.contains(&"--no-role-passwords".to_string()));

        // Data-block verification (`pg_restore --file <null> -- <dump>`, #54) & live restore `--no-privileges` (#122)
        let verify = build_pg_restore_verify_args(Path::new("/tmp/shopdb.dump"));
        assert_eq!(verify[0], "--file");
        assert_eq!(verify[2], "--");
        assert_eq!(verify[3], "/tmp/shopdb.dump");
        let live_restore = build_pg_restore_live_args(
            &cfg,
            "shopdb_check",
            Path::new("/tmp/shopdb.dump"),
            PgOwnership::Skip,
        );
        assert!(live_restore.contains(&"--no-owner".to_string()));
        assert!(live_restore.contains(&"--no-privileges".to_string()));
        assert!(live_restore.contains(&"--exit-on-error".to_string()));

        // Tar format prevents same-host custom tablespace collisions (#54)
        let base = build_pg_basebackup_args(&cfg, Path::new("/tmp/base"));
        assert!(base.contains(&"--format=tar".to_string()));
        assert!(base.contains(&"--manifest-checksums=SHA256".to_string()));

        // Reject libpq conninfo/URI hijacking, option injection, and invalid SSL modes (#48)
        for bad_db in [
            "",
            "-h",
            "host=evil.com dbname=x",
            "postgresql://evil/db",
            "db\nnewline",
            "tab\tname",
            " leading",
            "trailing ",
        ] {
            assert!(validate_pg_database_name(bad_db).is_err());
        }
        assert!(validate_pg_database_name("shop_db-01").is_ok());
        assert!(validate_pg_database_name("my shop").is_ok());

        let bad_cfg = PgConfig::new("", 5432, "postgres", None);
        assert!(matches!(bad_cfg.validate(), Err(PgError::InvalidConfig(_))));
        let mut bad_ssl = cfg.clone();
        bad_ssl.ssl_mode = "insecure-bogus".to_string();
        assert!(matches!(bad_ssl.validate(), Err(PgError::InvalidConfig(_))));
        let bad_host = PgConfig::new("-evil", 5432, "postgres", None);
        assert!(matches!(
            bad_host.validate(),
            Err(PgError::InvalidConfig(_))
        ));
        let bad_user = PgConfig::new("127.0.0.1", 5432, "bad user", None);
        assert!(matches!(
            bad_user.validate(),
            Err(PgError::InvalidConfig(_))
        ));

        let psql_args = build_psql_discover_args(&cfg);
        assert!(psql_args.contains(&"--tuples-only".to_string()));
        assert!(
            psql_args
                .iter()
                .any(|a| a.contains("has_database_privilege(datname, 'CONNECT')"))
        );
        assert!(!psql_args.iter().any(|a| a.contains("super-secret-pg")));
        let parsed = parse_psql_discover_output("\npostgres|8540219\nshop_prod|104857600\n|0\n");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].name, "postgres");
        assert_eq!(parsed[0].size_bytes, 8_540_219);
        assert_eq!(parsed[1].name, "shop_prod");
        assert_eq!(parsed[1].size_bytes, 104_857_600);

        assert_eq!(
            parse_pg_target_db_ownership(""),
            PgTargetDbOwnership::NotFound
        );
        assert_eq!(
            parse_pg_target_db_ownership("   \n"),
            PgTargetDbOwnership::NotFound
        );
        assert_eq!(
            parse_pg_target_db_ownership(PG_RESTORE_TEST_COMMENT_MARKER),
            PgTargetDbOwnership::ManagedRestoreTest
        );
        assert_eq!(
            parse_pg_target_db_ownership("FOREIGN\n"),
            PgTargetDbOwnership::Foreign
        );

        // Hotspare slot parser & crash-recoverable pre-swap state machine
        assert_eq!(
            parse_pg_hotspare_slot_state(""),
            PgHotspareSlotState::NotFound
        );
        assert_eq!(
            parse_pg_hotspare_slot_state(PG_RESTORE_TEST_COMMENT_MARKER),
            PgHotspareSlotState::ManagedStage
        );
        assert_eq!(
            parse_pg_hotspare_slot_state(PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER),
            PgHotspareSlotState::ManagedSwapOld
        );
        assert_eq!(
            parse_pg_hotspare_slot_state("FOREIGN"),
            PgHotspareSlotState::OtherExisting
        );

        // Crash right after `target -> old` before `stage -> target`: recover `old -> target`!
        assert_eq!(
            plan_pg_hotspare_pre_swap(
                PgHotspareSlotState::NotFound,
                PgHotspareSlotState::ManagedStage,
                PgHotspareSlotState::ManagedSwapOld,
                "db_stage",
                "db_old",
            )
            .unwrap(),
            PgHotsparePreSwapPlan {
                recover_old_to_target: true,
                drop_old_db: false,
                drop_stage_db: true,
            }
        );
        // Crash right after `stage -> target` before dropping `old`: drop `old` safely!
        assert_eq!(
            plan_pg_hotspare_pre_swap(
                PgHotspareSlotState::OtherExisting,
                PgHotspareSlotState::NotFound,
                PgHotspareSlotState::ManagedSwapOld,
                "db_stage",
                "db_old",
            )
            .unwrap(),
            PgHotsparePreSwapPlan {
                recover_old_to_target: false,
                drop_old_db: true,
                drop_stage_db: false,
            }
        );
        // Foreign `stage` or `old` fails closed!
        assert!(
            plan_pg_hotspare_pre_swap(
                PgHotspareSlotState::OtherExisting,
                PgHotspareSlotState::OtherExisting,
                PgHotspareSlotState::NotFound,
                "db_stage",
                "db_old",
            )
            .is_err()
        );
        assert!(
            plan_pg_hotspare_pre_swap(
                PgHotspareSlotState::OtherExisting,
                PgHotspareSlotState::NotFound,
                PgHotspareSlotState::OtherExisting,
                "db_stage",
                "db_old",
            )
            .is_err()
        );
    }

    #[test]
    fn pg_lsn_wal_range_waldump_staging_name_and_pitr_conf_helpers_are_exact() {
        // 1. parse_pg_lsn (including exact 8-hex boundary and 9-hex leading-zero overflow checks)
        assert_eq!(parse_pg_lsn("0/2000028").unwrap(), 0x0000_0000_0200_0028);
        assert_eq!(parse_pg_lsn("1/00000028").unwrap(), 0x0000_0001_0000_0028);
        assert_eq!(
            parse_pg_lsn("12345678/87654321").unwrap(),
            0x1234_5678_8765_4321
        );
        assert_eq!(parse_pg_lsn("0/0").unwrap(), 0);
        for bad in [
            "no-slash",
            "/123",
            "1/",
            "000000001/0",
            "0/000000001",
            "123456789/0",
            "0/123456789",
            "ZZ/0",
            "0/GG",
        ] {
            assert!(parse_pg_lsn(bad).is_err(), "expected LSN {bad:?} to fail");
        }

        // 2. lsn_to_wal_filename (start vs end boundary, wraparound, custom segsizes, invalid timeline)
        assert!(lsn_to_wal_filename(0, 0x200_0028, DEFAULT_PG_WAL_SEGSIZE_BYTES, false).is_err());
        assert_eq!(
            lsn_to_wal_filename(1, 0x0200_0028, DEFAULT_PG_WAL_SEGSIZE_BYTES, false).unwrap(),
            "000000010000000000000002"
        );
        // Exact 16 MiB boundary (`0x0300_0000`): end boundary maps to preceding segment 2, start maps to 3!
        assert_eq!(
            lsn_to_wal_filename(1, 0x0300_0000, DEFAULT_PG_WAL_SEGSIZE_BYTES, true).unwrap(),
            "000000010000000000000002"
        );
        assert_eq!(
            lsn_to_wal_filename(1, 0x0300_0000, DEFAULT_PG_WAL_SEGSIZE_BYTES, false).unwrap(),
            "000000010000000000000003"
        );
        assert_eq!(
            lsn_to_wal_filename(1, 0, DEFAULT_PG_WAL_SEGSIZE_BYTES, true).unwrap(),
            "000000010000000000000000"
        );
        assert_eq!(
            lsn_to_wal_filename(
                2,
                0x0000_0001_0000_0028,
                DEFAULT_PG_WAL_SEGSIZE_BYTES,
                false
            )
            .unwrap(),
            "000000020000000100000000"
        );
        // Custom 64 MiB, min 1 MiB, max 1 GiB, and invalid segsize fallback to 16 MiB
        assert_eq!(
            lsn_to_wal_filename(1, 0x0800_0000, 64 * 1024 * 1024, false).unwrap(),
            "000000010000000000000002"
        );
        assert_eq!(
            lsn_to_wal_filename(1, 0x0020_0000, 1024 * 1024, false).unwrap(),
            "000000010000000000000002"
        );
        assert_eq!(
            lsn_to_wal_filename(1, 0x4000_0000, 1024 * 1024 * 1024, false).unwrap(),
            "000000010000000000000001"
        );
        assert_eq!(
            lsn_to_wal_filename(1, 0x0200_0000, 3 * 1024 * 1024, false).unwrap(),
            "000000010000000000000002"
        );
        assert_eq!(
            lsn_to_wal_filename(1, 0x0200_0000, 512 * 1024, false).unwrap(),
            "000000010000000000000002"
        );
        assert_eq!(
            lsn_to_wal_filename(1, 0x0200_0000, 2 * 1024 * 1024 * 1024, false).unwrap(),
            "000000010000000000000002"
        );

        // 3. parse_pg_backup_manifest_wal_range (including multi-range timeline selection -> latest)
        let manifest_json = r#"{ "Files": [], "WAL-Ranges": [ { "Timeline": 1, "Start-LSN": "0/1000028", "End-LSN": "0/2000000" }, { "Timeline": 2, "Start-LSN": "0/2000028", "End-LSN": "0/3000100" } ], "Manifest-Checksum": "abc" }"#;
        let (tl, start_wal, stop_wal) =
            parse_pg_backup_manifest_wal_range(manifest_json, DEFAULT_PG_WAL_SEGSIZE_BYTES)
                .unwrap();
        assert_eq!(tl, 2);
        assert_eq!(start_wal, "000000020000000000000002");
        assert_eq!(stop_wal, "000000020000000000000003");

        // Equal start/end LSN on exact segment boundary keeps stop_wal == start_wal
        let eq_json = r#""WAL-Ranges": [ { "Timeline": 1, "Start-LSN": "0/2000000", "End-LSN": "0/2000000" } ]"#;
        let (_, eq_start, eq_stop) =
            parse_pg_backup_manifest_wal_range(eq_json, DEFAULT_PG_WAL_SEGSIZE_BYTES).unwrap();
        assert_eq!(eq_start, "000000010000000000000002");
        assert_eq!(eq_stop, "000000010000000000000002");

        // Error branches: missing key, missing brackets, empty array, invalid JSON, End < Start
        assert!(parse_pg_backup_manifest_wal_range("{}", DEFAULT_PG_WAL_SEGSIZE_BYTES).is_err());
        assert!(
            parse_pg_backup_manifest_wal_range(
                r#""WAL-Ranges": 123"#,
                DEFAULT_PG_WAL_SEGSIZE_BYTES
            )
            .is_err()
        );
        assert!(
            parse_pg_backup_manifest_wal_range(r#""WAL-Ranges": ["#, DEFAULT_PG_WAL_SEGSIZE_BYTES)
                .is_err()
        );
        assert!(
            parse_pg_backup_manifest_wal_range(r#""WAL-Ranges": []"#, DEFAULT_PG_WAL_SEGSIZE_BYTES)
                .is_err()
        );
        assert!(
            parse_pg_backup_manifest_wal_range(
                r#""WAL-Ranges": [bad]"#,
                DEFAULT_PG_WAL_SEGSIZE_BYTES
            )
            .is_err()
        );
        assert!(
            parse_pg_backup_manifest_wal_range(
                r#""WAL-Ranges": [{"Timeline":1,"Start-LSN":"0/3000000","End-LSN":"0/2000000"}]"#,
                DEFAULT_PG_WAL_SEGSIZE_BYTES
            )
            .is_err()
        );

        // 4. parse_pg_waldump_last_commit_utc (test UTC, GMT, and numeric offset independently!)
        assert_eq!(
            parse_pg_waldump_last_commit_utc("desc: COMMIT 2026-12-16 02:10:00.000000 UTC"),
            Some(utc(2, 10))
        );
        assert_eq!(
            parse_pg_waldump_last_commit_utc("desc: COMMIT 2026-12-16 02:05:00 GMT"),
            Some(utc(2, 5))
        );
        let dump_out = "\
rmgr: Transaction len: 46, tx: 100, desc: COMMIT 2026-12-16 02:10:00.000000 UTC\n\
rmgr: Transaction len: 46, tx: 101, desc: ABORT 2026-12-16 03:00:00 UTC\n\
rmgr: Transaction len: 46, tx: 102, desc: COMMIT 2026-12-16 04:15:00+02:00; rels:\n\
rmgr: Transaction len: 46, tx: 103, desc: COMMIT 2026-12-16 02:05:00 GMT\n";
        assert_eq!(parse_pg_waldump_last_commit_utc(dump_out), Some(utc(2, 15)));
        assert_eq!(
            parse_pg_waldump_last_commit_utc("desc: COMMIT 2026-12-16 02:10:00 PST"),
            None
        );
        assert_eq!(parse_pg_waldump_last_commit_utc("no commits here"), None);

        // 5. build_pg_staging_db_name (short, exact 63-byte boundary, long collision-free + UTF-8)
        assert_eq!(
            build_pg_staging_db_name("appdb", "_db2worm_stage"),
            "appdb_db2worm_stage"
        );
        let exact_49 = "a".repeat(49);
        let exact_res = build_pg_staging_db_name(&exact_49, "_db2worm_stage");
        assert_eq!(exact_res.len(), 63);
        assert_eq!(exact_res, format!("{exact_49}_db2worm_stage"));

        let long_a = format!("{}_alpha", "x".repeat(55));
        let long_b = format!("{}_beta!", "x".repeat(55));
        let st_a = build_pg_staging_db_name(&long_a, "_db2worm_stage");
        let st_b = build_pg_staging_db_name(&long_b, "_db2worm_stage");
        assert_eq!(st_a, format!("{}_75583854_db2worm_stage", "x".repeat(40)));
        assert!(st_b.len() == 63 && st_b.ends_with("_db2worm_stage"));
        assert_ne!(st_a, st_b);
        // Byte 40 lands inside a 2-byte UTF-8 char ('ä'), exercising char-boundary walkback (`cut -= 1`).
        let utf8_long = format!("a{}", "ä".repeat(30));
        let st_u = build_pg_staging_db_name(&utf8_long, "_db2worm_stage");
        assert_eq!(st_u.len(), 62);
        assert!(st_u.ends_with("_db2worm_stage"));

        // 6. render_pg_pitr_auto_conf (POSIX with quote + GUC backslash escape, fractional seconds, root `/`, Windows, errors)
        let frac_ts = utc(2, 15) + chrono::Duration::milliseconds(900);
        let posix =
            render_pg_pitr_auto_conf("/var/tmp/o'brien/wal/", 2, Some(frac_ts), false).unwrap();
        assert!(
            posix.contains(r"restore_command = 'cp ''/var/tmp/o''\\''''brien/wal/%f'' ''%p'''")
        );
        assert!(posix.contains("recovery_target_timeline = '2'"));
        assert!(posix.contains("recovery_target_time = '2026-12-16 02:15:00.900+00'"));
        assert!(posix.contains("recovery_target_inclusive = 'true'"));
        assert!(posix.contains("recovery_target_action = 'promote'"));

        let root_posix = render_pg_pitr_auto_conf("/", 1, None, false).unwrap();
        assert!(root_posix.contains("restore_command = 'cp ''/%f'' ''%p'''"));
        assert!(!root_posix.contains("recovery_target_time ="));

        // 7. parse_pg_archive_filename (WAL segment, .backup history, .history timeline, invalid)
        let wal_k = parse_pg_archive_filename("000000010000000a000000fe").unwrap();
        assert_eq!(wal_k.timeline_id(), 1);
        assert_eq!(wal_k.canonical_name(), "000000010000000A000000FE");
        assert!(matches!(wal_k, PgArchiveFileKind::WalSegment { .. }));

        let hist_k = parse_pg_archive_filename("00000002.history").unwrap();
        assert_eq!(hist_k.timeline_id(), 2);
        assert_eq!(hist_k.canonical_name(), "00000002.history");
        assert!(matches!(hist_k, PgArchiveFileKind::TimelineHistory { .. }));

        let bkp_k = parse_pg_archive_filename("0000000100001234000055cd.007c9330.backup").unwrap();
        assert_eq!(bkp_k.timeline_id(), 1);
        assert_eq!(
            bkp_k.canonical_name(),
            "0000000100001234000055CD.007C9330.backup"
        );
        assert!(matches!(bkp_k, PgArchiveFileKind::BackupHistory { .. }));

        for bad_f in [
            "000000000000000000000001",
            "00000000.history",
            "0002.history",
            "0000000Z.history",
            "0000000000001234000055CD.007C9330.backup",
            "0000000100001234000055CD.007C.backup",
            "0000000100001234000055CD.007C933Z.backup",
            "0000000100001234000055CD.backup",
            "../00000001.history",
        ] {
            assert!(
                parse_pg_archive_filename(bad_f).is_err(),
                "expected archive filename {bad_f:?} to fail"
            );
        }

        // 8. parse_pg_wal_segment_size_bytes
        assert_eq!(
            parse_pg_wal_segment_size_bytes("16777216\n"),
            Some(16 * 1024 * 1024)
        );
        assert_eq!(
            parse_pg_wal_segment_size_bytes("67108864"),
            Some(64 * 1024 * 1024)
        );
        assert_eq!(
            parse_pg_wal_segment_size_bytes("1048576"),
            Some(1024 * 1024)
        );
        assert_eq!(
            parse_pg_wal_segment_size_bytes("1073741824"),
            Some(1024 * 1024 * 1024)
        );
        for bad_sz in ["0", "524288", "3145728", "2147483648", "16MB", ""] {
            assert_eq!(
                parse_pg_wal_segment_size_bytes(bad_sz),
                None,
                "expected segsize {bad_sz:?} to be rejected"
            );
        }

        let win = render_pg_pitr_auto_conf("C:/O'Brien/wal/", 1, None, true).unwrap();
        assert!(win.contains(r#"restore_command = 'copy "C:\\O''Brien\\wal\\%f" "%p"'"#));

        assert!(render_pg_pitr_auto_conf("/tmp/wal", 0, None, false).is_err());
        assert!(render_pg_pitr_auto_conf("   ", 1, None, false).is_err());
        assert!(render_pg_pitr_auto_conf("/tmp/bad\nline", 1, None, false).is_err());
        assert!(render_pg_pitr_auto_conf("/tmp/bad\rline", 1, None, false).is_err());
        assert!(render_pg_pitr_auto_conf("/tmp/bad\0line", 1, None, false).is_err());
        for bad_win in [
            r#"C:\bad"dir"#,
            r"C:\bad&dir",
            r"C:\bad|dir",
            r"C:\bad<dir",
            r"C:\bad>dir",
            r"C:\bad^dir",
            r"C:\bad%dir",
            r"C:\bad!dir",
        ] {
            assert!(render_pg_pitr_auto_conf(bad_win, 1, None, true).is_err());
        }
    }

    fn wal(name: &str, minute: u32, commit: Option<u32>, id: Option<u64>) -> PgWalSegmentInfo {
        PgWalSegmentInfo {
            file_name: name.to_string(),
            path: format!("{name}@{minute}"),
            archived_at_utc: utc(2, minute),
            last_commit_utc: commit.map(|m| utc(2, m)),
            system_identifier: id,
            wal_commits_inspected: true,
        }
    }

    fn one_segment_base(id: Option<u64>) -> PgBaseBackupInfo {
        PgBaseBackupInfo {
            backup_id: "base".to_string(),
            path: "base".to_string(),
            timeline_id: 1,
            start_wal: "000000010000000000000001".to_string(),
            stop_wal: "000000010000000000000001".to_string(),
            finished_at_utc: utc(2, 0),
            verified: true,
            system_identifier: id,
        }
    }

    #[test]
    fn hotspare_write_mark_is_parsed_strictly() {
        let mark = PgWriteMark {
            writes: 42,
            state: "1797800000.5/- schema=0f".to_string(),
        };
        let comment = format!("{PG_HOTSPARE_LIVE_COMMENT_MARKER} {mark}\n");
        assert_eq!(parse_pg_hotspare_write_mark(&comment), Some(mark.clone()));
        assert_eq!(
            parse_pg_hotspare_slot_state(&comment),
            PgHotspareSlotState::OtherExisting
        );
        // During a swap the previous database keeps its mark next to the recovery marker.
        let displaced = format!("{PG_HOTSPARE_SWAP_OLD_COMMENT_MARKER} {mark}");
        assert_eq!(parse_pg_hotspare_write_mark(&displaced), Some(mark.clone()));
        assert_eq!(
            parse_pg_hotspare_slot_state(&displaced),
            PgHotspareSlotState::ManagedSwapOld
        );
        // A marked staging database is a leftover. A live mirror with the staging name is not.
        let staged = format!("{PG_RESTORE_TEST_COMMENT_MARKER} {mark}");
        assert_eq!(parse_pg_hotspare_write_mark(&staged), Some(mark));
        assert_eq!(
            parse_pg_hotspare_slot_state(&staged),
            PgHotspareSlotState::ManagedStage
        );
        for other in [
            "",
            "FOREIGN",
            "DB2WORM_MANAGED_HOTSPARE_OLD",
            "writes=42 stats=1/2",
            "DB2WORM_MANAGED_HOTSPARE writes=42",
            "DB2WORM_MANAGED_HOTSPARE writes=x stats=1/2",
        ] {
            assert_eq!(parse_pg_hotspare_write_mark(other), None);
        }
    }

    #[test]
    fn an_older_base_backup_is_used_when_wal_of_the_newest_is_missing() {
        let mut newest = one_segment_base(None);
        newest.backup_id = "newest".to_string();
        newest.start_wal = "000000010000000000000004".to_string();
        newest.stop_wal = "000000010000000000000006".to_string();
        newest.finished_at_utc = utc(2, 5);
        let bases = [one_segment_base(None), newest];
        let mut wals = vec![
            wal("000000010000000000000001", 0, None, None),
            wal("000000010000000000000002", 10, Some(10), None),
            wal("000000010000000000000003", 20, Some(20), None),
        ];
        let plan = resolve_pg_pitr_chain(&bases, &wals, Some(utc(2, 15))).unwrap();
        assert_eq!(plan.base_backup.backup_id, "base");

        // "Latest" never falls back silently, although the older base has a complete chain.
        let Err(err) = resolve_pg_pitr_chain(&bases, &wals, None) else {
            panic!("the newest base backup is incomplete");
        };
        assert!(
            err.to_string().contains("000000010000000000000004"),
            "{err}"
        );

        // If no base reaches the time, the error is about the newest one.
        wals.remove(1);
        let Err(PgError::WalGapDetected { expected, .. }) =
            resolve_pg_pitr_chain(&bases, &wals, Some(utc(2, 15)))
        else {
            panic!("a gap was expected");
        };
        assert!(expected.ends_with("04"), "{expected}");
    }

    #[test]
    fn all_segments_that_end_at_the_target_time_are_replayed() {
        let wals = [
            wal("000000010000000000000001", 0, None, None),
            wal("000000010000000000000002", 10, Some(10), None),
            wal("000000010000000000000003", 10, Some(10), None),
            wal("000000010000000000000004", 20, None, None),
        ];
        let plan =
            resolve_pg_pitr_chain(&[one_segment_base(None)], &wals, Some(utc(2, 10))).unwrap();
        assert_eq!(plan.wal_segments.len(), 3);
        assert!(plan.target_utc.is_none());
    }

    #[test]
    fn a_gap_behind_an_unread_segment_is_reported() {
        let mut wals = [
            wal("000000010000000000000001", 0, None, None),
            wal("000000010000000000000002", 10, Some(10), None),
            wal("000000010000000000000004", 20, Some(20), None),
        ];
        wals[1].wal_commits_inspected = false;
        assert!(matches!(
            resolve_pg_pitr_chain(&[one_segment_base(None)], &wals, Some(utc(2, 10))),
            Err(PgError::WalGapDetected { .. })
        ));
    }

    #[test]
    fn pitr_target_needs_a_later_commit_or_a_full_replay() {
        let base = [one_segment_base(None)];
        let mut wals = vec![
            wal("000000010000000000000001", 0, None, None),
            wal("000000010000000000000002", 10, Some(10), None),
            wal("000000010000000000000003", 20, None, None),
            wal("000000010000000000000004", 30, Some(30), None),
        ];
        // The later commit is two segments away: all of them are needed for PostgreSQL to stop.
        let plan = resolve_pg_pitr_chain(&base, &wals, Some(utc(2, 10))).unwrap();
        assert_eq!(plan.wal_segments.len(), 4);
        assert_eq!(plan.target_utc, Some(utc(2, 10)));

        // Target between two commits.
        let plan = resolve_pg_pitr_chain(&base, &wals, Some(utc(2, 15))).unwrap();
        assert_eq!(plan.wal_segments.len(), 4);
        assert_eq!(plan.target_utc, Some(utc(2, 15)));

        // Target equals the last archived commit: replay all WAL, never render a target.
        let plan = resolve_pg_pitr_chain(&base, &wals, Some(utc(2, 30))).unwrap();
        assert_eq!(plan.wal_segments.len(), 4);
        assert!(plan.target_utc.is_none());
        assert_eq!(plan.covered_until_utc, utc(2, 30));

        // An unread segment may hide a later commit: keep the target and stage all WAL.
        for unread in 0..wals.len() {
            let mut wals = wals.clone();
            wals.push(wal("000000010000000000000005", 40, None, None));
            wals[unread].wal_commits_inspected = false;
            let plan = resolve_pg_pitr_chain(&base, &wals, Some(utc(2, 30))).unwrap();
            assert_eq!(plan.target_utc, Some(utc(2, 30)));
            assert_eq!(plan.wal_segments.len(), 5);
        }

        // Idle segments behind the target add nothing.
        let mut idle = wals.clone();
        idle.push(wal("000000010000000000000005", 40, None, None));
        idle.push(wal("000000010000000000000006", 50, None, None));
        let plan = resolve_pg_pitr_chain(&base, &idle, Some(utc(2, 30))).unwrap();
        assert_eq!(plan.wal_segments.len(), 4);

        // A gap behind the segment that reaches the target is no error for this target.
        wals.remove(2);
        let plan = resolve_pg_pitr_chain(&base, &wals, Some(utc(2, 10))).unwrap();
        assert_eq!(plan.wal_segments.len(), 2);
        assert!(plan.target_utc.is_none());
        assert!(matches!(
            resolve_pg_pitr_chain(&base, &wals, Some(utc(2, 15))),
            Err(PgError::WalGapDetected { .. })
        ));

        // Same for a target at the base backup's end without any later commit.
        let plan = resolve_pg_pitr_chain(&base, &wals[..1], Some(utc(2, 0))).unwrap();
        assert_eq!(plan.wal_segments.len(), 1);
        assert!(plan.target_utc.is_none());
    }

    #[test]
    fn idle_segments_count_as_current_but_delayed_commits_do_not() {
        let base = [one_segment_base(None)];
        let mut wals = vec![
            wal("000000010000000000000001", 0, None, None),
            wal("000000010000000000000002", 40, Some(10), None),
        ];
        let delayed = resolve_pg_pitr_chain(&base, &wals, None).unwrap();
        assert_eq!(delayed.archive_current_until_utc(), utc(2, 10));
        wals.push(wal("000000010000000000000003", 50, None, None));
        wals[2].wal_commits_inspected = false;
        let unread = resolve_pg_pitr_chain(&base, &wals, None).unwrap();
        assert_eq!(unread.archive_current_until_utc(), utc(2, 10));
        wals[2].wal_commits_inspected = true;
        let idle = resolve_pg_pitr_chain(&base, &wals, None).unwrap();
        assert_eq!(idle.covered_until_utc, utc(2, 10));
        assert_eq!(idle.archive_current_until_utc(), utc(2, 50));
        wals[2].last_commit_utc = Some(utc(2, 45));
        let busy = resolve_pg_pitr_chain(&base, &wals, None).unwrap();
        assert_eq!(busy.archive_current_until_utc(), utc(2, 45));
    }

    #[test]
    fn reinitialised_cluster_and_new_timeline_are_kept_apart() {
        let seg1 = "000000010000000000000001";
        let seg2 = "000000010000000000000002";
        assert!(pg_system_identifiers_compatible(None, Some(1)));
        assert!(pg_system_identifiers_compatible(Some(1), None));
        assert!(pg_system_identifiers_compatible(Some(1), Some(1)));
        assert!(!pg_system_identifiers_compatible(Some(1), Some(2)));

        // Cluster 2 repeats the names of cluster 1; each base only uses its own WAL.
        let wals = vec![
            wal(seg1, 0, None, Some(1)),
            wal(seg2, 5, Some(5), Some(1)),
            wal(seg1, 20, None, Some(2)),
            wal(seg2, 25, Some(25), Some(2)),
        ];
        let old = resolve_pg_pitr_chain(&[one_segment_base(Some(1))], &wals, None).unwrap();
        assert_eq!(old.covered_until_utc, utc(2, 5));
        assert_eq!(old.wal_segments[0].path, format!("{seg1}@0"));
        let new = resolve_pg_pitr_chain(&[one_segment_base(Some(2))], &wals, None).unwrap();
        assert_eq!(new.covered_until_utc, utc(2, 25));

        // An exact match wins over WAL without identifier, in any order; among equals the last wins.
        for mixed in [
            [wal(seg1, 1, None, None), wal(seg1, 2, None, Some(1))],
            [wal(seg1, 2, None, Some(1)), wal(seg1, 1, None, None)],
            [wal(seg1, 1, None, Some(1)), wal(seg1, 2, None, Some(1))],
        ] {
            let plan = resolve_pg_pitr_chain(&[one_segment_base(Some(1))], &mixed, None).unwrap();
            assert_eq!(plan.wal_segments[0].path, format!("{seg1}@2"));
        }

        // WAL without a matching base backup is reported, WAL older than the base is not.
        let base = [one_segment_base(Some(1))];
        assert_eq!(
            find_unanchored_pg_wal(&base, &wals).map(|w| w.path.clone()),
            Some(format!("{seg2}@25"))
        );
        assert!(find_unanchored_pg_wal(&base, &wals[..2]).is_none());
        assert!(find_unanchored_pg_wal(&[], &wals).is_none());
        let new_timeline = "000000020000000000000003";
        let tl2 = [wal(seg1, 0, None, None), wal(new_timeline, 9, None, None)];
        assert_eq!(
            find_unanchored_pg_wal(&base, &tl2).map(|w| w.file_name.as_str()),
            Some(new_timeline)
        );
        assert!(find_unanchored_pg_wal(&base, &[wal(new_timeline, 0, None, None)]).is_none());
        let best = resolve_pg_best_reachable_chain(&base, &tl2, None).unwrap();
        assert!(best.limitation.is_some_and(|l| l.contains(new_timeline)));
        let best = resolve_pg_best_reachable_chain(&base, &tl2, Some(utc(2, 0))).unwrap();
        assert!(best.limitation.is_none());
    }

    #[test]
    fn partial_segments_are_recognised_and_restored_copies_do_not_archive() {
        let kind = parse_pg_archive_filename("00000001000000000000000a.partial").unwrap();
        assert_eq!(
            kind,
            PgArchiveFileKind::PartialSegment {
                timeline_id: 1,
                canonical_name: "00000001000000000000000A.partial".to_string(),
            }
        );
        assert_eq!(kind.timeline_id(), 1);
        assert_eq!(kind.canonical_name(), "00000001000000000000000A.partial");
        assert!(parse_pg_archive_filename("00000000000000000000000A.partial").is_err());
        assert!(parse_pg_archive_filename("0000000A.partial").is_err());

        let conf = render_pg_pitr_auto_conf("/wal", 1, None, false).unwrap();
        assert!(conf.lines().any(|l| l == "archive_mode = 'off'"));
    }

    #[test]
    fn dump_definition_and_role_errors_are_parsed_strictly() {
        let sql = "SET x = 1;\nCREATE DATABASE \"my shop\" WITH TEMPLATE = template0 ENCODING = 'LATIN1' LOCALE_PROVIDER = libc LOCALE = 'de_DE.ISO-8859-1';\nALTER DATABASE \"my shop\" OWNER TO \"app owner\";\n";
        let def = parse_pg_dump_database_definition(sql);
        assert_eq!(
            def.create_options.as_deref(),
            Some(
                "TEMPLATE = template0 ENCODING = 'LATIN1' LOCALE_PROVIDER = libc LOCALE = 'de_DE.ISO-8859-1'"
            )
        );
        assert_eq!(def.owner.as_deref(), Some("\"app owner\""));
        for bad in [
            "CREATE DATABASE x WITH TEMPLATE = template0 ENCODING = 'U'; DROP DATABASE y;",
            "CREATE DATABASE x WITH TEMPLATE = template0",
            "ALTER DATABASE x OWNER TO a; DROP DATABASE y;",
            "ALTER DATABASE x OWNER TO \"a\"b\";",
            "ALTER DATABASE x OWNER TO \"\";",
            "ALTER TABLE x OWNER TO y;",
        ] {
            assert_eq!(
                parse_pg_dump_database_definition(bad),
                PgDumpDatabaseDefinition::default(),
                "{bad}"
            );
        }

        let failed = |stderr: &str| PgError::CommandFailed {
            tool: "pg_restore".to_string(),
            code: Some(1),
            stderr: stderr.to_string(),
        };
        for role_error in [
            "ERROR:  role \"app\" does not exist",
            "ERROR:  must be able to SET ROLE \"app\"",
            "ERROR:  must be member of role \"app\"",
            "ERROR:  must be owner of table t",
            "ERROR:  must be superuser to do this",
            "ERROR:  permission denied for schema public",
        ] {
            assert!(is_pg_role_error(&failed(role_error)), "{role_error}");
        }
        for other in [
            "ERROR:  type \"x\" does not exist",
            "ERROR:  role \"x\" is fine",
        ] {
            assert!(!is_pg_role_error(&failed(other)), "{other}");
        }
        assert!(!is_pg_role_error(&PgError::NoBaseBackupFound));

        let cfg = PgConfig::new("localhost", 5432, "postgres", None);
        let keep =
            build_pg_restore_live_args(&cfg, "db", Path::new("/tmp/x.dump"), PgOwnership::Keep);
        assert!(
            !keep
                .iter()
                .any(|a| a.starts_with("--no-owner") || a == "--no-privileges")
        );
        assert!(keep.contains(&"--exit-on-error".to_string()));
    }
}
