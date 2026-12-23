use std::fmt::Write as _;

use chrono::{DateTime, Utc};

use crate::standby::StandbyStateStore;
use crate::status::DaemonStatusReport;

/// Content-Type required by Prometheus / OpenMetrics text exposition scrapers.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Escapes a Prometheus label value per the text exposition specification (`\`, `"`, `\n`, `\r`).
#[must_use]
pub fn escape_prometheus_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

/// Renders read-only Prometheus / OpenMetrics exposition text from a [`DaemonStatusReport`],
/// optional [`StandbyStateStore`], and live coordinator job counters (zero external crates,
/// zero secret values).
#[must_use]
pub fn render_prometheus_metrics(
    report: &DaemonStatusReport,
    standby_store: Option<&StandbyStateStore>,
    running_jobs: usize,
    queued_jobs: usize,
    now_utc: DateTime<Utc>,
) -> String {
    let mut out = String::with_capacity(4096);

    let _ = writeln!(
        out,
        "# HELP db2worm_up 1 if the DB2WORM daemon is serving metrics."
    );
    let _ = writeln!(out, "# TYPE db2worm_up gauge");
    let _ = writeln!(out, "db2worm_up 1");

    let _ = writeln!(
        out,
        "# HELP db2worm_build_info Static build and runtime metadata for DB2WORM."
    );
    let _ = writeln!(out, "# TYPE db2worm_build_info gauge");
    let _ = writeln!(
        out,
        "db2worm_build_info{{version=\"{}\",role=\"{}\",mode=\"{}\",network_profile=\"{}\"}} 1",
        escape_prometheus_label(env!("CARGO_PKG_VERSION")),
        escape_prometheus_label(&report.server_role),
        escape_prometheus_label(&report.mode),
        escape_prometheus_label(&report.network_profile),
    );

    let _ = writeln!(
        out,
        "# HELP db2worm_storage_used_bytes Active cataloged archive bytes stored on the WORM target."
    );
    let _ = writeln!(out, "# TYPE db2worm_storage_used_bytes gauge");
    let _ = writeln!(
        out,
        "db2worm_storage_used_bytes {}",
        report.storage_used_bytes
    );

    let _ = writeln!(
        out,
        "# HELP db2worm_storage_quota_bytes Configured WORM storage quota in bytes."
    );
    let _ = writeln!(out, "# TYPE db2worm_storage_quota_bytes gauge");
    let _ = writeln!(
        out,
        "db2worm_storage_quota_bytes {}",
        report.storage_quota_bytes
    );

    let usage_ratio = if report.storage_quota_bytes > 0 {
        (report.storage_used_bytes as f64 / report.storage_quota_bytes as f64).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let _ = writeln!(
        out,
        "# HELP db2worm_storage_usage_ratio Ratio of used WORM storage bytes to configured quota (0..1)."
    );
    let _ = writeln!(out, "# TYPE db2worm_storage_usage_ratio gauge");
    let _ = writeln!(out, "db2worm_storage_usage_ratio {usage_ratio:.6}");

    let _ = writeln!(
        out,
        "# HELP db2worm_worm_locked_estimate_bytes Estimated steady-state bytes locked under WORM retention."
    );
    let _ = writeln!(out, "# TYPE db2worm_worm_locked_estimate_bytes gauge");
    let _ = writeln!(
        out,
        "db2worm_worm_locked_estimate_bytes {}",
        report.worm_locked_estimate_bytes
    );

    let _ = writeln!(
        out,
        "# HELP db2worm_backups_active_total Number of active backup archives recorded in the local catalog."
    );
    let _ = writeln!(out, "# TYPE db2worm_backups_active_total gauge");
    let _ = writeln!(
        out,
        "db2worm_backups_active_total {}",
        report.active_backup_count
    );

    let _ = writeln!(
        out,
        "# HELP db2worm_pending_uploads Number of locally staged archives awaiting WORM upload replay."
    );
    let _ = writeln!(out, "# TYPE db2worm_pending_uploads gauge");
    let _ = writeln!(out, "db2worm_pending_uploads {}", report.pending_uploads);

    let _ = writeln!(
        out,
        "# HELP db2worm_jobs_running Number of currently running background backup/restore jobs."
    );
    let _ = writeln!(out, "# TYPE db2worm_jobs_running gauge");
    let _ = writeln!(out, "db2worm_jobs_running {running_jobs}");

    let _ = writeln!(
        out,
        "# HELP db2worm_jobs_queued Number of queued background backup/restore jobs."
    );
    let _ = writeln!(out, "# TYPE db2worm_jobs_queued gauge");
    let _ = writeln!(out, "db2worm_jobs_queued {queued_jobs}");

    let standby_state_failed = report.standby_state_error.is_some();
    let _ = writeln!(
        out,
        "# HELP db2worm_standby_state_load_error 1 if standby_state.json could not be read or parsed, 0 otherwise."
    );
    let _ = writeln!(out, "# TYPE db2worm_standby_state_load_error gauge");
    let _ = writeln!(
        out,
        "db2worm_standby_state_load_error {}",
        u8::from(standby_state_failed)
    );

    if !standby_state_failed {
        let _ = writeln!(
            out,
            "# HELP db2worm_standby_tasks_synced Number of warm-standby database mirrors currently healthy and synced."
        );
        let _ = writeln!(out, "# TYPE db2worm_standby_tasks_synced gauge");
        let _ = writeln!(
            out,
            "db2worm_standby_tasks_synced {}",
            report.standby_synced_count
        );
    }

    let _ = writeln!(
        out,
        "# HELP db2worm_standby_tasks_error Number of warm-standby database mirrors reporting sync, CHECKDB, or state-load errors."
    );
    let _ = writeln!(out, "# TYPE db2worm_standby_tasks_error gauge");
    let _ = writeln!(
        out,
        "db2worm_standby_tasks_error {}",
        if standby_state_failed {
            report.standby_error_count.max(1)
        } else {
            report.standby_error_count
        }
    );

    if !report.databases.is_empty() {
        let _ = writeln!(
            out,
            "# HELP db2worm_database_backups Active backup count per database."
        );
        let _ = writeln!(out, "# TYPE db2worm_database_backups gauge");
        for db in &report.databases {
            let labels = db_labels(
                &db.database_name,
                &db.engine,
                db.source_id.as_deref().unwrap_or(""),
            );
            let _ = writeln!(
                out,
                "db2worm_database_backups{{{labels}}} {}",
                db.backup_count
            );
        }

        let has_any_tier = report.databases.iter().any(|d| {
            d.latest_full_utc.is_some() || d.latest_diff_utc.is_some() || d.latest_log_utc.is_some()
        });
        if has_any_tier {
            let _ = writeln!(
                out,
                "# HELP db2worm_database_last_backup_timestamp_seconds Unix timestamp of the latest backup per database and tier."
            );
            let _ = writeln!(
                out,
                "# TYPE db2worm_database_last_backup_timestamp_seconds gauge"
            );
            for db in &report.databases {
                let labels = db_labels(
                    &db.database_name,
                    &db.engine,
                    db.source_id.as_deref().unwrap_or(""),
                );
                for (tier, ts) in [
                    ("full", db.latest_full_utc),
                    ("diff", db.latest_diff_utc),
                    ("log", db.latest_log_utc),
                ] {
                    if let Some(dt) = ts {
                        let _ = writeln!(
                            out,
                            "db2worm_database_last_backup_timestamp_seconds{{{labels},tier=\"{tier}\"}} {}",
                            dt.timestamp()
                        );
                    }
                }
            }
        }

        if report
            .databases
            .iter()
            .any(|d| d.recoverable_until_utc.is_some())
        {
            let _ = writeln!(
                out,
                "# HELP db2worm_database_recoverable_until_timestamp_seconds Latest verified recoverable point-in-time Unix timestamp per database."
            );
            let _ = writeln!(
                out,
                "# TYPE db2worm_database_recoverable_until_timestamp_seconds gauge"
            );
            for db in &report.databases {
                if let Some(rec) = db.recoverable_until_utc {
                    let labels = db_labels(
                        &db.database_name,
                        &db.engine,
                        db.source_id.as_deref().unwrap_or(""),
                    );
                    let _ = writeln!(
                        out,
                        "db2worm_database_recoverable_until_timestamp_seconds{{{labels}}} {}",
                        rec.timestamp()
                    );
                }
            }

            let _ = writeln!(
                out,
                "# HELP db2worm_database_rpo_lag_seconds Age in seconds since the latest verified recoverable point per database."
            );
            let _ = writeln!(out, "# TYPE db2worm_database_rpo_lag_seconds gauge");
            for db in &report.databases {
                if let Some(rec) = db.recoverable_until_utc {
                    let labels = db_labels(
                        &db.database_name,
                        &db.engine,
                        db.source_id.as_deref().unwrap_or(""),
                    );
                    let lag = (now_utc - rec).num_seconds().max(0);
                    let _ = writeln!(out, "db2worm_database_rpo_lag_seconds{{{labels}}} {lag}");
                }
            }
        }

        if report
            .databases
            .iter()
            .any(|d| d.worm_lock_until_utc.is_some())
        {
            let _ = writeln!(
                out,
                "# HELP db2worm_database_worm_lock_until_timestamp_seconds Earliest exact per-object WORM lock expiry Unix timestamp across the active recovery chain per database."
            );
            let _ = writeln!(
                out,
                "# TYPE db2worm_database_worm_lock_until_timestamp_seconds gauge"
            );
            for db in &report.databases {
                if let Some(lock_until) = db.worm_lock_until_utc {
                    let labels = db_labels(
                        &db.database_name,
                        &db.engine,
                        db.source_id.as_deref().unwrap_or(""),
                    );
                    let _ = writeln!(
                        out,
                        "db2worm_database_worm_lock_until_timestamp_seconds{{{labels}}} {}",
                        lock_until.timestamp()
                    );
                }
            }
        }
    }

    if let Some(ref rt) = report.last_restore_test {
        let db_esc = escape_prometheus_label(&rt.database_name);
        let _ = writeln!(
            out,
            "# HELP db2worm_last_restore_test_passed 1 if the most recent automated restore test passed, 0 otherwise."
        );
        let _ = writeln!(out, "# TYPE db2worm_last_restore_test_passed gauge");
        let _ = writeln!(
            out,
            "db2worm_last_restore_test_passed{{database=\"{db_esc}\"}} {}",
            u8::from(rt.passed)
        );

        let _ = writeln!(
            out,
            "# HELP db2worm_last_restore_test_checkdb_passed 1 if CHECKDB / integrity check passed in the last restore test."
        );
        let _ = writeln!(out, "# TYPE db2worm_last_restore_test_checkdb_passed gauge");
        let _ = writeln!(
            out,
            "db2worm_last_restore_test_checkdb_passed{{database=\"{db_esc}\"}} {}",
            u8::from(rt.checkdb_passed)
        );

        let _ = writeln!(
            out,
            "# HELP db2worm_last_restore_test_timestamp_seconds Unix timestamp of the last automated restore test."
        );
        let _ = writeln!(
            out,
            "# TYPE db2worm_last_restore_test_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "db2worm_last_restore_test_timestamp_seconds{{database=\"{db_esc}\"}} {}",
            rt.tested_at_utc.timestamp()
        );

        let _ = writeln!(
            out,
            "# HELP db2worm_last_restore_test_duration_seconds Duration in seconds of the last automated restore test."
        );
        let _ = writeln!(
            out,
            "# TYPE db2worm_last_restore_test_duration_seconds gauge"
        );
        let _ = writeln!(
            out,
            "db2worm_last_restore_test_duration_seconds{{database=\"{db_esc}\"}} {}",
            rt.duration_secs
        );
    }

    if !standby_state_failed
        && let Some(store) = standby_store
        && !store.entries.is_empty()
    {
        if store
            .entries
            .values()
            .any(|e| e.last_checkdb_passed.is_some())
        {
            let _ = writeln!(
                out,
                "# HELP db2worm_standby_checkdb_passed 1 if the last isolated CHECKDB on a warm-standby mirror passed."
            );
            let _ = writeln!(out, "# TYPE db2worm_standby_checkdb_passed gauge");
            for e in store.entries.values() {
                if let Some(passed) = e.last_checkdb_passed {
                    let _ = writeln!(
                        out,
                        "db2worm_standby_checkdb_passed{{task=\"{}\",source_database=\"{}\",target_database=\"{}\"}} {}",
                        escape_prometheus_label(&e.task_id),
                        escape_prometheus_label(&e.source_database),
                        escape_prometheus_label(&e.target_database),
                        u8::from(passed),
                    );
                }
            }
        }
        if store
            .entries
            .values()
            .any(|e| e.covered_until_utc.is_some())
        {
            let _ = writeln!(
                out,
                "# HELP db2worm_standby_covered_until_timestamp_seconds Latest backup timestamp applied to a warm-standby mirror."
            );
            let _ = writeln!(
                out,
                "# TYPE db2worm_standby_covered_until_timestamp_seconds gauge"
            );
            for e in store.entries.values() {
                if let Some(cov) = e.covered_until_utc {
                    let _ = writeln!(
                        out,
                        "db2worm_standby_covered_until_timestamp_seconds{{task=\"{}\",source_database=\"{}\",target_database=\"{}\"}} {}",
                        escape_prometheus_label(&e.task_id),
                        escape_prometheus_label(&e.source_database),
                        escape_prometheus_label(&e.target_database),
                        cov.timestamp(),
                    );
                }
            }
        }
    }

    if let Some(ref ws) = report.watcher_status {
        let _ = writeln!(
            out,
            "# HELP db2worm_watcher_healthy 1 if the optional db2worm-watch NAS / S3 auditor reported healthy."
        );
        let _ = writeln!(out, "# TYPE db2worm_watcher_healthy gauge");
        let _ = writeln!(out, "db2worm_watcher_healthy {}", u8::from(ws.healthy));

        let _ = writeln!(
            out,
            "# HELP db2worm_watcher_problems_total Active audit problems reported by db2worm-watch."
        );
        let _ = writeln!(out, "# TYPE db2worm_watcher_problems_total gauge");
        let _ = writeln!(out, "db2worm_watcher_problems_total {}", ws.problems.len());

        let _ = writeln!(
            out,
            "# HELP db2worm_watcher_manifests_total Total manifests audited by db2worm-watch."
        );
        let _ = writeln!(out, "# TYPE db2worm_watcher_manifests_total gauge");
        let _ = writeln!(
            out,
            "db2worm_watcher_manifests_total {}",
            ws.manifests_total
        );

        let _ = writeln!(
            out,
            "# HELP db2worm_watcher_worm_immutable_archives Archives actively verified as immutable/WORM-locked by db2worm-watch."
        );
        let _ = writeln!(out, "# TYPE db2worm_watcher_worm_immutable_archives gauge");
        let _ = writeln!(
            out,
            "db2worm_watcher_worm_immutable_archives {}",
            ws.worm_immutable_archives
        );

        let _ = writeln!(
            out,
            "# HELP db2worm_watcher_orphaned_archives Orphaned archives without manifests found by db2worm-watch."
        );
        let _ = writeln!(out, "# TYPE db2worm_watcher_orphaned_archives gauge");
        let _ = writeln!(
            out,
            "db2worm_watcher_orphaned_archives {}",
            ws.orphaned_archives
        );

        let _ = writeln!(
            out,
            "# HELP db2worm_watcher_degraded_sidecars Degraded LZLab recovery sidecars detected by db2worm-watch."
        );
        let _ = writeln!(out, "# TYPE db2worm_watcher_degraded_sidecars gauge");
        let _ = writeln!(
            out,
            "db2worm_watcher_degraded_sidecars {}",
            ws.degraded_sidecars
        );

        let _ = writeln!(
            out,
            "# HELP db2worm_watcher_last_check_timestamp_seconds Unix timestamp of the last db2worm-watch audit pass."
        );
        let _ = writeln!(
            out,
            "# TYPE db2worm_watcher_last_check_timestamp_seconds gauge"
        );
        let _ = writeln!(
            out,
            "db2worm_watcher_last_check_timestamp_seconds {}",
            ws.checked_at_utc.timestamp()
        );

        if let Some(oldest) = ws.oldest_check_at_utc {
            let _ = writeln!(
                out,
                "# HELP db2worm_watcher_oldest_content_check_timestamp_seconds Unix timestamp of the oldest last checksum check of all archives."
            );
            let _ = writeln!(
                out,
                "# TYPE db2worm_watcher_oldest_content_check_timestamp_seconds gauge"
            );
            let _ = writeln!(
                out,
                "db2worm_watcher_oldest_content_check_timestamp_seconds {}",
                oldest.timestamp()
            );
        }
    }

    out
}

fn db_labels(database: &str, engine: &str, source_id: &str) -> String {
    format!(
        "database=\"{}\",engine=\"{}\",source_id=\"{}\"",
        escape_prometheus_label(database),
        escape_prometheus_label(engine),
        escape_prometheus_label(source_id),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use chrono::TimeZone;
    use db2worm_catalog::RestoreTestRecord;
    use db2worm_core::{DatabaseEngine, GIB, OperationId};

    use super::*;
    use crate::standby::StandbyDbState;
    use crate::status::{StatusDbRow, WatcherStatusSnapshot};

    #[test]
    fn prometheus_label_escaping_and_metrics_rendering_cover_all_families() {
        assert_eq!(escape_prometheus_label("a\"b\\c\nd\re"), "a\\\"b\\\\c\\nde");

        let now = Utc.with_ymd_and_hms(2026, 12, 21, 10, 0, 0).unwrap();
        let report = DaemonStatusReport {
            generated_at_utc: now,
            server_name: "sql01".to_string(),
            server_role: "backup_source".to_string(),
            mode: "PRODUCTION".to_string(),
            timezone: "Europe/Berlin".to_string(),
            bind_addr: "127.0.0.1:8742".to_string(),
            bind_scope: "loopback".to_string(),
            bind_policy_ok: true,
            bind_policy_error: None,
            network_profile: "tailscale_strict".to_string(),
            tailscale_require_direct: false,
            tailscale_link: None,
            admin_auth_source: "vault".to_string(),
            storage_target: "smb:\\\\nas\\worm".to_string(),
            storage_used_bytes: 250 * GIB,
            storage_quota_bytes: 1000 * GIB,
            storage_usage_percent: 25,
            worm_locked_estimate_bytes: 400 * GIB,
            smb_streaming: None,
            lzlab_in_use: false,
            active_backup_count: 14,
            configured_connections: 1,
            configured_jobs: 1,
            enabled_standby_tasks: 1,
            pending_uploads: 2,
            databases: vec![StatusDbRow {
                database_name: "erp\"prod".to_string(),
                source_id: Some("mssql:sql01:1433:-:erp".to_string()),
                engine: "MsSql".to_string(),
                backup_count: 14,
                latest_full_utc: Some(now - chrono::Duration::hours(6)),
                latest_diff_utc: Some(now - chrono::Duration::hours(2)),
                latest_log_utc: Some(now - chrono::Duration::minutes(5)),
                recoverable_until_utc: Some(now - chrono::Duration::minutes(5)),
                worm_lock_until_utc: Some(now + chrono::Duration::days(30)),
                pg_physical_pitr: false,
                worm_level: "Verified".to_string(),
            }],
            last_restore_test: Some(RestoreTestRecord {
                operation_id: OperationId::new(),
                database_name: "erp\"prod".to_string(),
                tested_at_utc: now - chrono::Duration::hours(1),
                target_point_in_time_utc: now - chrono::Duration::hours(1),
                duration_secs: 42,
                files_restored: 3,
                checkdb_passed: true,
                passed: true,
                summary: "ok".to_string(),
                source_id: None,
            }),
            standby_synced_count: 1,
            standby_error_count: 0,
            standby_state_error: None,
            latest_upload_benchmark: None,
            latest_compression_benchmark: None,
            s3_ca_cert_path: None,
            pg_physical_pitr_jobs: 0,
            config_history_snapshots: 2,
            watcher_status: Some(WatcherStatusSnapshot {
                checked_at_utc: now - chrono::Duration::minutes(10),
                manifests_total: 14,
                manifests_verified_now: 14,
                worm_readonly_archives: 0,
                worm_immutable_archives: 14,
                orphaned_archives: 1,
                degraded_sidecars: 0,
                oldest_check_at_utc: Some(now - chrono::Duration::hours(20)),
                contents_not_checked: false,
                total_used_bytes: 250 * GIB,
                problems: vec!["Orphaned archive".to_string()],
                healthy: false,
                alert_decision: "send_new_alert".to_string(),
            }),
            next_runs: vec![],
            health: crate::health_verdict::HealthVerdict {
                level: crate::health_verdict::HealthLevel::Ok,
                headline: String::new(),
                detail: String::new(),
                findings: vec![],
            },
        };

        let mut sb = StandbyStateStore::default();
        let mut entry = StandbyDbState::empty(
            "t1",
            "erp",
            "erp\"prod",
            "erp_standby",
            DatabaseEngine::MsSql,
        );
        entry.covered_until_utc = Some(now - chrono::Duration::minutes(10));
        entry.last_sync_utc = Some(now - chrono::Duration::minutes(8));
        entry.last_checkdb_utc = Some(now - chrono::Duration::hours(3));
        entry.last_checkdb_passed = Some(true);
        entry.last_checkdb_summary = Some("0 errors".to_string());
        entry.last_applied_steps = 2;
        sb.entries.insert("t1::erp".to_string(), entry);

        let text = render_prometheus_metrics(&report, Some(&sb), 1, 2, now);
        assert!(text.contains("db2worm_up 1"));
        assert!(text.contains("db2worm_standby_state_load_error 0"));
        assert!(text.contains("db2worm_standby_tasks_synced 1"));
        assert!(text.contains("db2worm_standby_tasks_error 0"));
        assert!(text.contains("db2worm_storage_usage_ratio 0.250000"));
        assert!(text.contains("db2worm_jobs_running 1"));
        assert!(text.contains("db2worm_jobs_queued 2"));
        assert!(text.contains("database=\"erp\\\"prod\""));
        assert!(text.contains("tier=\"full\""));
        assert!(text.contains("tier=\"diff\""));
        assert!(text.contains("tier=\"log\""));
        assert!(text.contains("db2worm_database_rpo_lag_seconds{"));
        assert!(text.contains("} 300\n"));
        let expected_lock_ts = (now + chrono::Duration::days(30)).timestamp();
        assert!(text.contains("db2worm_database_worm_lock_until_timestamp_seconds{"));
        assert!(text.contains(&format!("}} {expected_lock_ts}\n")));
        assert!(text.contains("db2worm_last_restore_test_passed{database=\"erp\\\"prod\"} 1"));
        assert!(text.contains("db2worm_standby_checkdb_passed{task=\"t1\""));
        assert!(text.contains("db2worm_standby_covered_until_timestamp_seconds{task=\"t1\""));
        assert!(text.contains("NAS / S3 auditor"));
        assert!(text.contains("db2worm_watcher_healthy 0"));
        assert!(text.contains("db2worm_watcher_problems_total 1"));
        assert!(text.contains("db2worm_watcher_worm_immutable_archives 14"));
        assert!(text.contains("db2worm_watcher_orphaned_archives 1"));
        assert!(text.contains(&format!(
            "db2worm_watcher_oldest_content_check_timestamp_seconds {}",
            (now - chrono::Duration::hours(20)).timestamp()
        )));

        // Zero-quota, corrupt standby_state.json & empty optional sections branch
        let mut minimal = report;
        minimal.storage_quota_bytes = 0;
        minimal.databases.clear();
        minimal.last_restore_test = None;
        minimal.watcher_status = None;
        minimal.standby_synced_count = 0;
        minimal.standby_error_count = 0;
        minimal.standby_state_error = Some("corrupt JSON".to_string());
        let min_text = render_prometheus_metrics(&minimal, None, 0, 0, now);
        assert!(min_text.contains("db2worm_storage_usage_ratio 0.000000"));
        assert!(min_text.contains("db2worm_standby_state_load_error 1"));
        assert!(min_text.contains("db2worm_standby_tasks_error 1"));
        assert!(!min_text.contains("db2worm_standby_tasks_synced"));
        assert!(!min_text.contains("db2worm_watcher_healthy"));
        assert!(!min_text.contains("db2worm_last_restore_test_passed"));
    }
}
