use super::*;

/// What an operator chose when this server should continue from an earlier point.
#[derive(Debug, Clone)]
pub struct TakeoverRequest {
    /// Name of the mirrored database on this server.
    pub target_database: String,
    /// `None` takes the newest state in the storage.
    pub stop_at_utc: Option<DateTime<Utc>>,
}

/// Replaces the mirror by the chosen point, checks it and makes it the main database.
///
/// The database only takes over when `DBCC CHECKDB` finds no errors. Otherwise it stays a candidate
/// that another point may replace. A database that already took over is never touched.
/// Needs [`STANDBY_LOCK`].
#[allow(clippy::too_many_arguments)]
pub async fn restore_point_and_take_over(
    task: &RestoreMirrorTaskConfig,
    target_conn: &DbmsConnectionConfig,
    backend: &dyn StorageBackend,
    archiver: Option<&SevenZipArchiver>,
    lzlab: Option<&LzLabArchiver>,
    catalog: &Mutex<CatalogStore>,
    data_dir: &Path,
    archive_password: Option<&SecretString>,
    executor: &dyn StandbyTargetExecutor,
    request: &TakeoverRequest,
    op_id: OperationId,
    progress: Option<&crate::JobProgressHandle>,
) -> DisasterRestoreOutcome {
    let target_db = request.target_database.trim();
    let refuse = |source_db: &str, msg: String| {
        if let Ok(cat) = catalog.lock() {
            let _ = cat.record_audit_event(&AuditEvent::failure(
                op_id,
                "standby.takeover.refused",
                "E_STANDBY_TAKEOVER",
                msg.clone(),
            ));
        }
        DisasterRestoreOutcome {
            operation_id: op_id,
            source_database: source_db.to_string(),
            target_database: target_db.to_string(),
            passed: false,
            cancelled: false,
            files_restored: 0,
            duration_secs: 0,
            covered_until_utc: None,
            checkdb_passed: None,
            summary: msg.clone(),
            error: Some(msg),
            target_touched: false,
        }
    };
    if target_conn.engine != DatabaseEngine::MsSql {
        return refuse(
            target_db,
            "Going back to an earlier point from here works for SQL Server only. Next step: use the restore wizard.".to_string(),
        );
    }
    let mut store = match StandbyStateStore::load_checked(data_dir) {
        Ok(store) => store,
        Err(err) => {
            return refuse(
                target_db,
                format!("standby_state.json could not be loaded, nothing was changed: {err}"),
            );
        }
    };
    let Some(mirror) = store
        .entries_for_task(&task.id)
        .into_iter()
        .find(|e| db2worm_core::db_names_match(e.engine, &e.target_database, target_db))
        .cloned()
    else {
        return refuse(
            target_db,
            format!(
                "The mirror '{}' has no database '{target_db}'. Next step: reload the page and choose one from the list.",
                task.name
            ),
        );
    };
    let source_db = mirror.source_database.clone();
    if let Some(since) = mirror.promoted_at_utc {
        return refuse(
            &source_db,
            format!(
                "'{target_db}' has been the main database since {} and is not overwritten.",
                since.to_rfc3339()
            ),
        );
    }
    let may_be_replaced = match executor.query_mssql_db_state(target_db).await {
        Ok(TargetDbState::NotFound | TargetDbState::Restoring | TargetDbState::Standby) => true,
        Ok(TargetDbState::Online) => {
            mirror.takeover_candidate_since_utc.is_some()
                || mirror.applied_restore_mode == Some(RestoreMirrorMode::Recovery)
        }
        Ok(_) => false,
        Err(err) => {
            return refuse(
                &source_db,
                format!("Could not read the state of '{target_db}', nothing was changed: {err}"),
            );
        }
    };
    if !may_be_replaced {
        return refuse(
            &source_db,
            format!(
                "'{target_db}' on this server is not a mirror any more and may hold live data, so it is not overwritten. Next step: check it in SQL Server, then rename or drop it."
            ),
        );
    }

    // Written before the restore: after a crash nothing may continue from the old position.
    let mut candidate = mirror.clone();
    candidate.clear_cursor();
    candidate.last_error = None;
    candidate.takeover_candidate_since_utc = Some(Utc::now());
    store.upsert(candidate.clone());
    if let Err(err) = store.save(data_dir) {
        return refuse(
            &source_db,
            format!("standby_state.json could not be written, nothing was changed: {err}"),
        );
    }

    // Untagged backups of old versions are stored under the database name.
    let source_id = if mirror.source_key.eq_ignore_ascii_case(&source_db) {
        String::new()
    } else {
        mirror.source_key.clone()
    };
    let mut outcome = Box::pin(execute_one_time_disaster_restore_with_executor_and_lzlab(
        &DisasterRestoreRequest {
            source_database: source_db.clone(),
            source_id: Some(source_id),
            source_worm_subdir: task.source_worm_subdir.clone(),
            target_database: mirror.target_database.clone(),
            stop_at_utc: request.stop_at_utc,
            allow_overwrite: true,
            run_checkdb: true,
            relocate_data_dir: task.relocate_data_dir.clone(),
        },
        target_conn,
        backend,
        archiver,
        lzlab,
        catalog,
        data_dir,
        archive_password,
        executor,
        op_id,
        progress,
    ))
    .await;

    if !outcome.target_touched {
        store.upsert(mirror);
        save_standby_state_logged(&store, data_dir);
        return outcome;
    }
    let covered = outcome
        .covered_until_utc
        .as_deref()
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc));
    // A log can reach further than the chosen time.
    candidate.covered_until_utc = match (request.stop_at_utc, covered) {
        (Some(stop), Some(reached)) => Some(stop.min(reached)),
        (_, reached) => reached,
    };
    candidate.last_checkdb_utc = outcome.checkdb_passed.map(|_| Utc::now());
    candidate.last_checkdb_passed = outcome.checkdb_passed;
    candidate.last_checkdb_summary = Some(outcome.summary.clone());
    candidate.last_error.clone_from(&outcome.error);
    store.upsert(candidate);
    save_standby_state_logged(&store, data_dir);
    if !outcome.passed {
        return outcome;
    }

    if let Some(p) = progress {
        p.set_phase(PHASE_PROMOTING, Some(target_db.to_string()));
    }
    let promotion = promote_standby_task_with_executor(
        task,
        target_conn,
        data_dir,
        Some(target_db),
        executor,
        op_id,
    )
    .await;
    if let Some((_, err)) = promotion.failed_dbs.first() {
        outcome.passed = false;
        outcome.summary =
            format!("'{target_db}' was restored and checked, but could not take over: {err}");
        outcome.error = Some(outcome.summary.clone());
    }
    outcome
}
