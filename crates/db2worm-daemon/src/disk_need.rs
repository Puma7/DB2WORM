//! Space that the next full backup needs, worked out before it runs. The numbers match the check
//! in the backup pipeline, so a warning here means that the backup would be refused.

use std::path::PathBuf;

use db2worm_catalog::CatalogStore;
use db2worm_core::{
    BackupKind, DatabaseEngine, DiskGuardConfig, GIB, available_space_bytes, is_system_database,
    required_staging_bytes,
};

use crate::config::DaemonConfig;
use crate::jobs::{
    ArchiveFormat, BackupJobConfig, DatabaseSelectionMode, DbmsConnectionConfig,
    estimate_daemon_worm_locked_space,
};
use crate::pipeline::{CopyDatabase, cloud_sync_service, databases_in_copy_folder};
use crate::producers::build_source_id;

/// Working space as a percentage of the database size: the native backup plus its archive.
#[must_use]
pub fn staging_multiplier_percent(
    format: ArchiveFormat,
    compression_level: u8,
    has_repair_data: bool,
) -> u64 {
    let archive = match format {
        ArchiveFormat::None => 100,
        ArchiveFormat::LzLab => 170,
        ArchiveFormat::SevenZip | ArchiveFormat::Zip if compression_level == 0 => 200,
        ArchiveFormat::SevenZip | ArchiveFormat::Zip => 150,
    };
    let repair_data = if has_repair_data && format != ArchiveFormat::LzLab {
        15
    } else {
        0
    };
    archive + repair_data
}

/// Working space for the next full backup of the largest database of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingNeed {
    pub database: String,
    pub dir: PathBuf,
    pub required_bytes: u64,
    pub available_bytes: u64,
}

impl StagingNeed {
    #[must_use]
    pub const fn is_short(&self) -> bool {
        self.available_bytes < self.required_bytes
    }

    #[must_use]
    pub const fn required_gb(&self) -> u64 {
        self.required_bytes.div_ceil(GIB)
    }

    #[must_use]
    pub const fn available_gb(&self) -> u64 {
        self.available_bytes / GIB
    }
}

/// The largest database of a job with its size before compression, as far as known.
fn largest_database(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    catalog: Option<&CatalogStore>,
    live_largest_bytes: Option<u64>,
) -> Option<(String, u64)> {
    let conn = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id));
    let names: Vec<String> = match job.selection_mode {
        DatabaseSelectionMode::Selected => job
            .selected_databases
            .iter()
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .collect(),
        DatabaseSelectionMode::AllNonSystem => conn
            .zip(catalog)
            .map(|(conn, catalog)| databases_of_server(job, conn, catalog))
            .unwrap_or_default(),
    };
    // Without a list of databases the total size says nothing about the largest one.
    let estimate_per_database = job
        .estimated_db_size_gb
        .filter(|_| job.selection_mode == DatabaseSelectionMode::Selected && !names.is_empty())
        .map(|gb| gb.saturating_mul(GIB) / names.len() as u64);
    let fallback = live_largest_bytes.or(estimate_per_database).unwrap_or(0);
    names
        .into_iter()
        .map(|name| {
            let known = conn
                .zip(catalog)
                .and_then(|(conn, catalog)| last_full_size(job, conn, catalog, &name));
            (name, known.unwrap_or(fallback))
        })
        .chain(live_largest_bytes.map(|bytes| (String::new(), bytes)))
        .filter(|(_, bytes)| *bytes > 0)
        .reduce(|best, next| if next.1 > best.1 { next } else { best })
}

fn databases_of_server(
    job: &BackupJobConfig,
    conn: &DbmsConnectionConfig,
    catalog: &CatalogStore,
) -> Vec<String> {
    let server = conn.to_database_target("", &job.options);
    catalog
        .database_summaries()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| {
            s.engine == server.engine
                && !db2worm_core::is_system_database(s.engine, &s.database_name)
                && s.source_id.as_deref().is_some_and(|source| {
                    source
                        .trim()
                        .eq_ignore_ascii_case(&build_source_id(&server, &s.database_name))
                })
        })
        .map(|s| s.database_name)
        .collect()
}

fn last_full_size(
    job: &BackupJobConfig,
    conn: &DbmsConnectionConfig,
    catalog: &CatalogStore,
    name: &str,
) -> Option<u64> {
    let target = conn.to_database_target(name, &job.options);
    let engine: DatabaseEngine = target.engine;
    catalog
        .latest_full_original_size_for_engine(
            name,
            Some(&build_source_id(&target, name)),
            Some(engine),
        )
        .ok()
        .flatten()
        .filter(|bytes| *bytes > 0)
}

/// Working space that the next full backup of `job` needs. `None` when no size is known yet or the
/// drive does not report its free space. `live_largest_bytes` is a size just read from the server.
#[must_use]
pub fn staging_need(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    catalog: Option<&CatalogStore>,
    live_largest_bytes: Option<u64>,
) -> Option<StagingNeed> {
    let (database, size) = largest_database(cfg, job, catalog, live_largest_bytes)?;
    let guard = DiskGuardConfig::with_min_free_gb(
        cfg.server.min_free_disk_gb,
        staging_multiplier_percent(
            job.compression.format,
            job.compression.level,
            job.compression.recovery_parity_k.is_some(),
        ),
    );
    let dir = job
        .options
        .temp_staging_dir
        .clone()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| cfg.data_dir.join("staging"));
    Some(StagingNeed {
        available_bytes: available_space_bytes(&dir).ok()?,
        required_bytes: required_staging_bytes(size, BackupKind::Full, &guard),
        database,
        dir,
    })
}

/// Enabled jobs whose next full backup would be refused for lack of space.
#[must_use]
pub fn staging_shortages(cfg: &DaemonConfig, catalog: Option<&CatalogStore>) -> Vec<StagingNeed> {
    cfg.jobs
        .iter()
        .filter(|j| j.enabled)
        .filter_map(|job| staging_need(cfg, job, catalog, None))
        .filter(StagingNeed::is_short)
        .collect()
}

/// Space for all copies in the copy folder of a job at once, and what is free there now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyFolderNeed {
    pub days: u32,
    pub required_bytes: u64,
    pub available_bytes: Option<u64>,
    /// The limit of the job in GB, if the copies need more than that.
    pub exceeded_max_gb: Option<u32>,
}

/// `None` without a copy folder, without a limit in days or before any size is known, and for an
/// emergency folder, which stays empty as long as the uploads work.
#[must_use]
pub fn copy_folder_need(
    cfg: &DaemonConfig,
    job: &BackupJobConfig,
    catalog: Option<&CatalogStore>,
    benchmarks: &[crate::CompressionBenchmarkRecord],
) -> Option<CopyFolderNeed> {
    let target = job
        .local_copy_target()
        .filter(|target| !target.only_on_failure)?;
    let days = target.retention_days.filter(|d| *d > 0)?;
    let diff_log_days = target
        .diff_log_retention_days
        .filter(|d| *d > 0)
        .map_or(days, |d| d.min(days));
    // The same arithmetic as for files locked on the NAS: everything of the last days.
    let bytes_of = |days: u32, has_diff_and_log: bool| {
        let mut only_job = cfg.clone();
        only_job.databases.clear();
        let mut copied = BackupJobConfig {
            enabled: true,
            ..job.clone()
        };
        copied.schedule.diff_enabled &= has_diff_and_log && target.takes(BackupKind::Diff);
        copied.schedule.log_enabled &= has_diff_and_log && target.takes(BackupKind::Log);
        only_job.jobs = vec![copied];
        only_job.storage.worm_lock_days = days;
        estimate_daemon_worm_locked_space(&only_job, None, catalog, benchmarks)
            .estimate
            .estimated_locked_bytes
    };
    let mut required_bytes = bytes_of(diff_log_days, true);
    if diff_log_days < days {
        required_bytes = required_bytes
            .saturating_sub(bytes_of(diff_log_days, false))
            .saturating_add(bytes_of(days, false));
    }
    (required_bytes > 0).then(|| CopyFolderNeed {
        days,
        required_bytes,
        available_bytes: available_space_bytes(&target.root).ok(),
        exceeded_max_gb: target
            .max_gb
            .filter(|gb| *gb > 0 && u64::from(*gb) * GIB < required_bytes),
    })
}

/// The databases of a job, as their copies name them.
#[must_use]
pub(crate) fn copied_databases(cfg: &DaemonConfig, job: &BackupJobConfig) -> Vec<CopyDatabase> {
    let Some(conn) = cfg
        .connections
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(&job.connection_id))
    else {
        return Vec::new();
    };
    let names = match job.selection_mode {
        DatabaseSelectionMode::Selected => job.selected_databases.clone(),
        // The catalog does not know databases whose backups never reached the storage.
        DatabaseSelectionMode::AllNonSystem => {
            let Some(target) = job.local_copy_target() else {
                return Vec::new();
            };
            let server = conn.to_database_target("", &job.options);
            let mut found = databases_in_copy_folder(&target);
            found.retain(|db| {
                db.engine == server.engine
                    && !is_system_database(db.engine, &db.name)
                    && db.source_id.as_deref().is_some_and(|source| {
                        source.eq_ignore_ascii_case(&build_source_id(&server, &db.name))
                    })
            });
            return found;
        }
    };
    names
        .into_iter()
        .map(|name| {
            let target = conn.to_database_target(&name, &job.options);
            CopyDatabase {
                engine: target.engine,
                source_id: Some(build_source_id(&target, &name)),
                name,
            }
        })
        .collect()
}

/// The cloud service that gets readable database contents, because the copy is not encrypted.
#[must_use]
pub fn unencrypted_cloud_copy(job: &BackupJobConfig) -> Option<&'static str> {
    let target = job.local_copy_target()?;
    (!job.compression.encrypt)
        .then(|| cloud_sync_service(&target.root.to_string_lossy()))
        .flatten()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::pipeline::LocalCopyContent;

    fn setup(selected: &[&str]) -> (tempfile::TempDir, DaemonConfig) {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = DaemonConfig {
            data_dir: dir.path().join("data"),
            ..DaemonConfig::default()
        };
        cfg.server.min_free_disk_gb = 20;
        cfg.connections.push(DbmsConnectionConfig {
            id: "main".to_string(),
            name: "Main".to_string(),
            engine: DatabaseEngine::MsSql,
            host: "db1".to_string(),
            port: None,
            instance_name: None,
            windows_auth: true,
            username: None,
            password_env: None,
            encrypt_connection: true,
            trust_server_certificate: true,
            ca_cert_path: None,
            sql_server_staging_dir: None,
            enabled: true,
        });
        let mut job = BackupJobConfig {
            id: "nightly".to_string(),
            enabled: true,
            connection_id: "main".to_string(),
            selected_databases: selected.iter().map(ToString::to_string).collect(),
            estimated_db_size_gb: Some(200),
            ..BackupJobConfig::default()
        };
        job.selection_mode = DatabaseSelectionMode::Selected;
        job.compression.format = ArchiveFormat::LzLab;
        cfg.jobs.push(job);
        (dir, cfg)
    }

    #[test]
    fn multipliers_match_the_archive_formats() {
        let percent = staging_multiplier_percent;
        assert_eq!(percent(ArchiveFormat::None, 1, false), 100);
        assert_eq!(percent(ArchiveFormat::LzLab, 1, true), 170);
        assert_eq!(percent(ArchiveFormat::SevenZip, 0, false), 200);
        assert_eq!(percent(ArchiveFormat::Zip, 5, true), 165);
    }

    #[test]
    fn need_uses_the_estimate_per_database_or_the_live_size() {
        let (_dir, cfg) = setup(&["shop", "erp"]);
        let job = &cfg.jobs[0];
        let need = staging_need(&cfg, job, None, None).unwrap();
        assert_eq!(need.required_gb(), 190, "100 GB x 1.7 + 20 GB reserve");
        assert!(need.dir.ends_with("staging"));
        let live = staging_need(&cfg, job, None, Some(140 * GIB)).unwrap();
        assert_eq!(live.required_gb(), 258);

        let mut all = job.clone();
        all.selection_mode = DatabaseSelectionMode::AllNonSystem;
        assert_eq!(staging_need(&cfg, &all, None, None), None);
        assert!(staging_need(&cfg, &all, None, Some(GIB)).is_some());
    }

    #[test]
    fn last_full_beats_the_estimate_and_shortages_name_the_database() {
        let (_dir, mut cfg) = setup(&["shop"]);
        let catalog = CatalogStore::open_in_memory().unwrap();
        let target = cfg.connections[0].to_database_target("shop", &cfg.jobs[0].options);
        let created = chrono::Utc::now();
        let manifest = db2worm_core::BackupManifest {
            schema_version: db2worm_core::MANIFEST_SCHEMA_VERSION,
            backup_id: db2worm_core::BackupId::new(),
            engine: DatabaseEngine::MsSql,
            database_name: "shop".to_string(),
            backup_kind: BackupKind::Full,
            is_copy_only: false,
            created_at_utc: created,
            created_at_epoch: created.timestamp(),
            archive_file_name: "x.7z".to_string(),
            archive_size_bytes: 1,
            archive_sha256: "0".repeat(64),
            original_file_name: "x.bak".to_string(),
            original_size_bytes: 1 << 60,
            encrypted: false,
            header_encrypted: false,
            compression_level: 1,
            server_free_bytes: 1,
            worm_level_at_upload: db2worm_core::WormProtectionLevel::Standard,
            mssql_lsn: None,
            tool_version: "1.0.0".to_string(),
            source_id: Some(build_source_id(&target, "shop")),
            pg_globals_status: None,
            archive_codec: None,
            original_sha256: None,
            recovery_sidecar: None,
            lzlab_variant: None,
            worm_lock_until_utc: None,
            pg_pitr: None,
        };
        catalog
            .record_backup("primary", "shop/FULL/x.7z", &manifest)
            .unwrap();
        for mode in [
            DatabaseSelectionMode::Selected,
            DatabaseSelectionMode::AllNonSystem,
        ] {
            cfg.jobs[0].selection_mode = mode;
            let short = staging_shortages(&cfg, Some(&catalog));
            assert_eq!(short.len(), 1);
            assert_eq!(short[0].database, "shop");
        }
        cfg.jobs[0].enabled = false;
        assert!(staging_shortages(&cfg, Some(&catalog)).is_empty());
    }

    #[test]
    fn a_job_for_all_databases_finds_copies_that_the_catalog_does_not_know() {
        let (dir, mut cfg) = setup(&["shop"]);
        let root = dir.path().join("copies");
        cfg.jobs[0].options.local_backup_copy_dir = Some(root.clone());
        let target = cfg.connections[0].to_database_target("shop", &cfg.jobs[0].options);
        let add = |name: &str, source_id: String| {
            let created = chrono::Utc::now();
            let backup_id = db2worm_core::BackupId::new();
            let base = db2worm_core::BackupManifest::build_base_name(
                name,
                BackupKind::Full,
                created,
                backup_id,
            );
            let manifest: db2worm_core::BackupManifest =
                serde_json::from_value(serde_json::json!({
                    "schema_version": db2worm_core::MANIFEST_SCHEMA_VERSION,
                    "backup_id": backup_id,
                    "engine": "mssql",
                    "database_name": name,
                    "backup_kind": BackupKind::Full,
                    "is_copy_only": true,
                    "created_at_utc": created,
                    "created_at_epoch": created.timestamp(),
                    "archive_file_name": format!("{base}.7z"),
                    "archive_size_bytes": 1,
                    "archive_sha256": "0".repeat(64),
                    "original_file_name": "x.bak",
                    "original_size_bytes": 1,
                    "encrypted": false,
                    "header_encrypted": false,
                    "compression_level": 1,
                    "server_free_bytes": 1,
                    "worm_level_at_upload": db2worm_core::WormProtectionLevel::Standard,
                    "tool_version": "1.0.0",
                    "source_id": source_id,
                }))
                .unwrap();
            let folder = root.join(name).join("FULL");
            std::fs::create_dir_all(&folder).unwrap();
            let json = manifest.to_pretty_json().unwrap();
            std::fs::write(folder.join(manifest.manifest_file_name()), json).unwrap();
        };
        add("shop", build_source_id(&target, "shop"));
        // Copied by another job that selects it.
        add("master", build_source_id(&target, "master"));
        add("erp", "mssql:other:default:-:erp".to_string());
        let selected = copied_databases(&cfg, &cfg.jobs[0]);
        assert_eq!(selected.len(), 1);
        cfg.jobs[0].selection_mode = DatabaseSelectionMode::AllNonSystem;
        assert_eq!(copied_databases(&cfg, &cfg.jobs[0]), selected);
    }

    #[test]
    fn copy_folder_needs_a_limit_and_encryption_for_the_cloud() {
        let (dir, mut cfg) = setup(&["shop"]);
        let root = dir.path().join("OneDrive");
        let need = |cfg: &DaemonConfig| copy_folder_need(cfg, &cfg.jobs[0], None, &[]);
        assert_eq!(need(&cfg), None);
        assert_eq!(unencrypted_cloud_copy(&cfg.jobs[0]), None);
        cfg.jobs[0].options.local_backup_copy_dir = Some(root);
        cfg.jobs[0].compression.encrypt = false;
        assert_eq!(need(&cfg), None);
        assert_eq!(unencrypted_cloud_copy(&cfg.jobs[0]), Some("OneDrive"));
        cfg.jobs[0].options.local_copy_retention_days = Some(14);
        let week = {
            let mut shorter = cfg.clone();
            shorter.jobs[0].options.local_copy_retention_days = Some(7);
            need(&shorter).unwrap()
        };
        let both = need(&cfg).unwrap();
        assert_eq!(both.days, 14);
        assert!(both.required_bytes > week.required_bytes);
        assert!(both.available_bytes.is_some());

        // Test mode makes full backups only.
        cfg.mode = crate::config::OperatingMode::Production;
        let both = need(&cfg).unwrap();
        cfg.jobs[0].options.local_copy_retention_days = Some(7);
        let week = need(&cfg).unwrap();
        cfg.jobs[0].options.local_copy_retention_days = Some(14);
        let with = |change: &dyn Fn(&mut crate::jobs::JobOptionsConfig)| {
            let mut changed = cfg.clone();
            change(&mut changed.jobs[0].options);
            need(&changed)
        };
        let shorter_logs = with(&|o| o.local_copy_diff_log_retention_days = Some(7)).unwrap();
        assert!(shorter_logs.required_bytes < both.required_bytes);
        assert!(shorter_logs.required_bytes > week.required_bytes);
        let only_full = with(&|o| o.local_copy_content = LocalCopyContent::FullOnly).unwrap();
        assert!(only_full.required_bytes < shorter_logs.required_bytes);
        assert_eq!(both.exceeded_max_gb, None);
        let limited = with(&|o| o.local_copy_max_gb = Some(1)).unwrap();
        assert_eq!(limited.exceeded_max_gb, Some(1));
        assert_eq!(with(&|o| o.local_copy_only_on_failure = true), None);

        cfg.jobs[0].compression.encrypt = true;
        assert_eq!(unencrypted_cloud_copy(&cfg.jobs[0]), None);
    }
}
